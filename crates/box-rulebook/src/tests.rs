//! Each test names the rule it covers: rule books, passkeys and identity, and the checks the box runs
//! (before every order and on restart).

use crate::accept::tenant_of;
use crate::env::Env;
use crate::envelope::EnvelopeCipher;
use crate::error::{RuleBookError, Stop};
use crate::paths::{identity_key, rulebook_key};
use crate::ports::{BoxKeys, CipherError, ObjectStore, RecordWriter, TenantCipher};
use crate::records::head_of;
use crate::service::RuleBooks;
use crate::testing::*;
use pb_formats::api::StatementRefusal;
use pb_formats::canonical::canonical_hash;
use pb_formats::envelope::{EncryptedObject, EncryptionContext};
use pb_formats::identity::{
    Credential, IdentityProof, IdentityRecord, IdentityRecordFile, RecoveryCode, RecoveryRequest,
};
use pb_formats::keys::{KeyProof, KeyRecord, KeyRecordFile, KeyStatus, KeyVerification};
use pb_formats::order::RefusalReason;
use pb_formats::record::{BoxRecord, KmsOp, RecordBody, RecordHead, StopReason};
use pb_formats::releaselog::SwitchScope;
use pb_formats::rulebook::{AccountRules, Approvers, EnforcedVersion, RuleBook, RuleBookFile};
use pb_formats::statement::{KeyIntake, SignedStatement, Statement, StatementBody};
use pb_formats::time::TrustedNow;
use pb_formats::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

const HOST: &str = "keys.example.org";
const NOW: i64 = 1_796_600_000_000;

type Rb<'a> = RuleBooks<
    &'a MemStore<'static>,
    EnvelopeCipher<&'a FakeKms>,
    &'a FakeVerifier,
    &'a FakeBoxKeys,
    &'a MemLedger<'static>,
    &'a MemLedger<'static>,
    &'a FakeSwitches<'static>,
>;

struct World {
    clock: &'static Clock,
    store: MemStore<'static>,
    kms: FakeKms,
    verifier: FakeVerifier,
    ledger: MemLedger<'static>,
    switches: FakeSwitches<'static>,
    box_keys: FakeBoxKeys,
    /// Mode C keys host → rule-book key ARN for the next boots.
    mode_c_keys: std::sync::Mutex<BTreeMap<String, String>>,
}

fn hosts() -> BTreeSet<String> {
    BTreeSet::from([HOST.to_string()])
}

impl World {
    fn new() -> Self {
        let clock: &'static Clock = Box::leak(Box::new(Clock::new(NOW)));
        World {
            clock,
            store: MemStore::new(clock),
            kms: FakeKms::default(),
            verifier: FakeVerifier::new(hosts()),
            ledger: MemLedger::new(clock),
            switches: FakeSwitches::new(clock),
            box_keys: FakeBoxKeys::default(),
            mode_c_keys: std::sync::Mutex::new(BTreeMap::new()),
        }
    }
    fn now(&self) -> i64 {
        self.clock.now()
    }
    /// A box start: fresh in-memory state over the same S3, KMS and ledger.
    fn boot(&self) -> Rb<'_> {
        self.boot_with_hosts(hosts())
    }
    /// A box start configured with these keys hosts.
    fn boot_with_hosts(&self, keys_hosts: BTreeSet<String>) -> Rb<'_> {
        RuleBooks::new(
            Env::new(
                &self.store,
                EnvelopeCipher::new(&self.kms),
                &self.verifier,
                &self.box_keys,
                &self.ledger,
                &self.ledger,
                &self.switches,
                keys_hosts,
            )
            .unwrap()
            .with_mode_c_rulebook_keys(self.mode_c_keys.lock().unwrap().clone())
            .unwrap()
            .with_door_ips(BTreeSet::from(["203.0.113.7".to_string()]))
            .unwrap(),
        )
    }
    fn person(&self, seed: u8) -> (Credential, IdentityRecord) {
        let c = passkey(seed);
        let f = first_identity(&c, HOST, &format!("code-{seed}"), self.now());
        let acc = accepted_for(
            f.record.cause.clone(),
            f.record.identity.clone(),
            "registration",
            head_of(&f),
        );
        block_on(self.boot().env().create_identity(&fw(&f, acc), tn(NOW))).unwrap();
        (c, f.record)
    }
    fn submit(&self, rb: &Rb, f: &RuleBookFile) -> Result<EnforcedVersion, RuleBookError> {
        block_on(rb.submit(f, tn(self.now())))
    }
    fn refresh(&self, rb: &Rb, t: &TenantId) -> Result<RuleBook, RuleBookError> {
        block_on(rb.refresh(t, tn(self.now())))
    }
    fn stops(&self) -> Vec<RecordBody> {
        self.ledger
            .bodies()
            .into_iter()
            .filter(|b| {
                matches!(
                    b,
                    RecordBody::TenantStopped { .. } | RecordBody::ChainStopped { .. }
                )
            })
            .collect()
    }
}

fn rules() -> AccountRules {
    AccountRules {
        markets: Some(vec!["BTCUSDT".into()]),
        max_order_notional_usd: Some(Decimal("50000".into())),
        max_leverage: Some(Decimal("3".into())),
        daily_turnover_usd: Some(Decimal("500000".into())),
        price_band_bps: Some(150),
    }
}

fn genesis(approvers: &[&IdentityRecord], threshold: u8) -> RuleBook {
    RuleBook {
        v: 1,
        tenant: None,
        version: 1,
        prev_hash: None,
        tenant_name: "Example Fund".into(),
        keys_host: HOST.into(),
        rulebook_kms_key_arn: None,
        approvers: Approvers {
            threshold,
            identities: approvers.iter().map(|r| r.identity.clone()).collect(),
        },
        accept_fast_lane: false,
        defaults: rules(),
        accounts: BTreeMap::new(),
        issued_at: NOW,
    }
}

fn successor(prev: &RuleBook) -> RuleBook {
    let mut n = prev.clone();
    n.tenant = Some(tenant_of(prev).unwrap());
    n.version = prev.version + 1;
    n.prev_hash = Some(prev.hash().unwrap());
    n.defaults.max_leverage = Some(Decimal(format!("{}", n.version + 2)));
    n
}

static NONCE: AtomicU64 = AtomicU64::new(1);

fn statement(who: &IdentityRecord, issued_at: i64, body: StatementBody) -> Statement {
    Statement {
        v: 1,
        identity: who.identity.clone(),
        keys_host: HOST.into(),
        issued_at,
        nonce: B64u::encode(&NONCE.fetch_add(1, Ordering::SeqCst).to_be_bytes()),
        body,
    }
}

fn approve_at(
    cred: &Credential,
    who: &IdentityRecord,
    rb: &RuleBook,
    issued_at: i64,
) -> SignedStatement {
    let body = StatementBody::RuleBookVersion {
        tenant: if rb.version == 1 {
            None
        } else {
            rb.tenant.clone()
        },
        version: rb.version,
        rulebook_hash: rb.hash().unwrap(),
    };
    fake_sign(cred, statement(who, issued_at, body))
}

fn approve(w: &World, cred: &Credential, who: &IdentityRecord, rb: &RuleBook) -> SignedStatement {
    approve_at(cred, who, rb, w.now())
}

fn file(rb: RuleBook, approvals: Vec<SignedStatement>) -> RuleBookFile {
    RuleBookFile {
        box_signature: None,
        rulebook: rb,
        approvals,
    }
}

/// Tenant with versions 1..=n accepted; returns (tenant, newest, cred, identity).
fn tenant_with(w: &World, n: u64) -> (TenantId, RuleBook, Credential, IdentityRecord) {
    let (c, r) = w.person(1);
    let mut rb = genesis(&[&r], 1);
    let t = tenant_of(&rb).unwrap();
    let b = w.boot();
    w.submit(&b, &file(rb.clone(), vec![approve(w, &c, &r, &rb)]))
        .unwrap();
    for _ in 1..n {
        rb = successor(&rb);
        w.submit(&b, &file(rb.clone(), vec![approve(w, &c, &r, &rb)]))
            .unwrap();
    }
    (t, rb, c, r)
}

fn stop_of(e: RuleBookError) -> StopReason {
    match e {
        RuleBookError::TenantStopped { stop, .. }
        | RuleBookError::RecordChainBroken { stop, .. } => stop.reason,
        other => panic!("expected a stop, got {other:?}"),
    }
}

/// Reason and version (or seq) of a stop.
fn stop_at(e: RuleBookError) -> (StopReason, u64) {
    match e {
        RuleBookError::TenantStopped { stop, .. }
        | RuleBookError::RecordChainBroken { stop, .. } => (stop.reason, stop.version),
        other => panic!("expected a stop, got {other:?}"),
    }
}

fn stop_detail(e: RuleBookError) -> String {
    match e {
        RuleBookError::TenantStopped { stop, .. }
        | RuleBookError::RecordChainBroken { stop, .. } => stop.detail,
        other => panic!("expected a stop, got {other:?}"),
    }
}

/// The trusted now of a test time. Tests stand in for box-main's trusted clock.
#[allow(clippy::disallowed_methods)]
fn tn(ms: i64) -> TrustedNow {
    TrustedNow::from_trusted_clock(u64::try_from(ms).unwrap())
}

/// An identity write as keys-passkeys' live write path would hand it over.
fn fw(f: &IdentityRecordFile, accepted: RecordBody) -> FakeIdentityWrite {
    FakeIdentityWrite {
        file: f.clone(),
        accepted,
    }
}

/// A chain file signed by this box's record key, as another honest box would write it.
fn box_sign<F: crate::records::ChainFile>(w: &World, f: &F) -> F {
    let sig = w
        .box_keys
        .sign_file(&crate::records::payload_of(f).unwrap())
        .unwrap();
    f.with_box_signature(Some(sig))
}

/// A rule-book file signed by this box's record key.
fn box_sign_rb(w: &World, f: &RuleBookFile) -> RuleBookFile {
    let mut u = f.clone();
    u.box_signature = None;
    let sig = w
        .box_keys
        .sign_file(&crate::ports::box_file_payload(&u).unwrap())
        .unwrap();
    u.box_signature = Some(sig);
    u
}

/// `plaintext` sealed as `rulebooks/<t>/<n>` under KMS key `arn` by another box: a canonical,
/// unsigned `RuleBookFile` is box-signed first; anything else is sealed as given.
fn sealed(w: &World, t: &TenantId, n: u64, arn: &str, plaintext: &[u8]) -> Vec<u8> {
    let plaintext = match serde_json::from_slice::<RuleBookFile>(plaintext) {
        Ok(f) if f.box_signature.is_none() && canonical(&f) == plaintext => {
            canonical(&box_sign_rb(w, &f))
        }
        _ => plaintext.to_vec(),
    };
    sealed_raw(w, t, n, arn, &plaintext)
}

/// `plaintext` sealed as given (no box signature added), as anyone with KMS access could.
fn sealed_raw(w: &World, t: &TenantId, n: u64, arn: &str, plaintext: &[u8]) -> Vec<u8> {
    let (bytes, used, _) = block_on(TenantCipher::encrypt(
        &EnvelopeCipher::new(&w.kms),
        t,
        n,
        Some(arn),
        plaintext,
    ))
    .unwrap();
    assert_eq!(used, arn);
    bytes
}

/// Plant version `rb` (with `approvals`) in S3 as a rogue writer with KMS access would.
fn plant(w: &World, t: &TenantId, rb: RuleBook, approvals: Vec<SignedStatement>) {
    let arn = w.kms.alias(t).unwrap();
    let n = rb.version;
    let bytes = sealed(w, t, n, &arn, &canonical(&file(rb, approvals)));
    w.store.force_put(&rulebook_key(t, n), &bytes);
}

/// The stored envelope of `rulebooks/<t>/<n>`.
fn envelope(w: &World, t: &TenantId, n: u64) -> EncryptedObject {
    serde_json::from_slice(&w.store.read(&rulebook_key(t, n)).unwrap()).unwrap()
}

fn enforcing_count(w: &World, version: u64) -> usize {
    w.ledger
        .bodies()
        .iter()
        .filter(|b| matches!(b, RecordBody::EnforcingVersion { version: v, .. } if *v == version))
        .count()
}

/// `at` of the first ledger record matching `f`.
fn ledger_at(w: &World, f: impl Fn(&RecordBody) -> bool) -> i64 {
    w.ledger
        .written
        .lock()
        .unwrap()
        .iter()
        .find(|(_, _, b, _)| f(b))
        .map(|(_, _, _, at)| *at)
        .expect("record written")
}

/// S3's `LastModified` of the single object version under `key`.
fn s3_at(w: &World, key: &str) -> i64 {
    let v = block_on(w.store.list_versions(key)).unwrap();
    assert_eq!(v.len(), 1, "{key}");
    v[0].last_modified
}

// ================================================================ acceptance

#[test]
fn spec_rulebook_genesis_signed_by_tenant_passkey_is_accepted_and_enforced() {
    // A rule book signed by the tenant is accepted and its enforced version published; mode A key created at v1
    let w = World::new();
    let (c, r) = w.person(1);
    let rb = genesis(&[&r], 1);
    let acc = w
        .submit(&w.boot(), &file(rb.clone(), vec![approve(&w, &c, &r, &rb)]))
        .unwrap();
    assert_eq!(
        acc.tenant,
        rb.hash().unwrap(),
        "tenant id = hash of version 1"
    );
    // Mode A uses the one image-pinned key; the box creates no key, alias or tag.
    let b = w.ledger.bodies();
    assert!(!b.iter().any(|x| matches!(
        x,
        RecordBody::KmsCall {
            op: KmsOp::CreateKey,
            ..
        }
    )));
    assert!(b.iter().any(|x| matches!(
        x,
        RecordBody::KmsCall {
            op: KmsOp::GenerateDataKey,
            ..
        }
    )));
    let sa = b
        .iter()
        .position(|x| matches!(x, RecordBody::StatementAccepted { head: Some(h), statement_kind, .. } if h.chain == "rulebook" && h.seq == 1 && statement_kind == "rule_book_version"))
        .expect("approval recorded as a rule_book_version head");
    let ev = b
        .iter()
        .position(|x| matches!(x, RecordBody::EnforcingVersion { .. }))
        .unwrap();
    assert!(
        sa < ev,
        "the approval's head record precedes EnforcingVersion"
    );
    assert_eq!(acc.version, 1);
    assert_eq!(
        b.last(),
        Some(&RecordBody::EnforcingVersion {
            tenant: acc.tenant.clone(),
            version: 1,
            rulebook_hash: rb.hash().unwrap(),
            rulebook_kms_key_arn: Some(MODE_A_ARN.into()),
        })
    );
}

#[test]
fn spec_rulebook_chain_successor_is_accepted_and_survives_restart() {
    // Rule books are chained: the successor is accepted, and stored approvals re-verify after restart
    let w = World::new();
    let (t, rb, _, _) = tenant_with(&w, 3);
    assert_eq!(w.refresh(&w.boot(), &t).unwrap(), rb);
}

#[test]
fn spec_rulebook_threshold_needs_distinct_current_approvers() {
    // Approvals must come from distinct current approvers, at least `threshold` of them.
    let w = World::new();
    let (c1, r1) = w.person(1);
    let (c2, r2) = w.person(2);
    let rb = genesis(&[&r1, &r2], 2);
    let b = w.boot();
    assert_eq!(
        w.submit(&b, &file(rb.clone(), vec![approve(&w, &c1, &r1, &rb)])),
        Err(RuleBookError::ThresholdNotMet { need: 2, got: 1 })
    );
    assert!(matches!(
        w.submit(
            &b,
            &file(
                rb.clone(),
                vec![approve(&w, &c1, &r1, &rb), approve(&w, &c1, &r1, &rb)]
            )
        ),
        Err(RuleBookError::ApprovalMismatch(_))
    ));
    w.submit(
        &b,
        &file(
            rb.clone(),
            vec![approve(&w, &c1, &r1, &rb), approve(&w, &c2, &r2, &rb)],
        ),
    )
    .unwrap();
}

#[test]
fn spec_rulebook_refuses_bad_signature_and_writes_nothing() {
    // A rule book must be signed by the tenant; a bad signature is refused and nothing is written
    let w = World::new();
    let (c, r) = w.person(1);
    let rb = genesis(&[&r], 1);
    let mut a = approve(&w, &c, &r, &rb);
    a.assertion.signature = B64u::encode(&[0u8; 32]);
    assert_eq!(
        w.submit(&w.boot(), &file(rb, vec![a])),
        Err(RuleBookError::Statement(StatementRefusal::BadSignature))
    );
    assert!(!w.store.keys().iter().any(|k| k.starts_with("rulebooks/")));
}

#[test]
fn spec_rulebook_refuses_expired_statement() {
    // The statement's `issued_at` must be within ±5 minutes.
    let w = World::new();
    let (c, r) = w.person(1);
    let rb = genesis(&[&r], 1);
    let a = approve_at(&c, &r, &rb, w.now() - 6 * 60_000);
    assert_eq!(
        w.submit(&w.boot(), &file(rb, vec![a])),
        Err(RuleBookError::Statement(StatementRefusal::StatementExpired))
    );
}

#[test]
fn spec_rulebook_approval_for_one_version_cannot_approve_another() {
    // An approval binds version and hash
    let w = World::new();
    let (_, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    let a2 = approve(&w, &c, &r, &v2);
    let b = w.boot();
    w.submit(&b, &file(v2.clone(), vec![a2.clone()])).unwrap();
    let v3 = successor(&v2);
    assert!(matches!(
        w.submit(&b, &file(v3, vec![a2])),
        Err(RuleBookError::ApprovalMismatch(_))
    ));
}

#[test]
fn spec_rulebook_resubmission_returns_original_outcome() {
    // Resubmitting the version in force returns its outcome again.
    let w = World::new();
    let (c, r) = w.person(1);
    let rb = genesis(&[&r], 1);
    let f = file(rb.clone(), vec![approve(&w, &c, &r, &rb)]);
    let b = w.boot();
    let first = w.submit(&b, &f).unwrap();
    let again = w.submit(&b, &f).unwrap();
    assert_eq!(
        (again.tenant, again.version, again.rulebook_hash),
        (first.tenant, first.version, first.rulebook_hash)
    );
    assert_eq!(
        w.store
            .keys()
            .iter()
            .filter(|k| k.starts_with("rulebooks/"))
            .count(),
        1
    );
}

#[test]
fn spec_rulebook_refuses_wrong_number_prev_hash_host_and_key() {
    // Successor checks: version, previous hash, keys host and key.
    let w = World::new();
    let (_, v1, c, r) = tenant_with(&w, 1);
    let b = w.boot();
    let mut skip = successor(&v1);
    skip.version = 3;
    assert_eq!(
        w.submit(&b, &file(skip.clone(), vec![approve(&w, &c, &r, &skip)])),
        Err(RuleBookError::WrongVersion {
            expected: 2,
            got: 3
        })
    );
    let mut ph = successor(&v1);
    ph.prev_hash = Some(Hash32::of(b"x"));
    assert_eq!(
        w.submit(&b, &file(ph.clone(), vec![approve(&w, &c, &r, &ph)])),
        Err(RuleBookError::PrevHashMismatch)
    );
    let mut host = successor(&v1);
    host.keys_host = "keys.example.com".into();
    assert!(matches!(
        w.submit(&b, &file(host.clone(), vec![approve(&w, &c, &r, &host)])),
        Err(RuleBookError::KeysHostNotServed(_))
    ));
    let mut key = successor(&v1);
    key.rulebook_kms_key_arn = Some("arn:aws:kms:eu-central-1:1:key/other".into());
    assert!(matches!(
        w.submit(&b, &file(key.clone(), vec![approve(&w, &c, &r, &key)])),
        Err(RuleBookError::InvalidRuleBook(_))
    ));
}

#[test]
fn spec_rulebook_refuses_non_approver_and_changed_content() {
    // Signers must be current approvers, and the signed hash must equal the exact change
    let w = World::new();
    let (_, v1, c, r) = tenant_with(&w, 1);
    let (c2, r2) = w.person(2);
    let b = w.boot();
    let mut v2 = successor(&v1);
    v2.approvers = Approvers {
        threshold: 1,
        identities: vec![r2.identity.clone()],
    };
    assert_eq!(
        w.submit(&b, &file(v2.clone(), vec![approve(&w, &c2, &r2, &v2)])),
        Err(RuleBookError::NotApprover(r2.identity.clone()))
    );
    let v2 = successor(&v1);
    let mut tampered = v2.clone();
    tampered.defaults.daily_turnover_usd = Some(Decimal("99999999".into()));
    assert!(matches!(
        w.submit(&b, &file(tampered, vec![approve(&w, &c, &r, &v2)])),
        Err(RuleBookError::ApprovalMismatch(_))
    ));
}

#[test]
fn spec_rulebook_caps_approvers_and_approvals() {
    // one oversized file must not stall the box
    use crate::accept::{approval_identities, validate_shape};
    let w = World::new();
    let (c, r) = w.person(1);
    let mut rb = genesis(&[&r], 1);
    rb.approvers
        .identities
        .extend((0..254u8).map(|i| Hash32::of(&[i])));
    assert_eq!(rb.approvers.identities.len(), 255);
    for threshold in [1, 255] {
        rb.approvers.threshold = threshold;
        assert_eq!(validate_shape(&rb, &hosts()), Ok(()), "{threshold} of 255");
    }
    rb.approvers.threshold = 1;
    rb.approvers.identities.push(Hash32::of(&[254]));
    let too_many = RuleBookError::InvalidRuleBook("at most 255 approvers".into());
    assert_eq!(validate_shape(&rb, &hosts()), Err(too_many.clone()));
    assert_eq!(
        w.submit(&w.boot(), &file(rb.clone(), vec![approve(&w, &c, &r, &rb)])),
        Err(too_many)
    );
    let rb = genesis(&[&r], 1);
    let one = approve(&w, &c, &r, &rb);
    assert_eq!(
        approval_identities(&file(rb.clone(), vec![one.clone(); 255])),
        Ok(vec![r.identity.clone()])
    );
    let too_many = RuleBookError::InvalidRuleBook("at most 255 approvals".into());
    let oversized = file(rb, vec![one; 256]);
    assert_eq!(approval_identities(&oversized), Err(too_many.clone()));
    assert_eq!(w.submit(&w.boot(), &oversized), Err(too_many));
}

#[test]
fn spec_rulebook_kms_unavailable_or_bad_key_policy() {
    // Rule books are encrypted; the key is checked (tag + policy) before use
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    w.kms.down.store(true, Ordering::SeqCst);
    let v2 = successor(&v1);
    assert!(matches!(
        w.submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)])),
        Err(RuleBookError::KmsUnavailable(_))
    ));
    w.kms.down.store(false, Ordering::SeqCst);
    // A key that fails its template check is never used, and that is an AWS settings
    // fault: refused and retried, never a tenant stop.
    w.kms.key_check_fails.store(true, Ordering::SeqCst);
    assert!(
        matches!(
            w.refresh(&w.boot(), &t),
            Err(RuleBookError::KmsUnavailable(_))
        ),
        "never used"
    );
    assert!(
        !w.ledger.bodies().iter().any(|b| matches!(
            b,
            RecordBody::TenantStopped { .. } | RecordBody::ChainStopped { .. }
        )),
        "no stop is recorded"
    );
    w.kms.key_check_fails.store(false, Ordering::SeqCst);
    assert_eq!(
        w.refresh(&w.boot(), &t).unwrap().version,
        1,
        "the next refresh works"
    );
}

// ================================================================ before every order (freshness check)

#[test]
fn spec_box_check3_finds_newer_version_written_elsewhere() {
    // Freshness check before every order: withholding a newer version is impossible
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let a = w.boot();
    assert_eq!(w.refresh(&a, &t).unwrap().version, 1);
    let v2 = successor(&v1);
    w.submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    assert_eq!(w.refresh(&a, &t).unwrap(), v2);
}

#[test]
fn spec_box_check3_s3_unreachable_refuses_without_stopping() {
    // Freshness check before every order: S3 unreachable means stop the order, not the tenant
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 1);
    let b = w.boot();
    w.refresh(&b, &t).unwrap();
    w.store.down.store(true, Ordering::SeqCst);
    let e = w.refresh(&b, &t).unwrap_err();
    assert_eq!(e.refusal(), pb_formats::order::RefusalReason::S3Unavailable);
    w.store.down.store(false, Ordering::SeqCst);
    assert!(w.refresh(&b, &t).is_ok());
    assert!(w.stops().is_empty());
}

#[test]
fn spec_box_check3_delete_marker_on_next_version_stops_tenant() {
    // A delete marker hiding N+1 is seen by the version listing
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let a = w.boot();
    w.refresh(&a, &t).unwrap();
    let v2 = successor(&v1);
    w.submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    w.store.delete(&rulebook_key(&t, 2));
    assert_eq!(stop_of(w.refresh(&a, &t).unwrap_err()), StopReason::Deleted);
}

// ================================================================ stops (rule books)

#[test]
fn spec_rulebook_gap_duplicate_deleted_replaced_stop_tenant() {
    for (case, want) in [
        ("gap", StopReason::Gap),
        ("dup", StopReason::Duplicate),
        ("del", StopReason::Deleted),
        ("swap", StopReason::Replaced),
    ] {
        let w = World::new();
        let (t, _, _, _) = tenant_with(&w, 3);
        let b = w.boot();
        w.refresh(&b, &t).unwrap();
        let k3 = rulebook_key(&t, 3);
        let bytes = w.store.read(&k3).unwrap();
        match case {
            "gap" => w.store.purge(&k3),
            "dup" => w.store.force_put(&k3, &bytes),
            "del" => w.store.delete(&k3),
            _ => w.store.swap(&k3, &bytes),
        }
        assert_eq!(stop_of(w.refresh(&b, &t).unwrap_err()), want, "{case}");
        assert!(
            matches!(w.stops().last(), Some(RecordBody::TenantStopped { reason, version: 3, .. }) if *reason == want),
            "{case}: stop recorded"
        );
    }
}

#[test]
fn spec_rulebook_forged_next_version_stops_tenant() {
    // A tenant whose rule book shows a bad signature is stopped
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let b = w.boot();
    w.refresh(&b, &t).unwrap();
    let v2 = successor(&v1);
    let mut a = approve(&w, &c, &r, &v2);
    a.assertion.signature = B64u::encode(b"forged");
    plant(&w, &t, v2, vec![a]);
    assert_eq!(
        stop_at(w.refresh(&b, &t).unwrap_err()),
        (StopReason::BadApproval, 2)
    );
}

#[test]
fn spec_rulebook_tampered_or_relabelled_objects_stop_tenant() {
    // A tampered or relabelled rule book stops the tenant: the encryption context binds each object to its name
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    let mut obj: pb_formats::envelope::EncryptedObject =
        serde_json::from_slice(&w.store.read(&rulebook_key(&t, 2)).unwrap()).unwrap();
    let mut ct = obj.ciphertext.decode().unwrap();
    ct[0] ^= 1;
    obj.ciphertext = B64u::encode(&ct);
    w.store.tamper(&rulebook_key(&t, 2), &canonical(&obj));
    assert_eq!(
        stop_of(w.refresh(&w.boot(), &t).unwrap_err()),
        StopReason::Unreadable
    );

    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    let mut obj: pb_formats::envelope::EncryptedObject =
        serde_json::from_slice(&w.store.read(&rulebook_key(&t, 1)).unwrap()).unwrap();
    obj.context.seq = 3;
    w.store.force_put(&rulebook_key(&t, 3), &canonical(&obj));
    assert_eq!(
        stop_of(w.refresh(&w.boot(), &t).unwrap_err()),
        StopReason::Unreadable
    );
}

#[test]
fn spec_rulebook_stop_persists_across_restart_until_on_switch() {
    // A recorded stop holds after restart; only a later on_switch for the tenant clears it
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    let k2 = rulebook_key(&t, 2);
    let bytes = w.store.read(&k2).unwrap();
    w.store.force_put(&k2, &bytes);
    assert_eq!(
        stop_of(w.refresh(&w.boot(), &t).unwrap_err()),
        StopReason::Duplicate
    );
    // Repair the bucket below the API (as an operator would after investigating).
    w.store.purge(&k2);
    w.store.force_put(&k2, &bytes);
    assert_eq!(
        stop_of(w.refresh(&w.boot(), &t).unwrap_err()),
        StopReason::Duplicate,
        "recorded stop holds after a restart"
    );
    w.switches.switch_on(SwitchScope::Tenant {
        tenant: Hash32::of(b"someone else"),
    });
    assert!(
        w.refresh(&w.boot(), &t).is_err(),
        "an on_switch for another scope does not clear it"
    );
    w.switches
        .switch_on(SwitchScope::Tenant { tenant: t.clone() });
    assert_eq!(w.refresh(&w.boot(), &t).unwrap().version, 2);
}

#[test]
fn spec_rulebook_stop_refuses_even_if_stop_record_write_fails() {
    // If the stop record's write fails, the box keeps refusing and retries the write.
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    let b = w.boot();
    w.refresh(&b, &t).unwrap();
    w.store.delete(&rulebook_key(&t, 2));
    w.ledger.down.store(true, Ordering::SeqCst);
    assert_eq!(stop_of(w.refresh(&b, &t).unwrap_err()), StopReason::Deleted);
    assert!(w.stops().is_empty());
    assert!(w.refresh(&b, &t).is_err());
    w.ledger.down.store(false, Ordering::SeqCst);
    assert!(w.refresh(&b, &t).is_err());
    assert_eq!(w.stops().len(), 1, "written on retry");
}

// ================================================================ rollback

#[test]
fn spec_rulebook_rollback_hidden_newest_version_stops_tenant_after_restart() {
    // S3 head behind the box's own EnforcingVersion → Rollback
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 3);
    w.store.purge(&rulebook_key(&t, 3));
    assert_eq!(
        stop_of(w.refresh(&w.boot(), &t).unwrap_err()),
        StopReason::Rollback
    );
}

#[test]
fn spec_rulebook_rollback_swapped_head_with_other_valid_version_stops_tenant() {
    // The head's hash must equal what the box enforced
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    w.submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    w.store.purge(&rulebook_key(&t, 2));
    let mut other = successor(&v1);
    other.defaults.max_leverage = Some(Decimal("50".into()));
    let a = approve(&w, &c, &r, &other);
    plant(&w, &t, other, vec![a]);
    assert_eq!(
        stop_of(w.refresh(&w.boot(), &t).unwrap_err()),
        StopReason::Rollback
    );
}

#[test]
fn spec_rulebook_s3_ahead_of_ledger_is_adopted_and_backfilled() {
    // S3 written, ledger down → not "accepted"; next start adopts and writes the head
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    w.ledger.refuse_heads.store(true, Ordering::SeqCst);
    assert!(matches!(
        w.submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)])),
        Err(RuleBookError::LedgerUnavailable(_))
    ));
    assert!(w.store.read(&rulebook_key(&t, 2)).is_some(), "S3 first");
    w.ledger.refuse_heads.store(false, Ordering::SeqCst);
    assert_eq!(w.refresh(&w.boot(), &t).unwrap(), v2);
    assert!(w
        .ledger
        .bodies()
        .iter()
        .any(|b| matches!(b, RecordBody::EnforcingVersion { version: 2, .. })));
}

#[test]
fn spec_rulebook_pending_approval_records_are_retried() {
    // Must-keep ledger records are retried until they land.
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let b = w.boot();
    let v2 = successor(&v1);
    w.ledger.refuse_heads.store(true, Ordering::SeqCst);
    assert!(w
        .submit(&b, &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .is_err());
    w.ledger.refuse_heads.store(false, Ordering::SeqCst);
    assert_eq!(w.refresh(&b, &t).unwrap(), v2);
    let b2 = w.ledger.bodies();
    assert!(b2.iter().any(|x| matches!(x, RecordBody::StatementAccepted { head: Some(h), .. } if h.chain == "rulebook" && h.seq == 2)));
    assert!(b2
        .iter()
        .any(|x| matches!(x, RecordBody::EnforcingVersion { version: 2, .. })));
}

#[test]
fn spec_rulebook_ambiguous_put_settled_by_reread() {
    // No reply → re-read; identical bytes = written
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let b = w.boot();
    let v2 = successor(&v1);
    w.store.fail_next_put(true);
    assert_eq!(
        w.submit(&b, &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
            .unwrap()
            .version,
        2
    );
    let v3 = successor(&v2);
    w.store.fail_next_put(false);
    assert!(matches!(
        w.submit(&b, &file(v3.clone(), vec![approve(&w, &c, &r, &v3)])),
        Err(RuleBookError::S3Unavailable(_))
    ));
    assert_eq!(w.refresh(&b, &t).unwrap().version, 2);
}

// ================================================================ approval time from S3

#[test]
fn spec_rulebook_client_clock_skew_does_not_stop_tenant_after_restart() {
    // Fixes the test-review bug: the approval is checked at the object's S3 time, not issued_at
    let w = World::new();
    let (c, r) = w.person(1);
    let rb = genesis(&[&r], 1);
    let a = approve_at(&c, &r, &rb, w.now() - 4 * 60_000);
    w.submit(&w.boot(), &file(rb.clone(), vec![a])).unwrap();
    assert_eq!(
        w.refresh(&w.boot(), &rb.hash().unwrap()).unwrap().version,
        1
    );
}

#[test]
fn spec_rulebook_removed_passkey_cannot_backdate_an_approval() {
    // A passkey removed before the object's S3 time cannot approve
    let w = World::new();
    let (c1, r1) = w.person(1);
    let rb = genesis(&[&r1], 1);
    let t = rb.hash().unwrap();
    w.submit(
        &w.boot(),
        &file(rb.clone(), vec![approve(&w, &c1, &r1, &rb)]),
    )
    .unwrap();
    // The identity adds passkey 2, then removes passkey 1 (compromised).
    let c2 = passkey(2);
    let rec2 = add_passkey(&w, &c1, &r1, &c2);
    remove_passkey(&w, &c2, &rec2, &c1);
    // A rogue box plants v2 approved by the removed passkey 1, back-dated to before the removal.
    let v2 = successor(&rb);
    let a = approve_at(&c1, &r1, &v2, NOW);
    plant(&w, &t, v2, vec![a]);
    assert_eq!(
        stop_of(w.refresh(&w.boot(), &t).unwrap_err()),
        StopReason::BadApproval
    );
}

// ================================================================ identity chains

fn next_record(
    prev: &IdentityRecord,
    credentials: Vec<Credential>,
    cause: Hash32,
    at: i64,
) -> IdentityRecord {
    let mut r = prev.clone();
    r.seq += 1;
    r.prev_hash = Some(canonical_hash(prev).unwrap());
    r.credentials = credentials;
    r.cause = cause;
    r.at = at;
    r
}

fn add_passkey_file(
    w: &World,
    signer: &Credential,
    prev: &IdentityRecord,
    new: &Credential,
    co_sign: bool,
) -> IdentityRecordFile {
    let st = statement(
        prev,
        w.now(),
        StatementBody::AddPasskey {
            credential_id: new.credential_id.clone(),
            cose_public_key: new.cose_public_key.clone(),
        },
    );
    let co = co_sign.then(|| fake_assertion(new, &st.challenge().unwrap()));
    let signed = fake_sign(signer, st);
    let mut creds = prev.credentials.clone();
    creds.push(new.clone());
    IdentityRecordFile {
        box_signature: None,
        record: next_record(prev, creds, signed.statement.hash().unwrap(), w.now()),
        proof: IdentityProof::Statement {
            signed,
            co_signature: co,
        },
    }
}

fn append(w: &World, f: &IdentityRecordFile) -> Result<(), RuleBookError> {
    let acc = accepted_for(
        f.record.cause.clone(),
        f.record.identity.clone(),
        "identity",
        head_of(f),
    );
    block_on(w.boot().env().append_identity(&fw(f, acc), tn(NOW)))
}

fn add_passkey(
    w: &World,
    signer: &Credential,
    prev: &IdentityRecord,
    new: &Credential,
) -> IdentityRecord {
    let f = add_passkey_file(w, signer, prev, new, true);
    append(w, &f).unwrap();
    f.record
}

fn remove_passkey(
    w: &World,
    signer: &Credential,
    prev: &IdentityRecord,
    gone: &Credential,
) -> IdentityRecord {
    let st = statement(
        prev,
        w.now(),
        StatementBody::RemovePasskey {
            credential_id: gone.credential_id.clone(),
        },
    );
    let signed = fake_sign(signer, st);
    let creds = prev
        .credentials
        .iter()
        .filter(|c| c.credential_id != gone.credential_id)
        .cloned()
        .collect();
    let f = IdentityRecordFile {
        box_signature: None,
        record: next_record(prev, creds, signed.statement.hash().unwrap(), w.now()),
        proof: IdentityProof::Statement {
            signed,
            co_signature: None,
        },
    };
    append(w, &f).unwrap();
    f.record
}

#[test]
fn spec_identity_first_registration_only_once_and_needs_possession() {
    // One first registration per identity.
    let w = World::new();
    let c = passkey(1);
    let f = first_identity(&c, HOST, "code", w.now());
    let acc = accepted_for(
        f.record.cause.clone(),
        f.record.identity.clone(),
        "registration",
        head_of(&f),
    );
    let b = w.boot();
    block_on(b.env().create_identity(&fw(&f, acc.clone()), tn(NOW))).unwrap();
    assert_eq!(
        block_on(b.env().create_identity(&fw(&f, acc), tn(NOW))),
        Err(RuleBookError::RecordExists(f.record.identity.clone()))
    );
    let mut g = first_identity(&passkey(2), HOST, "code", w.now());
    if let IdentityProof::Registration { registration } = &mut g.proof {
        registration.possession = None;
    }
    let acc = accepted_for(
        g.record.cause.clone(),
        g.record.identity.clone(),
        "registration",
        head_of(&g),
    );
    assert!(matches!(
        block_on(w.boot().env().create_identity(&fw(&g, acc), tn(NOW))),
        Err(RuleBookError::InvalidRecord(_))
    ));
}

#[test]
fn spec_identity_add_passkey_needs_co_signature() {
    // Adding a passkey needs a co-signature from the identity's existing passkey.
    let w = World::new();
    let (c1, r1) = w.person(1);
    let f = add_passkey_file(&w, &c1, &r1, &passkey(2), false);
    assert!(matches!(
        append(&w, &f),
        Err(RuleBookError::InvalidRecord(_))
    ));
    add_passkey(&w, &c1, &r1, &passkey(2));
}

#[test]
fn spec_identity_forged_append_in_s3_stops_identity_and_its_tenants() {
    // Security review BLOCKER: an attacker with S3 write adds their own passkey to an approver
    let w = World::new();
    let (t, v1, _, r1) = tenant_with(&w, 1);
    let attacker = passkey(66);
    // The best proof the attacker can make: a statement signed by their own, unlisted passkey.
    let st = statement(
        &r1,
        w.now(),
        StatementBody::AddPasskey {
            credential_id: attacker.credential_id.clone(),
            cose_public_key: attacker.cose_public_key.clone(),
        },
    );
    let co = fake_assertion(&attacker, &st.challenge().unwrap());
    let signed = fake_sign(&attacker, st);
    let rec2 = next_record(
        &r1,
        vec![r1.credentials[0].clone(), attacker.clone()],
        signed.statement.hash().unwrap(),
        w.now(),
    );
    let forged = IdentityRecordFile {
        box_signature: None,
        record: rec2.clone(),
        proof: IdentityProof::Statement {
            signed,
            co_signature: Some(co),
        },
    };
    w.store
        .force_put(&identity_key(&r1.identity, 2), &canonical(&forged));
    // The attacker approves v2 with their passkey through the normal submit path.
    let v2 = successor(&v1);
    let a = approve(&w, &attacker, &rec2, &v2);
    let e = w.submit(&w.boot(), &file(v2, vec![a])).unwrap_err();
    assert!(
        matches!(
            e,
            RuleBookError::RecordChainBroken { .. } | RuleBookError::TenantStopped { .. }
        ),
        "{e:?}"
    );
    assert!(w.stops().iter().any(|b| matches!(b, RecordBody::ChainStopped { head, reason: StopReason::InvalidProof, .. } if head.chain == "identity")));
    // And the tenant it approves for stops at the next load.
    assert_eq!(
        stop_of(w.refresh(&w.boot(), &t).unwrap_err()),
        StopReason::BadApproval
    );
}

#[test]
fn spec_identity_replayed_proof_is_refused() {
    // keys-passkeys finding: add P (S1), remove P (S2), forged re-add replaying S1
    let w = World::new();
    let (c1, r1) = w.person(1);
    let p = passkey(2);
    let f2 = add_passkey_file(&w, &c1, &r1, &p, true);
    append(&w, &f2).unwrap();
    let r3 = remove_passkey(&w, &c1, &f2.record, &p);
    let mut replay = f2.clone();
    replay.record = next_record(
        &r3,
        f2.record.credentials.clone(),
        f2.record.cause.clone(),
        w.now(),
    );
    w.store
        .force_put(&identity_key(&r1.identity, 4), &canonical(&replay));
    assert_eq!(
        stop_of(block_on(w.boot().env().identity_chain(&r1.identity)).unwrap_err()),
        StopReason::InvalidProof
    );
}

#[test]
fn spec_identity_rollback_and_delete_marker_stop_identity() {
    // The rollback and delete-marker checks apply to identity chains too.
    let w = World::new();
    let (c1, r1) = w.person(1);
    add_passkey(&w, &c1, &r1, &passkey(2));
    w.store.purge(&identity_key(&r1.identity, 2));
    assert_eq!(
        stop_of(block_on(w.boot().env().identity_chain(&r1.identity)).unwrap_err()),
        StopReason::Rollback
    );
    let w = World::new();
    let (_, r1) = w.person(1);
    w.store.delete(&identity_key(&r1.identity, 1));
    assert_eq!(
        stop_of(block_on(w.boot().env().identity_chain(&r1.identity)).unwrap_err()),
        StopReason::Deleted
    );
}

#[test]
fn spec_identity_recovery_with_code() {
    // Recovering an identity with its recovery code; the recovery sets a new code.
    let w = World::new();
    let (_, r1) = w.person(1);
    let newc = passkey(9);
    let reg = fake_registration(
        &newc,
        HOST,
        recovery_code_hash("new-code"),
        Some(r1.identity.clone()),
    );
    let req = RecoveryRequest {
        v: 1,
        identity: r1.identity.clone(),
        recovery_code: RecoveryCode("CODE-1".into()),
        new_registration: reg.clone(),
    };
    let mut spent = req.clone();
    spent.recovery_code = RecoveryCode(String::new());
    let mut rec = next_record(
        &r1,
        vec![newc.clone()],
        canonical_hash(&spent).unwrap(),
        w.now(),
    );
    rec.recovery_code_hash = reg.recovery_code_hash.clone();
    let f = IdentityRecordFile {
        box_signature: None,
        record: rec,
        proof: IdentityProof::Recovery {
            request: req.clone(),
        },
    };
    let mut wrong = req;
    wrong.recovery_code = RecoveryCode("nope".into());
    let mut g = f.clone();
    g.proof = IdentityProof::Recovery { request: wrong };
    assert!(append(&w, &g).is_err(), "wrong code");
    append(&w, &f).unwrap();
}

// Covers a recovery whose identity file lands in S3 while the ledger step fails. The stored file
// carries the old code in its proof, so that code must be dead from then on: the chain read from S3 is current (the
// missing head record is backfilled, never ignored), its record holds the NEW code hash, and a second recovery with
// the OLD code is refused, both while the ledger is still down and after it is back.
#[test]
fn spec_recovery_written_to_s3_with_ledger_down_kills_the_old_code() {
    let w = World::new();
    let (_, r1) = w.person(1);
    let recovery = |code: &str, newc: &Credential, prev: &IdentityRecord, new_code: &str| {
        let reg = fake_registration(
            newc,
            HOST,
            recovery_code_hash(new_code),
            Some(prev.identity.clone()),
        );
        let req = RecoveryRequest {
            v: 1,
            identity: prev.identity.clone(),
            recovery_code: RecoveryCode(code.into()),
            new_registration: reg.clone(),
        };
        let mut spent = req.clone();
        spent.recovery_code = RecoveryCode(String::new());
        let mut rec = next_record(
            prev,
            vec![newc.clone()],
            canonical_hash(&spent).unwrap(),
            w.now(),
        );
        rec.recovery_code_hash = reg.recovery_code_hash.clone();
        IdentityRecordFile {
            box_signature: None,
            record: rec,
            proof: IdentityProof::Recovery { request: req },
        }
    };
    // The right old code; S3 put lands, the ledger refuses the head record.
    let f = recovery("CODE-1", &passkey(9), &r1, "new-code");
    w.ledger.refuse_heads.store(true, Ordering::SeqCst);
    assert!(matches!(
        append(&w, &f),
        Err(RuleBookError::WrittenHeadPending(_))
    ));
    // (b) The reader adopts the S3 file as current even with the ledger still down: the stored record is the head and
    // holds the new code hash, not the old one.
    let chain = block_on(w.boot().env().identity_chain(&r1.identity)).unwrap();
    assert_eq!(chain.len(), 2, "the S3 file is the chain's head");
    let head = &chain.last().unwrap().record;
    assert_eq!(head.recovery_code_hash, recovery_code_hash("new-code"));
    assert_ne!(head.recovery_code_hash, recovery_code_hash("CODE-1"));
    // (a) The OLD code is refused against the new head, ledger still down and after it is back, and refused as a
    // wrong code (the same refusal as a code that never existed), not merely as a write that collided.
    for ledger_down in [true, false] {
        w.ledger.refuse_heads.store(ledger_down, Ordering::SeqCst);
        let wrong =
            append(&w, &recovery("never-a-code", &passkey(12), head, "x-code")).unwrap_err();
        let old = append(&w, &recovery("CODE-1", &passkey(10), head, "another-code"));
        let old = old.expect_err("old code accepted");
        assert_eq!(
            std::mem::discriminant(&old),
            std::mem::discriminant(&wrong),
            "old code (ledger down: {ledger_down}) refused as {old:?}, not as a wrong code ({wrong:?})"
        );
        assert!(
            !matches!(
                old,
                RuleBookError::VersionTaken { .. } | RuleBookError::RecordExists(_)
            ),
            "{old:?}"
        );
    }
    // The head record was backfilled once the ledger was back, and the new code still works.
    assert!(w.ledger.bodies().iter().any(|b| matches!(b, RecordBody::StatementAccepted { head: Some(h), .. } if h.chain == "identity" && h.seq == 2)));
    let ok = recovery("new-code", &passkey(11), head, "third-code");
    append(&w, &ok).unwrap();
}

#[test]
fn spec_identity_ledger_down_after_write_then_backfilled() {
    // Writing S3 first and backfilling the ledger head later apply to identity chains too.
    let w = World::new();
    let (c1, r1) = w.person(1);
    let f = add_passkey_file(&w, &c1, &r1, &passkey(2), true);
    w.ledger.refuse_heads.store(true, Ordering::SeqCst);
    assert!(matches!(
        append(&w, &f),
        Err(RuleBookError::WrittenHeadPending(_))
    ));
    w.ledger.refuse_heads.store(false, Ordering::SeqCst);
    assert_eq!(
        block_on(w.boot().env().identity_chain(&r1.identity))
            .unwrap()
            .len(),
        2
    );
    assert!(w.ledger.bodies().iter().any(|b| matches!(b, RecordBody::StatementAccepted { head: Some(h), .. } if h.chain == "identity" && h.seq == 2)));
}

#[test]
fn spec_records_head_record_must_name_the_write() {
    // The ledger record must name exactly this chain and seq
    let w = World::new();
    let c = passkey(1);
    let f = first_identity(&c, HOST, "code", w.now());
    let wrong = accepted_for(
        f.record.cause.clone(),
        f.record.identity.clone(),
        "registration",
        RecordHead {
            chain: "identity".into(),
            id: f.record.identity.clone(),
            seq: 2,
        },
    );
    assert!(matches!(
        block_on(w.boot().env().create_identity(&fw(&f, wrong), tn(NOW))),
        Err(RuleBookError::InvalidRecord(_))
    ));
}

// ================================================================ key chains

const ARN: &str = "arn:aws:kms:eu-central-1:000000000000:key/k1";

fn key_stmt(
    w: &World,
    owner: &IdentityRecord,
    cred: &Credential,
    body: StatementBody,
) -> SignedStatement {
    fake_sign(cred, statement(owner, w.now(), body))
}

fn key_file(prev: Option<&KeyRecord>, base: KeyRecord, signed: SignedStatement) -> KeyRecordFile {
    let mut r = base;
    if let Some(p) = prev {
        r.seq = p.seq + 1;
        r.prev_hash = Some(canonical_hash(p).unwrap());
    }
    r.cause = signed.statement.hash().unwrap();
    KeyRecordFile {
        box_signature: None,
        record: r,
        proof: KeyProof::Statement { signed },
    }
}

fn key_put(w: &World, f: &KeyRecordFile) -> Result<(), RuleBookError> {
    let acc = accepted_for(
        f.record.cause.clone(),
        f.record.owner.clone(),
        "key",
        head_of(f),
    );
    let b = w.boot();
    if f.record.seq == 1 {
        block_on(b.env().create_key(f, acc, tn(w.now())))
    } else {
        // keys-intake's apply path claims the statement before any KMS work.
        let claimed = match &f.proof {
            KeyProof::Statement { signed } => match w.verifier.claim(signed) {
                Some(c) => Some(c),
                None => return Err(RuleBookError::Statement(StatementRefusal::NonceReused)),
            },
            _ => None,
        };
        block_on(b.env().append_key(f, acc, claimed, tn(w.now())))
    }
}

fn new_key(owner: &IdentityRecord, at: i64) -> KeyRecord {
    KeyRecord {
        host_tenant: None,
        exchange_host: None,
        canary_role: None,
        passphrase: None,
        v: 1,
        key_ref: Hash32::of(ARN.as_bytes()),
        seq: 1,
        prev_hash: None,
        owner: owner.identity.clone(),
        exchange: Exchange::Bybit,
        exchange_key_id: Some("pub-1".into()),
        kms_key_arn: ARN.into(),
        key_spec: KeySpec::Rsa2048,
        intake: KeyIntake::BringYourOwn,
        tenant: None,
        status: KeyStatus::PendingVerification,
        verification: None,
        cause: Hash32::of(b"x"),
        at,
        public_key: None,
    }
}

fn connect_body() -> StatementBody {
    StatementBody::ConnectKey {
        canary_role: None,
        tenant: None,
        exchange_host: None,
        exchange: Exchange::Bybit,
        intake: KeyIntake::BringYourOwn,
        key_spec: KeySpec::Rsa2048,
        exchange_key_id: Some("pub-1".into()),
        label: None,
    }
}

#[test]
fn spec_keys_chain_connect_attach_detach_and_replay() {
    // Key chains: a replayed attach statement is refused
    let w = World::new();
    // A real fund whose approver, person 1, owns the key: an attach needs one.
    let (fund, _, c, r) = tenant_with(&w, 1);
    let f1 = key_file(
        None,
        new_key(&r, w.now()),
        key_stmt(&w, &r, &c, connect_body()),
    );
    key_put(&w, &f1).unwrap();
    let t = fund.clone();
    let attach = key_stmt(
        &w,
        &r,
        &c,
        StatementBody::AttachToTenant {
            key_ref: f1.record.key_ref.clone(),
            tenant: t.clone(),
        },
    );
    let mut base = f1.record.clone();
    base.tenant = Some(t.clone());
    let f2 = key_file(Some(&f1.record), base, attach.clone());
    key_put(&w, &f2).unwrap();
    let detach = key_stmt(
        &w,
        &r,
        &c,
        StatementBody::DetachFromTenant {
            key_ref: f1.record.key_ref.clone(),
            tenant: t.clone(),
        },
    );
    let mut base = f2.record.clone();
    base.tenant = None;
    let f3 = key_file(Some(&f2.record), base, detach);
    key_put(&w, &f3).unwrap();
    // Replay the first attach.
    let mut base = f3.record.clone();
    base.tenant = Some(t);
    let replay = key_file(Some(&f3.record), base, attach);
    assert!(matches!(
        key_put(&w, &replay),
        Err(RuleBookError::Statement(StatementRefusal::NonceReused))
    ));
    w.store.force_put(
        &format!("keys/{}/000000000004.json", f1.record.key_ref.0),
        &canonical(&replay),
    );
    assert_eq!(
        stop_of(
            block_on(
                w.boot()
                    .env()
                    .key_chain(&f1.record.key_ref, &f1.record.owner)
            )
            .unwrap_err()
        ),
        StopReason::InvalidProof
    );
}

#[test]
fn spec_keys_chain_statement_must_be_by_the_owner() {
    // Key statements are signed by the identity that owns the key
    let w = World::new();
    let (_, r) = w.person(1);
    let (c2, r2) = w.person(2);
    let f = key_file(
        None,
        new_key(&r, w.now()),
        key_stmt(&w, &r2, &c2, connect_body()),
    );
    assert!(matches!(key_put(&w, &f), Err(RuleBookError::Statement(_))));
}

// ================================================================ API and runtime shape

#[test]
fn spec_api_outcomes_for_rulebook_errors() {
    // Each rule-book error maps to its API outcome and error code.
    use pb_formats::api::ApiErrorCode;
    assert_eq!(
        RuleBookError::ThresholdNotMet { need: 1, got: 0 }.to_api(),
        Ok(StatementRefusal::ApprovalThresholdNotMet)
    );
    assert_eq!(
        RuleBookError::KeysHostNotServed("x".into()).to_api(),
        Ok(StatementRefusal::KeysHostMismatch)
    );
    assert_eq!(
        RuleBookError::PrevHashMismatch.to_api(),
        Ok(StatementRefusal::RuleBookPrevHashMismatch)
    );
    assert_eq!(
        RuleBookError::NotApprover(Hash32::of(b"x")).to_api(),
        Ok(StatementRefusal::ApproverNotAuthorized)
    );
    assert_eq!(
        RuleBookError::Statement(StatementRefusal::NonceReused).to_api(),
        Ok(StatementRefusal::NonceReused)
    );
    assert_eq!(
        RuleBookError::UnknownFormatVersion(2)
            .to_api()
            .unwrap_err()
            .code,
        ApiErrorCode::UnsupportedVersion
    );
    assert_eq!(
        RuleBookError::S3Unavailable("x".into())
            .to_api()
            .unwrap_err()
            .code,
        ApiErrorCode::S3Unavailable
    );
    assert_eq!(
        RuleBookError::LedgerUnavailable("x".into())
            .to_api()
            .unwrap_err()
            .code,
        ApiErrorCode::LedgerUnavailable
    );
}

#[test]
fn box_main_can_spawn_the_futures() {
    // box-transport convention: every entry point's future is Send
    fn send<T: Send>(_: &T) {}
    let w = World::new();
    let b = w.boot();
    let t = Hash32::of(b"t");
    let f = file(genesis(&[], 1), vec![]);
    send(&b.refresh(&t, tn(0)));
    send(&b.submit(&f, tn(0)));
    send(&b.env().identity_chain(&t));
    send(&b.env().key_chain(&t, &t));
}

// ================================================================ ported from the synchronous suite (a3e49ba)
// Same names and rule tags. Dropped (rule gone): the two clock-skew reproductions (fixed, see
// spec_rulebook_client_clock_skew_does_not_stop_tenant_after_restart) and their sibling
// spec_rulebook_passkey_removed_after_skewed_approval_survives_restart; StatementAccepted-before-S3
// and replay-after-failed-write (inverted: S3 is now written first); stale resubmission; issued_at-based
// back-dating; identity credential/derivation rules (keys-passkeys, behind the verifier).

const HOST2: &str = "keys.example.com";

#[test]
fn spec_rulebook_chain_successor_is_accepted() {
    // Rule books are chained: the successor is accepted (same box, no restart)
    let w = World::new();
    let (c, r) = w.person(1);
    let b = w.boot();
    let mut rb = genesis(&[&r], 1);
    let t = tenant_of(&rb).unwrap();
    w.submit(&b, &file(rb.clone(), vec![approve(&w, &c, &r, &rb)]))
        .unwrap();
    for _ in 0..2 {
        rb = successor(&rb);
        let acc = w
            .submit(&b, &file(rb.clone(), vec![approve(&w, &c, &r, &rb)]))
            .unwrap();
        assert_eq!((acc.tenant.clone(), acc.version), (t.clone(), rb.version));
    }
    assert_eq!(rb.version, 3);
    assert_eq!(w.refresh(&b, &t).unwrap(), rb);
}

#[test]
fn spec_rulebook_stored_encrypted_with_tenant_key_and_kms_calls_recorded() {
    // Rule books are stored encrypted with the tenant key; every KMS call is recorded with AWS's request id
    let w = World::new();
    let (t, rb, _, _) = tenant_with(&w, 1);
    let stored = w.store.read(&rulebook_key(&t, 1)).unwrap();
    let plain = canonical(&file(rb, vec![]));
    assert!(
        !stored
            .windows(20)
            .any(|x| plain.windows(20).any(|y| x == y)),
        "plaintext must not be stored"
    );
    assert_eq!(envelope(&w, &t, 1).kms_key_arn, w.kms.alias(&t).unwrap());
    assert!(w.ledger.bodies().iter().any(|b| matches!(b, RecordBody::KmsCall { op: KmsOp::GenerateDataKey, aws_request_id, .. } if !aws_request_id.is_empty())));
}

#[test]
fn spec_rulebook_two_of_two_threshold_needs_distinct_approvers() {
    // At least `threshold` distinct approvals
    let w = World::new();
    let (c1, r1) = w.person(1);
    let (c2, r2) = w.person(2);
    let rb = genesis(&[&r1, &r2], 2);
    let b = w.boot();
    assert_eq!(
        w.submit(&b, &file(rb.clone(), vec![approve(&w, &c1, &r1, &rb)])),
        Err(RuleBookError::ThresholdNotMet { need: 2, got: 1 })
    );
    let twice = w.submit(
        &b,
        &file(
            rb.clone(),
            vec![approve(&w, &c1, &r1, &rb), approve(&w, &c1, &r1, &rb)],
        ),
    );
    assert_eq!(
        twice,
        Err(RuleBookError::ApprovalMismatch(
            "two approvals by one identity".into()
        ))
    );
    w.submit(
        &b,
        &file(
            rb.clone(),
            vec![approve(&w, &c1, &r1, &rb), approve(&w, &c2, &r2, &rb)],
        ),
    )
    .unwrap();
}

#[test]
fn spec_rulebook_refuses_bad_signature() {
    // A rule book must be signed by the tenant; a refused statement leaves no record
    let w = World::new();
    let (c, r) = w.person(1);
    let rb = genesis(&[&r], 1);
    let mut a = approve(&w, &c, &r, &rb);
    a.assertion.signature = B64u::encode(&[0u8; 32]);
    let before = w.ledger.bodies().len();
    assert_eq!(
        w.submit(&w.boot(), &file(rb, vec![a])),
        Err(RuleBookError::Statement(StatementRefusal::BadSignature))
    );
    assert!(!w.store.keys().iter().any(|k| k.starts_with("rulebooks/")));
    assert_eq!(
        w.ledger.bodies().len(),
        before,
        "nothing recorded for a refused statement"
    );
}

#[test]
fn spec_rulebook_refuses_replayed_statement() {
    // An accepted approval replayed (a) in its now-stale file and (b) attached
    // to a later version are both refused
    let w = World::new();
    let (_, v1, c, r) = tenant_with(&w, 1);
    let b = w.boot();
    let v2 = successor(&v1);
    let a = approve(&w, &c, &r, &v2);
    w.submit(&b, &file(v2.clone(), vec![a.clone()])).unwrap();
    let v3 = successor(&v2);
    w.submit(&b, &file(v3.clone(), vec![approve(&w, &c, &r, &v3)]))
        .unwrap();
    assert_eq!(
        w.submit(&b, &file(v2, vec![a.clone()])),
        Err(RuleBookError::WrongVersion {
            expected: 4,
            got: 2
        })
    );
    let v4 = successor(&v3);
    assert_eq!(
        w.submit(&b, &file(v4, vec![a])),
        Err(RuleBookError::ApprovalMismatch(
            "tenant, version or rulebook_hash differ".into()
        ))
    );
}

#[test]
fn spec_rulebook_refuses_stale_statement_time() {
    // The statement's `issued_at` must be within ±5 minutes of box time at submission.
    let w = World::new();
    let (c, r) = w.person(1);
    let rb = genesis(&[&r], 1);
    let a = approve(&w, &c, &r, &rb);
    assert_eq!(
        block_on(
            w.boot()
                .submit(&file(rb, vec![a]), tn(w.now() + 6 * 60_000))
        ),
        Err(RuleBookError::Statement(StatementRefusal::StatementExpired))
    );
}

#[test]
fn spec_rulebook_refuses_gap_or_repeat_in_submitted_number() {
    // Rule books are chained: a submitted version must be current + 1
    let w = World::new();
    let (_, v1, c, r) = tenant_with(&w, 1);
    let b = w.boot();
    let mut skip = successor(&v1);
    skip.version = 3;
    assert_eq!(
        w.submit(&b, &file(skip.clone(), vec![approve(&w, &c, &r, &skip)])),
        Err(RuleBookError::WrongVersion {
            expected: 2,
            got: 3
        })
    );
    let v2 = successor(&v1);
    w.submit(&b, &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    // A different version 2 once 2 is taken.
    let mut again = successor(&v1);
    again.defaults.max_order_notional_usd = Some(Decimal("1".into()));
    assert_eq!(
        w.submit(&b, &file(again.clone(), vec![approve(&w, &c, &r, &again)])),
        Err(RuleBookError::WrongVersion {
            expected: 3,
            got: 2
        })
    );
}

#[test]
fn spec_rulebook_refuses_wrong_prev_hash() {
    // prev_hash == hash(current)
    let w = World::new();
    let (_, v1, c, r) = tenant_with(&w, 1);
    let mut v2 = successor(&v1);
    v2.prev_hash = Some(Hash32::of(b"not it"));
    assert_eq!(
        w.submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)])),
        Err(RuleBookError::PrevHashMismatch)
    );
}

#[test]
fn spec_rulebook_refuses_changed_keys_host() {
    // keys_host unchanged (even to another host this box serves)
    let w = World::new();
    let (_, v1, c, r) = tenant_with(&w, 1);
    let b = w.boot_with_hosts(BTreeSet::from([HOST.to_string(), HOST2.to_string()]));
    let mut v2 = successor(&v1);
    v2.keys_host = HOST2.into();
    assert_eq!(
        w.submit(&b, &file(v2.clone(), vec![approve(&w, &c, &r, &v2)])),
        Err(RuleBookError::KeysHostChanged)
    );
}

#[test]
fn spec_rulebook_refuses_approval_by_non_approver() {
    // Signed by identities in the CURRENT version's approvers
    let w = World::new();
    let (_, v1, _, _) = tenant_with(&w, 1);
    let (c2, r2) = w.person(2);
    let mut v2 = successor(&v1);
    v2.approvers = Approvers {
        threshold: 1,
        identities: vec![r2.identity.clone()],
    };
    assert_eq!(
        w.submit(
            &w.boot(),
            &file(v2.clone(), vec![approve(&w, &c2, &r2, &v2)])
        ),
        Err(RuleBookError::NotApprover(r2.identity.clone()))
    );
}

#[test]
fn spec_rulebook_refuses_approval_for_other_hash() {
    // The signed hash must equal the exact change: rulebook_hash == RuleBook::hash()
    let w = World::new();
    let (_, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    let mut tampered = v2.clone();
    tampered.defaults.daily_turnover_usd = Some(Decimal("99999999".into()));
    assert_eq!(
        w.submit(&w.boot(), &file(tampered, vec![approve(&w, &c, &r, &v2)])),
        Err(RuleBookError::ApprovalMismatch(
            "tenant, version or rulebook_hash differ".into()
        ))
    );
}

#[test]
fn spec_rulebook_refuses_malformed_limits() {
    // Decimals are strings; shape checks
    let w = World::new();
    let (c, r) = w.person(1);
    let b = w.boot();
    let mut rb = genesis(&[&r], 1);
    rb.defaults.max_leverage = Some(Decimal("-1".into()));
    assert_eq!(
        w.submit(&b, &file(rb.clone(), vec![approve(&w, &c, &r, &rb)])),
        Err(RuleBookError::InvalidRuleBook(
            "defaults.max_leverage must be a non-negative decimal".into()
        ))
    );
    let rb = genesis(&[&r], 2);
    assert_eq!(
        w.submit(&b, &file(rb.clone(), vec![approve(&w, &c, &r, &rb)])),
        Err(RuleBookError::InvalidRuleBook(
            "approvers.threshold must be between 1 and the number of approvers".into()
        ))
    );
    let mut rb = genesis(&[&r], 1);
    rb.keys_host = "https://keys.example.org".into();
    assert_eq!(
        w.submit(&b, &file(rb.clone(), vec![approve(&w, &c, &r, &rb)])),
        Err(RuleBookError::InvalidRuleBook(
            "keys_host must be a bare lowercase host name".into()
        ))
    );
}

#[test]
fn spec_rulebook_ledger_down_refuses_before_s3_write() {
    // A failed ledger write fails the action; KmsCall recorded before the
    // object is written (S3 is written before StatementAccepted, not after)
    let w = World::new();
    let (c, r) = w.person(1);
    let rb = genesis(&[&r], 1);
    let f = file(rb.clone(), vec![approve(&w, &c, &r, &rb)]);
    let before = w.ledger.bodies().len();
    w.ledger.down.store(true, Ordering::SeqCst);
    assert!(matches!(
        w.submit(&w.boot(), &f),
        Err(RuleBookError::LedgerUnavailable(_))
    ));
    assert!(w
        .store
        .read(&rulebook_key(&rb.hash().unwrap(), 1))
        .is_none());
    assert_eq!(w.ledger.bodies().len(), before);
    w.ledger.down.store(false, Ordering::SeqCst);
    assert_eq!(w.submit(&w.boot(), &f).unwrap().version, 1);
}

#[test]
fn spec_rulebook_kms_down_refuses() {
    // Rule books are encrypted: KMS down means the submit is refused
    let w = World::new();
    let (c, r) = w.person(1);
    let rb = genesis(&[&r], 1);
    w.kms.down.store(true, Ordering::SeqCst);
    assert!(matches!(
        w.submit(&w.boot(), &file(rb.clone(), vec![approve(&w, &c, &r, &rb)])),
        Err(RuleBookError::KmsUnavailable(_))
    ));
    assert!(!w.store.keys().iter().any(|k| k.starts_with("rulebooks/")));
}

#[test]
fn spec_rulebook_if_none_match_race_is_refused() {
    // Writes are accepted only when the object name is new: another box wrote a
    // different v2 after our last order; our submit sees it first and refuses as stale
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let b = w.boot();
    w.refresh(&b, &t).unwrap();
    let mut rival = successor(&v1);
    rival.defaults.max_order_notional_usd = Some(Decimal("1".into()));
    let ra = approve(&w, &c, &r, &rival);
    plant(&w, &t, rival.clone(), vec![ra]);
    let v2 = successor(&v1);
    assert_eq!(
        w.submit(&b, &file(v2.clone(), vec![approve(&w, &c, &r, &v2)])),
        Err(RuleBookError::WrongVersion {
            expected: 3,
            got: 2
        })
    );
    assert_eq!(w.refresh(&b, &t).unwrap(), rival);
    assert_eq!(b.stopped(&t), None);
}

#[test]
fn spec_box_check3_s3_unreachable_refuses() {
    // Freshness check before every order: S3 unreachable means refuse the order; the API answers 503
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 1);
    let b = w.boot();
    w.refresh(&b, &t).unwrap();
    w.store.down.store(true, Ordering::SeqCst);
    let e = w.refresh(&b, &t).unwrap_err();
    assert!(matches!(e, RuleBookError::S3Unavailable(_)), "{e:?}");
    assert_eq!(e.refusal(), RefusalReason::S3Unavailable);
    assert_eq!(
        e.to_api().unwrap_err().code,
        pb_formats::api::ApiErrorCode::S3Unavailable
    );
    w.store.down.store(false, Ordering::SeqCst);
    assert_eq!(w.refresh(&b, &t).unwrap().version, 1);
    assert_eq!(b.stopped(&t), None, "S3 outage is not a permanent stop");
}

#[test]
fn spec_rulebook_unknown_tenant_refuses() {
    // RuleBookUnavailable when there is nothing to enforce
    let w = World::new();
    let nobody = Hash32::of(b"nobody");
    let e = w.refresh(&w.boot(), &nobody).unwrap_err();
    assert_eq!(e, RuleBookError::NoRuleBook(nobody));
    assert_eq!(e.refusal(), RefusalReason::RuleBookUnavailable);
}

#[test]
fn invented_funds_and_identities_leave_nothing_behind() {
    let w = World::new();
    let b = w.boot();
    for n in 0..1_000u32 {
        let id = Hash32::of(&n.to_be_bytes());
        assert!(w.refresh(&b, &id).is_err());
        let (records, _) = block_on(b.env().identity_chain_verified(&id)).unwrap();
        assert!(records.is_empty());
    }
    assert_eq!(b.env().kept(), 0);
}

#[test]
fn spec_rulebook_gap_stops_tenant() {
    // A tenant whose rule book shows a gap is stopped
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 3);
    w.store.purge(&rulebook_key(&t, 2));
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Gap, 2)
    );
    assert_eq!(
        w.stops(),
        vec![RecordBody::TenantStopped {
            log_seq: 1,
            tenant: t,
            reason: StopReason::Gap,
            version: 2
        }]
    );
}

#[test]
fn spec_rulebook_duplicate_number_stops_tenant() {
    // A tenant whose rule book shows two copies of one number is stopped
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    let s = w.boot();
    w.refresh(&s, &t).unwrap();
    let copy = w.store.read(&rulebook_key(&t, 2)).unwrap();
    w.store.force_put(&rulebook_key(&t, 2), &copy);
    assert_eq!(
        stop_at(w.refresh(&s, &t).unwrap_err()),
        (StopReason::Duplicate, 2)
    );
    assert_eq!(
        s.stopped(&t).map(|x| (x.reason, x.version)),
        Some((StopReason::Duplicate, 2)),
        "stays stopped"
    );
    assert_eq!(
        w.refresh(&s, &t).unwrap_err().refusal(),
        RefusalReason::TenantStopped
    );
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Duplicate, 2),
        "and after a restart"
    );
}

#[test]
fn spec_rulebook_tampered_object_stops_tenant() {
    // A tampered rule book object stops the tenant
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    w.store.tamper(&rulebook_key(&t, 2), b"garbage");
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Unreadable, 2)
    );
}

#[test]
fn spec_rulebook_object_moved_to_other_number_stops_tenant() {
    // The version inside must equal the name; context binds tenant + version
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    let v1 = w.store.read(&rulebook_key(&t, 1)).unwrap();
    w.store.force_put(&rulebook_key(&t, 3), &v1);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Unreadable, 3)
    );
}

#[test]
fn spec_rulebook_restart_reloads_and_verifies_chain() {
    // On restart, state comes only from S3 and the chain is re-verified
    let w = World::new();
    let (t, v3, _, _) = tenant_with(&w, 3);
    assert_eq!(
        block_on(w.boot().refresh(&t, tn(w.now() + 86_400_000))).unwrap(),
        v3,
        "stored approvals verify without the ±5 min window"
    );
    assert_eq!(block_on(w.boot().tenants_in_store()).unwrap(), vec![t]);
}

#[test]
fn spec_rulebook_removed_passkey_keeps_old_approvals_valid() {
    // Stored approvals are checked against the record in force at the object's S3 time
    let w = World::new();
    let (t, v1, c1, r1) = tenant_with(&w, 1);
    let c9 = passkey(9);
    let r2 = add_passkey(&w, &c1, &r1, &c9);
    remove_passkey(&w, &c9, &r2, &c1);
    assert_eq!(w.refresh(&w.boot(), &t).unwrap(), v1);
}

#[test]
fn spec_identity_first_registration_only_once() {
    // The passkey is the identity: one first registration per identity
    let w = World::new();
    let (c, r) = w.person(1);
    let again = first_identity(&c, HOST, "another code", w.now() + 1);
    let acc = accepted_for(
        again.record.cause.clone(),
        again.record.identity.clone(),
        "registration",
        head_of(&again),
    );
    assert_eq!(
        block_on(w.boot().env().create_identity(&fw(&again, acc), tn(NOW))),
        Err(RuleBookError::RecordExists(r.identity.clone()))
    );
    assert_eq!(
        block_on(w.boot().env().identity_chain(&r.identity))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn spec_identity_chain_append_and_link_checks() {
    // Identity records sit in S3, locked, numbered and chained. The transition rules
    // belong to keys-passkeys; the box refuses whatever it refuses and writes nothing.
    let w = World::new();
    let (c1, r1) = w.person(1);
    let mut bad = add_passkey_file(&w, &c1, &r1, &passkey(2), true);
    bad.record.prev_hash = Some(Hash32::of(b"x"));
    assert!(matches!(
        append(&w, &bad),
        Err(RuleBookError::InvalidRecord(_))
    ));
    assert!(w.store.read(&identity_key(&r1.identity, 2)).is_none());
    let good = add_passkey_file(&w, &c1, &r1, &passkey(2), true);
    append(&w, &good).unwrap();
    let chain: Vec<IdentityRecord> = block_on(w.boot().env().identity_chain(&r1.identity))
        .unwrap()
        .into_iter()
        .map(|s| s.record)
        .collect();
    assert_eq!(chain, vec![r1.clone(), good.record.clone()]);
    // A writer that built on seq 1 after seq 2 landed: refused, chain unchanged.
    let late = add_passkey_file(&w, &c1, &r1, &passkey(3), true);
    assert!(matches!(
        append(&w, &late),
        Err(RuleBookError::InvalidRecord(_))
    ));
    assert_eq!(
        block_on(w.boot().env().identity_chain(&r1.identity))
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn spec_identity_gap_duplicate_tamper_detected() {
    // Gap / duplicate / unreadable → stop that identity (ChainStopped)
    for (case, want) in [
        ("dup", (StopReason::Duplicate, 1)),
        ("tamper", (StopReason::Unreadable, 1)),
        ("gap", (StopReason::Gap, 1)),
    ] {
        let w = World::new();
        let (_, r1) = w.person(1);
        let k = identity_key(&r1.identity, 1);
        let bytes = w.store.read(&k).unwrap();
        match case {
            "dup" => w.store.force_put(&k, &bytes),
            "tamper" => w.store.tamper(&k, b"{\"v\":1}"),
            _ => {
                w.store.purge(&k);
                w.store.force_put(&identity_key(&r1.identity, 2), &bytes);
            }
        }
        let e = block_on(w.boot().env().identity_chain(&r1.identity)).unwrap_err();
        assert_eq!(stop_at(e), want, "{case}");
        assert_eq!(
            w.stops(),
            vec![RecordBody::ChainStopped {
                log_seq: 1,
                head: RecordHead {
                    chain: "identity".into(),
                    id: r1.identity.clone(),
                    seq: want.1
                },
                reason: want.0
            }],
            "{case}"
        );
    }
}

#[test]
fn spec_box_check3_delete_marker_hiding_next_version_stops_tenant() {
    // A delete marker on N+1 hides a newer version from HEAD; the listing sees it
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let s = w.boot();
    w.refresh(&s, &t).unwrap();
    let v2 = successor(&v1);
    w.submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    w.store.delete(&rulebook_key(&t, 2));
    assert_eq!(
        stop_at(w.refresh(&s, &t).unwrap_err()),
        (StopReason::Deleted, 2)
    );
}

#[test]
fn spec_rulebook_delete_marker_on_current_version_stops_tenant() {
    // Deletes are refused by the bucket policy (not relied on: LocalStack ignores the policy)
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    let s = w.boot();
    w.refresh(&s, &t).unwrap();
    w.store.delete(&rulebook_key(&t, 2));
    assert_eq!(
        stop_at(w.refresh(&s, &t).unwrap_err()),
        (StopReason::Deleted, 2)
    );
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Deleted, 2),
        "after restart too"
    );
}

#[test]
fn spec_rulebook_write_after_delete_marker_stops_tenant() {
    // A delete marker (plus a second object version) on one key → stop
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 1);
    let bytes = w.store.read(&rulebook_key(&t, 1)).unwrap();
    w.store.delete(&rulebook_key(&t, 1));
    w.store.force_put(&rulebook_key(&t, 1), &bytes);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Deleted, 1)
    );
}

#[test]
fn spec_identity_delete_marker_breaks_chain() {
    // Delete markers break identity record chains too.
    let w = World::new();
    let (c, r1) = w.person(1);
    w.store.delete(&identity_key(&r1.identity, 1));
    assert_eq!(
        stop_at(block_on(w.boot().env().identity_chain(&r1.identity)).unwrap_err()),
        (StopReason::Deleted, 1)
    );
    // and a new seq 1 cannot be slipped in after it: the stopped identity stays stopped
    let again = first_identity(&c, HOST, "code-1", w.now());
    let acc = accepted_for(
        again.record.cause.clone(),
        again.record.identity.clone(),
        "registration",
        head_of(&again),
    );
    assert_eq!(
        stop_at(block_on(w.boot().env().create_identity(&fw(&again, acc), tn(NOW))).unwrap_err()),
        (StopReason::Deleted, 1)
    );
    assert_eq!(
        block_on(w.store.list_versions(&identity_key(&r1.identity, 1)))
            .unwrap()
            .len(),
        2,
        "nothing written"
    );
}

#[test]
fn spec_rulebook_envelope_shape_and_context() {
    // Rule-book encryption: EncryptedObject, AES-256-GCM, context = {rulebook, tenant, seq}
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    let obj = envelope(&w, &t, 2);
    assert_eq!(obj.alg, "AES-256-GCM");
    assert_eq!(
        obj.context,
        EncryptionContext {
            kind: "rulebook".into(),
            tenant: t.clone(),
            seq: 2
        }
    );
    assert_eq!(obj.nonce.decode().unwrap().len(), 12);
    assert_eq!(obj.kms_key_arn, w.kms.alias(&t).unwrap());
    let ctx = crate::envelope::kms_context(&obj.context);
    assert_eq!(ctx.get("pb:kind").unwrap(), "rulebook");
    assert_eq!(ctx.get("pb:seq").unwrap(), "2");
    assert_eq!(ctx.get("pb:tenant").unwrap(), &t.0);
}

#[test]
fn spec_rulebook_envelope_tampered_ciphertext_stops_tenant() {
    // A tampered rule book ciphertext stops the tenant: AES-GCM authentication
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 1);
    let mut obj = envelope(&w, &t, 1);
    let mut ct = obj.ciphertext.decode().unwrap();
    ct[0] ^= 1;
    obj.ciphertext = B64u::encode(&ct);
    w.store.tamper(&rulebook_key(&t, 1), &canonical(&obj));
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Unreadable, 1)
    );
}

#[test]
fn spec_rulebook_envelope_relabelled_context_is_refused() {
    // The context is bound into KMS and AAD; relabelling the context to the new name fails
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    let mut obj = envelope(&w, &t, 1);
    obj.context.seq = 3;
    w.store.force_put(&rulebook_key(&t, 3), &canonical(&obj));
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Unreadable, 3)
    );
}

#[test]
fn spec_rulebook_kms_down_on_read_refuses_without_stopping() {
    // KMS unreachable is a refusal, not a broken chain
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 1);
    w.kms.down.store(true, Ordering::SeqCst);
    let s = w.boot();
    let e = w.refresh(&s, &t).unwrap_err();
    assert!(matches!(e, RuleBookError::KmsUnavailable(_)), "{e:?}");
    assert_eq!(s.stopped(&t), None);
    assert!(w.stops().is_empty());
    w.kms.down.store(false, Ordering::SeqCst);
    assert_eq!(w.refresh(&s, &t).unwrap().version, 1);
}

#[test]
fn spec_keys_records_chain_and_owner_fixed() {
    // Key records at keys/<key_ref>/<seq> are numbered, chained, plain canonical JSON; owner never changes;
    // removed is final
    let w = World::new();
    // A real fund whose approver, person 1, owns the key: an attach needs one.
    let (fund, _, c, r) = tenant_with(&w, 1);
    let k1 = key_file(
        None,
        new_key(&r, w.now()),
        key_stmt(&w, &r, &c, connect_body()),
    );
    key_put(&w, &k1).unwrap();
    // The same ConnectKey again: its statement was already claimed by the live check.
    assert_eq!(
        key_put(&w, &k1),
        Err(RuleBookError::Statement(StatementRefusal::NonceReused))
    );
    let remove = key_stmt(
        &w,
        &r,
        &c,
        StatementBody::RemoveKey {
            key_ref: k1.record.key_ref.clone(),
        },
    );
    let mut base = k1.record.clone();
    base.status = KeyStatus::Removed;
    let mut thief = base.clone();
    thief.owner = Hash32::of(b"someone else");
    assert_eq!(
        key_put(&w, &key_file(Some(&k1.record), thief, remove.clone())),
        Err(RuleBookError::InvalidRecord("owner never changes".into()))
    );
    // ...and it is a refusal, not a stop: the real chain is untouched.
    assert!(w.stops().is_empty());
    let k2 = key_file(Some(&k1.record), base, remove);
    key_put(&w, &k2).unwrap();
    let attach = key_stmt(
        &w,
        &r,
        &c,
        StatementBody::AttachToTenant {
            key_ref: k1.record.key_ref.clone(),
            tenant: fund.clone(),
        },
    );
    let mut base = k2.record.clone();
    base.tenant = Some(fund.clone());
    assert_eq!(
        key_put(&w, &key_file(Some(&k2.record), base, attach)),
        Err(RuleBookError::InvalidRecord(
            "a removed key takes no further records".into()
        )),
        "removed is final"
    );
    let chain: Vec<KeyRecord> = block_on(
        w.boot()
            .env()
            .key_chain(&k1.record.key_ref, &k1.record.owner),
    )
    .unwrap()
    .into_iter()
    .map(|s| s.record)
    .collect();
    assert_eq!(chain, vec![k1.record.clone(), k2.record]);
    assert_eq!(
        w.store.read(&key_path(&k1.record.key_ref, 1)).unwrap(),
        canonical(&box_sign(&w, &k1)),
        "stored as plain canonical JSON"
    );
}

#[test]
fn spec_api_outcomes_for_dependency_race_and_stop_errors() {
    // Decided refusals are 200 + StatementRefusal; unreachable dependency is 503 ApiError
    use pb_formats::api::ApiErrorCode;
    let t = Hash32::of(b"t");
    let stopped = RuleBookError::TenantStopped {
        tenant: t.clone(),
        stop: Stop::new(StopReason::Gap, 2, "version missing"),
    };
    assert_eq!(stopped.to_api(), Ok(StatementRefusal::TenantStopped));
    assert_eq!(stopped.refusal(), RefusalReason::TenantStopped);
    let broken = RuleBookError::RecordChainBroken {
        subject: t.clone(),
        stop: Stop::new(StopReason::InvalidProof, 2, "x"),
    };
    assert_eq!(broken.to_api(), Ok(StatementRefusal::NotAllowedForIdentity));
    assert_eq!(broken.refusal(), RefusalReason::TenantStopped);
    assert_eq!(
        RuleBookError::VersionTaken { version: 2 }.to_api(),
        Ok(StatementRefusal::RuleBookVersionMismatch)
    );
    assert_eq!(
        RuleBookError::KeysHostChanged.to_api(),
        Ok(StatementRefusal::KeysHostMismatch)
    );
    assert_eq!(
        RuleBookError::TenantMismatch.to_api(),
        Ok(StatementRefusal::RuleBookTenantMismatch)
    );
    assert_eq!(
        RuleBookError::RecordExists(t.clone()).to_api(),
        Ok(StatementRefusal::RegistrationExists)
    );
    let kms = RuleBookError::KmsUnavailable("x".into());
    assert_eq!(kms.to_api().unwrap_err().code, ApiErrorCode::KmsUnavailable);
    assert_eq!(kms.refusal(), RefusalReason::RuleBookUnavailable);
    assert_eq!(
        RuleBookError::LedgerUnavailable("x".into()).refusal(),
        RefusalReason::LedgerUnavailable
    );
}

#[test]
fn spec_rulebook_enforcing_version_retried_after_ledger_failure() {
    // Must-keep records are retried until they land; a failed ledger write fails the action
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let s = w.boot();
    w.refresh(&s, &t).unwrap();
    let v2 = successor(&v1);
    w.ledger.refuse_heads.store(true, Ordering::SeqCst);
    let e = w
        .submit(&s, &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap_err();
    assert!(matches!(e, RuleBookError::LedgerUnavailable(_)), "{e:?}");
    assert!(
        w.store.read(&rulebook_key(&t, 2)).is_some(),
        "the version did reach S3"
    );
    assert_eq!(enforcing_count(&w, 2), 0);
    // Orders are refused while the box cannot publish what it enforces; the tenant is not stopped.
    assert!(matches!(
        w.refresh(&s, &t),
        Err(RuleBookError::LedgerUnavailable(_))
    ));
    assert_eq!(s.stopped(&t), None);
    w.ledger.refuse_heads.store(false, Ordering::SeqCst);
    assert_eq!(w.refresh(&s, &t).unwrap(), v2);
    assert_eq!(
        enforcing_count(&w, 2),
        1,
        "published once the ledger is back"
    );
    w.refresh(&s, &t).unwrap();
    assert_eq!(enforcing_count(&w, 2), 1, "not republished on every order");
}

#[test]
fn spec_rulebook_if_none_match_412_is_version_taken() {
    // Writes are accepted only when the object name is new; If-None-Match: *
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    let mut rival = v2.clone();
    rival.defaults.max_order_notional_usd = Some(Decimal("1".into()));
    let theirs = sealed(
        &w,
        &t,
        2,
        &w.kms.alias(&t).unwrap(),
        &canonical(&file(rival.clone(), vec![approve(&w, &c, &r, &rival)])),
    );
    w.store.rival_next_put(&theirs, true);
    let s = w.boot();
    let a = approve(&w, &c, &r, &v2);
    let e = w
        .submit(&s, &file(v2.clone(), vec![a.clone()]))
        .unwrap_err();
    assert_eq!(e, RuleBookError::VersionTaken { version: 2 });
    assert_eq!(e.to_api(), Ok(StatementRefusal::RuleBookVersionMismatch));
    assert_eq!(
        w.refresh(&s, &t).unwrap(),
        rival,
        "the box enforces what is in S3, not what it tried to write"
    );
    assert_eq!(s.stopped(&t), None, "losing a race is not a broken chain");
    let ours = v2.hash().unwrap();
    assert!(!w.ledger.bodies().iter().any(|b| matches!(b, RecordBody::EnforcingVersion { rulebook_hash, .. } if *rulebook_hash == ours)));
    assert_eq!(
        block_on(w.store.list_versions(&rulebook_key(&t, 2)))
            .unwrap()
            .len(),
        1,
        "our PUT added no second object version"
    );
    assert_eq!(
        *w.verifier.released.lock().unwrap(),
        vec![a.statement.hash().unwrap()],
        "the lost race gives the approval's replay claim back"
    );
}

#[test]
fn spec_rulebook_s3_put_unreachable_refuses_without_stopping() {
    // Unreachable dependency → 503 ApiError (refuse), not a stop; nothing re-read = not written
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let s = w.boot();
    let v2 = successor(&v1);
    w.store.fail_next_put(false);
    let e = w
        .submit(&s, &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap_err();
    assert!(matches!(e, RuleBookError::S3Unavailable(_)), "{e:?}");
    assert_eq!(
        e.to_api().unwrap_err().code,
        pb_formats::api::ApiErrorCode::S3Unavailable
    );
    assert_eq!(s.stopped(&t), None);
    assert_eq!(
        w.refresh(&s, &t).unwrap(),
        v1,
        "a version that never reached S3 is not enforced"
    );
    assert_eq!(enforcing_count(&w, 2), 0);
}

#[test]
fn spec_box_check3_adopts_several_new_versions_and_publishes_newest() {
    // Freshness check before every order, and the newest enforced version is published; N+1 probe
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let a = w.boot();
    assert_eq!(w.refresh(&a, &t).unwrap(), v1);
    let other = w.boot();
    let v2 = successor(&v1);
    let v3 = successor(&v2);
    w.submit(&other, &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    w.submit(&other, &file(v3.clone(), vec![approve(&w, &c, &r, &v3)]))
        .unwrap();
    let before = enforcing_count(&w, 3);
    assert_eq!(
        w.refresh(&a, &t).unwrap(),
        v3,
        "N+1 and N+2 adopted in one refresh"
    );
    assert_eq!(
        enforcing_count(&w, 3),
        before + 1,
        "the adopting box publishes what it now enforces"
    );
}

#[test]
fn spec_box_check3_ledger_down_while_adopting_refuses_without_stopping() {
    // A failed ledger write fails the action; KMS calls recorded; not a stop
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let a = w.boot();
    w.refresh(&a, &t).unwrap();
    let v2 = successor(&v1);
    w.submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    w.ledger.down.store(true, Ordering::SeqCst);
    assert!(matches!(
        w.refresh(&a, &t),
        Err(RuleBookError::LedgerUnavailable(_))
    ));
    assert_eq!(a.stopped(&t), None);
    w.ledger.down.store(false, Ordering::SeqCst);
    assert_eq!(w.refresh(&a, &t).unwrap(), v2);
}

#[test]
fn spec_box_check3_current_version_vanished_stops_tenant() {
    // A gap → stop: the enforced version disappears (governance bypass / unversioned bucket)
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    let s = w.boot();
    w.refresh(&s, &t).unwrap();
    w.store.purge(&rulebook_key(&t, 2));
    assert_eq!(
        stop_at(w.refresh(&s, &t).unwrap_err()),
        (StopReason::Gap, 2)
    );
}

#[test]
fn spec_rulebook_stored_broken_link_stops_tenant() {
    // The link checks are re-run on stored versions; rule books are chained: approved but mis-linked N+1
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let s = w.boot();
    w.refresh(&s, &t).unwrap();
    let mut v2 = successor(&v1);
    v2.prev_hash = Some(Hash32::of(b"elsewhere"));
    let a = approve(&w, &c, &r, &v2);
    plant(&w, &t, v2, vec![a]);
    assert_eq!(
        stop_at(w.refresh(&s, &t).unwrap_err()),
        (StopReason::BrokenChain, 2)
    );

    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let mut v2 = successor(&v1);
    v2.keys_host = HOST2.into();
    let a = approve(&w, &c, &r, &v2);
    plant(&w, &t, v2, vec![a]);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::BrokenChain, 2),
        "keys_host change, after restart"
    );
}

#[test]
fn spec_rulebook_stored_approval_reused_or_by_non_approver_stops_tenant() {
    // A bad signature stops the tenant; approval binds version + hash, signer ∈ current approvers
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    let a1 = approve(&w, &c, &r, &v1);
    plant(&w, &t, v2, vec![a1]);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::BadApproval, 2)
    );

    let w = World::new();
    let (t, v1, _, _) = tenant_with(&w, 1);
    let (c2, r2) = w.person(2);
    let v2 = successor(&v1);
    let a = approve(&w, &c2, &r2, &v2);
    plant(&w, &t, v2, vec![a]);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::BadApproval, 2),
        "signed by a registered non-approver"
    );
}

#[test]
fn spec_rulebook_stored_object_with_other_version_inside_stops_tenant() {
    // Under rulebooks/<tenant>/<version>, the version inside must equal the name (correctly encrypted for the name)
    let w = World::new();
    let (t, _, c, r) = tenant_with(&w, 2);
    let v1 = genesis(&[&r], 1);
    let bytes = sealed(
        &w,
        &t,
        3,
        &w.kms.alias(&t).unwrap(),
        &canonical(&file(v1.clone(), vec![approve(&w, &c, &r, &v1)])),
    );
    w.store.force_put(&rulebook_key(&t, 3), &bytes);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::BrokenChain, 3)
    );
}

#[test]
fn spec_rulebook_stored_non_canonical_plaintext_stops_tenant() {
    // Canonical JSON; only the box writes rule books (always canonical)
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    let pretty =
        serde_json::to_vec_pretty(&file(v2.clone(), vec![approve(&w, &c, &r, &v2)])).unwrap();
    let bytes = sealed(&w, &t, 2, &w.kms.alias(&t).unwrap(), &pretty);
    w.store.force_put(&rulebook_key(&t, 2), &bytes);
    let e = w.refresh(&w.boot(), &t).unwrap_err();
    assert_eq!(stop_detail(e.clone()), "not canonical JSON");
    assert_eq!(stop_at(e), (StopReason::Unreadable, 2));
}

#[test]
fn spec_rulebook_unexpected_object_name_stops_tenant_on_load() {
    // The layout is <version:012>.json: anything else under the prefix is unreadable → stop
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 1);
    let odd = format!("rulebooks/{}/2.json", t.0);
    w.store.force_put(&odd, b"x");
    let e = w.refresh(&w.boot(), &t).unwrap_err();
    assert_eq!(stop_detail(e.clone()), format!("unexpected object {odd}"));
    assert_eq!(stop_at(e), (StopReason::Unreadable, 0));
}

#[test]
fn spec_rulebook_genesis_under_other_tenant_prefix_stops_tenant() {
    // TenantId = hash of version 1; rulebooks/<tenant>/: a valid genesis filed under another id
    let w = World::new();
    let (t, _, c, r) = tenant_with(&w, 1);
    let v1 = genesis(&[&r], 1);
    let other: TenantId = Hash32::of(b"another tenant");
    let bytes = sealed(
        &w,
        &other,
        1,
        &w.kms.alias(&t).unwrap(),
        &canonical(&file(v1.clone(), vec![approve(&w, &c, &r, &v1)])),
    );
    w.store.force_put(&rulebook_key(&other, 1), &bytes);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &other).unwrap_err()),
        // Every mode A tenant shares the one key, so it decrypts under the other tenant's
        // context; the tenant-id check stops it.
        (StopReason::BrokenChain, 1)
    );
}

#[test]
fn spec_rulebook_ciphertext_copied_to_other_tenant_is_unreadable() {
    // EncryptionContext binds pb:tenant: an object copied byte-for-byte to another tenant fails
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 1);
    let other: TenantId = Hash32::of(b"another tenant");
    w.store.force_put(
        &rulebook_key(&other, 1),
        &w.store.read(&rulebook_key(&t, 1)).unwrap(),
    );
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &other).unwrap_err()),
        (StopReason::Unreadable, 1)
    );
}

#[test]
fn spec_rulebook_stopped_tenant_refuses_submit_and_writes_nothing() {
    // A duplicate stops the tenant; decided refusal TenantStopped; only the stop is recorded
    let w = World::new();
    let (t, v2, c, r) = tenant_with(&w, 2);
    w.store.force_put(
        &rulebook_key(&t, 2),
        &w.store.read(&rulebook_key(&t, 2)).unwrap(),
    );
    let before = w.ledger.bodies().len();
    let s = w.boot();
    let v3 = successor(&v2);
    let f = file(v3.clone(), vec![approve(&w, &c, &r, &v3)]);
    let e = w.submit(&s, &f).unwrap_err();
    match &e {
        RuleBookError::TenantStopped { tenant, stop } => {
            assert_eq!(tenant, &t);
            assert_eq!((stop.reason, stop.version), (StopReason::Duplicate, 2));
        }
        other => panic!("expected TenantStopped, got {other:?}"),
    }
    assert_eq!(e.to_api(), Ok(StatementRefusal::TenantStopped));
    let after = w.ledger.bodies();
    assert_eq!(
        after[before..].to_vec(),
        vec![RecordBody::TenantStopped {
            log_seq: 1,
            tenant: t.clone(),
            reason: StopReason::Duplicate,
            version: 2
        }],
        "no StatementAccepted / KmsCall for a stopped tenant, only the stop"
    );
    assert!(w.submit(&s, &f).is_err());
    assert_eq!(w.ledger.bodies().len(), after.len());
    assert!(w.store.read(&rulebook_key(&t, 3)).is_none());
}

#[test]
fn spec_rulebook_stop_is_per_tenant() {
    // A stop covers only that tenant: another tenant keeps working
    let w = World::new();
    let (a, _, _, _) = tenant_with(&w, 1);
    let (c2, r2) = w.person(2);
    let mut b1 = genesis(&[&r2], 1);
    b1.tenant_name = "Second Fund".into();
    let b = w
        .submit(
            &w.boot(),
            &file(b1.clone(), vec![approve(&w, &c2, &r2, &b1)]),
        )
        .unwrap()
        .tenant;
    w.store.delete(&rulebook_key(&a, 1));
    let s = w.boot();
    assert_eq!(
        stop_at(w.refresh(&s, &a).unwrap_err()),
        (StopReason::Deleted, 1)
    );
    assert_eq!(w.refresh(&s, &b).unwrap(), b1);
    let b2 = successor(&b1);
    w.submit(&s, &file(b2.clone(), vec![approve(&w, &c2, &r2, &b2)]))
        .unwrap();
    assert_eq!(s.stopped(&b), None);
}

#[test]
fn spec_rulebook_approver_change_takes_effect_from_next_version() {
    // Signed by identities in the CURRENT version's approvers
    let w = World::new();
    let (t, v1, c1, r1) = tenant_with(&w, 1);
    let (c2, r2) = w.person(2);
    let s = w.boot();
    let mut v2 = successor(&v1);
    v2.approvers = Approvers {
        threshold: 1,
        identities: vec![r2.identity.clone()],
    };
    w.submit(&s, &file(v2.clone(), vec![approve(&w, &c1, &r1, &v2)]))
        .unwrap();
    let v3 = successor(&v2);
    assert_eq!(
        w.submit(&s, &file(v3.clone(), vec![approve(&w, &c1, &r1, &v3)])),
        Err(RuleBookError::NotApprover(r1.identity.clone()))
    );
    w.submit(&s, &file(v3.clone(), vec![approve(&w, &c2, &r2, &v3)]))
        .unwrap();
    assert_eq!(
        w.refresh(&w.boot(), &t).unwrap(),
        v3,
        "stored chain re-verifies with per-version approvers"
    );
}

#[test]
fn spec_rulebook_threshold_lowering_needs_the_current_threshold() {
    // At least `threshold` approvals by the CURRENT version's approvers
    let w = World::new();
    let (c1, r1) = w.person(1);
    let (c2, r2) = w.person(2);
    let s = w.boot();
    let v1 = genesis(&[&r1, &r2], 2);
    w.submit(
        &s,
        &file(
            v1.clone(),
            vec![approve(&w, &c1, &r1, &v1), approve(&w, &c2, &r2, &v1)],
        ),
    )
    .unwrap();
    let mut v2 = successor(&v1);
    v2.approvers.threshold = 1;
    assert_eq!(
        w.submit(&s, &file(v2.clone(), vec![approve(&w, &c1, &r1, &v2)])),
        Err(RuleBookError::ThresholdNotMet { need: 2, got: 1 })
    );
    w.submit(
        &s,
        &file(
            v2.clone(),
            vec![approve(&w, &c1, &r1, &v2), approve(&w, &c2, &r2, &v2)],
        ),
    )
    .unwrap();
    let v3 = successor(&v2);
    w.submit(&s, &file(v3.clone(), vec![approve(&w, &c2, &r2, &v3)]))
        .unwrap();
}

#[test]
fn spec_rulebook_one_invalid_approval_refuses_whole_file() {
    // Each approval must be a valid RuleBookVersion statement: a forged extra approval is not ignored
    let w = World::new();
    let (c1, r1) = w.person(1);
    let (c2, r2) = w.person(2);
    let rb = genesis(&[&r1, &r2], 1);
    let mut bad = approve(&w, &c2, &r2, &rb);
    bad.assertion.signature = B64u::encode(&[7u8; 32]);
    assert_eq!(
        w.submit(
            &w.boot(),
            &file(rb.clone(), vec![approve(&w, &c1, &r1, &rb), bad])
        ),
        Err(RuleBookError::Statement(StatementRefusal::BadSignature))
    );
    assert!(!w.store.keys().iter().any(|k| k.starts_with("rulebooks/")));
}

#[test]
fn spec_rulebook_approval_by_unregistered_approver_refused() {
    // The identity's newest IdentityRecord must exist
    let w = World::new();
    let c = passkey(3);
    let r = first_identity(&c, HOST, "code-3", w.now()).record; // never written to S3
    let rb = genesis(&[&r], 1);
    let e = w
        .submit(&w.boot(), &file(rb.clone(), vec![approve(&w, &c, &r, &rb)]))
        .unwrap_err();
    assert_eq!(e, RuleBookError::UnknownIdentity(r.identity.clone()));
    assert_eq!(e.to_api(), Ok(StatementRefusal::UnknownIdentity));
}

#[test]
fn spec_rulebook_approval_keys_host_kind_and_tenant_must_match() {
    // The approval's keys_host must match, and it must be a RuleBookVersion statement with the same tenant (None in version 1)
    let w = World::new();
    let (c, r) = w.person(1);
    let rb = genesis(&[&r], 1);
    let resign = |f: &dyn Fn(&mut Statement)| {
        let mut st = approve(&w, &c, &r, &rb).statement;
        f(&mut st);
        fake_sign(&c, st)
    };
    let other_host = resign(&|st| st.keys_host = HOST2.into());
    let wrong_kind = resign(&|st| {
        st.body = StatementBody::RemovePasskey {
            credential_id: c.credential_id.clone(),
        }
    });
    let with_tenant = resign(&|st| {
        if let StatementBody::RuleBookVersion { tenant, .. } = &mut st.body {
            *tenant = Some(rb.hash().unwrap());
        }
    });
    for (what, a, detail) in [
        (
            "keys_host",
            other_host,
            "statement keys_host differs from the rule book's",
        ),
        ("kind", wrong_kind, "statement is not a rule-book approval"),
        (
            "tenant",
            with_tenant,
            "tenant, version or rulebook_hash differ",
        ),
    ] {
        assert_eq!(
            w.submit(&w.boot(), &file(rb.clone(), vec![a])),
            Err(RuleBookError::ApprovalMismatch(detail.into())),
            "{what}"
        );
    }
}

#[test]
fn spec_rulebook_tenant_field_none_only_in_version_1() {
    // `tenant` is the tenant id (None only in version 1)
    let w = World::new();
    let (c, r) = w.person(1);
    let mut rb = genesis(&[&r], 1);
    rb.tenant = Some(Hash32::of(b"claimed"));
    assert_eq!(
        w.submit(&w.boot(), &file(rb.clone(), vec![approve(&w, &c, &r, &rb)])),
        Err(RuleBookError::TenantMismatch)
    );
    let w = World::new();
    let (_, v1, c, r) = tenant_with(&w, 1);
    let mut v2 = successor(&v1);
    v2.tenant = None;
    assert_eq!(
        w.submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)])),
        Err(RuleBookError::TenantMismatch)
    );
}

#[test]
fn spec_rulebook_removed_passkey_cannot_approve_new_version() {
    // Live statements are checked against the NEWEST identity record
    let w = World::new();
    let (t, v1, c_old, r1) = tenant_with(&w, 1);
    let c_new = passkey(9);
    let r2 = add_passkey(&w, &c_old, &r1, &c_new);
    remove_passkey(&w, &c_new, &r2, &c_old);
    let s = w.boot();
    let v2 = successor(&v1);
    assert_eq!(
        w.submit(&s, &file(v2.clone(), vec![approve(&w, &c_old, &r1, &v2)])),
        Err(RuleBookError::Statement(
            StatementRefusal::UnknownCredential
        ))
    );
    w.submit(&s, &file(v2.clone(), vec![approve(&w, &c_new, &r1, &v2)]))
        .unwrap();
    assert_eq!(w.refresh(&w.boot(), &t).unwrap(), v2);
}

#[test]
fn spec_rulebook_broken_approver_identity_chain_stops_tenant() {
    // Identity records are numbered and chained; duplicate → stop, for the identity
    // "and every tenant it approves for"
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let k = identity_key(&r.identity, 1);
    w.store.force_put(&k, &w.store.read(&k).unwrap());
    let v2 = successor(&v1);
    let e = w
        .submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap_err();
    // submit refreshes first: re-verifying stored v1 against the broken identity chain stops the tenant
    assert_eq!(stop_at(e), (StopReason::BadApproval, 1));
    assert_eq!(
        w.stops(),
        vec![
            RecordBody::ChainStopped {
                log_seq: 1,
                head: RecordHead {
                    chain: "identity".into(),
                    id: r.identity.clone(),
                    seq: 1
                },
                reason: StopReason::Duplicate
            },
            RecordBody::TenantStopped {
                log_seq: 1,
                tenant: t,
                reason: StopReason::BadApproval,
                version: 1
            }
        ]
    );
}

#[test]
fn spec_envelope_round_trip_with_fresh_nonce_per_write() {
    // AES-256-GCM with a 12-byte RANDOM nonce and a fresh GenerateDataKey per object
    let w = World::new();
    let t: TenantId = Hash32::of(b"tenant");
    let cipher = EnvelopeCipher::new(&w.kms);
    let (a, arn_a, ra) = block_on(cipher.encrypt(&t, 1, None, b"plaintext")).unwrap();
    let (b, arn_b, rb) = block_on(cipher.encrypt(&t, 1, None, b"plaintext")).unwrap();
    assert_eq!(arn_a, arn_b);
    assert_eq!(
        arn_a,
        crate::testing::MODE_A_ARN,
        "the one image-pinned mode A key"
    );
    for r in [&ra, &rb] {
        assert_eq!(
            r.iter().map(|r| r.op).collect::<Vec<_>>(),
            vec![KmsOp::GenerateDataKey],
            "no key, alias or tag is ever created"
        );
    }
    assert_ne!(ra[0].aws_request_id, rb[0].aws_request_id);
    let oa: EncryptedObject = serde_json::from_slice(&a).unwrap();
    let ob: EncryptedObject = serde_json::from_slice(&b).unwrap();
    assert_ne!(oa.nonce, ob.nonce);
    assert_ne!(oa.ciphertext, ob.ciphertext);
    assert_eq!(
        block_on(cipher.decrypt(&t, 1, std::slice::from_ref(&arn_a), &a))
            .unwrap()
            .0,
        b"plaintext"
    );
    assert_eq!(
        block_on(cipher.decrypt(&t, 1, std::slice::from_ref(&arn_a), &b))
            .unwrap()
            .0,
        b"plaintext"
    );
}

#[test]
fn spec_envelope_rejects_wrong_name_key_alg_or_data_key() {
    // The context {pb:kind, pb:tenant, pb:seq} is bound; envelope names the tenant's KMS key and alg
    let w = World::new();
    let t: TenantId = Hash32::of(b"tenant");
    let cipher = EnvelopeCipher::new(&w.kms);
    let (stored, arn, _) = block_on(cipher.encrypt(&t, 2, None, b"pt")).unwrap();
    let rejected = |r: Result<(Vec<u8>, String, Vec<crate::ports::KmsReceipt>), CipherError>| {
        matches!(r, Err(CipherError::Rejected { .. }))
    };
    assert!(
        rejected(block_on(cipher.decrypt(
            &t,
            3,
            std::slice::from_ref(&arn),
            &stored
        ))),
        "other version"
    );
    assert!(
        rejected(block_on(cipher.decrypt(
            &Hash32::of(b"other"),
            2,
            std::slice::from_ref(&arn),
            &stored
        ))),
        "other tenant"
    );
    let obj: EncryptedObject = serde_json::from_slice(&stored).unwrap();
    let mut other_key = obj.clone();
    other_key.kms_key_arn = "arn:aws:kms:eu-central-1:000000000000:key/someone-else".into();
    assert!(
        rejected(block_on(cipher.decrypt(
            &t,
            2,
            std::slice::from_ref(&arn),
            &canonical(&other_key)
        ))),
        "other KMS key than the tenant's"
    );
    assert!(
        rejected(block_on(cipher.decrypt(&t, 2, &[], &canonical(&other_key)))),
        "data key bound to the original key"
    );
    let mut alg = obj.clone();
    alg.alg = "AES-128-GCM".into();
    assert!(
        rejected(block_on(cipher.decrypt(
            &t,
            2,
            std::slice::from_ref(&arn),
            &canonical(&alg)
        ))),
        "other algorithm"
    );
    let mut edk = obj.clone();
    let mut k = edk.encrypted_data_key.decode().unwrap();
    k[0] ^= 1;
    edk.encrypted_data_key = B64u::encode(&k);
    assert!(
        rejected(block_on(cipher.decrypt(
            &t,
            2,
            std::slice::from_ref(&arn),
            &canonical(&edk)
        ))),
        "tampered data key: KMS refuses (Rejected, not Unavailable)"
    );
    w.kms.down.store(true, Ordering::SeqCst);
    assert!(
        matches!(
            block_on(cipher.decrypt(&t, 2, std::slice::from_ref(&arn), &stored)),
            Err(CipherError::Unavailable { .. })
        ),
        "unreachable KMS is Unavailable (refuse, not stop)"
    );
}

#[test]
fn spec_records_if_none_match_race_on_create_and_append() {
    // Writes only with If-None-Match: *; one first registration per identity
    let w = World::new();
    let c1 = passkey(1);
    let f1 = first_identity(&c1, HOST, "code-1", w.now());
    let id = f1.record.identity.clone();
    // Another box registers the same identity just before our PUT.
    w.store.rival_next_put(&canonical(&box_sign(&w, &f1)), true);
    let acc = accepted_for(
        f1.record.cause.clone(),
        id.clone(),
        "registration",
        head_of(&f1),
    );
    assert_eq!(
        block_on(w.boot().env().create_identity(&fw(&f1, acc), tn(NOW))),
        Err(RuleBookError::RecordExists(id.clone()))
    );
    let mine = add_passkey_file(&w, &c1, &f1.record, &passkey(2), true);
    let theirs = add_passkey_file(&w, &c1, &f1.record, &passkey(3), true);
    w.store
        .rival_next_put(&canonical(&box_sign(&w, &theirs)), true);
    assert_eq!(
        append(&w, &mine),
        Err(RuleBookError::VersionTaken { version: 2 })
    );
    let chain: Vec<IdentityRecord> = block_on(w.boot().env().identity_chain(&id))
        .unwrap()
        .into_iter()
        .map(|s| s.record)
        .collect();
    assert_eq!(
        chain,
        vec![f1.record, theirs.record],
        "chain intact; the race winner stands"
    );
}

#[test]
fn spec_records_first_is_seq1_and_append_needs_existing_subject() {
    // Numbered chains start at 1; append only to an existing chain
    let w = World::new();
    let c = passkey(1);
    let f1 = first_identity(&c, HOST, "code-1", w.now());
    let f2 = add_passkey_file(&w, &c, &f1.record, &passkey(2), true);
    assert_eq!(
        append(&w, &f2),
        Err(RuleBookError::UnknownIdentity(f1.record.identity.clone()))
    );
    assert!(w.store.keys().is_empty());
    // Key chains: seq 1 is checked here, not by the verifier.
    let (kc, r) = w.person(3);
    let mut k = new_key(&r, w.now());
    k.seq = 2;
    k.prev_hash = Some(Hash32::of(b"prev"));
    let f = key_file(None, k, key_stmt(&w, &r, &kc, connect_body()));
    let acc = accepted_for(
        f.record.cause.clone(),
        r.identity.clone(),
        "key",
        head_of(&f),
    );
    assert_eq!(
        block_on(w.boot().env().create_key(&f, acc, tn(w.now()))),
        Err(RuleBookError::InvalidRecord(
            "first record must be seq 1 without prev_hash".into()
        ))
    );
    assert!(!w.store.keys().iter().any(|k| k.starts_with("keys/")));
}

#[test]
fn spec_records_record_filed_under_other_subject_or_non_canonical_detected() {
    // Under identities/<identity>/<seq>, the object must belong to its name; canonical JSON
    let w = World::new();
    let (c1, ra) = w.person(1);
    let other: IdentityId = Hash32::of(b"other identity");
    w.store.force_put(
        &identity_key(&other, 1),
        &w.store.read(&identity_key(&ra.identity, 1)).unwrap(),
    );
    assert_eq!(
        stop_at(block_on(w.boot().env().identity_chain(&other)).unwrap_err()),
        (StopReason::BrokenChain, 1)
    );

    let f2 = add_passkey_file(&w, &c1, &ra, &passkey(2), true);
    w.store.force_put(
        &identity_key(&ra.identity, 2),
        &serde_json::to_vec_pretty(&f2).unwrap(),
    );
    let e = block_on(w.boot().env().identity_chain(&ra.identity)).unwrap_err();
    assert_eq!(stop_detail(e.clone()), "not canonical JSON");
    assert_eq!(stop_at(e), (StopReason::Unreadable, 2));
}

#[test]
fn spec_records_s3_unreachable_refuses() {
    // An unreachable dependency → 503 (refuse), never a broken-chain verdict
    let w = World::new();
    let (c1, r1) = w.person(1);
    let kf = key_file(
        None,
        new_key(&r1, w.now()),
        key_stmt(&w, &r1, &c1, connect_body()),
    );
    w.store.down.store(true, Ordering::SeqCst);
    assert!(matches!(
        block_on(w.boot().env().identity_chain(&r1.identity)),
        Err(RuleBookError::S3Unavailable(_))
    ));
    assert!(matches!(
        append(&w, &add_passkey_file(&w, &c1, &r1, &passkey(2), true)),
        Err(RuleBookError::S3Unavailable(_))
    ));
    let f2 = first_identity(&passkey(2), HOST, "code-2", w.now());
    let acc = accepted_for(
        f2.record.cause.clone(),
        f2.record.identity.clone(),
        "registration",
        head_of(&f2),
    );
    assert!(matches!(
        block_on(w.boot().env().create_identity(&fw(&f2, acc), tn(NOW))),
        Err(RuleBookError::S3Unavailable(_))
    ));
    assert!(matches!(
        key_put(&w, &kf),
        Err(RuleBookError::S3Unavailable(_))
    ));
    assert!(w.stops().is_empty());
}

#[test]
fn spec_records_time_never_goes_backwards() {
    // Chained records: `at` is monotonic per subject (key records; identity records are
    // checked by keys-passkeys behind the verifier)
    let w = World::new();
    // A real fund whose approver, person 1, owns the key: an attach needs one.
    let (fund, _, c, r) = tenant_with(&w, 1);
    let k1 = key_file(
        None,
        new_key(&r, w.now()),
        key_stmt(&w, &r, &c, connect_body()),
    );
    key_put(&w, &k1).unwrap();
    let attach = key_stmt(
        &w,
        &r,
        &c,
        StatementBody::AttachToTenant {
            key_ref: k1.record.key_ref.clone(),
            tenant: fund.clone(),
        },
    );
    let mut base = k1.record.clone();
    base.tenant = Some(fund.clone());
    base.at = k1.record.at - 1;
    assert_eq!(
        key_put(&w, &key_file(Some(&k1.record), base, attach)),
        Err(RuleBookError::InvalidRecord(
            "time must not go backwards".into()
        ))
    );
}

// ================================================================ gaps in the new behaviour

fn key_path(key_ref: &KeyRef, seq: u64) -> String {
    format!("keys/{}/{seq:012}.json", key_ref.0)
}

fn verification(trade_only: bool, withdrawals_disabled: bool, ips: &[&str]) -> KeyVerification {
    KeyVerification {
        source_ip_refused: false,
        trade_only,
        withdrawals_disabled,
        ip_restricted: Some(!ips.is_empty()),
        ip_locked_to: ips.iter().map(|s| s.to_string()).collect(),
        checked_at: NOW,
    }
}

fn passing() -> KeyVerification {
    verification(true, true, &["203.0.113.7"])
}

static BOX_SEQ: AtomicU64 = AtomicU64::new(1);

/// A box `KeyCheck` record made at `at`; FakeBoxRecords accepts it iff `sig` is `b"fake-box"`.
fn box_check_at(
    key_ref: &KeyRef,
    of: &KeyRecord,
    mut verification: KeyVerification,
    sig: &[u8],
    at: i64,
) -> BoxRecord {
    verification.checked_at = at;
    BoxRecord {
        v: 1,
        at,
        box_pcr0: "0".repeat(96),
        boot_id: B64u::encode(&[1u8; 16]),
        seq: BOX_SEQ.fetch_add(1, Ordering::SeqCst),
        record_key_id: Hash32::of(b"record key"),
        tenant: None,
        identity: None,
        body: RecordBody::KeyCheck {
            key_ref: key_ref.clone(),
            // The key check names the version it checked.
            exchange_key_id: of.exchange_key_id.clone().unwrap(),
            checked_seq: of.seq,
            verification,
        },
        sig: B64u::encode(sig),
    }
}

/// The key record a box check produces on top of `prev`: a check of `key_ref` made just after
/// `prev` (records.rs: a check must not predate the version it moves forward).
fn checked(
    prev: &KeyRecord,
    key_ref: &KeyRef,
    v: KeyVerification,
    sig: &[u8],
    status: KeyStatus,
) -> KeyRecordFile {
    checked_with(
        prev,
        box_check_at(key_ref, prev, v, sig, prev.at + 1),
        status,
    )
}

fn checked_with(prev: &KeyRecord, record: BoxRecord, status: KeyStatus) -> KeyRecordFile {
    let mut r = prev.clone();
    r.seq = prev.seq + 1;
    r.at = record.at;
    r.prev_hash = Some(canonical_hash(prev).unwrap());
    r.cause = canonical_hash(&record).unwrap();
    if let RecordBody::KeyCheck { verification, .. } = &record.body {
        r.verification = Some(verification.clone());
    }
    r.status = status;
    KeyRecordFile {
        box_signature: None,
        record: r,
        proof: KeyProof::BoxCheck { record },
    }
}

fn connected(w: &World, c: &Credential, r: &IdentityRecord) -> KeyRecordFile {
    let f = key_file(None, new_key(r, w.now()), key_stmt(w, r, c, connect_body()));
    key_put(w, &f).unwrap();
    f
}

#[test]
fn spec_rulebook_on_switch_stored_before_the_stop_does_not_clear_it() {
    // Only an on_switch whose S3 stored time is later than the stop record's `at` clears it
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    w.switches
        .switch_on(SwitchScope::Tenant { tenant: t.clone() });
    let k2 = rulebook_key(&t, 2);
    let bytes = w.store.read(&k2).unwrap();
    w.store.force_put(&k2, &bytes);
    let s = w.boot();
    assert_eq!(
        stop_at(w.refresh(&s, &t).unwrap_err()),
        (StopReason::Duplicate, 2)
    );
    w.store.purge(&k2);
    w.store.force_put(&k2, &bytes);
    assert_eq!(
        stop_at(w.refresh(&s, &t).unwrap_err()),
        (StopReason::Duplicate, 2),
        "same process"
    );
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Duplicate, 2),
        "after a restart"
    );
    w.switches
        .switch_on(SwitchScope::Tenant { tenant: t.clone() });
    assert_eq!(w.refresh(&w.boot(), &t).unwrap().version, 2);
}

#[test]
fn spec_rulebook_switch_reader_unreachable_refuses_stopped_tenant() {
    // Clearing is decided by the release log; unreachable → refuse, never clear
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    let k2 = rulebook_key(&t, 2);
    let bytes = w.store.read(&k2).unwrap();
    w.store.force_put(&k2, &bytes);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Duplicate, 2)
    );
    w.store.purge(&k2);
    w.store.force_put(&k2, &bytes);
    w.switches
        .switch_on(SwitchScope::Tenant { tenant: t.clone() });
    w.switches.down.store(true, Ordering::SeqCst);
    let s = w.boot();
    let e = w.refresh(&s, &t).unwrap_err();
    assert!(matches!(e, RuleBookError::S3Unavailable(_)), "{e:?}");
    assert_eq!(e.refusal(), RefusalReason::S3Unavailable);
    assert_eq!(
        s.stopped(&t).map(|x| x.reason),
        Some(StopReason::Duplicate),
        "an unreadable release log does not clear the stop"
    );
    assert_eq!(w.stops().len(), 1, "and is not a new stop");
    w.switches.down.store(false, Ordering::SeqCst);
    assert_eq!(w.refresh(&s, &t).unwrap().version, 2);
    assert_eq!(s.stopped(&t), None);
}

#[test]
fn spec_identity_stop_cleared_only_by_identity_scope_on_switch_after_stop() {
    // SwitchScope::Identity (contracts-v0.7)
    let w = World::new();
    let (_, r1) = w.person(1);
    let id = r1.identity.clone();
    w.switches.switch_on(SwitchScope::Identity {
        identity: id.clone(),
    });
    let k = identity_key(&id, 1);
    let bytes = w.store.read(&k).unwrap();
    w.store.force_put(&k, &bytes);
    assert_eq!(
        stop_at(block_on(w.boot().env().identity_chain(&id)).unwrap_err()),
        (StopReason::Duplicate, 1)
    );
    w.store.purge(&k);
    w.store.force_put(&k, &bytes);
    assert_eq!(
        stop_at(block_on(w.boot().env().identity_chain(&id)).unwrap_err()),
        (StopReason::Duplicate, 1),
        "an on_switch stored before the stop does not count"
    );
    w.switches
        .switch_on(SwitchScope::Tenant { tenant: id.clone() });
    w.switches.switch_on(SwitchScope::Account {
        key_ref: id.clone(),
    });
    assert_eq!(
        stop_at(block_on(w.boot().env().identity_chain(&id)).unwrap_err()),
        (StopReason::Duplicate, 1),
        "other scopes with the same hash do not count"
    );
    w.switches.switch_on(SwitchScope::Identity {
        identity: id.clone(),
    });
    assert_eq!(
        block_on(w.boot().env().identity_chain(&id)).unwrap().len(),
        1
    );
}

#[test]
fn spec_rulebook_ambiguous_put_with_other_bytes_is_version_taken() {
    // No reply: the re-read finds different bytes → not written; no ledger record;
    // ports::StatementVerifier::release for the approvals
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let s = w.boot();
    w.refresh(&s, &t).unwrap();
    let mut rival = successor(&v1);
    rival.defaults.max_order_notional_usd = Some(Decimal("7".into()));
    let theirs = sealed(
        &w,
        &t,
        2,
        &w.kms.alias(&t).unwrap(),
        &canonical(&file(rival.clone(), vec![approve(&w, &c, &r, &rival)])),
    );
    w.store.rival_next_put(&theirs, false);
    let v2 = successor(&v1);
    let a = approve(&w, &c, &r, &v2);
    let sh = a.statement.hash().unwrap();
    assert_eq!(
        w.submit(&s, &file(v2.clone(), vec![a])),
        Err(RuleBookError::VersionTaken { version: 2 })
    );
    assert_eq!(*w.verifier.released.lock().unwrap(), vec![sh.clone()]);
    assert!(!w.ledger.bodies().iter().any(|b| matches!(b, RecordBody::StatementAccepted { statement_hash, .. } if *statement_hash == sh)));
    let ours = v2.hash().unwrap();
    assert!(!w.ledger.bodies().iter().any(|b| matches!(b, RecordBody::EnforcingVersion { rulebook_hash, .. } if *rulebook_hash == ours)));
    assert_eq!(w.refresh(&s, &t).unwrap(), rival);
    assert_eq!(s.stopped(&t), None);
}

#[test]
fn spec_rulebook_failed_write_releases_replay_claims() {
    // ports::StatementVerifier::release; a statement that was not written never gets
    // StatementAccepted, so the same signed file may be submitted again (replay = recorded)
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let s = w.boot();
    let v2 = successor(&v1);
    let f = file(v2.clone(), vec![approve(&w, &c, &r, &v2)]);
    let sh = f.approvals[0].statement.hash().unwrap();
    w.refresh(&s, &t).unwrap(); // loaded: the next submit needs KMS only for the write
    w.kms.down.store(true, Ordering::SeqCst);
    assert!(matches!(
        w.submit(&s, &f),
        Err(RuleBookError::KmsUnavailable(_))
    ));
    assert_eq!(*w.verifier.released.lock().unwrap(), vec![sh.clone()]);
    w.kms.down.store(false, Ordering::SeqCst);
    w.store.fail_next_put(false);
    assert!(matches!(
        w.submit(&s, &f),
        Err(RuleBookError::S3Unavailable(_))
    ));
    assert_eq!(
        *w.verifier.released.lock().unwrap(),
        vec![sh.clone(), sh.clone()]
    );
    assert_eq!(w.submit(&s, &f).unwrap().version, 2);
    assert_eq!(
        w.verifier.released.lock().unwrap().len(),
        2,
        "a written version keeps its claim"
    );
    assert_eq!(w.refresh(&w.boot(), &t).unwrap(), v2);
}

#[test]
fn spec_rulebook_refused_file_gives_back_replay_claims_of_its_valid_approvals() {
    // A refused file gives back the replay claims of its valid approvals; ports::StatementVerifier::release
    let w = World::new();
    let (c1, r1) = w.person(1);
    let (c2, r2) = w.person(2);
    let rb = genesis(&[&r1, &r2], 2);
    let s = w.boot();
    let a1 = approve(&w, &c1, &r1, &rb);
    assert_eq!(
        w.submit(&s, &file(rb.clone(), vec![a1.clone()])),
        Err(RuleBookError::ThresholdNotMet { need: 2, got: 1 })
    );
    assert_eq!(
        w.submit(&s, &file(rb.clone(), vec![a1, approve(&w, &c2, &r2, &rb)]))
            .map(|a| a.version),
        Ok(1)
    );
}

#[test]
fn spec_rulebook_s3_written_before_head_records() {
    // S3 first, then StatementAccepted { head }, then EnforcingVersion (same clock)
    let w = World::new();
    let (t, _, c1, r1) = tenant_with(&w, 2);
    let s3 = s3_at(&w, &rulebook_key(&t, 2));
    let sa = ledger_at(
        &w,
        |b| matches!(b, RecordBody::StatementAccepted { head: Some(h), .. } if h.chain == "rulebook" && h.seq == 2),
    );
    let ev = ledger_at(
        &w,
        |b| matches!(b, RecordBody::EnforcingVersion { version, .. } if *version == 2),
    );
    assert!(s3 < sa && sa < ev, "{s3} < {sa} < {ev}");
    // Identity chains too.
    add_passkey(&w, &c1, &r1, &passkey(2));
    let s3 = s3_at(&w, &identity_key(&r1.identity, 2));
    let sa = ledger_at(
        &w,
        |b| matches!(b, RecordBody::StatementAccepted { head: Some(h), .. } if h.chain == "identity" && h.seq == 2),
    );
    assert!(s3 < sa, "{s3} < {sa}");
}

#[test]
fn spec_keys_rollback_hidden_newest_record_stops_key() {
    // Rollback for key chains: an S3 head behind the ledger's head → Rollback stop
    for restart in [true, false] {
        let w = World::new();
        // A real fund whose approver, person 1, owns the key: an attach needs one.
        let (fund, _, c, r) = tenant_with(&w, 1);
        let k1 = connected(&w, &c, &r);
        let key_ref = k1.record.key_ref.clone();
        let attach = key_stmt(
            &w,
            &r,
            &c,
            StatementBody::AttachToTenant {
                key_ref: key_ref.clone(),
                tenant: fund.clone(),
            },
        );
        let mut base = k1.record.clone();
        base.tenant = Some(fund.clone());
        key_put(&w, &key_file(Some(&k1.record), base, attach)).unwrap();
        let b = w.boot();
        assert_eq!(
            block_on(b.env().key_chain(&key_ref, &r.identity))
                .unwrap()
                .len(),
            2
        );
        w.store.purge(&key_path(&key_ref, 2));
        let reader = if restart { w.boot() } else { b };
        assert_eq!(
            stop_at(block_on(reader.env().key_chain(&key_ref, &r.identity)).unwrap_err()),
            (StopReason::Rollback, 2),
            "restart = {restart}"
        );
        assert_eq!(
            w.stops(),
            vec![RecordBody::ChainStopped {
                log_seq: 1,
                head: RecordHead {
                    chain: "key".into(),
                    id: key_ref.clone(),
                    seq: 2
                },
                reason: StopReason::Rollback
            }]
        );
    }
}

#[test]
fn spec_keys_box_check_proofs() {
    // Key chains: a box-signed KeyCheck under a pinned record key; Active only if the key
    // is trade-only, withdrawals are disabled and it is IP-locked
    let w = World::new();
    let (c, r) = w.person(1);
    let k1 = connected(&w, &c, &r);
    let key_ref = k1.record.key_ref.clone();
    // A box check cannot start a key.
    let rec = box_check_at(&key_ref, &k1.record, passing(), b"fake-box", w.now());
    let mut start = new_key(&r, w.now());
    start.cause = canonical_hash(&rec).unwrap();
    let start = KeyRecordFile {
        box_signature: None,
        record: start,
        proof: KeyProof::BoxCheck { record: rec },
    };
    let acc = accepted_for(
        start.record.cause.clone(),
        r.identity.clone(),
        "key",
        head_of(&start),
    );
    assert_eq!(
        block_on(w.boot().env().create_key(&start, acc, tn(w.now()))),
        Err(RuleBookError::InvalidRecord(
            "a box check cannot start a key".into()
        ))
    );
    // Not signed under a pinned record key.
    let forged = checked(
        &k1.record,
        &key_ref,
        passing(),
        b"forged",
        KeyStatus::Active,
    );
    assert!(matches!(
        key_put(&w, &forged),
        Err(RuleBookError::InvalidRecord(d)) if d.starts_with("box record refused")
    ));
    // A check of another key.
    let other = checked(
        &k1.record,
        &Hash32::of(b"another key"),
        passing(),
        b"fake-box",
        KeyStatus::Active,
    );
    assert_eq!(
        key_put(&w, &other),
        Err(RuleBookError::InvalidRecord(
            "box record is not a key check of this key version".into()
        ))
    );
    // Active needs all three properties.
    for (what, v) in [
        ("trade_only", verification(false, true, &["203.0.113.7"])),
        (
            "withdrawals_disabled",
            verification(true, false, &["203.0.113.7"]),
        ),
        ("ip_locked_to", verification(true, true, &[])),
    ] {
        let f = checked(&k1.record, &key_ref, v, b"fake-box", KeyStatus::Active);
        assert_eq!(
            key_put(&w, &f),
            Err(RuleBookError::InvalidRecord(
                "record differs from the box check (status or other fields)".into()
            )),
            "{what}"
        );
    }
    // A failing check may be recorded as Refused, never left Pending.
    let pending = checked(
        &k1.record,
        &key_ref,
        verification(false, true, &[]),
        b"fake-box",
        KeyStatus::PendingVerification,
    );
    assert!(matches!(
        key_put(&w, &pending),
        Err(RuleBookError::InvalidRecord(_))
    ));
    let k2 = checked(
        &k1.record,
        &key_ref,
        verification(false, true, &[]),
        b"fake-box",
        KeyStatus::Refused {
            reason: "not trade-only".into(),
        },
    );
    key_put(&w, &k2).unwrap();
    let k3 = checked(
        &k2.record,
        &key_ref,
        passing(),
        b"fake-box",
        KeyStatus::Active,
    );
    key_put(&w, &k3).unwrap();
    let chain = block_on(w.boot().env().key_chain(&key_ref, &r.identity)).unwrap();
    assert_eq!(
        chain
            .iter()
            .map(|s| s.record.status.clone())
            .collect::<Vec<_>>(),
        vec![
            KeyStatus::PendingVerification,
            KeyStatus::Refused {
                reason: "not trade-only".into()
            },
            KeyStatus::Active
        ]
    );
    // A forged box check planted in S3 stops the key.
    let planted = checked(
        &k3.record,
        &key_ref,
        passing(),
        b"forged",
        KeyStatus::Active,
    );
    w.store
        .force_put(&key_path(&key_ref, 4), &canonical(&planted));
    assert_eq!(
        stop_at(block_on(w.boot().env().key_chain(&key_ref, &r.identity)).unwrap_err()),
        (StopReason::InvalidProof, 4)
    );
}

#[test]
fn spec_keys_replace_and_remove_transitions_and_removed_is_final() {
    // Key chains: replacing or removing a key takes signed statements
    let w = World::new();
    let (c, r) = w.person(1);
    let k1 = connected(&w, &c, &r);
    let key_ref = k1.record.key_ref.clone();
    let k2 = checked(
        &k1.record,
        &key_ref,
        passing(),
        b"fake-box",
        KeyStatus::Active,
    );
    key_put(&w, &k2).unwrap();
    // ReplaceKey: new intake / spec / exchange key id, verification reset, pending again.
    let replace = key_stmt(
        &w,
        &r,
        &c,
        StatementBody::ReplaceKey {
            key_ref: key_ref.clone(),
            intake: KeyIntake::Pasted,
            key_spec: KeySpec::Ed25519,
            exchange_key_id: Some("pub-2".into()),
        },
    );
    let mut base = k2.record.clone();
    base.intake = KeyIntake::Pasted;
    base.key_spec = KeySpec::Ed25519;
    base.exchange_key_id = Some("pub-2".into());
    base.verification = None;
    base.status = KeyStatus::PendingVerification;
    base.at = k2.record.at + 10;
    let differs = || -> Result<(), RuleBookError> {
        Err(RuleBookError::InvalidRecord(
            "record differs from the replace statement".into(),
        ))
    };
    let mut still_active = base.clone();
    still_active.status = KeyStatus::Active;
    still_active.verification = k2.record.verification.clone();
    assert_eq!(
        key_put(
            &w,
            &key_file(Some(&k2.record), still_active, replace.clone())
        ),
        differs(),
        "keeps the old verification"
    );
    let mut other_exchange = base.clone();
    other_exchange.exchange = Exchange::Okx;
    assert_eq!(
        key_put(
            &w,
            &key_file(Some(&k2.record), other_exchange, replace.clone())
        ),
        differs(),
        "changes a field the statement does not name"
    );
    let other_ref = key_stmt(
        &w,
        &r,
        &c,
        StatementBody::ReplaceKey {
            key_ref: Hash32::of(b"another key"),
            intake: KeyIntake::Pasted,
            key_spec: KeySpec::Ed25519,
            exchange_key_id: Some("pub-2".into()),
        },
    );
    assert_eq!(
        key_put(&w, &key_file(Some(&k2.record), base.clone(), other_ref)),
        differs(),
        "names another key"
    );
    let k3 = key_file(Some(&k2.record), base, replace);
    key_put(&w, &k3).unwrap();
    // A passing check made before the replacement (for the old api key) cannot activate the new one.
    let mut stale = checked_with(
        &k3.record,
        box_check_at(
            &key_ref,
            &k2.record,
            passing(),
            b"fake-box",
            k2.record.at + 1,
        ),
        KeyStatus::Active,
    );
    stale.record.at = k3.record.at + 1;
    // It names the old version (k2), so the key-check binding refuses it (before the time check).
    assert_eq!(
        key_put(&w, &stale),
        Err(RuleBookError::InvalidRecord(
            "box record is not a key check of this key version".into()
        ))
    );
    // RemoveKey changes only the status.
    let remove = key_stmt(
        &w,
        &r,
        &c,
        StatementBody::RemoveKey {
            key_ref: key_ref.clone(),
        },
    );
    let mut base = k3.record.clone();
    base.status = KeyStatus::Removed;
    let mut detached_too = base.clone();
    detached_too.exchange_key_id = Some("pub-3".into());
    assert_eq!(
        key_put(
            &w,
            &key_file(Some(&k3.record), detached_too, remove.clone())
        ),
        Err(RuleBookError::InvalidRecord(
            "record differs from the remove statement".into()
        ))
    );
    let k4 = key_file(Some(&k3.record), base, remove);
    key_put(&w, &k4).unwrap();
    // Removed is final: no statement and no box check moves it.
    let final_: Result<(), RuleBookError> = Err(RuleBookError::InvalidRecord(
        "a removed key takes no further records".into(),
    ));
    let again = key_stmt(
        &w,
        &r,
        &c,
        StatementBody::ReplaceKey {
            key_ref: key_ref.clone(),
            intake: KeyIntake::BringYourOwn,
            key_spec: KeySpec::Rsa2048,
            exchange_key_id: Some("pub-4".into()),
        },
    );
    let mut base = k4.record.clone();
    base.intake = KeyIntake::BringYourOwn;
    base.key_spec = KeySpec::Rsa2048;
    base.exchange_key_id = Some("pub-4".into());
    base.status = KeyStatus::PendingVerification;
    let revive = key_file(Some(&k4.record), base, again);
    assert_eq!(key_put(&w, &revive), final_);
    let check = checked(
        &k4.record,
        &key_ref,
        passing(),
        b"fake-box",
        KeyStatus::Active,
    );
    assert_eq!(key_put(&w, &check), final_);
    assert_eq!(
        block_on(w.boot().env().key_chain(&key_ref, &r.identity))
            .unwrap()
            .last()
            .unwrap()
            .record
            .status,
        KeyStatus::Removed
    );
    // Planted past the removal: the key stops.
    w.store
        .force_put(&key_path(&key_ref, 5), &canonical(&revive));
    assert_eq!(
        stop_at(block_on(w.boot().env().key_chain(&key_ref, &r.identity)).unwrap_err()),
        (StopReason::InvalidProof, 5)
    );
}

#[test]
fn spec_rulebook_mode_c_key_is_used_exactly() {
    // RuleBook::rulebook_kms_key_arn (contracts-v0.5): the mode C ARN set in version 1
    // encrypts every version; the box creates no key of its own
    const MODE_C: &str = "arn:aws:kms:eu-west-1:111122223333:key/tenant-own";
    let w = World::new();
    let (c, r) = w.person(1);
    // Mode C keys come from configuration, per keys host.
    w.mode_c_keys
        .lock()
        .unwrap()
        .insert(HOST.into(), MODE_C.into());
    let s = w.boot();
    let mut v1 = genesis(&[&r], 1);
    v1.rulebook_kms_key_arn = Some(MODE_C.into());
    let t = w
        .submit(&s, &file(v1.clone(), vec![approve(&w, &c, &r, &v1)]))
        .unwrap()
        .tenant;
    let v2 = successor(&v1);
    w.submit(&s, &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    for n in 1..=2 {
        assert_eq!(envelope(&w, &t, n).kms_key_arn, MODE_C, "version {n}");
    }
    assert!(!w.ledger.bodies().iter().any(|b| matches!(
        b,
        RecordBody::KmsCall {
            op: KmsOp::CreateKey,
            ..
        }
    )));
    assert_eq!(w.refresh(&w.boot(), &t).unwrap(), v2);
    // A version under any other key, even one KMS will decrypt, stops the tenant.
    let v3 = successor(&v2);
    let bytes = sealed(
        &w,
        &t,
        3,
        "arn:aws:kms:eu-west-1:111122223333:key/other",
        &canonical(&file(v3.clone(), vec![approve(&w, &c, &r, &v3)])),
    );
    w.store.force_put(&rulebook_key(&t, 3), &bytes);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Unreadable, 3)
    );
}

fn kms_decrypts(w: &World) -> usize {
    w.ledger
        .bodies()
        .iter()
        .filter(|b| {
            matches!(
                b,
                RecordBody::KmsCall {
                    op: KmsOp::Decrypt,
                    ..
                }
            )
        })
        .count()
}

#[test]
fn spec_rulebook_version_1_under_a_foreign_mode_a_key_stops_tenant() {
    // A mode A version 1 must be under the box's key for this tenant (alias, checked);
    // the key never comes from the unsigned envelope, so KMS is not even asked
    let foreign = "arn:aws:kms:eu-central-1:000000000000:key/a-someone-else";
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    w.store.purge(&rulebook_key(&t, 1));
    let bytes = sealed(
        &w,
        &t,
        1,
        foreign,
        &canonical(&file(v1.clone(), vec![approve(&w, &c, &r, &v1)])),
    );
    w.store.force_put(&rulebook_key(&t, 1), &bytes);
    let decrypts = kms_decrypts(&w);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Unreadable, 1)
    );
    assert_eq!(
        kms_decrypts(&w),
        decrypts,
        "no Decrypt under the foreign key"
    );
    // A tenant this box never created a key for.
    let (c2, r2) = w.person(2);
    let mut g = genesis(&[&r2], 1);
    g.tenant_name = "Planted Fund".into();
    let t2 = g.hash().unwrap();
    let bytes = sealed(
        &w,
        &t2,
        1,
        foreign,
        &canonical(&file(g.clone(), vec![approve(&w, &c2, &r2, &g)])),
    );
    w.store.force_put(&rulebook_key(&t2, 1), &bytes);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t2).unwrap_err()),
        (StopReason::Unreadable, 1)
    );
}

#[test]
fn spec_rulebook_ledger_reader_unreachable_at_first_use_refuses_without_stopping() {
    // The ledger head is checked before a chain's first use (LedgerReader); as in the freshness check
    // (a dependency outage refuses, never stops)
    let w = World::new();
    let (t, _, _, r) = tenant_with(&w, 1);
    w.ledger.reads_down.store(true, Ordering::SeqCst);
    let s = w.boot();
    let e = w.refresh(&s, &t).unwrap_err();
    assert!(matches!(e, RuleBookError::LedgerUnavailable(_)), "{e:?}");
    assert_eq!(e.refusal(), RefusalReason::LedgerUnavailable);
    assert!(matches!(
        block_on(s.env().identity_chain(&r.identity)),
        Err(RuleBookError::LedgerUnavailable(_))
    ));
    assert_eq!(s.stopped(&t), None);
    assert!(w.stops().is_empty());
    w.ledger.reads_down.store(false, Ordering::SeqCst);
    assert_eq!(w.refresh(&s, &t).unwrap().version, 1);
}

#[test]
fn spec_box_check3_concurrent_refresh_never_regresses_version() {
    // Freshness check before every order; service.rs: a result is committed only if it moves the tenant forward
    use std::sync::atomic::AtomicBool;
    const LAST: u64 = 6;
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let b = w.boot();
    w.refresh(&b, &t).unwrap();
    let done = AtomicBool::new(false);
    let (w, b, t, done) = (&w, &b, &t, &done);
    let (last, seen) = std::thread::scope(|s| {
        let writer = s.spawn(move || {
            let other = w.boot();
            let mut rb = v1.clone();
            for _ in 1..LAST {
                rb = successor(&rb);
                w.submit(&other, &file(rb.clone(), vec![approve(w, &c, &r, &rb)]))
                    .unwrap();
            }
            done.store(true, Ordering::SeqCst);
            rb
        });
        let readers: Vec<_> = (0..2)
            .map(|_| {
                s.spawn(move || {
                    let mut got = Vec::new();
                    for _ in 0..100_000 {
                        let finished = done.load(Ordering::SeqCst);
                        got.push(w.refresh(b, t).unwrap().version);
                        if finished {
                            break;
                        }
                    }
                    got
                })
            })
            .collect();
        let last = writer.join().unwrap();
        let seen: Vec<Vec<u64>> = readers.into_iter().map(|h| h.join().unwrap()).collect();
        (last, seen)
    });
    for got in &seen {
        assert!(got.windows(2).all(|p| p[0] <= p[1]), "regressed: {got:?}");
        assert_eq!(*got.last().unwrap(), LAST, "{got:?}");
    }
    assert_eq!(w.refresh(b, t).unwrap(), last);
    assert_eq!(b.stopped(t), None);
    assert!(w.stops().is_empty());
}

#[test]
fn spec_identity_recreate_after_hard_delete_is_rollback() {
    // One first registration per identity, ever; a subject the box's ledger
    // names but S3 no longer holds was hard-deleted → Rollback, not a new identity
    let w = World::new();
    let (c, r1) = w.person(1);
    w.store.purge(&identity_key(&r1.identity, 1));
    let again = first_identity(&c, HOST, "new code", w.now());
    let acc = accepted_for(
        again.record.cause.clone(),
        again.record.identity.clone(),
        "registration",
        head_of(&again),
    );
    assert_eq!(
        stop_at(block_on(w.boot().env().create_identity(&fw(&again, acc), tn(NOW))).unwrap_err()),
        (StopReason::Rollback, 1)
    );
    assert!(w.store.read(&identity_key(&r1.identity, 1)).is_none());
}

#[test]
fn spec_records_head_record_must_name_cause_and_owner() {
    // The head record names exactly this write: chain, seq, cause and owner
    let w = World::new();
    let f = first_identity(&passkey(1), HOST, "code", w.now());
    let want = Err(RuleBookError::InvalidRecord(
        "head record must be StatementAccepted naming this write, its cause and owner".into(),
    ));
    let other_cause = accepted_for(
        Hash32::of(b"another statement"),
        f.record.identity.clone(),
        "registration",
        head_of(&f),
    );
    assert_eq!(
        block_on(
            w.boot()
                .env()
                .create_identity(&fw(&f, other_cause), tn(NOW))
        ),
        want
    );
    let other_owner = accepted_for(
        f.record.cause.clone(),
        Hash32::of(b"someone else"),
        "registration",
        head_of(&f),
    );
    assert_eq!(
        block_on(
            w.boot()
                .env()
                .create_identity(&fw(&f, other_owner), tn(NOW))
        ),
        want
    );
    assert!(w.store.keys().is_empty(), "checked before the S3 write");
}

#[test]

fn spec_rulebook_refusal_releases_only_claims_this_call_made() {
    // ports::StatementVerifier::release: "a Live verification claimed this statement's replay slot,
    // but the change was not written: give the slot back". A claim held by another in-flight
    // submission of the same approval (a PB retry) is not this call's to give back.
    let w = World::new();
    let (c, r) = w.person(1);
    let rb = genesis(&[&r], 1);
    let a = approve(&w, &c, &r, &rb);
    // The first submission has verified the approval and is still writing.
    crate::ports::StatementVerifier::verify_live(&w.verifier, &a, &vec![r.clone()], tn(w.now()))
        .unwrap();
    assert_eq!(
        w.submit(&w.boot(), &file(rb.clone(), vec![a.clone()])),
        Err(RuleBookError::Statement(StatementRefusal::NonceReused))
    );
    assert_eq!(
        *w.verifier.released.lock().unwrap(),
        Vec::<Hash32>::new(),
        "this call claimed nothing"
    );
}

#[test]
fn spec_keys_stop_and_rollback_survive_restart_via_owner_stream() {
    // Security re-review High #1: key heads and stops live in the owner's
    // ledger stream; after a restart the box must still see them.
    let w = World::new();
    let (c, r) = w.person(1);
    let k1 = connected(&w, &c, &r);
    let key_ref = k1.record.key_ref.clone();
    // A delete marker stops the key; the stop record goes to the owner's stream.
    w.store.delete(&key_path(&key_ref, 1));
    assert_eq!(
        stop_at(block_on(w.boot().env().key_chain(&key_ref, &r.identity)).unwrap_err()),
        (StopReason::Deleted, 1)
    );
    assert!(w
        .ledger
        .written
        .lock()
        .unwrap()
        .iter()
        .any(|(t, i, b, _)| t.is_none()
            && i.as_ref() == Some(&r.identity)
            && matches!(b, RecordBody::ChainStopped { head, .. } if head.chain == "key")));
    // Repair below the API; a fresh box still honours the recorded stop.
    w.store.purge(&key_path(&key_ref, 1));
    w.store
        .force_put(&key_path(&key_ref, 1), &canonical(&box_sign(&w, &k1)));
    assert_eq!(
        stop_at(block_on(w.boot().env().key_chain(&key_ref, &r.identity)).unwrap_err()).0,
        StopReason::Deleted,
        "a recorded key stop holds after restart"
    );
    // Only an on_switch for this account clears it.
    w.switches.switch_on(SwitchScope::Account {
        key_ref: key_ref.clone(),
    });
    assert_eq!(
        block_on(w.boot().env().key_chain(&key_ref, &r.identity))
            .unwrap()
            .len(),
        1
    );
    // Rollback after restart: the head (seq 1) is in the owner's stream; hiding it is caught.
    w.store.purge(&key_path(&key_ref, 1));
    assert_eq!(
        stop_at(block_on(w.boot().env().key_chain(&key_ref, &r.identity)).unwrap_err()).0,
        StopReason::Rollback
    );
}

// ================================================================ contracts v0.11–v0.17

#[test]
fn spec_box_files_unsigned_or_switched_off_are_refused() {
    // Only files the box signed, under a version not switched off when stored
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    let arn = w.kms.alias(&t).unwrap();
    // A rule book with genuine approvals but no box signature (a rogue writer with KMS access).
    let bytes = sealed_raw(
        &w,
        &t,
        2,
        &arn,
        &canonical(&file(v2.clone(), vec![approve(&w, &c, &r, &v2)])),
    );
    w.store.force_put(&rulebook_key(&t, 2), &bytes);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::InvalidProof, 2)
    );

    // A file signed by a box version that was switched off before the object was stored.
    let w = World::new();
    let (c1, r1) = w.person(1);
    *w.box_keys.switched_off_from.lock().unwrap() = Some(w.now() + 1);
    let f = add_passkey_file(&w, &c1, &r1, &passkey(2), true);
    w.store.force_put(
        &identity_key(&r1.identity, 2),
        &canonical(&box_sign(&w, &f)),
    );
    assert_eq!(
        stop_at(block_on(w.boot().env().identity_chain(&r1.identity)).unwrap_err()).0,
        StopReason::InvalidProof
    );
}

#[test]
fn spec_box_files_signature_history_unreachable_refuses_without_stopping() {
    // If the switch history can't be read, refuse now; never stop
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 1);
    w.box_keys.down.store(true, Ordering::SeqCst);
    let e = w.refresh(&w.boot(), &t).unwrap_err();
    assert!(e.is_unavailable(), "{e:?}");
    assert!(w.stops().is_empty());
    w.box_keys.down.store(false, Ordering::SeqCst);
    assert_eq!(w.refresh(&w.boot(), &t).unwrap().version, 1);
}

#[test]
fn spec_box_signs_every_file_it_writes() {
    // Identity, key and rule-book files carry the box's signature
    let w = World::new();
    let (t, _, c, r) = tenant_with(&w, 1);
    let id: IdentityRecordFile =
        serde_json::from_slice(&w.store.read(&identity_key(&r.identity, 1)).unwrap()).unwrap();
    assert_eq!(
        id.box_signature.unwrap().record_key_id,
        fake_record_key_id()
    );
    let k1 = connected(&w, &c, &r);
    let stored: KeyRecordFile =
        serde_json::from_slice(&w.store.read(&key_path(&k1.record.key_ref, 1)).unwrap()).unwrap();
    assert!(stored.box_signature.is_some());
    let arn = w.kms.alias(&t).unwrap();
    let (pt, _, _) = block_on(TenantCipher::decrypt(
        &EnvelopeCipher::new(&w.kms),
        &t,
        1,
        std::slice::from_ref(&arn),
        &w.store.read(&rulebook_key(&t, 1)).unwrap(),
    ))
    .unwrap();
    let rbf: RuleBookFile = serde_json::from_slice(&pt).unwrap();
    assert!(rbf.box_signature.is_some());
}

#[test]
fn spec_stop_carries_fresh_log_seq_and_clears_only_after_it() {
    // log_seq from a fresh release-log read after the decision; on_switch seq > log_seq
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    w.switches.other_entry();
    w.switches
        .switch_on(SwitchScope::Tenant { tenant: t.clone() }); // stored BEFORE the stop
    let seq_at_stop = w.switches.latest();
    w.store.delete(&rulebook_key(&t, 2));
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()).0,
        StopReason::Deleted
    );
    assert!(w.stops().iter().any(
        |b| matches!(b, RecordBody::TenantStopped { log_seq, .. } if *log_seq == seq_at_stop)
    ));
    assert!(
        w.refresh(&w.boot(), &t).is_err(),
        "an on_switch at or before log_seq does not clear"
    );
}

#[test]
fn spec_stop_enforced_while_release_log_down_and_recorded_later() {
    // The stop is enforced in memory at once; the record is written once the read succeeds
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    let b = w.boot();
    w.refresh(&b, &t).unwrap();
    w.switches.down.store(true, Ordering::SeqCst);
    w.store.delete(&rulebook_key(&t, 2));
    assert_eq!(
        stop_at(w.refresh(&b, &t).unwrap_err()).0,
        StopReason::Deleted
    );
    assert!(w.stops().is_empty(), "no record without a log_seq");
    assert!(w.refresh(&b, &t).is_err());
    w.switches.down.store(false, Ordering::SeqCst);
    assert!(w.refresh(&b, &t).is_err());
    assert_eq!(w.stops().len(), 1);
}

#[test]
fn spec_stop_with_log_seq_zero_is_not_clearable() {
    // A stop record with log_seq 0 must not let any old on_switch clear it
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 1);
    block_on(RecordWriter::write(
        &&w.ledger,
        Some(&t),
        None,
        RecordBody::TenantStopped {
            tenant: t.clone(),
            reason: StopReason::Gap,
            version: 1,
            log_seq: 0,
        },
    ))
    .unwrap();
    w.switches
        .switch_on(SwitchScope::Tenant { tenant: t.clone() });
    assert!(
        w.refresh(&w.boot(), &t).is_err(),
        "still stopped; re-recorded with a fresh log_seq"
    );
    assert!(w
        .stops()
        .iter()
        .any(|b| matches!(b, RecordBody::TenantStopped { log_seq, .. } if *log_seq >= 1)));
    w.switches
        .switch_on(SwitchScope::Tenant { tenant: t.clone() });
    assert_eq!(
        w.refresh(&w.boot(), &t).unwrap().version,
        1,
        "a later on_switch clears the re-recorded stop"
    );
}

#[test]
fn spec_mode_c_keys_only_from_configuration() {
    // Decrypt only on a configured ARN; refused before KMS; v1 checked at submission
    const MODE_C: &str = "arn:aws:kms:eu-west-1:111122223333:key/tenant-own";
    let w = World::new();
    let (c, r) = w.person(1);
    let mut v1 = genesis(&[&r], 1);
    v1.rulebook_kms_key_arn = Some(MODE_C.into());
    assert!(matches!(
        w.submit(&w.boot(), &file(v1.clone(), vec![approve(&w, &c, &r, &v1)])),
        Err(RuleBookError::InvalidRuleBook(_))
    ));
    // A planted v1 under an unconfigured mode C key: refused before any Decrypt.
    let t = v1.hash().unwrap();
    let bytes = sealed(
        &w,
        &t,
        1,
        MODE_C,
        &canonical(&file(v1.clone(), vec![approve(&w, &c, &r, &v1)])),
    );
    w.store.force_put(&rulebook_key(&t, 1), &bytes);
    let decrypts_before = w
        .ledger
        .bodies()
        .iter()
        .filter(|b| {
            matches!(
                b,
                RecordBody::KmsCall {
                    op: KmsOp::Decrypt,
                    ..
                }
            )
        })
        .count();
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Unreadable, 1)
    );
    let decrypts_after = w
        .ledger
        .bodies()
        .iter()
        .filter(|b| {
            matches!(
                b,
                RecordBody::KmsCall {
                    op: KmsOp::Decrypt,
                    ..
                }
            )
        })
        .count();
    assert_eq!(decrypts_before, decrypts_after, "KMS never asked");
}

#[test]
fn spec_queued_head_records_are_not_resent_dropped_ones_are() {
    // box-records outcomes: queued lands unchanged (not resent); dropped never lands, so it is
    // written again
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let b = w.boot();
    let v2 = successor(&v1);
    w.ledger.queue_heads.store(true, Ordering::SeqCst);
    assert!(matches!(
        w.submit(&b, &file(v2.clone(), vec![approve(&w, &c, &r, &v2)])),
        Err(RuleBookError::LedgerUnavailable(_))
    ));
    w.ledger.queue_heads.store(false, Ordering::SeqCst);
    assert_eq!(w.refresh(&b, &t).unwrap(), v2);
    assert_eq!(
        enforcing_count(&w, 2),
        1,
        "queued EnforcingVersion not resent"
    );
    let v3 = successor(&v2);
    w.ledger.drop_heads.store(true, Ordering::SeqCst);
    assert!(w
        .submit(&b, &file(v3.clone(), vec![approve(&w, &c, &r, &v3)]))
        .is_err());
    w.ledger.drop_heads.store(false, Ordering::SeqCst);
    assert_eq!(w.refresh(&b, &t).unwrap(), v3);
    assert_eq!(
        enforcing_count(&w, 3),
        1,
        "a dropped EnforcingVersion never counts as landed: it is written again until it lands"
    );
}

#[test]
fn spec_backfilled_head_records_are_marked() {
    // Head records written while adopting an S3 head ahead of the ledger
    let w = World::new();
    let (c1, r1) = w.person(1);
    let f = add_passkey_file(&w, &c1, &r1, &passkey(2), true);
    w.ledger.refuse_heads.store(true, Ordering::SeqCst);
    assert!(append(&w, &f).is_err());
    w.ledger.refuse_heads.store(false, Ordering::SeqCst);
    block_on(w.boot().env().identity_chain(&r1.identity)).unwrap();
    assert!(w.ledger.bodies().iter().any(|b| matches!(b,
        RecordBody::StatementAccepted { head: Some(h), backfilled: true, .. } if h.chain == "identity" && h.seq == 2)));
}

// ================================================================

#[test]
fn spec_keys_write_path_checks_statement_live() {
    // Security review round 3 #1: the box signs a key record only after the live
    // check (±5 min, replay claim); a stale ConnectKey (refused earlier, or held back) is refused.
    let w = World::new();
    let (c, r) = w.person(1);
    let stale = fake_sign(&c, statement(&r, w.now() - 10 * 60_000, connect_body()));
    let f = key_file(None, new_key(&r, w.now()), stale);
    assert_eq!(
        key_put(&w, &f),
        Err(RuleBookError::Statement(StatementRefusal::StatementExpired))
    );
    assert!(!w.store.keys().iter().any(|k| k.starts_with("keys/")));
}

#[test]
fn spec_dropped_stop_record_is_retried_until_it_lands() {
    // Security review round 3 #3: a dropped stop record never counts as recorded
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    let b = w.boot();
    w.refresh(&b, &t).unwrap();
    w.ledger.drop_all.store(true, Ordering::SeqCst);
    w.store.delete(&rulebook_key(&t, 2));
    assert!(w.refresh(&b, &t).is_err());
    assert!(!b
        .env()
        .stop_recorded(&crate::env::Subject::Tenant(t.clone())));
    w.ledger.drop_all.store(false, Ordering::SeqCst);
    assert!(w.refresh(&b, &t).is_err());
    assert!(b
        .env()
        .stop_recorded(&crate::env::Subject::Tenant(t.clone())));
    assert_eq!(w.stops().len(), 1);
}

#[test]
fn spec_keys_ambiguous_seq1_refused_without_guessing_the_owner() {
    // Security review round 3 #5: two versions of seq 1 → refuse, never file a stop under a guess
    let w = World::new();
    let (c, r) = w.person(1);
    let k1 = connected(&w, &c, &r);
    let (_, r2) = w.person(2);
    let mut other = k1.clone();
    other.record.owner = r2.identity.clone();
    w.store.force_put(
        &key_path(&k1.record.key_ref, 1),
        &canonical(&box_sign(&w, &other)),
    );
    let detach_like = key_stmt(
        &w,
        &r,
        &c,
        StatementBody::RemoveKey {
            key_ref: k1.record.key_ref.clone(),
        },
    );
    let mut base = k1.record.clone();
    base.status = KeyStatus::Removed;
    let f = key_file(Some(&k1.record), base, detach_like);
    assert_eq!(
        key_put(&w, &f),
        Err(RuleBookError::InvalidRecord(
            crate::records::KEY_SEQ1_AMBIGUOUS.into()
        ))
    );
    assert!(w.stops().is_empty());
}

#[test]
fn spec_mode_c_configuration_is_validated() {
    // Security review round 3 #7: a mode C host must be served; the key must be a KMS ARN
    let w = World::new();
    let env = || {
        Env::new(
            &w.store,
            EnvelopeCipher::new(&w.kms),
            &w.verifier,
            &w.box_keys,
            &w.ledger,
            &w.ledger,
            &w.switches,
            hosts(),
        )
        .unwrap()
    };
    let bad_host = BTreeMap::from([(
        "keys.other.example".to_string(),
        "arn:aws:kms:eu-west-1:111122223333:key/x".to_string(),
    )]);
    assert!(env().with_mode_c_rulebook_keys(bad_host).is_err());
    let bad_arn = BTreeMap::from([(HOST.to_string(), "not-an-arn".to_string())]);
    assert!(env().with_mode_c_rulebook_keys(bad_arn).is_err());
    let good = BTreeMap::from([(
        HOST.to_string(),
        "arn:aws:kms:eu-west-1:111122223333:key/x".to_string(),
    )]);
    assert!(env().with_mode_c_rulebook_keys(good).is_ok());
}

#[test]
fn spec_keys_append_checks_statement_live() {
    // Security review round 3 #1: append_key also runs the live check (±5 min)
    let w = World::new();
    let (c, r) = w.person(1);
    let k1 = connected(&w, &c, &r);
    let stale = fake_sign(
        &c,
        statement(
            &r,
            w.now() - 10 * 60_000,
            StatementBody::RemoveKey {
                key_ref: k1.record.key_ref.clone(),
            },
        ),
    );
    let mut base = k1.record.clone();
    base.status = KeyStatus::Removed;
    let f = key_file(Some(&k1.record), base, stale);
    assert_eq!(
        key_put(&w, &f),
        Err(RuleBookError::Statement(StatementRefusal::StatementExpired))
    );
    assert!(w.store.read(&key_path(&k1.record.key_ref, 2)).is_none());
}

#[test]
fn spec_records_refused_write_releases_replay_claim() {
    // Review advisory 3: a write refused before S3 gives back the statement's replay claim
    let w = World::new();
    let (c, r) = w.person(1);
    let k1 = connected(&w, &c, &r);
    let remove = key_stmt(
        &w,
        &r,
        &c,
        StatementBody::RemoveKey {
            key_ref: k1.record.key_ref.clone(),
        },
    );
    let mut wrong = k1.record.clone();
    wrong.status = KeyStatus::Active; // not what RemoveKey authorises
    let bad = key_file(Some(&k1.record), wrong, remove.clone());
    assert!(matches!(
        key_put(&w, &bad),
        Err(RuleBookError::InvalidRecord(_))
    ));
    // The same statement, now with the right record, is still usable.
    let mut base = k1.record.clone();
    base.status = KeyStatus::Removed;
    key_put(&w, &key_file(Some(&k1.record), base, remove)).unwrap();
}

#[test]
fn spec_keys_box_check_names_the_version_it_checked() {
    // A BoxCheck proof for seq N+1 counts only if checked_seq == N and
    // exchange_key_id equals seq N's (closes the check-vs-ReplaceKey race)
    let w = World::new();
    let (c, r) = w.person(1);
    let k1 = connected(&w, &c, &r);
    let key_ref = k1.record.key_ref.clone();
    let mut wrong_seq = k1.record.clone();
    wrong_seq.seq = 7;
    let f = checked_with(
        &k1.record,
        box_check_at(
            &key_ref,
            &wrong_seq,
            passing(),
            b"fake-box",
            k1.record.at + 1,
        ),
        KeyStatus::Active,
    );
    assert!(
        matches!(key_put(&w, &f), Err(RuleBookError::InvalidRecord(d)) if d.contains("not a key check of this key version"))
    );
    let mut other_key = k1.record.clone();
    other_key.exchange_key_id = Some("a-different-exchange-key".into());
    let f = checked_with(
        &k1.record,
        box_check_at(
            &key_ref,
            &other_key,
            passing(),
            b"fake-box",
            k1.record.at + 1,
        ),
        KeyStatus::Active,
    );
    assert!(
        matches!(key_put(&w, &f), Err(RuleBookError::InvalidRecord(d)) if d.contains("not a key check of this key version"))
    );
    let ok = checked_with(
        &k1.record,
        box_check_at(
            &key_ref,
            &k1.record,
            passing(),
            b"fake-box",
            k1.record.at + 1,
        ),
        KeyStatus::Active,
    );
    key_put(&w, &ok).unwrap();
}

// ================================================================ contracts v0.24

fn sealed_passphrase(key_ref: &KeyRef, tag: &[u8]) -> pb_formats::envelope::SealedPassphrase {
    pb_formats::envelope::SealedPassphrase {
        alg: "AES-256-GCM".into(),
        kms_key_arn: "arn:aws:kms:eu-central-1:000000000000:key/passphrase".into(),
        encrypted_data_key: B64u::encode(b"edk"),
        nonce: B64u::encode(&[0u8; 12]),
        context: pb_formats::envelope::PassphraseContext {
            kind: "passphrase".into(),
            key_ref: key_ref.clone(),
        },
        ciphertext: B64u::encode(tag),
    }
}

#[test]
fn spec_keys_passphrase_lifecycle() {
    // The passphrase is set at ConnectKey / ReplaceKey, carried unchanged by every other transition,
    // cleared by RemoveKey; anything else is an invalid transition
    let w = World::new();
    // A real fund whose approver, person 1, owns the key: an attach needs one.
    let (fund, _, c, r) = tenant_with(&w, 1);
    let mut k = new_key(&r, w.now());
    let key_ref = k.key_ref.clone();
    k.passphrase = Some(sealed_passphrase(&key_ref, b"p1"));
    let k1 = key_file(None, k, key_stmt(&w, &r, &c, connect_body()));
    key_put(&w, &k1).unwrap();

    // Attach must carry it unchanged.
    let t = fund.clone();
    let attach = || {
        key_stmt(
            &w,
            &r,
            &c,
            StatementBody::AttachToTenant {
                key_ref: key_ref.clone(),
                tenant: t.clone(),
            },
        )
    };
    let mut changed = k1.record.clone();
    changed.tenant = Some(t.clone());
    changed.passphrase = Some(sealed_passphrase(&key_ref, b"other"));
    assert!(matches!(
        key_put(&w, &key_file(Some(&k1.record), changed, attach())),
        Err(RuleBookError::InvalidRecord(_))
    ));
    let mut dropped = k1.record.clone();
    dropped.tenant = Some(t.clone());
    dropped.passphrase = None;
    assert!(matches!(
        key_put(&w, &key_file(Some(&k1.record), dropped, attach())),
        Err(RuleBookError::InvalidRecord(_))
    ));
    let mut base = k1.record.clone();
    base.tenant = Some(t.clone());
    let k2 = key_file(Some(&k1.record), base, attach());
    key_put(&w, &k2).unwrap();

    // ReplaceKey may change it.
    let replace = key_stmt(
        &w,
        &r,
        &c,
        StatementBody::ReplaceKey {
            key_ref: key_ref.clone(),
            intake: KeyIntake::Pasted,
            key_spec: KeySpec::HmacSha256,
            exchange_key_id: Some("pub-2".into()),
        },
    );
    let mut base = k2.record.clone();
    base.intake = KeyIntake::Pasted;
    base.key_spec = KeySpec::HmacSha256;
    base.exchange_key_id = Some("pub-2".into());
    base.passphrase = Some(sealed_passphrase(&key_ref, b"p2"));
    let k3 = key_file(Some(&k2.record), base, replace);
    key_put(&w, &k3).unwrap();

    // RemoveKey must clear it.
    let remove = || {
        key_stmt(
            &w,
            &r,
            &c,
            StatementBody::RemoveKey {
                key_ref: key_ref.clone(),
            },
        )
    };
    let mut kept = k3.record.clone();
    kept.status = KeyStatus::Removed;
    assert!(matches!(
        key_put(&w, &key_file(Some(&k3.record), kept, remove())),
        Err(RuleBookError::InvalidRecord(_))
    ));
    let mut cleared = k3.record.clone();
    cleared.status = KeyStatus::Removed;
    cleared.passphrase = None;
    key_put(&w, &key_file(Some(&k3.record), cleared, remove())).unwrap();

    let chain = block_on(w.boot().env().key_chain(&key_ref, &r.identity)).unwrap();
    assert_eq!(chain.len(), 4);
    assert!(chain[3].record.passphrase.is_none());
}

#[test]
fn spec_keys_planted_passphrase_change_stops_key() {
    // On read: a stored transition that changes the passphrase outside ConnectKey /
    // ReplaceKey is an invalid proof (even box-signed, e.g. by a buggy box)
    let w = World::new();
    let (c, r) = w.person(1);
    let k1 = connected(&w, &c, &r);
    let key_ref = k1.record.key_ref.clone();
    let t = Hash32::of(b"tenant");
    let attach = key_stmt(
        &w,
        &r,
        &c,
        StatementBody::AttachToTenant {
            key_ref: key_ref.clone(),
            tenant: t.clone(),
        },
    );
    let mut base = k1.record.clone();
    base.tenant = Some(t);
    base.passphrase = Some(sealed_passphrase(&key_ref, b"sneaked in"));
    let planted = key_file(Some(&k1.record), base, attach);
    w.store
        .force_put(&key_path(&key_ref, 2), &canonical(&box_sign(&w, &planted)));
    assert_eq!(
        stop_at(block_on(w.boot().env().key_chain(&key_ref, &r.identity)).unwrap_err()),
        (StopReason::InvalidProof, 2)
    );
}

// ================================================================ retention

const TEN_Y: i64 = crate::retention::TEN_YEARS_MS;

#[test]
fn spec_retention_replaced_version_and_head_extended_on_submit() {
    // Accepting N+1 extends N to now + 10y; a head with < 1 year left is extended
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    w.submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    let now = w.now();
    assert!(
        w.store.retention_of(&rulebook_key(&t, 1)).unwrap() >= now - 10 + TEN_Y,
        "v1 extended"
    );
    assert!(
        w.store.retention_of(&rulebook_key(&t, 2)).unwrap() >= now - 10 + TEN_Y,
        "head (30-day default) extended"
    );
}

#[test]
fn spec_retention_adoption_extends_replaced_version() {
    // Adopting an N+1 written elsewhere extends N
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let a = w.boot();
    w.refresh(&a, &t).unwrap();
    w.store.set_retention(&rulebook_key(&t, 1), w.now() + 1000);
    let v2 = successor(&v1);
    plant(&w, &t, v2.clone(), vec![approve(&w, &c, &r, &v2)]);
    assert_eq!(w.refresh(&a, &t).unwrap(), v2);
    block_on(a.retention_pass(tn(w.now()))); // Retention runs at the walk's next pass, not in refresh
    assert!(w.store.retention_of(&rulebook_key(&t, 1)).unwrap() >= w.now() - 10 + TEN_Y);
}

#[test]
fn spec_retention_failure_keeps_new_version_and_is_retried() {
    // N+1 stays in force; retried at every retention pass (the walk's, not a refresh)
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let b = w.boot();
    let v2 = successor(&v1);
    let before = w.store.retention_of(&rulebook_key(&t, 1)).unwrap();
    w.store.retention_down.store(true, Ordering::SeqCst);
    w.submit(&b, &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    assert_eq!(
        w.refresh(&b, &t).unwrap(),
        v2,
        "in force despite the failure"
    );
    assert_eq!(w.store.retention_of(&rulebook_key(&t, 1)).unwrap(), before);
    assert!(b.env().retention_backlog() >= 1);
    w.store.retention_down.store(false, Ordering::SeqCst);
    w.refresh(&b, &t).unwrap();
    block_on(b.retention_pass(tn(w.now()))); // Retention runs at the walk's next pass, not in refresh
    assert!(w.store.retention_of(&rulebook_key(&t, 1)).unwrap() >= w.now() - 10 + TEN_Y);
    assert_eq!(b.env().retention_backlog(), 0);
}

#[test]
fn spec_retention_never_shortens_and_long_heads_are_left_alone() {
    // Extension takes the max; a head with ≥ 1 year left is not touched
    let w = World::new();
    w.store
        .default_retention_ms
        .store(TEN_Y * 2, Ordering::SeqCst);
    let (t, v1, c, r) = tenant_with(&w, 1);
    let long = w.store.retention_of(&rulebook_key(&t, 1)).unwrap();
    let v2 = successor(&v1);
    w.submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    assert_eq!(
        w.store.retention_of(&rulebook_key(&t, 1)).unwrap(),
        long,
        "never shortened"
    );
    let calls = w.store.retention_calls.load(Ordering::SeqCst);
    let b = w.boot();
    w.refresh(&b, &t).unwrap();
    block_on(b.retention_pass(tn(w.now()))); // Retention runs at the walk's next pass, not in refresh
    w.refresh(&b, &t).unwrap();
    block_on(b.retention_pass(tn(w.now()))); // Retention runs at the walk's next pass, not in refresh
    assert!(
        w.store.retention_calls.load(Ordering::SeqCst) <= calls + 1,
        "a long head is not re-extended on every pass"
    );
}

#[test]
fn spec_retention_identity_and_key_chains_extended_on_append() {
    // Extending retention on append applies to identity and key chains too.
    let w = World::new();
    let (c1, r1) = w.person(1);
    add_passkey(&w, &c1, &r1, &passkey(2));
    assert!(
        w.store
            .retention_of(&identity_key(&r1.identity, 1))
            .unwrap()
            >= NOW + TEN_Y
    );
    let (c, r) = w.person(3);
    let k1 = connected(&w, &c, &r);
    let remove = key_stmt(
        &w,
        &r,
        &c,
        StatementBody::RemoveKey {
            key_ref: k1.record.key_ref.clone(),
        },
    );
    let mut base = k1.record.clone();
    base.status = KeyStatus::Removed;
    key_put(&w, &key_file(Some(&k1.record), base, remove)).unwrap();
    assert!(
        w.store
            .retention_of(&key_path(&k1.record.key_ref, 1))
            .unwrap()
            >= w.now() - 10 + TEN_Y
    );
}

// ================================================================ contracts v0.25

#[test]
fn spec_keys_ip_lock_as_reported() {
    // The IP lock: refuse ip_restricted == Some(false) or a reported list ≠ exactly the door IPs;
    // no IP data at all (None + empty) is allowed ("not verifiable")
    // The shared implementation (contracts-v0.26), as box-rulebook calls it.
    use pb_formats::keys::ip_lock_acceptable;
    let door = vec!["203.0.113.7".to_string()];
    let v = |restricted: Option<bool>, ips: &[&str]| KeyVerification {
        source_ip_refused: false,
        trade_only: true,
        withdrawals_disabled: true,
        ip_restricted: restricted,
        ip_locked_to: ips.iter().map(|s| s.to_string()).collect(),
        checked_at: NOW,
    };
    assert!(ip_lock_acceptable(&v(Some(true), &["203.0.113.7"]), &door));
    assert!(
        ip_lock_acceptable(&v(None, &["203.0.113.7"]), &door),
        "list reported without the flag"
    );
    assert!(
        ip_lock_acceptable(&v(None, &[]), &door),
        "exchange reports nothing (e.g. Coinbase)"
    );
    assert!(
        !ip_lock_acceptable(&v(Some(false), &[]), &door),
        "explicitly unrestricted"
    );
    assert!(
        ip_lock_acceptable(&v(Some(true), &[]), &door),
        "restricted, list not reported (Binance ipRestrict)"
    );
    assert!(
        !ip_lock_acceptable(&v(Some(true), &["198.51.100.1"]), &door),
        "another IP"
    );
    assert!(
        !ip_lock_acceptable(&v(Some(true), &["203.0.113.7", "198.51.100.1"]), &door),
        "an extra IP"
    );
    assert!(
        !ip_lock_acceptable(&v(Some(true), &["203.0.113.7", "203.0.113.7"]), &door),
        "duplicates"
    );

    // Through the store: a not-verifiable key activates, an extra IP does not.
    let w = World::new();
    let (c, r) = w.person(1);
    let k1 = connected(&w, &c, &r);
    let key_ref = k1.record.key_ref.clone();
    let extra = checked_with(
        &k1.record,
        box_check_at(
            &key_ref,
            &k1.record,
            v(Some(true), &["203.0.113.7", "198.51.100.1"]),
            b"fake-box",
            k1.record.at + 1,
        ),
        KeyStatus::Active,
    );
    assert!(matches!(
        key_put(&w, &extra),
        Err(RuleBookError::InvalidRecord(_))
    ));
    let none = checked_with(
        &k1.record,
        box_check_at(
            &key_ref,
            &k1.record,
            v(None, &[]),
            b"fake-box",
            k1.record.at + 1,
        ),
        KeyStatus::Active,
    );
    key_put(&w, &none).unwrap();
}

#[test]
fn spec_door_ips_configuration_is_validated() {
    // Door egress IPs come from the image configuration and must be IP addresses
    let w = World::new();
    let env = || {
        Env::new(
            &w.store,
            EnvelopeCipher::new(&w.kms),
            &w.verifier,
            &w.box_keys,
            &w.ledger,
            &w.ledger,
            &w.switches,
            hosts(),
        )
        .unwrap()
    };
    assert!(env()
        .with_door_ips(BTreeSet::from(["not-an-ip".to_string()]))
        .is_err());
    assert!(env()
        .with_door_ips(BTreeSet::from([
            "203.0.113.7".to_string(),
            "2001:db8::1".to_string()
        ]))
        .is_ok());
}

// ================================================================ contracts v0.27

fn kms_calls(w: &World) -> Vec<(KmsOp, String, String)> {
    w.ledger
        .bodies()
        .into_iter()
        .filter_map(|b| match b {
            RecordBody::KmsCall {
                op,
                aws_request_id,
                client_nonce,
                ..
            } => Some((op, aws_request_id, client_nonce)),
            _ => None,
        })
        .collect()
}

#[test]
fn spec_kms_calls_carry_a_fresh_client_nonce() {
    // Every KmsCall record carries the call's 32-lowercase-hex nonce, a fresh one each
    let w = World::new();
    tenant_with(&w, 2);
    let calls = kms_calls(&w);
    assert!(calls.len() >= 2);
    let nonces: BTreeSet<_> = calls.iter().map(|(_, _, n)| n.clone()).collect();
    assert_eq!(nonces.len(), calls.len(), "a fresh nonce per call");
    assert!(calls.iter().all(|(_, _, n)| n.len() == 32
        && n.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))));
}

#[test]
fn spec_kms_call_with_lost_answer_is_still_recorded() {
    // A call that may have reached AWS (answer lost) is recorded with an empty
    // aws_request_id and its nonce; the action is refused
    let w = World::new();
    let (_, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    w.kms.answer_lost.store(true, Ordering::SeqCst);
    assert!(matches!(
        w.submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)])),
        Err(RuleBookError::KmsUnavailable(_))
    ));
    let lost: Vec<_> = kms_calls(&w)
        .into_iter()
        .filter(|(_, id, _)| id.is_empty())
        .collect();
    assert_eq!(lost.len(), 1);
    assert_eq!(lost[0].0, KmsOp::GenerateDataKey);
    assert_eq!(lost[0].2.len(), 32);
}

#[test]
fn spec_kms_call_that_reached_aws_is_recorded_even_when_the_operation_fails() {
    // A Decrypt that AWS answered is recorded although the object then fails
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    let mut obj: EncryptedObject =
        serde_json::from_slice(&w.store.read(&rulebook_key(&t, 2)).unwrap()).unwrap();
    let mut ct = obj.ciphertext.decode().unwrap();
    ct[0] ^= 1;
    obj.ciphertext = B64u::encode(&ct);
    w.store.tamper(&rulebook_key(&t, 2), &canonical(&obj));
    let before = kms_calls(&w)
        .iter()
        .filter(|(op, _, _)| *op == KmsOp::Decrypt)
        .count();
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()).0,
        StopReason::Unreadable
    );
    let after = kms_calls(&w)
        .iter()
        .filter(|(op, _, _)| *op == KmsOp::Decrypt)
        .count();
    assert!(
        after >= before + 2,
        "both Decrypts (v1 ok, v2 then failed authentication) recorded"
    );
}

#[test]
fn spec_keys_replacement_passphrase_is_bound_to_its_key() {
    // A ReplaceKey whose SealedPassphrase.context.key_ref is another key's is
    // refused; one sealed for this key, or none, is accepted.
    let w = World::new();
    let (c, r) = w.person(1);
    let k = new_key(&r, w.now());
    let key_ref = k.key_ref.clone();
    let k1 = key_file(None, k, key_stmt(&w, &r, &c, connect_body()));
    key_put(&w, &k1).unwrap();
    let replace = || {
        key_stmt(
            &w,
            &r,
            &c,
            StatementBody::ReplaceKey {
                key_ref: key_ref.clone(),
                intake: KeyIntake::Pasted,
                key_spec: KeySpec::HmacSha256,
                exchange_key_id: Some("pub-2".into()),
            },
        )
    };
    let replaced = |pass: Option<pb_formats::envelope::SealedPassphrase>| {
        let mut b = k1.record.clone();
        b.intake = KeyIntake::Pasted;
        b.key_spec = KeySpec::HmacSha256;
        b.exchange_key_id = Some("pub-2".into());
        b.passphrase = pass;
        b
    };
    let other = Hash32::of(b"another key");
    assert!(matches!(
        key_put(
            &w,
            &key_file(
                Some(&k1.record),
                replaced(Some(sealed_passphrase(&other, b"p"))),
                replace()
            )
        ),
        Err(RuleBookError::InvalidRecord(_))
    ));
    key_put(
        &w,
        &key_file(
            Some(&k1.record),
            replaced(Some(sealed_passphrase(&key_ref, b"p"))),
            replace(),
        ),
    )
    .unwrap();
    let chain = block_on(w.boot().env().key_chain(&key_ref, &r.identity)).unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(
        chain[1].record.passphrase.as_ref().unwrap().context.key_ref,
        key_ref
    );
}

#[test]
fn spec_retention_predecessor_checked_at_every_load_and_refresh() {
    // The head's predecessor (N−1) is checked and, when short, extended
    // at every load and retention pass (the walk's pass, not a reader's refresh), so a failed extension is
    // retried with nothing persisted; a
    // retain-until that cannot be read is extended anyway (compliance only lengthens).
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    w.submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    // N−1 ends up short (e.g. the extension was lost with the process that made it).
    w.store.set_retention(&rulebook_key(&t, 1), w.now() + 1000);
    let b = w.boot();
    w.refresh(&b, &t).unwrap();
    block_on(b.retention_pass(tn(w.now()))); // Retention runs at the walk's next pass, not in refresh
    assert!(
        w.store.retention_of(&rulebook_key(&t, 1)).unwrap() >= w.now() - 10 + TEN_Y,
        "extended at the next load"
    );
    // Again short, and the box cannot read retention at all: extended anyway, at the next refresh.
    w.store.set_retention(&rulebook_key(&t, 1), w.now() + 1000);
    w.store.set_retention(&rulebook_key(&t, 2), w.now() + 1000);
    w.store.retention_read_down.store(true, Ordering::SeqCst);
    let b2 = w.boot();
    w.refresh(&b2, &t).unwrap();
    block_on(b2.retention_pass(tn(w.now()))); // Retention runs at the walk's next pass, not in refresh
    assert!(
        w.store.retention_of(&rulebook_key(&t, 1)).unwrap() >= w.now() - 10 + TEN_Y,
        "N−1 extended blind"
    );
    assert!(
        w.store.retention_of(&rulebook_key(&t, 2)).unwrap() >= w.now() - 10 + TEN_Y,
        "head extended blind"
    );
    assert!(!w
        .ledger
        .bodies()
        .iter()
        .any(|b| matches!(b, RecordBody::TenantStopped { .. })));
}

// ================================================================

#[test]
fn spec_identity_unsigned_but_valid_append_is_refused() {
    // Audit rank 5 / G2: a genuine AddPasskey the box never accepted, planted unsigned, is
    // refused by the box-signature check alone; the same file box-signed is adopted.
    let w = World::new();
    let (c1, r1) = w.person(1);
    let f = add_passkey_file(&w, &c1, &r1, &passkey(2), true);
    w.store
        .force_put(&identity_key(&r1.identity, 2), &canonical(&f));
    let e = block_on(w.boot().env().identity_chain(&r1.identity)).unwrap_err();
    assert_eq!(stop_at(e), (StopReason::InvalidProof, 2));
    assert!(w
        .stops()
        .iter()
        .any(|b| matches!(b, RecordBody::ChainStopped { head, .. } if head.chain == "identity")));
    // Control: box-signed, the very same transition is adopted.
    let w2 = World::new();
    let (c1, r1) = w2.person(1);
    let f = add_passkey_file(&w2, &c1, &r1, &passkey(2), true);
    w2.store.force_put(
        &identity_key(&r1.identity, 2),
        &canonical(&box_sign(&w2, &f)),
    );
    assert_eq!(
        block_on(w2.boot().env().identity_chain(&r1.identity))
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn spec_identity_box_signed_forged_append_still_stops_identity_and_tenants() {
    // Audit rank 5 / G3: a buggy or compromised box version signs a transition whose proof
    // is forged; the proof check at load stops it (not the missing-signature path).
    let w = World::new();
    let (t, _, _, r1) = tenant_with(&w, 1);
    let attacker = passkey(66);
    let st = statement(
        &r1,
        w.now(),
        StatementBody::AddPasskey {
            credential_id: attacker.credential_id.clone(),
            cose_public_key: attacker.cose_public_key.clone(),
        },
    );
    let co = fake_assertion(&attacker, &st.challenge().unwrap());
    let signed = fake_sign(&attacker, st);
    let rec2 = next_record(
        &r1,
        vec![r1.credentials[0].clone(), attacker.clone()],
        signed.statement.hash().unwrap(),
        w.now(),
    );
    let forged = IdentityRecordFile {
        box_signature: None,
        record: rec2,
        proof: IdentityProof::Statement {
            signed,
            co_signature: Some(co),
        },
    };
    w.store.force_put(
        &identity_key(&r1.identity, 2),
        &canonical(&box_sign(&w, &forged)),
    );
    let e = block_on(w.boot().env().identity_chain(&r1.identity)).unwrap_err();
    let detail = stop_detail(e.clone());
    assert!(!detail.contains("box signature"), "{detail}");
    assert_eq!(stop_at(e), (StopReason::InvalidProof, 2));
    assert_eq!(
        stop_of(w.refresh(&w.boot(), &t).unwrap_err()),
        StopReason::BadApproval
    );
}

#[test]
fn spec_box_signature_stripped_from_head_stops_tenant_at_load() {
    // Audit rank 5: an unsigned version found at load (not only at adoption) stops the tenant.
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    let unsigned = canonical(&file(v2.clone(), vec![approve(&w, &c, &r, &v2)]));
    w.store.force_put(
        &rulebook_key(&t, 2),
        &sealed_raw(&w, &t, 2, &w.kms.alias(&t).unwrap(), &unsigned),
    );
    // A box that never saw the tenant loads it fresh.
    assert_eq!(stop_at(w.refresh(&w.boot(), &t).unwrap_err()).1, 2);
}

#[test]
fn spec_stop_log_seq_is_read_after_the_decision() {
    // Audit rank 18: an on_switch that landed before the stop decision never clears it.
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    let b = w.boot();
    w.refresh(&b, &t).unwrap();
    w.switches
        .switch_on(SwitchScope::Tenant { tenant: t.clone() });
    w.store.delete(&rulebook_key(&t, 2));
    assert_eq!(stop_of(w.refresh(&b, &t).unwrap_err()), StopReason::Deleted);
    let log_seq = w
        .stops()
        .iter()
        .find_map(|r| match r {
            RecordBody::TenantStopped { log_seq, .. } => Some(*log_seq),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        log_seq,
        w.switches.latest(),
        "read after the decision, so it covers the earlier on_switch"
    );
    assert!(
        w.refresh(&b, &t).is_err(),
        "the earlier on_switch does not clear it"
    );
}

#[test]
fn spec_rulebook_marker_only_next_key_stops_tenant() {
    // Audit rank 19: a delete marker where N+1 would be is never read as "no N+1".
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 1);
    w.store.delete(&rulebook_key(&t, 2));
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Deleted, 2)
    );
    assert!(w
        .stops()
        .iter()
        .any(|r| matches!(r, RecordBody::TenantStopped { version: 2, .. })));
    // The same for an identity chain.
    let w = World::new();
    let (_, r1) = w.person(1);
    w.store.delete(&identity_key(&r1.identity, 2));
    assert_eq!(
        stop_at(block_on(w.boot().env().identity_chain(&r1.identity)).unwrap_err()),
        (StopReason::Deleted, 2)
    );
}

#[test]
fn spec_envelope_ciphertext_under_other_aad_is_refused() {
    // Audit rank 20: the GCM AAD alone binds the context (the KMS binding is satisfied here).
    use crate::envelope::{kms_context, TenantKms, ALG, KIND_RULEBOOK};
    use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    let pt = canonical(&box_sign_rb(
        &w,
        &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]),
    ));
    let ctx = |seq| EncryptionContext {
        kind: KIND_RULEBOOK.into(),
        tenant: t.clone(),
        seq,
    };
    let arn = w.kms.alias(&t).unwrap();
    for aad in [Vec::new(), canonical(&ctx(3))] {
        // A data key genuinely bound to v2's context, but the ciphertext sealed under another AAD.
        let dk = block_on(w.kms.generate_data_key(&arn, &kms_context(&ctx(2)))).unwrap();
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, dk.plaintext.as_ref()).unwrap());
        let nonce = [7u8; 12];
        let mut buf = pt.clone();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&aad[..]),
            &mut buf,
        )
        .unwrap();
        let obj = EncryptedObject {
            v: FORMAT_VERSION,
            alg: ALG.into(),
            kms_key_arn: arn.clone(),
            encrypted_data_key: B64u::encode(&dk.encrypted),
            nonce: B64u::encode(&nonce),
            context: ctx(2),
            ciphertext: B64u::encode(&buf),
        };
        let r = block_on(EnvelopeCipher::new(&w.kms).decrypt(
            &t,
            2,
            std::slice::from_ref(&arn),
            &canonical(&obj),
        ));
        assert!(matches!(r, Err(CipherError::Rejected { .. })), "{r:?}");
    }
}

#[test]
fn stored_file_with_duplicate_key_or_2_53_is_refused_at_parse() {
    // Audit rank 12 / G4: stored rule books are parsed with from_slice_checked.
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    let good = String::from_utf8(canonical(&box_sign_rb(
        &w,
        &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]),
    )))
    .unwrap();
    let dup = good.replacen("{\"approvals\":", "{\"approvals\":[],\"approvals\":", 1);
    let big = good.replacen("\"version\":2", "\"version\":9007199254740993", 1);
    for bad in [dup, big] {
        assert_ne!(bad, good);
        let w = World::new();
        let (t, _, _, _) = tenant_with(&w, 1);
        w.store.force_put(
            &rulebook_key(&t, 2),
            &sealed_raw(&w, &t, 2, &w.kms.alias(&t).unwrap(), bad.as_bytes()),
        );
        assert_eq!(
            stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
            (StopReason::Unreadable, 2),
            "{}",
            &bad[..60]
        );
    }
    let _ = t;
}

#[test]
fn spec_identity_stop_reaches_its_tenants_within_a_process() {
    // Review L3: once an approver's chain stops, a cached tenant stops at its next refresh.
    let w = World::new();
    let (t, _, c1, r1) = tenant_with(&w, 1);
    let b = w.boot();
    w.refresh(&b, &t).unwrap();
    // The approver's chain breaks (a forged, box-signed append), seen by this same process.
    let f = add_passkey_file(&w, &c1, &r1, &passkey(9), true);
    let mut forged = f.clone();
    forged.record.credentials.push(passkey(10));
    w.store.force_put(
        &identity_key(&r1.identity, 2),
        &canonical(&box_sign(&w, &forged)),
    );
    assert!(block_on(b.env().identity_chain(&r1.identity)).is_err());
    assert_eq!(
        stop_of(w.refresh(&b, &t).unwrap_err()),
        StopReason::BadApproval,
        "without a restart"
    );
}

// ======================================== rule-book key checks and Decrypt calls

fn decrypt_calls(w: &World) -> usize {
    w.ledger
        .bodies()
        .iter()
        .filter(|b| {
            matches!(
                b,
                RecordBody::KmsCall {
                    op: KmsOp::Decrypt,
                    ..
                }
            )
        })
        .count()
}

#[test]
fn spec_cleared_approver_stop_never_restops_its_tenant_in_the_same_process() {
    // Review L3 follow-up: the approver check honours on_switch (through guard), so a tenant whose
    // approver identity and own stop were both cleared runs again in the process that saw the stop.
    let w = World::new();
    let (t, _, c1, r1) = tenant_with(&w, 1);
    let b = w.boot();
    w.refresh(&b, &t).unwrap();
    let f = add_passkey_file(&w, &c1, &r1, &passkey(9), true);
    let mut forged = f.clone();
    forged.record.credentials.push(passkey(10));
    let k = identity_key(&r1.identity, 2);
    w.store.force_put(&k, &canonical(&box_sign(&w, &forged)));
    assert!(block_on(b.env().identity_chain(&r1.identity)).is_err());
    assert_eq!(
        stop_of(w.refresh(&b, &t).unwrap_err()),
        StopReason::BadApproval
    );
    w.store.purge(&k);
    w.switches.switch_on(SwitchScope::Identity {
        identity: r1.identity.clone(),
    });
    w.switches
        .switch_on(SwitchScope::Tenant { tenant: t.clone() });
    assert!(w.refresh(&w.boot(), &t).is_ok(), "a fresh process");
    let before = w.stops().len();
    let same = w.refresh(&b, &t);
    assert!(same.is_ok(), "the same process: {same:?}");
    assert_eq!(w.stops().len(), before, "no new stop record");
}

#[test]
fn spec_retention_predecessor_rechecked_in_a_long_running_process() {
    // N−1 is checked at every pass of the same process, not only at a fresh boot.
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    let b = w.boot();
    w.submit(&b, &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    w.clock.advance(2 * crate::retention::ONE_YEAR_MS);
    w.refresh(&b, &t).unwrap();
    block_on(b.retention_pass(tn(w.now()))); // Retention runs at the walk's next pass, not in refresh
    let later = w.store.retention_of(&rulebook_key(&t, 1)).unwrap();
    assert!(
        later >= w.now() - 10 + TEN_Y,
        "later={later} now={}",
        w.now()
    );
}

#[test]
fn spec_retention_repeated_chain_reads_cost_no_extra_calls() {
    // Test review defect 2: reading an identity chain again must not extend N−1 again.
    let w = World::new();
    let (_, _, c1, r1) = tenant_with(&w, 1);
    let f = add_passkey_file(&w, &c1, &r1, &passkey(2), true);
    w.store.force_put(
        &identity_key(&r1.identity, 2),
        &canonical(&box_sign(&w, &f)),
    );
    w.store
        .set_retention(&identity_key(&r1.identity, 1), w.now() + 1000);
    let b = w.boot();
    assert_eq!(
        block_on(b.env().identity_chain(&r1.identity))
            .unwrap()
            .len(),
        2
    );
    block_on(b.env().maintain_retention(w.now()));
    assert!(
        w.store
            .retention_of(&identity_key(&r1.identity, 1))
            .unwrap()
            >= w.now() - 10 + TEN_Y
    );
    let c0 = w.store.retention_calls.load(Ordering::SeqCst);
    for _ in 0..5 {
        w.clock.advance(1000);
        block_on(b.env().identity_chain(&r1.identity)).unwrap();
        block_on(b.env().maintain_retention(w.now()));
    }
    assert_eq!(w.store.retention_calls.load(Ordering::SeqCst) - c0, 0);
}

#[test]
fn spec_retention_identity_predecessor_extended_after_a_failed_pass() {
    // A failed extension of an identity chain's N−1 is retried at the next pass.
    let w = World::new();
    let (_, _, c1, r1) = tenant_with(&w, 1);
    let f = add_passkey_file(&w, &c1, &r1, &passkey(2), true);
    w.store.force_put(
        &identity_key(&r1.identity, 2),
        &canonical(&box_sign(&w, &f)),
    );
    let b = w.boot();
    w.store.retention_read_down.store(true, Ordering::SeqCst);
    w.store.retention_down.store(true, Ordering::SeqCst);
    block_on(b.env().identity_chain(&r1.identity)).unwrap();
    block_on(b.env().maintain_retention(w.now()));
    w.store.retention_down.store(false, Ordering::SeqCst);
    w.store.retention_read_down.store(false, Ordering::SeqCst);
    w.store
        .set_retention(&identity_key(&r1.identity, 1), w.now() + 1000);
    block_on(b.env().identity_chain(&r1.identity)).unwrap();
    block_on(b.env().maintain_retention(w.now()));
    assert!(
        w.store
            .retention_of(&identity_key(&r1.identity, 1))
            .unwrap()
            >= w.now() - 10 + TEN_Y
    );
}

#[test]
fn spec_rulebook_decrypt_settings_fault_refuses_never_stops() {
    // AccessDenied from Decrypt is an AWS settings fault: refused and recorded, no stop.
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 2);
    w.kms.decrypt_settings.store(true, Ordering::SeqCst);
    let before = decrypt_calls(&w);
    let e = w.refresh(&w.boot(), &t).unwrap_err();
    assert!(matches!(e, RuleBookError::KmsUnavailable(_)), "{e:?}");
    assert!(w.stops().is_empty());
    assert!(
        decrypt_calls(&w) > before,
        "the Decrypt reached AWS and is recorded"
    );
    w.kms.decrypt_settings.store(false, Ordering::SeqCst);
    assert_eq!(w.refresh(&w.boot(), &t).unwrap().version, 2);
}

#[test]
fn spec_rulebook_key_check_comes_before_decrypt_and_never_stops() {
    // Review L2: with the key check failing no Decrypt is made, on load and on adoption.
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let b = w.boot();
    w.refresh(&b, &t).unwrap();
    let v2 = successor(&v1);
    w.submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    w.kms.key_check_fails.store(true, Ordering::SeqCst);
    let before = decrypt_calls(&w);
    for boot in [&b, &w.boot()] {
        let e = w.refresh(boot, &t).unwrap_err();
        assert!(matches!(e, RuleBookError::KmsUnavailable(_)), "{e:?}");
    }
    assert_eq!(
        decrypt_calls(&w),
        before,
        "no Decrypt after a failed key check"
    );
    assert!(w.stops().is_empty());
    assert!(w
        .kms
        .checked_keys
        .lock()
        .unwrap()
        .iter()
        .all(|k| k == MODE_A_ARN));
    w.kms.key_check_fails.store(false, Ordering::SeqCst);
    assert_eq!(w.refresh(&b, &t).unwrap().version, 2);
}

#[test]
fn spec_rulebook_submit_with_key_check_failing_is_refused_not_stopped() {
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let b = w.boot();
    w.refresh(&b, &t).unwrap();
    w.kms.key_check_fails.store(true, Ordering::SeqCst);
    let v2 = successor(&v1);
    let e = w
        .submit(&b, &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap_err();
    assert!(matches!(e, RuleBookError::KmsUnavailable(_)), "{e:?}");
    assert!(w.stops().is_empty());
    assert!(w.store.read(&rulebook_key(&t, 2)).is_none());
}

#[test]
fn spec_rulebook_mode_a_version_1_under_a_mode_c_key_stops() {
    // A mode A rule book (no rulebook_kms_key_arn) sealed under a configured mode C key stops the tenant.
    const MODE_C: &str = "arn:aws:kms:eu-west-1:111122223333:key/tenant-own";
    let w = World::new();
    w.mode_c_keys
        .lock()
        .unwrap()
        .insert(HOST.into(), MODE_C.into());
    let (t, v1, c, r) = tenant_with(&w, 1);
    assert!(v1.rulebook_kms_key_arn.is_none());
    w.store.purge(&rulebook_key(&t, 1));
    let bytes = sealed(
        &w,
        &t,
        1,
        MODE_C,
        &canonical(&file(v1.clone(), vec![approve(&w, &c, &r, &v1)])),
    );
    w.store.force_put(&rulebook_key(&t, 1), &bytes);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Unreadable, 1)
    );
}

#[test]
fn spec_rulebook_mode_c_key_equal_to_a_mode_a_key_is_refused_at_configuration() {
    // Security review of 856d0ba / 4ca2da4: a mode C key that is a mode A key, or not in the
    // canonical key ARN form (an alias), is refused with that exact error.
    let w = World::new();
    let env = || {
        Env::new(
            &w.store,
            EnvelopeCipher::new(&w.kms),
            &w.verifier,
            &w.box_keys,
            &w.ledger,
            &w.ledger,
            &w.switches,
            hosts(),
        )
        .unwrap()
    };
    let mode_c = |arn: &str| {
        env()
            .with_mode_c_rulebook_keys(BTreeMap::from([(HOST.to_string(), arn.to_string())]))
            .err()
            .unwrap_or_default()
    };
    assert!(
        mode_c(MODE_A_ARN).ends_with("is a mode A key"),
        "{}",
        mode_c(MODE_A_ARN)
    );
    for bad in [
        "arn:aws:kms:eu-west-1:111122223333:alias/tenant-own",
        "arn:aws:kms:eu-west-1:1:key/tenant-own",
        "arn:aws:kms:eu-west-1:111122223333:key/a/b",
        "arn:aws:kms:eu-west-1:acct:key/x",
    ] {
        assert!(mode_c(bad).contains("is not a KMS key ARN"), "{bad}");
    }
    assert_eq!(
        mode_c("arn:aws:kms:eu-west-1:111122223333:key/tenant-own"),
        ""
    );
}

#[test]
fn spec_rulebook_mode_a_key_list_is_checked_at_construction() {
    // A bad mode A key list (empty, repeated, wrong last entry, or not key ARNs) is refused in every build.
    use crate::env::check_mode_a_keys;
    let a = |s: &str| format!("arn:aws:kms:eu-central-1:000000000000:key/{s}");
    assert!(check_mode_a_keys(&[], &a("x"))
        .unwrap_err()
        .contains("empty"));
    assert!(check_mode_a_keys(&[a("x"), a("x")], &a("x"))
        .unwrap_err()
        .contains("twice"));
    assert!(check_mode_a_keys(&[a("x"), a("y")], &a("x"))
        .unwrap_err()
        .contains("last entry"));
    assert!(check_mode_a_keys(&[a("y")], &a("x"))
        .unwrap_err()
        .contains("last entry"));
    let alias = "arn:aws:kms:eu-central-1:000000000000:alias/x".to_string();
    assert!(check_mode_a_keys(std::slice::from_ref(&alias), &alias)
        .unwrap_err()
        .contains("not a KMS key ARN"));
    check_mode_a_keys(&[a("old"), a("x")], &a("x")).unwrap();
    // Through Env::new: an image list that repeats the encrypt key refuses the configuration.
    let w = World::new();
    w.kms.retired_mode_a.lock().unwrap().push(MODE_A_ARN.into());
    let e = Env::new(
        &w.store,
        EnvelopeCipher::new(&w.kms),
        &w.verifier,
        &w.box_keys,
        &w.ledger,
        &w.ledger,
        &w.switches,
        hosts(),
    )
    .err()
    .unwrap();
    assert!(e.contains("twice"), "{e}");
}

#[test]
fn spec_rulebook_retired_mode_a_keys_stay_readable() {
    // A version 1 under a retired mode A key loads while the image lists that key; the next
    // version is encrypted under the newest key and is adopted and loaded. Off the list: object fault.
    const OLD: &str = "arn:aws:kms:eu-central-1:000000000000:key/rulebook-mode-a-2025";
    let w = World::new();
    w.kms.retired_mode_a.lock().unwrap().push(OLD.into());
    let (t, v1, c, r) = tenant_with(&w, 1);
    w.store.purge(&rulebook_key(&t, 1));
    let bytes = sealed(
        &w,
        &t,
        1,
        OLD,
        &canonical(&file(v1.clone(), vec![approve(&w, &c, &r, &v1)])),
    );
    w.store.force_put(&rulebook_key(&t, 1), &bytes);
    let b = w.boot();
    assert_eq!(w.refresh(&b, &t).unwrap().version, 1);
    let v2 = successor(&v1);
    w.submit(&b, &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    let stored: EncryptedObject =
        serde_json::from_slice(&w.store.read(&rulebook_key(&t, 2)).unwrap()).unwrap();
    assert_eq!(
        stored.kms_key_arn, MODE_A_ARN,
        "new versions use the newest key"
    );
    assert_eq!(w.refresh(&b, &t).unwrap().version, 2);
    assert_eq!(w.refresh(&w.boot(), &t).unwrap().version, 2);
    // An image that dropped the old key (the list must only grow) refuses v1 before KMS.
    w.kms.retired_mode_a.lock().unwrap().clear();
    let before = decrypt_calls(&w);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Unreadable, 1)
    );
    assert_eq!(decrypt_calls(&w), before);
}

#[test]
fn spec_rulebook_encrypted_data_key_length_is_checked_before_kms() {
    // Security review of 856d0ba: a junk data-key blob is an object fault, never sent to KMS.
    for len in [0usize, crate::envelope::MAX_ENCRYPTED_DATA_KEY + 1] {
        let w = World::new();
        let (t, _, _, _) = tenant_with(&w, 1);
        let key = rulebook_key(&t, 1);
        let mut obj: EncryptedObject =
            serde_json::from_slice(&w.store.read(&key).unwrap()).unwrap();
        obj.encrypted_data_key = B64u::encode(&vec![7u8; len]);
        w.store.purge(&key);
        w.store.force_put(&key, &canonical(&obj));
        let before = decrypt_calls(&w);
        assert_eq!(
            stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
            (StopReason::Unreadable, 1),
            "len {len}"
        );
        assert_eq!(decrypt_calls(&w), before, "len {len}: no Decrypt");
    }
}

#[test]
fn spec_rulebook_duplicate_map_key_is_refused_by_the_checked_parser() {
    // Audit rank 12, made to discriminate: a duplicate key in a MAP (accounts) is silently accepted
    // by plain serde (last value wins); only from_slice_checked refuses it ("json: ...").
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    let mut v2 = v2;
    v2.accounts.insert("acct-dup".into(), rules());
    let (name, rules) = v2
        .accounts
        .iter()
        .next()
        .expect("a rule book with an account");
    let entry = format!(
        "{}:{}",
        serde_json::to_string(name).unwrap(),
        String::from_utf8(canonical(rules)).unwrap()
    );
    let good = String::from_utf8(canonical(&box_sign_rb(
        &w,
        &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]),
    )))
    .unwrap();
    let dup = good.replacen("\"accounts\":{", &format!("\"accounts\":{{{entry},"), 1);
    assert_ne!(dup, good);
    w.store.force_put(
        &rulebook_key(&t, 2),
        &sealed_raw(&w, &t, 2, MODE_A_ARN, dup.as_bytes()),
    );
    let d = stop_detail(w.refresh(&w.boot(), &t).unwrap_err());
    assert!(d.starts_with("json:"), "{d}");
}

#[test]
fn spec_keys_connect_passphrase_is_bound_to_its_key() {
    // The same binding for ConnectKey: a passphrase sealed for another key is refused.
    let w = World::new();
    let (c, r) = w.person(1);
    let mut k = new_key(&r, w.now());
    k.passphrase = Some(sealed_passphrase(&Hash32::of(b"another key"), b"p"));
    let bad = key_file(None, k.clone(), key_stmt(&w, &r, &c, connect_body()));
    assert!(matches!(
        key_put(&w, &bad),
        Err(RuleBookError::InvalidRecord(_))
    ));
    k.passphrase = Some(sealed_passphrase(&k.key_ref.clone(), b"p"));
    key_put(&w, &key_file(None, k, key_stmt(&w, &r, &c, connect_body()))).unwrap();
}

#[test]
fn spec_rulebook_mode_c_tenant_never_takes_a_mode_a_key() {
    // QA of 4ca2da4: tenant_keys never merges the mode A list into a mode C tenant's keys.
    const MODE_C: &str = "arn:aws:kms:eu-west-1:111122223333:key/tenant-own";
    let w = World::new();
    let (c, r) = w.person(1);
    w.mode_c_keys
        .lock()
        .unwrap()
        .insert(HOST.into(), MODE_C.into());
    let s = w.boot();
    let mut v1 = genesis(&[&r], 1);
    v1.rulebook_kms_key_arn = Some(MODE_C.into());
    let t = w
        .submit(&s, &file(v1.clone(), vec![approve(&w, &c, &r, &v1)]))
        .unwrap()
        .tenant;
    let v2 = successor(&v1);
    let bytes = sealed(
        &w,
        &t,
        2,
        MODE_A_ARN,
        &canonical(&file(v2.clone(), vec![approve(&w, &c, &r, &v2)])),
    );
    w.store.force_put(&rulebook_key(&t, 2), &bytes);
    let before = decrypt_calls(&w);
    assert_eq!(
        stop_at(w.refresh(&s, &t).unwrap_err()),
        (StopReason::Unreadable, 2)
    );
    // A fresh process reads the recorded stop (RecordedStop carries no version: the ledger head).
    assert_eq!(
        stop_of(w.refresh(&w.boot(), &t).unwrap_err()),
        StopReason::Unreadable
    );
    assert_eq!(decrypt_calls(&w), before, "refused before KMS");
}

#[test]
fn spec_rulebook_mode_a_tenant_may_use_any_listed_key_in_any_order() {
    // A later version under an OLDER listed mode A key than its predecessor still loads.
    const OLD: &str = "arn:aws:kms:eu-central-1:000000000000:key/rulebook-mode-a-2025";
    let w = World::new();
    w.kms.retired_mode_a.lock().unwrap().push(OLD.into());
    let (t, v1, c, r) = tenant_with(&w, 1);
    assert_eq!(envelope(&w, &t, 1).kms_key_arn, MODE_A_ARN);
    let v2 = successor(&v1);
    let bytes = sealed(
        &w,
        &t,
        2,
        OLD,
        &canonical(&file(v2.clone(), vec![approve(&w, &c, &r, &v2)])),
    );
    w.store.force_put(&rulebook_key(&t, 2), &bytes);
    let b = w.boot();
    assert_eq!(w.refresh(&b, &t).unwrap().version, 2);
    assert_eq!(w.refresh(&w.boot(), &t).unwrap().version, 2);
}

#[test]
fn spec_retention_displaced_predecessor_is_still_extended() {
    // Security review of 4ca2da4, finding 1: N−1's extension failed, then the chain grew in the same
    // process; the old N−1 is still extended at a later pass, not forgotten.
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    w.submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    let b = w.boot();
    w.store.set_retention(&rulebook_key(&t, 1), w.now() + 1000);
    w.store.retention_down.store(true, Ordering::SeqCst);
    w.refresh(&b, &t).unwrap();
    block_on(b.env().maintain_retention(w.now()));
    let v3 = successor(&v2);
    w.submit(&w.boot(), &file(v3.clone(), vec![approve(&w, &c, &r, &v3)]))
        .unwrap();
    assert_eq!(w.refresh(&b, &t).unwrap().version, 3);
    block_on(b.env().maintain_retention(w.now()));
    w.store.retention_down.store(false, Ordering::SeqCst);
    block_on(b.env().maintain_retention(w.now()));
    let v1_until = w.store.retention_of(&rulebook_key(&t, 1)).unwrap();
    assert!(
        v1_until >= w.now() - 10 + TEN_Y,
        "v1 retain-until {v1_until}, now {}",
        w.now()
    );
}

// ======================================== version 1's key is bound through the ledger

#[test]
fn spec_rulebook_v1_under_another_key_than_the_ledger_recorded_stops_before_kms() {
    // A mode C tenant's EnforcingVersion records its key; a planted v1 under any other key
    // (here the mode A key, which the box could decrypt) is an object fault, with no Decrypt.
    const MODE_C: &str = "arn:aws:kms:eu-west-1:111122223333:key/tenant-own";
    let w = World::new();
    let (c, r) = w.person(1);
    w.mode_c_keys
        .lock()
        .unwrap()
        .insert(HOST.into(), MODE_C.into());
    let s = w.boot();
    let mut v1 = genesis(&[&r], 1);
    v1.rulebook_kms_key_arn = Some(MODE_C.into());
    let t = w
        .submit(&s, &file(v1.clone(), vec![approve(&w, &c, &r, &v1)]))
        .unwrap()
        .tenant;
    assert!(w.ledger.bodies().iter().any(|b| matches!(
        b,
        RecordBody::EnforcingVersion { rulebook_kms_key_arn: Some(k), .. } if k == MODE_C
    )));
    let mut planted = v1.clone();
    planted.rulebook_kms_key_arn = None;
    w.store.purge(&rulebook_key(&t, 1));
    let bytes = sealed(
        &w,
        &t,
        1,
        MODE_A_ARN,
        &canonical(&file(planted.clone(), vec![approve(&w, &c, &r, &planted)])),
    );
    w.store.force_put(&rulebook_key(&t, 1), &bytes);
    let before = decrypt_calls(&w);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Unreadable, 1)
    );
    assert_eq!(decrypt_calls(&w), before, "refused before KMS");
}

#[test]
fn spec_rulebook_unledgered_mode_c_version_1_is_refused_then_loads() {
    // A mode C v1 with no ledger record yet is refused (retry + alarm), never decrypted and
    // never a stop. Once its EnforcingVersion lands, the same process loads it.
    const MODE_C: &str = "arn:aws:kms:eu-west-1:111122223333:key/tenant-own";
    let w = World::new();
    let (c, r) = w.person(1);
    w.mode_c_keys
        .lock()
        .unwrap()
        .insert(HOST.into(), MODE_C.into());
    let mut v1 = genesis(&[&r], 1);
    v1.rulebook_kms_key_arn = Some(MODE_C.into());
    let t = tenant_of(&v1).unwrap();
    let signed = box_sign_rb(&w, &file(v1.clone(), vec![approve(&w, &c, &r, &v1)]));
    w.store.force_put(
        &rulebook_key(&t, 1),
        &sealed(&w, &t, 1, MODE_C, &canonical(&signed)),
    );
    let b = w.boot();
    let before = decrypt_calls(&w);
    for _ in 0..2 {
        let e = w.refresh(&b, &t).unwrap_err();
        assert!(matches!(e, RuleBookError::UnledgeredModeC(_)), "{e:?}");
        assert_eq!(e.refusal(), RefusalReason::RuleBookUnavailable);
    }
    assert_eq!(decrypt_calls(&w), before, "no KMS call");
    assert!(w.stops().is_empty(), "never a stop");
    // The accepting box's record lands.
    block_on(RecordWriter::write(
        &w.ledger,
        Some(&t),
        None,
        RecordBody::EnforcingVersion {
            tenant: t.clone(),
            version: 1,
            rulebook_hash: v1.hash().unwrap(),
            rulebook_kms_key_arn: Some(MODE_C.into()),
        },
    ))
    .unwrap();
    assert_eq!(w.refresh(&b, &t).unwrap().version, 1);
}

#[test]
fn spec_rulebook_unledgered_v1_under_an_unknown_key_still_stops() {
    // A v1 under a key that is neither mode A nor configured mode C is an
    // object fault even with no ledger head (never decrypted).
    let w = World::new();
    let (c, r) = w.person(1);
    let v1 = genesis(&[&r], 1);
    let t = tenant_of(&v1).unwrap();
    let other = "arn:aws:kms:eu-west-1:111122223333:key/someone-else";
    w.store.force_put(
        &rulebook_key(&t, 1),
        &sealed(
            &w,
            &t,
            1,
            other,
            &canonical(&file(v1.clone(), vec![approve(&w, &c, &r, &v1)])),
        ),
    );
    let before = decrypt_calls(&w);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Unreadable, 1)
    );
    assert_eq!(decrypt_calls(&w), before);
}

// ======================================== version 1 recovery by re-submission; review hardenings

const MODE_C_OWN: &str = "arn:aws:kms:eu-west-1:111122223333:key/tenant-own";

/// A mode C v1 written to S3 (box-signed, under `arn`) whose EnforcingVersion never landed.
fn unledgered_v1(w: &World, arn: &str) -> (TenantId, RuleBookFile, Credential, IdentityRecord) {
    let (c, r) = w.person(1);
    w.mode_c_keys
        .lock()
        .unwrap()
        .insert(HOST.into(), MODE_C_OWN.into());
    let mut v1 = genesis(&[&r], 1);
    v1.rulebook_kms_key_arn = Some(MODE_C_OWN.into());
    let t = tenant_of(&v1).unwrap();
    let f = file(v1.clone(), vec![approve(w, &c, &r, &v1)]);
    w.store.force_put(
        &rulebook_key(&t, 1),
        &sealed(w, &t, 1, arn, &canonical(&box_sign_rb(w, &f))),
    );
    (t, f, c, r)
}

#[test]
fn spec_rulebook_identical_resubmission_ledgers_an_unledgered_mode_c_v1() {
    // The same v1 submitted again recovers it: decrypted under the keys
    // host's configured key, identical content, EnforcingVersion recorded; every box then loads it.
    let w = World::new();
    let (t, f, _, _) = unledgered_v1(&w, MODE_C_OWN);
    let b = w.boot();
    assert!(matches!(
        w.refresh(&b, &t).unwrap_err(),
        RuleBookError::UnledgeredModeC(_)
    ));
    let acc = w.submit(&b, &f).unwrap();
    assert_eq!((acc.tenant.clone(), acc.version), (t.clone(), 1));
    assert!(w.ledger.bodies().iter().any(|x| matches!(
        x,
        RecordBody::EnforcingVersion { tenant, version: 1, rulebook_kms_key_arn: Some(k), .. }
            if *tenant == t && k == MODE_C_OWN
    )));
    assert!(w.stops().is_empty());
    assert_eq!(w.refresh(&w.boot(), &t).unwrap().version, 1);
    assert_eq!(w.refresh(&b, &t).unwrap().version, 1);
}

#[test]
fn spec_rulebook_different_resubmission_of_an_unledgered_v1_is_refused() {
    // Other content under the same name (here: another approval statement) is the normal
    // "version taken" refusal: nothing ledgered, nothing stopped.
    let w = World::new();
    let (_, f, c, r) = unledgered_v1(&w, MODE_C_OWN);
    let other = file(f.rulebook.clone(), vec![approve(&w, &c, &r, &f.rulebook)]);
    assert_ne!(other, f);
    let e = w.submit(&w.boot(), &other).unwrap_err();
    assert!(
        matches!(e, RuleBookError::VersionTaken { version: 1 }),
        "{e:?}"
    );
    assert!(!w
        .ledger
        .bodies()
        .iter()
        .any(|x| matches!(x, RecordBody::EnforcingVersion { .. })));
    assert!(w.stops().is_empty());
}

#[test]
fn spec_rulebook_resubmission_never_decrypts_under_another_key() {
    // The recovery decrypts only when the envelope names exactly the key configured for
    // the submission's keys host. A v1 under ANOTHER tenant's configured mode C key (another keys
    // host) is refused as unledgered on load and as "version taken" on re-submission: no Decrypt
    // under the victim's key, no stop.
    const OTHER: &str = "arn:aws:kms:eu-west-1:111122223333:key/other-tenant";
    let w = World::new();
    // Sealing needs no configuration; the second host's key is configured for the box below.
    let (t, f, _, _) = unledgered_v1(&w, OTHER);
    w.mode_c_keys
        .lock()
        .unwrap()
        .insert(HOST2.into(), OTHER.into());
    let b = w.boot_with_hosts(BTreeSet::from([HOST.to_string(), HOST2.to_string()]));
    let before = decrypt_calls(&w);
    assert!(matches!(
        w.refresh(&b, &t).unwrap_err(),
        RuleBookError::UnledgeredModeC(_)
    ));
    let e = w.submit(&b, &f).unwrap_err();
    assert!(
        matches!(e, RuleBookError::VersionTaken { version: 1 }),
        "{e:?}"
    );
    assert_eq!(
        decrypt_calls(&w),
        before,
        "no Decrypt under the other tenant's key"
    );
    assert!(w.stops().is_empty());
}

#[test]
fn spec_rulebook_a_keyless_record_never_unbinds_the_tenant_key() {
    // Security review of cb8ee7f: a key-less EnforcingVersion after a keyed one (a pre-v0.29 box
    // after a rollback) keeps the binding: a planted v1 under another key still stops before KMS.
    let w = World::new();
    let (c, r) = w.person(1);
    w.mode_c_keys
        .lock()
        .unwrap()
        .insert(HOST.into(), MODE_C_OWN.into());
    let s = w.boot();
    let mut v1 = genesis(&[&r], 1);
    v1.rulebook_kms_key_arn = Some(MODE_C_OWN.into());
    let t = w
        .submit(&s, &file(v1.clone(), vec![approve(&w, &c, &r, &v1)]))
        .unwrap()
        .tenant;
    block_on(RecordWriter::write(
        &w.ledger,
        Some(&t),
        None,
        RecordBody::EnforcingVersion {
            tenant: t.clone(),
            version: 1,
            rulebook_hash: v1.hash().unwrap(),
            rulebook_kms_key_arn: None,
        },
    ))
    .unwrap();
    let mut planted = v1.clone();
    planted.rulebook_kms_key_arn = None;
    w.store.purge(&rulebook_key(&t, 1));
    let bytes = sealed(
        &w,
        &t,
        1,
        MODE_A_ARN,
        &canonical(&file(planted.clone(), vec![approve(&w, &c, &r, &planted)])),
    );
    w.store.force_put(&rulebook_key(&t, 1), &bytes);
    let before = decrypt_calls(&w);
    assert_eq!(
        stop_at(w.refresh(&w.boot(), &t).unwrap_err()),
        (StopReason::Unreadable, 1)
    );
    assert_eq!(decrypt_calls(&w), before);
}

#[test]
fn spec_rulebook_recovery_runs_before_freshness_and_claims() {
    // The watcher alarms only after the retry window, so
    // the identical re-submission comes long after its approvals' ±5 minutes, and their replay
    // slots were taken by the crashed box. It still recovers: approvals are checked as stored, not
    // live, and nothing is claimed again. A DIFFERENT submission reusing one of those statements
    // takes the normal path and is refused as a replay.
    let w = World::new();
    let (t, f, c, r) = unledgered_v1(&w, MODE_C_OWN);
    for a in &f.approvals {
        w.verifier.mark_claimed(a);
    }
    // Within the window: other content with a reused statement → the claim-first path → replay.
    let mut other = f.clone();
    other.approvals.push(approve(&w, &c, &r, &f.rulebook));
    let e = w.submit(&w.boot(), &other).unwrap_err();
    assert_eq!(e, RuleBookError::Statement(StatementRefusal::NonceReused));
    assert!(!w
        .ledger
        .bodies()
        .iter()
        .any(|x| matches!(x, RecordBody::EnforcingVersion { .. })));
    assert!(w.stops().is_empty());
    // An hour later (the watcher's alarm): the identical v1 still recovers.
    w.clock.advance(60 * 60 * 1000);
    let acc = w.submit(&w.boot(), &f).unwrap();
    assert_eq!((acc.tenant.clone(), acc.version), (t.clone(), 1));
    assert!(w.stops().is_empty());
    assert_eq!(w.refresh(&w.boot(), &t).unwrap().version, 1);
}

#[test]
fn spec_rulebook_recovery_records_a_fault_in_the_tenants_own_object() {
    // Security review of b0b18bf, F2: an object at T's own path under T's own key that is not a
    // box's (no box signature) is a genuine fault: recorded as a stop, not swallowed.
    let w = World::new();
    let (c, r) = w.person(1);
    w.mode_c_keys
        .lock()
        .unwrap()
        .insert(HOST.into(), MODE_C_OWN.into());
    let mut v1 = genesis(&[&r], 1);
    v1.rulebook_kms_key_arn = Some(MODE_C_OWN.into());
    let t = tenant_of(&v1).unwrap();
    let f = file(v1.clone(), vec![approve(&w, &c, &r, &v1)]);
    w.store.force_put(
        &rulebook_key(&t, 1),
        &sealed_raw(&w, &t, 1, MODE_C_OWN, &canonical(&f)),
    );
    let e = w.submit(&w.boot(), &f).unwrap_err();
    assert_eq!(stop_at(e), (StopReason::InvalidProof, 1));
    assert!(!w.stops().is_empty(), "the stop is recorded");
}

// ---- apply-path key statements arrive with keys-intake's replay claim ----

fn remove_of(w: &World, c: &Credential, r: &IdentityRecord, k1: &KeyRecordFile) -> KeyRecordFile {
    let remove = key_stmt(
        w,
        r,
        c,
        StatementBody::RemoveKey {
            key_ref: k1.record.key_ref.clone(),
        },
    );
    let mut base = k1.record.clone();
    base.status = KeyStatus::Removed;
    key_file(Some(&k1.record), base, remove)
}

fn signed_of(f: &KeyRecordFile) -> SignedStatement {
    let KeyProof::Statement { signed } = &f.proof else {
        panic!("a statement proof")
    };
    signed.clone()
}

fn acc_of(f: &KeyRecordFile) -> RecordBody {
    accepted_for(
        f.record.cause.clone(),
        f.record.owner.clone(),
        "key",
        head_of(f),
    )
}

#[test]
fn spec_keys_append_consumes_the_pre_taken_claim() {
    let w = World::new();
    let (c, r) = w.person(1);
    let k1 = connected(&w, &c, &r);
    let f = remove_of(&w, &c, &r, &k1);
    let claim = w.verifier.claim(&signed_of(&f)).unwrap();
    block_on(
        w.boot()
            .env()
            .append_key(&f, acc_of(&f), Some(claim), tn(w.now())),
    )
    .unwrap();
    assert!(w.store.read(&key_path(&k1.record.key_ref, 2)).is_some());
    assert!(
        w.verifier.released_claims.lock().unwrap().is_empty(),
        "consumed"
    );
    assert!(
        w.verifier.claim(&signed_of(&f)).is_none(),
        "the statement stays used"
    );
}

#[test]
fn spec_keys_append_statement_needs_its_claim() {
    let w = World::new();
    let (c, r) = w.person(1);
    let k1 = connected(&w, &c, &r);
    let f = remove_of(&w, &c, &r, &k1);
    let e = block_on(w.boot().env().append_key(&f, acc_of(&f), None, tn(w.now()))).unwrap_err();
    assert!(
        matches!(e, RuleBookError::InvalidRecord(ref d) if d.contains("replay claim keys-intake took")),
        "{e:?}"
    );
    assert!(w.store.read(&key_path(&k1.record.key_ref, 2)).is_none());
}

#[test]
fn spec_keys_append_refuses_a_claim_for_another_statement_and_releases_it() {
    let w = World::new();
    let (c, r) = w.person(1);
    let k1 = connected(&w, &c, &r);
    let f = remove_of(&w, &c, &r, &k1);
    let other = key_stmt(
        &w,
        &r,
        &c,
        StatementBody::RemoveKey {
            key_ref: k1.record.key_ref.clone(),
        },
    );
    let wrong = w.verifier.claim(&other).unwrap();
    let wrong_hash = wrong.statement_hash.clone();
    let e = block_on(
        w.boot()
            .env()
            .append_key(&f, acc_of(&f), Some(wrong), tn(w.now())),
    )
    .unwrap_err();
    assert_eq!(e, RuleBookError::Statement(StatementRefusal::NonceReused));
    assert!(w.store.read(&key_path(&k1.record.key_ref, 2)).is_none());
    assert_eq!(
        *w.verifier.released_claims.lock().unwrap(),
        vec![wrong_hash]
    );
}

#[test]
fn spec_keys_box_check_takes_no_claim() {
    let w = World::new();
    let (c, r) = w.person(1);
    let k1 = connected(&w, &c, &r);
    let other = key_stmt(
        &w,
        &r,
        &c,
        StatementBody::RemoveKey {
            key_ref: k1.record.key_ref.clone(),
        },
    );
    let stray = w.verifier.claim(&other).unwrap();
    let f = checked_with(
        &k1.record,
        box_check_at(
            &k1.record.key_ref,
            &k1.record,
            passing(),
            b"fake-box",
            k1.record.at + 1,
        ),
        KeyStatus::Active,
    );
    let e = block_on(
        w.boot()
            .env()
            .append_key(&f, acc_of(&f), Some(stray), tn(w.now())),
    )
    .unwrap_err();
    assert!(matches!(e, RuleBookError::InvalidRecord(_)), "{e:?}");
    assert_eq!(
        w.verifier.released_claims.lock().unwrap().len(),
        1,
        "given back"
    );
    key_put(&w, &f).unwrap();
}

#[test]
fn spec_keys_claim_is_released_only_when_certainly_unwritten() {
    let w = World::new();
    let (c, r) = w.person(1);
    let k1 = connected(&w, &c, &r);
    // S3 gives no reply: the write may have landed, so the claim is kept.
    let f = remove_of(&w, &c, &r, &k1);
    let claim = w.verifier.claim(&signed_of(&f)).unwrap();
    w.store.fail_next_put(false);
    let e = block_on(
        w.boot()
            .env()
            .append_key(&f, acc_of(&f), Some(claim), tn(w.now())),
    )
    .unwrap_err();
    assert!(matches!(e, RuleBookError::S3Unavailable(_)), "{e:?}");
    assert!(
        w.verifier.released_claims.lock().unwrap().is_empty(),
        "kept"
    );
    // Another writer took seq 2 first (S3's 412): certainly not ours, so the claim goes back.
    let g = remove_of(&w, &c, &r, &k1);
    let claim = w.verifier.claim(&signed_of(&g)).unwrap();
    w.store.rival_next_put(b"{}", true);
    let e = block_on(
        w.boot()
            .env()
            .append_key(&g, acc_of(&g), Some(claim), tn(w.now())),
    )
    .unwrap_err();
    assert_eq!(e, RuleBookError::VersionTaken { version: 2 });
    assert_eq!(
        *w.verifier.released_claims.lock().unwrap(),
        vec![signed_of(&g).statement.hash().unwrap()]
    );
}

#[test]
fn box_verdicts_vouch_for_exact_bytes_only() {
    use crate::ports::BoxVerdicts;
    use pb_formats::record::BoxFileSignature;
    let sig = BoxFileSignature {
        record_key_id: Hash32::of(b"k"),
        sig: B64u::encode(b"sig"),
    };
    let mut v = BoxVerdicts::default();
    v.insert(b"payload", &sig);
    assert!(v.verified(b"payload", &sig));
    assert!(!v.verified(b"payload2", &sig), "other bytes");
    let mut copied = sig.clone();
    copied.record_key_id = Hash32::of(b"other key");
    assert!(!v.verified(b"payload", &copied), "another key id");
    copied = sig.clone();
    copied.sig = B64u::encode(b"sig2");
    assert!(!v.verified(b"payload", &copied), "another signature");
}

#[test]
fn spec_keys_claim_is_kept_when_written_but_head_pending() {
    // QA: a file in S3 whose ledger record is still pending counts as written; the claim stays used.
    let w = World::new();
    let (c, r) = w.person(1);
    let k1 = connected(&w, &c, &r);
    let f = remove_of(&w, &c, &r, &k1);
    let claim = w.verifier.claim(&signed_of(&f)).unwrap();
    w.ledger.refuse_heads.store(true, Ordering::SeqCst);
    let e = block_on(
        w.boot()
            .env()
            .append_key(&f, acc_of(&f), Some(claim), tn(w.now())),
    )
    .unwrap_err();
    assert!(matches!(e, RuleBookError::WrittenHeadPending(_)), "{e:?}");
    assert!(w.store.read(&key_path(&k1.record.key_ref, 2)).is_some());
    assert!(
        w.verifier.released_claims.lock().unwrap().is_empty(),
        "kept"
    );
    // An ambiguous reply that did land is a plain success, and the claim stays used too.
    let w = World::new();
    let (c2, r2) = w.person(1);
    let k2 = connected(&w, &c2, &r2);
    let g = remove_of(&w, &c2, &r2, &k2);
    let claim = w.verifier.claim(&signed_of(&g)).unwrap();
    w.store.fail_next_put(true);
    block_on(
        w.boot()
            .env()
            .append_key(&g, acc_of(&g), Some(claim), tn(w.now())),
    )
    .unwrap();
    assert!(w.verifier.released_claims.lock().unwrap().is_empty());
}

#[test]
fn spec_identity_claim_is_kept_when_s3_may_have_written() {
    // QA: an identity write whose outcome is unknown (S3Unavailable) keeps its statement used.
    let w = World::new();
    let (c1, r1) = w.person(1);
    let f = add_passkey_file(&w, &c1, &r1, &passkey(2), true);
    w.store.fail_next_put(false);
    assert!(matches!(
        append(&w, &f),
        Err(RuleBookError::S3Unavailable(_))
    ));
    assert!(w.verifier.released.lock().unwrap().is_empty(), "kept");
}

// ======================================== the recorded key comes only from a keyed EnforcingVersion

#[test]
fn spec_rulebook_a_head_without_a_recorded_key_takes_the_no_head_rule() {
    // A ledger head that is only a StatementAccepted (its EnforcingVersion not landed) records
    // no key. That is never "pre-v0.29, any configured key": a mode C v1 is refused and retried with
    // no KMS call, exactly as with no head.
    let w = World::new();
    let (c, r) = w.person(1);
    w.mode_c_keys
        .lock()
        .unwrap()
        .insert(HOST.into(), MODE_C_OWN.into());
    let mut v1 = genesis(&[&r], 1);
    v1.rulebook_kms_key_arn = Some(MODE_C_OWN.into());
    let t = tenant_of(&v1).unwrap();
    let signed = box_sign_rb(&w, &file(v1.clone(), vec![approve(&w, &c, &r, &v1)]));
    w.store.force_put(
        &rulebook_key(&t, 1),
        &sealed(&w, &t, 1, MODE_C_OWN, &canonical(&signed)),
    );
    block_on(RecordWriter::write(
        &w.ledger,
        Some(&t),
        Some(&r.identity),
        RecordBody::StatementAccepted {
            statement_hash: Hash32::of(b"approval"),
            identity: r.identity.clone(),
            statement_kind: "rule_book_version".into(),
            head: Some(pb_formats::record::RecordHead {
                chain: "rulebook".into(),
                id: t.clone(),
                seq: 1,
            }),
            backfilled: false,
        },
    ))
    .unwrap();
    let before = decrypt_calls(&w);
    let e = w.refresh(&w.boot(), &t).unwrap_err();
    assert!(matches!(e, RuleBookError::UnledgeredModeC(_)), "{e:?}");
    assert_eq!(decrypt_calls(&w), before, "no KMS call");
    assert!(w.stops().is_empty(), "never a stop");
}

#[test]
fn spec_rulebook_a_dropped_enforcing_version_is_rewritten_with_its_key_by_the_next_load() {
    // Re-drive: a box that loads the S3 head while the ledger's newest EnforcingVersion is
    // older (here: dropped) writes it, with its key, even after a restart.
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    let v2 = successor(&v1);
    w.ledger.drop_heads.store(true, Ordering::SeqCst);
    assert!(w
        .submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .is_err());
    w.ledger.drop_heads.store(false, Ordering::SeqCst);
    assert_eq!(enforcing_count(&w, 2), 0, "dropped");
    // A fresh boot loads v2 from S3 and restores the record.
    assert_eq!(w.refresh(&w.boot(), &t).unwrap(), v2);
    let keyed = w.ledger.bodies().iter().any(|b| {
        matches!(b, RecordBody::EnforcingVersion { version: 2, rulebook_kms_key_arn: Some(k), .. } if k == MODE_A_ARN)
    });
    assert!(keyed, "re-written with the tenant's own key");
    assert_eq!(enforcing_count(&w, 2), 1);
}

#[test]
fn spec_rulebook_an_unavailable_replay_check_is_a_503_never_a_refusal() {
    // box-transport 3b-4: until box-records' replay state is ready, a live approval can't be judged. That is
    // LedgerUnavailable (retry), never refused{Internal}.
    let w = World::new();
    let (c, r) = w.person(1);
    let v1 = genesis(&[&r], 1);
    w.verifier.replay_down.store(true, Ordering::SeqCst);
    let e = w
        .submit(&w.boot(), &file(v1.clone(), vec![approve(&w, &c, &r, &v1)]))
        .unwrap_err();
    assert!(matches!(e, RuleBookError::LedgerUnavailable(_)), "{e:?}");
    assert_eq!(
        e.to_api().unwrap_err().code,
        pb_formats::api::ApiErrorCode::LedgerUnavailable
    );
    w.verifier.replay_down.store(false, Ordering::SeqCst);
    assert_eq!(
        w.submit(&w.boot(), &file(v1.clone(), vec![approve(&w, &c, &r, &v1)]))
            .unwrap()
            .version,
        1
    );
}

#[test]
fn rulebook_deleted_from_s3_is_a_stop_never_no_limits() {
    // "No rule book" means "no box limits", so a tenant whose versions all vanish from S3 must never
    // read as having none: the ledger's enforced head proves one existed, and a fresh boot stops the tenant.
    let w = World::new();
    let (t, _, _, _) = tenant_with(&w, 1);
    w.refresh(&w.boot(), &t).unwrap();
    w.store.purge(&rulebook_key(&t, 1));
    let b = w.boot();
    let e = w.refresh(&b, &t).unwrap_err();
    assert_ne!(
        e,
        RuleBookError::NoRuleBook(t.clone()),
        "never \"no rule book\""
    );
    assert_eq!(stop_of(e), StopReason::Rollback);
    assert!(b.stopped(&t).is_some(), "the tenant is stopped");
}

#[test]
fn enforced_checked_never_reads_a_stop_as_no_rulebook() {
    let w = World::new();
    let nobody = Hash32::of(b"nobody");
    let b = w.boot();
    assert_eq!(
        b.enforced_checked(&nobody),
        Ok(None),
        "nothing loaded, not stopped"
    );
    let (t, _, _, _) = tenant_with(&w, 2);
    w.refresh(&b, &t).unwrap();
    assert_eq!(b.enforced_checked(&t).unwrap().map(|r| r.version), Some(2));
    w.store.purge(&rulebook_key(&t, 2));
    assert!(w.refresh(&b, &t).is_err());
    assert_eq!(
        b.enforced(&t),
        None,
        "the old accessor can't tell a stop from nothing"
    );
    assert!(
        matches!(
            b.enforced_checked(&t),
            Err(RuleBookError::TenantStopped { .. })
        ),
        "a stop is a stop"
    );
}

#[test]
fn none_caps_are_accepted_and_bad_some_values_still_refused() {
    use crate::accept::validate_shape;
    let w = World::new();
    let (_, r) = w.person(1);
    let mut rb = genesis(&[&r], 1);
    rb.defaults.max_order_notional_usd = None;
    rb.defaults.max_leverage = None;
    rb.defaults.daily_turnover_usd = None;
    rb.defaults.price_band_bps = None;
    rb.defaults.markets = None;
    assert_eq!(validate_shape(&rb, &hosts()), Ok(()));
    for field in [
        "max_order_notional_usd",
        "max_leverage",
        "daily_turnover_usd",
    ] {
        for bad in ["-1", "1e3", "x"] {
            let mut b = rb.clone();
            let v = Some(Decimal(bad.into()));
            match field {
                "max_order_notional_usd" => b.defaults.max_order_notional_usd = v,
                "max_leverage" => b.defaults.max_leverage = v,
                _ => b.defaults.daily_turnover_usd = v,
            }
            assert_eq!(
                validate_shape(&b, &hosts()),
                Err(RuleBookError::InvalidRuleBook(format!(
                    "defaults.{field} must be a non-negative decimal"
                ))),
                "{field} = {bad}"
            );
        }
    }
}

// ---- every tenant gets a rule book with its first key ----

fn silent_v1(owner: &IdentityRecord) -> RuleBook {
    let mut rb = genesis(&[owner], 1);
    rb.accept_fast_lane = true;
    rb.defaults = AccountRules {
        markets: None,
        max_order_notional_usd: None,
        max_leverage: None,
        daily_turnover_usd: None,
        price_band_bps: None,
    };
    rb
}

fn first_key_body(rulebook_hash: Hash32) -> StatementBody {
    StatementBody::ConnectKeyNewTenant {
        exchange: Exchange::Bybit,
        intake: KeyIntake::BringYourOwn,
        key_spec: KeySpec::Rsa2048,
        exchange_key_id: Some("pub-1".into()),
        label: None,
        rulebook_hash,
        exchange_host: None,
    }
}

/// Seq 1 of key `n`, signed by `r` with a first-key statement naming `rulebook_hash`, attached to it.
fn first_key(
    w: &World,
    c: &Credential,
    r: &IdentityRecord,
    rulebook_hash: Hash32,
    n: u8,
) -> KeyRecordFile {
    let mut k = new_key(r, w.now());
    k.kms_key_arn = format!("{ARN}-{n}");
    k.key_ref = Hash32::of(k.kms_key_arn.as_bytes());
    k.tenant = Some(rulebook_hash.clone());
    key_file(None, k, key_stmt(w, r, c, first_key_body(rulebook_hash)))
}

fn connect_new(w: &World, v1: &RuleBook, f: &KeyRecordFile) -> Result<TenantId, RuleBookError> {
    let acc = accepted_for(
        f.record.cause.clone(),
        f.record.owner.clone(),
        "key",
        head_of(f),
    );
    block_on(w.boot().connect_new_tenant(v1, f, acc, tn(w.now())))
}

fn no_rulebook(w: &World, t: &TenantId) -> bool {
    matches!(w.refresh(&w.boot(), t), Err(RuleBookError::NoRuleBook(_)))
}

#[test]
fn first_key_writes_the_silent_v1_then_the_key_attached_to_it() {
    let w = World::new();
    let (c, r) = w.person(1);
    let v1 = silent_v1(&r);
    let t = v1.hash().unwrap();
    let f = first_key(&w, &c, &r, t.clone(), 1);
    assert_eq!(connect_new(&w, &v1, &f).unwrap(), t);
    assert_eq!(w.refresh(&w.boot(), &t).unwrap(), v1);
    let k1 = format!("keys/{}/000000000001.json", f.record.key_ref.0);
    assert!(w.store.keys().contains(&k1), "the key's seq 1 is written");
    // A later limit is an ordinary v2 approved by the owner, None caps counted as unbounded.
    let mut v2 = successor(&v1);
    v2.defaults.max_leverage = Some(Decimal("2".into()));
    let file = RuleBookFile {
        approvals: vec![approve_at(&c, &r, &v2, w.now())],
        rulebook: v2,
        box_signature: None,
    };
    assert!(w.submit(&w.boot(), &file).is_ok());
}

#[test]
fn a_replayed_first_key_statement_is_refused() {
    let w = World::new();
    let (c, r) = w.person(1);
    let v1 = silent_v1(&r);
    let f = first_key(&w, &c, &r, v1.hash().unwrap(), 1);
    connect_new(&w, &v1, &f).unwrap();
    assert!(matches!(
        connect_new(&w, &v1, &f),
        Err(RuleBookError::Statement(StatementRefusal::NonceReused))
    ));
}

#[test]
fn a_retry_with_the_same_v1_is_idempotent() {
    let w = World::new();
    let (c, r) = w.person(1);
    let v1 = silent_v1(&r);
    let t = v1.hash().unwrap();
    connect_new(&w, &v1, &first_key(&w, &c, &r, t.clone(), 1)).unwrap();
    // A fresh statement (new nonce) naming the same v1: no second v1 write, the key is connected.
    assert_eq!(
        connect_new(&w, &v1, &first_key(&w, &c, &r, t.clone(), 2)).unwrap(),
        t
    );
    assert_eq!(w.refresh(&w.boot(), &t).unwrap().version, 1);
}

#[test]
fn every_bad_v1_is_refused_before_anything_is_written() {
    let w = World::new();
    let (c, r) = w.person(1);
    let (_, other) = w.person(2);
    let good = silent_v1(&r);
    let mut cases: Vec<(&str, RuleBook, Hash32)> = Vec::new();
    // The statement names another hash.
    cases.push(("hash mismatch", good.clone(), Hash32::of(b"not v1")));
    let mut add = |name: &'static str, f: &dyn Fn(&mut RuleBook)| {
        let mut rb = good.clone();
        f(&mut rb);
        let h = rb.hash().unwrap();
        cases.push((name, rb, h));
    };
    add("approver other than the signer", &|rb| {
        rb.approvers.identities = vec![other.identity.clone()]
    });
    add("an extra approver", &|rb| {
        rb.approvers.identities.push(other.identity.clone())
    });
    add("threshold 2", &|rb| {
        rb.approvers.threshold = 2;
        rb.approvers.identities.push(other.identity.clone());
    });
    add("version 2", &|rb| rb.version = 2);
    add("tenant set", &|rb| rb.tenant = Some(Hash32::of(b"t")));
    add("prev_hash set", &|rb| rb.prev_hash = Some(Hash32::of(b"p")));
    add("another keys_host", &|rb| {
        rb.keys_host = "keys.other.example".into()
    });
    add("rulebook_kms_key_arn set", &|rb| {
        rb.rulebook_kms_key_arn = Some("arn:aws:kms:eu-central-1:1:key/rb".into())
    });
    for (i, (name, rb, h)) in cases.into_iter().enumerate() {
        let f = first_key(&w, &c, &r, h.clone(), 10 + i as u8);
        assert!(connect_new(&w, &rb, &f).is_err(), "{name}: refused");
        assert!(no_rulebook(&w, &h), "{name}: no v1 written");
        assert!(
            no_rulebook(&w, &rb.hash().unwrap()),
            "{name}: no v1 written"
        );
        // Refused before the live check: the statement's nonce is not burnt.
        assert!(
            w.verifier
                .claim(match &f.proof {
                    KeyProof::Statement { signed } => signed,
                    _ => unreachable!(),
                })
                .is_some(),
            "{name}: nonce kept"
        );
    }
}

#[test]
fn the_key_must_be_attached_to_the_new_tenant() {
    let w = World::new();
    let (c, r) = w.person(1);
    let v1 = silent_v1(&r);
    let t = v1.hash().unwrap();
    let mut f = first_key(&w, &c, &r, t.clone(), 1);
    f.record.tenant = None;
    assert!(connect_new(&w, &v1, &f).is_err());
    assert!(no_rulebook(&w, &t));
}

#[test]
fn a_first_key_statement_goes_only_with_its_key_and_v1() {
    let w = World::new();
    let (c, r) = w.person(1);
    let v1 = silent_v1(&r);
    let t = v1.hash().unwrap();
    let f = first_key(&w, &c, &r, t.clone(), 1);
    // Not as a rule-book file alone...
    let KeyProof::Statement { signed } = &f.proof else {
        unreachable!()
    };
    let file = RuleBookFile {
        rulebook: v1.clone(),
        approvals: vec![signed.clone()],
        box_signature: None,
    };
    assert!(matches!(
        w.submit(&w.boot(), &file),
        Err(RuleBookError::ApprovalMismatch(_))
    ));
    // ...nor as a key alone.
    assert!(matches!(
        key_put(&w, &f),
        Err(RuleBookError::InvalidRecord(_))
    ));
    assert!(no_rulebook(&w, &t));
    // And a plain ConnectKey can't start attached.
    let mut k = new_key(&r, w.now());
    k.tenant = Some(t);
    assert!(key_put(&w, &key_file(None, k, key_stmt(&w, &r, &c, connect_body()))).is_err());
}

// ---------------------------------------------------------------- box-config canaries

/// The config record wins over anything in S3 under the same identity, and is never written to.
#[test]
fn canary_identity_resolves_from_config_and_is_never_written() {
    let w = World::new();
    let (c, r) = w.person(1);
    let mut cfg = r.clone();
    cfg.at = 0;
    cfg.keys_host = "keys.config.example".into();
    w.verifier
        .config_identities
        .lock()
        .unwrap()
        .push(cfg.clone());
    let (records, chain) = block_on(w.boot().env().identity_chain_verified(&r.identity)).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].record, cfg, "S3 is never read for a canary");
    assert_eq!(chain, Some(vec![cfg]));
    let next = add_passkey_file(&w, &c, &r, &passkey(2), true);
    assert!(matches!(
        append(&w, &next),
        Err(RuleBookError::InvalidRecord(_))
    ));
    assert!(w.store.read(&identity_key(&r.identity, 2)).is_none());
}

/// A canary identity never approves a rule book, not even one it was named in before.
#[test]
fn canary_never_approves_a_rule_book() {
    let w = World::new();
    let (t, v1, c, r) = tenant_with(&w, 1);
    w.verifier.config_identities.lock().unwrap().push(r.clone());
    let v2 = successor(&v1);
    assert!(w
        .submit(&w.boot(), &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .is_err());
    assert!(w.store.read(&rulebook_key(&t, 2)).is_none());
}

/// At adoption, a tenant whose newest `EnforcingVersion` another box signed (before an upgrade) gets
/// this box's own `EnforcingVersion` for the SAME version, hash and key; a record this box signed itself is never
/// re-signed (negative), and once re-attested the next adoption writes nothing.
#[test]
fn adoption_re_attests_an_enforcing_record_another_box_signed() {
    use std::sync::atomic::Ordering;
    let w = World::new();
    let (t, rb, _, _) = tenant_with(&w, 2);
    let enforcing = |w: &World| {
        w.ledger
            .bodies()
            .into_iter()
            .filter(|b| matches!(b, RecordBody::EnforcingVersion { tenant, .. } if *tenant == t))
            .collect::<Vec<_>>()
    };
    let before = enforcing(&w);
    let last = before.last().cloned().expect("an EnforcingVersion");
    // The same box restarts: its own record stands.
    assert_eq!(w.refresh(&w.boot(), &t).unwrap(), rb);
    assert_eq!(enforcing(&w).len(), before.len(), "own record: no re-sign");
    // An upgrade: every record so far was signed by the old box.
    let n = w.ledger.written.lock().unwrap().len() as u64;
    w.ledger.foreign_before.store(n, Ordering::SeqCst);
    assert_eq!(w.refresh(&w.boot(), &t).unwrap(), rb);
    let after = enforcing(&w);
    assert_eq!(after.len(), before.len() + 1, "re-attested once");
    assert_eq!(
        after.last().unwrap(),
        &last,
        "same version, rule-book hash and key"
    );
    // Now this box's own: the next adoption re-signs nothing.
    assert_eq!(w.refresh(&w.boot(), &t).unwrap(), rb);
    assert_eq!(enforcing(&w).len(), after.len());
}

/// The ledger stand-in serves an EnforcingVersion as pb-ledger does, the
/// first-arrived content at a version, then a pinned (this box's) row of that content, then arrival. A
/// stand-in serving the LAST row at a version would hide that the real ledger keeps the old box's row.
#[test]
fn ledger_serves_the_first_arrived_content_then_this_boxs_row() {
    use crate::ports::LedgerReader;
    use pb_formats::api::HeadOwner;
    use std::sync::atomic::Ordering;
    let w = World::new();
    let t = Hash32::of(b"tenant");
    let (a, b) = (Hash32::of(b"rule book A"), Hash32::of(b"rule book B"));
    let arn = "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-4000-8000-0000000000a1";
    let ev = |h: &Hash32| RecordBody::EnforcingVersion {
        tenant: t.clone(),
        version: 2,
        rulebook_hash: h.clone(),
        rulebook_kms_key_arn: Some(arn.into()),
    };
    let view = || block_on(w.ledger.view("rulebook", &t, &HeadOwner::Tenant(t.clone()))).unwrap();
    // The old box's record (everything so far is "foreign").
    block_on(w.ledger.write(Some(&t), None, ev(&a))).unwrap();
    w.ledger.foreign_before.store(1, Ordering::SeqCst);
    assert_eq!(view().enforced, Some((2, a.clone())));
    assert!(view().enforced_by_other_key);
    // Other content at the same version arriving later is never served (a last-row stand-in would serve it).
    block_on(w.ledger.write(Some(&t), None, ev(&b))).unwrap();
    assert_eq!(
        view().enforced,
        Some((2, a.clone())),
        "first-arrived content"
    );
    assert!(view().enforced_by_other_key, "still the old box's row");
    // This box's re-attestation of the same content is preferred over the old box's row.
    block_on(w.ledger.write(Some(&t), None, ev(&a))).unwrap();
    let v = view();
    assert_eq!(v.enforced, Some((2, a)));
    assert!(
        !v.enforced_by_other_key,
        "the pinned row of the served content"
    );
    assert_eq!(v.enforced_key_arn.as_deref(), Some(arn));
}

/// Boot carry-over: one pass refreshes every tenant in the store. Each tenant whose
/// enforcing record another box signed gets this box's re-attestation once; a stopped tenant is counted as stopped;
/// a tenant that can't be refreshed now is listed as failing without stopping the pass; and the next boot of the same
/// box writes nothing.
#[test]
fn carry_over_re_attests_every_tenant_once_and_skips_stopped() {
    use std::sync::atomic::Ordering;
    let w = World::new();
    let make = |n: u8| {
        let (c, r) = w.person(n);
        let rb = genesis(&[&r], 1);
        let t = tenant_of(&rb).unwrap();
        w.submit(&w.boot(), &file(rb.clone(), vec![approve(&w, &c, &r, &rb)]))
            .unwrap();
        t
    };
    let (t1, t2, t3) = (make(1), make(2), make(3));
    let evs = |t: &TenantId| {
        w.ledger
            .bodies()
            .into_iter()
            .filter(|b| matches!(b, RecordBody::EnforcingVersion { tenant, .. } if tenant == t))
            .collect::<Vec<_>>()
    };
    let before = [evs(&t1), evs(&t2)];
    // An upgrade: everything so far was signed by the old box. t3's chain carries a delete marker.
    let n = w.ledger.written.lock().unwrap().len() as u64;
    w.ledger.foreign_before.store(n, Ordering::SeqCst);
    w.store.delete(&rulebook_key(&t3, 1));
    // The ledger can't be read: every live tenant is failing, and the pass still visits them all.
    w.ledger.reads_down.store(true, Ordering::SeqCst);
    let c = block_on(w.boot().carry_over(tn(w.now()))).unwrap();
    assert!(c.current.is_empty());
    for t in [&t1, &t2] {
        assert!(c.failing.iter().any(|(f, _)| f == t), "{t:?} failing");
    }
    assert!(!c.done());
    // One pass, mixed: t2 can't be read, yet t1 is carried over and t3 is stopped.
    w.ledger.reads_down.store(false, Ordering::SeqCst);
    *w.ledger.reads_down_for.lock().unwrap() = Some(t2.clone());
    let b = w.boot();
    let c = block_on(b.carry_over(tn(w.now()))).unwrap();
    assert_eq!(c.current, vec![t1.clone()]);
    assert_eq!(c.stopped, vec![t3.clone()]);
    assert_eq!(c.failing.len(), 1);
    assert_eq!(c.failing[0].0, t2);
    assert!(!c.done());
    assert_eq!(evs(&t1).len(), before[0].len() + 1, "t1 re-attested");
    assert_eq!(evs(&t2).len(), before[1].len(), "t2 untouched");
    // The next pass: t2 carried over; t1 is not written again.
    *w.ledger.reads_down_for.lock().unwrap() = None;
    let c = block_on(b.carry_over(tn(w.now()))).unwrap();
    assert!(c.done(), "{c:?}");
    let mut current = c.current.clone();
    current.sort();
    let mut want = vec![t1.clone(), t2.clone()];
    want.sort();
    assert_eq!(current, want);
    assert_eq!(c.stopped, vec![t3.clone()]);
    for (t, old) in [(&t1, &before[0]), (&t2, &before[1])] {
        let now = evs(t);
        assert_eq!(now.len(), old.len() + 1, "re-attested once");
        assert_eq!(now.last(), old.last(), "same version, hash and key");
    }
    // The same pass again in this boot, and a new boot of the same box: nothing more is written.
    block_on(b.carry_over(tn(w.now()))).unwrap();
    let c = block_on(w.boot().carry_over(tn(w.now()))).unwrap();
    assert!(c.done());
    assert_eq!(evs(&t1).len(), before[0].len() + 1);
    assert_eq!(evs(&t2).len(), before[1].len() + 1);
}

/// When the box enforces a version, the same `EnforcingVersion` is filed in the identity stream of
/// EVERY listed approver, including one who never signed; a successor version gets its own copies; the carry-over
/// re-sign writes them too.
#[test]
fn enforcing_is_copied_to_every_listed_approver_even_one_who_never_signed() {
    use std::sync::atomic::Ordering;
    let w = World::new();
    let (c1, r1) = w.person(1);
    let (_, r2) = w.person(2);
    // Two approvers, threshold 1: only r1 signs.
    let rb = genesis(&[&r1, &r2], 1);
    let t = tenant_of(&rb).unwrap();
    w.submit(
        &w.boot(),
        &file(rb.clone(), vec![approve(&w, &c1, &r1, &rb)]),
    )
    .unwrap();
    let ev = w
        .ledger
        .bodies()
        .into_iter()
        .find(|b| matches!(b, RecordBody::EnforcingVersion { tenant, .. } if *tenant == t))
        .expect("the tenant's EnforcingVersion");
    let copies = |w: &World| w.ledger.approver_copies();
    let mut who: Vec<_> = copies(&w)
        .into_iter()
        .map(|(i, b)| {
            assert_eq!(b, ev);
            i
        })
        .collect();
    who.sort();
    let mut want = vec![r1.identity.clone(), r2.identity.clone()];
    want.sort();
    assert_eq!(
        who, want,
        "both listed approvers, the one who never signed included"
    );
    // A carry-over re-sign (another box signed everything so far) writes the copies again under this box.
    let n = w.ledger.written.lock().unwrap().len() as u64;
    w.ledger.foreign_before.store(n, Ordering::SeqCst);
    let b = w.boot();
    let c = block_on(b.carry_over(tn(w.now()))).unwrap();
    assert_eq!(c.current, vec![t.clone()]);
    assert_eq!(copies(&w).len(), 4, "re-signed: one more copy per approver");
    // Verified this boot: the never-signing approver finds the tenant (the My events index).
    assert_eq!(b.tenants_approved_by(&r2.identity), vec![t.clone()]);
    assert!(b.tenants_approved_by(&w.person(9).1.identity).is_empty());
    // A rerun after reboot writes no copy twice.
    let c = block_on(w.boot().carry_over(tn(w.now()))).unwrap();
    assert!(c.done());
    assert_eq!(copies(&w).len(), 4, "nothing re-signed twice");
}

/// An approver whose identity stream the ledger refuses for good (a shredded
/// identity's closed stream) doesn't block publishing. The version is enforced and published once; later refreshes
/// write nothing more, so a closed stream can't make every refresh re-sign forever.
#[test]
fn a_closed_approver_stream_never_blocks_publishing() {
    let w = World::new();
    let (c1, r1) = w.person(1);
    let (_, r2) = w.person(2);
    *w.ledger.closed_identity.lock().unwrap() = Some(r2.identity.clone());
    let rb = genesis(&[&r1, &r2], 1);
    let t = tenant_of(&rb).unwrap();
    let b = w.boot();
    w.submit(&b, &file(rb.clone(), vec![approve(&w, &c1, &r1, &rb)]))
        .unwrap();
    let evs = |w: &World| {
        w.ledger
            .bodies()
            .into_iter()
            .filter(|x| matches!(x, RecordBody::EnforcingVersion { tenant, .. } if *tenant == t))
            .count()
    };
    assert_eq!(evs(&w), 1);
    let who: Vec<_> = w
        .ledger
        .approver_copies()
        .into_iter()
        .map(|(i, _)| i)
        .collect();
    assert_eq!(who, vec![r1.identity.clone()]);
    block_on(b.refresh(&t, tn(w.now()))).unwrap();
    block_on(w.boot().refresh(&t, tn(w.now()))).unwrap();
    assert_eq!(evs(&w), 1, "published once, not re-signed at each refresh");
    assert_eq!(w.ledger.approver_copies().len(), 1);
}

/// A stranded tenant (its served head signed by a box version absent from this
/// boot's release report) is terminal for the boot: attempted exactly once, counted as stranded, never retried, and
/// the walk is done with it. A transient failure is still retried.
#[test]
fn a_stranded_tenant_is_attempted_once_and_the_walk_is_done() {
    use std::sync::atomic::Ordering;
    let w = World::new();
    let make = |n: u8| {
        let (c, r) = w.person(n);
        let rb = genesis(&[&r], 1);
        let t = tenant_of(&rb).unwrap();
        w.submit(&w.boot(), &file(rb.clone(), vec![approve(&w, &c, &r, &rb)]))
            .unwrap();
        t
    };
    let (t1, t2, t3) = (make(1), make(2), make(3));
    *w.ledger.stranded_for.lock().unwrap() = Some(t2.clone());
    *w.ledger.reads_down_for.lock().unwrap() = Some(t3.clone());
    let b = w.boot();
    let c = block_on(b.carry_over(tn(w.now()))).unwrap();
    assert_eq!(c.current, vec![t1.clone()]);
    assert_eq!(c.stranded, vec![(t2.clone(), "e2".repeat(48))]);
    assert_eq!(c.failing.len(), 1, "t3's transient failure");
    assert!(!c.done());
    // The transient failure clears: the walk is done with K = 1, and t2 was never attempted again.
    *w.ledger.reads_down_for.lock().unwrap() = None;
    let c = block_on(b.carry_over(tn(w.now()))).unwrap();
    assert!(c.done(), "{c:?}");
    assert_eq!(c.stranded, vec![(t2.clone(), "e2".repeat(48))]);
    assert_eq!(w.ledger.stranded_reads.load(Ordering::SeqCst), 1);
    // A stranded tenant is never a stop: orders refuse it as unavailable.
    let e = block_on(b.refresh(&t2, tn(w.now()))).unwrap_err();
    assert!(matches!(e, RuleBookError::Stranded(_)), "{e:?}");
}

// ---- retention is inside "no other tenant is ever touched" ----

/// A tenant at version `n` approved by person `seed` (distinct seeds = distinct tenants and identities).
fn tenant_by(w: &World, seed: u8, n: u64) -> (TenantId, RuleBook, Credential, IdentityRecord) {
    let (c, r) = w.person(seed);
    let mut rb = genesis(&[&r], 1);
    let t = tenant_of(&rb).unwrap();
    let b = w.boot();
    w.submit(&b, &file(rb.clone(), vec![approve(w, &c, &r, &rb)]))
        .unwrap();
    for _ in 1..n {
        rb = successor(&rb);
        w.submit(&b, &file(rb.clone(), vec![approve(w, &c, &r, &rb)]))
            .unwrap();
    }
    (t, rb, c, r)
}

/// Every object prefix that belongs to tenant `t` approved by `r`: its rule-book chain and the approver's identity.
fn prefixes_of(t: &TenantId, r: &IdentityRecord) -> Vec<String> {
    vec![
        crate::paths::rulebook_prefix(t),
        crate::paths::identity_prefix(&r.identity),
    ]
}

fn touches(w: &World, prefixes: &[String]) -> Vec<String> {
    prefixes.iter().flat_map(|p| w.store.ops_under(p)).collect()
}

// A reader's refresh leaves other tenants alone even when their retention fails.
#[test]
fn a_readers_refresh_touches_no_other_tenant_even_when_its_retention_fails() {
    let w = World::new();
    let (a, _, _, ra) = tenant_by(&w, 1, 2);
    let (bt, _, _, rb) = tenant_by(&w, 2, 2);
    let b_objs = prefixes_of(&bt, &rb);
    // B's retention cannot be read or set, so nothing about B is cached: any later pass would retry B.
    *w.store.retention_fail_prefixes.lock().unwrap() = b_objs.clone();
    let books = w.boot();
    // The boot's carry-over loads both tenants (noting B's head and predecessor for retention) and runs its pass,
    // which tries B and fails.
    let c = block_on(books.carry_over(tn(w.now()))).unwrap();
    assert_eq!(c.current.len(), 2, "{c:?}");
    assert!(
        touches(&w, &b_objs)
            .iter()
            .any(|o| o.starts_with("GetObjectRetention ")),
        "the carry-over pass did try B's retention (else this test proves nothing)"
    );
    w.store.ops.lock().unwrap().clear();
    // A reader of A refreshes A (My events' scoped path is RuleBooks::refresh per candidate).
    w.clock.advance(1000);
    assert!(
        w.refresh(&books, &a).is_ok(),
        "the reader's own tenant is served"
    );
    assert_eq!(
        touches(&w, &b_objs),
        Vec::<String>::new(),
        "a refresh of A must not touch B in any way (retention included)"
    );
    assert!(
        !touches(&w, &prefixes_of(&a, &ra)).is_empty(),
        "liveness: the refresh did read A"
    );
    assert_eq!(
        w.store
            .ops
            .lock()
            .unwrap()
            .iter()
            .filter(|o| o.contains("ObjectRetention "))
            .count(),
        0,
        "a refresh does no retention work at all"
    );
}

// The walk's retention pass retries a failed extension with the floors.
#[test]
fn the_walks_retention_pass_retries_a_failed_extension_with_the_floors() {
    let w = World::new();
    let (bt, _, _, rb) = tenant_by(&w, 2, 2);
    let pred = rulebook_key(&bt, 1);
    let head = rulebook_key(&bt, 2);
    // Both short: the predecessor under its 9-year floor, the head under its 1-year floor.
    w.store.set_retention(&pred, w.now() + 1000);
    w.store.set_retention(&head, w.now() + 1000);
    *w.store.retention_fail_prefixes.lock().unwrap() = prefixes_of(&bt, &rb);
    let books = w.boot();
    block_on(books.carry_over(tn(w.now()))).unwrap();
    assert!(
        w.store.retention_of(&pred).unwrap() < w.now() + 24 * 60 * 60 * 1000,
        "failed: still short"
    );
    // The fault clears; the timer's next pass (in the walk's task) extends both to now + 10 years.
    w.store.retention_fail_prefixes.lock().unwrap().clear();
    w.clock.advance(60 * 60 * 1000);
    block_on(books.retention_pass(tn(w.now())));
    assert!(w.store.retention_of(&pred).unwrap() >= w.now() - 10 + TEN_Y);
    assert!(w.store.retention_of(&head).unwrap() >= w.now() - 10 + TEN_Y);
}

// The carry-over pass itself extends short objects.
#[test]
fn the_carry_over_pass_itself_extends_short_objects() {
    let w = World::new();
    let (bt, _, _, _) = tenant_by(&w, 2, 2);
    let head = rulebook_key(&bt, 2);
    w.store.set_retention(&head, w.now() + 1000);
    let books = w.boot();
    block_on(books.carry_over(tn(w.now()))).unwrap();
    assert!(
        w.store.retention_of(&head).unwrap() >= w.now() - 10 + TEN_Y,
        "the carry-over pass ran retention with the head's 1-year floor"
    );
}

// A tenant's own submit still extends its replaced version (submit path unchanged).
#[test]
fn a_tenants_own_submit_still_extends_its_replaced_version() {
    let w = World::new();
    let (t, v1, c, r) = tenant_by(&w, 1, 1);
    let v2 = successor(&v1);
    let books = w.boot();
    w.submit(&books, &file(v2.clone(), vec![approve(&w, &c, &r, &v2)]))
        .unwrap();
    assert!(
        w.store.retention_of(&rulebook_key(&t, 1)).unwrap() >= w.now() - 10 + TEN_Y,
        "N is extended on the submit of N+1, with no refresh or timer"
    );
}

#[test]
fn a_key_record_names_exactly_the_server_its_connect_statement_signed() {
    let body = |tenant: &Option<TenantId>, host: &Option<String>| {
        let mut b = connect_body();
        if let StatementBody::ConnectKey {
            tenant: t,
            exchange_host: h,
            ..
        } = &mut b
        {
            (*t, *h) = (tenant.clone(), host.clone());
        }
        b
    };
    let (fund, other) = (Some(Hash32::of(b"fund")), Some(Hash32::of(b"other")));
    let (good, evil) = (
        Some("api.bybit.example".to_string()),
        Some("evil.example".to_string()),
    );
    for (tenant, host, ok) in [
        (&fund, &good, true),
        (&fund, &evil, false),
        (&other, &good, false),
        (&fund, &None, false),
        (&None, &good, false),
    ] {
        let w = World::new();
        let (c, r) = w.person(1);
        let mut key = new_key(&r, w.now());
        (key.host_tenant, key.exchange_host) = (tenant.clone(), host.clone());
        let f = key_file(None, key, key_stmt(&w, &r, &c, body(&fund, &good)));
        assert_eq!(key_put(&w, &f).is_ok(), ok, "{tenant:?} {host:?}");
    }
}

/// A key connected before statements named a server: its chain still verifies, it can be removed, and the same exchange
/// key is connected again as a new key, this time with a server.
#[test]
fn an_old_key_can_be_removed_and_its_exchange_key_connected_again_with_a_server() {
    let w = World::new();
    let (c, r) = w.person(1);
    let old = key_file(
        None,
        new_key(&r, w.now()),
        key_stmt(&w, &r, &c, connect_body()),
    );
    let text = String::from_utf8(canonical(&old)).unwrap();
    assert!(!text.contains("exchange_host") && !text.contains("host_tenant"));
    key_put(&w, &old).unwrap();
    let remove = StatementBody::RemoveKey {
        key_ref: old.record.key_ref.clone(),
    };
    let mut base = old.record.clone();
    base.status = KeyStatus::Removed;
    let removed = key_file(Some(&old.record), base, key_stmt(&w, &r, &c, remove));
    key_put(&w, &removed).unwrap();

    let (fund, host) = (
        Some(Hash32::of(b"fund")),
        Some("api.bybit.example".to_string()),
    );
    let mut body = connect_body();
    if let StatementBody::ConnectKey {
        tenant,
        exchange_host,
        ..
    } = &mut body
    {
        (*tenant, *exchange_host) = (fund.clone(), host.clone());
    }
    let arn = "arn:aws:kms:eu-central-1:000000000000:key/k2";
    let mut again = new_key(&r, w.now());
    again.kms_key_arn = arn.into();
    again.key_ref = Hash32::of(arn.as_bytes());
    (again.host_tenant, again.exchange_host) = (fund, host);
    assert_eq!(again.exchange_key_id, old.record.exchange_key_id);
    let f = key_file(None, again, key_stmt(&w, &r, &c, body));
    key_put(&w, &f).unwrap();
    assert!(w.stops().is_empty());
}

#[test]
fn every_identity_that_was_ever_an_approver_is_known_without_a_read() {
    // v1 names r1; v2 hands the fund to r2. Both count as approvers of some version, a stranger doesn't, and a fresh
    // box that loads the whole chain knows the same.
    let w = World::new();
    let (t, v1, c1, r1) = tenant_with(&w, 1);
    let (_c2, r2) = w.person(2);
    let (_c3, r3) = w.person(3);
    let s = w.boot();
    let mut v2 = successor(&v1);
    v2.approvers = Approvers {
        threshold: 1,
        identities: vec![r2.identity.clone()],
    };
    w.submit(&s, &file(v2.clone(), vec![approve(&w, &c1, &r1, &v2)]))
        .unwrap();
    for b in [s, w.boot()] {
        w.refresh(&b, &t).unwrap();
        assert_eq!(
            b.ever_approver(&t, &r1.identity),
            Ok(Some(true)),
            "a former approver"
        );
        assert_eq!(
            b.ever_approver(&t, &r2.identity),
            Ok(Some(true)),
            "the approver now"
        );
        assert_eq!(
            b.ever_approver(&t, &r3.identity),
            Ok(Some(false)),
            "never an approver"
        );
    }
    // A fund this box hasn't loaded: no answer, so the caller refuses.
    let other = Hash32("9".repeat(64));
    assert_eq!(w.boot().ever_approver(&other, &r1.identity), Ok(None));
}

#[test]
fn a_key_reaches_a_fund_only_through_that_funds_approvers() {
    // The full path in the key chains and S3: B connects a key in B's own fund, detaches it and signs an attach to
    // fund T, whose approver is A. Refused, and the key stays unattached in S3. A's own key attaches to T. After A
    // hands T to C, A can't attach another key to T nor repoint the one already attached.
    let w = World::new();
    let (cb, b) = w.person(2);
    let (cc, c) = w.person(3);
    let (t, _, ca, a) = tenant_with(&w, 1); // T: A (person 1) is its approver
    let s = w.boot();
    let key_for = |who: &IdentityRecord, n: u32| {
        let mut k = new_key(who, w.now());
        k.kms_key_arn = format!("arn:aws:kms:eu-central-1:000000000000:key/attach{n}");
        k.key_ref = Hash32::of(k.kms_key_arn.as_bytes());
        k
    };
    let own = genesis(&[&b], 1);
    let tb = tenant_of(&own).unwrap(); // B's own fund
    w.submit(&s, &file(own.clone(), vec![approve(&w, &cb, &b, &own)]))
        .unwrap();
    let attach = |key: &KeyRecordFile, who: &IdentityRecord, cred: &Credential, fund: &TenantId| {
        let st = key_stmt(
            &w,
            who,
            cred,
            StatementBody::AttachToTenant {
                key_ref: key.record.key_ref.clone(),
                tenant: fund.clone(),
            },
        );
        let mut next = key.record.clone();
        next.tenant = Some(fund.clone());
        key_file(Some(&key.record), next, st)
    };
    let refused = |r: Result<(), RuleBookError>| {
        matches!(
            r,
            Err(RuleBookError::Statement(
                StatementRefusal::NotAllowedForIdentity
            ))
        )
    };
    // B's key: connected, attached to B's own fund, detached.
    let k1 = key_file(None, key_for(&b, 1), key_stmt(&w, &b, &cb, connect_body()));
    key_put(&w, &k1).unwrap();
    let k2 = attach(&k1, &b, &cb, &tb);
    key_put(&w, &k2).unwrap();
    let detach = key_stmt(
        &w,
        &b,
        &cb,
        StatementBody::DetachFromTenant {
            key_ref: k1.record.key_ref.clone(),
            tenant: tb.clone(),
        },
    );
    let mut next = k2.record.clone();
    next.tenant = None;
    let k3 = key_file(Some(&k2.record), next, detach);
    key_put(&w, &k3).unwrap();
    // ...then an attach to T, signed by B (the key's owner, not an approver of T): refused.
    assert!(refused(key_put(&w, &attach(&k3, &b, &cb, &t))));
    let chain = block_on(w.boot().env().key_chain(&k1.record.key_ref, &b.identity)).unwrap();
    assert_eq!(chain.len(), 3, "nothing written");
    assert_eq!(
        chain.last().unwrap().record.tenant,
        None,
        "the key stays unattached in S3"
    );
    // A's own key: attached to T by A, T's approver.
    let a1 = key_file(None, key_for(&a, 2), key_stmt(&w, &a, &ca, connect_body()));
    key_put(&w, &a1).unwrap();
    let a2 = attach(&a1, &a, &ca, &t);
    key_put(&w, &a2).unwrap();
    // A hands T to C. A former approver can't attach another key to T...
    let mut v2 = successor(&w.refresh(&s, &t).unwrap());
    v2.approvers = Approvers {
        threshold: 1,
        identities: vec![c.identity.clone()],
    };
    w.submit(&s, &file(v2.clone(), vec![approve(&w, &ca, &a, &v2)]))
        .unwrap();
    let o1 = key_file(None, key_for(&a, 3), key_stmt(&w, &a, &ca, connect_body()));
    key_put(&w, &o1).unwrap();
    assert!(refused(key_put(&w, &attach(&o1, &a, &ca, &t))));
    // ...nor repoint the key already attached to T at another exchange account.
    let replace = key_stmt(
        &w,
        &a,
        &ca,
        StatementBody::ReplaceKey {
            key_ref: a1.record.key_ref.clone(),
            intake: KeyIntake::BringYourOwn,
            key_spec: KeySpec::Rsa2048,
            exchange_key_id: Some("pub-3".into()),
        },
    );
    let mut next = a2.record.clone();
    next.exchange_key_id = Some("pub-3".into());
    next.status = KeyStatus::PendingVerification;
    next.verification = None;
    assert!(refused(key_put(
        &w,
        &key_file(Some(&a2.record), next, replace)
    )));
    // C, the approver now, attaches C's own key to T.
    let c1 = key_file(None, key_for(&c, 4), key_stmt(&w, &c, &cc, connect_body()));
    key_put(&w, &c1).unwrap();
    key_put(&w, &attach(&c1, &c, &cc, &t)).unwrap();
}
