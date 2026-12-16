//! level: stack
//! Rule books (S:Rule books; F§6, F§13, F§17, F§21) through `POST /v1/rulebooks` and
//! `GET /v1/tenants/{t}/enforced`. Stack level: PENDING(box-main) until the box runs in the stack.

use pb_formats::api::*;
use pb_formats::record::RecordBody;
use pb_formats::rulebook::{RuleBook, RuleBookFile};
use pb_formats::statement::StatementBody;
use pb_formats::{B64u, Hash32, TenantId};
use pb_spec_tests::fixtures::mldsa;
use pb_spec_tests::fixtures::passkey::{statement, Ceremony, SoftPasskey};
use pb_spec_tests::fixtures::rulebook::*;
use pb_spec_tests::fixtures::{now_ms, unique};
use pb_spec_tests::sut::boxapi::{fresh_bytes, BoxClient, Registered};
use pb_spec_tests::sut::Outcome;
use pb_spec_tests::{assert_accepted, assert_refused};
use StatementRefusal as R;

struct Tenant {
    b: BoxClient,
    pk: SoftPasskey,
    who: Registered,
    v1: RuleBook,
    id: TenantId,
}

fn approve(
    b: &BoxClient,
    pk: &SoftPasskey,
    identity: &Hash32,
    rb: &RuleBook,
) -> pb_formats::statement::SignedStatement {
    pk.sign_statement(
        &statement(identity, &b.keys_host, approval_body(rb)),
        &Ceremony::get(&b.keys_host),
    )
}

fn file(rb: &RuleBook, approvals: Vec<pb_formats::statement::SignedStatement>) -> RuleBookFile {
    RuleBookFile {
        rulebook: rb.clone(),
        approvals,
        // Written by the box (F§29); never part of a submission.
        box_signature: None,
    }
}

/// A registered approver and an accepted rule book version 1.
fn tenant() -> Tenant {
    let b = BoxClient::connect();
    let pk = SoftPasskey::es256(&unique("approver"));
    let who = b.register_new(&pk);
    let v1 = genesis(
        &b.keys_host,
        std::slice::from_ref(&who.identity),
        1,
        now_ms(),
    );
    let out = b.submit_rulebook(&file(&v1, vec![approve(&b, &pk, &who.identity, &v1)]));
    assert_accepted!(out, "rule book v1");
    let id = tenant_id(&v1);
    Tenant { b, pk, who, v1, id }
}

impl Tenant {
    fn v2(&self) -> RuleBook {
        next(&self.v1, &self.id, now_ms())
    }
    fn submit(&self, rb: &RuleBook) -> RuleBookOutcome {
        self.b.submit_rulebook(&file(
            rb,
            vec![approve(&self.b, &self.pk, &self.who.identity, rb)],
        ))
    }
}

// covers: SPEC-RB-12, SPEC-FMT-6
#[test]
#[ignore = "spec gate"]
fn version_1_is_accepted_and_published_as_enforced() {
    let b = BoxClient::connect();
    let pk = SoftPasskey::es256(&unique("approver"));
    let who = b.register_new(&pk);
    let v1 = genesis(
        &b.keys_host,
        std::slice::from_ref(&who.identity),
        1,
        now_ms(),
    );
    let out = b.submit_rulebook(&file(&v1, vec![approve(&b, &pk, &who.identity, &v1)]));
    let RuleBookOutcome::Accepted { enforced } = &out else {
        panic!("refused: {out:?}")
    };
    assert_eq!(
        enforced.tenant,
        tenant_id(&v1),
        "tenant id = hash of version 1"
    );
    assert_eq!(
        (enforced.version, &enforced.rulebook_hash),
        (1, &v1.hash().unwrap())
    );
    let rec = b.enforced(&enforced.tenant);
    match &rec.body {
        RecordBody::EnforcingVersion {
            tenant,
            version,
            rulebook_hash,
            ..
        } => assert_eq!(
            (tenant, *version, rulebook_hash),
            (&enforced.tenant, 1, &v1.hash().unwrap())
        ),
        other => panic!("enforced endpoint must return an enforcing_version record, got {other:?}"),
    }
    // Signed (ML-DSA-65) by the record key the box attests to (F§10), checked independently here.
    let att = b.attestation(&fresh_bytes(32));
    let record_pk = att.record_public_key.decode().expect("b64u record key");
    assert_eq!(
        rec.record_key_id,
        Hash32::of(&record_pk),
        "signed by the attested record key"
    );
    assert!(
        mldsa::verify(
            &record_pk,
            &rec.signing_bytes().unwrap(),
            &rec.sig.decode().unwrap()
        ),
        "the enforced-version record verifies under the attested key"
    );
}

// covers: SPEC-RB-3, SPEC-RB-12
#[test]
#[ignore = "spec gate"]
fn correctly_chained_version_2_is_accepted() {
    let t = tenant();
    let v2 = t.v2();
    assert_accepted!(t.submit(&v2));
    match t.b.enforced(&t.id).body {
        RecordBody::EnforcingVersion {
            version,
            rulebook_hash,
            ..
        } => assert_eq!((version, rulebook_hash), (2, v2.hash().unwrap())),
        other => panic!("{other:?}"),
    }
}

// covers: SPEC-RB-3
#[test]
#[ignore = "spec gate"]
fn version_must_be_current_plus_one() {
    let t = tenant();
    let mut skip = t.v2();
    skip.version = 3;
    assert_refused!(
        t.submit(&skip),
        R::RuleBookVersionMismatch,
        "skipping a number"
    );
    let v2 = t.v2();
    assert_accepted!(t.submit(&v2));
    let mut again = next(&t.v1, &t.id, now_ms() + 1);
    again.tenant_name = "Another v2".into();
    assert_refused!(
        t.submit(&again),
        R::RuleBookVersionMismatch,
        "a second version 2"
    );
}

// covers: SPEC-RB-3
#[test]
#[ignore = "spec gate"]
fn prev_hash_and_tenant_must_chain() {
    let t = tenant();
    let mut bad_prev = t.v2();
    bad_prev.prev_hash = Some(Hash32::of(b"not v1"));
    assert_refused!(t.submit(&bad_prev), R::RuleBookPrevHashMismatch);
    let mut no_prev = t.v2();
    no_prev.prev_hash = None;
    assert_refused!(t.submit(&no_prev), R::RuleBookPrevHashMismatch);
    let mut other_tenant = t.v2();
    other_tenant.tenant = Some(Hash32::of(unique("other").as_bytes()));
    assert!(
        t.submit(&other_tenant).refusal().is_some(),
        "v2 naming another tenant"
    );
    let mut named_v1 = genesis(
        &t.b.keys_host,
        std::slice::from_ref(&t.who.identity),
        1,
        now_ms(),
    );
    named_v1.tenant = Some(t.id.clone());
    assert_refused!(
        t.submit(&named_v1),
        R::RuleBookTenantMismatch | R::RuleBookVersionMismatch,
        "version 1 must not name a tenant"
    );
}

// covers: SPEC-RB-4, SPEC-RB-36
#[test]
#[ignore = "spec gate"]
fn approvals_must_meet_the_threshold_with_distinct_approvers() {
    let t = tenant();
    let v2 = t.v2();
    assert_refused!(
        t.b.submit_rulebook(&file(&v2, vec![])),
        R::ApprovalThresholdNotMet,
        "no approval"
    );
    let b = &t.b;
    let pk2 = SoftPasskey::es256(&unique("approver2"));
    let who2 = b.register_new(&pk2);
    let v1 = genesis(
        &b.keys_host,
        &[t.who.identity.clone(), who2.identity.clone()],
        2,
        now_ms(),
    );
    let a1 = approve(b, &t.pk, &t.who.identity, &v1);
    let a1_again = approve(b, &t.pk, &t.who.identity, &v1);
    assert_refused!(
        b.submit_rulebook(&file(&v1, vec![a1.clone(), a1_again])),
        R::Malformed { .. },
        "the same approver twice is Malformed (RB-36, F§68.7)"
    );
    assert_accepted!(
        b.submit_rulebook(&file(&v1, vec![a1, approve(b, &pk2, &who2.identity, &v1)])),
        "2 of 2 distinct approvers"
    );
    // Two credentials of ONE identity are still one approver.
    let extra = SoftPasskey::es256(&unique("approver1 second key"));
    let st = statement(
        &t.who.identity,
        &b.keys_host,
        StatementBody::AddPasskey {
            credential_id: extra.credential_b64(),
            cose_public_key: B64u::encode(&extra.cose_key()),
        },
    );
    assert_accepted!(b.submit_co(
        &t.pk.sign_statement(&st, &Ceremony::get(&b.keys_host)),
        Some(extra.co_sign(&st, &b.keys_host))
    ));
    let v1b = genesis(
        &b.keys_host,
        &[t.who.identity.clone(), who2.identity.clone()],
        2,
        now_ms() + 1,
    );
    let by_second_key = approve(b, &extra, &t.who.identity, &v1b);
    assert_refused!(
        b.submit_rulebook(&file(
            &v1b,
            vec![approve(b, &t.pk, &t.who.identity, &v1b), by_second_key]
        )),
        R::Malformed { .. },
        "two credentials of one identity are one approver twice: Malformed (RB-36, F§68.7)"
    );
    // An approval naming another tenant does not count.
    let v2 = t.v2();
    let st = statement(
        &t.who.identity,
        &b.keys_host,
        StatementBody::RuleBookVersion {
            tenant: Some(Hash32::of(unique("other tenant").as_bytes())),
            version: v2.version,
            rulebook_hash: v2.hash().unwrap(),
        },
    );
    let wrong_tenant = t.pk.sign_statement(&st, &Ceremony::get(&b.keys_host));
    assert!(
        b.submit_rulebook(&file(&v2, vec![wrong_tenant]))
            .refusal()
            .is_some(),
        "approval naming another tenant"
    );
}

// covers: SPEC-RB-4, SPEC-PK-21
#[test]
#[ignore = "spec gate"]
fn only_the_current_versions_approvers_count() {
    let t = tenant();
    let outsider = SoftPasskey::es256(&unique("outsider"));
    let o = t.b.register_new(&outsider);
    let v2 = t.v2();
    assert_refused!(
        t.b.submit_rulebook(&file(&v2, vec![approve(&t.b, &outsider, &o.identity, &v2)])),
        R::ApproverNotAuthorized | R::NotAllowedForIdentity
    );
    // A version that adds a new approver cannot be approved by that new approver alone.
    let mut handover = t.v2();
    handover.approvers.identities = vec![o.identity.clone()];
    assert_refused!(
        t.b.submit_rulebook(&file(
            &handover,
            vec![approve(&t.b, &outsider, &o.identity, &handover)]
        )),
        R::ApproverNotAuthorized | R::NotAllowedForIdentity
    );
    assert_accepted!(t.submit(&handover), "the current approver may hand over");
}

// covers: SPEC-RB-4, SPEC-GEN-6
#[test]
#[ignore = "spec gate"]
fn approval_must_match_the_exact_rule_book() {
    let t = tenant();
    let v2 = t.v2();
    let mut other = v2.clone();
    other.defaults.max_leverage = Some(d("50"));
    let wrong_hash = approve(&t.b, &t.pk, &t.who.identity, &other);
    assert!(
        t.b.submit_rulebook(&file(&v2, vec![wrong_hash]))
            .refusal()
            .is_some(),
        "approval of a different rule book"
    );
    let st = statement(
        &t.who.identity,
        &t.b.keys_host,
        StatementBody::RuleBookVersion {
            tenant: Some(t.id.clone()),
            version: 3,
            rulebook_hash: v2.hash().unwrap(),
        },
    );
    let wrong_version = t.pk.sign_statement(&st, &Ceremony::get(&t.b.keys_host));
    assert!(
        t.b.submit_rulebook(&file(&v2, vec![wrong_version]))
            .refusal()
            .is_some(),
        "approval naming another version"
    );
    let docs = t.pk.sign_statement(
        &statement(&t.who.identity, &t.b.keys_host, approval_body(&v2)),
        &Ceremony::get(&t.b.keys_host).origin("https://docs.example.org"),
    );
    assert_refused!(
        t.b.submit_rulebook(&file(&v2, vec![docs])),
        R::OriginMismatch,
        "approval signed in on the docs site (F§35.4)"
    );
    assert_accepted!(t.submit(&v2), "the untouched v2 is still acceptable");
}

// covers: SPEC-RB-5, SPEC-RB-20
#[test]
#[ignore = "spec gate"]
fn keys_host_and_kms_key_never_change() {
    let t = tenant();
    let mut host = t.v2();
    host.keys_host = "keys.other.invalid".into();
    assert!(t.submit(&host).refusal().is_some(), "keys_host change");
    let mut kms = t.v2();
    kms.rulebook_kms_key_arn =
        Some("arn:aws:kms:eu-central-1:111122223333:key/SPEC-NOT-REAL".into());
    assert!(
        t.submit(&kms).refusal().is_some(),
        "rulebook_kms_key_arn change after version 1"
    );
    assert_accepted!(t.submit(&t.v2()));
}
