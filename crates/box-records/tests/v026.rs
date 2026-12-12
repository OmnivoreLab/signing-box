//! contracts-v0.26 (FORMATS 55.1): the intake's CreateKey records the new key's ARN, whose hash is
//! the key_ref, so a resumed or abandoned intake always finds its key.

use box_records::testing::{block_on, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::record::{KmsOp, RecordBody};
use pb_formats::Hash32;
use std::sync::Arc;

const SEED: [u8; 32] = [7u8; 32];
const PCR0: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const REQ: &str = "11111111-2222-3333-4444-555555555555";
const ARN: &str = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

fn h(s: &str) -> Hash32 {
    Hash32::of(s.as_bytes())
}

fn recorder() -> (Recorder<Arc<MemoryLedger>, FixedClock>, Arc<MemoryLedger>) {
    let ledger = Arc::new(MemoryLedger::new());
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        ledger.clone(),
        FixedClock::at(1),
    )
    .unwrap();
    (r, ledger)
}

fn kms(op: KmsOp, key_ref: Option<Hash32>, statement: bool, arn: Option<&str>) -> RecordBody {
    RecordBody::KmsCall {
        op,
        key_ref,
        aws_request_id: REQ.into(),
        order_request_id: None,
        statement_hash: statement.then(|| h("st")),
        kms_key_arn: arn.map(str::to_owned),
        client_nonce: "00112233445566778899aabbccddeeff".into(),
    }
}

#[test]
fn formats_55_1_the_intake_create_key_records_the_arn_and_its_hash() {
    let (r, ledger) = recorder();
    let claim = block_on(r.intake_started(h("st"), h("id"))).unwrap();
    block_on(r.intake_create_key(Some(ARN), REQ, "00112233445566778899aabbccddeeff", &claim))
        .unwrap();
    let recs = ledger.records();
    assert!(matches!(
        &recs[1].0.body,
        RecordBody::KmsCall { op: KmsOp::CreateKey, key_ref: Some(k), kms_key_arn: Some(a), statement_hash: Some(s), .. }
            if *k == h(ARN) && a == ARN && *s == h("st")
    ));
    assert_eq!(recs[1].0.identity, Some(h("id")));
}

#[test]
fn formats_55_1_a_created_key_is_never_recorded_without_its_arn() {
    let (r, ledger) = recorder();
    let claim = block_on(r.intake_started(h("st"), h("id"))).unwrap();
    // Only intake_create_key records an intake CreateKey.
    for key in [Some(h(ARN)), None] {
        assert!(matches!(
            block_on(r.intake_kms_call(
                KmsOp::CreateKey,
                key,
                REQ,
                "00112233445566778899aabbccddeeff",
                &claim
            )),
            Err(RecordError::Invalid(_))
        ));
    }
    // Through commit(): a key_ref without its ARN is refused.
    assert!(matches!(
        block_on(r.commit(
            None,
            Some(h("id")),
            kms(KmsOp::CreateKey, Some(h(ARN)), true, None)
        )),
        Err(RecordError::Invalid(_))
    ));
    assert_eq!(ledger.records().len(), 1);
}

#[test]
fn formats_8_a_create_key_that_reached_aws_and_failed_is_still_recorded() {
    // A request id but no key: recorded with neither key_ref nor ARN (keys-intake, 7 Dec).
    let (r, ledger) = recorder();
    let claim = block_on(r.intake_started(h("st"), h("id"))).unwrap();
    block_on(r.intake_create_key(None, REQ, "00112233445566778899aabbccddeeff", &claim)).unwrap();
    assert!(matches!(
        &ledger.records()[1].0.body,
        RecordBody::KmsCall { op: KmsOp::CreateKey, key_ref: None, kms_key_arn: None, statement_hash: Some(s), aws_request_id, .. }
            if *s == h("st") && aws_request_id == REQ
    ));
    // Then a retry that succeeds, under the same claim.
    block_on(r.intake_create_key(
        Some(ARN),
        "22222222-2222-3333-4444-555555555555",
        "00112233445566778899aabbccddeeff",
        &claim,
    ))
    .unwrap();
    assert_eq!(ledger.records().len(), 3);
}

#[test]
fn formats_55_1_the_arn_is_only_on_create_key_and_must_match_the_key_ref() {
    let (r, ledger) = recorder();
    let id = || Some(h("id"));
    for body in [
        // Another op carrying an ARN.
        kms(KmsOp::GetPublicKey, Some(h(ARN)), true, Some(ARN)),
        kms(KmsOp::ScheduleKeyDeletion, Some(h(ARN)), true, Some(ARN)),
        // key_ref not the ARN's hash, or missing.
        kms(KmsOp::CreateKey, Some(h("other")), true, Some(ARN)),
        kms(KmsOp::CreateKey, None, true, Some(ARN)),
    ] {
        assert!(
            matches!(
                block_on(r.commit(None, id(), body.clone())),
                Err(RecordError::Invalid(_))
            ),
            "{body:?}"
        );
    }
    assert!(ledger.records().is_empty());
    // Non-intake calls (orders, unsealing) carry none.
    block_on(r.kms_call(
        KmsOp::Sign,
        Some(h("k")),
        REQ,
        "00112233445566778899aabbccddeeff",
        Some("pb-1"),
        Some(h("t")),
        None,
    ))
    .unwrap();
    assert!(matches!(
        &ledger.records()[0].0.body,
        RecordBody::KmsCall {
            kms_key_arn: None,
            ..
        }
    ));
}

#[test]
fn formats_55_1_only_well_formed_kms_key_arns_are_recorded() {
    let (r, ledger) = recorder();
    let claim = block_on(r.intake_started(h("st"), h("id"))).unwrap();
    let long = format!(
        "arn:aws:kms:eu-central-1:111122223333:key/{}",
        "a".repeat(2048)
    );
    for bad in [
        "",
        "arn:aws:s3:eu-central-1:111122223333:key/x",
        "arn:aws:kms:eu-central-1:111122223333:alias/x",
        "arn:aws:kms:eu-central-1:111122223333:key/",
        "arn:aws:kms::111122223333:key/x",
        "arn:aws:kms:eu-central-1::key/x",
        "arn:aws:kms:eu-central-1:111122223333:key/a b",
        "arn:aws:kms:eu-central-1:111122223333:key/a\n",
        "arn:aws:kms:eu-central-1:11112222333:key/x",
        "arn:aws:kms:eu-central-1:1111222233334:key/x",
        "arn:aws:kms:EU-central-1:111122223333:key/x",
        "arn:aws:kms:eu-central-1:111122223333:key/a:b",
        "arn:aws:kms:eu-central-1:111122223333:key/a/b",
        "arn:AWS:kms:eu-central-1:111122223333:key/x",
        "not-an-arn",
        long.as_str(),
    ] {
        assert!(
            matches!(
                block_on(r.intake_create_key(
                    Some(bad),
                    REQ,
                    "00112233445566778899aabbccddeeff",
                    &claim
                )),
                Err(RecordError::Invalid(_))
            ),
            "{bad:?}"
        );
    }
    assert_eq!(ledger.records().len(), 1, "only the claim");
    // Other partitions are fine (the account and region are box-main's check, 55.1).
    block_on(r.intake_create_key(
        Some("arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/x"),
        REQ,
        "00112233445566778899aabbccddeeff",
        &claim,
    ))
    .unwrap();
    block_on(r.intake_create_key(
        Some("arn:aws:kms:eu-central-1:111122223333:key/mrk-1234abcd12ab34cd56ef1234567890ab"),
        REQ,
        "00112233445566778899aabbccddeeff",
        &claim,
    ))
    .unwrap();
}
