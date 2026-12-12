//! level: component
//! The box's own records (S:The sealed box, S:Proof Ledger; F§8, F§10, F§14, F§16) against box-records,
//! in process. Component level (spec gate).
//!
//! box-records signs with aws-lc-rs; this suite checks it against an independent ML-DSA-65 (RustCrypto).

use box_records::testing::{block_on, test_pin, FixedClock, MemoryLedger};
use box_records::{
    check_sequences, verify_record, RecordError, RecordKey, Recorder, SeqProblem, VerifyError,
};
use pb_formats::order::RefusalReason;
use pb_formats::record::{BoxRecord, Decision, KmsOp, RecordBody};
use pb_formats::{B64u, Decimal, Hash32};
use pb_spec_tests::fixtures::mldsa::{self, MlDsaKey};
use pb_spec_tests::fixtures::releaselog::pcrs;
use pb_spec_tests::fixtures::rulebook::{genesis, order, tenant_id};
use pb_spec_tests::fixtures::{seed32, T0};

const AWS_REQUEST_ID: &str = "11111111-2222-3333-4444-555555555555";

/// The KMS key every test call acts on (a Sign record must name its key).
fn spec_key() -> Hash32 {
    Hash32::of(b"arn:aws:kms:eu-central-1:111122223333:key/SPEC")
}

/// A fresh client nonce (F§61.1): 128 bits as 32 lowercase hex, never reused across calls.
fn nonce(label: &str) -> String {
    hex::encode(&pb_spec_tests::fixtures::seed32(&pb_spec_tests::fixtures::unique(label))[..16])
}

fn pcr0() -> String {
    pcrs("box version").pcr0
}

/// A recorder over an in-memory ledger, plus the pin a verifier would hold for its key.
fn recorder(
    label: &str,
) -> (
    Recorder<MemoryLedger, FixedClock>,
    pb_formats::record::PinnedRecordKey,
    [u8; 32],
) {
    let seed = seed32(label);
    let key = RecordKey::from_seed(&seed).expect("seed");
    let pin = test_pin(&key, &pcr0());
    (
        Recorder::with_clock(key, pcr0(), MemoryLedger::new(), FixedClock::at(T0))
            .expect("recorder"),
        pin,
        seed,
    )
}

fn kms(
    rec: &Recorder<MemoryLedger, FixedClock>,
    request: Option<&str>,
) -> Result<box_records::Committed, RecordError> {
    block_on(rec.kms_call(
        KmsOp::Sign,
        Some(Hash32::of(
            b"arn:aws:kms:eu-central-1:111122223333:key/SPEC",
        )),
        AWS_REQUEST_ID,
        &nonce("kms"),
        request,
        None,
        None,
    ))
}

// covers: SPEC-BOX-5, SPEC-FMT-6, SPEC-TLS-9
#[test]
#[ignore = "spec gate"]
fn record_key_id_is_sha256_of_the_public_key_from_the_seed() {
    let s = seed32("record key a");
    let k = RecordKey::from_seed(&s).unwrap();
    assert_eq!(
        k.public_key(),
        mldsa::public_key_from_seed(&s).as_slice(),
        "same FIPS 204 KeyGen as an independent implementation"
    );
    assert_eq!(k.record_key_id(), &Hash32::of(k.public_key()));
    let other = RecordKey::from_seed(&seed32("record key b")).unwrap();
    assert_ne!(
        other.record_key_id(),
        k.record_key_id(),
        "a new box version gets a new record key"
    );
}

// covers: SPEC-LED-6, SPEC-LED-11, SPEC-TLS-9
#[test]
#[ignore = "spec gate"]
fn records_verify_only_under_their_pinned_key_and_box_version() {
    let (rec, pin, seed) = recorder("pinned");
    block_on(rec.startup(1, None, false)).expect("startup");
    kms(&rec, None).expect("kms_call");
    let records = rec.writer().records();
    assert_eq!(records.len(), 2);
    for (r, h) in &records {
        assert_eq!(verify_record(r, &pin), Ok(()), "{:?}", r.body);
        assert_eq!(
            &r.hash().unwrap(),
            h,
            "the ledger gets the canonical hash of the signed record"
        );
        assert!(
            mldsa::verify(
                &mldsa::public_key_from_seed(&seed),
                &r.signing_bytes().unwrap(),
                &r.sig.decode().unwrap()
            ),
            "independent ML-DSA-65 verifies box-records' signature"
        );
    }
    let good = records[1].0.clone();
    let mut tampered = good.clone();
    tampered.at += 1;
    assert_eq!(
        verify_record(&tampered, &pin),
        Err(VerifyError::BadSignature),
        "a changed field"
    );
    let other_pin = test_pin(
        &RecordKey::from_seed(&seed32("someone else")).unwrap(),
        &pcr0(),
    );
    assert_eq!(
        verify_record(&good, &other_pin),
        Err(VerifyError::WrongKey),
        "a record whose key is not the pinned one"
    );
    let other_box = test_pin(
        &RecordKey::from_seed(&seed).unwrap(),
        &pcrs("another box version").pcr0,
    );
    assert_eq!(
        verify_record(&good, &other_box),
        Err(VerifyError::WrongBox),
        "a key pinned for another PCR0"
    );
    // A record signed by an independent implementation with the same seed verifies too.
    let mut independent = good.clone();
    if let RecordBody::KmsCall { aws_request_id, .. } = &mut independent.body {
        *aws_request_id = "22222222-3333-4444-5555-666666666666".into();
    }
    independent.sig = B64u(String::new());
    independent.sig =
        B64u::encode(&MlDsaKey::from_seed(&seed).sign(&independent.signing_bytes().unwrap()));
    assert_eq!(
        verify_record(&independent, &pin),
        Ok(()),
        "box-records accepts an independent ML-DSA-65 signature"
    );
    let mut ctx = good;
    ctx.sig = B64u::encode(
        &MlDsaKey::from_seed(&seed).sign_with_context(&ctx.signing_bytes().unwrap(), b"pb"),
    );
    assert_eq!(
        verify_record(&ctx, &pin),
        Err(VerifyError::BadSignature),
        "a non-empty context does not verify"
    );
}

// covers: SPEC-BOX-6
#[test]
#[ignore = "spec gate"]
fn a_debug_mode_box_cannot_record() {
    let key = RecordKey::from_seed(&seed32("debug")).unwrap();
    assert!(
        Recorder::with_clock(key, "0".repeat(96), MemoryLedger::new(), FixedClock::at(T0)).is_err(),
        "all-zero PCR0 refused"
    );
}

// covers: SPEC-KEY-10, SPEC-ORD-2, SPEC-KEY-26
#[test]
#[ignore = "spec gate"]
fn every_kms_call_is_recorded_with_its_nonce_and_awss_request_id_when_it_arrived() {
    let (rec, _, _) = recorder("kms");
    let c = kms(&rec, Some("6f1c2a3e-0000-4000-8000-000000000001")).expect("kms_call");
    match &c.record.body {
        RecordBody::KmsCall {
            op,
            aws_request_id,
            order_request_id,
            ..
        } => {
            assert_eq!(
                (*op, aws_request_id.as_str(), order_request_id.as_deref()),
                (
                    KmsOp::Sign,
                    AWS_REQUEST_ID,
                    Some("6f1c2a3e-0000-4000-8000-000000000001")
                )
            );
        }
        other => panic!("{other:?}"),
    }
    // F§61.1: a call whose answer was lost (MaybeReached) is recorded too, with an empty request id
    // and its nonce, so the watcher can match it in CloudTrail by userAgent.
    let lost_nonce = nonce("lost answer");
    let lost = block_on(rec.kms_call(
        KmsOp::Sign,
        Some(spec_key()),
        "",
        &lost_nonce,
        None,
        None,
        None,
    ))
    .expect("a lost answer is recorded, not dropped");
    match &lost.record.body {
        RecordBody::KmsCall {
            aws_request_id,
            client_nonce,
            ..
        } => {
            assert_eq!(
                (aws_request_id.as_str(), client_nonce.as_str()),
                ("", lost_nonce.as_str())
            );
        }
        other => panic!("{other:?}"),
    }
    // The nonce must be 32 lowercase hex; a request id, when present, must be AWS's shape.
    for bad in [
        "",
        "0123456789ABCDEF0123456789ABCDEF",
        "0123456789abcdef0123456789abcde",
        "not-a-nonce-not-a-nonce-not-a-no",
    ] {
        let r = block_on(rec.kms_call(
            KmsOp::Sign,
            Some(spec_key()),
            AWS_REQUEST_ID,
            bad,
            None,
            None,
            None,
        ));
        assert!(
            matches!(r, Err(RecordError::Invalid(_))),
            "client nonce {bad:?} refused, got {r:?}"
        );
    }
    let r = block_on(rec.kms_call(
        KmsOp::Sign,
        Some(spec_key()),
        "not-an-aws-id",
        &nonce("bad id"),
        None,
        None,
        None,
    ));
    assert!(
        matches!(r, Err(RecordError::Invalid(_))),
        "a malformed request id is refused, got {r:?}"
    );
    // A created key's ARN came in AWS's answer, so a record naming one needs that answer's id.
    let arn = "arn:aws:kms:eu-central-1:111122223333:key/0b6a5d4e-1c2f-4a3b-9d8e-7f6a5b4c3d2e";
    let arn_without_answer = RecordBody::KmsCall {
        op: KmsOp::CreateKey,
        key_ref: Some(Hash32::of(arn.as_bytes())),
        aws_request_id: String::new(),
        order_request_id: None,
        statement_hash: None,
        kms_key_arn: Some(arn.into()),
        client_nonce: nonce("arn without answer"),
    };
    assert!(
        box_records::validate::body(&arn_without_answer).is_err(),
        "kms_key_arn without the answer's request id is refused"
    );
    // With the answer's request id, the same record is valid.
    let mut arn_with_answer = arn_without_answer.clone();
    if let RecordBody::KmsCall { aws_request_id, .. } = &mut arn_with_answer {
        *aws_request_id = AWS_REQUEST_ID.into();
    }
    assert_eq!(
        box_records::validate::body(&arn_with_answer).map_err(|e| format!("{e:?}")),
        Ok(()),
        "a created key with its ARN and the answer's request id"
    );
    // A lost answer is only ever matched by its nonce, so it must have a valid one.
    for bad in ["", "0123456789ABCDEF0123456789ABCDEF"] {
        let r = block_on(rec.kms_call(KmsOp::Sign, Some(spec_key()), "", bad, None, None, None));
        assert!(
            matches!(r, Err(RecordError::Invalid(_))),
            "lost answer with nonce {bad:?} refused, got {r:?}"
        );
    }
}

// covers: SPEC-ORD-8, SPEC-LED-10
#[test]
#[ignore = "spec gate"]
fn per_boot_sequence_gaps_repeats_and_the_previous_boot_show_up() {
    let (rec, _, _) = recorder("seq");
    block_on(rec.startup(1, None, false)).unwrap();
    for _ in 0..3 {
        kms(&rec, None).unwrap();
    }
    let all: Vec<BoxRecord> = rec.writer().records().into_iter().map(|(r, _)| r).collect();
    assert_eq!(
        all.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![1, 2, 3, 4],
        "seq 1, 2, 3 … per boot"
    );
    assert!(
        all.iter()
            .all(|r| r.boot_id == all[0].boot_id && r.boot_id.decode().unwrap().len() == 16),
        "one 16-byte boot_id per boot"
    );
    assert!(check_sequences(&all).is_empty());
    let mut dup = all.clone();
    dup.push(all[2].clone());
    assert!(
        check_sequences(&dup).is_empty(),
        "identical copies are not a repeat"
    );
    let withheld: Vec<BoxRecord> = all.iter().filter(|r| r.seq != 3).cloned().collect();
    assert!(
        matches!(
            check_sequences(&withheld).as_slice(),
            [SeqProblem::Gap { from: 3, to: 3, .. }]
        ),
        "a withheld record is a gap"
    );
    let mut forked = all.clone();
    let mut other = all[1].clone();
    other.at += 7;
    forked.push(other);
    assert!(
        matches!(
            check_sequences(&forked).as_slice(),
            [SeqProblem::Repeat { seq: 2, .. }]
        ),
        "two records with one seq"
    );
    // The next boot names the previous one as the ledger reported it (F§16).
    let (next, _, _) = recorder("seq");
    let c = block_on(next.startup(2, Some((all[0].boot_id.clone(), 4)), true)).unwrap();
    assert_ne!(
        c.record.boot_id, all[0].boot_id,
        "a new boot_id at every start"
    );
    match &c.record.body {
        RecordBody::Startup {
            prev_boot_id,
            prev_last_seq,
            ..
        } => assert_eq!(
            (prev_boot_id.as_ref(), *prev_last_seq),
            (Some(&all[0].boot_id), Some(4))
        ),
        other => panic!("{other:?}"),
    }
}

// covers: SPEC-LED-1, SPEC-ORD-1, SPEC-ORD-7
#[test]
#[ignore = "spec gate"]
fn an_approved_record_that_cannot_be_written_refuses_and_is_netted_out() {
    let (rec, _, _) = recorder("approve");
    let rb = genesis("keys.example.test", &[Hash32::of(b"a")], 1, T0);
    let o = order(
        &tenant_id(&rb),
        &Hash32::of(b"k"),
        1,
        "linear:BTCUSDT",
        "0.1",
        "64000",
        None,
    );
    rec.writer().set_failing(true);
    let err = block_on(rec.order_decision(
        &o,
        None,
        1,
        Decision::Approved {
            notional_usd: Decimal("6400".into()),
        },
    ))
    .expect_err("ledger down");
    assert_eq!(err.refusal(), RefusalReason::LedgerUnavailable);
    assert!(
        rec.writer().records().is_empty(),
        "nothing counted while the ledger is down"
    );
    rec.writer().set_failing(false);
    block_on(rec.flush_pending()).expect("flush");
    let written: Vec<Decision> = rec
        .writer()
        .records()
        .into_iter()
        .filter_map(|(r, _)| match r.body {
            RecordBody::OrderDecision {
                request_id,
                decision,
                ..
            } if request_id == o.request_id => Some(decision),
            _ => None,
        })
        .collect();
    assert!(
        written.contains(&Decision::Refused {
            refusal: RefusalReason::LedgerUnavailable
        }),
        "a compensating refusal nets out an approval that may have landed: {written:?}"
    );
    assert!(
        !written.iter().any(|d| matches!(d, Decision::Sent { .. })),
        "never recorded as sent"
    );
}

// covers: SPEC-ORD-5, SPEC-ORD-4
#[test]
#[ignore = "spec gate"]
fn a_decision_written_after_the_send_is_kept_and_retried() {
    let (rec, _, _) = recorder("sent");
    let rb = genesis("keys.example.test", &[Hash32::of(b"a")], 1, T0);
    let o = order(
        &tenant_id(&rb),
        &Hash32::of(b"k"),
        1,
        "linear:BTCUSDT",
        "0.1",
        "64000",
        None,
    );
    let approved = block_on(rec.order_decision(
        &o,
        None,
        1,
        Decision::Approved {
            notional_usd: Decimal("6400".into()),
        },
    ))
    .expect("approved");
    assert!(
        approved.order_response().is_none(),
        "an approved record is not an answer by itself"
    );
    rec.writer().set_failing(true);
    let err = block_on(rec.order_decision(
        &o,
        None,
        1,
        Decision::Sent {
            exchange_order_id: "X-1".into(),
        },
    ))
    .expect_err("ledger down after the send");
    let RecordError::Ledger { record_hash, .. } = err else {
        panic!("{err:?}")
    };
    assert!(
        rec.pending_len() >= 1,
        "the signed `sent` record stays queued"
    );
    rec.writer().set_failing(false);
    block_on(rec.flush_pending()).expect("flush");
    let landed = rec
        .writer()
        .records()
        .into_iter()
        .find(|(_, h)| h == &record_hash)
        .expect("queued record lands after the retry");
    assert!(matches!(
        landed.0.body,
        RecordBody::OrderDecision {
            decision: Decision::Sent { .. },
            ..
        }
    ));
}

// covers: SPEC-BOX-20, SPEC-BOX-21
#[test]
#[ignore = "spec gate"]
fn stop_records_carry_a_log_seq_of_at_least_one() {
    use pb_formats::record::StopReason;
    let (rec, pin, _) = recorder("stop");
    let tenant = Hash32::of(b"tenant");
    let c =
        block_on(rec.tenant_stopped(tenant.clone(), StopReason::Gap, 3, box_records::LogSeq(7)))
            .expect("stop record");
    match &c.record.body {
        RecordBody::TenantStopped {
            tenant: t,
            reason,
            version,
            log_seq,
        } => assert_eq!(
            (t, *reason, *version, *log_seq),
            (&tenant, StopReason::Gap, 3, 7)
        ),
        other => panic!("{other:?}"),
    }
    assert_eq!(verify_record(&c.record, &pin), Ok(()));
    // F§32.2: log_seq 0 would let any old on_switch clear the stop, so it is never recorded.
    // Writer or reader must refuse it; a box record that every reader accepts would be a hole.
    match block_on(rec.tenant_stopped(tenant, StopReason::Gap, 3, box_records::LogSeq(0))) {
        Err(_) => {}
        Ok(c) => assert!(
            verify_record(&c.record, &pin).is_err(),
            "a stop record with log_seq 0 was written AND verifies (F§32.2 says it is refused)"
        ),
    }
}

// covers: SPEC-LED-10
#[test]
#[ignore = "spec gate"]
fn startup_records_what_the_ledger_reported_and_whether_it_verified() {
    let (rec, _, _) = recorder("boot");
    let c = block_on(rec.startup(1, None, false)).expect("the box always starts");
    match &c.record.body {
        RecordBody::Startup {
            prev_boot_id,
            prev_last_seq,
            prev_verified,
            ..
        } => assert_eq!(
            (prev_boot_id, prev_last_seq, *prev_verified),
            (&None, &None, false)
        ),
        other => panic!("{other:?}"),
    }
}
