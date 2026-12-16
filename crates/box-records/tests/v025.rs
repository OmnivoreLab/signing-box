//! contracts-v0.25 (FORMATS 52): key-intake claim before any KMS call (enforced by a claim token),
//! intake KMS calls name their statement and key, exchange keys deletable, the instrument travels
//! with the order.

use box_records::testing::{block_on, sign_raw, test_pin, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::order::{OrderRequest, OrderType, RefusalReason, Side};
use pb_formats::record::{Decision, KmsOp, RecordBody};
use pb_formats::{Decimal, Exchange, Hash32, FORMAT_VERSION};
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

fn pin() -> pb_formats::record::PinnedRecordKey {
    test_pin(&RecordKey::from_seed(&SEED).unwrap(), PCR0)
}

#[test]
fn formats_52_1_intake_is_claimed_before_its_kms_calls_which_name_the_statement() {
    let (r, ledger) = recorder();
    let claim = block_on(r.intake_started(h("st"), h("id"))).unwrap();
    assert_eq!(
        (claim.statement_hash(), claim.identity()),
        (&h("st"), &h("id"))
    );
    block_on(r.intake_create_key(Some(ARN), REQ, "00112233445566778899aabbccddeeff", &claim))
        .unwrap();
    block_on(r.intake_kms_call(
        KmsOp::GetPublicKey,
        Some(h("key")),
        REQ,
        "00112233445566778899aabbccddeeff",
        &claim,
    ))
    .unwrap();
    let recs = ledger.records();
    assert!(
        matches!(&recs[0].0.body, RecordBody::IntakeStarted { statement_hash, identity } if *statement_hash == h("st") && *identity == h("id"))
    );
    assert_eq!(recs[0].0.identity, Some(h("id")));
    assert_eq!(*claim.record_hash(), recs[0].1);
    for (rec, _) in &recs[1..] {
        assert!(
            matches!(&rec.body, RecordBody::KmsCall { statement_hash: Some(s), order_request_id: None, .. } if *s == h("st"))
        );
        assert_eq!(rec.identity, Some(h("id")), "same identity as the claim");
    }
    for (rec, _) in &recs {
        verify_record(rec, &pin()).unwrap();
    }
    // Ordinary KMS calls (orders, unsealing) carry no statement.
    block_on(r.kms_call(
        KmsOp::Sign,
        Some(h("key")),
        REQ,
        "00112233445566778899aabbccddeeff",
        Some("pb-1"),
        Some(h("t")),
        None,
    ))
    .unwrap();
    assert!(matches!(
        &ledger.records()[3].0.body,
        RecordBody::KmsCall {
            statement_hash: None,
            ..
        }
    ));
}

#[test]
fn formats_52_1_no_claim_token_without_a_confirmed_claim() {
    // A queued (unconfirmed) claim is an Err: no token, so no intake KMS call can be recorded.
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    let e = block_on(r.intake_started(h("st"), h("id"))).unwrap_err();
    assert!(
        e.is_queued(),
        "once signed it is retried, but the intake must not proceed"
    );
}

#[test]
fn formats_52_1_a_halted_or_backlogged_recorder_starts_no_intake() {
    // Security review: the claim is a new action, not a record of something that happened.
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    for _ in 0..MAX_PENDING_OPTIONAL {
        let _ = block_on(r.balance(h("k"), "USDT", Decimal("1".into()), None));
    }
    assert!(matches!(
        block_on(r.intake_started(h("st"), h("id"))),
        Err(RecordError::Backlog)
    ));
    let (r, ledger) = recorder();
    ledger.refuse_seq(1, LedgerError::Refused { status: 422 });
    let _ = block_on(r.balance(h("k"), "USDT", Decimal("1".into()), None));
    assert!(r.health().halted);
    assert!(matches!(
        block_on(r.intake_started(h("st"), h("id"))),
        Err(RecordError::Halted)
    ));
}

#[test]
fn formats_52_1_intake_calls_that_can_name_their_key_must() {
    let (r, ledger) = recorder();
    let claim = block_on(r.intake_started(h("st"), h("id"))).unwrap();
    for op in [
        KmsOp::CreateKey,
        KmsOp::GetPublicKey,
        KmsOp::GetParametersForImport,
        KmsOp::ImportKeyMaterial,
    ] {
        assert!(
            matches!(
                block_on(r.intake_kms_call(
                    op,
                    None,
                    REQ,
                    "00112233445566778899aabbccddeeff",
                    &claim
                )),
                Err(RecordError::Invalid(_))
            ),
            "{op:?}"
        );
    }
    // Decrypt (e.g. a passphrase) may act on a box key, not the exchange key.
    block_on(r.intake_kms_call(
        KmsOp::Decrypt,
        None,
        REQ,
        "00112233445566778899aabbccddeeff",
        &claim,
    ))
    .unwrap();
    assert_eq!(ledger.records().len(), 2);
}

#[test]
fn formats_52_1_intake_records_live_in_their_identity_stream_only() {
    let (r, ledger) = recorder();
    let body = RecordBody::IntakeStarted {
        statement_hash: h("st"),
        identity: h("id"),
    };
    assert!(matches!(
        block_on(r.commit(None, Some(h("other")), body.clone())),
        Err(RecordError::Invalid(_))
    ));
    assert!(matches!(
        block_on(r.commit(Some(h("t")), Some(h("id")), body)),
        Err(RecordError::Invalid(_))
    ));
    let call = |tenant, identity| {
        let body = RecordBody::KmsCall {
            op: KmsOp::GetPublicKey,
            key_ref: Some(h("key")),
            aws_request_id: REQ.into(),
            order_request_id: None,
            statement_hash: Some(h("st")),
            kms_key_arn: None,
            client_nonce: "00112233445566778899aabbccddeeff".into(),
        };
        block_on(r.commit(tenant, identity, body))
    };
    assert!(matches!(call(None, None), Err(RecordError::Invalid(_))));
    assert!(matches!(
        call(Some(h("t")), Some(h("id"))),
        Err(RecordError::Invalid(_))
    ));
    assert!(ledger.records().is_empty());
}

#[test]
fn formats_52_1_malformed_intake_records_are_refused() {
    let (r, ledger) = recorder();
    assert!(matches!(
        block_on(r.intake_started(Hash32("x".into()), h("id"))),
        Err(RecordError::Invalid(_))
    ));
    assert!(matches!(
        block_on(r.intake_started(h("st"), Hash32("x".into()))),
        Err(RecordError::Invalid(_))
    ));
    assert!(ledger.records().is_empty());
}

#[test]
fn formats_52_1_a_claim_resumes_only_from_a_verified_intake_record() {
    // The only way in is a VerifiedRecord from verify_page (FORMATS 52.9): forged, foreign-key or
    // misfiled records never get that far, or give no claim.
    use box_records::testing::{test_signer, AttestedPins, Versions};
    use pb_formats::api::HeadOwner;
    let (r, ledger) = recorder();
    let claim = block_on(r.intake_started(h("st"), h("id"))).unwrap();
    block_on(r.statement_accepted(h("s2"), h("id"), "connect_key", None, None)).unwrap();
    let key = RecordKey::from_seed(&SEED).unwrap();
    let pins = AttestedPins::of(&[(&key, PCR0)]);
    let signers = [test_signer(&key, PCR0)];
    let read = |owner: HeadOwner, recs: &[pb_formats::record::BoxRecord]| {
        verify_page(&mut SignerCache::new(), &pins, &owner, &signers, recs)
    };
    let recs: Vec<_> = ledger.records().into_iter().map(|(r, _)| r).collect();
    let verified = read(HeadOwner::Identity(h("id")), &recs).unwrap();
    let on = Versions::all_on().snap();
    assert_eq!(
        IntakeClaim::from_verified_record(&verified[0], &on),
        Some(claim)
    );
    // The same record, its version switched off by the time of resumption: resuming is
    // permissive, so no claim (61.4), even though the record was read while it was on (67.12).
    let off = Versions {
        off: vec![PCR0.into()],
        fresh: true,
    }
    .snap();
    assert!(verified[0].signer_switched_off(&off));
    assert_eq!(IntakeClaim::from_verified_record(&verified[0], &off), None);
    // Any other kind gives no claim.
    assert_eq!(IntakeClaim::from_verified_record(&verified[1], &on), None);
    // Edited without re-signing: the page is refused, so there is nothing to resume from.
    let mut forged = recs[0].clone();
    forged.body = RecordBody::IntakeStarted {
        statement_hash: h("other"),
        identity: h("id"),
    };
    assert!(read(HeadOwner::Identity(h("id")), &[forged]).is_err());
    // Signed by an unattested key: refused.
    let other = RecordKey::from_seed(&[9u8; 32]).unwrap();
    let mut foreign = recs[0].clone();
    foreign.record_key_id = other.record_key_id().clone();
    foreign.sig =
        pb_formats::B64u::encode(&sign_raw(&other, &foreign.signing_bytes().unwrap()).unwrap());
    assert!(read(HeadOwner::Identity(h("id")), &[foreign]).is_err());
    // Misfiled in another identity's stream (re-signed by this key): the stream rule is part of
    // record verification, so the page is refused there too.
    let mut misfiled = recs[0].clone();
    misfiled.identity = Some(h("other"));
    misfiled.sig =
        pb_formats::B64u::encode(&sign_raw(&key, &misfiled.signing_bytes().unwrap()).unwrap());
    assert!(read(HeadOwner::Identity(h("other")), &[misfiled]).is_err());
}

#[test]
fn formats_52_4_key_deletion_is_recorded_and_names_the_key() {
    let (r, ledger) = recorder();
    let claim = block_on(r.intake_started(h("st"), h("id"))).unwrap();
    block_on(r.intake_kms_call(
        KmsOp::ScheduleKeyDeletion,
        Some(h("key")),
        REQ,
        "00112233445566778899aabbccddeeff",
        &claim,
    ))
    .unwrap();
    assert!(matches!(
        block_on(r.intake_kms_call(
            KmsOp::ScheduleKeyDeletion,
            None,
            REQ,
            "00112233445566778899aabbccddeeff",
            &claim
        )),
        Err(RecordError::Invalid(_))
    ));
    assert!(matches!(
        block_on(r.kms_call(
            KmsOp::ScheduleKeyDeletion,
            None,
            REQ,
            "00112233445566778899aabbccddeeff",
            None,
            None,
            None
        )),
        Err(RecordError::Invalid(_))
    ));
    assert!(matches!(
        &ledger.records()[1].0.body,
        RecordBody::KmsCall {
            op: KmsOp::ScheduleKeyDeletion,
            key_ref: Some(_),
            ..
        }
    ));
}

fn order(symbol: &str) -> OrderRequest {
    OrderRequest {
        v: FORMAT_VERSION,
        request_id: "pb-1".into(),
        tenant: h("tenant"),
        key_ref: h("key"),
        rulebook_version_seen: 1,
        exchange: Exchange::Okx,
        symbol: symbol.into(),
        side: Side::Buy,
        order_type: OrderType::Market,
        qty: Decimal("1".into()),
        price: None,
        leverage: None,
        reduce_only: false,
        time_in_force: None,
        margin_mode: None,
        trigger: None,
        take_profit: None,
        stop_loss: None,
        change: None,
    }
}

#[test]
fn formats_52_6_the_instrument_travels_with_every_order_decision() {
    let (r, ledger) = recorder();
    for symbol in [
        "BTC-USDT-SWAP",
        "BTCUSDT",
        "BTC-PERPETUAL",
        "BTC/USD",
        "ETH-27DEC24-4000-C",
        "BTC_USD:1",
    ] {
        block_on(r.order_decision(
            &order(symbol),
            None,
            1,
            Decision::Approved {
                notional_usd: Decimal("1".into()),
            },
        ))
        .unwrap();
    }
    block_on(r.order_decision(
        &order("BTCUSDT"),
        None,
        1,
        Decision::Refused {
            refusal: RefusalReason::OrderTooLarge,
        },
    ))
    .unwrap();
    for (rec, _) in ledger.records() {
        assert!(
            matches!(&rec.body, RecordBody::OrderDecision { symbol, .. } if !symbol.is_empty())
        );
        verify_record(&rec, &pin()).unwrap();
    }
}

#[test]
fn formats_52_6_only_plain_instrument_names_are_recorded() {
    let (r, ledger) = recorder();
    let long = "A".repeat(65);
    for bad in [
        "",
        "BTC\nUSDT",
        "BTC USDT",
        "../x",
        "BTC\u{200b}USDT",
        "BTC?x=1",
        "BTC&a",
        long.as_str(),
    ] {
        assert!(
            matches!(
                block_on(r.order_decision(
                    &order(bad),
                    None,
                    1,
                    Decision::Approved {
                        notional_usd: Decimal("1".into())
                    }
                )),
                Err(RecordError::Invalid(_))
            ),
            "{bad:?}"
        );
    }
    block_on(r.order_decision(
        &order(&"A".repeat(64)),
        None,
        1,
        Decision::Approved {
            notional_usd: Decimal("1".into()),
        },
    ))
    .unwrap();
    assert_eq!(ledger.records().len(), 1);
}
