//! contracts-v0.27 (FORMATS 61.1): every KMS call carries a client nonce (also in its User-Agent),
//! and a call whose answer was lost is still recorded, with an empty request id.

use box_records::testing::{block_on, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::record::{KmsOp, RecordBody};
use pb_formats::Hash32;
use std::sync::Arc;

/// A rule-book KMS key ARN (FORMATS 71.14).
const RB_ARN: &str =
    "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

const SEED: [u8; 32] = [7u8; 32];
const PCR0: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const REQ: &str = "11111111-2222-3333-4444-555555555555";
const NONCE: &str = "00112233445566778899aabbccddeeff";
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

fn sign(
    r: &Recorder<Arc<MemoryLedger>, FixedClock>,
    req: &str,
    nonce: &str,
) -> Result<Committed, RecordError> {
    block_on(r.kms_call(
        KmsOp::Sign,
        Some(h("k")),
        req,
        nonce,
        Some("pb-1"),
        Some(h("t")),
        None,
    ))
}

#[test]
fn formats_61_1_every_kms_call_record_carries_its_nonce() {
    let (r, ledger) = recorder();
    sign(&r, REQ, NONCE).unwrap();
    assert!(matches!(
        &ledger.records()[0].0.body,
        RecordBody::KmsCall { client_nonce, aws_request_id, .. } if client_nonce == NONCE && aws_request_id == REQ
    ));
}

#[test]
fn formats_61_1_a_call_whose_answer_was_lost_is_recorded_with_an_empty_request_id() {
    let (r, ledger) = recorder();
    sign(&r, "", NONCE).unwrap();
    assert!(
        matches!(&ledger.records()[0].0.body, RecordBody::KmsCall { aws_request_id, .. } if aws_request_id.is_empty())
    );
    // Intake calls too, including a CreateKey whose answer (and so its ARN) was lost.
    let claim = block_on(r.intake_started(h("st"), h("id"))).unwrap();
    block_on(r.intake_create_key(None, "", NONCE, &claim)).unwrap();
    block_on(r.intake_kms_call(KmsOp::GetPublicKey, Some(h(ARN)), "", NONCE, &claim)).unwrap();
    // But an ARN only arrives in AWS's answer: with it, the answer's request id must be there too.
    assert!(matches!(
        block_on(r.intake_create_key(Some(ARN), "", NONCE, &claim)),
        Err(RecordError::Invalid(_))
    ));
}

#[test]
fn formats_61_1_only_32_lowercase_hex_nonces_are_recorded() {
    let (r, ledger) = recorder();
    let long = "0".repeat(33);
    for bad in [
        "",
        "0011",
        "00112233445566778899AABBCCDDEEFF",
        "00112233445566778899aabbccddeefg",
        long.as_str(),
        "00112233445566778899aabbccddee f",
    ] {
        assert!(
            matches!(sign(&r, REQ, bad), Err(RecordError::Invalid(_))),
            "{bad:?}"
        );
    }
    assert!(ledger.records().is_empty());
}

#[test]
fn formats_61_1_new_client_nonce_is_fresh_and_well_formed() {
    let a = new_client_nonce().unwrap();
    let b = new_client_nonce().unwrap();
    assert_ne!(a, b);
    for n in [&a, &b] {
        assert!(validate::is_client_nonce(n), "{n}");
    }
    let (r, _) = recorder();
    sign(&r, REQ, &a).unwrap();
}

#[test]
fn formats_61_1_unseal_calls_whose_answer_was_lost_are_recorded_at_start() {
    let (r, ledger) = recorder();
    let calls = [
        UnsealCall {
            op: KmsOp::Decrypt,
            aws_request_id: REQ.into(),
            client_nonce: NONCE.into(),
        },
        UnsealCall {
            op: KmsOp::Decrypt,
            aws_request_id: String::new(),
            client_nonce: "ffeeddccbbaa99887766554433221100".into(),
        },
    ];
    struct NoPins;
    impl PinVerifier for NoPins {
        fn pin_from_attestation(
            &self,
            _: &B64u,
            _: &B64u,
        ) -> Option<pb_formats::record::PinnedRecordKey> {
            None
        }
    }
    block_on(r.start(
        StartInput {
            activation_seq: 1,
            latest: None,
            unseal_kms_calls: &calls,
        },
        &NoPins,
    ))
    .unwrap();
    let recs = ledger.records();
    assert!(
        matches!(&recs[2].0.body, RecordBody::KmsCall { aws_request_id, client_nonce, .. } if aws_request_id.is_empty() && client_nonce.starts_with("ffee"))
    );
    // A malformed nonce is a retryable BadUnsealCall, nothing written.
    let (r, ledger) = recorder();
    let bad = [UnsealCall {
        op: KmsOp::Decrypt,
        aws_request_id: REQ.into(),
        client_nonce: "x".into(),
    }];
    assert!(matches!(
        block_on(r.start(
            StartInput {
                activation_seq: 1,
                latest: None,
                unseal_kms_calls: &bad
            },
            &NoPins
        )),
        Err(StartError::BadUnsealCall)
    ));
    assert!(ledger.records().is_empty());
}

#[test]
fn formats_62_1_an_outside_integer_beyond_2_53_is_refused_before_any_seq_is_used() {
    // FORMATS 1 (v0.27): canonical JSON refuses integers outside ±(2^53 - 1). One copied from
    // outside (here a client's rulebook_version_seen) is an ordinary invalid input, not a halt.
    use pb_formats::order::{OrderRequest, OrderType, Side};
    use pb_formats::record::Decision;
    use pb_formats::{Decimal, Exchange, FORMAT_VERSION};
    let (r, ledger) = recorder();
    let order = |seen: u64| OrderRequest {
        v: FORMAT_VERSION,
        request_id: "pb-1".into(),
        tenant: h("tenant"),
        key_ref: h("key"),
        rulebook_version_seen: seen,
        exchange: Exchange::Okx,
        symbol: "BTCUSDT".into(),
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
    };
    let approved = || Decision::Approved {
        notional_usd: Decimal("1".into()),
    };
    let max = validate::MAX_SAFE_INTEGER;
    // It reaches the record through order_hash (canonical hash of the order): an encoding error
    // before anything is signed. Nothing can be sent for such an order either.
    assert!(block_on(r.order_decision(&order(max + 1), None, 1, approved())).is_err());
    assert!(!r.health().halted);
    block_on(r.order_decision(&order(max), None, 1, approved())).unwrap();
    assert_eq!(ledger.records().len(), 1);
    assert_eq!(ledger.records()[0].0.seq, 1, "the refused one used no seq");
}

#[test]
fn formats_62_1_record_fields_beyond_2_53_are_invalid_without_using_a_seq() {
    use pb_formats::record::StopReason;
    let (r, ledger) = recorder();
    let big = validate::MAX_SAFE_INTEGER + 1;
    assert!(matches!(
        block_on(r.enforcing_version(h("tenant"), big, h("rb"), RB_ARN.into())),
        Err(RecordError::Invalid(_))
    ));
    assert!(matches!(
        block_on(r.tenant_stopped(h("tenant"), StopReason::Gap, 1, LogSeq(big))),
        Err(RecordError::Invalid(_))
    ));
    assert!(matches!(
        block_on(r.tenant_stopped(h("tenant"), StopReason::Gap, big, LogSeq(1))),
        Err(RecordError::Invalid(_))
    ));
    assert!(!r.health().halted);
    assert!(ledger.records().is_empty());
    // At the limit itself: recorded, as seq 1 (the refusals used none).
    block_on(r.enforcing_version(
        h("tenant"),
        validate::MAX_SAFE_INTEGER,
        h("rb"),
        RB_ARN.into(),
    ))
    .unwrap();
    assert_eq!(ledger.records()[0].0.seq, 1);
}
