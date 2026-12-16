//! contracts-v0.8: chain heads are written after their S3 object, so they are must-keep
//! (FORMATS 21.1).

use box_records::testing::{block_on, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::record::{KmsOp, RecordBody, RecordHead};
use pb_formats::Hash32;
use std::sync::Arc;

/// A rule-book KMS key ARN (FORMATS 71.14).
const RB_ARN: &str =
    "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

const SEED: [u8; 32] = [7u8; 32];
const PCR0: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

fn h(s: &str) -> Hash32 {
    Hash32::of(s.as_bytes())
}

fn full_backlog() -> (Recorder<Arc<MemoryLedger>, FixedClock>, Arc<MemoryLedger>) {
    let ledger = Arc::new(MemoryLedger::new());
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        ledger.clone(),
        FixedClock::at(1),
    )
    .unwrap();
    ledger.set_failing(true);
    for _ in 0..MAX_PENDING_OPTIONAL {
        let _ = block_on(r.kms_call(
            KmsOp::Sign,
            Some(h("key")),
            "11111111-2222-3333-4444-555555555555",
            "00112233445566778899aabbccddeeff",
            None,
            None,
            None,
        ));
    }
    assert!(!r.health().accepting_new_actions);
    (r, ledger)
}

#[test]
fn formats_21_1_chain_heads_are_kept_and_retried_even_under_backlog() {
    let (r, ledger) = full_backlog();
    let head = RecordHead {
        chain: "key".into(),
        id: h("key ref"),
        seq: 3,
    };
    assert!(matches!(
        block_on(r.statement_accepted(h("st"), h("id"), "connect_key", None, Some(head))),
        Err(RecordError::Ledger { .. })
    ));
    assert!(matches!(
        block_on(r.enforcing_version(h("tenant"), 5, h("rb"), RB_ARN.into())),
        Err(RecordError::Ledger { .. })
    ));
    assert_eq!(r.pending_len(), MAX_PENDING_OPTIONAL + 2);
    ledger.set_failing(false);
    block_on(r.flush_pending()).unwrap();
    let recs = ledger.records();
    assert!(recs
        .iter()
        .any(|(x, _)| matches!(&x.body, RecordBody::StatementAccepted { head: Some(_), .. })));
    assert!(recs
        .iter()
        .any(|(x, _)| matches!(&x.body, RecordBody::EnforcingVersion { version: 5, .. })));
}

#[test]
fn formats_21_1_statement_without_a_head_stays_optional() {
    let (r, _) = full_backlog();
    assert!(matches!(
        block_on(r.statement_accepted(h("st"), h("id"), "connect_key", None, None)),
        Err(RecordError::Backlog)
    ));
    assert_eq!(r.pending_len(), MAX_PENDING_OPTIONAL);
}

#[test]
fn formats_21_1_chain_heads_are_recorded_even_after_a_halt() {
    // The S3 write already happened; its head record must still be written.
    let ledger = Arc::new(MemoryLedger::new());
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        ledger.clone(),
        FixedClock::at(1),
    )
    .unwrap();
    ledger.refuse_seq(1, LedgerError::Refused { status: 422 });
    let _ = block_on(r.balance(h("key"), "USDT", pb_formats::Decimal("1".into()), None));
    assert!(r.health().halted);
    block_on(r.enforcing_version(h("tenant"), 2, h("rb"), RB_ARN.into())).unwrap();
    assert_eq!(ledger.seqs(), vec![2]);
}

// ---------- contracts-v0.9 (FORMATS 23) ----------

#[test]
fn formats_23_3_kms_failure_after_approval_is_recorded_and_kept_under_backlog() {
    use pb_formats::order::{OrderRequest, OrderType, RefusalReason, Side};
    use pb_formats::record::Decision;
    let (r, ledger) = full_backlog();
    let order = OrderRequest {
        v: pb_formats::FORMAT_VERSION,
        request_id: "0b9f8c1e-1d2a-4c3b-9e8f-7a6b5c4d3e2f".into(),
        tenant: h("tenant"),
        key_ref: h("key"),
        rulebook_version_seen: 1,
        exchange: pb_formats::Exchange::Coinbase,
        symbol: "BTC-USD".into(),
        side: Side::Buy,
        order_type: OrderType::Market,
        qty: pb_formats::Decimal("1".into()),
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
    let e =
        block_on(r.order_refused_after_approval(&order, None, 1, RefusalReason::KmsUnavailable))
            .unwrap_err();
    assert!(matches!(e, RecordError::Ledger { .. }));
    ledger.set_failing(false);
    block_on(r.flush_pending()).unwrap();
    assert!(ledger.records().iter().any(|(x, _)| matches!(
        &x.body,
        RecordBody::OrderDecision {
            decision: Decision::Refused {
                refusal: RefusalReason::KmsUnavailable
            },
            ..
        }
    )));
}
