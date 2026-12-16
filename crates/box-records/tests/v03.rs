//! contracts-v0.3 behaviour: per-boot sequence, approved-before-send, pending retries, and the
//! box → ledger ingest protocol. Each test names the FORMATS / SPEC rule it covers.

use box_records::testing::{block_on, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::order::{OrderRequest, OrderType, RefusalReason, Side};
use pb_formats::record::{BoxRecord, Decision, KmsOp, RecordBody};
use pb_formats::{Decimal, Exchange, Hash32, FORMAT_VERSION};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const SEED: [u8; 32] = [7u8; 32];
const PCR0: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const REQ: &str = "11111111-2222-3333-4444-555555555555";

fn h(s: &str) -> Hash32 {
    Hash32::of(s.as_bytes())
}

type R = Recorder<Arc<MemoryLedger>, FixedClock>;

fn recorder() -> (R, Arc<MemoryLedger>) {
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

fn order(id: &str) -> OrderRequest {
    OrderRequest {
        v: FORMAT_VERSION,
        request_id: id.into(),
        tenant: h("tenant"),
        key_ref: h("key"),
        rulebook_version_seen: 3,
        exchange: Exchange::Okx,
        symbol: "BTC-USDT".into(),
        side: Side::Sell,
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

fn approved() -> Decision {
    Decision::Approved {
        notional_usd: Decimal("50000.00".into()),
    }
}

fn resign(rec: &mut BoxRecord) {
    let k = RecordKey::from_seed(&SEED).unwrap();
    rec.sig = pb_formats::B64u(String::new());
    rec.sig = pb_formats::B64u::encode(
        &box_records::testing::sign_raw(&k, &rec.signing_bytes().unwrap()).unwrap(),
    );
}

// ---------- sequence ----------

#[test]
fn formats_14_seq_starts_at_1_and_is_gap_free_within_a_boot() {
    let (r, ledger) = recorder();
    for _ in 0..5 {
        block_on(r.kms_call(
            KmsOp::Sign,
            Some(h("key")),
            REQ,
            "00112233445566778899aabbccddeeff",
            None,
            None,
            None,
        ))
        .unwrap();
    }
    let recs: Vec<BoxRecord> = ledger.records().into_iter().map(|(r, _)| r).collect();
    assert_eq!(
        recs.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5]
    );
    assert!(recs.iter().all(|x| x.boot_id == *r.boot_id()));
    assert_eq!(r.boot_id().decode().unwrap().len(), BOOT_ID_LEN);
    assert!(check_sequences(&recs).is_empty());
}

#[test]
fn formats_14_each_box_start_gets_a_new_boot_id() {
    let (a, _) = recorder();
    let (b, _) = recorder();
    assert_ne!(a.boot_id(), b.boot_id());
}

#[test]
fn formats_14_invalid_input_does_not_consume_a_seq() {
    let (r, ledger) = recorder();
    block_on(r.kms_call(
        KmsOp::Sign,
        Some(h("key")),
        REQ,
        "00112233445566778899aabbccddeeff",
        None,
        None,
        None,
    ))
    .unwrap();
    assert!(block_on(r.kms_call(
        KmsOp::Sign,
        Some(h("key")),
        "not-a-request-id",
        "00112233445566778899aabbccddeeff",
        None,
        None,
        None
    ))
    .is_err());
    block_on(r.kms_call(
        KmsOp::Sign,
        Some(h("key")),
        REQ,
        "00112233445566778899aabbccddeeff",
        None,
        None,
        None,
    ))
    .unwrap();
    let recs: Vec<BoxRecord> = ledger.records().into_iter().map(|(r, _)| r).collect();
    assert_eq!(recs.iter().map(|r| r.seq).collect::<Vec<_>>(), vec![1, 2]);
}

#[test]
fn formats_14_verifier_refuses_bad_boot_id_or_seq_zero() {
    let (r, ledger) = recorder();
    block_on(r.kms_call(
        KmsOp::Sign,
        Some(h("key")),
        REQ,
        "00112233445566778899aabbccddeeff",
        None,
        None,
        None,
    ))
    .unwrap();
    let good = ledger.records()[0].0.clone();
    verify_record_signature(&good, r.record_public_key()).unwrap();

    let mut bad = good.clone();
    bad.seq = 0;
    resign(&mut bad);
    assert!(matches!(
        verify_record_signature(&bad, r.record_public_key()),
        Err(VerifyError::Invalid(_))
    ));

    for boot in [
        "",
        "AAAA",
        "EREREREREREREREREREREREREQ",
        "EREREREREREREREREREREQ==",
    ] {
        let mut bad = good.clone();
        bad.boot_id = pb_formats::B64u(boot.into());
        resign(&mut bad);
        assert!(
            matches!(
                verify_record_signature(&bad, r.record_public_key()),
                Err(VerifyError::Invalid(_))
            ),
            "{boot:?}"
        );
    }

    // Changing seq without re-signing breaks the signature (seq is signed).
    let mut bad = good.clone();
    bad.seq = 2;
    assert_eq!(
        verify_record_signature(&bad, r.record_public_key()),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn formats_14_check_sequences_finds_withheld_and_repeated_records() {
    let (r, ledger) = recorder();
    for _ in 0..5 {
        block_on(r.kms_call(
            KmsOp::Sign,
            Some(h("key")),
            REQ,
            "00112233445566778899aabbccddeeff",
            None,
            None,
            None,
        ))
        .unwrap();
    }
    let recs: Vec<BoxRecord> = ledger.records().into_iter().map(|(r, _)| r).collect();
    let boot = r.boot_id().0.clone();

    // Withheld seq 3 (and seq 1): gaps reported, input order irrelevant.
    let withheld = [&recs[4], &recs[1], &recs[3]];
    assert_eq!(
        check_sequences(withheld),
        vec![
            SeqProblem::Gap {
                boot_id: boot.clone(),
                from: 1,
                to: 1
            },
            SeqProblem::Gap {
                boot_id: boot.clone(),
                from: 3,
                to: 3
            }
        ]
    );

    // Identical copy: fine (ledger de-duplicates by hash). Different record with the same seq: repeat.
    let mut dup = recs.clone();
    dup.push(recs[2].clone());
    assert!(check_sequences(&dup).is_empty());
    let mut other = recs[2].clone();
    other.at += 1;
    dup.push(other);
    assert_eq!(
        check_sequences(&dup),
        vec![SeqProblem::Repeat {
            boot_id: boot,
            seq: 3
        }]
    );
}

// ---------- order path ----------

#[test]
fn formats_14_1_approved_record_carries_notional_and_is_not_an_answer() {
    let (r, _) = recorder();
    let c = block_on(r.order_decision(&order("pb-1"), None, 3, approved())).unwrap();
    assert!(
        matches!(&c.record.body, RecordBody::OrderDecision { decision: Decision::Approved { notional_usd }, .. } if notional_usd.0 == "50000.00")
    );
    assert!(c.order_response().is_none());
    verify_record_signature(&c.record, r.record_public_key()).unwrap();
}

#[test]
fn formats_14_1_approved_with_negative_or_malformed_notional_is_refused() {
    let (r, ledger) = recorder();
    for bad in ["-1", "", "1e5", "abc"] {
        let d = Decision::Approved {
            notional_usd: Decimal(bad.into()),
        };
        assert!(
            matches!(
                block_on(r.order_decision(&order("pb-1"), None, 3, d)),
                Err(RecordError::Invalid(_))
            ),
            "{bad:?}"
        );
    }
    assert!(ledger.records().is_empty());
}

#[test]
fn formats_14_1_and_14_7_failed_approved_write_refuses_and_queues_compensating_refusal() {
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    let e = block_on(r.order_decision(&order("pb-1"), None, 3, approved())).unwrap_err();
    assert_eq!(e.refusal(), RefusalReason::LedgerUnavailable);
    assert_eq!(r.pending_len(), 2);

    ledger.set_failing(false);
    assert_eq!(block_on(r.flush_pending()).unwrap(), 2);
    let recs: Vec<BoxRecord> = ledger.records().into_iter().map(|(r, _)| r).collect();
    assert_eq!(recs.iter().map(|r| r.seq).collect::<Vec<_>>(), vec![1, 2]);
    match (&recs[0].body, &recs[1].body) {
        (
            RecordBody::OrderDecision {
                request_id: a,
                decision: Decision::Approved { .. },
                ..
            },
            RecordBody::OrderDecision {
                request_id: b,
                decision:
                    Decision::Refused {
                        refusal: RefusalReason::LedgerUnavailable,
                    },
                ..
            },
        ) => assert_eq!((a.as_str(), b.as_str()), ("pb-1", "pb-1")),
        other => panic!("unexpected {other:?}"),
    }
    for rec in &recs {
        verify_record_signature(rec, r.record_public_key()).unwrap();
    }
}

#[test]
fn formats_14_5_sent_record_after_live_order_is_kept_and_retried_until_written() {
    let (r, ledger) = recorder();
    let o = order("pb-2");
    let a = block_on(r.order_decision(&o, None, 3, approved())).unwrap();
    block_on(r.kms_call(
        KmsOp::Sign,
        Some(h("key")),
        REQ,
        "00112233445566778899aabbccddeeff",
        Some("pb-2"),
        Some(h("tenant")),
        None,
    ))
    .unwrap();
    ledger.set_failing(true);
    let e = block_on(r.order_decision(
        &o,
        None,
        3,
        Decision::Sent {
            exchange_order_id: "ex-9".into(),
        },
    ))
    .unwrap_err();
    // Caller answers PB `sent` with the approved record's hash (FORMATS 14.5); the sent record is queued.
    assert!(matches!(e, RecordError::Ledger { .. }));
    assert_eq!(r.pending_len(), 1);
    assert!(block_on(r.flush_pending()).is_err());
    assert!(block_on(r.flush_pending()).is_err());
    assert_eq!(r.pending_len(), 1);
    ledger.set_failing(false);
    assert_eq!(block_on(r.flush_pending()).unwrap(), 1);
    let recs: Vec<BoxRecord> = ledger.records().into_iter().map(|(r, _)| r).collect();
    assert_eq!(recs.len(), 3);
    assert_eq!(recs[0], a.record);
    assert!(
        matches!(&recs[2].body, RecordBody::OrderDecision { decision: Decision::Sent { exchange_order_id }, .. } if exchange_order_id == "ex-9")
    );
    assert!(check_sequences(&recs).is_empty());
}

#[test]
fn formats_14_backlog_refuses_optional_records_but_keeps_kms_calls_and_final_decisions() {
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    for _ in 0..MAX_PENDING_OPTIONAL {
        let _ = block_on(r.balance(h("key"), "USDT", Decimal("1".into()), None));
    }
    assert_eq!(r.pending_len(), MAX_PENDING_OPTIONAL);
    // Optional: not created, no seq used.
    assert!(matches!(
        block_on(r.balance(h("key"), "USDT", Decimal("1".into()), None)),
        Err(RecordError::Backlog)
    ));
    assert!(matches!(
        block_on(r.order_decision(&order("pb-3"), None, 3, approved())),
        Err(RecordError::Backlog)
    ));
    assert_eq!(
        RecordError::Backlog.refusal(),
        RefusalReason::LedgerUnavailable
    );
    // Must-keep: still created and queued.
    assert!(matches!(
        block_on(r.kms_call(
            KmsOp::Sign,
            Some(h("key")),
            REQ,
            "00112233445566778899aabbccddeeff",
            None,
            None,
            None
        )),
        Err(RecordError::Ledger { .. })
    ));
    assert!(matches!(
        block_on(r.order_decision(
            &order("pb-4"),
            None,
            3,
            Decision::Sent {
                exchange_order_id: "x".into()
            }
        )),
        Err(RecordError::Ledger { .. })
    ));
    assert_eq!(r.pending_len(), MAX_PENDING_OPTIONAL + 2);

    ledger.set_failing(false);
    block_on(r.flush_pending()).unwrap();
    let recs: Vec<BoxRecord> = ledger.records().into_iter().map(|(r, _)| r).collect();
    assert_eq!(recs.len(), MAX_PENDING_OPTIONAL + 2);
    assert!(
        check_sequences(&recs).is_empty(),
        "no seq gap after backlog refusals"
    );
}

// ---------- HTTP ingest protocol (agreed with the Proof Ledger) ----------

type Answer = Result<(u16, Vec<u8>), String>;

struct MockTransport {
    answers: Mutex<Vec<Answer>>,
    calls: AtomicUsize,
    bodies: Mutex<Vec<(String, Vec<u8>)>>,
}

impl MockTransport {
    fn new(answers: Vec<Answer>) -> Self {
        MockTransport {
            answers: Mutex::new(answers.into_iter().rev().collect()),
            calls: AtomicUsize::new(0),
            bodies: Mutex::new(vec![]),
        }
    }
}

impl LedgerTransport for MockTransport {
    async fn post(&self, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.bodies
            .lock()
            .unwrap()
            .push((path.to_owned(), body.to_vec()));
        self.answers
            .lock()
            .unwrap()
            .pop()
            .unwrap_or(Err("no more answers".into()))
    }
}

/// Receipt in the shape pb-ledger documents (only `v` and `record_hash` are checked).
fn receipt(hash: &Hash32) -> Vec<u8> {
    format!(
        r#"{{"v":1,"record_hash":"{}","receipts":[{{"stream":"tenant","seq":4,"prev":"00"}}]}}"#,
        hash.0
    )
    .into_bytes()
}

fn signed() -> (BoxRecord, Hash32) {
    let (r, _) = recorder();
    let c = block_on(r.kms_call(
        KmsOp::Sign,
        Some(h("key")),
        REQ,
        "00112233445566778899aabbccddeeff",
        None,
        None,
        None,
    ))
    .unwrap();
    (c.record, c.record_hash)
}

fn calls(w: &HttpLedgerWriter<MockTransport>) -> usize {
    w.transport().calls.load(Ordering::SeqCst)
}

#[test]
fn formats_8_ledger_ingest_200_with_matching_receipt_is_a_durable_write() {
    let (rec, hash) = signed();
    let dup = format!(
        r#"{{"v":1,"record_hash":"{}","receipts":[],"duplicate":true}}"#,
        hash.0
    )
    .into_bytes();
    for body in [receipt(&hash), dup] {
        let w = HttpLedgerWriter::new(MockTransport::new(vec![Ok((200, body))]), 3);
        block_on(w.write(&rec, &hash)).unwrap();
        let bodies = w.transport().bodies.lock().unwrap().clone();
        assert_eq!(bodies[0].0, INGEST_PATH);
        // Body is exactly the canonical pb-formats BoxRecord (the ledger refuses unknown fields).
        assert_eq!(
            bodies[0].1,
            pb_formats::canonical::canonical_bytes(&rec).unwrap()
        );
    }
}

#[test]
fn formats_8_ledger_ingest_200_with_wrong_or_unreadable_receipt_is_a_failed_write() {
    let (rec, hash) = signed();
    let wrong_v = format!(r#"{{"v":2,"record_hash":"{}"}}"#, hash.0).into_bytes();
    for body in [receipt(&h("other")), b"not json".to_vec(), wrong_v] {
        let w = HttpLedgerWriter::new(MockTransport::new(vec![Ok((200, body))]), 3);
        assert_eq!(block_on(w.write(&rec, &hash)), Err(LedgerError::BadReceipt));
        assert_eq!(calls(&w), 1);
    }
}

#[test]
fn formats_1_a_receipt_outside_the_contract_json_rules_is_a_failed_write() {
    // Parsed with from_slice_checked: a duplicate key (whichever copy a lenient parser keeps), a
    // float or an integer beyond 2^53 - 1 anywhere in the answer refuses it.
    let (rec, hash) = signed();
    let dup_first = format!(
        r#"{{"v":1,"record_hash":"{}","record_hash":"{}"}}"#,
        h("other").0,
        hash.0
    );
    let dup_last = format!(
        r#"{{"v":1,"record_hash":"{}","record_hash":"{}"}}"#,
        hash.0,
        h("other").0
    );
    let big = format!(
        r#"{{"v":1,"record_hash":"{}","receipts":[{{"stream":"tenant","seq":9007199254740992,"prev":"00"}}]}}"#,
        hash.0
    );
    let float = format!(
        r#"{{"v":1,"record_hash":"{}","receipts":[{{"stream":"tenant","seq":4.0,"prev":"00"}}]}}"#,
        hash.0
    );
    for body in [dup_first, dup_last, big, float] {
        let w = HttpLedgerWriter::new(
            MockTransport::new(vec![Ok((200, body.clone().into_bytes()))]),
            3,
        );
        assert_eq!(
            block_on(w.write(&rec, &hash)),
            Err(LedgerError::BadReceipt),
            "{body}"
        );
        assert_eq!(calls(&w), 1);
    }
    // The largest safe integer is fine.
    let max = format!(
        r#"{{"v":1,"record_hash":"{}","receipts":[{{"stream":"tenant","seq":9007199254740991,"prev":"00"}}]}}"#,
        hash.0
    );
    let w = HttpLedgerWriter::new(MockTransport::new(vec![Ok((200, max.into_bytes()))]), 1);
    block_on(w.write(&rec, &hash)).unwrap();
}

#[test]
fn formats_8_receipt_size_cap_boundary() {
    let (rec, hash) = signed();
    let pad = |n: usize| {
        let mut b = receipt(&hash);
        b.resize(n, b' ');
        b
    };
    let w = HttpLedgerWriter::new(MockTransport::new(vec![Ok((200, pad(16 * 1024)))]), 1);
    block_on(w.write(&rec, &hash)).unwrap();
    let w = HttpLedgerWriter::new(MockTransport::new(vec![Ok((200, pad(16 * 1024 + 1)))]), 1);
    assert_eq!(block_on(w.write(&rec, &hash)), Err(LedgerError::BadReceipt));
}

#[test]
fn formats_8_record_over_32_kib_is_refused_without_sending() {
    let (mut rec, _) = signed();
    let size = |r: &BoxRecord| pb_formats::canonical::canonical_bytes(r).unwrap().len();
    let fit = |r: &mut BoxRecord, target: usize| {
        let base = size(r);
        if let RecordBody::KmsCall { aws_request_id, .. } = &mut r.body {
            aws_request_id.push_str(&"a".repeat(target - base));
        }
    };
    fit(&mut rec, MAX_RECORD_BYTES);
    assert_eq!(size(&rec), MAX_RECORD_BYTES);
    let hash = rec.hash().unwrap();
    let w = HttpLedgerWriter::new(MockTransport::new(vec![Ok((200, receipt(&hash)))]), 1);
    block_on(w.write(&rec, &hash)).unwrap();
    assert_eq!(calls(&w), 1);

    if let RecordBody::KmsCall { aws_request_id, .. } = &mut rec.body {
        aws_request_id.push('a');
    }
    let hash = rec.hash().unwrap();
    let w = HttpLedgerWriter::new(MockTransport::new(vec![Ok((200, receipt(&hash)))]), 1);
    assert_eq!(
        block_on(w.write(&rec, &hash)),
        Err(LedgerError::Refused { status: 413 })
    );
    assert_eq!(calls(&w), 0);
}

#[test]
fn formats_8_ledger_ingest_503_and_transport_errors_are_retried_with_identical_bytes() {
    let (rec, hash) = signed();
    let w = HttpLedgerWriter::new(
        MockTransport::new(vec![
            Err("reset".into()),
            Ok((503, vec![])),
            Ok((200, receipt(&hash))),
        ]),
        3,
    );
    block_on(w.write(&rec, &hash)).unwrap();
    assert_eq!(calls(&w), 3);
    let bodies = w.transport().bodies.lock().unwrap().clone();
    assert!(
        bodies.windows(2).all(|p| p[0] == p[1]),
        "retries resend the same bytes"
    );

    let w = HttpLedgerWriter::new(
        MockTransport::new(vec![
            Err("timeout".into()),
            Ok((503, vec![])),
            Err("tls".into()),
        ]),
        3,
    );
    assert_eq!(
        block_on(w.write(&rec, &hash)),
        Err(LedgerError::Unreachable)
    );
    assert_eq!(calls(&w), 3);

    // attempts = 0 still sends once.
    let w = HttpLedgerWriter::new(MockTransport::new(vec![Ok((503, vec![]))]), 0);
    assert_eq!(
        block_on(w.write(&rec, &hash)),
        Err(LedgerError::Unreachable)
    );
    assert_eq!(calls(&w), 1);
}

#[test]
fn formats_8_ledger_ingest_final_refusals_are_not_retried_and_echo_no_ledger_text() {
    let (rec, hash) = signed();
    let cases = [
        (409u16, LedgerError::StreamClosed),
        (400, LedgerError::Refused { status: 400 }),
        (422, LedgerError::Refused { status: 422 }),
        (500, LedgerError::Refused { status: 500 }),
        (302, LedgerError::Refused { status: 302 }),
    ];
    for (status, expected) in cases {
        let body = b"{\"error\":\"bad\\nINJECTED\"}".to_vec();
        let w = HttpLedgerWriter::new(
            MockTransport::new(vec![Ok((status, body)), Ok((200, receipt(&hash)))]),
            3,
        );
        let e = block_on(w.write(&rec, &hash)).unwrap_err();
        assert_eq!(e, expected, "{status}");
        assert!(!e.to_string().contains("INJECTED"));
        assert_eq!(calls(&w), 1);
    }
}

#[test]
fn formats_8_ledger_refusal_through_recorder_refuses_and_halts_new_actions() {
    let w = HttpLedgerWriter::new(MockTransport::new(vec![Ok((422, b"{}".to_vec()))]), 1);
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        w,
        FixedClock::at(1),
    )
    .unwrap();
    let e = block_on(r.kms_call(
        KmsOp::Sign,
        Some(h("key")),
        REQ,
        "00112233445566778899aabbccddeeff",
        None,
        None,
        None,
    ))
    .unwrap_err();
    assert_eq!(e.refusal(), RefusalReason::LedgerUnavailable);
    let health = r.health();
    assert!(health.halted && !health.accepting_new_actions);
    assert_eq!(health.pending, 0, "a refused record is not retried");
}
