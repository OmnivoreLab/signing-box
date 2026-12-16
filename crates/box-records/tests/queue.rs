//! The pending queue's policy (FORMATS 8, 14): transient vs final ledger errors, halting, order,
//! concurrency, backoff and the backlog cap.

use box_records::testing::{block_on, sign_raw, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::order::{OrderRequest, OrderType, RefusalReason, Side};
use pb_formats::record::{BoxRecord, Decision, KmsOp, RecordBody};
use pb_formats::{Decimal, Exchange, Hash32, FORMAT_VERSION};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const SEED: [u8; 32] = [7u8; 32];
const PCR0: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const REQ: &str = "11111111-2222-3333-4444-555555555555";

fn h(s: &str) -> Hash32 {
    Hash32::of(s.as_bytes())
}

type R<W> = Recorder<W, FixedClock>;

fn recorder() -> (R<Arc<MemoryLedger>>, Arc<MemoryLedger>) {
    let ledger = Arc::new(MemoryLedger::new());
    (
        Recorder::with_clock(
            RecordKey::from_seed(&SEED).unwrap(),
            PCR0.into(),
            ledger.clone(),
            FixedClock::at(1),
        )
        .unwrap(),
        ledger,
    )
}

fn kms<W: LedgerWriter>(r: &R<W>) -> Result<Committed, RecordError> {
    block_on(r.kms_call(
        KmsOp::Sign,
        Some(h("key")),
        REQ,
        "00112233445566778899aabbccddeeff",
        None,
        None,
        None,
    ))
}

fn balance<W: LedgerWriter>(r: &R<W>) -> Result<Committed, RecordError> {
    block_on(r.balance(h("key"), "USDT", Decimal("1".into()), None))
}

fn order(id: &str) -> OrderRequest {
    OrderRequest {
        v: FORMAT_VERSION,
        request_id: id.into(),
        tenant: h("tenant"),
        key_ref: h("key"),
        rulebook_version_seen: 1,
        exchange: Exchange::Deribit,
        symbol: "BTC-PERPETUAL".into(),
        side: Side::Buy,
        order_type: OrderType::Market,
        qty: Decimal("10".into()),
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
        notional_usd: Decimal("10".into()),
    }
}

// ---------- final vs transient errors ----------

#[test]
fn formats_14_5_stream_closed_record_is_dropped_and_does_not_block_later_records() {
    let (r, ledger) = recorder();
    ledger.refuse_seq(1, LedgerError::StreamClosed);
    assert!(matches!(
        block_on(r.kms_call(
            KmsOp::Sign,
            Some(h("key")),
            REQ,
            "00112233445566778899aabbccddeeff",
            None,
            Some(h("tenant")),
            None
        )),
        Err(RecordError::Ledger {
            error: LedgerError::StreamClosed,
            ..
        })
    ));
    ledger.set_failing(true);
    assert!(kms(&r).is_err());
    ledger.set_failing(false);
    assert_eq!(block_on(r.flush_pending()).unwrap(), 1);
    assert_eq!(ledger.seqs(), vec![2]);
    let health = r.health();
    assert_eq!(health.dropped_stream_closed, 1);
    assert!(!health.halted && health.accepting_new_actions && health.pending == 0);
}

#[test]
fn formats_14_5_refused_record_at_queue_head_is_removed_and_halts_new_actions() {
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    assert!(kms(&r).is_err()); // seq 1 queued (transient)
    assert!(kms(&r).is_err()); // seq 2 queued
    ledger.set_failing(false);
    ledger.refuse_seq(1, LedgerError::Refused { status: 422 });
    assert_eq!(
        block_on(r.flush_pending()).unwrap(),
        1,
        "seq 2 is not blocked by seq 1"
    );
    assert_eq!(ledger.seqs(), vec![2]);
    assert!(r.health().halted);
    assert_eq!(r.pending_len(), 0);
    // Fail closed: no new optional records (no approvals → no new orders) ...
    assert!(matches!(balance(&r), Err(RecordError::Halted)));
    assert_eq!(
        RecordError::Halted.refusal(),
        RefusalReason::LedgerUnavailable
    );
    assert!(matches!(
        block_on(r.order_decision(&order("pb-1"), None, 1, approved())),
        Err(RecordError::Halted)
    ));
    // ... but what already happened is still recorded.
    kms(&r).unwrap();
    assert_eq!(ledger.seqs(), vec![2, 3]);
}

#[test]
fn formats_14_bad_receipt_also_halts() {
    let (r, ledger) = recorder();
    ledger.refuse_seq(1, LedgerError::BadReceipt);
    assert!(kms(&r).is_err());
    assert!(r.health().halted);
    assert_eq!(r.pending_len(), 0);
}

#[test]
fn formats_14_unreachable_ledger_never_halts() {
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    for _ in 0..5 {
        assert!(kms(&r).is_err());
        assert!(block_on(r.flush_pending()).is_err());
    }
    let health = r.health();
    assert!(!health.halted && health.accepting_new_actions);
    assert_eq!(health.pending, 5);
}

// ---------- order ----------

#[test]
fn formats_14_5_flush_failing_midway_keeps_the_rest_in_order() {
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    for _ in 0..4 {
        assert!(kms(&r).is_err());
    }
    ledger.set_failing(false);
    ledger.refuse_seq(3, LedgerError::Unreachable);
    assert_eq!(block_on(r.flush_pending()), Err(LedgerError::Unreachable));
    assert_eq!(r.pending_len(), 2);
    ledger.clear_refusals();
    assert_eq!(block_on(r.flush_pending()).unwrap(), 2);
    assert_eq!(ledger.seqs(), vec![1, 2, 3, 4]);
}

/// A ledger whose writes block (synchronously) while `gate` is closed.
struct GateLedger {
    inner: MemoryLedger,
    open: AtomicBool,
    entered: AtomicBool,
}

impl LedgerWriter for GateLedger {
    async fn write(&self, record: &BoxRecord, record_hash: &Hash32) -> Result<(), LedgerError> {
        self.entered.store(true, Ordering::SeqCst);
        while !self.open.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        self.inner.write(record, record_hash).await
    }
}

#[test]
fn formats_14_only_one_flush_runs_at_a_time_so_the_queue_stays_oldest_first() {
    let ledger = Arc::new(GateLedger {
        inner: MemoryLedger::new(),
        open: AtomicBool::new(true),
        entered: AtomicBool::new(false),
    });
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        ledger.clone(),
        FixedClock::at(1),
    )
    .unwrap();
    ledger.inner.set_failing(true);
    assert!(kms(&r).is_err());
    assert!(kms(&r).is_err());
    ledger.inner.set_failing(false);
    ledger.open.store(false, Ordering::SeqCst);
    ledger.entered.store(false, Ordering::SeqCst);
    std::thread::scope(|s| {
        let first = s.spawn(|| block_on(r.flush_pending()));
        while !ledger.entered.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // A second flush while the first is inside a write: does nothing, never reorders.
        assert_eq!(block_on(r.flush_pending()), Ok(0));
        ledger.open.store(true, Ordering::SeqCst);
        assert_eq!(first.join().unwrap(), Ok(2));
    });
    assert_eq!(ledger.inner.seqs(), vec![1, 2]);
}

// ---------- concurrency ----------

#[test]
fn formats_14_concurrent_commits_get_unique_gap_free_seqs() {
    let (r, ledger) = recorder();
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                for _ in 0..25 {
                    balance(&r).unwrap();
                }
            });
        }
    });
    let mut seqs = ledger.seqs();
    seqs.sort();
    assert_eq!(seqs, (1..=200).collect::<Vec<u64>>());
}

#[test]
fn formats_14_concurrent_commits_with_flapping_ledger_lose_nothing() {
    let (r, ledger) = recorder();
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            let mut down = false;
            while !stop.load(Ordering::SeqCst) {
                down = !down;
                ledger.set_failing(down);
                std::thread::sleep(std::time::Duration::from_micros(200));
            }
        });
        let workers: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    for _ in 0..25 {
                        let _ = balance(&r);
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap();
        }
        stop.store(true, Ordering::SeqCst);
    });
    ledger.set_failing(false);
    block_on(r.flush_pending()).unwrap();
    assert_eq!(r.pending_len(), 0);
    let recs: Vec<BoxRecord> = ledger.records().into_iter().map(|(r, _)| r).collect();
    let mut seqs: Vec<u64> = recs.iter().map(|r| r.seq).collect();
    seqs.sort();
    seqs.dedup();
    assert_eq!(seqs, (1..=200).collect::<Vec<u64>>());
    assert!(check_sequences(&recs).is_empty());
}

// ---------- backoff ----------

#[test]
fn formats_14_commit_skips_the_inline_flush_shortly_after_the_ledger_was_unreachable() {
    let ledger = Arc::new(MemoryLedger::new());
    let clock = FixedClock::at(1_000_000);
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        ledger.clone(),
        clock,
    )
    .unwrap();
    ledger.set_failing(true);
    assert!(kms(&r).is_err()); // seq 1 queued
    ledger.set_failing(false);
    kms(&r).unwrap(); // within the backoff: seq 1 not retried inline
    assert_eq!(ledger.seqs(), vec![2]);
    assert_eq!(r.pending_len(), 1);
}

#[test]
fn formats_14_commit_flushes_older_records_first_after_the_backoff() {
    // The recorder owns its clock, so share one through a small wrapper to advance it.
    let clock = Arc::new(FixedClock::at(1_000_000));
    struct Shared(Arc<FixedClock>);
    impl Clock for Shared {
        fn now(&self) -> pb_formats::time::TrustedNow {
            self.0.now()
        }
    }
    let ledger = Arc::new(MemoryLedger::new());
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        ledger.clone(),
        Shared(clock.clone()),
    )
    .unwrap();
    ledger.set_failing(true);
    assert!(block_on(r.kms_call(
        KmsOp::Sign,
        Some(h("key")),
        REQ,
        "00112233445566778899aabbccddeeff",
        None,
        None,
        None
    ))
    .is_err());
    ledger.set_failing(false);
    clock.advance(FLUSH_BACKOFF_MS);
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
    assert_eq!(ledger.seqs(), vec![1, 2], "older record written first");
    assert_eq!(r.pending_len(), 0);
}

// ---------- backlog ----------

#[test]
fn formats_14_backlog_cap_counts_every_pending_record_but_never_refuses_must_keep() {
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    for _ in 0..MAX_PENDING_OPTIONAL {
        assert!(matches!(kms(&r), Err(RecordError::Ledger { .. })));
    }
    assert_eq!(r.pending_len(), MAX_PENDING_OPTIONAL);
    assert!(!r.health().accepting_new_actions);
    // Optional: refused, nothing signed (the next seq is unchanged).
    assert!(matches!(balance(&r), Err(RecordError::Backlog)));
    assert!(matches!(
        block_on(r.order_decision(&order("pb-1"), None, 1, approved())),
        Err(RecordError::Backlog)
    ));
    // A refusal before approval is optional too (bounded during an outage).
    let pre = Decision::Refused {
        refusal: RefusalReason::DailyTurnoverExceeded,
    };
    assert!(matches!(
        block_on(r.order_decision(&order("pb-2"), None, 1, pre)),
        Err(RecordError::Backlog)
    ));
    assert_eq!(r.pending_len(), MAX_PENDING_OPTIONAL);
    // Must-keep: still created.
    let rej = Decision::Refused {
        refusal: RefusalReason::ExchangeRejected { code: "1".into() },
    };
    assert!(matches!(
        block_on(r.order_decision(&order("pb-3"), None, 1, rej)),
        Err(RecordError::Ledger { .. })
    ));
    assert!(matches!(
        block_on(r.order_refused_after_approval(
            &order("pb-4"),
            None,
            1,
            RefusalReason::LedgerUnavailable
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
        "refused optional records used no seq"
    );
}

#[test]
fn formats_14_1_approved_one_below_the_cap_is_queued_with_its_compensation() {
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    for _ in 0..MAX_PENDING_OPTIONAL - 1 {
        assert!(kms(&r).is_err());
    }
    assert!(matches!(
        block_on(r.order_decision(&order("pb-1"), None, 1, approved())),
        Err(RecordError::Ledger { .. })
    ));
    assert_eq!(r.pending_len(), MAX_PENDING_OPTIONAL + 1);
}

#[test]
fn formats_14_1_invalid_approved_queues_nothing() {
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    let bad = Decision::Approved {
        notional_usd: Decimal("-5".into()),
    };
    assert!(matches!(
        block_on(r.order_decision(&order("pb-1"), None, 1, bad)),
        Err(RecordError::Invalid(_))
    ));
    assert_eq!(r.pending_len(), 0);
}

/// Stores the record, then reports failure: an ambiguous write (e.g. a lost 200).
struct AmbiguousLedger(MemoryLedger, AtomicBool);

impl LedgerWriter for AmbiguousLedger {
    async fn write(&self, record: &BoxRecord, record_hash: &Hash32) -> Result<(), LedgerError> {
        self.0.write(record, record_hash).await?;
        if self.1.swap(false, Ordering::SeqCst) {
            return Err(LedgerError::Unreachable);
        }
        Ok(())
    }
}

#[test]
fn formats_14_1_ambiguous_approved_write_is_compensated() {
    let ledger = Arc::new(AmbiguousLedger(MemoryLedger::new(), AtomicBool::new(true)));
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        ledger.clone(),
        FixedClock::at(1),
    )
    .unwrap();
    assert!(block_on(r.order_decision(&order("pb-1"), None, 1, approved())).is_err());
    block_on(r.flush_pending()).unwrap();
    let recs: Vec<BoxRecord> = ledger.0.records().into_iter().map(|(r, _)| r).collect();
    let kinds: Vec<_> = recs
        .iter()
        .map(|r| match &r.body {
            RecordBody::OrderDecision {
                decision: Decision::Approved { .. },
                ..
            } => "approved",
            RecordBody::OrderDecision {
                decision: Decision::Refused { .. },
                ..
            } => "refused",
            _ => "other",
        })
        .collect();
    // The approved record landed (and is re-sent as an identical duplicate); the refusal nets it out.
    assert_eq!(kinds, vec!["approved", "approved", "refused"]);
    assert_eq!(recs[0], recs[1]);
    assert!(check_sequences(&recs).is_empty());
}

// ---------- readers ----------

#[test]
fn formats_14_7_reader_refuses_signed_approved_with_bad_notional() {
    let (r, ledger) = recorder();
    block_on(r.order_decision(&order("pb-1"), None, 1, approved())).unwrap();
    let key = RecordKey::from_seed(&SEED).unwrap();
    for bad in ["-1", "1e3", ""] {
        let mut rec = ledger.records()[0].0.clone();
        if let RecordBody::OrderDecision { decision, .. } = &mut rec.body {
            *decision = Decision::Approved {
                notional_usd: Decimal(bad.into()),
            };
        }
        rec.sig = pb_formats::B64u(String::new());
        rec.sig = pb_formats::B64u::encode(&sign_raw(&key, &rec.signing_bytes().unwrap()).unwrap());
        assert!(
            matches!(
                verify_record_signature(&rec, key.public_key()),
                Err(VerifyError::Invalid(_))
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn formats_14_check_sequences_keeps_boots_and_box_versions_apart() {
    let (a, la) = recorder();
    let (b, lb) = recorder();
    for _ in 0..3 {
        kms(&a).unwrap();
        kms(&b).unwrap();
    }
    let ra: Vec<BoxRecord> = la.records().into_iter().map(|(r, _)| r).collect();
    let rb: Vec<BoxRecord> = lb.records().into_iter().map(|(r, _)| r).collect();
    // Withhold seq 2 of boot A only.
    let mixed = [&ra[0], &rb[0], &rb[1], &ra[2], &rb[2]];
    assert_eq!(
        check_sequences(mixed),
        vec![SeqProblem::Gap {
            boot_id: a.boot_id().0.clone(),
            from: 2,
            to: 2
        }]
    );
    // Another box version reusing boot A's id is a separate sequence, not a repeat.
    let mut other_version = ra[0].clone();
    other_version.record_key_id = h("another record key");
    other_version.at += 1;
    assert!(check_sequences([&ra[0], &ra[1], &ra[2], &other_version]).is_empty());
}

// ---------- drain and cancellation (review F1) ----------

#[test]
fn formats_14_5_a_record_being_written_counts_as_not_drained() {
    let ledger = Arc::new(GateLedger {
        inner: MemoryLedger::new(),
        open: AtomicBool::new(true),
        entered: AtomicBool::new(false),
    });
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        ledger.clone(),
        FixedClock::at(1),
    )
    .unwrap();
    ledger.inner.set_failing(true);
    assert!(kms(&r).is_err());
    assert!(r.health().pending == 1 && !r.health().drained);
    ledger.open.store(false, Ordering::SeqCst);
    ledger.entered.store(false, Ordering::SeqCst);
    std::thread::scope(|s| {
        let flusher = s.spawn(|| block_on(r.flush_pending()));
        while !ledger.entered.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // The queue is empty, but the record is in flight: not drained.
        let h = r.health();
        assert_eq!((h.pending, h.in_flight, h.drained), (0, 1, false));
        assert_eq!(r.pending_len(), 1);
        // The write fails (still down): the record returns to the queue, never vanishes.
        ledger.open.store(true, Ordering::SeqCst);
        assert_eq!(flusher.join().unwrap(), Err(LedgerError::Unreachable));
    });
    let h = r.health();
    assert_eq!((h.pending, h.in_flight, h.drained), (1, 0, false));
    ledger.inner.set_failing(false);
    block_on(r.flush_pending()).unwrap();
    assert!(r.health().drained);
    assert_eq!(ledger.inner.seqs(), vec![1]);
}

/// A ledger whose writes never complete (a hung connection).
struct HungLedger;

impl LedgerWriter for HungLedger {
    async fn write(&self, _: &BoxRecord, _: &Hash32) -> Result<(), LedgerError> {
        std::future::pending::<()>().await;
        unreachable!()
    }
}

#[test]
fn formats_14_5_a_cancelled_write_requeues_its_record() {
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        HungLedger,
        FixedClock::at(1),
    )
    .unwrap();
    {
        let fut = r.kms_call(
            KmsOp::Sign,
            Some(h("key")),
            REQ,
            "00112233445566778899aabbccddeeff",
            None,
            None,
            None,
        );
        let mut fut = std::pin::pin!(fut);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(std::future::Future::poll(fut.as_mut(), &mut cx).is_pending());
        assert_eq!(r.health().in_flight, 1);
        // Dropped here, e.g. by the caller's timeout.
    }
    let h = r.health();
    assert_eq!((h.pending, h.in_flight, h.drained), (1, 0, false));
}

// ---------- compensation edge cases (delta QA C1, C2) ----------

#[test]
fn formats_14_7_cancelled_approved_write_queues_its_compensating_refusal() {
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        HungLedger,
        FixedClock::at(1),
    )
    .unwrap();
    {
        let o = order("pb-cancel");
        let fut = r.order_decision(&o, None, 1, approved());
        let mut fut = std::pin::pin!(fut);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(std::future::Future::poll(fut.as_mut(), &mut cx).is_pending());
        // Dropped mid-write, e.g. by a handler timeout.
    }
    // The approved record and its compensating refusal are both queued.
    let h = r.health();
    assert_eq!((h.pending, h.in_flight), (2, 0));
}

#[test]
fn formats_23_2_approved_refused_outright_gets_no_compensating_refusal() {
    for error in [
        LedgerError::Refused { status: 422 },
        LedgerError::StreamClosed,
    ] {
        let (r, ledger) = recorder();
        ledger.refuse_seq(1, error.clone());
        assert!(block_on(r.order_decision(&order("pb-1"), None, 1, approved())).is_err());
        // The approved record certainly did not land, so no refusal without an approval.
        assert_eq!(r.pending_len(), 0, "{error:?}");
        assert!(ledger.records().is_empty());
    }
}

#[test]
fn formats_14_7_approved_with_ambiguous_receipt_is_compensated() {
    let (r, ledger) = recorder();
    ledger.refuse_seq(1, LedgerError::BadReceipt);
    assert!(block_on(r.order_decision(&order("pb-1"), None, 1, approved())).is_err());
    // BadReceipt halts and drops the approved record, but it may have landed: compensate.
    assert_eq!(r.pending_len(), 1);
    block_on(r.flush_pending()).unwrap();
    assert!(matches!(
        &ledger.records()[0].0.body,
        RecordBody::OrderDecision {
            decision: Decision::Refused {
                refusal: RefusalReason::LedgerUnavailable
            },
            ..
        }
    ));
}

#[test]
fn formats_16_a_closed_box_stream_halts_the_recorder() {
    // The box's own stream (no tenant, no identity) is never shredded: losing a record there
    // (e.g. Startup or an unseal KMS call after a queued start) must stop the box.
    let (r, ledger) = recorder();
    ledger.refuse_seq(1, LedgerError::StreamClosed);
    assert!(kms(&r).is_err());
    let health = r.health();
    assert_eq!(health.dropped_stream_closed, 1);
    assert!(health.halted && !health.accepting_new_actions);
}
