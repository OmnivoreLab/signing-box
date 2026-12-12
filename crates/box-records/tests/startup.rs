//! Box start (FORMATS 16, 19.5, 30, 32.1): boot chaining from the ledger's latest-boot answer,
//! then the unseal KMS calls, before the box serves. Nothing the ledger returns stops a start; it
//! only decides `prev_verified`.

use box_records::testing::{block_on, test_pin, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::api::BoxBootLatest;
use pb_formats::record::{BoxRecord, KmsOp, PinnedRecordKey, RecordBody};
use pb_formats::{Hash32, FORMAT_VERSION};
use std::sync::Arc;

const SEED: [u8; 32] = [7u8; 32];
const PCR0: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const REQ_A: &str = "aaaaaaaa-2222-3333-4444-555555555555";
const REQ_B: &str = "bbbbbbbb-2222-3333-4444-555555555555";
const DOC: &[u8] = b"attestation document";

type R = Recorder<Arc<MemoryLedger>, FixedClock>;

fn recorder_with(seed: [u8; 32], pcr0: &str) -> (R, Arc<MemoryLedger>) {
    let ledger = Arc::new(MemoryLedger::new());
    let r = Recorder::with_clock(
        RecordKey::from_seed(&seed).unwrap(),
        pcr0.into(),
        ledger.clone(),
        FixedClock::at(1),
    )
    .unwrap();
    (r, ledger)
}

fn recorder() -> (R, Arc<MemoryLedger>) {
    recorder_with(SEED, PCR0)
}

/// The pin a verified attestation carries for this key and PCR0.
fn pin_for(seed: [u8; 32], pcr0: &str) -> PinnedRecordKey {
    let mut pin = test_pin(&RecordKey::from_seed(&seed).unwrap(), pcr0);
    pin.attestation_sha256 = Hash32::of(DOC);
    pin
}

/// box-main's attestation check, stubbed: returns the pin "found in the document", or refuses.
struct Pins(Option<PinnedRecordKey>);
impl PinVerifier for Pins {
    fn pin_from_attestation(&self, _: &B64u, _: &B64u) -> Option<PinnedRecordKey> {
        self.0.clone()
    }
}

/// The ledger's answer for a previous boot (key `seed`, PCR0 `pcr0`) whose records are contiguous
/// up to `n`, as FORMATS 39.1 defines it: `record` is that boot's own Startup record (seq 1).
fn latest_from(seed: [u8; 32], pcr0: &str, n: u64) -> BoxBootLatest {
    let (prev, ledger) = recorder_with(seed, pcr0);
    let pins = Pins(Some(pin_for(seed, pcr0)));
    block_on(prev.start(input(None, &unseal()), &pins)).unwrap();
    let startup = ledger.records()[0].0.clone();
    assert!(matches!(startup.body, RecordBody::Startup { .. }) && startup.seq == 1);
    BoxBootLatest {
        v: FORMAT_VERSION,
        boot_id: prev.boot_id().clone(),
        highest_contiguous_seq: n,
        record: startup,
        pinned: pin_for(seed, pcr0),
        attestation_document: B64u::encode(DOC),
    }
}

/// A reply that names the previous boot's LAST record (seq `n`, a KmsCall) instead of its Startup
/// record: not what FORMATS 39.1 returns.
fn latest_naming_last_record(n: u64) -> BoxBootLatest {
    let (prev, ledger) = recorder();
    for _ in 0..n {
        block_on(prev.kms_call(
            KmsOp::Decrypt,
            None,
            REQ_A,
            "00112233445566778899aabbccddeeff",
            None,
            None,
            None,
        ))
        .unwrap();
    }
    BoxBootLatest {
        v: FORMAT_VERSION,
        boot_id: prev.boot_id().clone(),
        highest_contiguous_seq: n,
        record: ledger.records().last().unwrap().0.clone(),
        pinned: pin_for(SEED, PCR0),
        attestation_document: B64u::encode(DOC),
    }
}

fn latest_after(n: u64) -> BoxBootLatest {
    latest_from(SEED, PCR0, n)
}

fn good_pins() -> Pins {
    Pins(Some(pin_for(SEED, PCR0)))
}

fn unseal() -> Vec<UnsealCall> {
    vec![
        UnsealCall {
            op: KmsOp::Decrypt,
            aws_request_id: REQ_A.into(),
            client_nonce: "00112233445566778899aabbccddeeff".into(),
        },
        UnsealCall {
            op: KmsOp::GenerateDataKey,
            aws_request_id: REQ_B.into(),
            client_nonce: "00112233445566778899aabbccddeeff".into(),
        },
    ]
}

fn input<'a>(latest: Option<&'a BoxBootLatest>, calls: &'a [UnsealCall]) -> StartInput<'a> {
    StartInput {
        activation_seq: 9,
        latest,
        unseal_kms_calls: calls,
    }
}

/// The Startup record's previous-boot fields.
fn startup_prev(rec: &BoxRecord) -> (Option<B64u>, Option<u64>, bool) {
    match &rec.body {
        RecordBody::Startup {
            prev_boot_id,
            prev_last_seq,
            prev_verified,
            ..
        } => (prev_boot_id.clone(), *prev_last_seq, *prev_verified),
        other => panic!("not a Startup: {other:?}"),
    }
}

/// Start with this ledger answer and pin verifier; the start must succeed (FORMATS 30.2, 32.1).
fn start_with(
    latest: &BoxBootLatest,
    pins: &impl PinVerifier,
) -> (StartReport, (Option<B64u>, Option<u64>, bool)) {
    let (r, ledger) = recorder();
    let report = block_on(r.start(input(Some(latest), &unseal()), pins)).unwrap();
    let recs = ledger.records();
    assert_eq!(recs.len(), 3, "Startup and both unseal calls are written");
    (report, startup_prev(&recs[0].0))
}

// ---------- positives ----------

#[test]
fn formats_16_first_boot_writes_startup_then_unseal_kms_calls() {
    let (r, ledger) = recorder();
    let calls = unseal();
    let report = block_on(r.start(input(None, &calls), &good_pins())).unwrap();
    assert_eq!(
        (report.prev_boot.clone(), report.prev_verified),
        (None, false)
    );
    assert_eq!(report.boot_id, *r.boot_id());
    let recs: Vec<_> = ledger.records().into_iter().map(|(x, _)| x).collect();
    assert_eq!(
        recs.iter().map(|x| x.seq).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert!(matches!(
        &recs[0].body,
        RecordBody::Startup { activation_seq: 9, prev_boot_id: None, prev_last_seq: None, prev_verified: false, pcr0 } if pcr0 == PCR0
    ));
    assert_eq!(report.startup_record_hash, recs[0].hash().unwrap());
    assert!(
        matches!(&recs[1].body, RecordBody::KmsCall { op: KmsOp::Decrypt, aws_request_id, key_ref: None, .. } if aws_request_id == REQ_A)
    );
    assert!(
        matches!(&recs[2].body, RecordBody::KmsCall { op: KmsOp::GenerateDataKey, aws_request_id, .. } if aws_request_id == REQ_B)
    );
    assert!(r.health().drained);
}

#[test]
fn formats_30_verified_previous_boot_is_chained_as_verified() {
    let latest = latest_after(5);
    let (report, prev) = start_with(&latest, &good_pins());
    assert_eq!(prev, (Some(latest.boot_id.clone()), Some(5), true));
    assert_eq!(
        (report.prev_boot, report.prev_verified),
        (Some((latest.boot_id, 5)), true)
    );
}

#[test]
fn formats_30_previous_boot_of_another_box_version_verifies_under_its_own_key() {
    let other_pcr0 = "c".repeat(96);
    let latest = latest_from([3u8; 32], &other_pcr0, 2);
    let (_, prev) = start_with(&latest, &Pins(Some(pin_for([3u8; 32], &other_pcr0))));
    assert_eq!(prev, (Some(latest.boot_id), Some(2), true));
}

// ---------- nothing the ledger returns stops a start (FORMATS 30.2, 32.1) ----------

/// The answer is recorded as reported, unverified.
fn starts_unverified(latest: &BoxBootLatest, pins: &impl PinVerifier) {
    let (report, prev) = start_with(latest, pins);
    assert_eq!(
        prev,
        (
            Some(latest.boot_id.clone()),
            Some(latest.highest_contiguous_seq),
            false
        )
    );
    assert!(!report.prev_verified);
    assert_eq!(
        report.prev_boot,
        Some((latest.boot_id.clone(), latest.highest_contiguous_seq))
    );
}

#[test]
fn formats_30_2_refused_attestation_starts_unverified() {
    starts_unverified(&latest_after(2), &Pins(None));
}

#[test]
fn formats_19_5_ledger_pin_not_backed_by_the_attestation_starts_unverified() {
    let l = latest_after(2);
    starts_unverified(&l, &Pins(Some(pin_for([4u8; 32], PCR0))));
    starts_unverified(&l, &Pins(Some(pin_for(SEED, &"d".repeat(96)))));
    let mut l = latest_after(2);
    l.pinned.attestation_sha256 = Hash32::of(b"another document");
    starts_unverified(&l, &good_pins());
    let mut l = latest_after(2);
    l.attestation_document = B64u("!!".into());
    starts_unverified(&l, &good_pins());
}

#[test]
fn formats_19_5_ledger_pin_pcr0_not_from_the_attestation_starts_unverified() {
    let mut l = latest_after(2);
    l.pinned.pcr0 = "d".repeat(96);
    starts_unverified(&l, &good_pins());
}

#[test]
fn formats_19_5_ledger_pin_key_id_not_from_the_attestation_starts_unverified() {
    let mut l = latest_after(2);
    l.pinned.record_key_id = Hash32::of(b"not the key");
    starts_unverified(&l, &good_pins());
}

#[test]
fn formats_19_5_ledger_pin_public_key_not_from_the_attestation_starts_unverified() {
    let mut l = latest_after(2);
    l.pinned.record_public_key = pin_for([4u8; 32], PCR0).record_public_key;
    starts_unverified(&l, &good_pins());
}
#[test]
fn formats_30_2_tampered_record_starts_unverified() {
    let mut l = latest_after(2);
    l.record.at += 1;
    starts_unverified(&l, &good_pins());
}

#[test]
fn formats_26_1_previous_boot_of_our_version_with_another_key_starts_unverified() {
    let l = latest_from([5u8; 32], PCR0, 2);
    starts_unverified(&l, &Pins(Some(pin_for([5u8; 32], PCR0))));
}

#[test]
fn formats_32_1_contradicting_unsigned_claims_start_unverified_as_reported() {
    // A contiguous seq below the Startup record's seq (1): only 0.
    let l = latest_after(0);
    starts_unverified(&l, &good_pins());
    // Another boot than the signed record's.
    let mut l = latest_after(4711);
    l.boot_id = B64u::encode(&[0x22u8; 16]);
    starts_unverified(&l, &good_pins());
    // A tampered Startup record is refused whatever the seq.
    let mut l = latest_after(4711);
    l.record.at += 1;
    starts_unverified(&l, &good_pins());
}

#[test]
fn formats_32_1_a_contiguous_seq_above_the_startup_records_seq_verifies() {
    // FORMATS 32.1 (corrected), 39.1: the record is the Startup record (seq 1); a boot that went
    // on to write 4711 records is no contradiction, on every ordinary restart.
    for n in [1, 3, 4711, validate::MAX_SAFE_INTEGER] {
        let l = latest_after(n);
        let (report, prev) = start_with(&l, &good_pins());
        assert_eq!(prev, (Some(l.boot_id.clone()), Some(n), true), "{n}");
        assert_eq!(
            (report.prev_boot, report.prev_verified),
            (Some((l.boot_id, n)), true)
        );
    }
}

#[test]
fn formats_39_1_a_reply_naming_a_record_other_than_the_startup_starts_unverified() {
    // A verified record of the right boot, but not its Startup record: whatever the seq, the
    // ledger did not answer what FORMATS 39.1 defines.
    for (n, contiguous) in [(3, 3), (3, 7), (1, 4711)] {
        let mut l = latest_naming_last_record(n);
        l.highest_contiguous_seq = contiguous;
        starts_unverified(&l, &good_pins());
    }
    // A Startup record signed at any seq other than 1 is not a boot's Startup record either.
    let (prev, ledger) = recorder();
    block_on(prev.kms_call(
        KmsOp::Decrypt,
        None,
        REQ_A,
        "00112233445566778899aabbccddeeff",
        None,
        None,
        None,
    ))
    .unwrap();
    block_on(prev.startup(9, None, false)).unwrap();
    let late = ledger.records().last().unwrap().0.clone();
    assert!(matches!(late.body, RecordBody::Startup { .. }) && late.seq == 2);
    let l = BoxBootLatest {
        v: FORMAT_VERSION,
        boot_id: prev.boot_id().clone(),
        highest_contiguous_seq: 2,
        record: late,
        pinned: pin_for(SEED, PCR0),
        attestation_document: B64u::encode(DOC),
    };
    starts_unverified(&l, &good_pins());
}

#[test]
fn formats_32_1_seq_zero_and_unknown_version_start_unverified() {
    let mut l = latest_after(3);
    l.highest_contiguous_seq = 0;
    starts_unverified(&l, &good_pins());
    let mut l = latest_after(1);
    l.v = 2;
    starts_unverified(&l, &good_pins());
}

#[test]
fn formats_32_1_unrepresentable_boot_id_starts_with_no_previous_boot() {
    let mut l = latest_after(2);
    l.boot_id = B64u("not base64!".into());
    let (report, prev) = start_with(&l, &good_pins());
    assert_eq!(prev, (None, None, false));
    assert_eq!((report.prev_boot, report.prev_verified), (None, false));
}

#[test]
fn formats_30_latest_naming_our_own_boot_is_not_verified() {
    let l = latest_after(2);
    let key = RecordKey::from_seed(&SEED).unwrap();
    let this = ThisBox {
        boot_id: &l.boot_id,
        pcr0: PCR0,
        record_key_id: key.record_key_id(),
    };
    let (prev, verified) = prev_boot_from_latest(Some(&l), &good_pins(), this);
    assert_eq!(prev, Some((l.boot_id.clone(), 2)));
    assert!(!verified);
}

// ---------- failure and misuse ----------

#[test]
fn formats_16_start_is_only_the_first_call() {
    let (r, _) = recorder();
    block_on(r.start(input(None, &[]), &good_pins())).unwrap();
    assert!(matches!(
        block_on(r.start(input(None, &[]), &good_pins())),
        Err(StartError::AlreadyStarted)
    ));
    let (r, _) = recorder();
    block_on(r.balance(
        Hash32::of(b"k"),
        "USDT",
        pb_formats::Decimal("1".into()),
        None,
    ))
    .unwrap();
    assert!(matches!(
        block_on(r.start(input(None, &[]), &good_pins())),
        Err(StartError::AlreadyStarted)
    ));
}

#[test]
fn formats_16_concurrent_starts_succeed_once() {
    let (r, ledger) = recorder();
    let barrier = std::sync::Barrier::new(4);
    let results: Vec<bool> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..4)
            .map(|_| {
                s.spawn(|| {
                    barrier.wait();
                    block_on(r.start(input(None, &[]), &good_pins())).is_ok()
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(results.iter().filter(|ok| **ok).count(), 1);
    assert_eq!(ledger.seqs(), vec![1]);
}

#[test]
fn formats_16_transient_failure_queues_every_start_record_in_order() {
    let (r, ledger) = recorder();
    ledger.refuse_seq(1, LedgerError::Unreachable);
    let calls = unseal();
    let e = block_on(r.start(input(None, &calls), &good_pins())).unwrap_err();
    assert!(matches!(e, StartError::Queued));
    assert!(!r.health().halted);
    // The flush stopped at Startup: nothing after it went ahead of it.
    assert!(ledger.records().is_empty());
    assert_eq!(r.health().pending, 3);
    ledger.clear_refusals();
    block_on(r.flush_pending()).unwrap();
    assert!(r.health().drained);
    assert_eq!(
        ledger.seqs(),
        vec![1, 2, 3],
        "Startup reaches the ledger first"
    );
}

#[test]
fn formats_16_unseal_write_queued_midway_keeps_the_order() {
    let (r, ledger) = recorder();
    ledger.refuse_seq(2, LedgerError::Unreachable);
    let calls = unseal();
    assert!(matches!(
        block_on(r.start(input(None, &calls), &good_pins())),
        Err(StartError::Queued)
    ));
    assert_eq!(ledger.seqs(), vec![1]);
    ledger.clear_refusals();
    block_on(r.flush_pending()).unwrap();
    assert_eq!(ledger.seqs(), vec![1, 2, 3]);
}

#[test]
fn formats_16_ledger_down_at_start_queues_every_start_record() {
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    let calls = unseal();
    assert!(matches!(
        block_on(r.start(input(None, &calls), &good_pins())),
        Err(StartError::Queued)
    ));
    assert_eq!(r.health().pending, 3);
    ledger.set_failing(false);
    block_on(r.flush_pending()).unwrap();
    assert!(r.health().drained);
    assert_eq!(ledger.seqs(), vec![1, 2, 3]);
}

#[test]
fn formats_16_final_refusal_of_startup_fails_the_start_and_halts() {
    let (r, ledger) = recorder();
    ledger.refuse_seq(1, LedgerError::Refused { status: 422 });
    let calls = unseal();
    let e = block_on(r.start(input(None, &calls), &good_pins())).unwrap_err();
    assert!(matches!(e, StartError::Failed(_)));
    assert!(r.health().halted, "never serve; restart the box");
    assert!(!ledger.seqs().contains(&1));
}

#[test]
fn formats_16_final_refusal_of_an_unseal_record_fails_the_start_and_halts() {
    let (r, ledger) = recorder();
    ledger.refuse_seq(2, LedgerError::Refused { status: 422 });
    let calls = unseal();
    assert!(matches!(
        block_on(r.start(input(None, &calls), &good_pins())),
        Err(StartError::Failed(_))
    ));
    assert!(r.health().halted);
}

#[test]
fn formats_16_a_closed_stream_fails_the_start() {
    let (r, ledger) = recorder();
    ledger.refuse_seq(3, LedgerError::StreamClosed);
    let calls = unseal();
    assert!(matches!(
        block_on(r.start(input(None, &calls), &good_pins())),
        Err(StartError::Failed(_))
    ));
    assert!(r.health().halted);
}

#[test]
fn formats_16_queued_then_refused_later_is_visible_as_halted() {
    // Startup unreachable, the next record refused outright: start says Queued; the later flush
    // halts the recorder, and box-main must not serve (StartError::Queued doc).
    let (r, ledger) = recorder();
    ledger.refuse_seq(1, LedgerError::Unreachable);
    ledger.refuse_seq(2, LedgerError::Refused { status: 422 });
    let calls = unseal();
    assert!(matches!(
        block_on(r.start(input(None, &calls), &good_pins())),
        Err(StartError::Queued)
    ));
    ledger.clear_refusals();
    ledger.refuse_seq(2, LedgerError::Refused { status: 422 });
    let _ = block_on(r.flush_pending());
    assert!(r.health().halted);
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
fn formats_16_a_cancelled_start_loses_no_start_record() {
    // Security review: box-main may time `start` out while a ledger write hangs.
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        HungLedger,
        FixedClock::at(1),
    )
    .unwrap();
    {
        let calls = unseal();
        let pins = good_pins();
        let fut = r.start(input(None, &calls), &pins);
        let mut fut = std::pin::pin!(fut);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(std::future::Future::poll(fut.as_mut(), &mut cx).is_pending());
        // Dropped here.
    }
    // All three start records are signed and queued; none is lost.
    let h = r.health();
    assert_eq!(h.pending + h.in_flight, 3);
    assert_eq!(r.pending_len(), 3);
    assert!(matches!(
        block_on(r.start(input(None, &[]), &good_pins())),
        Err(StartError::AlreadyStarted)
    ));
}

/// Compile-time: `start`'s future is Send for any writer, clock and pin verifier (box-main runs
/// it on tokio multi-thread).
#[allow(dead_code)]
fn formats_16_start_future_is_send<W: LedgerWriter, C: Clock, P: PinVerifier>(
    r: &Recorder<W, C>,
    i: StartInput<'_>,
    p: &P,
) {
    fn send<T: Send>(_: &T) {}
    send(&r.start(i, p));
}

#[test]
fn formats_14_2_malformed_unseal_request_id_fails_before_anything_is_written() {
    let (r, ledger) = recorder();
    let calls = vec![
        UnsealCall {
            op: KmsOp::Decrypt,
            aws_request_id: REQ_A.into(),
            client_nonce: "00112233445566778899aabbccddeeff".into(),
        },
        UnsealCall {
            op: KmsOp::Decrypt,
            aws_request_id: "not-a-uuid".into(),
            client_nonce: "00112233445566778899aabbccddeeff".into(),
        },
    ];
    assert!(matches!(
        block_on(r.start(input(None, &calls), &good_pins())),
        Err(StartError::BadUnsealCall)
    ));
    assert!(ledger.records().is_empty());
    // Nothing was claimed: a corrected start still works.
    block_on(r.start(input(None, &unseal()), &good_pins())).unwrap();
    assert_eq!(ledger.seqs(), vec![1, 2, 3]);
}

// ---------- tokio (box-main's runtime) ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn formats_16_start_runs_as_a_spawned_tokio_task() {
    let (r, ledger) = recorder();
    let r = Arc::new(r);
    let latest = latest_after(4);
    let latest_boot = latest.boot_id.clone();
    let task = {
        let r = r.clone();
        tokio::spawn(async move {
            let calls = unseal();
            r.start(input(Some(&latest), &calls), &good_pins())
                .await
                .map(|rep| (rep.prev_boot, rep.prev_verified))
        })
    };
    let (prev, verified) = task.await.unwrap().unwrap();
    assert_eq!((prev, verified), (Some((latest_boot, 4)), true));
    assert_eq!(ledger.seqs(), vec![1, 2, 3]);
}

#[test]
fn formats_14_2_an_unseal_call_with_a_signing_op_is_retryable_not_fatal() {
    // Sign / GenerateMac need a client key: never an unseal call. Refused before anything is
    // signed, as BadUnsealCall, without halting.
    let (r, ledger) = recorder();
    for op in [KmsOp::Sign, KmsOp::GenerateMac] {
        let calls = vec![UnsealCall {
            op,
            aws_request_id: REQ_A.into(),
            client_nonce: "00112233445566778899aabbccddeeff".into(),
        }];
        assert!(matches!(
            block_on(r.start(input(None, &calls), &good_pins())),
            Err(StartError::BadUnsealCall)
        ));
    }
    assert!(ledger.records().is_empty() && !r.health().halted);
    block_on(r.start(input(None, &unseal()), &good_pins())).unwrap();
}

#[test]
fn formats_16_queued_start_then_a_closed_box_stream_halts() {
    // qa-lead: after Queued, box-main flushes; if a start record's stream turns out closed, the
    // recorder halts, so "never serve if halted" covers it.
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    let calls = unseal();
    assert!(matches!(
        block_on(r.start(input(None, &calls), &good_pins())),
        Err(StartError::Queued)
    ));
    ledger.set_failing(false);
    ledger.refuse_seq(2, LedgerError::StreamClosed);
    let _ = block_on(r.flush_pending());
    assert!(r.health().halted);
}

/// Like box-main's verifier: the attestation signs only SHA-256 of the record key, so the
/// candidate key the ledger supplies is accepted only if its hash is the attested one.
struct HashCheckingPins {
    attested: PinnedRecordKey,
}

impl PinVerifier for HashCheckingPins {
    fn pin_from_attestation(&self, _: &B64u, candidate: &B64u) -> Option<PinnedRecordKey> {
        let key = candidate.decode().ok()?;
        (Hash32::of(&key) == self.attested.record_key_id).then(|| PinnedRecordKey {
            record_public_key: candidate.clone(),
            ..self.attested.clone()
        })
    }
}

#[test]
fn formats_19_5_the_ledgers_candidate_key_counts_only_if_the_attestation_signs_its_hash() {
    let attested = pin_for(SEED, PCR0);
    let pins = HashCheckingPins {
        attested: attested.clone(),
    };
    // The ledger's own key: its hash is the attested one → verified.
    let (_, prev) = start_with(&latest_after(2), &pins);
    assert!(prev.2);
    // The ledger swaps in another public key but keeps the attested key id: refused.
    let mut l = latest_after(2);
    l.pinned.record_public_key = pin_for([4u8; 32], PCR0).record_public_key;
    starts_unverified(&l, &pins);
}

#[test]
fn formats_62_1_a_ledger_reporting_an_unrepresentable_seq_still_starts() {
    // FORMATS 1 (v0.27), 32.1, 62.1: a seq beyond 2^53 - 1 cannot be canonicalised. Through the
    // real Recorder::start, the box starts with no previous boot, unverified.
    for seq in [validate::MAX_SAFE_INTEGER + 1, u64::MAX] {
        let mut l = latest_after(2);
        l.highest_contiguous_seq = seq;
        let (report, prev) = start_with(&l, &good_pins());
        assert_eq!(prev, (None, None, false), "{seq}");
        assert!(!report.prev_verified);
        assert_eq!(report.prev_boot, None);
    }
}
