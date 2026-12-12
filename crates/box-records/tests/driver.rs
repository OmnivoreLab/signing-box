//! The flush driver (FORMATS 14.5, 23.2): queued records are written oldest first, retried with a
//! bounded backoff while the ledger is down, and a stop waits for the queue to drain (within a
//! budget) and says whether it did.

use box_records::testing::{block_on, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::record::{BoxRecord, KmsOp};
use pb_formats::Hash32;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};
use std::time::Duration;

const PCR0: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const REQ: &str = "aaaaaaaa-2222-3333-4444-555555555555";
const NONCE: &str = "00112233445566778899aabbccddeeff";

type R = Recorder<Arc<MemoryLedger>, FixedClock>;

fn recorder() -> (Arc<R>, Arc<MemoryLedger>) {
    let ledger = Arc::new(MemoryLedger::new());
    let r = Recorder::with_clock(
        RecordKey::from_seed(&[7u8; 32]).unwrap(),
        PCR0.into(),
        ledger.clone(),
        FixedClock::at(1),
    )
    .unwrap();
    (Arc::new(r), ledger)
}

/// Queue `n` must-keep records while the ledger is down (a KMS call happened; its record waits).
fn queue(r: &R, ledger: &MemoryLedger, n: usize) {
    ledger.set_failing(true);
    for _ in 0..n {
        let e = block_on(r.kms_call(KmsOp::Decrypt, None, REQ, NONCE, None, None, None));
        assert!(e.is_err(), "the ledger is down");
    }
    assert_eq!(r.pending_len(), n);
}

/// A timer whose time passes only by its own waits: each wait returns at once, is recorded when it
/// runs (a wait that loses a race and is never polled is not), and `each` runs on it (the test's
/// way to change the world between attempts). `now_ms` is the sum of the waits so far.
struct Recorded<F> {
    waits: Mutex<Vec<u64>>,
    each: F,
}

impl<F: Fn(usize) + Send + Sync> Timer for Recorded<F> {
    async fn sleep(&self, ms: u64) {
        let n = {
            let mut w = self.waits.lock().unwrap();
            w.push(ms);
            w.len()
        };
        (self.each)(n);
    }
    fn now_ms(&self) -> u64 {
        self.waits.lock().unwrap().iter().sum()
    }
}

fn recorded<F: Fn(usize) + Send + Sync>(each: F) -> Recorded<F> {
    Recorded {
        waits: Mutex::new(Vec::new()),
        each,
    }
}

const POLICY: FlushPolicy = FlushPolicy {
    idle_ms: 10,
    backoff_initial_ms: 100,
    backoff_max_ms: 1_000,
    drain_budget_ms: 5_000,
};

#[test]
fn formats_14_5_queued_records_are_written_oldest_first_once_the_ledger_is_back() {
    let (r, ledger) = recorder();
    queue(&r, &ledger, 3);
    let stop = StopSignal::new();
    // The ledger comes back after the second wait; stop once a wait sees the queue empty.
    let s = recorded(|n| {
        if n == 2 {
            ledger.set_failing(false);
        }
        if n > 2 {
            stop.stop();
        }
    });
    let exit = block_on(run_flush_driver(&*r, &s, POLICY, &stop));
    assert_eq!(
        exit,
        DriverExit {
            drained: true,
            halted: false,
            pending: 0
        }
    );
    assert_eq!(ledger.seqs(), vec![1, 2, 3]);
}

#[test]
fn formats_14_5_backoff_doubles_up_to_the_cap_and_resets_after_success() {
    let (r, ledger) = recorder();
    queue(&r, &ledger, 1);
    let stop = StopSignal::new();
    let s = recorded(|n| match n {
        7 => ledger.set_failing(false),
        9 => stop.stop(),
        _ => {}
    });
    block_on(run_flush_driver(&*r, &s, POLICY, &stop));
    let waits = s.waits.lock().unwrap().clone();
    // Six failed attempts: 100, 200, 400, 800, then capped at 1000. The 7th attempt succeeds; the
    // queue is then empty and the driver idles.
    assert_eq!(&waits[..7], &[100, 200, 400, 800, 1000, 1000, 1000]);
    assert!(waits[7..].iter().all(|w| *w == POLICY.idle_ms), "{waits:?}");
    assert_eq!(ledger.seqs(), vec![1]);
}

#[test]
fn formats_14_5_a_stop_with_nothing_queued_returns_drained_at_once() {
    let (r, _) = recorder();
    let stop = StopSignal::new();
    stop.stop();
    let s = recorded(|_| {});
    let exit = block_on(run_flush_driver(&*r, &s, POLICY, &stop));
    assert!(exit.drained && !exit.halted && exit.pending == 0);
    assert!(s.waits.lock().unwrap().is_empty(), "no wait needed");
}

#[test]
fn formats_14_5_a_stop_while_the_ledger_is_down_ends_after_the_budget_not_drained() {
    let (r, ledger) = recorder();
    queue(&r, &ledger, 2);
    let stop = StopSignal::new();
    stop.stop();
    let s = recorded(|_| {});
    let exit = block_on(run_flush_driver(&*r, &s, POLICY, &stop));
    assert_eq!(
        exit,
        DriverExit {
            drained: false,
            halted: false,
            pending: 2
        }
    );
    // It kept trying for exactly the budget, never longer.
    let waits = s.waits.lock().unwrap().clone();
    assert_eq!(
        waits.iter().sum::<u64>(),
        POLICY.drain_budget_ms,
        "{waits:?}"
    );
    assert!(ledger.seqs().is_empty());
}

#[test]
fn formats_14_5_a_refused_record_halts_the_recorder_but_the_rest_still_flush() {
    let (r, ledger) = recorder();
    queue(&r, &ledger, 3);
    ledger.refuse_seq(2, LedgerError::Refused { status: 400 });
    ledger.set_failing(false);
    let stop = StopSignal::new();
    stop.stop();
    let s = recorded(|_| {});
    let exit = block_on(run_flush_driver(&*r, &s, POLICY, &stop));
    assert_eq!(
        exit,
        DriverExit {
            drained: true,
            halted: true,
            pending: 0
        }
    );
    assert_eq!(ledger.seqs(), vec![1, 3]);
}

#[test]
fn formats_14_5_an_invalid_policy_falls_back_to_the_default_never_a_busy_loop() {
    let (r, ledger) = recorder();
    queue(&r, &ledger, 1);
    let stop = StopSignal::new();
    let s = recorded(|n| {
        if n == 3 {
            stop.stop();
        }
    });
    let zero = FlushPolicy {
        idle_ms: 0,
        backoff_initial_ms: 0,
        backoff_max_ms: 0,
        drain_budget_ms: 0,
    };
    assert!(!zero.is_valid());
    assert!(FlushPolicy::default().is_valid());
    block_on(run_flush_driver(&*r, &s, zero, &stop));
    let waits = s.waits.lock().unwrap().clone();
    assert!(waits.iter().all(|w| *w >= 1), "{waits:?}");
    assert_eq!(waits[0], FlushPolicy::default().backoff_initial_ms);
}

// ---------- under tokio, as box-main runs it ----------

/// tokio's clock (paused time in most tests: it moves only when every task waits), in ms since
/// this timer was made: each timer has its own base, so runtimes never share one.
struct TokioSleep(tokio::time::Instant);
impl TokioSleep {
    fn new() -> Self {
        TokioSleep(tokio::time::Instant::now())
    }
}
impl Timer for TokioSleep {
    fn sleep(&self, ms: u64) -> impl Future<Output = ()> + Send {
        tokio::time::sleep(Duration::from_millis(ms))
    }
    fn now_ms(&self) -> u64 {
        self.0.elapsed().as_millis() as u64
    }
}

#[tokio::test(start_paused = true)]
async fn formats_14_5_under_tokio_a_spawned_driver_drains_after_an_outage_and_stops() {
    let (r, ledger) = recorder();
    queue(&r, &ledger, 4);
    let stop = StopSignal::new();
    let driver = {
        let (r, stop) = (r.clone(), stop.clone());
        tokio::spawn(async move {
            run_flush_driver(&*r, &TokioSleep::new(), FlushPolicy::default(), &stop).await
        })
    };
    // Ten seconds of outage (virtual time): nothing lands, nothing is lost.
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(ledger.seqs().is_empty());
    assert_eq!(r.pending_len(), 4);
    // The ledger is back: within one backoff cap everything is written, in order.
    ledger.set_failing(false);
    tokio::time::sleep(Duration::from_millis(
        FlushPolicy::default().backoff_max_ms + 1,
    ))
    .await;
    assert_eq!(ledger.seqs(), vec![1, 2, 3, 4]);
    // A record queued later (another outage) is picked up by the idle loop.
    queue(&r, &ledger, 1);
    ledger.set_failing(false);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(ledger.seqs(), vec![1, 2, 3, 4, 5]);
    stop.stop();
    let exit = driver.await.unwrap();
    assert!(exit.drained && !exit.halted);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn formats_14_5_under_tokio_multi_thread_a_stop_mid_outage_reports_not_drained() {
    let (r, ledger) = recorder();
    queue(&r, &ledger, 2);
    let stop = StopSignal::new();
    let policy = FlushPolicy {
        idle_ms: 5,
        backoff_initial_ms: 5,
        backoff_max_ms: 20,
        drain_budget_ms: 50,
    };
    let driver = {
        let (r, stop) = (r.clone(), stop.clone());
        tokio::spawn(async move { run_flush_driver(&*r, &TokioSleep::new(), policy, &stop).await })
    };
    stop.stop();
    let exit = tokio::time::timeout(Duration::from_secs(5), driver)
        .await
        .expect("the driver ends within its drain budget")
        .unwrap();
    assert_eq!(
        exit,
        DriverExit {
            drained: false,
            halted: false,
            pending: 2
        }
    );
}

// ---------- backoff reset, stop mid-backoff, StreamClosed ----------

#[test]
fn formats_14_5_backoff_starts_again_from_initial_after_a_success() {
    // The cap test never sees a second outage, so it would pass without the reset. Here: an
    // outage (100, 200, 400), success, idle, then a new outage must wait 100 again, not 800.
    let (r, ledger) = recorder();
    queue(&r, &ledger, 1);
    let stop = StopSignal::new();
    let s = recorded(|n| match n {
        3 => ledger.set_failing(false),
        4 => queue(&r, &ledger, 1),
        5 => ledger.set_failing(false),
        6 => stop.stop(),
        _ => {}
    });
    let exit = block_on(run_flush_driver(&*r, &s, POLICY, &stop));
    let waits = s.waits.lock().unwrap().clone();
    assert_eq!(waits, vec![100, 200, 400, 10, 100, 10]);
    assert!(exit.drained && !exit.halted);
    assert_eq!(ledger.seqs(), vec![1, 2]);
}

#[test]
fn formats_14_5_a_stop_mid_backoff_keeps_backing_off_and_drains_when_the_ledger_returns() {
    let (r, ledger) = recorder();
    queue(&r, &ledger, 1);
    let stop = StopSignal::new();
    // The stop arrives during the third wait (400); the ledger returns during the next one.
    let s = recorded(|n| match n {
        3 => stop.stop(),
        4 => ledger.set_failing(false),
        _ => {}
    });
    let exit = block_on(run_flush_driver(&*r, &s, POLICY, &stop));
    assert_eq!(
        exit,
        DriverExit {
            drained: true,
            halted: false,
            pending: 0
        }
    );
    // The backoff is not reset by the stop, and no wait follows the drained flush.
    assert_eq!(*s.waits.lock().unwrap(), vec![100, 200, 400, 800]);
    assert_eq!(ledger.seqs(), vec![1]);
}

#[test]
fn formats_14_5_a_stop_mid_backoff_counts_only_waits_after_the_stop_against_the_budget() {
    let (r, ledger) = recorder();
    queue(&r, &ledger, 1);
    let stop = StopSignal::new();
    let s = recorded(|n| {
        if n == 3 {
            stop.stop();
        }
    });
    let exit = block_on(run_flush_driver(&*r, &s, POLICY, &stop));
    assert_eq!(
        exit,
        DriverExit {
            drained: false,
            halted: false,
            pending: 1
        }
    );
    let waits = s.waits.lock().unwrap().clone();
    // Before the stop: 100, 200 and the 400 it arrived in. After: the capped backoff, the last
    // wait cut so the total after the stop is exactly the budget.
    assert_eq!(waits, vec![100, 200, 400, 800, 1000, 1000, 1000, 1000, 200]);
    assert_eq!(waits[3..].iter().sum::<u64>(), POLICY.drain_budget_ms);
}

#[test]
fn formats_14_5_a_zero_drain_budget_exits_at_once_and_reports_what_is_left() {
    // Zero budget means "stop now": no attempt (a write could take as long as the transport's
    // timeout), and the exit says exactly what is still unconfirmed.
    let policy = FlushPolicy {
        drain_budget_ms: 0,
        ..POLICY
    };
    assert!(policy.is_valid());
    let (r, ledger) = recorder();
    queue(&r, &ledger, 2);
    ledger.set_failing(false);
    let stop = StopSignal::new();
    stop.stop();
    let s = recorded(|_| {});
    let exit = block_on(run_flush_driver(&*r, &s, policy, &stop));
    assert_eq!(
        exit,
        DriverExit {
            drained: false,
            halted: false,
            pending: 2
        }
    );
    assert!(s.waits.lock().unwrap().is_empty());
    assert!(ledger.seqs().is_empty());
}

#[test]
fn formats_14_5_policy_values_are_bounded_above_too() {
    let ok = POLICY;
    assert!(ok.is_valid());
    for bad in [
        FlushPolicy {
            idle_ms: MAX_POLICY_MS + 1,
            ..ok
        },
        FlushPolicy {
            backoff_max_ms: MAX_POLICY_MS + 1,
            ..ok
        },
        FlushPolicy {
            backoff_initial_ms: 2_000,
            backoff_max_ms: 1_000,
            ..ok
        },
        FlushPolicy {
            drain_budget_ms: MAX_DRAIN_BUDGET_MS + 1,
            ..ok
        },
        FlushPolicy {
            idle_ms: u64::MAX,
            backoff_initial_ms: u64::MAX,
            backoff_max_ms: u64::MAX,
            drain_budget_ms: u64::MAX,
        },
    ] {
        assert!(!bad.is_valid(), "{bad:?}");
    }
    // An oversized policy runs as the default: the first backoff is the default's.
    let (r, ledger) = recorder();
    queue(&r, &ledger, 1);
    let stop = StopSignal::new();
    let s = recorded(|n| {
        if n == 2 {
            stop.stop();
        }
    });
    let huge = FlushPolicy {
        idle_ms: u64::MAX,
        backoff_initial_ms: u64::MAX,
        backoff_max_ms: u64::MAX,
        drain_budget_ms: u64::MAX,
    };
    block_on(run_flush_driver(&*r, &s, huge, &stop));
    let waits = s.waits.lock().unwrap().clone();
    assert_eq!(waits[0], FlushPolicy::default().backoff_initial_ms);
    assert!(waits.iter().all(|w| *w <= MAX_POLICY_MS), "{waits:?}");
}

#[tokio::test(start_paused = true)]
async fn formats_14_5_a_stop_wakes_a_driver_in_a_long_backoff_at_once() {
    let (r, ledger) = recorder();
    queue(&r, &ledger, 1);
    let policy = FlushPolicy {
        backoff_initial_ms: 250_000,
        backoff_max_ms: 250_000,
        drain_budget_ms: 1_000,
        ..POLICY
    };
    let stop = StopSignal::new();
    let t0 = tokio::time::Instant::now();
    let driver = {
        let (r, stop) = (r.clone(), stop.clone());
        tokio::spawn(async move { run_flush_driver(&*r, &TokioSleep::new(), policy, &stop).await })
    };
    // The driver is in its first 250 s backoff. The ledger comes back and the stop is set.
    tokio::time::sleep(Duration::from_secs(1)).await;
    ledger.set_failing(false);
    stop.stop();
    let exit = driver.await.unwrap();
    assert!(exit.drained, "{exit:?}");
    assert_eq!(ledger.seqs(), vec![1]);
    // It did not sit out the 250 s wait.
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
}

#[test]
fn formats_14_5_a_stream_closed_record_is_dropped_and_the_rest_still_flush() {
    // A tenant stream closed (crypto-shredded): its record is dropped, the box keeps going. The
    // box's own stream (no tenant, no identity) is never shredded, so a "closed" there halts it.
    // Either way the records behind it are written.
    for (tenant, halts) in [(Some(Hash32::of(b"tenant")), false), (None, true)] {
        let (r, ledger) = recorder();
        ledger.set_failing(true);
        for _ in 0..3 {
            let e =
                block_on(r.kms_call(KmsOp::Decrypt, None, REQ, NONCE, None, tenant.clone(), None));
            assert!(e.is_err());
        }
        ledger.refuse_seq(2, LedgerError::StreamClosed);
        ledger.set_failing(false);
        let stop = StopSignal::new();
        stop.stop();
        let s = recorded(|_| {});
        let exit = block_on(run_flush_driver(&*r, &s, POLICY, &stop));
        assert_eq!(
            exit,
            DriverExit {
                drained: true,
                halted: halts,
                pending: 0
            },
            "tenant {tenant:?}"
        );
        assert_eq!(ledger.seqs(), vec![1, 3]);
        assert_eq!(r.health().dropped_stream_closed, 1);
        assert!(
            s.waits.lock().unwrap().is_empty(),
            "a final error is not retried"
        );
    }
}

// ---------- concurrency with `commit` (tokio, deterministic: current thread, paused time) ----------

/// The test's clock, shared with the recorder so the test can move it (`commit` flushes first only
/// once the last "unreachable" is FLUSH_BACKOFF_MS old).
#[derive(Clone)]
struct SharedClock(Arc<FixedClock>);
impl Clock for SharedClock {
    fn now(&self) -> pb_formats::time::TrustedNow {
        self.0.now()
    }
}

#[derive(Default)]
struct Gate {
    open: bool,
    entered: bool,
    waker: Option<Waker>,
}

/// A ledger whose write of one seq waits (asynchronously) until `release`; others go straight
/// through to the memory ledger.
struct HeldLedger {
    inner: MemoryLedger,
    held: AtomicU64,
    gate: Mutex<Gate>,
}

impl HeldLedger {
    fn hold(&self, seq: u64) {
        self.held.store(seq, Ordering::SeqCst);
    }
    fn entered(&self) -> bool {
        self.gate.lock().unwrap().entered
    }
    fn release(&self) {
        let w = {
            let mut g = self.gate.lock().unwrap();
            g.open = true;
            g.waker.take()
        };
        if let Some(w) = w {
            w.wake();
        }
    }
}

impl LedgerWriter for HeldLedger {
    async fn write(&self, record: &BoxRecord, record_hash: &Hash32) -> Result<(), LedgerError> {
        if record.seq == self.held.load(Ordering::SeqCst) {
            std::future::poll_fn(|cx| {
                let mut g = self.gate.lock().unwrap();
                g.entered = true;
                if g.open {
                    Poll::Ready(())
                } else {
                    g.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            })
            .await;
        }
        self.inner.write(record, record_hash).await
    }
}

type HR = Recorder<Arc<HeldLedger>, SharedClock>;

/// A held-ledger recorder with `queued` records waiting (seq 1..=queued), the clock moved past the
/// commit backoff, and the ledger up again.
fn held_recorder(queued: usize) -> (Arc<HR>, Arc<HeldLedger>) {
    let ledger = Arc::new(HeldLedger {
        inner: MemoryLedger::new(),
        held: AtomicU64::new(0),
        gate: Mutex::new(Gate::default()),
    });
    let clock = SharedClock(Arc::new(FixedClock::at(1)));
    let r = Recorder::with_clock(
        RecordKey::from_seed(&[7u8; 32]).unwrap(),
        PCR0.into(),
        ledger.clone(),
        clock.clone(),
    )
    .unwrap();
    ledger.inner.set_failing(true);
    for _ in 0..queued {
        assert!(block_on(r.kms_call(KmsOp::Decrypt, None, REQ, NONCE, None, None, None)).is_err());
    }
    assert_eq!(r.pending_len(), queued);
    ledger.inner.set_failing(false);
    clock.0.advance(FLUSH_BACKOFF_MS);
    (Arc::new(r), ledger)
}

async fn until_entered(ledger: &HeldLedger) {
    for _ in 0..100 {
        if ledger.entered() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the held write never started");
}

fn spawn_commit(r: &Arc<HR>) -> tokio::task::JoinHandle<Result<Committed, RecordError>> {
    let r = r.clone();
    tokio::spawn(async move {
        r.kms_call(KmsOp::Decrypt, None, REQ, NONCE, None, None, None)
            .await
    })
}

/// Tokio timer that records each wait and runs `each` first (like `Recorded`, but really sleeps).
struct TokioRecorded<F> {
    base: tokio::time::Instant,
    waits: Mutex<Vec<u64>>,
    each: F,
}
impl<F: Fn(usize) + Send + Sync> Timer for TokioRecorded<F> {
    async fn sleep(&self, ms: u64) {
        let n = {
            let mut w = self.waits.lock().unwrap();
            w.push(ms);
            w.len()
        };
        (self.each)(n);
        tokio::time::sleep(Duration::from_millis(ms)).await
    }
    fn now_ms(&self) -> u64 {
        self.base.elapsed().as_millis() as u64
    }
}
fn tokio_recorded<F: Fn(usize) + Send + Sync>(each: F) -> TokioRecorded<F> {
    TokioRecorded {
        base: tokio::time::Instant::now(),
        waits: Mutex::new(Vec::new()),
        each,
    }
}

#[tokio::test(start_paused = true)]
async fn formats_14_5_a_commit_during_the_drivers_flush_is_not_blocked_and_nothing_is_written_twice(
) {
    let (r, ledger) = held_recorder(2);
    ledger.hold(1);
    let stop = StopSignal::new();
    let driver = {
        let (r, stop) = (r.clone(), stop.clone());
        tokio::spawn(async move { run_flush_driver(&*r, &TokioSleep::new(), POLICY, &stop).await })
    };
    until_entered(&ledger).await; // the driver is inside the write of seq 1
                                  // A commit now: its own flush finds the driver's running (does nothing), it writes seq 3.
    let c = r
        .kms_call(KmsOp::Decrypt, None, REQ, NONCE, None, None, None)
        .await
        .expect("the ledger is up");
    assert_eq!(c.record.seq, 3);
    assert_eq!(ledger.inner.seqs(), vec![3]);
    assert_eq!(r.pending_len(), 2, "seq 1 in flight, seq 2 still queued");
    stop.stop();
    ledger.release();
    let exit = driver.await.unwrap();
    assert_eq!(
        exit,
        DriverExit {
            drained: true,
            halted: false,
            pending: 0
        }
    );
    // The queue kept its order; each record landed once.
    assert_eq!(ledger.inner.seqs(), vec![3, 1, 2]);
}

#[tokio::test(start_paused = true)]
async fn formats_14_5_while_a_commit_holds_the_flush_the_driver_idles_and_does_not_back_off() {
    let (r, ledger) = held_recorder(2);
    ledger.hold(1);
    let commit = spawn_commit(&r);
    until_entered(&ledger).await; // the commit's flush is inside the write of seq 1
    let stop = StopSignal::new();
    let s = tokio_recorded(|n| match n {
        3 => ledger.release(),
        5 => stop.stop(),
        _ => {}
    });
    let exit = run_flush_driver(&*r, &s, POLICY, &stop).await;
    assert!(exit.drained && !exit.halted && exit.pending == 0);
    // Contention is not an outage: idle polls, never the unreachable backoff, and no busy loop.
    assert_eq!(*s.waits.lock().unwrap(), vec![POLICY.idle_ms; 5]);
    assert_eq!(commit.await.unwrap().unwrap().record.seq, 3);
    assert_eq!(ledger.inner.seqs(), vec![1, 2, 3]);
}

#[tokio::test(start_paused = true)]
async fn formats_14_5_a_stop_waits_for_a_commit_write_in_flight_and_reports_it_if_it_never_lands() {
    for lands in [true, false] {
        let (r, ledger) = held_recorder(0);
        ledger.hold(1);
        let commit = spawn_commit(&r);
        until_entered(&ledger).await;
        let h = r.health();
        assert_eq!((h.pending, h.in_flight, h.drained), (0, 1, false));
        let stop = StopSignal::new();
        stop.stop();
        let s = tokio_recorded(|n| {
            if lands && n == 3 {
                ledger.release();
            }
        });
        let exit = run_flush_driver(&*r, &s, POLICY, &stop).await;
        let waits = s.waits.lock().unwrap().clone();
        assert!(waits.iter().all(|w| *w == POLICY.idle_ms), "{waits:?}");
        if lands {
            assert_eq!(
                exit,
                DriverExit {
                    drained: true,
                    halted: false,
                    pending: 0
                }
            );
            assert_eq!(waits.len(), 3);
            assert_eq!(commit.await.unwrap().unwrap().record.seq, 1);
            assert_eq!(ledger.inner.seqs(), vec![1]);
        } else {
            // Not drained: the in-flight record counts as pending, and the full budget was spent.
            assert_eq!(
                exit,
                DriverExit {
                    drained: false,
                    halted: false,
                    pending: 1
                }
            );
            assert_eq!(waits.iter().sum::<u64>(), POLICY.drain_budget_ms);
            assert!(ledger.inner.seqs().is_empty());
            commit.abort();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn formats_14_5_a_write_hanging_past_the_drain_budget_is_abandoned_and_its_record_kept() {
    // The driver's own write of seq 1 hangs (a transport with no timeout). After the stop the
    // budget is wall time, writes included: the exit comes on time, the record is back in the
    // queue, and it is reported as pending.
    let (r, ledger) = held_recorder(2);
    ledger.hold(1);
    let policy = FlushPolicy {
        drain_budget_ms: 3_000,
        ..POLICY
    };
    let stop = StopSignal::new();
    let t0 = tokio::time::Instant::now();
    let driver = {
        let (r, stop) = (r.clone(), stop.clone());
        tokio::spawn(async move { run_flush_driver(&*r, &TokioSleep::new(), policy, &stop).await })
    };
    until_entered(&ledger).await;
    stop.stop();
    let exit = driver.await.unwrap();
    assert_eq!(
        exit,
        DriverExit {
            drained: false,
            halted: false,
            pending: 2
        }
    );
    let took = t0.elapsed();
    assert!(
        took <= Duration::from_millis(3_000 + POLICY.idle_ms),
        "{took:?}"
    );
    assert!(ledger.inner.seqs().is_empty());
    // Nothing was lost: once the ledger answers, a new driver writes both, in order.
    ledger.hold(0);
    ledger.release();
    let stop = StopSignal::new();
    stop.stop();
    let exit = run_flush_driver(&*r, &TokioSleep::new(), policy, &stop).await;
    assert!(exit.drained, "{exit:?}");
    assert_eq!(ledger.inner.seqs(), vec![1, 2]);
}

/// A ledger that is down and slow to say so: each write takes `delay_ms` (tokio time) and then
/// fails as unreachable. With delay 0 it fails at once (usable outside a runtime).
#[derive(Default)]
struct SlowDown {
    delay_ms: AtomicU64,
}

impl LedgerWriter for SlowDown {
    async fn write(&self, _: &BoxRecord, _: &Hash32) -> Result<(), LedgerError> {
        let ms = self.delay_ms.load(Ordering::SeqCst);
        if ms > 0 {
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
        Err(LedgerError::Unreachable)
    }
}

#[tokio::test(start_paused = true)]
async fn formats_14_5_slow_failing_writes_never_stretch_the_drain_past_its_budget() {
    // Each failed write takes 900 ms; the backoff after it must be cut to the budget left after
    // the write, not before it. Total drain time is the budget, never more.
    let ledger = Arc::new(SlowDown::default());
    let r = Recorder::with_clock(
        RecordKey::from_seed(&[7u8; 32]).unwrap(),
        PCR0.into(),
        ledger.clone(),
        FixedClock::at(1),
    )
    .unwrap();
    for _ in 0..2 {
        assert!(block_on(r.kms_call(KmsOp::Decrypt, None, REQ, NONCE, None, None, None)).is_err());
    }
    ledger.delay_ms.store(900, Ordering::SeqCst);
    for budget in [5_000, 950, 1_850, 2_700] {
        let policy = FlushPolicy {
            drain_budget_ms: budget,
            ..POLICY
        };
        let stop = StopSignal::new();
        stop.stop();
        let t0 = tokio::time::Instant::now();
        let exit = run_flush_driver(&r, &TokioSleep::new(), policy, &stop).await;
        let took = t0.elapsed();
        assert_eq!(
            exit,
            DriverExit {
                drained: false,
                halted: false,
                pending: 2
            },
            "{budget}"
        );
        assert_eq!(took, Duration::from_millis(budget), "{budget}");
    }
}
