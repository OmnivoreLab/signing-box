//! The flush driver (FORMATS 14.5, 23.2): box-main spawns [`run_flush_driver`] once after
//! [`crate::Recorder::start`] and keeps it running for the whole boot. It writes the records that
//! are queued in memory (signed, not yet confirmed by the ledger) oldest first, retries with a
//! bounded exponential backoff while the ledger is unreachable, and never gives up: queued records
//! exist only in memory, and "retry until it succeeds" is the rule.
//!
//! Generic over the async runtime: the only thing it needs from one is a [`Timer`] (sleep plus a
//! monotonic clock). box-main passes tokio's; tests use the same.
//!
//! Stopping (swap or shutdown, FORMATS 14.5): box-main stops serving, sets the [`StopSignal`], and
//! awaits the driver. The signal wakes the driver at once, even mid-backoff or mid-write (an
//! interrupted write's record goes back to the queue; resending identical bytes is safe, the
//! ledger answers a duplicate as written). From then on it keeps
//! flushing until the queue is drained or `drain_budget_ms` of wall time (by the timer's clock,
//! writes included: a write still running when the budget ends is abandoned and its record put
//! back in the queue) has passed, then returns a [`DriverExit`] that says which. Only a drained
//! exit may be followed by a stop without losing records. Records the recorder dropped because
//! their stream was closed are in [`crate::RecorderHealth::dropped_stream_closed`].

use crate::ledger::{Clock, LedgerWriter};
use crate::recorder::Recorder;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};

/// The runtime's timer.
pub trait Timer: Send + Sync {
    fn sleep(&self, ms: u64) -> impl Future<Output = ()> + Send;
    /// Monotonic milliseconds (any origin; never goes back).
    fn now_ms(&self) -> u64;
}

/// Longest any wait may be configured: 5 minutes.
pub const MAX_POLICY_MS: u64 = 300_000;
/// Longest drain budget: 10 minutes.
pub const MAX_DRAIN_BUDGET_MS: u64 = 600_000;

/// How the driver paces itself. All in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlushPolicy {
    /// How often an empty queue is looked at again (records written by `commit` itself never wait
    /// for this; only queued ones do).
    pub idle_ms: u64,
    /// First wait after the ledger was found unreachable.
    pub backoff_initial_ms: u64,
    /// Longest wait between attempts while the ledger stays unreachable.
    pub backoff_max_ms: u64,
    /// After the stop signal: longest wall time spent draining, writes included.
    pub drain_budget_ms: u64,
}

impl Default for FlushPolicy {
    fn default() -> Self {
        FlushPolicy {
            idle_ms: 200,
            backoff_initial_ms: crate::recorder::FLUSH_BACKOFF_MS as u64,
            backoff_max_ms: 30_000,
            drain_budget_ms: 60_000,
        }
    }
}

impl FlushPolicy {
    /// Valid values: every wait at least 1 ms (no busy loop) and at most [`MAX_POLICY_MS`],
    /// initial ≤ max, and a drain budget of at most [`MAX_DRAIN_BUDGET_MS`].
    pub fn is_valid(&self) -> bool {
        let wait = 1..=MAX_POLICY_MS;
        wait.contains(&self.idle_ms)
            && wait.contains(&self.backoff_initial_ms)
            && wait.contains(&self.backoff_max_ms)
            && self.backoff_initial_ms <= self.backoff_max_ms
            && self.drain_budget_ms <= MAX_DRAIN_BUDGET_MS
    }
}

/// Asks the driver to finish. Cloning shares the signal; [`StopSignal::stop`] wakes a driver that
/// is waiting.
#[derive(Clone, Debug, Default)]
pub struct StopSignal(Arc<StopInner>);

#[derive(Debug, Default)]
struct StopInner {
    stopped: AtomicBool,
    wakers: Mutex<Vec<Waker>>,
}

impl StopSignal {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn stop(&self) {
        self.0.stopped.store(true, Ordering::Release);
        let wakers = std::mem::take(&mut *self.lock());
        for w in wakers {
            w.wake();
        }
    }
    pub fn is_stopped(&self) -> bool {
        self.0.stopped.load(Ordering::Acquire)
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Waker>> {
        self.0.wakers.lock().unwrap_or_else(|p| p.into_inner())
    }
    /// Resolves once stopped.
    fn stopped(&self) -> impl Future<Output = ()> + '_ {
        std::future::poll_fn(move |cx| {
            if self.is_stopped() {
                return Poll::Ready(());
            }
            {
                let mut w = self.lock();
                if !w.iter().any(|x| x.will_wake(cx.waker())) {
                    w.push(cx.waker().clone());
                }
            }
            // Checked again after registering: a stop in between is never missed.
            if self.is_stopped() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
    }
}

/// How the driver ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriverExit {
    /// Nothing queued and nothing in flight: a stop loses nothing.
    pub drained: bool,
    /// The recorder halted (a ledger refused a record outright): someone must look.
    pub halted: bool,
    /// Records still unconfirmed at exit (0 when drained).
    pub pending: usize,
}

enum Either<A, B> {
    Left(A),
    Right(B),
}

/// Whichever finishes first; the other is dropped.
async fn race<A: Future, B: Future>(a: A, b: B) -> Either<A::Output, B::Output> {
    let mut a = pin!(a);
    let mut b = pin!(b);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(x) = a.as_mut().poll(cx) {
            return Poll::Ready(Either::Left(x));
        }
        if let Poll::Ready(y) = b.as_mut().poll(cx) {
            return Poll::Ready(Either::Right(y));
        }
        Poll::Pending
    })
    .await
}

/// Run until `stop` is set and the queue is drained, or the drain budget after `stop` is spent.
/// Never returns an error: every failure is either retried (unreachable) or already applied by the
/// recorder (a refusal halts it; the refused record leaves the queue so the rest still flush).
///
/// Wiring in box-main: `timer` is a tokio [`Timer`] (`tokio::time::sleep`, and `now_ms` from a
/// stored `tokio::time::Instant`). `stop` must be set by the same shutdown path that stops the
/// HTTP server, after the server has stopped taking requests, so no new record follows the drain.
pub async fn run_flush_driver<W, C, T>(
    recorder: &Recorder<W, C>,
    timer: &T,
    policy: FlushPolicy,
    stop: &StopSignal,
) -> DriverExit
where
    W: LedgerWriter,
    C: Clock,
    T: Timer,
{
    let policy = if policy.is_valid() {
        policy
    } else {
        FlushPolicy::default()
    };
    let mut backoff = policy.backoff_initial_ms;
    // When the stop signal was seen (timer clock); None until then.
    let mut drain_started: Option<u64> = None;
    loop {
        if drain_started.is_none() && stop.is_stopped() {
            drain_started = Some(timer.now_ms());
        }
        // Budget left while draining; None while running normally.
        let left = drain_started.map(|t0| {
            policy
                .drain_budget_ms
                .saturating_sub(timer.now_ms().saturating_sub(t0))
        });
        if left == Some(0) {
            return exit(recorder);
        }
        let wait = if recorder.pending_len() == 0 {
            if drain_started.is_some() {
                return exit(recorder);
            }
            policy.idle_ms
        } else {
            let flushed = match left {
                // Running: a stop also interrupts a write in progress (it may hang as long as the
                // transport's timeout). The write is dropped, its record goes back to the queue,
                // and draining retries it within the budget.
                None => match race(recorder.flush_pending(), stop.stopped()).await {
                    Either::Left(r) => Some(r),
                    Either::Right(()) => continue,
                },
                // A write still running when the budget ends is dropped: its record goes back to
                // the queue (the recorder's in-flight guard) and counts as pending.
                Some(ms) => match race(recorder.flush_pending(), timer.sleep(ms)).await {
                    Either::Left(r) => Some(r),
                    Either::Right(()) => None,
                },
            };
            match flushed {
                None => return exit(recorder),
                Some(Ok(written)) => {
                    // Reset only on progress: Ok(0) can mean a `commit` holds the queue.
                    if written > 0 {
                        backoff = policy.backoff_initial_ms;
                    }
                    if recorder.pending_len() == 0 {
                        // Look again at once: also covers the drained-after-stop exit.
                        continue;
                    }
                    // Another flush (a `commit`) holds the queue, or a record is in flight in a
                    // `commit`: give it a moment.
                    policy.idle_ms
                }
                // Unreachable: back off, doubling up to the cap.
                Some(Err(_)) => {
                    let w = backoff;
                    backoff = backoff.saturating_mul(2).min(policy.backoff_max_ms);
                    w
                }
            }
        };
        match drain_started {
            // Draining: wait no longer than the budget left NOW (the write above took time too).
            Some(t0) => {
                let ms = policy
                    .drain_budget_ms
                    .saturating_sub(timer.now_ms().saturating_sub(t0));
                if ms > 0 {
                    timer.sleep(wait.min(ms)).await;
                }
            }
            // Running: a stop ends the wait at once.
            None => {
                let _ = race(timer.sleep(wait), stop.stopped()).await;
            }
        }
    }
}

fn exit<W: LedgerWriter, C: Clock>(recorder: &Recorder<W, C>) -> DriverExit {
    let h = recorder.health();
    DriverExit {
        drained: h.drained,
        halted: h.halted,
        pending: h.pending + h.in_flight,
    }
}
