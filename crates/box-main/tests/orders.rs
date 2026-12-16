//! The order path (FORMATS §14 + §23) against scripted ports. Each test names its rule. Time is paused, so
//! backoffs, settle windows and deadlines run instantly and deterministically.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use box_main::orders::*;
use box_main::trusted_time::TrustedClock;
use pb_formats::api::ApiErrorCode;
use pb_formats::order::{OrderOutcome, OrderRequest, OrderResponse, RefusalReason};
use pb_formats::{Decimal, Hash32, FORMAT_VERSION};

const ORDER_VECTOR: &str = include_str!("../../pb-formats/vectors/order.request.json");

/// The pb-formats order vector with a UUIDv7 request_id (FORMATS §40.2; the vector's own id becomes v7 in v0.22).
const RID: &str = "019afc3e-0000-7000-8000-000000000001";
/// The box clock in these tests: one minute after RID's timestamp (2025-12-08 04:35:13 UTC).
const NOW_MS: i64 = 0x019afc3e0000 + 60_000;

/// A caller certificate valid for the whole test.
fn caller() -> CallerCert {
    CallerCert {
        not_before: 0,
        not_after: i64::MAX / 1000,
    }
}

fn order() -> OrderRequest {
    let v: serde_json::Value = serde_json::from_str(ORDER_VECTOR).unwrap();
    let o: OrderRequest = serde_json::from_str(v["canonical"].as_str().unwrap()).unwrap();
    OrderRequest {
        request_id: RID.into(),
        ..o
    }
}

fn order_n(n: u32) -> OrderRequest {
    OrderRequest {
        request_id: format!("019afc3e-0000-7000-8000-{n:012}"),
        ..order()
    }
}

/// A UUIDv7 request_id with the given Unix-ms timestamp.
fn rid_at(ms: i64) -> String {
    format!(
        "{:08x}-{:04x}-7000-8000-000000000001",
        ms >> 16,
        ms & 0xffff
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kms {
    Ok,
    FailWithReceipt,
    FailNoReceipt,
    /// A derivative order: set-leverage, then the order (§61.2), both answered.
    TwoCalls,
    /// Set-leverage answered, then the order's signature lost (MaybeReached): KMS failed, two receipts.
    LeverageThenLost,
    /// A port bug: "signed" with no KMS receipt.
    SignedNoReceipt,
}

/// (tenant, request_id, key_ref): the records are keyed like the box's own OrderKey (§23.5, audit rank 22).
type RecKey = (String, String, String);

struct Fake {
    /// The box's trusted time (shared with `Orders`). Each `refresh` (the S3 listing) reports its own response's Date:
    /// first from `aws_script` (one entry per read; `None` = that read brings no time), then `aws_time` plus the
    /// (paused) time elapsed since `aws_epoch`; `aws_frozen` keeps AWS time still; `aws_time: None` = no time.
    clock: Arc<TrustedClock>,
    aws_time: Option<i64>,
    aws_epoch: tokio::time::Instant,
    aws_frozen: bool,
    aws_script: Mutex<VecDeque<Option<i64>>>,
    prior_down: bool,
    refresh: Result<u64, RefusalReason>,
    check: Result<Decimal, RefusalReason>,
    /// Daily turnover limit in USD (whole units) for `check`, counting this fake's approved notional.
    turnover_limit: Option<u64>,
    approved_total: AtomicU64,
    approved_delay: Duration,
    approved_fails: bool,
    /// When the approved write "fails", the record is queued here (as box-records does) until `flush`.
    queued: Mutex<HashMap<RecKey, Prior>>,
    refused_fails: AtomicUsize,
    kms: Kms,
    /// The adapter's settle window for every order (§64.4).
    settle: Duration,
    kms_record_fails: bool,
    send: Sent,
    send_delay: Duration,
    status: Mutex<VecDeque<Status>>,
    sent_fails: AtomicUsize,
    sent_panics_once: AtomicBool,
    /// `record_approved` panics once, before any record exists.
    approved_panics_once: AtomicBool,
    refused_panics_once: AtomicBool,
    /// `record_approved` fails this many times before any record exists: nothing is queued.
    approved_lost: AtomicUsize,
    /// Other writes of the box are still queued or in flight (`writes_settled` is false).
    unsettled: AtomicBool,
    log: Mutex<Vec<String>>,
    /// The box's own records: final decisions and approved-without-outcome.
    decided: Mutex<HashMap<RecKey, Prior>>,
}

impl Default for Fake {
    fn default() -> Self {
        Fake {
            clock: TrustedClock::new(),
            aws_time: Some(NOW_MS),
            aws_epoch: tokio::time::Instant::now(),
            aws_frozen: false,
            aws_script: Mutex::new(VecDeque::new()),
            prior_down: false,
            refresh: Ok(14),
            check: Ok(Decimal("640".into())),
            turnover_limit: None,
            approved_total: AtomicU64::new(0),
            approved_delay: Duration::ZERO,
            approved_fails: false,
            queued: Mutex::new(HashMap::new()),
            refused_fails: AtomicUsize::new(0),
            kms: Kms::Ok,
            settle: Duration::from_secs(30),
            kms_record_fails: false,
            send: Sent::Accepted {
                exchange_order_id: "x-1".into(),
            },
            send_delay: Duration::ZERO,
            status: Mutex::new(VecDeque::new()),
            sent_fails: AtomicUsize::new(0),
            sent_panics_once: AtomicBool::new(false),
            approved_panics_once: AtomicBool::new(false),
            refused_panics_once: AtomicBool::new(false),
            approved_lost: AtomicUsize::new(0),
            unsettled: AtomicBool::new(false),
            log: Mutex::new(vec![]),
            decided: Mutex::new(HashMap::new()),
        }
    }
}

impl Fake {
    fn log(&self, e: impl Into<String>) {
        self.log.lock().unwrap().push(e.into());
    }
    fn events(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
    fn count(&self, prefix: &str) -> usize {
        self.events()
            .iter()
            .filter(|e| e.starts_with(prefix))
            .count()
    }
    fn key(req: &OrderRequest) -> RecKey {
        (
            req.tenant.0.clone(),
            req.request_id.clone(),
            req.key_ref.0.clone(),
        )
    }
    fn decide(&self, req: &OrderRequest, outcome: OrderOutcome, h: &Hash32) {
        let response = OrderResponse {
            v: FORMAT_VERSION,
            request_id: req.request_id.clone(),
            outcome,
            record_hash: h.clone(),
        };
        let order_hash = order_hash(req).unwrap();
        self.decided.lock().unwrap().insert(
            Self::key(req),
            Prior::Decided {
                response,
                order_hash,
            },
        );
    }
    fn take_failure(counter: &AtomicUsize) -> bool {
        counter
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
    }
    /// The recorder's queue reaches the ledger.
    fn flush(&self) {
        let q: Vec<_> = self.queued.lock().unwrap().drain().collect();
        self.decided.lock().unwrap().extend(q);
    }
}

fn h(s: &str) -> Hash32 {
    Hash32::of(s.as_bytes())
}

impl OrderPorts for Fake {
    type Prepared = String;
    type Receipt = String;

    async fn prior(&self, key: &OrderKey) -> Result<Prior, LedgerDown> {
        self.log("prior");
        if self.prior_down {
            return Err(LedgerDown);
        }
        Ok(self
            .decided
            .lock()
            .unwrap()
            .get(&(
                key.tenant.0.clone(),
                key.request_id.clone(),
                key.key_ref.0.clone(),
            ))
            .cloned()
            .unwrap_or(Prior::None))
    }
    async fn refresh(&self, _: &OrderRequest) -> Refreshed {
        self.log("refresh");
        let scripted = self.aws_script.lock().unwrap().pop_front();
        let server_time_ms = scripted.unwrap_or_else(|| {
            let elapsed = if self.aws_frozen {
                0
            } else {
                self.aws_epoch.elapsed().as_millis() as i64
            };
            self.aws_time.map(|t| t + elapsed)
        });
        Refreshed {
            outcome: self.refresh.clone(),
            server_time_ms,
        }
    }
    async fn check(&self, _: &OrderRequest, version: u64) -> Result<Decimal, RefusalReason> {
        self.log(format!("check:{version}"));
        let notional = self.check.clone()?;
        if let Some(limit) = self.turnover_limit {
            let n: u64 = notional.0.parse().unwrap();
            if self.approved_total.load(Ordering::SeqCst) + n > limit {
                return Err(RefusalReason::DailyTurnoverExceeded);
            }
        }
        Ok(notional)
    }
    async fn record_refused(
        &self,
        req: &OrderRequest,
        version: Option<u64>,
        reason: &RefusalReason,
    ) -> Result<Hash32, LedgerDown> {
        self.log(format!("refused:{reason:?}:{version:?}"));
        assert!(
            !self.refused_panics_once.swap(false, Ordering::SeqCst),
            "record_refused panics"
        );
        if Self::take_failure(&self.refused_fails) {
            return Err(LedgerDown);
        }
        let hash = h(&format!("refused {reason:?}"));
        self.decide(
            req,
            OrderOutcome::Refused {
                refusal: reason.clone(),
            },
            &hash,
        );
        Ok(hash)
    }
    async fn record_approved(
        &self,
        req: &OrderRequest,
        version: u64,
        notional: &Decimal,
    ) -> Result<Hash32, LedgerDown> {
        self.log(format!("approved:{version}:{}", notional.0));
        tokio::time::sleep(self.approved_delay).await;
        let hash = h("approved");
        let rec = Prior::Unresolved {
            approved_hash: hash.clone(),
            order_hash: order_hash(req).unwrap(),
            version,
        };
        assert!(
            !self.approved_panics_once.swap(false, Ordering::SeqCst),
            "record_approved panics"
        );
        if Self::take_failure(&self.approved_lost) {
            return Err(LedgerDown);
        }
        if self.approved_fails {
            self.queued.lock().unwrap().insert(Self::key(req), rec);
            return Err(LedgerDown);
        }
        self.approved_total
            .fetch_add(notional.0.parse::<u64>().unwrap(), Ordering::SeqCst);
        self.decided.lock().unwrap().insert(Self::key(req), rec);
        Ok(hash)
    }
    async fn sign(&self, req: &OrderRequest) -> Sign<String, String> {
        self.log("sign");
        match self.kms {
            Kms::Ok => Sign::Signed(
                format!("signed {}", req.request_id),
                vec!["aws-req-1".into()],
            ),
            Kms::FailWithReceipt => Sign::Failed(vec!["aws-req-1".into()]),
            Kms::FailNoReceipt => Sign::Failed(vec![]),
            Kms::TwoCalls => Sign::Signed(
                format!("signed {}", req.request_id),
                vec!["lev-1".into(), "ord-1".into()],
            ),
            Kms::LeverageThenLost => Sign::Failed(vec!["lev-1".into(), "lost:nonce-2".into()]),
            Kms::SignedNoReceipt => Sign::Signed(format!("signed {}", req.request_id), vec![]),
        }
    }
    async fn record_kms_call(&self, _: &OrderRequest, receipt: &String) -> Result<(), LedgerDown> {
        self.log(format!("kms_call:{receipt}"));
        if self.kms_record_fails {
            Err(LedgerDown)
        } else {
            Ok(())
        }
    }
    fn settle_window(&self, _: &OrderRequest) -> Duration {
        self.settle
    }
    async fn send(&self, prepared: String) -> Sent {
        self.log(format!("send:{prepared}"));
        tokio::time::sleep(self.send_delay).await;
        self.send.clone()
    }
    async fn order_status(&self, req: &OrderRequest) -> Status {
        self.log(format!("status:{}", req.symbol));
        let mut q = self.status.lock().unwrap();
        if q.len() > 1 {
            q.pop_front().unwrap()
        } else {
            q.front().cloned().unwrap_or(Status::Unreachable)
        }
    }
    /// box-records: drained = nothing queued (the fake queues failed approvals) and nothing in flight elsewhere.
    fn writes_settled(&self) -> bool {
        self.queued.lock().unwrap().is_empty() && !self.unsettled.load(Ordering::SeqCst)
    }
    async fn record_sent(&self, req: &OrderRequest, id: &str) -> Result<Hash32, LedgerDown> {
        self.log(format!("sent:{id}"));
        assert!(
            !self.sent_panics_once.swap(false, Ordering::SeqCst),
            "port panicked after the send (test)"
        );
        if Self::take_failure(&self.sent_fails) {
            return Err(LedgerDown);
        }
        let hash = h("sent");
        self.decide(
            req,
            OrderOutcome::Sent {
                exchange_order_id: id.into(),
            },
            &hash,
        );
        Ok(hash)
    }
}

fn orders(f: Fake) -> (Orders<Fake>, Arc<Fake>) {
    orders_with(f, OrderConfig::default())
}

fn orders_with(f: Fake, cfg: OrderConfig) -> (Orders<Fake>, Arc<Fake>) {
    let f = Arc::new(f);
    let clock = f.clock.clone();
    (Orders::new(f.clone(), cfg, clock).unwrap(), f)
}

fn outcome(a: &Answer) -> &OrderOutcome {
    &a.as_ref().expect("decided outcome").outcome
}

fn api_code(a: &Answer) -> ApiErrorCode {
    a.as_ref().expect_err("ApiError").code
}

fn refusal(a: &Answer) -> RefusalReason {
    match outcome(a) {
        OrderOutcome::Refused { refusal } => refusal.clone(),
        other => panic!("expected refused, got {other:?}"),
    }
}

/// Wait until the pipeline tasks have finished all their writes.
async fn settled(o: &Orders<Fake>) {
    for _ in 0..10_000 {
        if o.in_flight() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("pipeline never settled");
}

fn restart_with_unresolved(f: Fake, recorded: &OrderRequest, version: u64) -> Fake {
    f.decided.lock().unwrap().insert(
        Fake::key(recorded),
        Prior::Unresolved {
            approved_hash: h("approved"),
            order_hash: order_hash(recorded).unwrap(),
            version,
        },
    );
    f
}

// §14.1–4: approved before KMS, KmsCall before send, sent after; answer sent with the sent record's hash.
#[tokio::test(start_paused = true)]
async fn happy_path_records_in_order() {
    let (o, f) = orders(Fake::default());
    let a = o.handle(caller(), order()).await;
    assert_eq!(
        outcome(&a),
        &OrderOutcome::Sent {
            exchange_order_id: "x-1".into()
        }
    );
    assert_eq!(a.as_ref().unwrap().record_hash, h("sent"));
    let rid = order().request_id;
    assert_eq!(
        f.events(),
        [
            "prior",
            "refresh",
            "check:14",
            "approved:14:640",
            "sign",
            "kms_call:aws-req-1",
            &format!("send:signed {rid}"),
            "sent:x-1"
        ]
    );
}

// §14 + §8: a refusal at the checks is recorded (with the enforced version); nothing is signed or sent.
#[tokio::test(start_paused = true)]
async fn refusal_at_checks_is_recorded_and_nothing_signed() {
    let (o, f) = orders(Fake {
        check: Err(RefusalReason::OrderTooLarge),
        ..Fake::default()
    });
    let a = o.handle(caller(), order()).await;
    assert_eq!(refusal(&a), RefusalReason::OrderTooLarge);
    assert_eq!(a.as_ref().unwrap().record_hash, h("refused OrderTooLarge"));
    assert_eq!(
        f.events(),
        [
            "prior",
            "refresh",
            "check:14",
            "refused:OrderTooLarge:Some(14)"
        ]
    );
}

// §6 / SPEC check 3: S3 unreachable at the freshness listing → refused S3Unavailable (no version known).
#[tokio::test(start_paused = true)]
async fn freshness_failure_is_refused() {
    let (o, f) = orders(Fake {
        refresh: Err(RefusalReason::S3Unavailable),
        ..Fake::default()
    });
    assert_eq!(
        refusal(&o.handle(caller(), order()).await),
        RefusalReason::S3Unavailable
    );
    assert_eq!(
        f.events(),
        ["prior", "refresh", "refused:S3Unavailable:None"]
    );
}

// §9 + §23.1: PB's version must equal the box's after the freshness listing, in either direction.
#[tokio::test(start_paused = true)]
async fn rulebook_version_mismatch_is_stale() {
    for (seen, boxv) in [(14, 15), (15, 14)] {
        let (o, f) = orders(Fake {
            refresh: Ok(boxv),
            ..Fake::default()
        });
        let req = OrderRequest {
            rulebook_version_seen: seen,
            ..order()
        };
        assert_eq!(
            refusal(&o.handle(caller(), req).await),
            RefusalReason::RuleBookStale
        );
        assert_eq!(f.count("sign"), 0);
        assert!(f
            .events()
            .contains(&format!("refused:RuleBookStale:Some({boxv})")));
    }
}

// §23.2: no record can be written (refused or approved) → 503 LedgerUnavailable and nothing else.
#[tokio::test(start_paused = true)]
async fn no_record_means_503_and_nothing_else() {
    let f = Fake {
        check: Err(RefusalReason::OrderTooLarge),
        refused_fails: AtomicUsize::new(usize::MAX),
        ..Fake::default()
    };
    let (o, f) = orders(f);
    assert_eq!(
        api_code(&o.handle(caller(), order()).await),
        ApiErrorCode::LedgerUnavailable
    );
    assert_eq!(f.count("sign"), 0);

    let (o, f) = orders(Fake {
        approved_fails: true,
        ..Fake::default()
    });
    assert_eq!(
        api_code(&o.handle(caller(), order()).await),
        ApiErrorCode::LedgerUnavailable
    );
    assert_eq!(
        f.events(),
        ["prior", "refresh", "check:14", "approved:14:640"]
    );

    let (o, f) = orders(Fake {
        prior_down: true,
        ..Fake::default()
    });
    assert_eq!(
        api_code(&o.handle(caller(), order()).await),
        ApiErrorCode::LedgerUnavailable
    );
    assert_eq!(f.events(), ["prior"]);
}

// After a failed approved write (queued in memory), a retry never starts a second order; once
// the queued approval is visible it is resolved through order_status, never signed again.
#[tokio::test(start_paused = true)]
async fn retry_after_failed_approval_never_starts_a_second_order() {
    let f = Fake {
        settle: Duration::from_secs(1),
        approved_fails: true,
        status: Mutex::new(VecDeque::from([Status::NotFound])),
        ..Fake::default()
    };
    let cfg = OrderConfig {
        ..OrderConfig::default()
    };
    let (o, f) = orders_with(f, cfg);
    assert_eq!(
        api_code(&o.handle(caller(), order()).await),
        ApiErrorCode::LedgerUnavailable
    );
    settled(&o).await;
    assert_eq!(
        api_code(&o.handle(caller(), order()).await),
        ApiErrorCode::LedgerUnavailable,
        "queued approval not visible yet"
    );
    settled(&o).await;
    assert_eq!(f.count("approved"), 1);
    f.flush();
    let a = o.handle(caller(), order()).await;
    assert_eq!(
        refusal(&a),
        RefusalReason::ExchangeRejected {
            code: "not_found".into()
        }
    );
    assert_eq!(f.count("sign"), 0);
    assert_eq!(f.count("approved"), 1);
}

// §14.2 + §23.2: the KmsCall write fails → nothing is sent; refused LedgerUnavailable with the approved hash.
#[tokio::test(start_paused = true)]
async fn kms_call_record_failure_stops_the_send() {
    let (o, f) = orders(Fake {
        kms_record_fails: true,
        ..Fake::default()
    });
    let a = o.handle(caller(), order()).await;
    assert_eq!(refusal(&a), RefusalReason::LedgerUnavailable);
    assert_eq!(a.as_ref().unwrap().record_hash, h("approved"));
    assert_eq!(f.count("send"), 0);
    assert_eq!(f.count("refused:LedgerUnavailable"), 1);
}

// §23.3: KMS fails after approved → its KmsCall is still recorded when AWS answered; refused KmsUnavailable; no send.
// The refusal is must-keep: if its first write fails it is retried until it lands.
#[tokio::test(start_paused = true)]
async fn kms_failure_is_refused_kms_unavailable() {
    for (kms, kms_calls) in [(Kms::FailWithReceipt, 1), (Kms::FailNoReceipt, 0)] {
        let (o, f) = orders(Fake {
            kms,
            ..Fake::default()
        });
        let a = o.handle(caller(), order()).await;
        assert_eq!(refusal(&a), RefusalReason::KmsUnavailable);
        assert_eq!(a.as_ref().unwrap().record_hash, h("refused KmsUnavailable"));
        assert_eq!(f.count("kms_call"), kms_calls);
        assert_eq!(f.count("send"), 0);
    }
    let (o, f) = orders(Fake {
        kms: Kms::FailNoReceipt,
        refused_fails: AtomicUsize::new(2),
        ..Fake::default()
    });
    let a = o.handle(caller(), order()).await;
    assert_eq!(refusal(&a), RefusalReason::KmsUnavailable);
    assert_eq!(a.as_ref().unwrap().record_hash, h("approved"));
    settled(&o).await;
    assert_eq!(f.count("refused:KmsUnavailable"), 3);
}

// §14.4: the exchange rejects → refused ExchangeRejected, recorded.
#[tokio::test(start_paused = true)]
async fn exchange_rejection_is_recorded() {
    let (o, f) = orders(Fake {
        send: Sent::Rejected {
            code: "10001".into(),
        },
        ..Fake::default()
    });
    let a = o.handle(caller(), order()).await;
    assert_eq!(
        refusal(&a),
        RefusalReason::ExchangeRejected {
            code: "10001".into()
        }
    );
    assert_eq!(f.count("refused:ExchangeRejected"), 1);
}

// §14.5: the sent write fails → answer sent (never refused) with the approved hash; the write is retried until it lands.
#[tokio::test(start_paused = true)]
async fn sent_record_is_retried_until_written() {
    let (o, f) = orders(Fake {
        sent_fails: AtomicUsize::new(3),
        ..Fake::default()
    });
    let a = o.handle(caller(), order()).await;
    assert_eq!(
        outcome(&a),
        &OrderOutcome::Sent {
            exchange_order_id: "x-1".into()
        }
    );
    assert_eq!(a.as_ref().unwrap().record_hash, h("approved"));
    settled(&o).await;
    assert_eq!(f.count("sent:x-1"), 4);
    assert_eq!(f.count("send:"), 1);
}

// §23.4: unknown send outcome → order_status until known; live → sent recorded; never sent twice.
#[tokio::test(start_paused = true)]
async fn unknown_outcome_resolves_to_live() {
    let status = VecDeque::from([
        Status::Unreachable,
        Status::NotFound,
        Status::Live {
            exchange_order_id: "x-9".into(),
        },
    ]);
    let (o, f) = orders(Fake {
        send: Sent::Unknown,
        status: Mutex::new(status),
        ..Fake::default()
    });
    let a = o.handle(caller(), order()).await;
    assert_eq!(
        outcome(&a),
        &OrderOutcome::Sent {
            exchange_order_id: "x-9".into()
        }
    );
    assert_eq!(f.count("send:"), 1);
    assert_eq!(f.count("status"), 3);
}

// §23.4: "not found" counts as refused only after it repeats for the settle window; callers waiting past their
// deadline get 503 OutcomeUnknown meanwhile, and a later retry with the same key gets the final answer.
#[tokio::test(start_paused = true)]
async fn unknown_outcome_not_found_past_settle_window() {
    let cfg = OrderConfig {
        answer_deadline: Duration::from_secs(5),
        ..OrderConfig::default()
    };
    let status = VecDeque::from([Status::NotFound]);
    let (o, f) = orders_with(
        Fake {
            send: Sent::Unknown,
            status: Mutex::new(status),
            ..Fake::default()
        },
        cfg,
    );
    assert_eq!(
        api_code(&o.handle(caller(), order()).await),
        ApiErrorCode::OutcomeUnknown
    );
    assert_eq!(
        f.count("refused"),
        0,
        "not refused before the settle window"
    );
    let retry = o.handle(caller(), order()).await; // joins the running resolution
    assert_eq!(api_code(&retry), ApiErrorCode::OutcomeUnknown);
    settled(&o).await;
    let later = o.handle(caller(), order()).await; // answered from the records
    assert_eq!(
        refusal(&later),
        RefusalReason::ExchangeRejected {
            code: "not_found".into()
        }
    );
    assert_eq!(f.count("send:"), 1);
    assert_eq!(f.count("sign"), 1);
}

// §23.4: an unreachable exchange restarts the settle window (only consecutive "not found" counts).
#[tokio::test(start_paused = true)]
async fn unreachable_resets_the_settle_window() {
    let cfg = OrderConfig {
        backoff_start: Duration::from_millis(600),
        backoff_max: Duration::from_millis(600),
        ..OrderConfig::default()
    };
    let status = VecDeque::from([
        Status::NotFound,
        Status::Unreachable,
        Status::NotFound,
        Status::Live {
            exchange_order_id: "x-2".into(),
        },
    ]);
    let (o, _) = orders_with(
        Fake {
            settle: Duration::from_secs(1),
            send: Sent::Unknown,
            status: Mutex::new(status),
            ..Fake::default()
        },
        cfg,
    );
    assert_eq!(
        outcome(&o.handle(caller(), order()).await),
        &OrderOutcome::Sent {
            exchange_order_id: "x-2".into()
        }
    );
}

// §23.5: concurrent duplicates with the same (tenant, key_ref, request_id) run once and get the same answer.
#[tokio::test(start_paused = true)]
async fn duplicate_requests_are_single_flighted() {
    let (o, f) = orders(Fake {
        send_delay: Duration::from_secs(2),
        ..Fake::default()
    });
    let (a, b) = tokio::join!(o.handle(caller(), order()), o.handle(caller(), order()));
    assert_eq!(a, b);
    assert_eq!(f.count("send:"), 1);
    assert_eq!(f.count("prior"), 1);
}

// §23.5: the key includes key_ref: the same request_id on another key is a different order.
#[tokio::test(start_paused = true)]
async fn key_includes_key_ref() {
    let (o, f) = orders(Fake {
        send_delay: Duration::from_secs(1),
        ..Fake::default()
    });
    let other = OrderRequest {
        key_ref: Hash32::of(b"other key"),
        ..order()
    };
    let (a, b) = tokio::join!(o.handle(caller(), order()), o.handle(caller(), other));
    assert!(a.is_ok() && b.is_ok());
    assert_eq!(f.count("send:"), 2);
}

// §23.5 (audit rank 22): the key includes the tenant. One key attached to two tenants, the same key_ref and
// request_id from tenants A and B: B never joins A's in-flight order; each is looked up, checked and sent on its own.
#[tokio::test(start_paused = true)]
async fn key_includes_tenant() {
    let (o, f) = orders(Fake {
        send_delay: Duration::from_secs(1),
        ..Fake::default()
    });
    let b = OrderRequest {
        tenant: Hash32::of(b"tenant B"),
        ..order()
    };
    assert_ne!(b.tenant, order().tenant);
    let (ra, rb) = tokio::join!(o.handle(caller(), order()), o.handle(caller(), b));
    assert!(ra.is_ok() && rb.is_ok(), "{ra:?} {rb:?}");
    assert_eq!(f.count("prior"), 2, "each tenant's order is looked up");
    assert_eq!(f.count("check:"), 2, "each tenant's order is checked");
    assert_eq!(f.count("send:"), 2, "B never joins A's order");
}

// §14.6: a repeated request_id is never sent twice: after the first completes, the answer comes from the records.
#[tokio::test(start_paused = true)]
async fn repeated_request_is_answered_from_records() {
    let (o, f) = orders(Fake::default());
    let first = o.handle(caller(), order()).await;
    settled(&o).await;
    let again = o.handle(caller(), order()).await;
    assert_eq!(first, again);
    assert_eq!(f.count("send:"), 1);
    assert_eq!(f.count("sign"), 1);
}

// A request_id already decided for a different order is a 409 RequestIdConflict (FORMATS §40.1), with no side effect.
#[tokio::test(start_paused = true)]
async fn reused_request_id_with_other_order_is_a_conflict() {
    let (o, f) = orders(Fake::default());
    o.handle(caller(), order()).await.unwrap();
    settled(&o).await;
    let other = OrderRequest {
        symbol: "linear:ETHUSDT".into(),
        ..order()
    };
    assert_eq!(
        api_code(&o.handle(caller(), other).await),
        ApiErrorCode::RequestIdConflict
    );
    assert_eq!(f.count("send:"), 1);
}

// §23.5 after a restart: approved with no outcome → resolved through order_status with the RECORDED order (not the
// retry's body); never signed or sent again.
#[tokio::test(start_paused = true)]
async fn unresolved_approved_after_restart_is_resolved_not_resent() {
    let f = Fake {
        status: Mutex::new(VecDeque::from([Status::Live {
            exchange_order_id: "x-7".into(),
        }])),
        ..Fake::default()
    };
    let (o, f) = orders(restart_with_unresolved(f, &order(), 14));
    let a = o.handle(caller(), order()).await;
    assert_eq!(
        outcome(&a),
        &OrderOutcome::Sent {
            exchange_order_id: "x-7".into()
        }
    );
    let status = format!("status:{}", order().symbol);
    assert_eq!(f.events(), ["prior", status.as_str(), "sent:x-7"]);
}

// After a restart, a retry with the same key but a different body is a 409 RequestIdConflict (§40.1); the recorded
// order is not touched.
#[tokio::test(start_paused = true)]
async fn mismatched_retry_after_restart_is_a_conflict() {
    let (o, f) = orders(restart_with_unresolved(Fake::default(), &order(), 14));
    let other = OrderRequest {
        symbol: "linear:ETHUSDT".into(),
        ..order()
    };
    assert_eq!(
        api_code(&o.handle(caller(), other).await),
        ApiErrorCode::RequestIdConflict
    );
    assert_eq!(f.events(), ["prior"]);
}

// The checks and the approved write are serialised per tenant, so parallel orders cannot all
// pass the same daily turnover.
#[tokio::test(start_paused = true)]
async fn parallel_orders_cannot_overrun_turnover() {
    let f = Fake {
        turnover_limit: Some(1000),
        approved_delay: Duration::from_millis(500),
        ..Fake::default()
    };
    let (o, f) = orders(f);
    let (a, b) = tokio::join!(
        o.handle(caller(), order_n(1)),
        o.handle(caller(), order_n(2))
    );
    let refusals = [&a, &b]
        .iter()
        .filter(|x| matches!(outcome(x), OrderOutcome::Refused { .. }))
        .count();
    assert_eq!(refusals, 1, "{a:?} {b:?}");
    assert_eq!(f.count("send:"), 1);
    assert_eq!(f.count("refused:DailyTurnoverExceeded"), 1);
}

// A port that panics after the send frees the key; the retry resolves through order_status and
// never sends again.
#[tokio::test(start_paused = true)]
async fn panic_after_send_frees_the_key_and_never_resends() {
    let f = Fake {
        sent_panics_once: AtomicBool::new(true),
        status: Mutex::new(VecDeque::from([Status::Live {
            exchange_order_id: "x-1".into(),
        }])),
        ..Fake::default()
    };
    let (o, f) = orders(f);
    assert_eq!(
        api_code(&o.handle(caller(), order()).await),
        ApiErrorCode::OutcomeUnknown
    );
    settled(&o).await;
    let a = o.handle(caller(), order()).await;
    assert_eq!(
        outcome(&a),
        &OrderOutcome::Sent {
            exchange_order_id: "x-1".into()
        }
    );
    assert_eq!(f.count("send:"), 1);
    assert_eq!(f.count("sign"), 1);
}

// §23.4 + §40.2: request_id must be a lowercase canonical UUIDv7 (an RFC-variant v4 is refused); anything else is
// malformed and touches nothing.
#[tokio::test(start_paused = true)]
async fn non_canonical_request_id_is_malformed() {
    for rid in [
        "019AFC3E-0000-7000-8000-000000000001",
        "019afc3e000070008000000000000001",
        "{019afc3e-0000-7000-8000-000000000001}",
        "019afc3e-0000-7000-8000-00000000000g",
        "6f1c2a3e-0000-4000-8000-000000000001",
        "019afc3e-0000-7000-c000-000000000001",
        "",
    ] {
        let (o, f) = orders(Fake::default());
        let a = o
            .handle(
                caller(),
                OrderRequest {
                    request_id: rid.into(),
                    ..order()
                },
            )
            .await;
        assert_eq!(api_code(&a), ApiErrorCode::Malformed, "{rid}");
        assert!(f.events().is_empty());
    }
}

#[test]
fn client_order_id_is_the_32_hex_digits() {
    assert!(is_canonical_request_id(RID));
    assert_eq!(client_order_id(RID), "019afc3e000070008000000000000001");
    assert_eq!(client_order_id(RID).len(), 32);
    assert_eq!(uuid_v7_millis(RID), Some(0x019afc3e0000));
}

// §40.2: the request_id timestamp window is [00:00 UTC yesterday, now + 5 minutes], both ends inclusive.
#[test]
fn request_id_window_boundaries() {
    const DAY: i64 = 86_400_000;
    let start_yesterday = (NOW_MS.div_euclid(DAY) - 1) * DAY;
    assert!(request_id_in_window(&rid_at(start_yesterday), NOW_MS));
    assert!(!request_id_in_window(&rid_at(start_yesterday - 1), NOW_MS));
    assert!(request_id_in_window(&rid_at(NOW_MS + 300_000), NOW_MS));
    assert!(!request_id_in_window(&rid_at(NOW_MS + 300_001), NOW_MS));
    assert!(request_id_in_window(RID, NOW_MS));
}

// §40.2 + §47: a request_id outside the window is malformed. Only the read that supplied post-arrival AWS time ran;
// nothing was recorded, signed or sent.
#[tokio::test(start_paused = true)]
async fn request_id_outside_window_is_malformed() {
    for ms in [NOW_MS - 3 * 86_400_000, NOW_MS + 600_000] {
        let (o, f) = orders(Fake::default());
        let a = o
            .handle(
                caller(),
                OrderRequest {
                    request_id: rid_at(ms),
                    ..order()
                },
            )
            .await;
        assert_eq!(api_code(&a), ApiErrorCode::Malformed);
        assert_eq!(f.events(), ["prior", "refresh"]);
    }
}

// §47:the window check needs AWS time from a response received AFTER the request arrived. With no such
// response, the order is refused with 503 before anything is decided, even though an older trusted time exists.
#[tokio::test(start_paused = true)]
async fn no_post_arrival_aws_time_refuses_before_deciding() {
    let f = Fake {
        aws_time: None,
        ..Fake::default()
    };
    f.clock.observe_ms(NOW_MS); // an AWS response from before the request arrived
    let (o, f) = orders(f);
    let a = o.handle(caller(), order()).await;
    assert_eq!(api_code(&a), ApiErrorCode::Starting);
    assert_eq!(f.events(), ["prior", "refresh"]);
}

// §40.2 + §47: a failed freshness listing becomes a refusal record only after the window check
// passed on that listing's own AWS time. Out of the window → malformed; no time from it → 503; nothing recorded.
#[tokio::test(start_paused = true)]
async fn failed_listing_checks_the_window_before_recording() {
    let (o, f) = orders(Fake {
        refresh: Err(RefusalReason::S3Unavailable),
        ..Fake::default()
    });
    let a = o
        .handle(
            caller(),
            OrderRequest {
                request_id: rid_at(NOW_MS - 3 * 86_400_000),
                ..order()
            },
        )
        .await;
    assert_eq!(api_code(&a), ApiErrorCode::Malformed);
    assert_eq!(f.events(), ["prior", "refresh"]);

    let f = Fake {
        refresh: Err(RefusalReason::S3Unavailable),
        aws_time: None,
        ..Fake::default()
    };
    f.clock.observe_ms(NOW_MS); // another call's response: not this listing's time
    let (o, f) = orders(f);
    assert_eq!(
        api_code(&o.handle(caller(), order()).await),
        ApiErrorCode::Starting
    );
    assert_eq!(f.events(), ["prior", "refresh"]);
}

#[test]
fn order_config_is_validated() {
    assert!(OrderConfig::default().validate().is_ok());
    let bad = [
        OrderConfig {
            backoff_start: Duration::ZERO,
            ..OrderConfig::default()
        },
        OrderConfig {
            backoff_max: Duration::from_millis(1),
            ..OrderConfig::default()
        },
        OrderConfig {
            max_held_orders: 0,
            ..OrderConfig::default()
        },
        OrderConfig {
            max_uncertain: 0,
            ..OrderConfig::default()
        },
        OrderConfig {
            answer_deadline: Duration::ZERO,
            ..OrderConfig::default()
        },
    ];
    for c in bad {
        assert!(c.validate().is_err(), "{c:?}");
    }
}

// QA A2: a request that joins an in-flight order must carry the same order; otherwise 409 RequestIdConflict (§40.1), and the running order is
// untouched.
#[tokio::test(start_paused = true)]
async fn joiner_with_other_body_is_a_conflict() {
    let (o, f) = orders(Fake {
        send_delay: Duration::from_secs(2),
        ..Fake::default()
    });
    let other = OrderRequest {
        symbol: "linear:ETHUSDT".into(),
        ..order()
    };
    let (a, b) = tokio::join!(o.handle(caller(), order()), async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        o.handle(caller(), other).await
    });
    assert!(a.is_ok());
    assert_eq!(api_code(&b), ApiErrorCode::RequestIdConflict);
    assert_eq!(f.count("send:"), 1);
}

// QA A4: Orders refuses an invalid config at construction.
#[test]
fn orders_refuse_invalid_config() {
    let cfg = OrderConfig {
        backoff_start: Duration::ZERO,
        ..OrderConfig::default()
    };
    assert!(Orders::new(Arc::new(Fake::default()), cfg, TrustedClock::new()).is_err());
}

// §23.4 + §47:the settle window is measured in AWS time from reads after each "not found". If AWS
// time does not move, "not found" never counts as refused, however much enclave time passes: the order stays in
// flight (callers get OutcomeUnknown) and turnover stays counted.
#[tokio::test(start_paused = true)]
async fn settle_window_needs_aws_time_to_pass() {
    let cfg = OrderConfig {
        answer_deadline: Duration::from_secs(5),
        ..OrderConfig::default()
    };
    let f = Fake {
        settle: Duration::from_secs(1),
        aws_frozen: true,
        send: Sent::Unknown,
        status: Mutex::new(VecDeque::from([Status::NotFound])),
        ..Fake::default()
    };
    let (o, f) = orders_with(f, cfg);
    assert_eq!(
        api_code(&o.handle(caller(), order()).await),
        ApiErrorCode::OutcomeUnknown
    );
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(
        f.count("refused"),
        0,
        "never refused while AWS time stands still"
    );
    assert_eq!(o.in_flight(), 1);
    assert!(
        f.count("status") >= 2 && f.count("refresh") >= 3,
        "a read follows every not-found poll"
    );
}

// §23.4 + §47: after a restart, an unresolved order whose following reads bring no AWS time is never refused.
#[tokio::test(start_paused = true)]
async fn settle_window_without_aws_reads_never_refuses() {
    let cfg = OrderConfig {
        answer_deadline: Duration::from_secs(5),
        ..OrderConfig::default()
    };
    let f = Fake {
        settle: Duration::from_secs(1),
        aws_time: None,
        status: Mutex::new(VecDeque::from([Status::NotFound])),
        ..Fake::default()
    };
    let (o, f) = orders_with(restart_with_unresolved(f, &order(), 14), cfg);
    assert_eq!(
        api_code(&o.handle(caller(), order()).await),
        ApiErrorCode::OutcomeUnknown
    );
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(f.count("refused"), 0);
    assert_eq!(o.in_flight(), 1);
}

// §23.4 + §47: a "not found" counts only with the AWS time of the read that follows it. Responses
// to other AWS calls moving the shared clock far past the settle window never settle the order.
#[tokio::test(start_paused = true)]
async fn settle_window_ignores_other_calls_time() {
    let cfg = OrderConfig {
        answer_deadline: Duration::from_secs(5),
        ..OrderConfig::default()
    };
    let f = Fake {
        settle: Duration::from_secs(1),
        aws_time: None,
        status: Mutex::new(VecDeque::from([Status::NotFound])),
        ..Fake::default()
    };
    let (o, f) = orders_with(restart_with_unresolved(f, &order(), 14), cfg);
    let clock = f.clock.clone();
    tokio::spawn(async move {
        for i in 1..=600 {
            clock.observe_ms(NOW_MS + i * 1_000);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    assert_eq!(
        api_code(&o.handle(caller(), order()).await),
        ApiErrorCode::OutcomeUnknown
    );
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(f.count("refused"), 0);
    assert_eq!(o.in_flight(), 1);
}

// §23.4 + §47: T0 is the AWS time of the read after the first "not found", never an older running
// maximum. Boot-time AWS time is 10 minutes old; the reads bring [none, NOW, NOW + 1 s], then nothing: 1 s of the 30 s
// window has passed, so the order stays in flight.
#[tokio::test(start_paused = true)]
async fn settle_t0_is_from_a_read_after_the_first_not_found() {
    let cfg = OrderConfig {
        answer_deadline: Duration::from_secs(5),
        ..OrderConfig::default()
    };
    let f = Fake {
        aws_time: None,
        aws_script: Mutex::new(VecDeque::from([None, Some(NOW_MS), Some(NOW_MS + 1_000)])),
        status: Mutex::new(VecDeque::from([Status::NotFound])),
        ..Fake::default()
    };
    f.clock.observe_ms(NOW_MS - 600_000); // boot-time AWS time (the unseal's KMS answers)
    let (o, f) = orders_with(restart_with_unresolved(f, &order(), 14), cfg);
    assert_eq!(
        api_code(&o.handle(caller(), order()).await),
        ApiErrorCode::OutcomeUnknown
    );
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(f.count("refused"), 0);
    assert_eq!(o.in_flight(), 1);
}

// §23.4 + §47 (QA Q1): a read's Date shows when the read happened, not when the poll before it did. The host holds
// the second read for the whole window, so its Date says T0 + 30 s while the polls were one backoff apart. That must
// not settle the order: the deciding "not found" must be polled after that read, and here the exchange answers Live
// (the held order bytes went out meanwhile). Nothing is refused; the order is recorded as sent.
#[tokio::test(start_paused = true)]
async fn settle_is_decided_by_a_poll_after_the_window_read() {
    let cfg = OrderConfig {
        answer_deadline: Duration::from_secs(5),
        ..OrderConfig::default()
    };
    let f = Fake {
        aws_time: None,
        aws_script: Mutex::new(VecDeque::from([Some(NOW_MS), Some(NOW_MS + 30_000)])),
        status: Mutex::new(VecDeque::from([
            Status::NotFound,
            Status::NotFound,
            Status::Live {
                exchange_order_id: "x-late".into(),
            },
        ])),
        ..Fake::default()
    };
    let (o, f) = orders_with(restart_with_unresolved(f, &order(), 14), cfg);
    let a = o.handle(caller(), order()).await;
    assert_eq!(
        outcome(&a),
        &OrderOutcome::Sent {
            exchange_order_id: "x-late".into()
        }
    );
    assert_eq!(f.count("refused"), 0);
}

// §23.4 (QA Q1): once a read has shown the window over, the next "not found" refuses, without another read.
#[tokio::test(start_paused = true)]
async fn settle_refuses_on_the_poll_after_the_window_read() {
    let cfg = OrderConfig {
        answer_deadline: Duration::from_secs(5),
        ..OrderConfig::default()
    };
    let f = Fake {
        aws_time: None,
        aws_script: Mutex::new(VecDeque::from([Some(NOW_MS), Some(NOW_MS + 30_000)])),
        status: Mutex::new(VecDeque::from([Status::NotFound])),
        ..Fake::default()
    };
    let (o, f) = orders_with(restart_with_unresolved(f, &order(), 14), cfg);
    let a = o.handle(caller(), order()).await;
    assert_eq!(
        refusal(&a),
        RefusalReason::ExchangeRejected {
            code: "not_found".into()
        }
    );
    assert_eq!(
        f.count("status"),
        3,
        "two polls with reads, then the deciding poll"
    );
    assert_eq!(f.count("refresh"), 2);
}

// The key is marked before its first write, so a panic inside that write leaves it uncertain. While other
// writes are unsettled, a retry gets 503 and no second approval; once every write has landed and `prior` sees nothing,
// the order starts.
#[tokio::test(start_paused = true)]
async fn panic_in_first_write_leaves_the_key_uncertain() {
    let (o, f) = orders(Fake {
        approved_panics_once: AtomicBool::new(true),
        unsettled: AtomicBool::new(true),
        ..Fake::default()
    });
    assert!(
        o.handle(caller(), order()).await.is_err(),
        "the task panicked"
    );
    settled(&o).await;
    assert_eq!(o.uncertain(), 1);
    assert_eq!(
        api_code(&o.handle(caller(), order()).await),
        ApiErrorCode::LedgerUnavailable
    );
    settled(&o).await;
    assert_eq!(f.count("approved"), 1, "no second approval while unsettled");
    f.unsettled.store(false, Ordering::SeqCst);
    let a = o.handle(caller(), order()).await;
    assert_eq!(
        outcome(&a),
        &OrderOutcome::Sent {
            exchange_order_id: "x-1".into()
        }
    );
    settled(&o).await;
    assert_eq!(o.uncertain(), 0);
}

// A first write that fails before any record exists does not lock the key out for the boot. Every write has
// landed and `prior` sees nothing, so the retry starts the order.
#[tokio::test(start_paused = true)]
async fn lost_first_write_does_not_lock_the_key_out() {
    let (o, f) = orders(Fake {
        approved_lost: AtomicUsize::new(1),
        ..Fake::default()
    });
    assert_eq!(
        api_code(&o.handle(caller(), order()).await),
        ApiErrorCode::LedgerUnavailable
    );
    settled(&o).await;
    assert_eq!(o.uncertain(), 1);
    let a = o.handle(caller(), order()).await;
    assert_eq!(
        outcome(&a),
        &OrderOutcome::Sent {
            exchange_order_id: "x-1".into()
        }
    );
    assert_eq!(f.count("approved"), 2);
    settled(&o).await;
    assert_eq!(o.uncertain(), 0);
}

// At most `max_uncertain` keys are uncertain. While the set is full no new order starts (503, nothing checked or
// recorded); once every write has landed, keys without a running task are released and orders start again.
#[tokio::test(start_paused = true)]
async fn uncertain_set_is_bounded() {
    let cfg = OrderConfig {
        max_uncertain: 1,
        ..OrderConfig::default()
    };
    let f = Fake {
        approved_lost: AtomicUsize::new(1),
        unsettled: AtomicBool::new(true),
        ..Fake::default()
    };
    let (o, f) = orders_with(f, cfg);
    assert_eq!(
        api_code(&o.handle(caller(), order_n(1)).await),
        ApiErrorCode::LedgerUnavailable
    );
    settled(&o).await;
    assert_eq!(o.uncertain(), 1);
    let before = f.events().len();
    assert_eq!(
        api_code(&o.handle(caller(), order_n(2)).await),
        ApiErrorCode::LedgerUnavailable
    );
    settled(&o).await;
    assert_eq!(
        f.events()[before..],
        ["prior"],
        "nothing checked or recorded"
    );
    f.unsettled.store(false, Ordering::SeqCst);
    let a = o.handle(caller(), order_n(2)).await;
    assert_eq!(
        outcome(&a),
        &OrderOutcome::Sent {
            exchange_order_id: "x-1".into()
        }
    );
    settled(&o).await;
    assert_eq!(
        o.uncertain(),
        0,
        "order 1's key has no record and was released"
    );
}

// QA A3: the tenant-lock map holds only tenants with an order in flight, whatever tenant ids requests name: entries
// go when the order is approved or refused.
#[tokio::test(start_paused = true)]
async fn tenant_locks_are_released() {
    for check in [
        Ok(Decimal("640".into())),
        Err(RefusalReason::DailyTurnoverExceeded),
    ] {
        let (o, _f) = orders(Fake {
            check,
            approved_delay: Duration::from_secs(1),
            ..Fake::default()
        });
        for n in 1..=20u32 {
            let _ = o
                .handle(
                    caller(),
                    OrderRequest {
                        tenant: Hash32::of(&n.to_be_bytes()),
                        ..order_n(n)
                    },
                )
                .await;
        }
        let busy = o.clone();
        let held = tokio::spawn(async move { busy.handle(caller(), order_n(99)).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(o.tenant_locks() <= 1, "only the order in flight");
        let _ = held.await;
        settled(&o).await;
        assert_eq!(o.tenant_locks(), 0);
    }
}

// ---- proposed (audit 3b-1) ----

// QA A3 + F2: freeing a tenant's lock entry must never let two orders of one tenant decide at once. C arrives after A
// released the lock while B still waits: C must queue behind B, so the turnover check sees B's approval.
#[tokio::test(start_paused = true)]
async fn tenant_lock_entry_outlives_its_waiters() {
    let (o, f) = orders(Fake {
        turnover_limit: Some(1500),
        approved_delay: Duration::from_millis(500),
        ..Fake::default()
    });
    let (a, b, c) = tokio::join!(
        o.handle(caller(), order_n(1)),
        async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            o.handle(caller(), order_n(2)).await
        },
        async {
            tokio::time::sleep(Duration::from_millis(600)).await;
            o.handle(caller(), order_n(3)).await
        },
    );
    assert!(matches!(outcome(&a), OrderOutcome::Sent { .. }), "{a:?}");
    assert!(matches!(outcome(&b), OrderOutcome::Sent { .. }), "{b:?}");
    assert_eq!(refusal(&c), RefusalReason::DailyTurnoverExceeded);
    assert_eq!(f.count("send:"), 2);
    settled(&o).await;
    assert_eq!(o.tenant_locks(), 0);
}

// Another order's settle never releases a key whose task is still running (its first write may be queued yet).
#[tokio::test(start_paused = true)]
async fn settle_keeps_keys_whose_task_is_running() {
    let (o, f) = orders(Fake {
        approved_fails: true,
        approved_delay: Duration::from_secs(1),
        ..Fake::default()
    });
    let other = OrderRequest {
        tenant: Hash32::of(b"another tenant"),
        ..order_n(2)
    };
    let (a, _) = tokio::join!(o.handle(caller(), order_n(1)), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        o.handle(caller(), other).await
    });
    assert_eq!(api_code(&a), ApiErrorCode::LedgerUnavailable);
    settled(&o).await;
    assert_eq!(
        api_code(&o.handle(caller(), order_n(1)).await),
        ApiErrorCode::LedgerUnavailable,
        "order 1's approval is queued: no second order"
    );
    settled(&o).await;
    assert_eq!(f.count("approved"), 2, "one approval per key");
}

// On the refusal path: a panic inside the refused write leaves the key uncertain (503, nothing re-decided while
// writes are unsettled); a refusal that lands clears its key at once.
#[tokio::test(start_paused = true)]
async fn refused_write_marks_and_clears_its_key() {
    let (o, f) = orders(Fake {
        check: Err(RefusalReason::OrderTooLarge),
        refused_panics_once: AtomicBool::new(true),
        unsettled: AtomicBool::new(true),
        ..Fake::default()
    });
    assert!(
        o.handle(caller(), order()).await.is_err(),
        "the task panicked"
    );
    settled(&o).await;
    assert_eq!(o.uncertain(), 1);
    assert_eq!(
        api_code(&o.handle(caller(), order()).await),
        ApiErrorCode::LedgerUnavailable
    );
    settled(&o).await;
    assert_eq!(f.count("refused:"), 1, "nothing re-decided while unsettled");

    let (o, _f) = orders(Fake {
        check: Err(RefusalReason::OrderTooLarge),
        unsettled: AtomicBool::new(true),
        ..Fake::default()
    });
    assert_eq!(
        refusal(&o.handle(caller(), order()).await),
        RefusalReason::OrderTooLarge
    );
    settled(&o).await;
    assert_eq!(o.uncertain(), 0, "a landed refusal clears its key");
}

// §61.2 + §64.7: a derivative order is two signatures (set-leverage, then the order). Every receipt is recorded, in
// order, before anything is sent.
#[tokio::test(start_paused = true)]
async fn every_kms_receipt_is_recorded_before_the_send() {
    let (o, f) = orders(Fake {
        kms: Kms::TwoCalls,
        ..Fake::default()
    });
    let a = o.handle(caller(), order()).await;
    assert!(matches!(outcome(&a), OrderOutcome::Sent { .. }));
    let events = f.events();
    let pos = |p: &str| events.iter().position(|e| e == p).unwrap();
    assert!(pos("kms_call:lev-1") < pos("kms_call:ord-1"));
    let send = events.iter().position(|e| e.starts_with("send:")).unwrap();
    assert!(pos("kms_call:ord-1") < send);
}

// §61.13 + §64.7: when signing fails after set-leverage was answered and the order's call was lost, both receipts
// are recorded (the lost one too), and the order is refused KmsUnavailable with nothing sent.
#[tokio::test(start_paused = true)]
async fn failed_signing_records_every_receipt() {
    let (o, f) = orders(Fake {
        kms: Kms::LeverageThenLost,
        ..Fake::default()
    });
    let a = o.handle(caller(), order()).await;
    assert_eq!(refusal(&a), RefusalReason::KmsUnavailable);
    assert_eq!(f.count("kms_call:lev-1"), 1);
    assert_eq!(f.count("kms_call:lost:nonce-2"), 1);
    assert_eq!(f.count("send"), 0);
}

// §14.2 + §64.7: a signature without a KMS receipt is never sent; the order is refused and
// un-counted like a failed signing.
#[tokio::test]
async fn signed_without_receipt_is_never_sent() {
    let (o, f) = orders(Fake {
        kms: Kms::SignedNoReceipt,
        ..Fake::default()
    });
    let a = o.handle(caller(), order()).await;
    assert_eq!(refusal(&a), RefusalReason::KmsUnavailable);
    assert_eq!(f.count("send"), 0);
}

// An adapter's settle window is clamped. Zero would refuse after two "not found" polls; it is
// held to MIN_SETTLE_WINDOW. An endless one is held to MAX_SETTLE_WINDOW, so the in-flight slot is freed.
#[tokio::test(start_paused = true)]
async fn absurd_settle_windows_are_clamped() {
    let cfg = OrderConfig {
        answer_deadline: Duration::from_secs(1),
        ..OrderConfig::default()
    };
    for (settle, quiet, after) in [
        (Duration::ZERO, Duration::from_secs(3), MIN_SETTLE_WINDOW),
        (Duration::MAX, Duration::from_secs(400), MAX_SETTLE_WINDOW),
    ] {
        let f = Fake {
            settle,
            status: Mutex::new(VecDeque::from([Status::NotFound])),
            ..Fake::default()
        };
        let (o, f) = orders_with(restart_with_unresolved(f, &order(), 14), cfg.clone());
        assert_eq!(
            api_code(&o.handle(caller(), order()).await),
            ApiErrorCode::OutcomeUnknown
        );
        tokio::time::sleep(quiet).await;
        assert_eq!(
            f.count("refused"),
            0,
            "{settle:?}: inside the clamped window"
        );
        tokio::time::sleep(after).await;
        settled(&o).await;
        assert_eq!(f.count("refused:ExchangeRejected"), 1, "{settle:?}");
    }
}

// §23.4 + §57.6 + §64.4: the settle window is the adapter's, per order. Coinbase's is 100 s: "not found" for 60 s of
// AWS time is not yet refused (a global 30 s would have refused it); past 100 s it is.
#[tokio::test(start_paused = true)]
async fn settle_window_comes_from_the_adapter() {
    let cfg = OrderConfig {
        answer_deadline: Duration::from_secs(5),
        ..OrderConfig::default()
    };
    let f = Fake {
        settle: Duration::from_secs(100),
        status: Mutex::new(VecDeque::from([Status::NotFound])),
        ..Fake::default()
    };
    let (o, f) = orders_with(restart_with_unresolved(f, &order(), 14), cfg);
    assert_eq!(
        api_code(&o.handle(caller(), order()).await),
        ApiErrorCode::OutcomeUnknown
    );
    // Audit rank 9: AWS reads at +31, +60 and +99 s still leave it in flight; no refused record.
    for (step, at) in [(31, 31), (29, 60), (39, 99)] {
        tokio::time::sleep(Duration::from_secs(step)).await;
        assert_eq!(
            f.count("refused"),
            0,
            "inside the adapter's 100 s at +{at} s"
        );
        assert_eq!(o.in_flight(), 1, "still in flight at +{at} s");
    }
    settled(&o).await;
    assert_eq!(f.count("refused:ExchangeRejected"), 1, "after 100 s");
}

// §64.2: every order re-checks its caller's certificate at the order's own trusted now. Expired
// (exactly, no lead) or not yet valid (beyond the mTLS lead) → 503 Starting, and nothing is recorded or signed. A
// notBefore within the lead is accepted.
#[tokio::test]
async fn orders_recheck_the_caller_certificate_at_trusted_now() {
    let now_s = NOW_MS / 1000;
    for (cert, ok) in [
        (
            CallerCert {
                not_before: now_s - 3600,
                not_after: now_s - 1,
            },
            false,
        ),
        (
            CallerCert {
                not_before: now_s + 3600,
                not_after: now_s + 7200,
            },
            false,
        ),
        (
            CallerCert {
                not_before: now_s + 30,
                not_after: now_s + 3600,
            },
            true,
        ),
    ] {
        let (o, f) = orders(Fake::default());
        let a = o.handle(cert, order()).await;
        if ok {
            assert!(a.is_ok(), "{cert:?}: {a:?}");
        } else {
            assert_eq!(api_code(&a), ApiErrorCode::Starting, "{cert:?}");
            assert_eq!(f.count("approved"), 0, "{cert:?}: nothing recorded");
            assert_eq!(f.count("refused"), 0, "{cert:?}");
            assert_eq!(f.count("sign"), 0, "{cert:?}");
        }
    }
}

// §55.2: a send that never left the box (box-ex NotSent) is refused as ExchangeUnavailable, and the refusal is
// recorded so turnover un-counts the approved notional.
#[tokio::test]
async fn not_sent_orders_are_refused_and_uncounted() {
    let (o, f) = orders(Fake {
        send: Sent::NotSent,
        ..Fake::default()
    });
    let a = o.handle(caller(), order()).await;
    assert_eq!(refusal(&a), RefusalReason::ExchangeUnavailable);
    assert_eq!(f.count("refused:ExchangeUnavailable"), 1);
}

// ---- the fair queue ----

fn order_for(tenant: &str, n: u32) -> OrderRequest {
    OrderRequest {
        tenant: Hash32::of(tenant.as_bytes()),
        ..order_n(n)
    }
}

/// Sends orders `ns` of one tenant at once, in that order.
fn burst(
    o: &Orders<Fake>,
    tenant: &str,
    ns: std::ops::RangeInclusive<u32>,
) -> Vec<tokio::task::JoinHandle<Answer>> {
    ns.map(|n| {
        let (o, req) = (o.clone(), order_for(tenant, n));
        tokio::spawn(async move { o.handle(caller(), req).await })
    })
    .collect()
}

async fn answers(tasks: Vec<tokio::task::JoinHandle<Answer>>) -> Vec<Answer> {
    let mut out = Vec::new();
    for t in tasks {
        out.push(t.await.unwrap());
    }
    out
}

/// Every task has ended and nothing is left in the maps.
async fn nothing_left(o: &Orders<Fake>) {
    settled(o).await;
    assert_eq!(o.in_flight(), 0);
    assert_eq!(o.tenant_locks(), 0);
}

// The ceiling follows the body limit, and the HTTP layer's own cap stays above it.
#[test]
fn the_memory_ceiling_follows_the_body_limit() {
    let limits = box_main::config::Limits::default();
    assert_eq!(max_held_orders(limits.max_body_bytes), 4096);
    assert_eq!(OrderConfig::default().max_held_orders, 4096);
    assert_eq!(max_held_orders(1), 4096);
    assert_eq!(max_held_orders(1024 * 1024), 275);
    assert!(limits.max_detached_orders > max_held_orders(1));
}

// There is no box-wide limit on orders at work: 1000 at once, from four tenants, all complete.
#[tokio::test(start_paused = true)]
async fn a_thousand_orders_at_once_all_complete() {
    let (o, f) = orders(Fake {
        approved_delay: Duration::from_millis(1),
        send_delay: Duration::from_secs(5),
        ..Fake::default()
    });
    let mut tasks = Vec::new();
    for t in ["a", "b", "c", "d"] {
        tasks.extend(burst(&o, t, 1..=250));
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(f.count("send:"), 1000, "all sends are out at the same time");
    for a in answers(tasks).await {
        assert!(matches!(outcome(&a), OrderOutcome::Sent { .. }), "{a:?}");
    }
    nothing_left(&o).await;
}

// A long line of one tenant does not delay another tenant's order.
#[tokio::test(start_paused = true)]
async fn one_tenants_burst_does_not_delay_another() {
    let (o, _f) = orders(Fake {
        approved_delay: Duration::from_millis(1),
        ..Fake::default()
    });
    let a = burst(&o, "a", 1..=3000);
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(o.in_flight() > 2900, "a's orders are waiting");
    let t0 = tokio::time::Instant::now();
    let b = o.handle(caller(), order_for("b", 1)).await;
    assert!(matches!(outcome(&b), OrderOutcome::Sent { .. }), "{b:?}");
    assert!(t0.elapsed() < Duration::from_millis(20));
    assert!(o.in_flight() > 2900, "a's orders still wait");
    assert!(answers(a).await.iter().all(|x| x.is_ok()));
    nothing_left(&o).await;
}

// Within one tenant: first in, first out.
#[tokio::test(start_paused = true)]
async fn a_tenants_orders_start_in_arrival_order() {
    let (o, f) = orders(Fake {
        approved_delay: Duration::from_millis(10),
        ..Fake::default()
    });
    // Arrival order, not request_id order.
    let mut tasks = burst(&o, "a", 51..=100);
    tasks.extend(burst(&o, "a", 1..=50));
    assert!(answers(tasks).await.iter().all(|x| x.is_ok()));
    let sends: Vec<String> = f
        .events()
        .into_iter()
        .filter(|e| e.starts_with("send:"))
        .collect();
    let want: Vec<String> = (51..=100)
        .chain(1..=50)
        .map(|n| format!("send:signed {}", order_n(n).request_id))
        .collect();
    assert_eq!(sends, want);
    nothing_left(&o).await;
}

// At the memory ceiling the tenant with the most orders gets the 503; tenants with few still get in, at the cost of the
// longest line's newest order.
#[tokio::test(start_paused = true)]
async fn the_ceiling_refuses_the_biggest_tenant() {
    let cfg = OrderConfig {
        max_held_orders: 8,
        ..OrderConfig::default()
    };
    let (o, f) = orders_with(
        Fake {
            approved_delay: Duration::from_secs(1),
            ..Fake::default()
        },
        cfg,
    );
    // 7 of 8 places; the last one is kept for other tenants.
    let a = burst(&o, "a", 1..=12);
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(o.in_flight(), 7);
    // b's first order takes the last place, its second one the place of a's newest waiting order (7).
    let b = burst(&o, "b", 1..=2);
    let b = answers(b).await;
    assert!(b.iter().all(|x| x.is_ok()), "{b:?}");
    for (i, x) in answers(a).await.iter().enumerate() {
        if i < 6 {
            assert!(x.is_ok(), "order {}: {x:?}", i + 1);
        } else {
            assert_eq!(api_code(x), ApiErrorCode::Starting, "order {}", i + 1);
        }
    }
    assert_eq!(f.count("prior"), 8, "a refused order did nothing");
    assert_eq!(f.count("send:"), 8);
    nothing_left(&o).await;
}

// Orders with an unknown outcome stay held, do not keep their tenant's turn, and cannot fill the box for others.
#[tokio::test(start_paused = true)]
async fn unresolved_orders_leave_room_for_other_tenants() {
    let cfg = OrderConfig {
        max_held_orders: 8,
        answer_deadline: Duration::from_secs(5),
        ..OrderConfig::default()
    };
    let (o, f) = orders_with(
        Fake {
            send: Sent::Unknown,
            ..Fake::default()
        },
        cfg,
    );
    for x in answers(burst(&o, "a", 1..=7)).await {
        assert_eq!(api_code(&x), ApiErrorCode::OutcomeUnknown);
    }
    assert_eq!(f.count("send:"), 7);
    let x = o.handle(caller(), order_for("a", 8)).await;
    assert_eq!(api_code(&x), ApiErrorCode::Starting);
    let x = o.handle(caller(), order_for("b", 1)).await;
    assert_eq!(api_code(&x), ApiErrorCode::OutcomeUnknown, "b's was sent");
    assert_eq!(f.count("send:"), 8);
}

// A retry that resolves an earlier approval gives the turn up: the tenant's next order does not wait for it.
#[tokio::test(start_paused = true)]
async fn resolving_does_not_hold_the_turn() {
    let (o, _f) = orders(restart_with_unresolved(Fake::default(), &order_n(1), 14));
    let resolving = o.clone();
    let first = tokio::spawn(async move { resolving.handle(caller(), order_n(1)).await });
    tokio::time::sleep(Duration::from_millis(10)).await;
    let t0 = tokio::time::Instant::now();
    let b = o.handle(caller(), order_n(2)).await;
    assert!(matches!(outcome(&b), OrderOutcome::Sent { .. }), "{b:?}");
    assert!(t0.elapsed() < Duration::from_secs(1));
    assert_eq!(
        api_code(&first.await.unwrap()),
        ApiErrorCode::OutcomeUnknown
    );
}

// An order still waiting at its deadline is answered "retry", never starts and leaves no record.
#[tokio::test(start_paused = true)]
async fn an_order_past_its_deadline_never_starts() {
    let cfg = OrderConfig {
        answer_deadline: Duration::from_secs(2),
        ..OrderConfig::default()
    };
    let (o, f) = orders_with(
        Fake {
            approved_delay: Duration::from_secs(3),
            ..Fake::default()
        },
        cfg,
    );
    let t0 = tokio::time::Instant::now();
    let x = answers(burst(&o, "a", 1..=3)).await;
    assert!(t0.elapsed() < Duration::from_millis(2100));
    assert_eq!(api_code(&x[0]), ApiErrorCode::OutcomeUnknown, "it runs");
    assert_eq!(api_code(&x[1]), ApiErrorCode::Starting);
    assert_eq!(api_code(&x[2]), ApiErrorCode::Starting);
    nothing_left(&o).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(f.count("prior"), 1);
    assert_eq!(f.count("approved"), 1);
    assert_eq!(f.count("send:"), 1);
    assert_eq!(o.uncertain(), 0);
    let records = f.decided.lock().unwrap();
    assert!(records.contains_key(&Fake::key(&order_for("a", 1))));
    assert_eq!(records.len(), 1);
}

// The turn comes free around the waiting order's deadline: whoever wins, an order answered "not started" did nothing,
// and one that started is not answered so.
#[tokio::test(start_paused = true)]
async fn a_turn_at_the_deadline_is_unambiguous() {
    for ms in 1990..=2010 {
        let cfg = OrderConfig {
            answer_deadline: Duration::from_millis(2000),
            ..OrderConfig::default()
        };
        let (o, f) = orders_with(
            Fake {
                approved_delay: Duration::from_millis(ms),
                ..Fake::default()
            },
            cfg,
        );
        let x = answers(burst(&o, "a", 1..=2)).await;
        nothing_left(&o).await;
        let started = api_code(&x[1]) != ApiErrorCode::Starting;
        assert_eq!(f.count("approved"), 1 + usize::from(started), "{ms} ms");
        assert_eq!(f.count("send:"), 1 + usize::from(started), "{ms} ms");
    }
}

// A duplicate of a waiting order joins it; another body under the same key is a conflict and leaves it alone.
#[tokio::test(start_paused = true)]
async fn a_duplicate_joins_a_waiting_order() {
    let (o, f) = orders(Fake {
        approved_delay: Duration::from_secs(1),
        ..Fake::default()
    });
    let mut tasks = burst(&o, "a", 1..=2);
    tasks.extend(burst(&o, "a", 2..=2));
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(o.in_flight(), 2);
    let other = OrderRequest {
        symbol: "linear:ETHUSDT".into(),
        ..order_for("a", 2)
    };
    let x = o.handle(caller(), other).await;
    assert_eq!(api_code(&x), ApiErrorCode::RequestIdConflict);
    let x = answers(tasks).await;
    assert!(x.iter().all(|a| a.is_ok()), "{x:?}");
    assert_eq!(x[1], x[2]);
    assert_eq!(f.count("prior"), 2);
    assert_eq!(f.count("send:"), 2);
    nothing_left(&o).await;
}

// A panic in one order's pipeline frees its turn and its place: the orders behind it run.
#[tokio::test(start_paused = true)]
async fn a_panic_frees_the_turn() {
    let (o, f) = orders(Fake {
        approved_delay: Duration::from_secs(1),
        approved_panics_once: AtomicBool::new(true),
        ..Fake::default()
    });
    let x = answers(burst(&o, "a", 1..=3)).await;
    assert_eq!(api_code(&x[0]), ApiErrorCode::OutcomeUnknown);
    assert!(x[1].is_ok() && x[2].is_ok(), "{x:?}");
    assert_eq!(f.count("send:"), 2);
    nothing_left(&o).await;
}

// ---------------------------------------------------------------- what a 503 says about the order

fn never_sent(a: &Answer) -> bool {
    a.as_ref().unwrap_err().never_sent
}

// The first attempt ends before anything was signed: the 503 says so. The retry finds the key uncertain: it does not.
#[tokio::test(start_paused = true)]
async fn only_an_attempt_that_ends_unsigned_with_no_record_says_never_sent() {
    let (o, f) = orders(Fake {
        approved_fails: true,
        unsettled: AtomicBool::new(true),
        ..Fake::default()
    });
    let a = o.handle(caller(), order()).await;
    assert_eq!(api_code(&a), ApiErrorCode::LedgerUnavailable);
    assert!(never_sent(&a));
    settled(&o).await;
    let a = o.handle(caller(), order()).await;
    assert_eq!(api_code(&a), ApiErrorCode::LedgerUnavailable);
    assert!(!never_sent(&a));
    assert_eq!(f.count("sign"), 0);

    let (o, f) = orders(Fake {
        check: Err(RefusalReason::OrderTooLarge),
        refused_fails: AtomicUsize::new(1),
        ..Fake::default()
    });
    let a = o.handle(caller(), order()).await;
    assert_eq!(api_code(&a), ApiErrorCode::LedgerUnavailable);
    assert!(never_sent(&a));
    assert_eq!(f.count("sign"), 0);

    let (o, _) = orders(Fake::default());
    let expired = CallerCert {
        not_before: 0,
        not_after: 1,
    };
    let a = o.handle(expired, order()).await;
    assert_eq!(api_code(&a), ApiErrorCode::Starting);
    assert!(never_sent(&a));
}

// An order that may be live (the exchange can't be asked), its first answer lost. Whatever keeps the box from resolving the retry, its 503 never says
// that nothing was sent.
#[tokio::test(start_paused = true)]
async fn a_retry_of_an_order_that_may_be_live_never_says_never_sent() {
    let (o, f) = orders(Fake {
        send: Sent::Unknown,
        ..Fake::default()
    });
    for _ in 0..2 {
        let a = o.handle(caller(), order()).await;
        assert_eq!(api_code(&a), ApiErrorCode::OutcomeUnknown);
        assert!(!never_sent(&a));
    }
    assert_eq!(f.count("send"), 1);

    // The box restarts: its records can't be read; then they can, but the order is not resolved in time.
    let (o, f) = orders(Fake {
        prior_down: true,
        ..Fake::default()
    });
    let a = o.handle(caller(), order()).await;
    assert_eq!(api_code(&a), ApiErrorCode::LedgerUnavailable);
    assert!(!never_sent(&a));
    assert_eq!(f.count("sign"), 0);
    let (o, f) = orders(restart_with_unresolved(Fake::default(), &order(), 14));
    let a = o.handle(caller(), order()).await;
    assert_eq!(api_code(&a), ApiErrorCode::OutcomeUnknown);
    assert!(!never_sent(&a));
    assert_eq!(f.count("sign"), 0);
}

// Without this request's own AWS time the id may be older than the records the box still has; an id that is older has
// none to find.
#[tokio::test(start_paused = true)]
async fn an_id_the_records_may_not_cover_never_says_never_sent() {
    let (o, _) = orders(Fake {
        aws_time: None,
        ..Fake::default()
    });
    let a = o.handle(caller(), order()).await;
    assert_eq!(api_code(&a), ApiErrorCode::Starting);
    assert!(!never_sent(&a));
    let (o, _) = orders(Fake::default());
    let old = OrderRequest {
        request_id: rid_at(NOW_MS - 3 * 86_400_000),
        ..order()
    };
    let a = o.handle(caller(), old).await;
    assert_eq!(api_code(&a), ApiErrorCode::Malformed);
    assert!(!never_sent(&a));
}
