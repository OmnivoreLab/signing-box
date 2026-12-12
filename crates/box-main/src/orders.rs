//! The order path (FORMATS §14 as refined by §23). box-main owns the sequence; the box crates provide the steps
//! through [`OrderPorts`].
//!
//! 1. Single flight per `(tenant, key_ref, request_id)` (§23.5): a concurrent duplicate joins the running request.
//! 2. Earlier decision in the box's own records → answer from it, if the retry carries the same order (its canonical
//!    hash equals the recorded `order_hash`; otherwise 400). An `approved` with no outcome is resolved through
//!    `order_status` with the RECORDED order and version, never sent again (§14.6, §23.5).
//! 3. Freshness listing, then `rulebook_version_seen` must equal the box's version, else `RuleBookStale` (§9, §23.1).
//! 4. Checks → `refused` record, or `approved` record **before** anything is signed (§14.1). The checks and the
//!    approved write run under a per-tenant lock, so concurrent orders cannot all pass the same turnover. No record →
//!    HTTP 503 `LedgerUnavailable` and nothing else happens (§23.2).
//! 5. KMS → `KmsCall` record (with AWS's request id) before sending; that write failing → refuse `LedgerUnavailable`
//!    with the approved hash (§14.2, §23.2). KMS failing → `refused{KmsUnavailable}` (§23.3).
//! 6. Send. Accepted → `sent` record, retried until written; the answer is `sent` even while the write is retried,
//!    never `refused` (§14.4–5). Rejected → `refused{ExchangeRejected}`. Unknown → `order_status` until known; a
//!    caller still waiting at the deadline gets 503 `OutcomeUnknown` and the resolution continues (§23.4).
//!
//! Every write after an approval is retried until it lands; turnover stays counted meanwhile.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pb_formats::api::{ApiError, ApiErrorCode};
use pb_formats::canonical::canonical_hash;
use pb_formats::order::{OrderOutcome, OrderRequest, OrderResponse, RefusalReason};
use pb_formats::{Decimal, Hash32, KeyRef, TenantId, FORMAT_VERSION};
use tokio::sync::{watch, Semaphore};

use crate::ports::api_error;
use crate::trusted_time::TrustedClock;

/// The answer to one order request: a decided outcome, or an `ApiError` (400 / 503).
pub type Answer = Result<OrderResponse, ApiError>;

/// Idempotency key (§23.5).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OrderKey {
    pub tenant: TenantId,
    pub key_ref: KeyRef,
    pub request_id: String,
}

impl OrderKey {
    fn of(req: &OrderRequest) -> Self {
        OrderKey {
            tenant: req.tenant.clone(),
            key_ref: req.key_ref.clone(),
            request_id: req.request_id.clone(),
        }
    }
}

/// A ledger write (or read) that did not complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerDown;

/// What the box's own records say about this key.
#[derive(Clone, Debug, PartialEq)]
pub enum Prior {
    None,
    /// A final decision (`sent` or `refused`) exists for the order whose canonical hash is `order_hash`.
    Decided {
        response: OrderResponse,
        order_hash: Hash32,
    },
    /// `approved` exists with no outcome: the order may be live. The ledger keeps only the approved order's canonical
    /// hash (`order_hash`) and enforced `version`: a retry is resolved only if its body hashes to `order_hash`, so the
    /// body used for `order_status` and the outcome record is exactly the approved order (§23.5).
    Unresolved {
        approved_hash: Hash32,
        order_hash: Hash32,
        version: u64,
    },
}

/// The KMS step, with a receipt for EVERY KMS call it made, in order: answered, failed, or lost (reached or may have
/// reached AWS) (§61.1, §61.13, §64.7). A derivative order is two signatures, set-leverage then the order (§61.2).
pub enum Sign<P, R> {
    /// The exact exchange request(s) with their signatures attached. At least one receipt: a signed order with none is
    /// refused unsent.
    Signed(P, Vec<R>),
    /// KMS failed: nothing can be sent.
    Failed(Vec<R>),
}

/// The send step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sent {
    Accepted {
        exchange_order_id: String,
    },
    Rejected {
        code: String,
    },
    /// The bytes may have left; the exchange's answer was lost. An exchange "duplicate client order id" error also
    /// maps here, never to `Rejected` (the first copy may be live).
    Unknown,
    /// Nothing left the box (box-ex `NotSent`, §55.2): refused as ExchangeUnavailable and un-counted.
    NotSent,
}

/// The order's caller certificate validity, Unix seconds, from its mutual-TLS `PeerIdentity` (FORMATS §64.2): every
/// order re-checks it against its own trusted now, so a connection can't outlive its certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallerCert {
    pub not_before: i64,
    pub not_after: i64,
}

impl From<&box_transport::peer::PeerIdentity> for CallerCert {
    fn from(p: &box_transport::peer::PeerIdentity) -> Self {
        CallerCert {
            not_before: p.not_before,
            not_after: p.not_after,
        }
    }
}

impl CallerCert {
    /// Valid at `now_ms`: expiry is exact (no lead), while `notBefore` gets the mTLS clock's lead, as at the handshake.
    fn valid_at(&self, now_ms: i64) -> bool {
        let lead_ms = crate::trusted_time::MTLS_TIME_LEAD.as_millis() as i64;
        self.not_before.saturating_mul(1000) <= now_ms.saturating_add(lead_ms)
            && now_ms < self.not_after.saturating_mul(1000)
    }
}

/// `order_status(client_order_id)` (§23.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Live { exchange_order_id: String },
    Rejected { code: String },
    NotFound,
    Unreachable,
}

/// One freshness read (§45.4) with the AWS time it brought (§47).
#[derive(Clone, Debug)]
pub struct Refreshed {
    /// The rule-book version the box now enforces, or why the order is refused.
    pub outcome: Result<u64, RefusalReason>,
    /// The `Date` of the AWS response to the request this `refresh` call sent (if it sent several, e.g. pages, the
    /// latest response's); `None` if no response arrived (or it had no valid `Date`). Whatever the outcome: a listing
    /// that S3 answered with an error still brings its time.
    pub server_time_ms: Option<i64>,
}

/// The steps box-main wires from the box crates. Generic, `Send` futures, no runtime dependency.
///
/// Contract:
/// - `refresh` sends at least one new AWS request after it is called (never a cached or coalesced earlier listing)
///   and reports that response's `Date` (§47 "fresh after arrival": the request_id window and the settle window use
///   it).
/// - `prior` must include this boot's records that are signed but not yet landed in the ledger, so a retry never
///   misses an approval still queued in memory.
/// - `check` runs under a per-tenant lock that is held until `record_approved` returns: it sees every earlier
///   approval of the tenant.
/// - Writes are idempotent per (key, decision): calling `record_sent` or `record_refused` again for the same key and
///   decision returns the same record (signed once) and retries its delivery; it never signs a second record.
pub trait OrderPorts: Send + Sync + 'static {
    type Prepared: Send + 'static;
    type Receipt: Send + Sync + 'static;

    fn prior(&self, key: &OrderKey) -> impl Future<Output = Result<Prior, LedgerDown>> + Send;
    /// Freshness listing for the tenant's rule book and off switches: the version the box now enforces, and the AWS
    /// time of this listing.
    fn refresh(&self, req: &OrderRequest) -> impl Future<Output = Refreshed> + Send;
    /// Limits, attachment, off switch, AWS settings: the approved notional in USD, or a refusal.
    fn check(
        &self,
        req: &OrderRequest,
        version: u64,
    ) -> impl Future<Output = Result<Decimal, RefusalReason>> + Send;
    fn record_refused(
        &self,
        req: &OrderRequest,
        version: Option<u64>,
        reason: &RefusalReason,
    ) -> impl Future<Output = Result<Hash32, LedgerDown>> + Send;
    fn record_approved(
        &self,
        req: &OrderRequest,
        version: u64,
        notional_usd: &Decimal,
    ) -> impl Future<Output = Result<Hash32, LedgerDown>> + Send;
    fn sign(
        &self,
        req: &OrderRequest,
    ) -> impl Future<Output = Sign<Self::Prepared, Self::Receipt>> + Send;
    fn record_kms_call(
        &self,
        req: &OrderRequest,
        receipt: &Self::Receipt,
    ) -> impl Future<Output = Result<(), LedgerDown>> + Send;
    fn send(&self, prepared: Self::Prepared) -> impl Future<Output = Sent> + Send;
    fn order_status(&self, req: &OrderRequest) -> impl Future<Output = Status> + Send;
    fn record_sent(
        &self,
        req: &OrderRequest,
        exchange_order_id: &str,
    ) -> impl Future<Output = Result<Hash32, LedgerDown>> + Send;
    /// How long "not found" must repeat before an unknown send counts as refused: the exchange adapter's own window
    /// for this order (`ExchangeAdapter::settle_window()`), never one global value (§23.4, §57.6, §64.4).
    fn settle_window(&self, req: &OrderRequest) -> Duration;
    /// Every record this boot has signed has landed in the ledger: nothing queued, nothing being written (box-records
    /// `health().drained`). Lets a key marked uncertain go once its record has landed (then `prior` sees it) or never
    /// existed.
    fn writes_settled(&self) -> bool;
}

#[derive(Clone, Debug)]
pub struct OrderConfig {
    /// How long a PB request waits for an answer before 503 `OutcomeUnknown` (§23.4).
    pub answer_deadline: Duration,
    /// Backoff for `order_status` polling and for retried ledger writes.
    pub backoff_start: Duration,
    pub backoff_max: Duration,
    /// Orders in flight at once; beyond it PB gets 503 and retries with the same request_id.
    pub max_in_flight: usize,
    /// How long an order waits for its tenant's lock (checks + approved write) before 503 "retry".
    pub tenant_lock_wait: Duration,
    /// At most this many keys may be uncertain (a first write failed and may still be queued); beyond it no new order
    /// starts (503 `LedgerUnavailable`) until the ledger catches up.
    pub max_uncertain: usize,
}

impl Default for OrderConfig {
    fn default() -> Self {
        OrderConfig {
            answer_deadline: Duration::from_secs(20),
            backoff_start: Duration::from_millis(200),
            backoff_max: Duration::from_secs(10),
            max_in_flight: 256,
            tenant_lock_wait: Duration::from_secs(5),
            max_uncertain: 4096,
        }
    }
}

impl OrderConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.answer_deadline.is_zero()
            || self.backoff_start.is_zero()
            || self.tenant_lock_wait.is_zero()
        {
            return Err("order deadlines and backoff must be positive".into());
        }
        if self.backoff_max < self.backoff_start {
            return Err("order backoff_max must be at least backoff_start".into());
        }
        if self.max_in_flight == 0 || self.max_uncertain == 0 {
            return Err("order max_in_flight and max_uncertain must be positive".into());
        }
        Ok(())
    }
}

/// "Not found" must be seen at least this many times in a row (and span the settle window) before it counts.
const MIN_NOT_FOUND: u32 = 2;

/// Bounds on an adapter's settle window. The real ones are 15–100 s and pass unchanged; zero
/// would refuse (un-count) an order that may exist after two polls, and a huge one would hold its in-flight slot forever.
pub const MIN_SETTLE_WINDOW: Duration = Duration::from_secs(5);
pub const MAX_SETTLE_WINDOW: Duration = Duration::from_secs(600);

/// The timestamp (Unix ms) of a lowercase canonical UUIDv7 (version 7, RFC 9562 variant), or `None`.
pub fn uuid_v7_millis(s: &str) -> Option<i64> {
    if !is_canonical_request_id(s) {
        return None;
    }
    let b = s.as_bytes();
    if b[14] != b'7' || !matches!(b[19], b'8' | b'9' | b'a' | b'b') {
        return None;
    }
    let hex: String = s[0..8].chars().chain(s[9..13].chars()).collect();
    i64::from_str_radix(&hex, 16).ok()
}

/// FORMATS §40.2: a UUIDv7 whose timestamp lies in [00:00 UTC yesterday, now + 5 minutes] by the box clock.
pub fn request_id_in_window(s: &str, now_ms: i64) -> bool {
    const DAY: i64 = 86_400_000;
    let Some(t) = uuid_v7_millis(s) else {
        return false;
    };
    let start = (now_ms.div_euclid(DAY) - 1) * DAY;
    t >= start && t <= now_ms.saturating_add(300_000)
}

/// `request_id` must be a lowercase canonical UUID (§23.4); §40.2 further requires a UUIDv7 in the window.
pub fn is_canonical_request_id(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// The exchange client order id: the request UUID's 32 hex digits without dashes (§23.4; Coinbase takes the UUID).
pub fn client_order_id(request_id: &str) -> String {
    request_id.replace('-', "")
}

/// Canonical hash of an order (the records' `order_hash`).
pub fn order_hash(req: &OrderRequest) -> Option<Hash32> {
    canonical_hash(req).ok()
}

fn respond(req: &OrderRequest, outcome: OrderOutcome, record_hash: Hash32) -> Answer {
    Ok(OrderResponse {
        v: FORMAT_VERSION,
        request_id: req.request_id.clone(),
        outcome,
        record_hash,
    })
}

fn refused(req: &OrderRequest, refusal: RefusalReason, record_hash: Hash32) -> Answer {
    respond(req, OrderOutcome::Refused { refusal }, record_hash)
}

fn sent(req: &OrderRequest, exchange_order_id: String, record_hash: Hash32) -> Answer {
    respond(req, OrderOutcome::Sent { exchange_order_id }, record_hash)
}

fn ledger_unavailable() -> Answer {
    Err(api_error(
        ApiErrorCode::LedgerUnavailable,
        "no record could be written; retry with the same request_id",
    ))
}

fn reused_request_id() -> Answer {
    // FORMATS §40.1: HTTP 409, nothing is done; PB retries must resend the identical body.
    Err(api_error(
        ApiErrorCode::RequestIdConflict,
        "request_id already used for a different order",
    ))
}

/// In-flight orders: the order's canonical hash (a joiner must carry the same order) and the answer channel.
type Inflight = Arc<Mutex<HashMap<OrderKey, (Hash32, watch::Receiver<Option<Answer>>)>>>;

/// One lock per tenant, an entry only while an order of that tenant uses it.
type TenantLocks = Mutex<HashMap<TenantId, Arc<tokio::sync::Mutex<()>>>>;

/// Shared state of the order path.
struct Shared {
    inflight: Inflight,
    /// Keys whose first record may exist without `prior` seeing it yet (marked before the write, cleared when it
    /// lands): answer 503 until `prior` sees it, or until every write has landed and it did not.
    uncertain: Mutex<HashSet<OrderKey>>,
    /// One lock per tenant, held from the checks through the approved write; an entry lives only while used (QA A3).
    tenant_locks: TenantLocks,
}

/// A tenant's lock. Dropping the last handle removes the map entry, so the map holds only tenants with orders in
/// flight, whatever tenant ids requests name (QA A3).
struct TenantLock<'a> {
    map: &'a TenantLocks,
    tenant: TenantId,
    mutex: Arc<tokio::sync::Mutex<()>>,
}

impl Drop for TenantLock<'_> {
    fn drop(&mut self) {
        let mut m = self.map.lock().unwrap_or_else(|p| p.into_inner());
        // Handles are only cloned under the map lock: a count of 2 (map + this one) means nobody holds or waits.
        if Arc::strong_count(&self.mutex) == 2
            && m.get(&self.tenant)
                .is_some_and(|e| Arc::ptr_eq(e, &self.mutex))
        {
            m.remove(&self.tenant);
        }
    }
}

impl Shared {
    fn tenant_lock(&self, t: &TenantId) -> TenantLock<'_> {
        let mut m = self.tenant_locks.lock().unwrap_or_else(|p| p.into_inner());
        let mutex = m.entry(t.clone()).or_default().clone();
        TenantLock {
            map: &self.tenant_locks,
            tenant: t.clone(),
            mutex,
        }
    }
    /// Asks `settled` (every write landed) under the in-flight lock; if so, releases the uncertain keys whose
    /// task has ended. Such a task finished all its writes before leaving the in-flight map, so its record has landed
    /// (and `prior` sees it) or never existed. Returns the answer.
    fn settle_uncertain(&self, settled: impl FnOnce() -> bool) -> bool {
        let map = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
        let settled = settled();
        if settled {
            self.uncertain
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .retain(|k| map.contains_key(k));
        }
        settled
    }
    fn uncertain_len(&self) -> usize {
        self.uncertain
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }
    fn mark_uncertain(&self, k: &OrderKey) {
        self.uncertain
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(k.clone());
    }
    fn is_uncertain(&self, k: &OrderKey) -> bool {
        self.uncertain
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(k)
    }
    fn clear_uncertain(&self, k: &OrderKey) {
        self.uncertain
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(k);
    }
}

/// Removes the key from the in-flight map when the pipeline task ends, including by panic (then the next request
/// goes through `prior`, which resolves an approved order via `order_status` and never re-sends).
struct InflightGuard {
    map: Inflight,
    key: OrderKey,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.key);
    }
}

/// The order path with single flight. Cheap to clone.
pub struct Orders<P: OrderPorts> {
    ports: Arc<P>,
    cfg: OrderConfig,
    shared: Arc<Shared>,
    slots: Arc<Semaphore>,
    /// The box's trusted time (FORMATS §47): AWS `Date` headers only, never the enclave clock.
    clock: Arc<TrustedClock>,
}

impl<P: OrderPorts> Clone for Orders<P> {
    fn clone(&self) -> Self {
        Orders {
            ports: self.ports.clone(),
            cfg: self.cfg.clone(),
            shared: self.shared.clone(),
            slots: self.slots.clone(),
            clock: self.clock.clone(),
        }
    }
}

impl<P: OrderPorts> Orders<P> {
    /// Refuses an invalid config (a zero backoff would make the retry loops spin). `clock` is the box's trusted time;
    /// the `refresh` port's S3 listing must feed it (every AWS response's `Date`).
    pub fn new(ports: Arc<P>, cfg: OrderConfig, clock: Arc<TrustedClock>) -> Result<Self, String> {
        cfg.validate()?;
        let slots = Arc::new(Semaphore::new(cfg.max_in_flight));
        let shared = Arc::new(Shared {
            inflight: Arc::new(Mutex::new(HashMap::new())),
            uncertain: Mutex::new(HashSet::new()),
            tenant_locks: Mutex::new(HashMap::new()),
        });
        Ok(Orders {
            ports,
            cfg,
            shared,
            slots,
            clock,
        })
    }

    /// Keys whose first record may exist unseen; for health and alarms.
    pub fn uncertain(&self) -> usize {
        self.shared.uncertain_len()
    }

    /// Tenants with a lock entry (only while one of their orders uses it; QA A3).
    pub fn tenant_locks(&self) -> usize {
        self.shared
            .tenant_locks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    /// Number of order keys currently in flight (for health and tests).
    pub fn in_flight(&self) -> usize {
        self.shared
            .inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    /// Handle one `POST /v1/orders`. Never cancels work it started: the pipeline runs in its own task.
    pub async fn handle(&self, caller: CallerCert, req: OrderRequest) -> Answer {
        // Structural check now; the §40.2 time window is checked with the AWS time of this order's own S3 listing,
        // which is sent after the request arrived (§47).
        if uuid_v7_millis(&req.request_id).is_none() {
            return Err(api_error(
                ApiErrorCode::Malformed,
                "request_id must be a lowercase canonical UUIDv7",
            ));
        }
        let Some(hash) = order_hash(&req) else {
            return Err(api_error(
                ApiErrorCode::Malformed,
                "order is not canonical JSON",
            ));
        };
        let key = OrderKey::of(&req);
        // Decide under the map lock; spawn only after releasing it (the task's guard takes the same lock; QA A1).
        let (mut rx, start) = {
            let mut map = self
                .shared
                .inflight
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some((running, rx)) = map.get(&key) {
                if running != &hash {
                    // A joiner must carry the same order (QA A2).
                    return reused_request_id();
                }
                (rx.clone(), None)
            } else {
                let Ok(permit) = self.slots.clone().try_acquire_owned() else {
                    return Err(api_error(
                        ApiErrorCode::Starting,
                        "too many orders in flight; retry with the same request_id",
                    ));
                };
                let (tx, rx) = watch::channel(None);
                map.insert(key.clone(), (hash, rx.clone()));
                let guard = InflightGuard {
                    map: self.shared.inflight.clone(),
                    key,
                };
                (rx, Some((tx, permit, guard)))
            }
        };
        if let Some((tx, permit, guard)) = start {
            let (ports, cfg, shared, clock) = (
                self.ports.clone(),
                self.cfg.clone(),
                self.shared.clone(),
                self.clock.clone(),
            );
            tokio::spawn(async move {
                let _permit = permit;
                let _guard = guard;
                run(&*ports, &cfg, &shared, &clock, caller, &req, &tx).await;
            });
        }
        let answer = match tokio::time::timeout(
            self.cfg.answer_deadline,
            rx.wait_for(|a| a.is_some()),
        )
        .await
        {
            Ok(Ok(answer)) => answer.clone().expect("checked is_some"),
            // The pipeline task ended without publishing (it panicked): nothing is known about the order.
            Ok(Err(_)) => Err(api_error(
                ApiErrorCode::OutcomeUnknown,
                "retry with the same request_id",
            )),
            Err(_) => Err(api_error(
                ApiErrorCode::OutcomeUnknown,
                "outcome not known yet; retry with the same request_id",
            )),
        };
        answer
    }
}

fn publish(tx: &watch::Sender<Option<Answer>>, a: Answer) {
    let _ = tx.send(Some(a));
}

struct Backoff {
    next: Duration,
    max: Duration,
}

impl Backoff {
    fn new(cfg: &OrderConfig) -> Self {
        Backoff {
            next: cfg.backoff_start,
            max: cfg.backoff_max,
        }
    }
    async fn wait(&mut self) {
        tokio::time::sleep(self.next).await;
        self.next = self.next.saturating_mul(2).min(self.max);
    }
}

/// Retry a write that must happen until it succeeds. Ports sign once per (key, decision), so retries only re-send.
async fn until_written<F, Fut>(cfg: &OrderConfig, mut write: F) -> Hash32
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Hash32, LedgerDown>>,
{
    let mut b = Backoff::new(cfg);
    loop {
        if let Ok(h) = write().await {
            return h;
        }
        b.wait().await;
    }
}

/// The whole path for one key. Publishes the answer as soon as it is known, then finishes any writes it owes.
async fn run<P: OrderPorts>(
    p: &P,
    cfg: &OrderConfig,
    s: &Shared,
    clock: &TrustedClock,
    caller: CallerCert,
    req: &OrderRequest,
    tx: &watch::Sender<Option<Answer>>,
) {
    let key = OrderKey::of(req);
    let Some(hash) = order_hash(req) else {
        return publish(
            tx,
            Err(api_error(
                ApiErrorCode::Malformed,
                "order is not canonical JSON",
            )),
        );
    };
    // Before `prior`: if every write had landed by now, `prior` sees each record that exists.
    let settled = s.settle_uncertain(|| p.writes_settled());
    match p.prior(&key).await {
        Err(LedgerDown) => return publish(tx, ledger_unavailable()),
        Ok(Prior::Decided {
            response,
            order_hash,
        }) => {
            s.clear_uncertain(&key);
            return publish(
                tx,
                if order_hash == hash {
                    Ok(response)
                } else {
                    reused_request_id()
                },
            );
        }
        Ok(Prior::Unresolved {
            approved_hash,
            order_hash,
            version,
        }) => {
            s.clear_uncertain(&key);
            if order_hash != hash {
                return publish(tx, reused_request_id());
            }
            // The retry's body hashes to the approved order, so it IS the approved order.
            return resolve(p, cfg, clock, req, version, approved_hash, tx).await;
        }
        Ok(Prior::None) if s.is_uncertain(&key) => {
            if !settled {
                // A first write for this key failed (or panicked) earlier this boot and may still be queued: never
                // start a second order.
                return publish(tx, ledger_unavailable());
            }
            // Every write had landed before `prior` and it sees none for this key: nothing was created.
            s.clear_uncertain(&key);
        }
        Ok(Prior::None) => {}
    }
    // The uncertain set is bounded; while it is full, no new order starts.
    if s.uncertain_len() >= cfg.max_uncertain {
        return publish(tx, ledger_unavailable());
    }

    // Bounded wait for the tenant's lock, so one tenant's burst cannot hold every in-flight slot. Nothing has
    // happened yet, so PB may simply retry with the same request_id.
    let tenant_lock = s.tenant_lock(&req.tenant);
    let Ok(held) = tokio::time::timeout(cfg.tenant_lock_wait, tenant_lock.mutex.lock()).await
    else {
        return publish(
            tx,
            Err(api_error(
                ApiErrorCode::Starting,
                "tenant busy; retry with the same request_id",
            )),
        );
    };
    let read = p.refresh(req).await;
    // §40.2 with §47, before anything is decided: the request_id window uses the AWS time of
    // this order's own listing, which was sent after the request arrived. No time from it → 503, nothing recorded;
    // outside the window → malformed, nothing recorded. Only then may a failed listing become a refusal record.
    match clock.now_with_read(read.server_time_ms) {
        None => {
            drop(held);
            return publish(
                tx,
                Err(api_error(
                    ApiErrorCode::Starting,
                    "no trusted time yet; retry with the same request_id",
                )),
            );
        }
        Some(now) if !request_id_in_window(&req.request_id, now) => {
            drop(held);
            return publish(
                tx,
                Err(api_error(
                    ApiErrorCode::Malformed,
                    "request_id time must be from 00:00 UTC yesterday to 5 minutes ahead",
                )),
            );
        }
        // §64.2: the caller's certificate at this order's own trusted now. Nothing is recorded;
        // PB reconnects with its renewed certificate and retries with the same request_id.
        Some(now) if !caller.valid_at(now) => {
            drop(held);
            return publish(
                tx,
                Err(api_error(
                    ApiErrorCode::Starting,
                    "caller certificate not valid at trusted now; reconnect and retry with the same request_id",
                )),
            );
        }
        Some(_) => {}
    }
    // The refused record carries the enforced version when it is known (None if the freshness check itself failed).
    let version = match read.outcome {
        Ok(v) => v,
        Err(reason) => {
            drop(held);
            return refuse_at_checks(p, s, &key, req, None, reason, tx).await;
        }
    };
    let decided = async {
        if req.rulebook_version_seen != version {
            return Err((RefusalReason::RuleBookStale, Some(version)));
        }
        let notional = p
            .check(req, version)
            .await
            .map_err(|r| (r, Some(version)))?;
        Ok((version, notional))
    };
    let (version, notional) = match decided.await {
        Ok(v) => v,
        Err((reason, version)) => {
            drop(held);
            return refuse_at_checks(p, s, &key, req, version, reason, tx).await;
        }
    };
    // Marked before the write, so a panic inside it leaves the key uncertain too; cleared once it landed.
    s.mark_uncertain(&key);
    let approved = p.record_approved(req, version, &notional).await;
    drop(held);
    drop(tenant_lock);
    let Ok(approved) = approved else {
        return publish(tx, ledger_unavailable());
    };
    s.clear_uncertain(&key);

    let (prepared, receipts) = match p.sign(req).await {
        // A signature needs a KMS call: with no receipt nothing would record it, so nothing is sent (A-8).
        Sign::Signed(_, receipts) if receipts.is_empty() => (None, receipts),
        Sign::Signed(prepared, receipts) => (Some(prepared), receipts),
        Sign::Failed(receipts) => (None, receipts),
    };
    // §14.2 + §64.7: every KMS call is recorded before anything is sent (and also when signing failed).
    for r in &receipts {
        if p.record_kms_call(req, r).await.is_err() {
            // §23.2: the approved record exists; nothing is sent. Answer with approved's hash, then make sure the
            // refusal lands so turnover un-counts it.
            return refuse_after_approval(
                p,
                cfg,
                req,
                version,
                RefusalReason::LedgerUnavailable,
                approved,
                false,
                tx,
            )
            .await;
        }
    }
    let Some(prepared) = prepared else {
        // §23.3: nothing was sent; the refused record un-counts the approved notional.
        return refuse_after_approval(
            p,
            cfg,
            req,
            version,
            RefusalReason::KmsUnavailable,
            approved,
            true,
            tx,
        )
        .await;
    };

    match p.send(prepared).await {
        Sent::Accepted { exchange_order_id } => {
            finish_sent(p, cfg, req, exchange_order_id, approved, tx).await
        }
        Sent::Rejected { code } => finish_rejected(p, cfg, req, version, code, tx).await,
        Sent::Unknown => resolve(p, cfg, clock, req, version, approved, tx).await,
        // §55.2: nothing left the box; the refused record un-counts the approved notional.
        Sent::NotSent => {
            refuse_after_approval(
                p,
                cfg,
                req,
                version,
                RefusalReason::ExchangeUnavailable,
                approved,
                true,
                tx,
            )
            .await
        }
    }
}

/// A refusal before any approval: record it and answer `refused`; if the record cannot be written, 503 and the key is
/// marked uncertain (the record may still be queued).
async fn refuse_at_checks<P: OrderPorts>(
    p: &P,
    s: &Shared,
    key: &OrderKey,
    req: &OrderRequest,
    version: Option<u64>,
    reason: RefusalReason,
    tx: &watch::Sender<Option<Answer>>,
) {
    // Marked before the write, so a panic inside it leaves the key uncertain too; cleared once it landed.
    s.mark_uncertain(key);
    publish(
        tx,
        match p.record_refused(req, version, &reason).await {
            Ok(h) => {
                s.clear_uncertain(key);
                refused(req, reason, h)
            }
            Err(LedgerDown) => ledger_unavailable(),
        },
    );
}

/// Nothing was sent after an approval: answer `refused{reason}` (with the refusal's hash if it lands on the first try
/// and `own_hash` is set, else the approved hash), and keep writing the refusal until it lands (must-keep).
#[allow(clippy::too_many_arguments)]
async fn refuse_after_approval<P: OrderPorts>(
    p: &P,
    cfg: &OrderConfig,
    req: &OrderRequest,
    version: u64,
    reason: RefusalReason,
    approved: Hash32,
    own_hash: bool,
    tx: &watch::Sender<Option<Answer>>,
) {
    match p.record_refused(req, Some(version), &reason).await {
        Ok(h) => publish(
            tx,
            refused(req, reason, if own_hash { h } else { approved }),
        ),
        Err(LedgerDown) => {
            publish(tx, refused(req, reason.clone(), approved));
            until_written(cfg, || p.record_refused(req, Some(version), &reason)).await;
        }
    }
}

/// §14.4–5: the order is live. Answer `sent` at once (with the sent record's hash if it is written on the first try,
/// else the approved hash), and keep writing the `sent` record until it lands.
async fn finish_sent<P: OrderPorts>(
    p: &P,
    cfg: &OrderConfig,
    req: &OrderRequest,
    exchange_order_id: String,
    approved: Hash32,
    tx: &watch::Sender<Option<Answer>>,
) {
    match p.record_sent(req, &exchange_order_id).await {
        Ok(h) => publish(tx, sent(req, exchange_order_id, h)),
        Err(LedgerDown) => {
            publish(tx, sent(req, exchange_order_id.clone(), approved));
            until_written(cfg, || p.record_sent(req, &exchange_order_id)).await;
        }
    }
}

/// The exchange refused: not live. Answer `refused` and make sure the refusal is recorded (it un-counts turnover).
async fn finish_rejected<P: OrderPorts>(
    p: &P,
    cfg: &OrderConfig,
    req: &OrderRequest,
    version: u64,
    code: String,
    tx: &watch::Sender<Option<Answer>>,
) {
    let reason = RefusalReason::ExchangeRejected { code };
    let h = until_written(cfg, || p.record_refused(req, Some(version), &reason)).await;
    publish(tx, refused(req, reason, h));
}

/// §23.4 with §47:the send's outcome is unknown. Ask the exchange (about the approved order) until
/// it knows. Each "not found" is followed by one AWS read (the tenant's next rule-book listing, `refresh`); T0 is the
/// trusted time from the read after the first "not found". "Not found" counts as refused only after at least
/// [`MIN_NOT_FOUND`] in a row AND once the read after one of them shows trusted time ≥ T0 + settle window; even then,
/// the refusal is decided only by a further "not found" polled AFTER that read arrived (QA Q1). A read's Date shows
/// when the read happened, not when the poll before it did: a host could hold the read for the whole window between
/// two quick polls. The deciding poll is sent after a Date ≥ T0 + settle was received, so it is at least one settle
/// window after the first poll. An unreachable exchange restarts the count; a read that yields no AWS time just waits
/// (never counts). Callers waiting past their deadline get 503 `OutcomeUnknown` meanwhile. Refusing too early would
/// un-count turnover.
async fn resolve<P: OrderPorts>(
    p: &P,
    cfg: &OrderConfig,
    clock: &TrustedClock,
    order: &OrderRequest,
    version: u64,
    approved: Hash32,
    tx: &watch::Sender<Option<Answer>>,
) {
    let window = p
        .settle_window(order)
        .clamp(MIN_SETTLE_WINDOW, MAX_SETTLE_WINDOW);
    let settle_ms = i64::try_from(window.as_millis()).unwrap_or(i64::MAX);
    let mut b = Backoff::new(cfg);
    let mut not_found: Option<Settling> = None;
    loop {
        match p.order_status(order).await {
            Status::Live { exchange_order_id } => {
                return finish_sent(p, cfg, order, exchange_order_id, approved, tx).await
            }
            Status::Rejected { code } => {
                return finish_rejected(p, cfg, order, version, code, tx).await
            }
            Status::NotFound if not_found.as_ref().is_some_and(|s| s.elapsed) => {
                // Polled after a read showed the window over (QA Q1): the order is refused.
                return finish_rejected(p, cfg, order, version, "not_found".into(), tx).await;
            }
            Status::NotFound => {
                // The read's outcome does not matter here; only the AWS time of this read, sent after this poll
                // (never another call's response, never the running maximum alone).
                let read = p.refresh(order).await;
                if let Some(now) = clock.now_with_read(read.server_time_ms) {
                    let s = not_found.get_or_insert(Settling {
                        t0: now,
                        seen: 0,
                        elapsed: false,
                    });
                    s.seen += 1;
                    s.elapsed = s.seen >= MIN_NOT_FOUND && now >= s.t0.saturating_add(settle_ms);
                }
            }
            Status::Unreachable => not_found = None,
        }
        b.wait().await;
    }
}

/// The settle window's state for one unknown send (§23.4).
struct Settling {
    /// Trusted time of the read after the first "not found".
    t0: i64,
    /// Consecutive "not found" polls whose following read brought AWS time.
    seen: u32,
    /// A read has shown the window over: the next "not found" (polled after that read) decides.
    elapsed: bool,
}
