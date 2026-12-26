//! The order path. box-main owns the sequence; the box crates provide the steps
//! through [`OrderPorts`].
//!
//! 1. Single flight per `(tenant, key_ref, request_id)`: a concurrent duplicate joins the running request.
//! 2. Earlier decision in the box's own records → answer from it, if the retry carries the same order (its canonical
//!    hash equals the recorded `order_hash`; otherwise 400). An `approved` with no outcome is resolved through
//!    `order_status` with the RECORDED order and version, never sent again.
//! 3. Freshness listing, then `rulebook_version_seen` must equal the box's version, else `RuleBookStale`.
//! 4. Checks → `refused` record, or `approved` record **before** anything is signed. The checks and the
//!    approved write run under the tenant's turn (order_queue.rs: one order at a time per tenant, first in, first
//!    out), so concurrent orders cannot all pass the same turnover. No record →
//!    HTTP 503 `LedgerUnavailable` and nothing else happens.
//! 5. KMS → `KmsCall` record (with AWS's request id) before sending; that write failing → refuse `LedgerUnavailable`
//!    with the approved hash. KMS failing → `refused{KmsUnavailable}`.
//! 6. Send. Accepted → `sent` record, retried until written; the answer is `sent` even while the write is retried,
//!    never `refused`. Rejected → `refused{ExchangeRejected}`. Unknown → `order_status` until known; a
//!    caller still waiting at the deadline gets 503 `OutcomeUnknown` and the resolution continues.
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
use tokio::sync::watch;
use tokio::time::Instant;

use crate::order_queue::{FairQueue, Turn};
use crate::ports::api_error;
use crate::trusted_time::TrustedClock;

/// The answer to one order request: a decided outcome, or an `ApiError` (400 / 503).
pub type Answer = Result<OrderResponse, ApiError>;

/// Idempotency key.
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
    /// The fund has no such key, and nothing is kept for the name. Answered without a record.
    NoSuchKey,
    /// A final decision (`sent` or `refused`) exists for the order whose canonical hash is `order_hash`.
    Decided {
        response: OrderResponse,
        order_hash: Hash32,
    },
    /// `approved` exists with no outcome: the order may be live. The ledger keeps only the approved order's canonical
    /// hash (`order_hash`) and enforced `version`: a retry is resolved only if its body hashes to `order_hash`, so the
    /// body used for `order_status` and the outcome record is exactly the approved order.
    Unresolved {
        approved_hash: Hash32,
        order_hash: Hash32,
        version: u64,
    },
}

/// The KMS step, with a receipt for EVERY KMS call it made, in order: answered, failed, or lost (reached or may have
/// reached AWS). A derivative order is two signatures, set-leverage then the order.
pub enum Sign<P, R> {
    /// The exact exchange request(s) with their signatures attached. At least one receipt: a signed order with none is
    /// refused unsent.
    Signed(P, Vec<R>),
    /// KMS failed: nothing can be sent.
    Failed(Vec<R>),
    /// Refused before any KMS call (the AWS settings gate, read again at the signature): nothing was signed or
    /// sent, and the order is refused with this reason.
    Refused(RefusalReason),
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
    /// Nothing left the box (box-ex `NotSent`): refused as ExchangeUnavailable and un-counted.
    NotSent,
}

/// The order's caller certificate validity, Unix seconds, from its mutual-TLS `PeerIdentity`: every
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

/// `order_status(client_order_id)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Live { exchange_order_id: String },
    Rejected { code: String },
    NotFound,
    Unreachable,
}

/// One freshness read with the AWS time it brought.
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
///   and reports that response's `Date` ("fresh after arrival": the request_id window and the settle window use
///   it).
/// - `prior` comes first and keeps nothing for a (tenant, key_ref) that is not a key of that fund. It is also where an
///   order is turned away, with an error, when no more requests can be remembered.
/// - `prior` must include this boot's records that are signed but not yet landed in the ledger, so a retry never
///   misses an approval still queued in memory.
/// - `check` runs under the tenant's turn, which is held until `record_approved` returns: it sees every earlier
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
    /// for this order (`ExchangeAdapter::settle_window()`), never one global value.
    fn settle_window(&self, req: &OrderRequest) -> Duration;
    /// Every record this boot has signed has landed in the ledger: nothing queued, nothing being written (box-records
    /// `health().drained`). Lets a key marked uncertain go once its record has landed (then `prior` sees it) or never
    /// existed.
    fn writes_settled(&self) -> bool;
}

#[derive(Clone, Debug)]
pub struct OrderConfig {
    /// How long a PB request waits for an answer before 503 `OutcomeUnknown`. An order still waiting for its
    /// tenant's turn by then never starts: 503 `Starting`, nothing was done.
    pub answer_deadline: Duration,
    /// Backoff for `order_status` polling and for retried ledger writes.
    pub backoff_start: Duration,
    pub backoff_max: Duration,
    /// Memory ceiling: orders held at once, waiting or running, over all tenants. Not a trading limit. When it is
    /// reached, the tenant holding the most orders gets the 503 (order_queue.rs). See [`max_held_orders`].
    pub max_held_orders: usize,
    /// At most this many keys may be uncertain (a first write failed and may still be queued); beyond it no new order
    /// starts (503 `LedgerUnavailable`) until the ledger catches up.
    pub max_uncertain: usize,
}

/// Memory that held orders may use in the worst case.
const ORDER_MEMORY: usize = 832 * 1024 * 1024;
/// Allowance per held order for everything but its strings: the waiting task, the answer channel, the map entries.
const ORDER_OVERHEAD: usize = 16 * 1024;
/// No more than this, however small the body limit; `Limits::max_detached_orders` must stay above it.
const MOST_HELD_ORDERS: usize = 4096;

/// How many orders may be held at once, from the request body limit.
///
/// A waiting order holds the parsed request, whose strings are at most one body; the key in the in-flight map (shared
/// with its task), whose strings come from that body; and its tenant id as the key of the tenant's line: at most 3
/// bodies. With the default 64 KiB limit: 3 x 64 KiB + 16 KiB = 208 KiB, and 832 MiB / 208 KiB = 4096 orders. The
/// HTTP layer may hold 1024 more requests (duplicates waiting for the same answer) of at most 2 bodies + 16 KiB each,
/// 144 MiB. Together 976 MiB, under half of a 2 GiB enclave.
///
/// A real order's body is under 1 KiB, so 4096 of them take some MiB. An order waits at most `answer_deadline`
/// (20 s), so reaching 4096 takes over 200 orders a second more than the box finishes, for the whole 20 s: an attack
/// or a fault.
pub fn max_held_orders(max_body_bytes: usize) -> usize {
    (ORDER_MEMORY / (3 * max_body_bytes + ORDER_OVERHEAD)).clamp(1, MOST_HELD_ORDERS)
}

impl Default for OrderConfig {
    fn default() -> Self {
        OrderConfig {
            answer_deadline: Duration::from_secs(20),
            backoff_start: Duration::from_millis(200),
            backoff_max: Duration::from_secs(10),
            max_held_orders: max_held_orders(crate::config::Limits::default().max_body_bytes),
            max_uncertain: 4096,
        }
    }
}

impl OrderConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.answer_deadline.is_zero() || self.backoff_start.is_zero() {
            return Err("order deadlines and backoff must be positive".into());
        }
        if self.backoff_max < self.backoff_start {
            return Err("order backoff_max must be at least backoff_start".into());
        }
        if self.max_held_orders == 0 || self.max_uncertain == 0 {
            return Err("order max_held_orders and max_uncertain must be positive".into());
        }
        Ok(())
    }
}

/// "Not found" must be seen at least this many times in a row (and span the settle window) before it counts.
const MIN_NOT_FOUND: u32 = 2;

/// Bounds on an adapter's settle window. The real ones are 15–100 s and pass unchanged; zero
/// would refuse (un-count) an order that may exist after two polls, and a huge one would hold its place forever.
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

/// A UUIDv7 whose timestamp lies in [00:00 UTC yesterday, now + 5 minutes] by the box clock.
pub fn request_id_in_window(s: &str, now_ms: i64) -> bool {
    const DAY: i64 = 86_400_000;
    let Some(t) = uuid_v7_millis(s) else {
        return false;
    };
    let start = (now_ms.div_euclid(DAY) - 1) * DAY;
    t >= start && t <= now_ms.saturating_add(300_000)
}

/// `request_id` must be a lowercase canonical UUID; the time-window check further requires a UUIDv7 in the window.
pub fn is_canonical_request_id(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// The exchange client order id: the request UUID's 32 hex digits without dashes (Coinbase takes the UUID).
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

/// Marks a 503 as certain: nothing of this request id was ever signed or sent. Only once `prior` found no record of it
/// (nothing is signed before its approval is recorded) AND its time is inside the window those records cover, and only
/// for a request that ends here unsigned.
fn never_sent(a: Answer) -> Answer {
    a.map_err(|e| ApiError {
        never_sent: true,
        ..e
    })
}

fn no_such_key() -> Answer {
    Err(api_error(
        ApiErrorCode::Malformed,
        "the fund has no such key; nothing was done",
    ))
}

fn reused_request_id() -> Answer {
    // HTTP 409, nothing is done; PB retries must resend the identical body.
    Err(api_error(
        ApiErrorCode::RequestIdConflict,
        "request_id already used for a different order",
    ))
}

/// The order has not started and never will under this request: nothing was checked, recorded or sent.
fn not_started() -> Answer {
    Err(api_error(
        ApiErrorCode::Starting,
        "tenant busy; retry with the same request_id",
    ))
}

/// An order between its arrival and the end of its task.
struct Running {
    /// The order's canonical hash: a joiner must carry the same order.
    hash: Hash32,
    /// Its place in the queue.
    place: u64,
    answer: watch::Receiver<Option<Answer>>,
}

type Inflight = Arc<Mutex<HashMap<Arc<OrderKey>, Running>>>;

/// Shared state of the order path.
struct Shared {
    inflight: Inflight,
    /// Keys whose first record may exist without `prior` seeing it yet (marked before the write, cleared when it
    /// lands): answer 503 until `prior` sees it, or until every write has landed and it did not.
    uncertain: Mutex<HashSet<OrderKey>>,
    /// Each tenant's line and turn. Its lock may be taken under the in-flight lock, never the other way round.
    queue: Arc<FairQueue>,
}

impl Shared {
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
    key: Arc<OrderKey>,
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
    /// The box's trusted time: AWS `Date` headers only, never the enclave clock.
    clock: Arc<TrustedClock>,
}

impl<P: OrderPorts> Clone for Orders<P> {
    fn clone(&self) -> Self {
        Orders {
            ports: self.ports.clone(),
            cfg: self.cfg.clone(),
            shared: self.shared.clone(),
            clock: self.clock.clone(),
        }
    }
}

impl<P: OrderPorts> Orders<P> {
    /// Refuses an invalid config (a zero backoff would make the retry loops spin). `clock` is the box's trusted time;
    /// the `refresh` port's S3 listing must feed it (every AWS response's `Date`).
    pub fn new(ports: Arc<P>, cfg: OrderConfig, clock: Arc<TrustedClock>) -> Result<Self, String> {
        cfg.validate()?;
        let shared = Arc::new(Shared {
            inflight: Arc::new(Mutex::new(HashMap::new())),
            uncertain: Mutex::new(HashSet::new()),
            queue: FairQueue::new(cfg.max_held_orders),
        });
        Ok(Orders {
            ports,
            cfg,
            shared,
            clock,
        })
    }

    /// Keys whose first record may exist unseen; for health and alarms.
    pub fn uncertain(&self) -> usize {
        self.shared.uncertain_len()
    }

    /// Tenants with a line in the queue (only while one of their orders waits or runs; QA A3).
    pub fn tenant_locks(&self) -> usize {
        self.shared.queue.tenants()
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
        // Structural check now; the request_id time window is checked with the AWS time of this order's own S3 listing,
        // which is sent after the request arrived.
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
        let key = Arc::new(OrderKey::of(&req));
        let deadline = Instant::now() + self.cfg.answer_deadline;
        // Decide under the map lock; spawn only after releasing it (the task's guard takes the same lock; QA A1).
        let (mut rx, place_id, start) = {
            let mut map = self
                .shared
                .inflight
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(running) = map.get(&key) {
                if running.hash != hash {
                    // A joiner must carry the same order (QA A2).
                    return reused_request_id();
                }
                (running.answer.clone(), running.place, None)
            } else {
                let Some((place, started)) = self.shared.queue.join(&key, deadline) else {
                    return not_started();
                };
                let (tx, rx) = watch::channel(None);
                let place_id = place.id();
                map.insert(
                    key.clone(),
                    Running {
                        hash,
                        place: place_id,
                        answer: rx.clone(),
                    },
                );
                let guard = InflightGuard {
                    map: self.shared.inflight.clone(),
                    key: key.clone(),
                };
                (rx, place_id, Some((tx, place, started, guard)))
            }
        };
        if let Some((tx, place, started, guard)) = start {
            let (ports, cfg, shared, clock) = (
                self.ports.clone(),
                self.cfg.clone(),
                self.shared.clone(),
                self.clock.clone(),
            );
            tokio::spawn(async move {
                // Dropped in reverse order: the place in the queue first, then the key.
                let _guard = guard;
                let place = place;
                let Some(turn) = place.turn(started).await else {
                    return publish(&tx, not_started());
                };
                // Boxed, so a waiting order does not yet hold the pipeline's state.
                Box::pin(run(&*ports, &cfg, &shared, &clock, caller, &req, turn, &tx)).await;
            });
        }
        let answer = match tokio::time::timeout_at(deadline, rx.wait_for(|a| a.is_some())).await {
            Ok(Ok(answer)) => answer.clone().expect("checked is_some"),
            // The pipeline task ended without publishing (it panicked): nothing is known about the order.
            Ok(Err(_)) => Err(api_error(
                ApiErrorCode::OutcomeUnknown,
                "retry with the same request_id",
            )),
            // Still waiting for its turn: taken out of the line, so it never starts.
            Err(_) if self.shared.queue.withdraw(&key.tenant, place_id) => not_started(),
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

/// The whole path for one key. Publishes the answer as soon as it is known, then finishes any writes it owes. `held` is
/// the tenant's turn, given up once the approval is recorded or it is clear that there will be none.
#[allow(clippy::too_many_arguments)]
async fn run<P: OrderPorts>(
    p: &P,
    cfg: &OrderConfig,
    s: &Shared,
    clock: &TrustedClock,
    caller: CallerCert,
    req: &OrderRequest,
    held: Turn<'_>,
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
        Ok(Prior::NoSuchKey) => return publish(tx, no_such_key()),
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
            // Resolving may take minutes and decides nothing new: the tenant's next order need not wait for it.
            drop(held);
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

    let read = p.refresh(req).await;
    // Before anything is decided: the request_id window uses the AWS time of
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
        // Check the caller's certificate at this order's own trusted now. Nothing is recorded;
        // PB reconnects with its renewed certificate and retries with the same request_id.
        Some(now) if !caller.valid_at(now) => {
            drop(held);
            return publish(
                tx,
                never_sent(Err(api_error(
                    ApiErrorCode::Starting,
                    "caller certificate not valid at trusted now; reconnect and retry with the same request_id",
                ))),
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
    let Ok(approved) = approved else {
        return publish(tx, never_sent(ledger_unavailable()));
    };
    s.clear_uncertain(&key);

    let (prepared, receipts) = match p.sign(req).await {
        // A signature needs a KMS call: with no receipt nothing would record it, so nothing is sent (A-8).
        Sign::Signed(_, receipts) if receipts.is_empty() => (None, receipts),
        Sign::Signed(prepared, receipts) => (Some(prepared), receipts),
        Sign::Failed(receipts) => (None, receipts),
        // No KMS call was made, so there is no receipt: the order counts as not sent, and the refused record
        // un-counts the approved notional.
        Sign::Refused(reason) => {
            return refuse_after_approval(p, cfg, req, version, reason, approved, true, tx).await;
        }
    };
    // Every KMS call is recorded before anything is sent (and also when signing failed).
    for r in &receipts {
        if p.record_kms_call(req, r).await.is_err() {
            // The approved record exists; nothing is sent. Answer with approved's hash, then make sure the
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
        // Nothing was sent; the refused record un-counts the approved notional.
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
        // Nothing left the box; the refused record un-counts the approved notional.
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
            Err(LedgerDown) => never_sent(ledger_unavailable()),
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

/// The order is live. Answer `sent` at once (with the sent record's hash if it is written on the first try,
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

/// The send's outcome is unknown. Ask the exchange (about the approved order) until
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
    // Asked at each "not found": it can have become longer since the order was sent.
    let settle_ms = || {
        let window = p
            .settle_window(order)
            .clamp(MIN_SETTLE_WINDOW, MAX_SETTLE_WINDOW);
        i64::try_from(window.as_millis()).unwrap_or(i64::MAX)
    };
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
            Status::NotFound
                if not_found
                    .as_ref()
                    .is_some_and(|s| s.seen >= MIN_NOT_FOUND && s.waited_ms >= settle_ms()) =>
            {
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
                        waited_ms: 0,
                    });
                    s.seen += 1;
                    s.waited_ms = now.saturating_sub(s.t0);
                }
            }
            Status::Unreachable => not_found = None,
        }
        b.wait().await;
    }
}

/// The settle window's state for one unknown send.
struct Settling {
    /// Trusted time of the read after the first "not found".
    t0: i64,
    /// Consecutive "not found" polls whose following read brought AWS time.
    seen: u32,
    /// How long after `t0` the last read was: once that is the settle window, the next "not found" (polled after that
    /// read) decides.
    waited_ms: i64,
}
