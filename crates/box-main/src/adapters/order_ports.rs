//! box-main's [`OrderPorts`] (the order path's steps, FORMATS §14 as refined by §23) over the box crates.
//!
//! Owner: caphub-box-rulebook-3b. See [`super`] for the rules.
//!
//! - `refresh`: box-rulebook's freshness listing for the tenant (`RuleBookService::refresh`), with the `Date` of the
//!   S3 answer that listing brought (§47).
//! - `check`: the key's account and owner (keys-intake), the enforced rule book, the release-log off switches
//!   (box-freshness `check_order`, §13.1, §45), the exchange's single reference price and plan (box-ex, §56.6), then
//!   box-limits' `check` on the account index rebuilt from every ledger page (§40.4) with the order's
//!   [`super::limits::OrderSwitches`] (§67.12, §71.7; never `NoHistory`) and the band from `band_for` the notional was
//!   priced on (F7).
//! - §71.6: `check` and `record_approved` assume the caller's per-tenant lock (orders.rs) is held from `check` through
//!   `record_approved`; every account belongs to one tenant, so two orders can never both pass the cap. Each takes
//!   the account's own guard only inside its call (never stored between calls, so nothing can leak). If the tenant
//!   lock is ever narrowed, that change must re-own §71.6.
//! - Records go through the recorder: `approved`/`refused`/`sent` (`order_decision`), a refusal after an approval
//!   (`order_refused_after_approval`, must-keep), and every KMS receipt before the first request leaves (rank 13).
//!   `writes_settled` is the recorder's `health().drained`.
//! - `prior` answers from the account index (box-limits' answer rule, §61.4) and the record hash of that decision.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use box_ex_core::adapter::OrderPlan;
use box_ex_core::ports::{Account, KmsReceipt};
use box_limits::index::{AccountIndex, IndexEntry};
use pb_formats::order::{OrderOutcome, OrderRequest, OrderResponse, RefusalReason};
use pb_formats::record::Decision;
use pb_formats::rulebook::RuleBook;
use pb_formats::{Decimal, Exchange, Hash32, IdentityId, UnixMillis, FORMAT_VERSION};

use super::exchange::OrderCtx;
use super::limits::{AccountIndexes, OrderSwitches};
use crate::orders::{LedgerDown, OrderKey, OrderPorts, Prior, Refreshed, Sent, Sign, Status};

// ---------------------------------------------------------------------------------------------------------------------
// Seams (production implementations below; tests use fakes).

/// The exchange key behind an order: box-ex's account (API key, KMS signing key, passphrase) and the identity that owns
/// the key (its ledger stream, §19.7).
pub struct KeyAccount {
    pub account: Account,
    pub owner: IdentityId,
}

/// keys-intake: the attached, active key's account for `(tenant, key_ref)`, or why it can't be used
/// (`KeyNotAttached`, `KeyNotActive`, ...).
pub trait Accounts: Send + Sync + 'static {
    fn account_for(
        &self,
        order: &OrderRequest,
    ) -> impl Future<Output = Result<KeyAccount, RefusalReason>> + Send;
}

/// box-ex: one exchange's order steps.
pub trait OrderExchange: Send + Sync + 'static {
    type Prepared: Send + 'static;
    /// The single reference price (§56.6) and the plan priced on it, with the band in bps.
    fn plan(
        &self,
        order: &OrderRequest,
        band_bps: Option<u32>,
    ) -> impl Future<Output = Result<(Decimal, OrderPlan), RefusalReason>> + Send;
    fn sign(
        &self,
        exchange: Exchange,
        account: &Account,
        plan: &OrderPlan,
    ) -> impl Future<Output = Sign<Self::Prepared, KmsReceipt>> + Send;
    fn send(&self, prepared: Self::Prepared) -> impl Future<Output = Sent> + Send;
    fn order_status(
        &self,
        ctx: &OrderCtx,
        exchange: Exchange,
        account: &Account,
        symbol: &str,
    ) -> impl Future<Output = Status> + Send;
    fn settle_window(&self, exchange: Exchange) -> Duration;
}

/// box-rulebook: the rule book this box enforces for the tenant after a fresh listing, and that listing's `Date`.
pub trait RuleBookSource: Send + Sync + 'static {
    fn refresh(
        &self,
        order: &OrderRequest,
    ) -> impl Future<Output = (Result<RuleBook, RefusalReason>, Option<i64>)> + Send;
    /// The rule book enforced now (cached by the last refresh; never a newer unverified version).
    fn enforced(
        &self,
        order: &OrderRequest,
    ) -> impl Future<Output = Result<RuleBook, RefusalReason>> + Send;
}

/// box-freshness: off switches, activation and the fast-lane rule for this order, from a release-log read made now.
pub trait OffSwitches: Send + Sync + 'static {
    fn check(
        &self,
        order: &OrderRequest,
        owner: &IdentityId,
        accept_fast_lane: bool,
    ) -> impl Future<Output = Result<(), RefusalReason>> + Send;
}

/// The box's AWS settings as the last check found them (box-awsrules `check_box_settings` at boot and its periodic
/// re-check, box-transport). `Err` refuses the order with that reason; it is never a tenant stop (§67.6).
pub trait AwsSettings: Send + Sync + 'static {
    fn usable(&self) -> Result<(), RefusalReason>;
}

/// One decision found while rebuilding: its request id, decision and record hash.
#[derive(Clone, Debug, PartialEq)]
pub struct Recorded {
    pub request_id: String,
    pub decision: Decision,
    pub record_hash: Hash32,
}

/// The account index's inputs: every ledger page verified and rebuilt (limits.rs), the switches for this order, the
/// trusted now, and this box's PCR0.
pub trait IndexSource: Send + Sync + 'static {
    /// The rebuilt index and every order decision on it, or `TurnoverNotYetCounted` (fail closed).
    fn rebuild(
        &self,
        index: &AccountIndex,
        now: UnixMillis,
    ) -> impl Future<Output = Result<(AccountIndex, Vec<Recorded>), RefusalReason>> + Send;
    /// Fresh for this order (None: refuse).
    fn switches(&self) -> Option<OrderSwitches>;
    fn now(&self) -> Option<UnixMillis>;
    fn own_pcr0(&self) -> String;
}

/// The recorder's order records.
pub trait OrderRecords: Send + Sync + 'static {
    fn order_decision(
        &self,
        order: &OrderRequest,
        owner: Option<IdentityId>,
        version: u64,
        decision: Decision,
    ) -> impl Future<Output = Result<Hash32, WriteFail>> + Send;
    fn refused_after_approval(
        &self,
        order: &OrderRequest,
        owner: Option<IdentityId>,
        version: u64,
        refusal: RefusalReason,
    ) -> impl Future<Output = Result<Hash32, WriteFail>> + Send;
    fn kms_call(
        &self,
        ctx: &OrderCtx,
        receipt: &KmsReceipt,
    ) -> impl Future<Output = Result<(), ()>> + Send;
    fn drained(&self) -> bool;
    /// The recorder refuses new records until the box restarts (a final ledger refusal, box-records).
    fn halted(&self) -> bool;
}

// ---------------------------------------------------------------------------------------------------------------------
// The ports.

/// What `check` hands `record_approved` and `sign` for one order (taken, never shared).
struct Pending {
    plan: OrderPlan,
    account: Account,
    owner: IdentityId,
}

/// A decision record this boot signed: confirmed by the ledger, or queued in the recorder (it lands unchanged and
/// must never be signed again, box-records).
#[derive(Clone, Debug)]
enum Signed {
    Landed(Hash32),
    Queued(Hash32),
}

#[derive(Clone, Copy)]
enum Slot {
    Approved,
    Sent,
    Refused,
}

/// Per key: each decision signed once and the same hash returned again (idempotent writes, orders.rs), plus what
/// `check` learned (the key's owner for its stream, the version it approved under).
#[derive(Default)]
struct Written {
    approved: Option<Signed>,
    sent: Option<Signed>,
    refused: Option<Signed>,
    owner: Option<IdentityId>,
    version: Option<u64>,
}

impl Written {
    fn slot(&mut self, s: Slot) -> &mut Option<Signed> {
        match s {
            Slot::Approved => &mut self.approved,
            Slot::Sent => &mut self.sent,
            Slot::Refused => &mut self.refused,
        }
    }
}

/// Why a decision write did not confirm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteFail {
    /// Signed and queued: it will land unchanged. Never sign it again.
    Queued(Hash32),
    /// Not signed, or signed and dropped (final): a later call may write it.
    Failed,
}

pub struct BoxOrderPorts<X, A, R, O, I, W, G> {
    pub aws: Arc<G>,
    pub exchange: Arc<X>,
    pub accounts: Arc<A>,
    pub rulebooks: Arc<R>,
    pub off: Arc<O>,
    pub source: Arc<I>,
    pub records: Arc<W>,
    pub indexes: Arc<AccountIndexes>,
    pending: Mutex<HashMap<OrderKey, Pending>>,
    written: Mutex<HashMap<OrderKey, Written>>,
    /// Record hashes of decisions read from the ledger, per key (for `prior`).
    hashes: Mutex<HashMap<OrderKey, Vec<(Decision, Hash32)>>>,
}

fn key_of(req: &OrderRequest) -> OrderKey {
    OrderKey {
        tenant: req.tenant.clone(),
        key_ref: req.key_ref.clone(),
        request_id: req.request_id.clone(),
    }
}

fn account_of(t: &pb_formats::TenantId, k: &pb_formats::KeyRef) -> box_limits::index::Account {
    box_limits::index::Account {
        tenant: t.clone(),
        key_ref: k.clone(),
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl<X, A, R, O, I, W, G> BoxOrderPorts<X, A, R, O, I, W, G>
where
    G: AwsSettings,
    X: OrderExchange,
    A: Accounts,
    R: RuleBookSource,
    O: OffSwitches,
    I: IndexSource,
    W: OrderRecords,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        aws: Arc<G>,
        exchange: Arc<X>,
        accounts: Arc<A>,
        rulebooks: Arc<R>,
        off: Arc<O>,
        source: Arc<I>,
        records: Arc<W>,
        indexes: Arc<AccountIndexes>,
    ) -> Self {
        BoxOrderPorts {
            aws,
            exchange,
            accounts,
            rulebooks,
            off,
            source,
            records,
            indexes,
            pending: Mutex::default(),
            written: Mutex::default(),
            hashes: Mutex::default(),
        }
    }

    /// Under the account's guard: rebuild if this boot has not, keeping every decision's record hash.
    async fn ensure_rebuilt(&self, index: &mut AccountIndex) -> Result<(), RefusalReason> {
        if index.is_rebuilt() {
            return Ok(());
        }
        let now = self
            .source
            .now()
            .ok_or(RefusalReason::TurnoverNotYetCounted)?;
        let (rebuilt, recorded) = self.source.rebuild(index, now).await?;
        let a = rebuilt.account().clone();
        let mut h = lock(&self.hashes);
        for r in recorded {
            h.entry(OrderKey {
                tenant: a.tenant.clone(),
                key_ref: a.key_ref.clone(),
                request_id: r.request_id,
            })
            .or_default()
            .push((r.decision, r.record_hash));
        }
        drop(h);
        *index = rebuilt;
        Ok(())
    }

    fn note(&self, key: &OrderKey, decision: Decision, hash: &Hash32) {
        lock(&self.hashes)
            .entry(key.clone())
            .or_default()
            .push((decision, hash.clone()));
    }

    /// Record `entry` in the account index after its record was written (§71.6: under the caller's tenant lock), then
    /// drop per-order memory that has left the request_id window (§40.2).
    async fn apply(&self, req: &OrderRequest, entry: IndexEntry) {
        let mut ix = self
            .indexes
            .lock(&account_of(&req.tenant, &req.key_ref))
            .await;
        let (Some(now), true) = (self.source.now(), ix.is_rebuilt()) else {
            return;
        };
        if ix
            .apply(&req.request_id, entry, &self.source.own_pcr0(), now)
            .is_err()
        {
            // Never a turnover that misses a written decision: rebuild from the ledger at the next use.
            *ix = AccountIndex::new(ix.account().clone());
            return;
        }
        ix.prune(now);
        drop(ix);
        self.trim(now);
    }

    /// The account index forgets everything and is rebuilt from the ledger at its next use: after a write whose
    /// record may land later (queued, or the recorder's compensating refusal), so `prior` and turnover read it from
    /// the ledger once it is there (orders.rs waits for `writes_settled` before trusting `prior` for such a key).
    async fn invalidate(&self, req: &OrderRequest) {
        let mut ix = self
            .indexes
            .lock(&account_of(&req.tenant, &req.key_ref))
            .await;
        *ix = AccountIndex::new(ix.account().clone());
    }

    /// Per-order memory older than the request_id window (00:00 UTC yesterday less 5 minutes) is never asked again.
    fn trim(&self, now: UnixMillis) {
        let since = box_limits::index::query_since(now);
        let live =
            |k: &OrderKey| crate::orders::uuid_v7_millis(&k.request_id).is_some_and(|t| t >= since);
        lock(&self.written).retain(|k, _| live(k));
        lock(&self.hashes).retain(|k, _| live(k));
        lock(&self.pending).retain(|k, _| live(k));
    }

    /// The index's answer for this request (rebuilt from the ledger first if needed); `None` if it has none or the
    /// index can't be read now.
    async fn index_entry(&self, req: &OrderRequest) -> Result<Option<IndexEntry>, LedgerDown> {
        let mut ix = self
            .indexes
            .lock(&account_of(&req.tenant, &req.key_ref))
            .await;
        self.ensure_rebuilt(&mut ix).await.map_err(|_| LedgerDown)?;
        let off = self.source.switches().ok_or(LedgerDown)?;
        Ok(ix.get(&req.request_id, &off))
    }

    /// One decision record per key and kind (orders.rs: writes are idempotent; box-records: a queued record is never
    /// signed again). `after_approval`: a refusal of an approved order (must-keep, §14.7).
    async fn write(
        &self,
        req: &OrderRequest,
        slot: Slot,
        version: u64,
        decision: Decision,
        after_approval: bool,
    ) -> Result<Hash32, LedgerDown> {
        let key = key_of(req);
        let (known, owner) = {
            let mut w = lock(&self.written);
            let e = w.entry(key.clone()).or_default();
            (e.slot(slot).clone(), e.owner.clone())
        };
        match known {
            Some(Signed::Landed(h)) => return Ok(h),
            // Signed earlier and queued: wait for it to land, never sign a second one.
            // An empty queue does not prove the record landed: box-records also DROPS a queued record on a final
            // ledger answer. It counts only once the ledger itself returns it (security N1); otherwise it never
            // existed and the slot is cleared.
            Some(Signed::Queued(h)) if self.records.drained() => {
                self.invalidate(req).await;
                let landed = self.index_entry(req).await.is_ok()
                    && lock(&self.hashes)
                        .get(&key)
                        .is_some_and(|v| v.iter().any(|(_, x)| *x == h));
                if let Some(w) = lock(&self.written).get_mut(&key) {
                    *w.slot(slot) = landed.then(|| Signed::Landed(h.clone()));
                }
                return if landed { Ok(h) } else { Err(LedgerDown) };
            }
            Some(Signed::Queued(_)) => return Err(LedgerDown),
            None => {}
        }
        // A halted recorder signs nothing new (a final ledger refusal; it lasts until restart).
        if self.records.halted() {
            return Err(LedgerDown);
        }
        let owner = match owner {
            Some(o) => Some(o),
            // An order resumed after a restart: the key's owner from its verified chain.
            None => self.accounts.account_for(req).await.ok().map(|k| k.owner),
        };
        let r = if after_approval {
            let Decision::Refused { refusal } = decision.clone() else {
                return Err(LedgerDown);
            };
            self.records
                .refused_after_approval(req, owner, version, refusal)
                .await
        } else {
            self.records
                .order_decision(req, owner, version, decision.clone())
                .await
        };
        match r {
            Ok(h) => {
                if let Some(w) = lock(&self.written).get_mut(&key) {
                    *w.slot(slot) = Some(Signed::Landed(h.clone()));
                }
                self.note(&key, decision.clone(), &h);
                if let Ok(e) = Self::entry(req, version, decision) {
                    self.apply(req, e).await;
                }
                Ok(h)
            }
            Err(WriteFail::Queued(h)) => {
                if let Some(w) = lock(&self.written).get_mut(&key) {
                    *w.slot(slot) = Some(Signed::Queued(h));
                }
                self.invalidate(req).await;
                Err(LedgerDown)
            }
            Err(WriteFail::Failed) => {
                // A failed approved write may still land, and the recorder then queues its compensating refusal.
                if matches!(slot, Slot::Approved) {
                    self.invalidate(req).await;
                }
                Err(LedgerDown)
            }
        }
    }

    fn entry(req: &OrderRequest, version: u64, decision: Decision) -> Result<IndexEntry, ()> {
        Ok(IndexEntry {
            decision,
            order_hash: pb_formats::canonical::canonical_hash(req).map_err(|_| ())?,
            rulebook_version: version,
            symbol: req.symbol.clone(),
        })
    }

    async fn checks(
        &self,
        req: &OrderRequest,
        version: u64,
    ) -> Result<(Decimal, Pending), RefusalReason> {
        self.aws.usable()?;
        let ka = self.accounts.account_for(req).await?;
        let rulebook = self.rulebooks.enforced(req).await?;
        if rulebook.version != version {
            return Err(RefusalReason::RuleBookStale);
        }
        self.off
            .check(req, &ka.owner, rulebook.accept_fast_lane)
            .await?;
        let band_bps = box_limits::band_bps_for(&rulebook, req);
        let (reference, plan) = self.exchange.plan(req, band_bps).await?;
        let band = box_limits::band_for(&rulebook, req, &reference)?;
        let notional = box_limits::exact::render(plan.notional_usd);
        let now = self.source.now().ok_or(RefusalReason::Internal)?;
        // FORMATS §71.152: turnover is counted (index rebuilt, switches known) only when the rule book sets a cap.
        let counts_turnover = box_limits::rules_for(&rulebook, &req.key_ref)
            .daily_turnover_usd
            .is_some();
        let switches = if counts_turnover {
            Some(
                self.source
                    .switches()
                    .ok_or(RefusalReason::TurnoverNotYetCounted)?,
            )
        } else {
            None
        };
        let mut ix = self
            .indexes
            .lock(&account_of(&req.tenant, &req.key_ref))
            .await;
        if counts_turnover {
            self.ensure_rebuilt(&mut ix).await?;
        }
        let approved = box_limits::check(&box_limits::Input {
            rulebook: &rulebook,
            order: req,
            reference_price: &reference,
            band: &band,
            notional_usd: &notional,
            index: &ix,
            switches: switches
                .as_ref()
                .map(|s| s as &dyn box_limits::index::Switches),
            now,
        })?;
        Ok((
            box_limits::exact::render(approved),
            Pending {
                plan,
                account: ka.account,
                owner: ka.owner,
            },
        ))
    }
}

impl<X, A, R, O, I, W, G> OrderPorts for BoxOrderPorts<X, A, R, O, I, W, G>
where
    G: AwsSettings,
    X: OrderExchange,
    A: Accounts,
    R: RuleBookSource,
    O: OffSwitches,
    I: IndexSource,
    W: OrderRecords,
{
    type Prepared = X::Prepared;
    type Receipt = KmsReceipt;

    async fn prior(&self, key: &OrderKey) -> Result<Prior, LedgerDown> {
        let mut ix = self
            .indexes
            .lock(&account_of(&key.tenant, &key.key_ref))
            .await;
        self.ensure_rebuilt(&mut ix).await.map_err(|_| LedgerDown)?;
        let off = self.source.switches().ok_or(LedgerDown)?;
        let Some(entry) = ix.get(&key.request_id, &off) else {
            return Ok(Prior::None);
        };
        drop(ix);
        let hash = lock(&self.hashes)
            .get(key)
            .and_then(|v| {
                v.iter()
                    .rev()
                    .find(|(d, _)| *d == entry.decision)
                    .map(|(_, h)| h.clone())
            })
            .ok_or(LedgerDown)?;
        Ok(match entry.decision {
            Decision::Approved { .. } => Prior::Unresolved {
                approved_hash: hash,
                order_hash: entry.order_hash,
                version: entry.rulebook_version,
            },
            Decision::Sent { exchange_order_id } => Prior::Decided {
                response: OrderResponse {
                    v: FORMAT_VERSION,
                    request_id: key.request_id.clone(),
                    outcome: OrderOutcome::Sent { exchange_order_id },
                    record_hash: hash,
                },
                order_hash: entry.order_hash,
            },
            Decision::Refused { refusal } => Prior::Decided {
                response: OrderResponse {
                    v: FORMAT_VERSION,
                    request_id: key.request_id.clone(),
                    outcome: OrderOutcome::Refused { refusal },
                    record_hash: hash,
                },
                order_hash: entry.order_hash,
            },
        })
    }

    async fn refresh(&self, req: &OrderRequest) -> Refreshed {
        let (rb, server_time_ms) = self.rulebooks.refresh(req).await;
        Refreshed {
            outcome: rb.map(|r| r.version),
            server_time_ms,
        }
    }

    /// Assumes the caller's per-tenant lock (orders.rs), held until `record_approved` returns (§71.6).
    async fn check(&self, req: &OrderRequest, version: u64) -> Result<Decimal, RefusalReason> {
        let (notional, pending) = self.checks(req, version).await?;
        let mut p = lock(&self.pending);
        let owner = pending.owner.clone();
        p.insert(key_of(req), pending);
        drop(p);
        let mut w = lock(&self.written);
        let e = w.entry(key_of(req)).or_default();
        e.owner = Some(owner);
        e.version = Some(version);
        Ok(notional)
    }

    async fn record_refused(
        &self,
        req: &OrderRequest,
        version: Option<u64>,
        reason: &RefusalReason,
    ) -> Result<Hash32, LedgerDown> {
        lock(&self.pending).remove(&key_of(req));
        // After an approval (this boot's, or an earlier boot's still in the index: a resumed order), the refusal is
        // the must-keep kind (§14.7, §23.2).
        let approved = lock(&self.written)
            .get(&key_of(req))
            .is_some_and(|w| w.approved.is_some())
            || matches!(
                // The index can't be read: never guess "not approved" (security A1).
                self.index_entry(req).await?.map(|e| e.decision),
                Some(Decision::Approved { .. })
            );
        let d = Decision::Refused {
            refusal: reason.clone(),
        };
        self.write(req, Slot::Refused, version.unwrap_or(0), d, approved)
            .await
    }

    /// Assumes the caller's per-tenant lock (orders.rs), held since `check` (§71.6).
    async fn record_approved(
        &self,
        req: &OrderRequest,
        version: u64,
        notional_usd: &Decimal,
    ) -> Result<Hash32, LedgerDown> {
        let d = Decision::Approved {
            notional_usd: notional_usd.clone(),
        };
        let r = self.write(req, Slot::Approved, version, d, false).await;
        if r.is_err() {
            // Orders answers 503 and never signs: the plan is not needed any more.
            lock(&self.pending).remove(&key_of(req));
        }
        r
    }

    async fn sign(&self, req: &OrderRequest) -> Sign<Self::Prepared, KmsReceipt> {
        let Some(p) = lock(&self.pending).remove(&key_of(req)) else {
            return Sign::Failed(vec![]);
        };
        self.exchange.sign(req.exchange, &p.account, &p.plan).await
    }

    async fn record_kms_call(
        &self,
        req: &OrderRequest,
        receipt: &KmsReceipt,
    ) -> Result<(), LedgerDown> {
        self.records
            .kms_call(&OrderCtx::of(req), receipt)
            .await
            .map_err(|_| LedgerDown)
    }

    async fn send(&self, prepared: Self::Prepared) -> Sent {
        self.exchange.send(prepared).await
    }

    async fn order_status(&self, req: &OrderRequest) -> Status {
        let Ok(ka) = self.accounts.account_for(req).await else {
            return Status::Unreachable;
        };
        self.exchange
            .order_status(&OrderCtx::of(req), req.exchange, &ka.account, &req.symbol)
            .await
    }

    async fn record_sent(
        &self,
        req: &OrderRequest,
        exchange_order_id: &str,
    ) -> Result<Hash32, LedgerDown> {
        // A `sent` names the version the order was approved under.
        let known = lock(&self.written)
            .get(&key_of(req))
            .and_then(|w| w.version);
        let v = match known {
            Some(v) => v,
            None => self
                .index_entry(req)
                .await?
                .filter(|e| matches!(e.decision, Decision::Approved { .. }))
                .map(|e| e.rulebook_version)
                .ok_or(LedgerDown)?,
        };
        let d = Decision::Sent {
            exchange_order_id: exchange_order_id.to_string(),
        };
        self.write(req, Slot::Sent, v, d, false).await
    }

    fn settle_window(&self, req: &OrderRequest) -> Duration {
        self.exchange.settle_window(req.exchange)
    }

    fn writes_settled(&self) -> bool {
        self.records.drained()
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Production implementations.

/// box-ex's planning error as the order's refusal (exchange.rs `plan_order` docs). Exchange text never reaches the
/// answer: only the exchange's code.
fn plan_refusal(e: box_ex_core::error::AdapterError) -> RefusalReason {
    use box_ex_core::error::AdapterError as E;
    match e {
        E::ExchangeUnavailable(_) | E::Protocol(_) => RefusalReason::ExchangeUnavailable,
        E::Malformed(_) => RefusalReason::Malformed {
            detail: "the order cannot be expressed on this exchange".into(),
        },
        E::Exchange { code, .. } => RefusalReason::ExchangeRejected { code },
        E::Kms(_) => RefusalReason::KmsUnavailable,
        E::NoTrustedTime => RefusalReason::Internal,
    }
}

impl<K, H, S> OrderExchange for super::exchange::ExchangeOrders<K, H, S>
where
    K: box_ex_core::ports::KmsSigner + Send + Sync + 'static,
    H: box_ex_core::ports::ExchangeHttp + Send + Sync + 'static,
    S: super::exchange::KmsCallSink,
{
    type Prepared = super::exchange::ExchangePrepared;

    async fn plan(
        &self,
        order: &OrderRequest,
        band_bps: Option<u32>,
    ) -> Result<(Decimal, OrderPlan), RefusalReason> {
        self.plan_order(order, band_bps).await.map_err(plan_refusal)
    }

    async fn sign(
        &self,
        exchange: Exchange,
        account: &Account,
        plan: &OrderPlan,
    ) -> Sign<Self::Prepared, KmsReceipt> {
        super::exchange::ExchangeOrders::sign(self, exchange, account, plan).await
    }

    async fn send(&self, prepared: Self::Prepared) -> Sent {
        use box_ex_core::adapter::Sent as Ex;
        match super::exchange::ExchangeOrders::send(self, prepared).await {
            Ex::Accepted { exchange_order_id } => Sent::Accepted { exchange_order_id },
            Ex::Rejected { code } => Sent::Rejected { code },
            Ex::NotSent { .. } => Sent::NotSent,
            Ex::Unknown => Sent::Unknown,
        }
    }

    async fn order_status(
        &self,
        ctx: &OrderCtx,
        exchange: Exchange,
        account: &Account,
        symbol: &str,
    ) -> Status {
        let Ok(coid) = self.client_order_id(exchange, &ctx.request_id) else {
            return Status::Unreachable;
        };
        super::exchange::ExchangeOrders::order_status(self, ctx, exchange, account, symbol, &coid)
            .await
    }

    fn settle_window(&self, exchange: Exchange) -> Duration {
        super::exchange::ExchangeOrders::settle_window(self, exchange)
    }
}

/// A recorder failure as the adapter needs it: queued (it lands later, never sign again) or not.
fn write_fail(e: box_records::RecordError) -> WriteFail {
    match e {
        box_records::RecordError::Ledger { record_hash, .. } if e.is_queued() => {
            WriteFail::Queued(record_hash)
        }
        _ => WriteFail::Failed,
    }
}

impl OrderRecords for super::BoxRecorder {
    async fn order_decision(
        &self,
        order: &OrderRequest,
        owner: Option<IdentityId>,
        version: u64,
        decision: Decision,
    ) -> Result<Hash32, WriteFail> {
        super::BoxRecorder::order_decision(self, order, owner, version, decision)
            .await
            .map(|c| c.record_hash)
            .map_err(write_fail)
    }
    async fn refused_after_approval(
        &self,
        order: &OrderRequest,
        owner: Option<IdentityId>,
        version: u64,
        refusal: RefusalReason,
    ) -> Result<Hash32, WriteFail> {
        super::BoxRecorder::order_refused_after_approval(self, order, owner, version, refusal)
            .await
            .map(|c| c.record_hash)
            .map_err(write_fail)
    }
    async fn kms_call(&self, ctx: &OrderCtx, receipt: &KmsReceipt) -> Result<(), ()> {
        super::exchange::KmsCallSink::kms_call(self, ctx, receipt).await
    }
    fn drained(&self) -> bool {
        self.health().drained
    }
    fn halted(&self) -> bool {
        self.health().halted
    }
}

/// box-rulebook's service (its rule books), with the trusted clock.
pub struct ServiceBooks<T> {
    pub service: Arc<T>,
    pub deps: super::BoxDeps,
}

impl<S, C, V, B, L, W, X> RuleBookSource
    for ServiceBooks<box_rulebook::RuleBooks<S, C, V, B, L, W, X>>
where
    S: box_rulebook::ports::ObjectStore + 'static,
    C: box_rulebook::ports::TenantCipher + 'static,
    V: box_rulebook::ports::StatementVerifier + 'static,
    B: box_rulebook::ports::BoxKeys + 'static,
    L: box_rulebook::ports::LedgerReader + 'static,
    W: box_rulebook::ports::RecordWriter + 'static,
    X: box_rulebook::ports::SwitchReader + 'static,
{
    async fn refresh(
        &self,
        order: &OrderRequest,
    ) -> (Result<RuleBook, RefusalReason>, Option<i64>) {
        let Some(now) = self.deps.trusted_now() else {
            return (Err(RefusalReason::Internal), None);
        };
        let (r, date) =
            super::rulebook::with_s3_date(self.service.refresh(&order.tenant, now)).await;
        // §71.121: no rule book (NoRuleBook) is refused RuleBookUnavailable on every log; absence grants nothing.
        (r.map_err(|e| e.refusal()), date)
    }
    async fn enforced(&self, order: &OrderRequest) -> Result<RuleBook, RefusalReason> {
        // A stopped tenant or a poisoned cache keeps its own refusal (TenantStopped / Internal).
        self.service
            .enforced_checked(&order.tenant)
            .map_err(|e| e.refusal())?
            .ok_or(RefusalReason::RuleBookUnavailable)
    }
}

/// box-freshness' order check over the public release-log bucket, for the running box's PCR0.
pub struct ReleaseLogOff<H> {
    pub log: super::rulebook::LiveLog<H>,
    pub own_pcr0: String,
}

impl<H: box_aws::http::AwsHttp + 'static> OffSwitches for ReleaseLogOff<H> {
    async fn check(
        &self,
        order: &OrderRequest,
        owner: &IdentityId,
        accept_fast_lane: bool,
    ) -> Result<(), RefusalReason> {
        let store = crate::release_store::ReleaseLogStore {
            s3: box_aws::s3::PublicS3 {
                http: &*self.log.http,
                endpoint: &self.log.endpoint,
                path_style_bucket: self.log.path_style_bucket.as_deref(),
                expected_bucket_owner: &self.log.expected_bucket_owner,
            },
        };
        let scope = box_freshness::order::OrderScope {
            tenant: &order.tenant,
            accept_fast_lane,
            exchange: order.exchange,
            key_ref: &order.key_ref,
            owner_identity: owner,
            own_pcr0: &self.own_pcr0,
        };
        self.log
            .follower
            .check_order(&store, &scope)
            .await
            .map_err(|r| r.reason())
    }
}

/// The running box's PCR0 (lowercase hex) from its attester; `None` if it can't report one.
pub fn own_pcr0(deps: &super::BoxDeps) -> Option<String> {
    let pcrs = deps.attester.pcrs().ok()?;
    pcrs.0.get(&0).map(hex::encode)
}

/// The account index from the ledger (limits.rs): every page verified under one snapshot and rebuilt, with each
/// order decision's record hash kept for `prior`.
pub struct LedgerIndexSource<P, V> {
    pub deps: super::BoxDeps,
    pub pins: Arc<P>,
    pub versions: Arc<V>,
    pub own_pcr0: String,
    signers: Mutex<box_records::SignerCache>,
}

impl<P, V> LedgerIndexSource<P, V> {
    pub fn new(deps: super::BoxDeps, pins: Arc<P>, versions: Arc<V>, own_pcr0: String) -> Self {
        LedgerIndexSource {
            deps,
            pins,
            versions,
            own_pcr0,
            signers: Mutex::new(box_records::SignerCache::new()),
        }
    }
}

/// Every order decision on the pages, with its record hash.
fn recorded(
    pages: &[Result<pb_formats::api::BoxOrdersResponse, String>],
) -> Result<Vec<Recorded>, RefusalReason> {
    let mut out = Vec::new();
    for p in pages.iter().flatten() {
        for row in &p.records {
            if let pb_formats::record::RecordBody::OrderDecision {
                request_id,
                decision,
                ..
            } = &row.record.body
            {
                out.push(Recorded {
                    request_id: request_id.clone(),
                    decision: decision.clone(),
                    record_hash: row
                        .record
                        .hash()
                        .map_err(|_| RefusalReason::TurnoverNotYetCounted)?,
                });
            }
        }
    }
    Ok(out)
}

impl<P, V> IndexSource for LedgerIndexSource<P, V>
where
    P: box_records::PinVerifier + 'static,
    V: box_records::VersionStatus + 'static,
{
    async fn rebuild(
        &self,
        index: &AccountIndex,
        now: UnixMillis,
    ) -> Result<(AccountIndex, Vec<Recorded>), RefusalReason> {
        let not_counted = || RefusalReason::TurnoverNotYetCounted;
        let account = index.account().clone();
        let pages = crate::box_orders::fetch_box_orders(
            &*self.deps.ledger,
            &account.tenant,
            &account.key_ref,
            box_limits::index::query_since(now),
        )
        .await;
        let off = self.switches().ok_or_else(not_counted)?;
        let mut cache = lock(&self.signers);
        let mut verifier = super::limits::LedgerPages::new(
            &mut cache,
            &*self.pins,
            &*self.versions,
            &account.tenant,
        );
        // §13.12 fill cross-check: this version passes no fills (FORMATS §57.7 `fills_since` is not read here).
        // With an empty list a box-tagged fill without a counted record raises no alarm here.
        let rebuilt = box_limits::index::rebuild(&mut verifier, &account, &pages, &[], &off, now)?;
        Ok((rebuilt, recorded(&pages)?))
    }
    fn switches(&self) -> Option<OrderSwitches> {
        OrderSwitches::take(&self.deps)
    }
    fn now(&self) -> Option<UnixMillis> {
        UnixMillis::try_from(self.deps.trusted_now()?.ms()).ok()
    }
    fn own_pcr0(&self) -> String {
        self.own_pcr0.clone()
    }
}

/// keys-intake's accounts (`BoxAccounts::account_for`: the key's KMS signing key and unsealed passphrase) with the key's
/// owner from the same verified key chain.
pub struct IntakeAccounts<K, KR, R, N> {
    pub accounts: Arc<super::intake::BoxAccounts<K, KR, R>>,
    pub records: Arc<N>,
}

impl<K, KR, R, N> Accounts for IntakeAccounts<K, KR, R, N>
where
    K: super::intake::IntakeKms + 'static,
    KR: super::intake::KeyRecords + 'static,
    R: super::intake::IntakeRecorder + 'static,
    N: super::intake::KeyRecords + 'static,
{
    async fn account_for(&self, order: &OrderRequest) -> Result<KeyAccount, RefusalReason> {
        let owner = match self.records.newest(&order.key_ref).await {
            Ok(Some(r)) => r.owner,
            Ok(None) | Err(super::intake::StoreError::Stopped) => {
                return Err(RefusalReason::KeyNotActive)
            }
            Err(super::intake::StoreError::Unavailable(_)) => {
                return Err(RefusalReason::S3Unavailable)
            }
        };
        let account = self
            .accounts
            .account_for(&order.tenant, &order.key_ref, Some(&order.request_id))
            .await?;
        Ok(KeyAccount { account, owner })
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The box's composition (box-transport calls this from main).

use crate::aws_http::BoxAwsHttp;
use crate::ledger::MtlsLedger;
use crate::session::BoxSession;
use box_freshness::follower::ReleaseLogFollower;

/// The record-key pin verifier at the time of use: box-main's attestation check (§25) against the release log's
/// activations as they are now (pin.rs `AttestPinVerifierSource`), so a version activated after boot is admitted.
pub struct LivePins {
    pub source: crate::pin::AttestPinVerifierSource,
    pub log: Arc<ReleaseLogFollower>,
}

impl box_records::PinVerifier for LivePins {
    fn pin_from_attestation(
        &self,
        attestation_document: &pb_formats::B64u,
        record_public_key: &pb_formats::B64u,
    ) -> Option<pb_formats::record::PinnedRecordKey> {
        self.source
            .verifier(&self.log)?
            .pin_from_attestation(attestation_document, record_public_key)
    }
}

/// The shared follower as box-transport's `LogView` (for `ReleaseLogVersions`).
pub struct FollowerView(pub Arc<ReleaseLogFollower>);

impl super::version_status::LogView for FollowerView {
    fn head_seq(&self) -> Option<u64> {
        self.0.head_seq()
    }
    fn switched_off(&self) -> Option<Vec<pb_formats::releaselog::SwitchScope>> {
        self.0.switched_off()
    }
}

type BoxKms = box_aws::kms::Kms<'static, BoxAwsHttp, BoxSession>;
type BoxReads = box_aws::reads::AwsReads<'static, BoxAwsHttp, BoxSession>;
type ViewFn = Box<dyn Fn() -> Option<box_awsrules::check::ReleaseView> + Send + Sync>;
type Pins = super::rulebook::PinStore<MtlsLedger, LivePins>;

/// box-rulebook's service as the box runs it (one per boot; its `Env` is shared by every rule-book, identity and key
/// path).
pub type RuleBookService = box_rulebook::RuleBooks<
    super::rulebook::SigningStore<BoxAwsHttp, BoxSession>,
    box_rulebook::envelope::EnvelopeCipher<
        super::rulebook::RuleBookKms<BoxKms, super::rulebook::AwsRulesKeyCheck<BoxReads, ViewFn>>,
    >,
    super::rulebook::Statements<
        super::BoxRecorder,
        super::intake::BoxReplayClaims<super::BoxRecorder>,
    >,
    super::rulebook::FileKeys<super::BoxRecorder, MtlsLedger, LivePins, ReleaseLogFollower>,
    super::rulebook::LedgerHeads<MtlsLedger, LivePins>,
    super::rulebook::Writer,
    super::rulebook::Switches<super::rulebook::LiveLog<BoxAwsHttp>>,
>;

/// What [`production`] builds: the order ports, plus the shared rule-book service and its verified store for the
/// other paths box-transport wires (rule-book API, keys-passkeys `OwnerChains`, keys-intake `StoredKeys`).
pub struct Production<G> {
    pub ports: Arc<ProductionPorts<G>>,
    pub rulebooks: Arc<RuleBookService>,
    pub store: Arc<super::rulebook::VerifiedStore<RuleBookService>>,
}

type BoxIntakeKms = super::kms_s3::KmsS3<'static, BoxSession>;

/// The box's order ports.
pub type ProductionPorts<G> = BoxOrderPorts<
    super::exchange::ExchangeOrders<BoxKms, super::exchange::BoxExchangeHttp, super::BoxRecorder>,
    IntakeAccounts<
        BoxIntakeKms,
        super::rulebook::VerifiedStore<RuleBookService>,
        super::BoxRecorder,
        super::rulebook::VerifiedStore<RuleBookService>,
    >,
    ServiceBooks<RuleBookService>,
    ReleaseLogOff<BoxAwsHttp>,
    LedgerIndexSource<LivePins, super::version_status::ReleaseLogVersions<FollowerView>>,
    super::BoxRecorder,
    G,
>;

/// Builds everything the order path needs from the box's handles. `anchor`: this build's attestation trust anchor
/// (main.rs). `sealing_key_arn`: from §71.32's `find_sealing_key` at boot (box-awsrules' expectations).
/// `exchange_call_timeout`: box-ex's per-call limit.
///
/// The KMS/S3 handles borrow the box's handles; ports must be `'static`, so one copy of `BoxDeps` and of the KMS
/// adapter is leaked for the life of the process (built once per boot).
pub fn production<G: AwsSettings>(
    deps: &super::BoxDeps,
    aws: Arc<G>,
    anchor: box_attest_seal::verify::TrustAnchor,
    sealing_key_arn: &str,
    exchange_call_timeout: Duration,
) -> Result<Production<G>, String> {
    let d: &'static super::BoxDeps = Box::leak(Box::new(deps.clone()));
    let ks: &'static BoxIntakeKms =
        Box::leak(Box::new(BoxIntakeKms::boxed(d).map_err(|e| e.to_string())?));
    let pcr0 = own_pcr0(d).ok_or("the attester reports no PCR0")?;
    let live = |anchor| LivePins {
        source: crate::pin::AttestPinVerifierSource { anchor },
        log: d.release_log.clone(),
    };
    let index_pins = Arc::new(live(anchor.clone()));
    // FORMATS §71.158: activations (switched-off ones included) tell a stranded signer from a transient failure.
    let activations_log = d.release_log.clone();
    let pins = Arc::new(
        Pins::new(d.ledger.clone(), live(anchor)).with_activations(Box::new(move |p: &str| {
            activations_log
                .report()
                .map(|r| r.activations.iter().any(|a| a.pcr0 == p))
        })),
    );
    let view_pcr0 = pcr0.clone();
    let view_log = d.release_log.clone();
    let checker = super::rulebook::AwsRulesKeyCheck {
        port: Arc::new(ks.reads()),
        expectations: crate::awsrules::expectations(&d.config, sealing_key_arn),
        view: Box::new(move || crate::awsrules::release_view(&view_log, &view_pcr0)) as ViewFn,
    };
    let kms = super::rulebook::RuleBookKms {
        kms: Arc::new(ks.kms()),
        attester: d.attester.clone(),
        checker: Arc::new(checker),
        mode_a: super::rulebook::mode_a_arns(&d.config),
    };
    let passkeys = super::passkeys::Passkeys::from_deps(d).map_err(|e| format!("{e:?}"))?;
    let env = box_rulebook::Env::new(
        super::rulebook::SigningStore::from_deps(d),
        box_rulebook::envelope::EnvelopeCipher::new(kms),
        super::rulebook::Statements::from_deps(passkeys, d),
        super::rulebook::FileKeys {
            signer: d.recorder.clone(),
            pins: pins.clone(),
            log: d.release_log.clone(),
        },
        super::rulebook::LedgerHeads::new(d.ledger.clone(), pins.clone())
            .with_own_record_key(d.recorder.record_key_id().clone()),
        super::rulebook::Writer(d.recorder.clone()),
        super::rulebook::Switches(Arc::new(super::rulebook::LiveLog::from_deps(d))),
        d.config.keys_hosts.iter().cloned().collect(),
    )?
    .with_mode_c_rulebook_keys(super::rulebook::mode_c_keys(&d.config))?
    .with_door_ips(d.config.door_egress_ips.iter().cloned().collect())?;
    let rulebooks = Arc::new(box_rulebook::RuleBooks::new(env));
    let store = Arc::new(super::rulebook::VerifiedStore(rulebooks.clone()));
    let accounts = super::intake::BoxAccounts::new(
        Arc::new(BoxIntakeKms::boxed(d).map_err(|e| e.to_string())?),
        super::rulebook::VerifiedStore(rulebooks.clone()),
        d.recorder.clone(),
        d.config.aws.passphrase_key_arn.clone(),
    )
    .with_canary(d.config.canary_ids());
    let endpoints = super::exchange::ExchangeEndpoint::from_config(&d.config)?;
    let http = Arc::new(super::exchange::BoxExchangeHttp::from_deps(
        d,
        &endpoints,
        exchange_call_timeout,
    )?);
    let exchange = super::exchange::ExchangeOrders::from_deps(
        d,
        Arc::new(ks.kms()),
        http,
        d.recorder.clone(),
        &endpoints,
    )?;
    let source = LedgerIndexSource::new(
        d.clone(),
        index_pins,
        Arc::new(super::version_status::ReleaseLogVersions(FollowerView(
            d.release_log.clone(),
        ))),
        pcr0.clone(),
    );
    let ports = BoxOrderPorts::new(
        aws,
        Arc::new(exchange),
        Arc::new(IntakeAccounts {
            accounts: Arc::new(accounts),
            records: store.clone(),
        }),
        Arc::new(ServiceBooks {
            service: rulebooks.clone(),
            deps: d.clone(),
        }),
        Arc::new(ReleaseLogOff {
            log: super::rulebook::LiveLog::from_deps(d),
            own_pcr0: pcr0,
        }),
        Arc::new(source),
        d.recorder.clone(),
        Arc::new(AccountIndexes::new()),
    );
    Ok(Production {
        ports: Arc::new(ports),
        rulebooks,
        store,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::orders::{CallerCert, OrderConfig, Orders};
    use pb_formats::order::{OrderType, Side};
    use pb_formats::rulebook::{AccountRules, Approvers};
    use std::collections::BTreeMap;
    use std::rc::Rc;

    const NOW: i64 = 1_796_671_172_000;

    fn d(s: &str) -> Decimal {
        Decimal(s.into())
    }

    fn rulebook() -> RuleBook {
        RuleBook {
            v: 1,
            tenant: None,
            version: 1,
            prev_hash: None,
            tenant_name: "Example".into(),
            keys_host: "keys.example".into(),
            rulebook_kms_key_arn: None,
            approvers: Approvers {
                threshold: 1,
                identities: vec![Hash32::of(b"approver")],
            },
            accept_fast_lane: false,
            defaults: AccountRules {
                markets: None,
                max_order_notional_usd: Some(d("10000")),
                max_leverage: Some(d("10")),
                daily_turnover_usd: Some(d("1000")),
                price_band_bps: Some(500),
            },
            accounts: BTreeMap::new(),
            issued_at: NOW,
        }
    }

    /// A lowercase UUIDv7 for `ms` (the request id window is judged on it, §40.2).
    fn uuid7(ms: i64, n: u16) -> String {
        let h = format!("{ms:012x}");
        format!("{}-{}-7000-8000-{:012x}", &h[..8], &h[8..], n)
    }

    fn order(n: u16) -> OrderRequest {
        OrderRequest {
            v: FORMAT_VERSION,
            request_id: uuid7(NOW - 1_000, n),
            tenant: Hash32::of(b"tenant"),
            key_ref: Hash32::of(b"key"),
            rulebook_version_seen: 1,
            exchange: Exchange::Bybit,
            symbol: "linear:BTCUSDT".into(),
            side: Side::Buy,
            order_type: OrderType::Market,
            qty: d("0.006"),
            price: None,
            leverage: None,
            reduce_only: false,
        }
    }

    type Log = Arc<Mutex<Vec<String>>>;

    struct Ex(Log, bool);
    impl OrderExchange for Ex {
        type Prepared = String;
        async fn plan(
            &self,
            o: &OrderRequest,
            _: Option<u32>,
        ) -> Result<(Decimal, OrderPlan), RefusalReason> {
            let qty = box_limits::exact::parse("qty", &o.qty).unwrap();
            Ok((
                d("100000"),
                OrderPlan {
                    instrument: box_ex_core::symbol::Instrument {
                        category: "linear".into(),
                        native: "BTCUSDT".into(),
                    },
                    client_order_id: o.request_id.clone(),
                    buy: true,
                    qty,
                    limit_price: Some(box_limits::exact::parse("p", &d("105000")).unwrap()),
                    ioc: true,
                    reduce_only: false,
                    set_leverage: None,
                    notional_usd: box_limits::exact::parse("n", &d("600")).unwrap(),
                },
            ))
        }
        async fn sign(&self, _: Exchange, _: &Account, p: &OrderPlan) -> Sign<String, KmsReceipt> {
            self.0
                .lock()
                .unwrap()
                .push(format!("sign {}", p.client_order_id));
            let r = KmsReceipt {
                op: pb_formats::record::KmsOp::Sign,
                aws_request_id: String::new(),
                client_nonce: "1".repeat(32),
            };
            if self.1 {
                return Sign::Failed(vec![r]);
            }
            Sign::Signed(
                p.client_order_id.clone(),
                vec![KmsReceipt {
                    op: pb_formats::record::KmsOp::Sign,
                    aws_request_id: "req".into(),
                    client_nonce: "0".repeat(32),
                }],
            )
        }
        async fn send(&self, p: String) -> Sent {
            self.0.lock().unwrap().push(format!("send {p}"));
            Sent::Accepted {
                exchange_order_id: format!("ex-{p}"),
            }
        }
        async fn order_status(&self, _: &OrderCtx, _: Exchange, _: &Account, _: &str) -> Status {
            Status::NotFound
        }
        fn settle_window(&self, _: Exchange) -> Duration {
            Duration::from_secs(15)
        }
    }

    struct Accts;
    impl Accounts for Accts {
        async fn account_for(&self, _: &OrderRequest) -> Result<KeyAccount, RefusalReason> {
            Ok(KeyAccount {
                account: Account {
                    api_key: "k".into(),
                    key: box_ex_core::ports::SigningKey::Kms {
                        key_arn: "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-4000-8000-0000000000e1".into(),
                        kind: box_ex_core::ports::KeyKind::Hmac,
                    },
                    passphrase: None,
                },
                owner: Hash32::of(b"owner"),
            })
        }
    }

    struct Books;
    impl RuleBookSource for Books {
        async fn refresh(
            &self,
            _: &OrderRequest,
        ) -> (Result<RuleBook, RefusalReason>, Option<i64>) {
            (Ok(rulebook()), Some(NOW))
        }
        async fn enforced(&self, _: &OrderRequest) -> Result<RuleBook, RefusalReason> {
            Ok(rulebook())
        }
    }

    struct Open(Option<RefusalReason>);
    impl OffSwitches for Open {
        async fn check(
            &self,
            _: &OrderRequest,
            _: &IdentityId,
            _: bool,
        ) -> Result<(), RefusalReason> {
            self.0.clone().map_or(Ok(()), Err)
        }
    }

    /// One empty ledger page, verified: an index with nothing in it yet.
    struct Pages;
    impl box_limits::PageVerifier for Pages {
        type Verified = Rc<pb_formats::record::BoxRecord>;
        type Snapshot = ();
        fn snapshot(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn verify(
            &mut self,
            _: &(),
            p: &pb_formats::api::BoxOrdersResponse,
        ) -> Result<Vec<Self::Verified>, String> {
            Ok(p.records
                .iter()
                .map(|r| Rc::new(r.record.clone()))
                .collect())
        }
        fn unchanged(&self, _: &()) -> bool {
            true
        }
        fn signer_pcr0(&self, r: &Self::Verified) -> String {
            r.box_pcr0.clone()
        }
    }

    /// The ledger's rows for the account (signed records, as a restarted box reads them).
    struct Index(Vec<pb_formats::api::OrderRecord>);
    impl IndexSource for Index {
        async fn rebuild(
            &self,
            index: &AccountIndex,
            now: UnixMillis,
        ) -> Result<(AccountIndex, Vec<Recorded>), RefusalReason> {
            let pages = [Ok(pb_formats::api::BoxOrdersResponse {
                v: FORMAT_VERSION,
                signers: vec![],
                records: self.0.clone(),
                next_cursor: None,
            })];
            let off = self.switches().unwrap();
            let ix =
                box_limits::index::rebuild(&mut Pages, index.account(), &pages, &[], &off, now)?;
            Ok((ix, recorded(&pages)?))
        }
        fn switches(&self) -> Option<OrderSwitches> {
            Some(OrderSwitches::from_parts(
                Vec::<String>::new(),
                BTreeMap::new(),
                NOW,
            ))
        }
        fn now(&self) -> Option<UnixMillis> {
            Some(NOW)
        }
        fn own_pcr0(&self) -> String {
            "1".repeat(96)
        }
    }

    /// Records: logs each signed decision; `.2` scripts failures (popped per `order_decision`); `.3` is `drained`.
    struct Recs(
        Log,
        Mutex<u8>,
        Mutex<Vec<WriteFail>>,
        std::sync::atomic::AtomicBool,
        std::sync::atomic::AtomicBool,
    );
    impl Recs {
        fn new(log: &Log) -> Self {
            Recs(
                log.clone(),
                Mutex::new(0),
                Mutex::default(),
                std::sync::atomic::AtomicBool::new(true),
                std::sync::atomic::AtomicBool::new(false),
            )
        }
    }
    impl OrderRecords for Recs {
        async fn order_decision(
            &self,
            o: &OrderRequest,
            _: Option<IdentityId>,
            _: u64,
            d: Decision,
        ) -> Result<Hash32, WriteFail> {
            let kind = match d {
                Decision::Approved { .. } => "approved",
                Decision::Sent { .. } => "sent",
                Decision::Refused { .. } => "refused",
            };
            self.0
                .lock()
                .unwrap()
                .push(format!("{kind} {}", o.request_id));
            let mut n = self.1.lock().unwrap();
            *n += 1;
            if let Some(f) = self.2.lock().unwrap().pop() {
                return Err(match f {
                    WriteFail::Queued(_) => WriteFail::Queued(Hash32::of(&[*n])),
                    WriteFail::Failed => WriteFail::Failed,
                });
            }
            Ok(Hash32::of(&[*n]))
        }
        async fn refused_after_approval(
            &self,
            o: &OrderRequest,
            _: Option<IdentityId>,
            _: u64,
            _: RefusalReason,
        ) -> Result<Hash32, WriteFail> {
            self.0
                .lock()
                .unwrap()
                .push(format!("refused-after {}", o.request_id));
            Ok(Hash32::of(b"r"))
        }
        async fn kms_call(&self, ctx: &OrderCtx, _: &KmsReceipt) -> Result<(), ()> {
            self.0
                .lock()
                .unwrap()
                .push(format!("kms {}", ctx.request_id));
            Ok(())
        }
        fn drained(&self) -> bool {
            self.3.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn halted(&self) -> bool {
            self.4.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    struct Aws(Option<RefusalReason>);
    impl AwsSettings for Aws {
        fn usable(&self) -> Result<(), RefusalReason> {
            self.0.clone().map_or(Ok(()), Err)
        }
    }

    type TestPorts = BoxOrderPorts<Ex, Accts, Books, Open, Index, Recs, Aws>;

    fn orders(log: &Log) -> Arc<Orders<TestPorts>> {
        orders_with(log, None, false, None)
    }

    fn orders_with(
        log: &Log,
        off: Option<RefusalReason>,
        kms_fails: bool,
        aws: Option<RefusalReason>,
    ) -> Arc<Orders<TestPorts>> {
        orders_rows(log, off, kms_fails, aws, vec![])
    }

    fn orders_rows(
        log: &Log,
        off: Option<RefusalReason>,
        kms_fails: bool,
        aws: Option<RefusalReason>,
        rows: Vec<pb_formats::api::OrderRecord>,
    ) -> Arc<Orders<TestPorts>> {
        let ports = BoxOrderPorts::new(
            Arc::new(Aws(aws)),
            Arc::new(Ex(log.clone(), kms_fails)),
            Arc::new(Accts),
            Arc::new(Books),
            Arc::new(Open(off)),
            Arc::new(Index(rows)),
            Arc::new(Recs::new(log)),
            Arc::new(AccountIndexes::new()),
        );
        let clock = crate::trusted_time::TrustedClock::new();
        clock.observe_ms(NOW);
        Arc::new(Orders::new(Arc::new(ports), OrderConfig::default(), clock).unwrap())
    }

    fn caller() -> CallerCert {
        CallerCert {
            not_before: 0,
            not_after: i64::MAX / 1000,
        }
    }

    #[tokio::test]
    async fn an_order_is_approved_recorded_signed_and_sent_in_order() {
        let log: Log = Arc::default();
        let o = orders(&log);
        let r = o.handle(caller(), order(1)).await.unwrap();
        assert!(matches!(r.outcome, OrderOutcome::Sent { .. }), "{r:?}");
        let rid = order(1).request_id;
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                format!("approved {rid}"),
                format!("sign {rid}"),
                format!("kms {rid}"),
                format!("send {rid}"),
                format!("sent {rid}"),
            ],
            "approved before KMS; every receipt recorded before the request leaves (rank 13)"
        );
    }

    #[tokio::test]
    async fn two_concurrent_orders_cannot_both_pass_the_cap() {
        // §71.6: daily turnover 1000, each order 600: exactly one is approved.
        let log: Log = Arc::default();
        let o = orders(&log);
        let (a, b) = tokio::join!(o.handle(caller(), order(1)), o.handle(caller(), order(2)));
        let outcomes = [a.unwrap().outcome, b.unwrap().outcome];
        assert_eq!(
            outcomes
                .iter()
                .filter(|x| matches!(x, OrderOutcome::Sent { .. }))
                .count(),
            1,
            "{outcomes:?}"
        );
        assert!(
            outcomes.iter().any(|x| matches!(
                x,
                OrderOutcome::Refused {
                    refusal: RefusalReason::DailyTurnoverExceeded
                }
            )),
            "{outcomes:?}"
        );
    }

    #[tokio::test]
    async fn a_repeat_is_answered_from_the_index_with_its_record_hash() {
        let log: Log = Arc::default();
        let o = orders(&log);
        let first = o.handle(caller(), order(1)).await.unwrap();
        let again = o.handle(caller(), order(1)).await.unwrap();
        assert_eq!(first, again, "same outcome and record hash");
        assert_eq!(
            log.lock()
                .unwrap()
                .iter()
                .filter(|l| l.starts_with("send"))
                .count(),
            1,
            "never sent twice"
        );
    }

    #[tokio::test]
    async fn a_refused_check_is_recorded_and_nothing_is_signed() {
        let log: Log = Arc::default();
        let o = orders_with(&log, Some(RefusalReason::OffSwitch), false, None);
        let r = o.handle(caller(), order(1)).await.unwrap();
        assert_eq!(
            r.outcome,
            OrderOutcome::Refused {
                refusal: RefusalReason::OffSwitch
            }
        );
        assert_eq!(
            *log.lock().unwrap(),
            vec![format!("refused {}", order(1).request_id)]
        );
    }

    #[tokio::test]
    async fn a_kms_failure_records_its_receipt_and_refuses_after_the_approval() {
        let log: Log = Arc::default();
        let o = orders_with(&log, None, true, None);
        let r = o.handle(caller(), order(1)).await.unwrap();
        assert_eq!(
            r.outcome,
            OrderOutcome::Refused {
                refusal: RefusalReason::KmsUnavailable
            }
        );
        let l = log.lock().unwrap();
        let rid = order(1).request_id;
        assert_eq!(l.first(), Some(&format!("approved {rid}")));
        assert!(
            l.contains(&format!("kms {rid}")),
            "the lost call's receipt is recorded: {l:?}"
        );
        assert!(l.contains(&format!("refused-after {rid}")), "{l:?}");
        assert!(!l.iter().any(|x| x.starts_with("send")), "nothing sent");
    }

    #[tokio::test]
    async fn unusable_aws_settings_refuse_before_anything_else() {
        let log: Log = Arc::default();
        let o = orders_with(&log, None, false, Some(RefusalReason::AwsRulesMismatch));
        let r = o.handle(caller(), order(1)).await.unwrap();
        assert_eq!(
            r.outcome,
            OrderOutcome::Refused {
                refusal: RefusalReason::AwsRulesMismatch
            }
        );
        assert_eq!(
            *log.lock().unwrap(),
            vec![format!("refused {}", order(1).request_id)],
            "nothing planned or signed"
        );
    }

    // ---- red team's must-holds (re-tested after 3b-2)

    /// A decision another boot of this box signed, as the ledger returns it after a restart.
    async fn ledger_row(o: &OrderRequest, at: i64, d: Decision) -> pb_formats::api::OrderRecord {
        use box_records::testing::{FixedClock, MemoryLedger};
        let ledger = Arc::new(MemoryLedger::new());
        let rec = box_records::Recorder::with_clock(
            box_records::RecordKey::from_seed(&[9; 32]).unwrap(),
            "1".repeat(96),
            ledger.clone(),
            FixedClock::at(at),
        )
        .unwrap();
        rec.order_decision(o, None, 1, d).await.unwrap();
        let record = ledger.records().last().unwrap().0.clone();
        pb_formats::api::OrderRecord {
            arrived_day_ms: box_limits::request_id::day_start(at),
            record,
        }
    }

    fn order_at(ms: i64, n: u16) -> OrderRequest {
        OrderRequest {
            request_id: uuid7(ms, n),
            ..order(n)
        }
    }

    #[tokio::test]
    async fn redteam_1_prior_comes_from_the_ledger_across_the_whole_window_after_a_restart() {
        // A request_id from early yesterday (inside the window), decided by the previous boot: a fresh box (empty
        // memory) answers it from the ledger and never sends it again.
        let early = box_limits::request_id::day_start(NOW) - 86_400_000 + 3_600_000;
        let o = order_at(early, 7);
        let approved = ledger_row(
            &o,
            early + 500,
            Decision::Approved {
                notional_usd: d("600"),
            },
        )
        .await;
        let sent = ledger_row(
            &o,
            early + 1_000,
            Decision::Sent {
                exchange_order_id: "ex-1".into(),
            },
        )
        .await;
        let hash = sent.record.hash().unwrap();
        let log: Log = Arc::default();
        let orders = orders_rows(&log, None, false, None, vec![approved, sent]);
        let r = orders.handle(caller(), o).await.unwrap();
        assert_eq!(
            r.outcome,
            OrderOutcome::Sent {
                exchange_order_id: "ex-1".into()
            }
        );
        assert_eq!(r.record_hash, hash, "the ledger record's own hash");
        assert!(
            log.lock().unwrap().is_empty(),
            "nothing re-checked, signed or sent: {:?}",
            log.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn redteam_2_approved_but_unresolved_notional_counts_toward_turnover() {
        // The previous boot approved 600 today and never resolved it: a new 600 order exceeds the 1000 cap.
        let a = order_at(NOW - 60_000, 8);
        let approved = ledger_row(
            &a,
            NOW - 50_000,
            Decision::Approved {
                notional_usd: d("600"),
            },
        )
        .await;
        let log: Log = Arc::default();
        let orders = orders_rows(&log, None, false, None, vec![approved]);
        let r = orders.handle(caller(), order(9)).await.unwrap();
        assert_eq!(
            r.outcome,
            OrderOutcome::Refused {
                refusal: RefusalReason::DailyTurnoverExceeded
            }
        );
        assert!(!log.lock().unwrap().iter().any(|l| l.starts_with("sign")));
    }

    #[tokio::test]
    async fn redteam_3_sign_uses_only_the_checked_request() {
        let log: Log = Arc::default();
        let ports = BoxOrderPorts::new(
            Arc::new(Aws(None)),
            Arc::new(Ex(log.clone(), false)),
            Arc::new(Accts),
            Arc::new(Books),
            Arc::new(Open(None)),
            Arc::new(Index(vec![])),
            Arc::new(Recs::new(&log)),
            Arc::new(AccountIndexes::new()),
        );
        // Never checked: nothing to sign.
        assert!(matches!(ports.sign(&order(1)).await, Sign::Failed(r) if r.is_empty()));
        // Checked, then asked to sign a different body under the same key: the checked plan is what gets signed.
        ports.check(&order(1), 1).await.unwrap();
        let tampered = OrderRequest {
            qty: d("5"),
            ..order(1)
        };
        match ports.sign(&tampered).await {
            Sign::Signed(p, _) => assert_eq!(p, order(1).request_id),
            _ => panic!("expected a signature"),
        }
        assert_eq!(
            *log.lock().unwrap(),
            vec![format!("sign {}", order(1).request_id)]
        );
        // The plan is used once: a second sign has nothing.
        assert!(matches!(ports.sign(&order(1)).await, Sign::Failed(_)));
    }

    // ---- review fixes: queued writes, refusals after approval, plans after a failed approval

    fn ports_with(log: &Log, rows: Vec<pb_formats::api::OrderRecord>) -> (TestPorts, Arc<Recs>) {
        let recs = Arc::new(Recs::new(log));
        let p = BoxOrderPorts::new(
            Arc::new(Aws(None)),
            Arc::new(Ex(log.clone(), false)),
            Arc::new(Accts),
            Arc::new(Books),
            Arc::new(Open(None)),
            Arc::new(Index(rows)),
            recs.clone(),
            Arc::new(AccountIndexes::new()),
        );
        (p, recs)
    }

    fn sent_count(log: &Log) -> usize {
        log.lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("sent"))
            .count()
    }

    #[tokio::test]
    async fn a_queued_write_is_signed_once_and_answered_when_it_lands() {
        use std::sync::atomic::Ordering;
        let log: Log = Arc::default();
        let (p, recs) = ports_with(&log, vec![]);
        let o = order(1);
        p.check(&o, 1).await.unwrap();
        p.record_approved(&o, 1, &d("600")).await.unwrap();
        recs.2
            .lock()
            .unwrap()
            .push(WriteFail::Queued(Hash32::of(b"x")));
        recs.3.store(false, Ordering::SeqCst);
        assert_eq!(p.record_sent(&o, "ex-1").await, Err(LedgerDown), "queued");
        assert_eq!(
            p.record_sent(&o, "ex-1").await,
            Err(LedgerDown),
            "still queued: not signed again"
        );
        assert_eq!(sent_count(&log), 1);
        recs.3.store(true, Ordering::SeqCst);
        // Drained but not in the ledger: not counted as written (security N1), and not signed again by this call.
        assert_eq!(p.record_sent(&o, "ex-1").await, Err(LedgerDown));
        assert_eq!(
            sent_count(&log),
            1,
            "one signed record per key and decision"
        );
    }

    #[tokio::test]
    async fn a_refusal_after_an_earlier_boots_approval_is_the_must_keep_kind() {
        let o = order_at(NOW - 60_000, 4);
        let approved = ledger_row(
            &o,
            NOW - 50_000,
            Decision::Approved {
                notional_usd: d("600"),
            },
        )
        .await;
        let log: Log = Arc::default();
        let (p, _) = ports_with(&log, vec![approved]);
        p.record_refused(&o, Some(1), &RefusalReason::ExchangeUnavailable)
            .await
            .unwrap();
        assert_eq!(
            *log.lock().unwrap(),
            vec![format!("refused-after {}", o.request_id)]
        );
    }

    #[tokio::test]
    async fn a_failed_approved_write_drops_the_plan() {
        let log: Log = Arc::default();
        let (p, recs) = ports_with(&log, vec![]);
        p.check(&order(1), 1).await.unwrap();
        recs.2.lock().unwrap().push(WriteFail::Failed);
        assert_eq!(
            p.record_approved(&order(1), 1, &d("600")).await,
            Err(LedgerDown)
        );
        assert!(
            matches!(p.sign(&order(1)).await, Sign::Failed(r) if r.is_empty()),
            "nothing left to sign"
        );
    }

    // ---- security N1: a queued record the ledger refused is never treated as written

    #[tokio::test]
    async fn a_queued_record_dropped_by_the_ledger_is_never_signed_on() {
        use std::sync::atomic::Ordering;
        let log: Log = Arc::default();
        let (p, recs) = ports_with(&log, vec![]);
        let o = order(1);
        p.check(&o, 1).await.unwrap();
        recs.2
            .lock()
            .unwrap()
            .push(WriteFail::Queued(Hash32::of(b"x")));
        recs.3.store(false, Ordering::SeqCst);
        assert_eq!(
            p.record_approved(&o, 1, &d("600")).await,
            Err(LedgerDown),
            "queued"
        );
        // The ledger refuses it finally: box-records drops it (queue empty) and halts.
        recs.3.store(true, Ordering::SeqCst);
        recs.4.store(true, Ordering::SeqCst);
        // The retry: the approval is not in the ledger, so it is not written, and nothing new is signed.
        p.check(&o, 1).await.unwrap();
        assert_eq!(p.record_approved(&o, 1, &d("600")).await, Err(LedgerDown));
        let approvals = log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("approved"))
            .count();
        assert_eq!(approvals, 1, "no second approval while halted");
        // Once the recorder takes records again, a fresh approval is written (the dropped one never existed).
        recs.4.store(false, Ordering::SeqCst);
        assert!(p.record_approved(&o, 1, &d("600")).await.is_ok());
    }

    #[tokio::test]
    async fn a_queued_record_counts_once_the_ledger_returns_it() {
        use std::sync::atomic::Ordering;
        let o = order_at(NOW - 60_000, 3);
        let row = ledger_row(
            &o,
            NOW - 50_000,
            Decision::Approved {
                notional_usd: d("600"),
            },
        )
        .await;
        let h = row.record.hash().unwrap();
        let log: Log = Arc::default();
        // The ledger (after landing) holds exactly the record the recorder queued.
        let (p, recs) = ports_with(&log, vec![row]);
        recs.3.store(false, Ordering::SeqCst);
        // This boot signed the approval and the recorder queued it (its hash, as the ledger now returns it).
        lock(&p.written).entry(key_of(&o)).or_default().approved = Some(Signed::Queued(h.clone()));
        recs.3.store(true, Ordering::SeqCst);
        assert_eq!(p.record_approved(&o, 1, &d("600")).await, Ok(h));
    }

    #[tokio::test]
    async fn an_unreadable_index_never_downgrades_a_refusal_after_approval() {
        // A1: if the index can't be read, the refusal is not written as the optional kind.
        struct Down;
        impl IndexSource for Down {
            async fn rebuild(
                &self,
                _: &AccountIndex,
                _: UnixMillis,
            ) -> Result<(AccountIndex, Vec<Recorded>), RefusalReason> {
                Err(RefusalReason::TurnoverNotYetCounted)
            }
            fn switches(&self) -> Option<OrderSwitches> {
                Some(OrderSwitches::from_parts(
                    Vec::<String>::new(),
                    BTreeMap::new(),
                    NOW,
                ))
            }
            fn now(&self) -> Option<UnixMillis> {
                Some(NOW)
            }
            fn own_pcr0(&self) -> String {
                "1".repeat(96)
            }
        }
        let log: Log = Arc::default();
        let p = BoxOrderPorts::new(
            Arc::new(Aws(None)),
            Arc::new(Ex(log.clone(), false)),
            Arc::new(Accts),
            Arc::new(Books),
            Arc::new(Open(None)),
            Arc::new(Down),
            Arc::new(Recs::new(&log)),
            Arc::new(AccountIndexes::new()),
        );
        assert_eq!(
            p.record_refused(&order(1), Some(1), &RefusalReason::ExchangeUnavailable)
                .await,
            Err(LedgerDown)
        );
        assert!(log.lock().unwrap().is_empty(), "nothing written");
    }

    /// §71.121: a tenant with no rule book, as ServiceBooks reports it (NoRuleBook → its refusal, on every log).
    struct NoBooks;
    impl RuleBookSource for NoBooks {
        async fn refresh(
            &self,
            o: &OrderRequest,
        ) -> (Result<RuleBook, RefusalReason>, Option<i64>) {
            let e = box_rulebook::RuleBookError::NoRuleBook(o.tenant.clone());
            (Err(e.refusal()), Some(NOW))
        }
        async fn enforced(&self, _: &OrderRequest) -> Result<RuleBook, RefusalReason> {
            Err(RefusalReason::RuleBookUnavailable)
        }
    }

    struct BooksWith(RuleBook);
    impl RuleBookSource for BooksWith {
        async fn refresh(
            &self,
            _: &OrderRequest,
        ) -> (Result<RuleBook, RefusalReason>, Option<i64>) {
            (Ok(self.0.clone()), Some(NOW))
        }
        async fn enforced(&self, _: &OrderRequest) -> Result<RuleBook, RefusalReason> {
            Ok(self.0.clone())
        }
    }

    fn ports_books<R: RuleBookSource>(
        log: &Log,
        books: R,
    ) -> BoxOrderPorts<Ex, Accts, R, Open, Index, Recs, Aws> {
        BoxOrderPorts::new(
            Arc::new(Aws(None)),
            Arc::new(Ex(log.clone(), false)),
            Arc::new(Accts),
            Arc::new(books),
            Arc::new(Open(None)),
            Arc::new(Index(vec![])),
            Arc::new(Recs::new(log)),
            Arc::new(AccountIndexes::new()),
        )
    }

    #[tokio::test]
    async fn spec_71_121_a_no_rulebook_tenants_order_is_refused_on_dev_and_on_prod() {
        // The §71.89 version-0 path is gone: ServiceBooks maps NoRuleBook to its refusal and reads no log setting,
        // so every log setting answers the same.
        assert_eq!(
            box_rulebook::RuleBookError::NoRuleBook(Hash32::of(b"tenant")).refusal(),
            RefusalReason::RuleBookUnavailable
        );
        let log: Log = Arc::default();
        let p = ports_books(&log, NoBooks);
        let o = order(1);
        assert_eq!(
            p.refresh(&o).await.outcome,
            Err(RefusalReason::RuleBookUnavailable)
        );
        for version in [0, 1] {
            assert_eq!(
                p.check(&o, version).await.unwrap_err(),
                RefusalReason::RuleBookUnavailable,
                "version {version}"
            );
        }
        assert_eq!(sent_count(&log), 0);
    }

    #[tokio::test]
    async fn spec_71_121_a_rulebook_with_no_caps_trades_without_box_limits() {
        // Leverage 20× is over the test rule book's 10×…
        let log: Log = Arc::default();
        let mut o = order(1);
        o.leverage = Some(d("20"));
        assert_eq!(
            ports_books(&log, Books).check(&o, 1).await.unwrap_err(),
            RefusalReason::LeverageTooHigh
        );
        // …and approved under the silent v1's rules: every cap None (§71.121).
        let mut rb = rulebook();
        rb.accept_fast_lane = true;
        rb.defaults = AccountRules {
            markets: None,
            max_order_notional_usd: None,
            max_leverage: None,
            daily_turnover_usd: None,
            price_band_bps: None,
        };
        // §71.151: no band is no band check: the market order is approved (it goes out as the exchange's own market
        // order), and so is one with a band.
        assert_eq!(o.order_type, OrderType::Market);
        assert!(ports_books(&log, BooksWith(rb.clone()))
            .check(&o, 1)
            .await
            .is_ok());
        rb.defaults.price_band_bps = Some(30);
        assert!(ports_books(&log, BooksWith(rb)).check(&o, 1).await.is_ok());
    }
}
