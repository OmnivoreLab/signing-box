//! box-main's [`OrderPorts`] (the order path's steps) over the box crates.
//!
//! Owner: caphub-box-rulebook-3b. See [`super`] for the rules.
//!
//! - `refresh`: box-rulebook's freshness listing for the tenant (`RuleBookService::refresh`), with the `Date` of the
//!   S3 answer that listing brought.
//! - `check`: the key's account and owner (keys-intake), the enforced rule book, the release-log off switches
//!   (box-freshness `check_order`), the exchange's single reference price and plan (box-ex), then
//!   box-limits' `check` on the account index rebuilt from every ledger page with the order's
//!   [`super::limits::OrderSwitches`] (never `NoHistory`) and the band from `band_for` the notional was
//!   priced on (F7).
//! - Locking: `check` and `record_approved` assume the caller's per-tenant lock (orders.rs) is held from `check` through
//!   `record_approved`; every account belongs to one tenant, so two orders can never both pass the cap. Each takes
//!   the account's own guard only inside its call (never stored between calls, so nothing can leak). If the tenant
//!   lock is ever narrowed, that change must re-own this guarantee.
//! - Records go through the recorder: `approved`/`refused`/`sent` (`order_decision`), a refusal after an approval
//!   (`order_refused_after_approval`, must-keep), and every KMS receipt before the first request leaves (rank 13).
//!   `writes_settled` is the recorder's `health().drained`.
//! - Fills cross-check: the exchange's own fills of a key against the approvals on record, so a box version or a ledger
//!   that hides an order is noticed. It runs before the key's first order on a new index and then regularly
//!   ([`BoxOrderPorts::spawn_fill_checks`]). A fill with one of the box's order ids and no approval stops that key alone:
//!   new orders and amends are refused `UnrecordedFill`, cancels are not. A fill without a box id says nothing. The
//!   exchange lists the fills of the whole account, so the approval may be on record under another key of the same fund
//!   at the same exchange, one since removed included (a replaced key). Never under another fund's.
//! - `prior` answers from the account index (box-limits' answer rule) and the record hash of that decision.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use box_ex_core::adapter::OrderPlan;
use box_ex_core::host::{
    server_of_key, Approval, Entry, KeyServer, NamedServer, NotApproved, OldKeyServer,
};
use box_ex_core::ports::{Account, KmsReceipt};
use box_limits::index::{AccountIndex, ExchangeOrder, IndexEntry};
use pb_formats::order::{OrderOutcome, OrderRequest, OrderResponse, RefusalReason};
use pb_formats::record::Decision;
use pb_formats::rulebook::RuleBook;
use pb_formats::{
    Decimal, Exchange, Hash32, IdentityId, KeyRef, TenantId, UnixMillis, FORMAT_VERSION,
};

use super::exchange::{OrderCtx, RecordTarget};
use super::intake::{ACTIVE_RECHECK_INTERVAL, KEY_CHECK_INTERVAL};
use super::limits::{AccountIndexes, OrderSwitches};
use crate::orders::{LedgerDown, OrderKey, OrderPorts, Prior, Refreshed, Sent, Sign, Status};

// ---------------------------------------------------------------------------------------------------------------------
// Seams (production implementations below; tests use fakes).

/// The exchange key behind an order: box-ex's account (API key, KMS signing key, passphrase) and the identity that owns
/// the key (its ledger stream).
pub struct KeyAccount {
    pub account: Account,
    pub owner: IdentityId,
    /// The exchange server the key's connect statement names, for the order's tenant.
    pub server: Option<NamedServer>,
    /// For a key connected before statements named one: the server an older box version used it at. With neither, the
    /// key cannot be used.
    pub old_server: Option<OldKeyServer>,
}

impl KeyAccount {
    /// Whether the key's server depends on the rule book and the release log as they are now.
    fn needs_old_server(&self) -> bool {
        self.server.is_none() && self.old_server.is_some()
    }
}

/// keys-intake: the attached, active key's account for `(tenant, key_ref)`, or why it can't be used
/// (`KeyNotAttached`, `KeyNotActive`, ...).
pub trait Accounts: Send + Sync + 'static {
    fn account_for(
        &self,
        order: &OrderRequest,
    ) -> impl Future<Output = Result<KeyAccount, RefusalReason>> + Send;
    /// The same outside any order, with the fund the key is attached to. `None`: no key that can trade.
    fn key_account(
        &self,
        key_ref: &KeyRef,
    ) -> impl Future<Output = Result<Option<(TenantId, KeyAccount)>, RefusalReason>> + Send;
    /// Whether the fund has, or had, this key, from the key's verified record alone. Nothing is kept for the question.
    fn belongs(&self, tenant: &TenantId, key_ref: &KeyRef) -> impl Future<Output = Belongs> + Send;
    /// The fund's other keys at `exchange`, detached and removed ones included, among `known` and the keys of
    /// `owners`, each sent to `found` AS SOON AS it is told to be one (the caller checks it at once; a search cut off by
    /// time keeps what it sent). The keys of `owners` are looked at first. A key that can't be told to be one is left out.
    fn other_keys(
        &self,
        _tenant: &TenantId,
        _key_ref: &KeyRef,
        _exchange: Exchange,
        _owners: Vec<IdentityId>,
        _known: Vec<KeyRef>,
        _found: tokio::sync::mpsc::UnboundedSender<KeyRef>,
    ) -> impl Future<Output = ()> + Send {
        async {}
    }
}

/// Whose key a key_ref names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Belongs {
    /// Attached to the fund, or connected for it and since detached or removed: its orders may still be open.
    ToFund,
    /// No such key, or another fund's.
    No,
    /// Can't be told now, or not for this key: never taken for a no.
    Unclear,
}

fn belongs_to(key: &pb_formats::keys::KeyRecord, tenant: &TenantId) -> Belongs {
    if key.tenant.as_ref() == Some(tenant) || key.host_tenant.as_ref() == Some(tenant) {
        Belongs::ToFund
    } else if key.host_tenant.is_some() {
        Belongs::No
    } else {
        // An older key says only which fund it is attached to now, not which one it was.
        Belongs::Unclear
    }
}

pub const AMEND_LARGER: &str = "an amend cannot make an order larger";
pub const AMEND_SIZE_UNKNOWN: &str = "the order to amend could not be read at the exchange";

/// box-ex: one exchange's order steps.
pub trait OrderExchange: Send + Sync + 'static {
    type Prepared: Send + 'static;
    /// The single reference price and the plan priced on it, with the band in bps.
    fn plan(
        &self,
        to: &KeyServer,
        order: &OrderRequest,
        band_bps: Option<u32>,
    ) -> impl Future<Output = Result<(Decimal, OrderPlan), RefusalReason>> + Send;
    fn sign(
        &self,
        to: &KeyServer,
        account: &Account,
        plan: &OrderPlan,
    ) -> impl Future<Output = Sign<Self::Prepared, KmsReceipt>> + Send;
    fn send(&self, prepared: Self::Prepared) -> impl Future<Output = Sent> + Send;
    fn order_status(
        &self,
        ctx: &OrderCtx,
        to: &KeyServer,
        account: &Account,
        order: &OrderRequest,
    ) -> impl Future<Output = Status> + Send;
    /// Every fill of the account since `since`, at least in `symbols`. `Err`: the list is not complete.
    fn fills_of(
        &self,
        record: RecordTarget,
        to: &KeyServer,
        account: &Account,
        symbols: &[String],
        since: UnixMillis,
    ) -> impl Future<Output = Result<Vec<ExchangeOrder>, RefusalReason>> + Send;
    /// The size the exchange holds for the order that the amend `order` names. None: not known.
    fn order_size(
        &self,
        ctx: &OrderCtx,
        to: &KeyServer,
        account: &Account,
        order: &OrderRequest,
    ) -> impl Future<Output = Option<box_ex_core::Amount>> + Send;
    /// How long "not found" at `to` must repeat before the order counts as not placed.
    fn settle_window(&self, to: &KeyServer) -> Duration;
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
    /// The fund's rule book after a fresh listing, outside any order.
    fn fund_book(
        &self,
        tenant: &TenantId,
    ) -> impl Future<Output = Result<RuleBook, RefusalReason>> + Send;
}

/// An [`OffSwitches::approval`] in flight (boxed `Send`: keys-intake's detached tasks await it too).
pub type ApprovalFuture<'a> =
    std::pin::Pin<Box<dyn Future<Output = Result<Approval, RefusalReason>> + Send + 'a>>;

/// box-freshness: off switches, activation and the fast-lane rule for this order, from a release-log read made now.
/// Both answers say which servers of the exchange a key may be used at; an unreadable or stale log is an error, never
/// an earlier answer.
pub trait OffSwitches: Send + Sync + 'static {
    fn check(
        &self,
        order: &OrderRequest,
        owner: &IdentityId,
        accept_fast_lane: bool,
    ) -> impl Future<Output = Result<Approval, RefusalReason>> + Send;
    /// The exchange's servers alone, for a use that off switches don't stop: an order's status, a connect, a key check.
    fn approval(&self, exchange: Exchange, accept_fast_lane: bool) -> ApprovalFuture<'_>;
}

/// The box's AWS settings as the newest check found them (box-awsrules `check_box_settings` at boot, then every
/// 3–5 min (random) in the background loop of [`crate::settings_watch`], never in the order path). The order reads
/// only the switch, at `checks()` and again at `sign()`: `Err` after a failed round or once the last pass is older
/// than `SETTINGS_MAX_AGE`, and the order is refused with that reason; it is never a tenant stop.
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
    /// The box's alarm path.
    fn alarm(&self, source: &'static str, detail: &str);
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

/// The key's own server, or an older key's while it may still be used there; either only while `approval` covers it. An
/// order never names one; one for another exchange than the key's has none.
fn key_server(
    req: &OrderRequest,
    ka: &KeyAccount,
    approvers: &[IdentityId],
    approval: &Approval,
) -> Result<KeyServer, RefusalReason> {
    let old = || ka.old_server.as_ref()?.now(approvers);
    ka.server
        .clone()
        .or_else(old)
        .filter(|s| s.exchange() == req.exchange)
        .ok_or(RefusalReason::ExchangeHostNotApproved)?
        .approve(approval)
        .map_err(|e| match e {
            NotApproved::NotListed => RefusalReason::ExchangeHostNotApproved,
            NotApproved::Waiting => RefusalReason::WaitingPeriod,
        })
}

/// What `check` hands `record_approved` and `sign` for one order (taken, never shared).
struct Pending {
    plan: OrderPlan,
    to: KeyServer,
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

/// The alarm source of the fills cross-check.
pub const FILLS_ALARM: &str = "fills cross-check";
/// Failed reads in a row after which a key's fills raise an alarm, and how often it is repeated while they keep failing.
pub const FILLS_FAILED_ALARM: u32 = 3;
const FILLS_FAILED_AGAIN: u32 = 24;
/// Most fills of one key alarmed by one check (the rest by the next ones), so one key can't crowd out the others.
const FILL_ALARMS_PER_KEY: usize = 5;
/// How long one look at the fund's other keys may take in all. What takes longer answers for nothing this time.
const OTHER_KEYS_TIME: Duration = Duration::from_secs(20);
/// Most findings waiting for, and put in, one alarm line.
const FILL_ALARMS_PER_LINE: usize = 50;

/// Most accounts (a fund's key) with an index. Each is a key of a fund by its verified record.
pub const MAX_ACCOUNTS: usize = 20_000;
/// Most requests remembered over all funds: a ceiling for memory, not a trading limit. A request is remembered from its
/// first record until its id leaves the request window (00:00 UTC yesterday), in the account's index, with its record
/// hashes and what this boot wrote for it: about 2 KB, so 500 MB in all, next to what held orders may take
/// ([`crate::orders::max_held_orders`]). Nothing is forgotten early: past the ceiling new requests are turned away.
pub const MAX_KEPT_REQUESTS: usize = 250_000;
/// Most unrecorded fills kept per key. Any one of them stops the key; the others are found again by the next check.
const MAX_OPEN_FILLS: usize = 1_000;

/// The decisions on record for each request, with their record hashes, and how many requests each fund has.
#[derive(Default)]
struct Kept {
    requests: HashMap<OrderKey, Vec<(Decision, Hash32)>>,
    funds: HashMap<TenantId, usize>,
}

impl Kept {
    fn add(&mut self, key: OrderKey, found: (Decision, Hash32)) {
        let fund = key.tenant.clone();
        let known = match self.requests.entry(key) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                *self.funds.entry(fund).or_insert(0) += 1;
                e.insert(Vec::new())
            }
        };
        if !known.contains(&found) {
            known.push(found);
        }
    }

    fn retain(&mut self, live: impl Fn(&OrderKey) -> bool) {
        self.requests.retain(|k, _| live(k));
        self.funds.clear();
        for k in self.requests.keys() {
            *self.funds.entry(k.tenant.clone()).or_insert(0) += 1;
        }
    }

    /// Whether one more request of `fund` may be remembered while `total` are, of at most `max`. Below 7/8 always;
    /// above it not for the fund that has the most, so one fund can't take the others' room.
    fn has_room(&self, fund: &TenantId, total: usize, max: usize) -> bool {
        if total < max - max / 8 {
            return true;
        }
        let own = self.funds.get(fund).copied().unwrap_or(0);
        let others = self.funds.iter().filter(|(t, _)| *t != fund);
        total < max && own < others.map(|(_, n)| *n).max().unwrap_or(0)
    }
}

/// How the last read of an account's fills ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum FillsRead {
    /// Not read since the index was last read from the ledger.
    #[default]
    Due,
    Failed,
    Done,
}

/// One account's fills cross-check.
#[derive(Debug, Default)]
struct Fills {
    read: FillsRead,
    /// Request ids of fills without a standing approval: while there is one, the key is stopped. An id leaves only once
    /// its approval is found, not because the fill is no longer listed.
    open: BTreeSet<String>,
    /// Those of `open` already alarmed.
    alarmed: BTreeSet<String>,
    /// The fund's other keys at the exchange, as last found.
    others: BTreeSet<KeyRef>,
    /// Request ids whose approval was found under one of `others`. Looked up again with every check; one leaves when the
    /// ledger, read to the end, no longer has it.
    answered: BTreeSet<String>,
    /// How often the index was read from the ledger anew.
    rebuilt: u64,
}

/// A key's place in the regular checks.
#[derive(Debug)]
struct Round {
    due: Instant,
    /// Failed checks in a row.
    failures: u32,
}

/// Findings not yet alarmed. The box's alarm sink drops what one source raises within [`super::ALARM_THROTTLE`], so
/// findings are kept here and go out together at that pace: none is lost to another key's.
#[derive(Debug, Default)]
struct FillAlarms {
    last: Option<Instant>,
    waiting: Vec<String>,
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
    /// Where an order's status was last asked (for `settle_window`).
    asked: Mutex<HashMap<OrderKey, KeyServer>>,
    /// Record hashes of decisions read from the ledger, per key (for `prior`).
    hashes: Mutex<Kept>,
    /// The window start that requests were last dropped for.
    trimmed: Mutex<UnixMillis>,
    /// [`MAX_KEPT_REQUESTS`]; tests set less.
    max_kept: usize,
    /// Every account with an index in this boot.
    fills: Mutex<HashMap<(TenantId, KeyRef), Fills>>,
    rounds: Mutex<HashMap<KeyRef, Round>>,
    fill_alarms: Mutex<FillAlarms>,
    /// The keys the box knows ([`Self::spawn_fill_checks`]).
    known: std::sync::OnceLock<KnownKeys>,
}

type KnownKeys = Arc<dyn Fn() -> Vec<KeyRef> + Send + Sync>;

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
            asked: Mutex::default(),
            hashes: Mutex::default(),
            trimmed: Mutex::default(),
            max_kept: MAX_KEPT_REQUESTS,
            fills: Mutex::default(),
            rounds: Mutex::default(),
            fill_alarms: Mutex::default(),
            known: std::sync::OnceLock::new(),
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
        *index = self.read_index(index, now).await?;
        // Other records than before, perhaps: the fills are held against them before the next order.
        let a = index.account();
        let mut all = lock(&self.fills);
        let f = all
            .entry((a.tenant.clone(), a.key_ref.clone()))
            .or_default();
        f.read = FillsRead::Due;
        f.rebuilt += 1;
        Ok(())
    }

    /// The account's index as the ledger has it now; `index` stays as it is.
    async fn read_index(
        &self,
        index: &AccountIndex,
        now: UnixMillis,
    ) -> Result<AccountIndex, RefusalReason> {
        let (rebuilt, recorded) = self.source.rebuild(index, now).await?;
        let a = rebuilt.account().clone();
        let mut h = lock(&self.hashes);
        for r in recorded {
            let key = OrderKey {
                tenant: a.tenant.clone(),
                key_ref: a.key_ref.clone(),
                request_id: r.request_id,
            };
            h.add(key, (r.decision, r.record_hash));
        }
        Ok(rebuilt)
    }

    /// Before a new order or an amend. A key with an unrecorded fill is stopped, whatever its rule book says. The fills
    /// are read here if they have not been since the index was read (so a restart never clears a stop). A read that
    /// fails refuses only where the turnover is needed (`capped`), and is tried again with each such order.
    async fn fills_allow(
        &self,
        req: &OrderRequest,
        to: &KeyServer,
        ka: &KeyAccount,
        capped: bool,
    ) -> Result<(), RefusalReason> {
        let a = account_of(&req.tenant, &req.key_ref);
        if self.stopped(&a) {
            return Err(RefusalReason::UnrecordedFill);
        }
        let read = lock(&self.fills)
            .get(&(a.tenant.clone(), a.key_ref.clone()))
            .map_or(FillsRead::Due, |f| f.read);
        let checked = match read {
            FillsRead::Done => Ok(()),
            FillsRead::Failed if !capped => Ok(()),
            FillsRead::Due | FillsRead::Failed => {
                let record = RecordTarget::Order(OrderCtx::of(req));
                self.check_fills(record, &a, to, ka).await
            }
        };
        if self.stopped(&a) {
            return Err(RefusalReason::UnrecordedFill);
        }
        if capped {
            checked?;
        }
        Ok(())
    }

    fn stopped(&self, a: &box_limits::index::Account) -> bool {
        lock(&self.fills)
            .get(&(a.tenant.clone(), a.key_ref.clone()))
            .is_some_and(|f| !f.open.is_empty())
    }

    /// Reads the account's fills since the index window and holds them against its approvals. `Err`: not concluded; a
    /// stop found earlier stays.
    async fn check_fills(
        &self,
        record: RecordTarget,
        a: &box_limits::index::Account,
        to: &KeyServer,
        ka: &KeyAccount,
    ) -> Result<(), RefusalReason> {
        let r = self.compare_fills(record, a, to, ka).await;
        if r.is_err() {
            lock(&self.fills)
                .entry((a.tenant.clone(), a.key_ref.clone()))
                .or_default()
                .read = FillsRead::Failed;
        }
        r
    }

    async fn compare_fills(
        &self,
        record: RecordTarget,
        a: &box_limits::index::Account,
        to: &KeyServer,
        ka: &KeyAccount,
    ) -> Result<(), RefusalReason> {
        let not_counted = || RefusalReason::TurnoverNotYetCounted;
        let since = box_limits::index::query_since(self.source.now().ok_or_else(not_counted)?);
        // Some exchanges list fills only symbol by symbol, so the index says in which to look. There a fill in a symbol
        // the box has no approved order in on record is not found.
        let symbols: Vec<String> = {
            let mut ix = self.indexes.lock(a).await;
            self.ensure_rebuilt(&mut ix).await?;
            ix.symbols().into_iter().collect()
        };
        // The fills first, then the index again: an order is approved on record before it is sent, so whatever the list holds
        // has its approval by now.
        let fills = self
            .exchange
            .fills_of(record, to, &ka.account, &symbols, since)
            .await
            .map_err(|_| not_counted())?;
        let mut ix = self.indexes.lock(a).await;
        self.ensure_rebuilt(&mut ix).await?;
        let off = self.source.switches().ok_or_else(not_counted)?;
        // Taken last: at midnight the window may have moved since the read began.
        let now = self.source.now().ok_or_else(not_counted)?;
        let id = (a.tenant.clone(), a.key_ref.clone());
        let (before, read, rebuilt, mut others, answered) = lock(&self.fills)
            .get(&id)
            .map(|f| {
                let (others, answered) = (f.others.clone(), f.answered.clone());
                (f.open.clone(), f.read, f.rebuilt, others, answered)
            })
            .unwrap_or_default();
        let unrecorded = |ix: &AccountIndex| -> BTreeSet<String> {
            let open = ix.unrecorded_fills(&fills, &off, now);
            let still = before.iter().filter(|r| !ix.stands(r, &off)).cloned();
            still.chain(open).collect()
        };
        let mut open = unrecorded(&ix);
        // The exchange lists the fills of the whole account, so a fill may be another key's of the same fund. What this
        // boot has in memory is asked without waiting for anybody.
        let mut elsewhere = BTreeSet::new();
        for k in &others {
            if let Some(ix) = self.indexes.try_lock(&account_of(&a.tenant, k)) {
                elsewhere.extend(open.iter().filter(|r| ix.stands(r, &off)).cloned());
            }
        }
        let new: Vec<String> = open
            .iter()
            .filter(|r| !elsewhere.contains(*r) && !answered.contains(*r))
            .take(MAX_OPEN_FILLS)
            .cloned()
            .collect();
        if !new.is_empty() {
            // The key is stopped first, and only then is anything read. While the fills are `Due`, every order waits for
            // a check of its own.
            if read != FillsRead::Due {
                let mut all = lock(&self.fills);
                all.entry(id.clone()).or_default().open.extend(new);
            }
            // The ledger may hold an approval this boot has not read (another running box's). Its answer is taken only
            // if it still has every approval known here; if it can't be read, the fill stays unrecorded.
            let fresh = self.read_index(&ix, now).await;
            if let Ok(fresh) = fresh {
                if fresh.covers(&ix, &off, now) {
                    open = unrecorded(&fresh);
                    *ix = fresh;
                }
            }
        }
        // From here on no account is held: the other keys go on trading, and two keys may look at each other.
        drop(ix);
        let left: BTreeSet<String> = open.difference(&elsewhere).cloned().collect();
        let mut found = BTreeSet::new();
        if !left.is_empty() {
            let until = tokio::time::Instant::now() + OTHER_KEYS_TIME;
            let mut complete;
            (found, complete) = self
                .approved_under(&a.tenant, &others, &left, &off, now, until)
                .await;
            if found.len() < left.len() {
                // Each candidate is checked the moment the search names it, not after the search has looked at every
                // key the box knows (190 keys took longer than the whole budget: e2e, 2026-12-20). The owner's and the
                // approvers' keys come first. What was found before the time ran out is kept.
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
                let search = self.other_keys(a, to.exchange(), &ka.owner, tx);
                tokio::pin!(search);
                let mut searching = true;
                let mut new = BTreeSet::new();
                while found.len() < left.len() {
                    tokio::select! {
                        biased;
                        k = rx.recv() => {
                            let Some(k) = k else { break };
                            if others.contains(&k) || !new.insert(k.clone()) {
                                continue;
                            }
                            let rest = left.difference(&found).cloned().collect();
                            let one = BTreeSet::from([k]);
                            let (more, all) = self
                                .approved_under(&a.tenant, &one, &rest, &off, now, until)
                                .await;
                            found.extend(more);
                            complete &= all;
                        }
                        _ = &mut search, if searching => searching = false,
                        _ = tokio::time::sleep_until(until) => {
                            complete = false;
                            break;
                        }
                    }
                }
                others.extend(new);
            }
            if !complete {
                // A ledger that can't be read takes back nothing it has answered before.
                found.extend(left.intersection(&answered).cloned());
            }
        }
        let ix = self.indexes.lock(a).await;
        let stopped = {
            // Under the account's guard, so two checks of one key never overwrite each other: what another one found
            // meanwhile stays unless it is answered here.
            let mut all = lock(&self.fills);
            let f = all.entry(id).or_default();
            let open: BTreeSet<String> = f
                .open
                .union(&open)
                .filter(|r| !elsewhere.contains(*r) && !found.contains(*r) && !ix.stands(r, &off))
                .take(MAX_OPEN_FILLS)
                .cloned()
                .collect();
            let stopped = !open.is_empty();
            f.others = others;
            found.extend(elsewhere);
            f.answered = found;
            // An index read anew meanwhile has its own check to come.
            if f.rebuilt == rebuilt {
                f.read = FillsRead::Done;
            }
            f.alarmed.retain(|r| open.contains(r));
            for r in open
                .difference(&f.alarmed.clone())
                .take(FILL_ALARMS_PER_KEY)
            {
                let detail = format!(
                    "fill without an approval: key_ref {}, request_id {r}",
                    a.key_ref.0
                );
                if self.raise(detail) {
                    f.alarmed.insert(r.clone());
                }
            }
            f.open = open;
            stopped
        };
        if stopped {
            // The stop ends as soon as a check finds the approval: looked for in every round.
            let now = Instant::now();
            lock(&self.rounds)
                .entry(a.key_ref.clone())
                .or_insert(Round {
                    due: now,
                    failures: 0,
                })
                .due = now;
        }
        Ok(())
    }

    /// The fund's other keys at `exchange`, sent to `found` one by one: the owner's and those of the fund's approvers
    /// first, then the box's own list.
    async fn other_keys(
        &self,
        a: &box_limits::index::Account,
        exchange: Exchange,
        owner: &IdentityId,
        found: tokio::sync::mpsc::UnboundedSender<KeyRef>,
    ) {
        let mut owners = vec![owner.clone()];
        if let Ok(book) = self.rulebooks.fund_book(&a.tenant).await {
            owners.extend(book.approvers.identities);
        }
        let known = self.known.get().map(|k| k()).unwrap_or_default();
        self.accounts
            .other_keys(&a.tenant, &a.key_ref, exchange, owners, known, found)
            .await
    }

    /// Those of `ids` whose approval stands in the ledger under one of `keys`, other keys of the same fund at the same
    /// exchange, and whether all of them could be read: what can't be answers for nothing. Takes no account's guard.
    ///
    /// The box doesn't know which keys share an exchange account. So an id approved under one key would also answer for a
    /// fill on another key's account. Somebody would have to place that order past the box, with a key of their own there.
    async fn approved_under(
        &self,
        tenant: &TenantId,
        keys: &BTreeSet<KeyRef>,
        ids: &BTreeSet<String>,
        off: &OrderSwitches,
        now: UnixMillis,
        until: tokio::time::Instant,
    ) -> (BTreeSet<String>, bool) {
        let (mut found, mut complete) = (BTreeSet::new(), true);
        for k in keys {
            if found.len() == ids.len() {
                break;
            }
            let empty = AccountIndex::new(account_of(tenant, k));
            match tokio::time::timeout_at(until, self.read_index(&empty, now)).await {
                Ok(Ok(ix)) => found.extend(ids.iter().filter(|r| ix.stands(r, off)).cloned()),
                _ => complete = false,
            }
        }
        (found, complete)
    }

    /// Queues a finding and sends what may go out now. `false`: too many are waiting; raise it again later.
    fn raise(&self, detail: String) -> bool {
        {
            let mut a = lock(&self.fill_alarms);
            if a.waiting.len() >= FILL_ALARMS_PER_LINE {
                return false;
            }
            a.waiting.push(detail);
        }
        self.send_alarms();
        true
    }

    fn send_alarms(&self) {
        // A little over the sink's own pace, so the sink never holds one back.
        let pace = super::ALARM_THROTTLE + Duration::from_secs(1);
        let line = {
            let mut a = lock(&self.fill_alarms);
            if a.waiting.is_empty() || a.last.is_some_and(|t| t.elapsed() < pace) {
                return;
            }
            a.last = Some(Instant::now());
            std::mem::take(&mut a.waiting).join("; ")
        };
        self.source.alarm(FILLS_ALARM, &line);
    }

    /// The server a key is used at outside an order, under the same conditions as for one ([`key_server`]).
    async fn server_now(
        &self,
        tenant: &TenantId,
        ka: &KeyAccount,
    ) -> Result<Option<KeyServer>, RefusalReason> {
        if ka.server.is_none() && ka.old_server.is_none() {
            return Ok(None);
        }
        let book = self.rulebooks.fund_book(tenant).await;
        // Without a rule book: as for a fund that does not accept the fast lane.
        let accept_fast_lane = book.as_ref().is_ok_and(|b| b.accept_fast_lane);
        let named = match (&ka.server, &ka.old_server) {
            (Some(s), _) => Some(s.clone()),
            (None, Some(old)) => old.now(&book?.approvers.identities),
            (None, None) => None,
        };
        let Some(named) = named else {
            return Ok(None);
        };
        let approval = self
            .off
            .approval(named.exchange(), accept_fast_lane)
            .await?;
        Ok(named.approve(&approval).ok())
    }

    /// The regular check of one key's fills. Any key that can trade is checked, with a daily cap or without.
    pub async fn check_key_fills(&self, key_ref: &KeyRef) {
        // Claims the key: while this check runs no other round starts one, and if it dies the key comes up again.
        lock(&self.rounds)
            .entry(key_ref.clone())
            .or_insert(Round {
                due: Instant::now(),
                failures: 0,
            })
            .due = Instant::now() + ACTIVE_RECHECK_INTERVAL;
        let (r, stopped) = match self.accounts.key_account(key_ref).await {
            Ok(Some((tenant, ka))) => {
                let a = account_of(&tenant, key_ref);
                let r = match self.server_now(&tenant, &ka).await {
                    Ok(Some(to)) => {
                        let record = RecordTarget::Key {
                            owner: ka.owner.clone(),
                            key_ref: key_ref.clone(),
                        };
                        self.check_fills(record, &a, &to, &ka).await
                    }
                    // A key without a server trades nowhere.
                    Ok(None) => Ok(()),
                    Err(e) => Err(e),
                };
                (r, self.stopped(&a))
            }
            Ok(None) => (Ok(()), false),
            Err(e) => (Err(e), false),
        };
        let failures = {
            let mut rounds = lock(&self.rounds);
            let s = rounds.entry(key_ref.clone()).or_insert(Round {
                due: Instant::now(),
                failures: 0,
            });
            s.failures = match r {
                Ok(()) => 0,
                Err(_) => s.failures.saturating_add(1),
            };
            // The rhythm of the key checks: a key in order every 15 minutes, a failed check backing off up to that. A
            // stopped key is looked at in every round.
            s.due = Instant::now()
                + match s.failures {
                    0 if stopped => Duration::ZERO,
                    0 => ACTIVE_RECHECK_INTERVAL,
                    n => KEY_CHECK_INTERVAL
                        .saturating_mul(1u32 << n.min(16))
                        .min(ACTIVE_RECHECK_INTERVAL),
                };
            s.failures
        };
        if failures == FILLS_FAILED_ALARM || (failures > 0 && failures % FILLS_FAILED_AGAIN == 0) {
            self.raise(format!(
                "fills not readable, {failures} times in a row: key_ref {}",
                key_ref.0
            ));
        }
    }

    /// The keys due now: `known` and every key with an index in this boot.
    fn fills_due(&self, known: Vec<KeyRef>) -> BTreeSet<KeyRef> {
        let mut keys: BTreeSet<KeyRef> = known.into_iter().collect();
        keys.extend(lock(&self.fills).keys().map(|(_, k)| k.clone()));
        let now = Instant::now();
        let mut rounds = lock(&self.rounds);
        rounds.retain(|k, _| keys.contains(k));
        keys.retain(|k| rounds.get(k).is_none_or(|s| s.due <= now));
        keys
    }

    /// Every `every`, starts the checks of the fills that are due, each on its own task (a hung exchange holds up only
    /// its own key), for the life of the box. `known`: the keys the box knows; keys that can't trade are passed over.
    pub fn spawn_fill_checks(
        self: &Arc<Self>,
        every: Duration,
        known: impl Fn() -> Vec<KeyRef> + Send + Sync + 'static,
    ) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        let known: KnownKeys = Arc::new(known);
        let _ = self.known.set(known.clone());
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                this.send_alarms();
                for k in this.fills_due(known()) {
                    let t = this.clone();
                    drop(tokio::spawn(async move { t.check_key_fills(&k).await }));
                }
            }
        })
    }

    fn note(&self, key: &OrderKey, decision: Decision, hash: &Hash32) {
        lock(&self.hashes).add(key.clone(), (decision, hash.clone()));
    }

    /// Whether the request of `key`, which has no record yet, may become one more to remember.
    fn has_room(&self, key: &OrderKey) -> bool {
        if let Some(now) = self.source.now() {
            self.trim(now);
        }
        // A request whose first write failed is in `written` only.
        let written = lock(&self.written).len();
        let kept = lock(&self.hashes);
        let total = kept.requests.len().max(written);
        kept.has_room(&key.tenant, total, self.max_kept)
    }

    /// Record `entry` in the account index after its record was written (under the caller's tenant lock), then
    /// drop per-order memory that has left the request_id window.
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

    /// Per-order memory older than the request_id window (00:00 UTC yesterday less 5 minutes) is never asked again. Once
    /// per window: every account's, also one that has no orders any more.
    fn trim(&self, now: UnixMillis) {
        let since = box_limits::index::query_since(now);
        {
            let mut trimmed = lock(&self.trimmed);
            if *trimmed >= since {
                return;
            }
            *trimmed = since;
        }
        self.indexes.prune(now);
        let live =
            |k: &OrderKey| crate::orders::uuid_v7_millis(&k.request_id).is_some_and(|t| t >= since);
        lock(&self.written).retain(|k, _| live(k));
        lock(&self.hashes).retain(live);
        lock(&self.pending).retain(|k, _| live(k));
        lock(&self.asked).retain(|k, _| live(k));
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
    /// signed again). `after_approval`: a refusal of an approved order (must-keep).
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
                        .requests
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

    /// `usable()` first: the AWS settings gate (crate::settings_watch). Cancels are covered by the same gate on
    /// purpose: a cancel is signed too, and any failed read stops everything signed.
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
        let approval = self
            .off
            .check(req, &ka.owner, rulebook.accept_fast_lane)
            .await?;
        let band_bps = box_limits::band_bps_for(&rulebook, req);
        // Nothing is dialled for a key with no approved server. The log was read just now, by the switches above.
        let to = key_server(req, &ka, &rulebook.approvers.identities, &approval)?;
        // A cancel takes nothing on: a stopped key can still pull its orders.
        if !super::exchange::is_cancel(req) {
            let capped = box_limits::check::daily_cap_for(&rulebook, req)?.is_some();
            self.fills_allow(req, &to, &ka, capped).await?;
        }
        if super::exchange::is_cancel(req) {
            // Takes nothing on: no market, size or price rule applies, and it counts as nothing.
            let (_, plan) = self.exchange.plan(&to, req, None).await?;
            return Ok((
                Decimal("0".into()),
                Pending {
                    plan,
                    to,
                    account: ka.account,
                    owner: ka.owner,
                },
            ));
        }
        let (reference, plan) = self.exchange.plan(&to, req, band_bps).await?;
        if req.change.is_some() {
            // As in PB: an amend never makes an order larger, and it passes only where a new limit order of the amended
            // size and price would. The size comes from the exchange, never from the request.
            let refused = |detail: &str| RefusalReason::Malformed {
                detail: detail.into(),
            };
            let held = self
                .exchange
                .order_size(&OrderCtx::of(req), &to, &ka.account, req)
                .await
                .ok_or_else(|| refused(AMEND_SIZE_UNKNOWN))?;
            if plan.qty > held {
                return Err(refused(AMEND_LARGER));
            }
        }
        // The order's leverage was checked against the rule book's limit; it must also be what the exchange trades at. A
        // reduce-only order sets none, by design: it opens nothing.
        if req.leverage.is_some()
            && plan.set_leverage.is_none()
            && !req.reduce_only
            && !req.symbol.starts_with("spot:")
        {
            return Err(RefusalReason::Malformed {
                detail: box_limits::LEVERAGE_NOT_SET.into(),
            });
        }
        let band = box_limits::band_for(&rulebook, req, &reference)?;
        let notional = box_limits::exact::render(plan.notional_usd);
        let size = box_limits::exact::render(plan.size_usd);
        let now = self.source.now().ok_or(RefusalReason::Internal)?;
        // Turnover is counted (index rebuilt, switches known) only when the rule book sets a cap.
        let counts_turnover = box_limits::check::daily_cap_for(&rulebook, req)?.is_some();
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
            size_usd: &size,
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
                to,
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
        let a = account_of(&key.tenant, &key.key_ref);
        // The names come from the caller, and everything below is kept for the boot: first they must be a fund and its
        // key. An account that has an index passed this before, so its open orders are always found again.
        if !self.indexes.has(&a) {
            match self.accounts.belongs(&key.tenant, &key.key_ref).await {
                Belongs::ToFund => {}
                Belongs::No => return Ok(Prior::NoSuchKey),
                Belongs::Unclear => return Err(LedgerDown),
            }
            if self.indexes.len() >= MAX_ACCOUNTS {
                return Err(LedgerDown);
            }
        }
        let mut ix = self.indexes.lock(&a).await;
        self.ensure_rebuilt(&mut ix).await.map_err(|_| LedgerDown)?;
        let off = self.source.switches().ok_or(LedgerDown)?;
        let Some(entry) = ix.get(&key.request_id, &off) else {
            drop(ix);
            return if self.has_room(key) {
                Ok(Prior::None)
            } else {
                Err(LedgerDown)
            };
        };
        drop(ix);
        let hash = lock(&self.hashes)
            .requests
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

    /// Assumes the caller's per-tenant lock (orders.rs), held until `record_approved` returns.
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
        lock(&self.asked).remove(&key_of(req));
        // After an approval (this boot's, or an earlier boot's still in the index: a resumed order), the refusal is
        // the must-keep kind.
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

    /// Assumes the caller's per-tenant lock (orders.rs), held since `check`.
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
        // The AWS settings gate again, at the signature: an order that passed
        // `checks()` just before a stop, and was held on its way here, is never signed. The plan is gone; nothing
        // reaches KMS, and the order is refused with the gate's own reason.
        if let Err(reason) = self.aws.usable() {
            return Sign::Refused(reason);
        }
        self.exchange.sign(&p.to, &p.account, &p.plan).await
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
        // An older key needs the rule book, which no order may have loaded since the box started.
        let (approvers, accept_fast_lane) = if ka.needs_old_server() {
            match self.rulebooks.refresh(req).await.0 {
                Ok(book) => (book.approvers.identities, book.accept_fast_lane),
                Err(_) => return Status::Unreachable,
            }
        } else {
            // Without a rule book: as for a fund that does not accept the fast lane.
            let book = self.rulebooks.enforced(req).await;
            (vec![], book.is_ok_and(|b| b.accept_fast_lane))
        };
        let Ok(approval) = self.off.approval(req.exchange, accept_fast_lane).await else {
            return Status::Unreachable;
        };
        let Ok(to) = key_server(req, &ka, &approvers, &approval) else {
            return Status::Unreachable;
        };
        lock(&self.asked).insert(key_of(req), to.clone());
        self.exchange
            .order_status(&OrderCtx::of(req), &to, &ka.account, req)
            .await
    }

    async fn record_sent(
        &self,
        req: &OrderRequest,
        exchange_order_id: &str,
    ) -> Result<Hash32, LedgerDown> {
        lock(&self.asked).remove(&key_of(req));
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

    /// By the server the last status query went to, as approved then. Before one there is nothing to settle: the longest.
    fn settle_window(&self, req: &OrderRequest) -> Duration {
        lock(&self.asked)
            .get(&key_of(req))
            .map_or(crate::orders::MAX_SETTLE_WINDOW, |to| {
                self.exchange.settle_window(to)
            })
    }

    fn writes_settled(&self) -> bool {
        self.records.drained()
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Production implementations.

/// `text` as a record takes it: plain printable ASCII, at most 64 characters. A refusal that can't be recorded would reach
/// PB as "try again" instead of its reason.
fn recordable(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(64)
        .collect()
}

/// box-ex's planning error as the order's refusal (exchange.rs `plan_order` docs). Exchange text never reaches the
/// answer: only the exchange's code.
fn plan_refusal(e: box_ex_core::error::AdapterError) -> RefusalReason {
    use box_ex_core::error::AdapterError as E;
    match e {
        E::ExchangeUnavailable(_) | E::Protocol(_) => RefusalReason::ExchangeUnavailable,
        // Our own words about the order (a size off the lot step, a price off the tick), never the exchange's text.
        E::Malformed(detail) => RefusalReason::Malformed {
            detail: recordable(&detail),
        },
        E::Exchange { code, .. } => RefusalReason::ExchangeRejected { code },
        E::Kms(_) => RefusalReason::KmsUnavailable,
        E::NoTrustedTime => RefusalReason::Internal,
    }
}

impl<K, H, S> OrderExchange for super::exchange::ExchangeOrders<K, H, S>
where
    K: box_ex_core::ports::KmsSigner + Send + Sync + 'static,
    H: super::exchange::ApprovedHttp,
    S: super::exchange::KmsCallSink,
{
    type Prepared = super::exchange::ExchangePrepared;

    async fn plan(
        &self,
        to: &KeyServer,
        order: &OrderRequest,
        band_bps: Option<u32>,
    ) -> Result<(Decimal, OrderPlan), RefusalReason> {
        self.plan_order(to, order, band_bps)
            .await
            .map_err(plan_refusal)
    }

    async fn sign(
        &self,
        to: &KeyServer,
        account: &Account,
        plan: &OrderPlan,
    ) -> Sign<Self::Prepared, KmsReceipt> {
        super::exchange::ExchangeOrders::sign(self, to, account, plan).await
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
        to: &KeyServer,
        account: &Account,
        order: &OrderRequest,
    ) -> Status {
        if order.change.is_some() {
            return self.change_status(ctx, to, account, order).await;
        }
        let Ok(coid) = self.client_order_id(to.exchange(), &ctx.request_id) else {
            return Status::Unreachable;
        };
        super::exchange::ExchangeOrders::order_status(self, ctx, to, account, &order.symbol, &coid)
            .await
    }

    async fn fills_of(
        &self,
        record: RecordTarget,
        to: &KeyServer,
        account: &Account,
        symbols: &[String],
        since: UnixMillis,
    ) -> Result<Vec<ExchangeOrder>, RefusalReason> {
        let fills =
            super::exchange::ExchangeOrders::fills_of(self, record, to, account, symbols, since)
                .await
                .map_err(plan_refusal)?;
        Ok(fills
            .into_iter()
            .map(|f| ExchangeOrder {
                client_order_id: f.client_order_id,
            })
            .collect())
    }

    async fn order_size(
        &self,
        ctx: &OrderCtx,
        to: &KeyServer,
        account: &Account,
        order: &OrderRequest,
    ) -> Option<box_ex_core::Amount> {
        super::exchange::ExchangeOrders::order_size(self, ctx, to, account, order).await
    }

    fn settle_window(&self, to: &KeyServer) -> Duration {
        super::exchange::ExchangeOrders::settle_window(self, to)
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
        // A tenant with no rule book (NoRuleBook) is refused RuleBookUnavailable on every log; absence grants nothing.
        (r.map_err(|e| e.refusal()), date)
    }
    async fn enforced(&self, order: &OrderRequest) -> Result<RuleBook, RefusalReason> {
        // A stopped tenant or a poisoned cache keeps its own refusal (TenantStopped / Internal).
        self.service
            .enforced_checked(&order.tenant)
            .map_err(|e| e.refusal())?
            .ok_or(RefusalReason::RuleBookUnavailable)
    }
    async fn fund_book(&self, tenant: &TenantId) -> Result<RuleBook, RefusalReason> {
        let now = self.deps.trusted_now().ok_or(RefusalReason::Internal)?;
        let rb = self.service.refresh(tenant, now).await;
        rb.map_err(|e| e.refusal())
    }
}

/// box-freshness' order check over the public release-log bucket, for the running box's PCR0.
pub struct ReleaseLogOff<H> {
    pub log: super::rulebook::LiveLog<H>,
    pub own_pcr0: String,
    /// [`crate::roots::is_dev_log`]: an exchange whose integration this log never activated still trades on the
    /// config's roots.
    pub dev_log: bool,
}

impl<H: box_aws::http::AwsHttp> ReleaseLogOff<H> {
    fn store(&self) -> crate::release_store::ReleaseLogStore<'_, H> {
        crate::release_store::ReleaseLogStore {
            s3: box_aws::s3::PublicS3 {
                http: &*self.log.http,
                endpoint: &self.log.endpoint,
                path_style_bucket: self.log.path_style_bucket.as_deref(),
                expected_bucket_owner: &self.log.expected_bucket_owner,
            },
        }
    }
}

/// What the log's answer approves. An entry with a root that is no usable CA certificate approves nothing: no earlier
/// entry takes its place.
fn approval_of(found: FundIntegration, dev_log: bool) -> Approval {
    let Some(newest) = found.newest else {
        return if dev_log {
            Approval::ConfigRoots
        } else {
            Approval::Nothing
        };
    };
    let load = |a: &IntegrationInForce| {
        Entry::load(&a.integration, super::exchange::usable_root).map_err(|e| {
            eprintln!(
                "caphub-box: integration entry {} ({:?}) is refused: {e}",
                a.integration_seq, a.integration.exchange
            )
        })
    };
    match (found.in_force.as_ref().map(load).transpose(), load(&newest)) {
        (Ok(in_force), Ok(newest)) => Approval::Entry { in_force, newest },
        _ => Approval::Nothing,
    }
}

impl<H: box_aws::http::AwsHttp + 'static> OffSwitches for ReleaseLogOff<H> {
    async fn check(
        &self,
        order: &OrderRequest,
        owner: &IdentityId,
        accept_fast_lane: bool,
    ) -> Result<Approval, RefusalReason> {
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
            .check_order_integration(&self.store(), &scope)
            .await
            .map(|found| approval_of(found, self.dev_log))
            .map_err(|r| r.reason())
    }
    fn approval(&self, exchange: Exchange, accept_fast_lane: bool) -> ApprovalFuture<'_> {
        Box::pin(async move {
            self.log
                .follower
                .read_integration(&self.store(), exchange, accept_fast_lane)
                .await
                .map(|found| approval_of(found, self.dev_log))
                .map_err(|r| r.reason())
        })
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
        // No fills here: an index must be readable for a cancel or a repeated request even while a fill has no record.
        // The ports hold the exchange's fills against it (`check_fills`).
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
    fn alarm(&self, source: &'static str, detail: &str) {
        self.deps.alarms.alarm(source, detail);
    }
}

/// keys-intake's accounts (`BoxAccounts::account_for`: the key's KMS signing key and unsealed passphrase) with the key's
/// owner from the same verified key chain.
pub struct IntakeAccounts<K, KR, R, N, O> {
    pub accounts: Arc<super::intake::BoxAccounts<K, KR, R>>,
    pub records: Arc<N>,
    pub old_keys: super::old_keys::OldKeyRule,
    /// The ledger's list of an identity's keys.
    pub owner_keys: Arc<O>,
}

/// Most key records read at once for [`Accounts::other_keys`].
const KEY_READS: usize = 16;

impl<K, KR, R, N, O> Accounts for IntakeAccounts<K, KR, R, N, O>
where
    O: super::intake::KeysOfOwner + 'static,
    K: super::intake::IntakeKms + 'static,
    KR: super::intake::KeyRecords + 'static,
    R: super::intake::IntakeRecorder + 'static,
    N: super::intake::KeyRecords + 'static,
{
    async fn account_for(&self, order: &OrderRequest) -> Result<KeyAccount, RefusalReason> {
        let record = match self.records.newest(&order.key_ref).await {
            Ok(Some(r)) => r,
            Ok(None) | Err(super::intake::StoreError::Stopped) => {
                return Err(RefusalReason::KeyNotActive)
            }
            Err(super::intake::StoreError::Unavailable(_)) => {
                return Err(RefusalReason::S3Unavailable)
            }
        };
        let old_server = self
            .old_keys
            .server(&*self.records, &record, &order.tenant)
            .await
            .map_err(|e| match e {
                super::intake::StoreError::Stopped => RefusalReason::KeyNotActive,
                super::intake::StoreError::Unavailable(_) => RefusalReason::S3Unavailable,
            })?;
        let account = self
            .accounts
            .account_for(&order.tenant, &order.key_ref, Some(&order.request_id))
            .await?;
        Ok(KeyAccount {
            account,
            server: server_of_key(&record, &order.tenant),
            old_server,
            owner: record.owner,
        })
    }

    async fn key_account(
        &self,
        key_ref: &KeyRef,
    ) -> Result<Option<(TenantId, KeyAccount)>, RefusalReason> {
        let r = match self.records.newest(key_ref).await {
            Ok(Some(r)) => r,
            Ok(None) | Err(super::intake::StoreError::Stopped) => return Ok(None),
            Err(super::intake::StoreError::Unavailable(_)) => {
                return Err(RefusalReason::S3Unavailable)
            }
        };
        let Some(tenant) = r.tenant.clone() else {
            return Ok(None);
        };
        let old_server = match self.old_keys.server(&*self.records, &r, &tenant).await {
            Ok(s) => s,
            Err(super::intake::StoreError::Stopped) => return Ok(None),
            Err(super::intake::StoreError::Unavailable(_)) => {
                return Err(RefusalReason::S3Unavailable)
            }
        };
        match self.accounts.account_for(&tenant, key_ref, None).await {
            Ok(account) => {
                let ka = KeyAccount {
                    account,
                    server: server_of_key(&r, &tenant),
                    old_server,
                    owner: r.owner,
                };
                Ok(Some((tenant, ka)))
            }
            Err(RefusalReason::KeyNotActive | RefusalReason::KeyNotAttached) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn belongs(&self, tenant: &TenantId, key_ref: &KeyRef) -> Belongs {
        match self.records.newest(key_ref).await {
            Ok(Some(r)) => belongs_to(&r, tenant),
            Ok(None) => Belongs::No,
            Err(_) => Belongs::Unclear,
        }
    }

    async fn other_keys(
        &self,
        tenant: &TenantId,
        key_ref: &KeyRef,
        exchange: Exchange,
        owners: Vec<IdentityId>,
        known: Vec<KeyRef>,
        found: tokio::sync::mpsc::UnboundedSender<KeyRef>,
    ) {
        // The owner's and the approvers' keys first: the fund's other key is almost always among them. Then every
        // other key the box knows. Each key is sent the moment its record shows it is the fund's at this exchange.
        let mut first: BTreeSet<KeyRef> = BTreeSet::new();
        for o in owners.into_iter().collect::<BTreeSet<_>>() {
            // Without a list the keys known otherwise remain.
            first.extend(self.owner_keys.keys_of(&o).await.unwrap_or_default());
        }
        first.remove(key_ref);
        let rest: Vec<KeyRef> = known
            .into_iter()
            .filter(|k| k != key_ref && !first.contains(k))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut named = first.into_iter().chain(rest);
        let mut reads = tokio::task::JoinSet::new();
        loop {
            while reads.len() < KEY_READS {
                let Some(k) = named.next() else { break };
                let records = self.records.clone();
                reads.spawn(async move { (records.newest(&k).await, k) });
            }
            match reads.join_next().await {
                Some(Ok((Ok(Some(r)), k)))
                    if r.key_ref == k
                        && r.exchange == exchange
                        && belongs_to(&r, tenant) == Belongs::ToFund =>
                {
                    if found.send(k).is_err() {
                        // Nobody listens any more (the check ended): stop reading.
                        return;
                    }
                }
                Some(_) => {}
                None => return,
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The box's composition (box-transport calls this from main).

use crate::aws_http::BoxAwsHttp;
use crate::ledger::MtlsLedger;
use crate::session::BoxSession;
use box_freshness::follower::{FundIntegration, ReleaseLogFollower};
use pb_releaselog::IntegrationInForce;

/// The record-key pin verifier at the time of use: box-main's attestation check against the release log's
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
/// [`super::intake::AttachRule`] over the loaded rule books (memory only, no read per order): an attachment counts if
/// its owner is an approver in some verified version of the fund's chain. A fund not loaded, or stopped, refuses.
/// Who was ever an approver of a fund, from memory (box-rulebook's loaded chains).
pub trait EverApprovals: Send + Sync {
    fn ever_approver(
        &self,
        tenant: &TenantId,
        identity: &IdentityId,
    ) -> Result<Option<bool>, box_rulebook::RuleBookError>;
}

impl EverApprovals for RuleBookService {
    fn ever_approver(
        &self,
        tenant: &TenantId,
        identity: &IdentityId,
    ) -> Result<Option<bool>, box_rulebook::RuleBookError> {
        box_rulebook::RuleBooks::ever_approver(self, tenant, identity)
    }
}

pub struct EverApprovers {
    books: Arc<dyn EverApprovals>,
    alarms: Arc<dyn super::AlarmSink>,
    /// Keys already alarmed in this boot: one alarm per key, not per order.
    alarmed: Mutex<HashSet<KeyRef>>,
}

impl EverApprovers {
    pub fn new(books: Arc<dyn EverApprovals>, alarms: Arc<dyn super::AlarmSink>) -> Self {
        EverApprovers {
            books,
            alarms,
            alarmed: Mutex::new(HashSet::new()),
        }
    }
}

impl super::intake::AttachRule for EverApprovers {
    fn counts(
        &self,
        tenant: &TenantId,
        key_ref: &KeyRef,
        owner: &IdentityId,
    ) -> Result<bool, RefusalReason> {
        match self.books.ever_approver(tenant, owner) {
            Ok(Some(true)) => Ok(true),
            Ok(Some(false)) => {
                let first = self
                    .alarmed
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(key_ref.clone());
                if first {
                    self.alarms.alarm(
                        "keys",
                        "a key attached to a fund whose rule book never named its owner an approver is not used",
                    );
                }
                Ok(false)
            }
            Ok(None) => Err(RefusalReason::RuleBookUnavailable),
            Err(e) => Err(e.refusal()),
        }
    }
}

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
        super::intake::BoxOwnerKeys<MtlsLedger, LivePins, ()>,
    >,
    ServiceBooks<RuleBookService>,
    ReleaseLogOff<BoxAwsHttp>,
    LedgerIndexSource<LivePins, super::version_status::ReleaseLogVersions<FollowerView>>,
    super::BoxRecorder,
    G,
>;

/// Builds everything the order path needs from the box's handles. `anchor`: this build's attestation trust anchor
/// (main.rs). `sealing_key_arn`: from `find_sealing_key` at boot (box-awsrules' expectations).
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
    // Activations (switched-off ones included) tell a stranded signer from a transient failure.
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
    // One record of alarmed key records for both stores: each ambiguous key is alarmed once.
    let key_alarms = Arc::new(super::rulebook::KeyRecordAlarms::new(d.alarms.clone()));
    let store = Arc::new(super::rulebook::VerifiedStore(
        rulebooks.clone(),
        key_alarms.clone(),
    ));
    let accounts = super::intake::BoxAccounts::new(
        Arc::new(BoxIntakeKms::boxed(d).map_err(|e| e.to_string())?),
        super::rulebook::VerifiedStore(rulebooks.clone(), key_alarms),
        d.recorder.clone(),
        d.config.aws.passphrase_key_arn.clone(),
    )
    .with_canary(d.config.canary_ids())
    .with_attach_rule(Arc::new(EverApprovers::new(
        rulebooks.clone() as Arc<dyn EverApprovals>,
        d.alarms.clone(),
    )));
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
        index_pins.clone(),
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
            old_keys: super::old_keys::OldKeyRule::from_deps(d),
            owner_keys: Arc::new(super::intake::BoxOwnerKeys::new(
                d.ledger.clone(),
                index_pins.clone(),
                (),
            )),
        }),
        Arc::new(ServiceBooks {
            service: rulebooks.clone(),
            deps: d.clone(),
        }),
        Arc::new(ReleaseLogOff {
            log: super::rulebook::LiveLog::from_deps(d),
            own_pcr0: pcr0,
            dev_log: crate::roots::is_dev_log(&d.config),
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

    struct Ever(Result<Option<bool>, box_rulebook::RuleBookError>);
    impl EverApprovals for Ever {
        fn ever_approver(
            &self,
            _: &TenantId,
            _: &IdentityId,
        ) -> Result<Option<bool>, box_rulebook::RuleBookError> {
            self.0.clone()
        }
    }
    #[derive(Default)]
    struct Count(Mutex<usize>);
    impl crate::adapters::AlarmSink for Count {
        fn alarm(&self, _: &'static str, _: &str) {
            *self.0.lock().unwrap() += 1;
        }
    }

    #[test]
    fn an_attachment_by_someone_never_an_approver_is_dead_with_one_alarm_per_key() {
        use crate::adapters::intake::AttachRule;
        let alarms = Arc::new(Count::default());
        let never = EverApprovers::new(Arc::new(Ever(Ok(Some(false)))), alarms.clone());
        let (t, o) = (Hash32("1".repeat(64)), Hash32("2".repeat(64)));
        let (k1, k2) = (Hash32("3".repeat(64)), Hash32("4".repeat(64)));
        for _ in 0..5 {
            assert_eq!(never.counts(&t, &k1, &o), Ok(false));
        }
        assert_eq!(
            *alarms.0.lock().unwrap(),
            1,
            "one alarm per key, not one per order"
        );
        assert_eq!(never.counts(&t, &k2, &o), Ok(false));
        assert_eq!(*alarms.0.lock().unwrap(), 2);
        // An owner who is, or once was, an approver: counts, no alarm.
        let ever = EverApprovers::new(Arc::new(Ever(Ok(Some(true)))), alarms.clone());
        assert_eq!(ever.counts(&t, &k1, &o), Ok(true));
        assert_eq!(*alarms.0.lock().unwrap(), 2);
        // The fund isn't loaded, or its chain can't be read: refused (fail closed), never a silent yes.
        let unloaded = EverApprovers::new(Arc::new(Ever(Ok(None))), alarms.clone());
        assert_eq!(
            unloaded.counts(&t, &k1, &o),
            Err(RefusalReason::RuleBookUnavailable)
        );
        let down = EverApprovers::new(
            Arc::new(Ever(Err(box_rulebook::RuleBookError::S3Unavailable(
                "down".into(),
            )))),
            alarms,
        );
        assert!(down.counts(&t, &k1, &o).is_err());
    }
    use crate::orders::{CallerCert, OrderConfig, Orders};
    use pb_formats::order::{OrderType, Side};
    use pb_formats::rulebook::{AccountRules, Approvers};
    use std::collections::BTreeMap;
    use std::rc::Rc;

    const NOW: i64 = 1_796_671_172_000;

    fn d(s: &str) -> Decimal {
        Decimal(s.into())
    }

    const FUND: &[u8] = b"tenant";

    /// The key record behind an order, as its connect statement left it.
    fn key_record(fund: Option<&[u8]>, host: Option<&str>) -> pb_formats::keys::KeyRecord {
        let mut r: pb_formats::keys::KeyRecord = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/key-record.without-host.json"
        ))
        .unwrap();
        (r.host_tenant, r.exchange_host) = (fund.map(Hash32::of), host.map(Into::into));
        r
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
                price_band_bps: None,
            },
            accounts: BTreeMap::new(),
            issued_at: NOW,
        }
    }

    /// A lowercase UUIDv7 for `ms` (the request id window is judged on it).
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
            time_in_force: None,
            margin_mode: None,
            trigger: None,
            take_profit: None,
            stop_loss: None,
            change: None,
        }
    }

    type Log = Arc<Mutex<Vec<String>>>;

    /// The size the test exchange gives each order; its value is 600.
    const SIZE: &str = "60";

    struct Ex(Log, bool);
    impl OrderExchange for Ex {
        type Prepared = String;
        async fn plan(
            &self,
            _: &KeyServer,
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
                    limit_price: None,
                    reduce_only: false,
                    set_leverage: o
                        .leverage
                        .as_ref()
                        .map(|l| box_limits::exact::parse("l", l).unwrap()),
                    notional_usd: box_limits::exact::parse("n", &d("600")).unwrap(),
                    size_usd: box_limits::exact::parse("n", &d(SIZE)).unwrap(),
                    terms: Default::default(),
                    change: None,
                },
            ))
        }
        async fn sign(
            &self,
            _: &KeyServer,
            _: &Account,
            p: &OrderPlan,
        ) -> Sign<String, KmsReceipt> {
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
        async fn order_size(
            &self,
            _: &OrderCtx,
            _: &KeyServer,
            _: &Account,
            _: &OrderRequest,
        ) -> Option<box_ex_core::Amount> {
            None
        }
        async fn order_status(
            &self,
            _: &OrderCtx,
            _: &KeyServer,
            _: &Account,
            _: &OrderRequest,
        ) -> Status {
            Status::NotFound
        }
        async fn fills_of(
            &self,
            _: RecordTarget,
            _: &KeyServer,
            _: &Account,
            _: &[String],
            _: UnixMillis,
        ) -> Result<Vec<ExchangeOrder>, RefusalReason> {
            Ok(vec![])
        }
        fn settle_window(&self, _: &KeyServer) -> Duration {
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
                server: server_of_key(&key_record(Some(FUND), Some("api.bybit.example")), &Hash32::of(FUND)),
                old_server: None,
            })
        }
        async fn key_account(
            &self,
            _: &KeyRef,
        ) -> Result<Option<(TenantId, KeyAccount)>, RefusalReason> {
            let ka = self.account_for(&order(1)).await?;
            Ok(Some((Hash32::of(FUND), ka)))
        }
        async fn belongs(&self, _: &TenantId, _: &KeyRef) -> Belongs {
            Belongs::ToFund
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
        async fn fund_book(&self, _: &TenantId) -> Result<RuleBook, RefusalReason> {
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
        ) -> Result<Approval, RefusalReason> {
            self.0.clone().map_or(Ok(Approval::ConfigRoots), Err)
        }
        fn approval(&self, _: Exchange, _: bool) -> ApprovalFuture<'_> {
            let r = self.0.clone().map_or(Ok(Approval::ConfigRoots), Err);
            Box::pin(async move { r })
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
        fn alarm(&self, _: &'static str, _: &str) {}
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
        // Daily turnover 1000, each order 600: exactly one is approved.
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

    /// Passes the gate on its first read only: the settings stop between `checks()` and `sign()`.
    struct StopsAfterChecks(std::sync::atomic::AtomicU32);
    impl AwsSettings for StopsAfterChecks {
        fn usable(&self) -> Result<(), RefusalReason> {
            match self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 => Ok(()),
                _ => Err(RefusalReason::AwsRulesMismatch),
            }
        }
    }

    /// A race: the switch flips to stopped after `checks()` passed and before `sign()`.
    /// Nothing reaches KMS or the exchange; the order counts as not sent and is refused `AwsRulesMismatch`,
    /// the gate's own reason, after its approval (the refused record un-counts it).
    #[tokio::test]
    async fn a_stop_between_checks_and_sign_reaches_no_kms_and_refuses_the_order() {
        let log: Log = Arc::default();
        let ports = BoxOrderPorts::new(
            Arc::new(StopsAfterChecks(Default::default())),
            Arc::new(Ex(log.clone(), false)),
            Arc::new(Accts),
            Arc::new(Books),
            Arc::new(Open(None)),
            Arc::new(Index(vec![])),
            Arc::new(Recs::new(&log)),
            Arc::new(AccountIndexes::new()),
        );
        let clock = crate::trusted_time::TrustedClock::new();
        clock.observe_ms(NOW);
        let o = Orders::new(Arc::new(ports), OrderConfig::default(), clock).unwrap();
        let r = o.handle(caller(), order(1)).await.unwrap();
        assert_eq!(
            r.outcome,
            OrderOutcome::Refused {
                refusal: RefusalReason::AwsRulesMismatch
            }
        );
        let rid = order(1).request_id;
        assert_eq!(
            *log.lock().unwrap(),
            vec![format!("approved {rid}"), format!("refused-after {rid}")],
            "no sign, no KMS receipt, nothing sent"
        );
    }

    /// The same over the real switch: checked while the settings pass, then a failed round clears it; `sign`
    /// refuses with the gate's reason, calls nothing, and the plan is spent.
    #[tokio::test]
    async fn sign_reads_the_real_switch_again_after_checks() {
        let log: Log = Arc::default();
        let settings = Arc::new(CheckedSettings::default());
        settings.record(Some((box_awsrules::check::Report::default(), NOW)));
        let ports = BoxOrderPorts::new(
            settings.clone(),
            Arc::new(Ex(log.clone(), false)),
            Arc::new(Accts),
            Arc::new(Books),
            Arc::new(Open(None)),
            Arc::new(Index(vec![])),
            Arc::new(Recs::new(&log)),
            Arc::new(AccountIndexes::new()),
        );
        ports.check(&order(1), 1).await.unwrap();
        settings.record(None);
        assert!(matches!(
            ports.sign(&order(1)).await,
            Sign::Refused(RefusalReason::AwsRulesMismatch)
        ));
        assert!(log.lock().unwrap().is_empty(), "{:?}", log.lock().unwrap());
        // Passing again does not bring the plan back: a new order must pass `checks()` itself.
        settings.record(Some((box_awsrules::check::Report::default(), NOW)));
        assert!(matches!(ports.sign(&order(1)).await, Sign::Failed(r) if r.is_empty()));
    }

    // ---- the background AWS settings rounds (crate::settings_watch) and the real order path

    use crate::settings_watch::CheckedSettings;

    type WatchedPorts = BoxOrderPorts<Ex, Accts, BooksWith, Open, Index, Recs, CheckedSettings>;

    /// The order path over the real switch, after the boot's settings check passed; no daily cap, so every order
    /// that passes the gate is sent.
    fn watched(log: &Log) -> (Arc<CheckedSettings>, Arc<Orders<WatchedPorts>>) {
        let settings = Arc::new(CheckedSettings::default());
        settings.record(Some((box_awsrules::check::Report::default(), NOW)));
        let mut rb = rulebook();
        rb.defaults.daily_turnover_usd = None;
        let ports = BoxOrderPorts::new(
            settings.clone(),
            Arc::new(Ex(log.clone(), false)),
            Arc::new(Accts),
            Arc::new(BooksWith(rb)),
            Arc::new(Open(None)),
            Arc::new(Index(vec![])),
            Arc::new(Recs::new(log)),
            Arc::new(AccountIndexes::new()),
        );
        let clock = crate::trusted_time::TrustedClock::new();
        clock.observe_ms(NOW);
        let orders = Orders::new(Arc::new(ports), OrderConfig::default(), clock).unwrap();
        (settings, Arc::new(orders))
    }

    fn sent_ids(log: &Log) -> Vec<String> {
        log.lock()
            .unwrap()
            .iter()
            .filter_map(|l| l.strip_prefix("send ").map(str::to_string))
            .collect()
    }

    /// A round that fails (all 3 tries) stops orders; the first passing round lets them run again. The orders refused
    /// in between stay refused: nothing of theirs is signed or sent later, only orders made after the pass go through.
    #[tokio::test(start_paused = true)]
    async fn after_a_failed_round_the_first_pass_resumes_and_nothing_refused_is_sent_later() {
        use crate::settings_watch::testing::{started_with, throttled, Alarms, Answer, Scripted};
        use crate::settings_watch::{RoundOutcome, OK_AGAIN_ALARM, UNREADABLE_ALARM};
        let log: Log = Arc::default();
        let (settings, o) = watched(&log);
        let check = Scripted::new(Answer::Refuse(throttled()));
        let alarms = Arc::new(Alarms::default());
        let w = started_with(check.clone(), settings.clone(), alarms.clone());
        let sent = |r: &OrderResponse| matches!(r.outcome, OrderOutcome::Sent { .. });
        let refused = |r: &OrderResponse| {
            r.outcome
                == OrderOutcome::Refused {
                    refusal: RefusalReason::AwsRulesMismatch,
                }
        };
        assert!(sent(&o.handle(caller(), order(1)).await.unwrap()));
        // Every try of the round fails: stopped.
        let out = w.run_round().await;
        assert!(
            matches!(out, RoundOutcome::Unreadable { tries: 3, .. }),
            "{out:?}"
        );
        assert_eq!(alarms.count(UNREADABLE_ALARM), 1);
        for n in 2..=4 {
            assert!(
                refused(&o.handle(caller(), order(n)).await.unwrap()),
                "order {n}"
            );
        }
        // The first passing round resumes orders, with one "ok again".
        check.then(Answer::Pass);
        assert_eq!(w.run_round().await, RoundOutcome::Passed { tries: 1 });
        assert_eq!(alarms.count(OK_AGAIN_ALARM), 1);
        for n in 5..=6 {
            assert!(
                sent(&o.handle(caller(), order(n)).await.unwrap()),
                "order {n}"
            );
        }
        // Much later, and after more rounds: still nothing of orders 2–4 signed or sent.
        // An hour of the loop's 5-minute rounds (all passing): the pass never goes stale, so no second "ok again"
        // (a stale pass followed by a pass would rightly alarm one, see ok_again_is_alarmed_exactly_once_per_stop).
        for _ in 0..12 {
            tokio::time::sleep(Duration::from_secs(300)).await;
            assert_eq!(w.run_round().await, RoundOutcome::Passed { tries: 1 });
        }
        let ids = |ns: &[u16]| ns.iter().map(|n| order(*n).request_id).collect::<Vec<_>>();
        assert_eq!(sent_ids(&log), ids(&[1, 5, 6]));
        let l = log.lock().unwrap();
        for rid in ids(&[2, 3, 4]) {
            assert!(
                !l.iter()
                    .any(|x| x == &format!("sign {rid}") || x == &format!("kms {rid}")),
                "{rid}: {l:?}"
            );
        }
        assert_eq!(alarms.count(OK_AGAIN_ALARM), 1, "once");
    }

    /// The rounds never use the order path's KMS/exchange handle. 12 rounds over an hour, a stop and a
    /// way back: the order path's handle is never touched (its log stays empty) while the loop's own check counted
    /// every try; an order made then uses only its own handle.
    #[tokio::test(start_paused = true)]
    async fn the_rounds_never_use_the_order_paths_handle() {
        use crate::settings_watch::testing::{started_with, trust_policy_changed, Alarms, Answer};
        use crate::settings_watch::{testing::Scripted, SETTINGS_RECHECK_EVERY};
        let log: Log = Arc::default();
        let (settings, o) = watched(&log);
        let check = Scripted::new(Answer::Pass);
        let w = started_with(check.clone(), settings, Arc::new(Alarms::default()));
        let task = w.clone().spawn();
        tokio::time::sleep(SETTINGS_RECHECK_EVERY * 6 + Duration::from_millis(1)).await;
        check.then(Answer::Refuse(trust_policy_changed()));
        tokio::time::sleep(SETTINGS_RECHECK_EVERY).await;
        check.then(Answer::Pass);
        tokio::time::sleep(SETTINGS_RECHECK_EVERY * 5).await;
        assert!(check.calls() >= 12, "{}", check.calls());
        assert!(log.lock().unwrap().is_empty(), "{:?}", log.lock().unwrap());
        let r = o.handle(caller(), order(1)).await.unwrap();
        assert!(matches!(r.outcome, OrderOutcome::Sent { .. }), "{r:?}");
        let rid = order(1).request_id;
        assert!(log.lock().unwrap().iter().all(|l| l.ends_with(&rid)));
        task.abort();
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
            fn alarm(&self, _: &'static str, _: &str) {}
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

    /// A tenant with no rule book, as ServiceBooks reports it (NoRuleBook → its refusal, on every log).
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
        async fn fund_book(&self, _: &TenantId) -> Result<RuleBook, RefusalReason> {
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
        async fn fund_book(&self, _: &TenantId) -> Result<RuleBook, RefusalReason> {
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

    /// The test exchange, logging every call that would reach a server.
    struct Dials(Ex, Log);
    impl OrderExchange for Dials {
        type Prepared = String;
        async fn plan(
            &self,
            to: &KeyServer,
            o: &OrderRequest,
            b: Option<u32>,
        ) -> Result<(Decimal, OrderPlan), RefusalReason> {
            self.1.lock().unwrap().push(format!("plan {}", to.host()));
            self.0.plan(to, o, b).await
        }
        async fn sign(
            &self,
            to: &KeyServer,
            a: &Account,
            p: &OrderPlan,
        ) -> Sign<String, KmsReceipt> {
            self.0.sign(to, a, p).await
        }
        async fn send(&self, p: String) -> Sent {
            self.0.send(p).await
        }
        async fn order_size(
            &self,
            _: &OrderCtx,
            _: &KeyServer,
            _: &Account,
            _: &OrderRequest,
        ) -> Option<box_ex_core::Amount> {
            None
        }
        async fn order_status(
            &self,
            _: &OrderCtx,
            to: &KeyServer,
            _: &Account,
            _: &OrderRequest,
        ) -> Status {
            self.1.lock().unwrap().push(format!("status {}", to.host()));
            Status::NotFound
        }
        async fn fills_of(
            &self,
            _: RecordTarget,
            _: &KeyServer,
            _: &Account,
            _: &[String],
            _: UnixMillis,
        ) -> Result<Vec<ExchangeOrder>, RefusalReason> {
            Ok(vec![])
        }
        fn settle_window(&self, _: &KeyServer) -> Duration {
            Duration::from_secs(15)
        }
    }

    /// The account of a key with this record.
    struct Keyed(pb_formats::keys::KeyRecord);
    impl Accounts for Keyed {
        async fn account_for(&self, o: &OrderRequest) -> Result<KeyAccount, RefusalReason> {
            let mut ka = Accts.account_for(o).await?;
            ka.server = server_of_key(&self.0, &o.tenant);
            Ok(ka)
        }
        async fn key_account(
            &self,
            _: &KeyRef,
        ) -> Result<Option<(TenantId, KeyAccount)>, RefusalReason> {
            let ka = self.account_for(&order(1)).await?;
            Ok(Some((Hash32::of(FUND), ka)))
        }
        async fn belongs(&self, _: &TenantId, _: &KeyRef) -> Belongs {
            Belongs::ToFund
        }
    }

    /// An order reaches only the server its key was connected for, under the fund named then. Otherwise it is refused by
    /// name and nothing is dialled, for a status query too. A stored record that predates named servers is one case.
    #[tokio::test]
    async fn an_order_goes_only_to_the_server_its_key_was_connected_for() {
        let good = "api.bybit.example";
        let key = |fund: &'static [u8], host| key_record(Some(fund), Some(host));
        let mut other_exchange = order(1);
        other_exchange.exchange = Exchange::Okx;
        for (why, rec, o, ok) in [
            ("its own server", key(FUND, good), order(1), true),
            ("an old record", key_record(None, None), order(1), false),
            ("no server", key_record(Some(FUND), None), order(1), false),
            (
                "no fund named",
                key_record(None, Some(good)),
                order(1),
                false,
            ),
            (
                "connected for another fund",
                key(b"other", good),
                order(1),
                false,
            ),
            (
                "an order for another exchange",
                key(FUND, good),
                other_exchange,
                false,
            ),
            (
                "a port",
                key(FUND, "api.bybit.example:443"),
                order(1),
                false,
            ),
            ("an address", key(FUND, "127.0.0.1"), order(1), false),
        ] {
            let (log, dials): (Log, Log) = Default::default();
            let p = BoxOrderPorts::new(
                Arc::new(Aws(None)),
                Arc::new(Dials(Ex(log.clone(), false), dials.clone())),
                Arc::new(Keyed(rec)),
                Arc::new(Books),
                Arc::new(Open(None)),
                Arc::new(Index(vec![])),
                Arc::new(Recs::new(&log)),
                Arc::new(AccountIndexes::new()),
            );
            let (checked, status) = (p.check(&o, 1).await, p.order_status(&o).await);
            let dials = dials.lock().unwrap().clone();
            if ok {
                assert!(checked.is_ok(), "{why}: {checked:?}");
                assert_eq!(dials, [format!("plan {good}"), format!("status {good}")]);
            } else {
                assert_eq!(
                    checked,
                    Err(RefusalReason::ExchangeHostNotApproved),
                    "{why}"
                );
                assert_eq!(status, Status::Unreachable, "{why}");
                assert!(dials.is_empty(), "{why}: {dials:?}");
            }
        }
    }

    /// The account of an older key, as its record and the pinned block give it.
    struct OldKeyed(pb_formats::keys::KeyRecord);
    impl Accounts for OldKeyed {
        async fn account_for(&self, o: &OrderRequest) -> Result<KeyAccount, RefusalReason> {
            let old = box_ex_core::host::OldKeys {
                boxes: vec!["a".repeat(96)],
                servers: vec![box_ex_core::host::OldServer {
                    exchange: Exchange::Bybit,
                    host: "api.bybit.example".into(),
                }],
            };
            let mut ka = Accts.account_for(o).await?;
            ka.server = server_of_key(&self.0, &o.tenant);
            ka.old_server =
                box_ex_core::host::server_of_old_key(&self.0, &o.tenant, &old, |_| true);
            Ok(ka)
        }
        async fn key_account(
            &self,
            _: &KeyRef,
        ) -> Result<Option<(TenantId, KeyAccount)>, RefusalReason> {
            let ka = self.account_for(&order(1)).await?;
            Ok(Some((Hash32::of(FUND), ka)))
        }
        async fn belongs(&self, _: &TenantId, _: &KeyRef) -> Belongs {
            Belongs::ToFund
        }
    }

    /// Nothing switched off; the integration entry in force lists this one Bybit server. `None`: the development log,
    /// which has no entry yet.
    struct Lists(Option<&'static str>);
    impl Lists {
        fn says(&self) -> Result<Approval, RefusalReason> {
            let Some(host) = self.0 else {
                return Ok(Approval::ConfigRoots);
            };
            let e = Entry::load(&integration("bybit", host), |_| Ok(())).unwrap();
            Ok(Approval::Entry {
                in_force: Some(e.clone()),
                newest: e,
            })
        }
    }
    impl OffSwitches for Lists {
        async fn check(
            &self,
            _: &OrderRequest,
            _: &IdentityId,
            _: bool,
        ) -> Result<Approval, RefusalReason> {
            self.says()
        }
        fn approval(&self, _: Exchange, _: bool) -> ApprovalFuture<'_> {
            Box::pin(async move { self.says() })
        }
    }

    /// An older key's order goes to the pinned server while its owner is an approver in the enforced rule book and the
    /// integration entry lists that server. Otherwise it is refused by name and nothing is dialled, status included.
    #[tokio::test]
    async fn an_old_keys_order_goes_to_the_pinned_server_only_under_every_condition() {
        let owned = |o: &IdentityId| {
            let mut rb = rulebook();
            rb.approvers.identities = vec![o.clone()];
            rb
        };
        let old = |fund: &[u8]| {
            let mut r = key_record(None, None);
            r.tenant = Some(Hash32::of(fund));
            r
        };
        let owner = old(FUND).owner;
        let mut okx = order(1);
        okx.exchange = Exchange::Okx;
        let listed = Some("api.bybit.example");
        for (why, rec, book, entry, o, ok) in [
            (
                "under every condition",
                old(FUND),
                owned(&owner),
                listed,
                order(1),
                true,
            ),
            (
                "a server the entry does not list",
                old(FUND),
                owned(&owner),
                Some("api.eu.bybit.example"),
                order(1),
                false,
            ),
            ("no entry", old(FUND), owned(&owner), None, order(1), false),
            (
                "not an approver",
                old(FUND),
                rulebook(),
                listed,
                order(1),
                false,
            ),
            (
                "another fund",
                old(b"other"),
                owned(&owner),
                listed,
                order(1),
                false,
            ),
            (
                "another exchange",
                old(FUND),
                owned(&owner),
                listed,
                okx,
                false,
            ),
        ] {
            let (log, dials): (Log, Log) = Default::default();
            let p = BoxOrderPorts::new(
                Arc::new(Aws(None)),
                Arc::new(Dials(Ex(log.clone(), false), dials.clone())),
                Arc::new(OldKeyed(rec)),
                Arc::new(BooksWith(book)),
                Arc::new(Lists(entry)),
                Arc::new(Index(vec![])),
                Arc::new(Recs::new(&log)),
                Arc::new(AccountIndexes::new()),
            );
            let (checked, status) = (p.check(&o, 1).await, p.order_status(&o).await);
            let dials = dials.lock().unwrap().clone();
            if ok {
                assert!(checked.is_ok(), "{why}: {checked:?}");
                assert_eq!(
                    dials,
                    ["plan api.bybit.example", "status api.bybit.example"]
                );
            } else {
                let refused = Err(RefusalReason::ExchangeHostNotApproved);
                assert_eq!(checked, refused, "{why}");
                assert_eq!(status, Status::Unreachable, "{why}");
                assert!(dials.is_empty(), "{why}: {dials:?}");
            }
        }
    }

    /// The `old_keys` block of the development config, as it is measured.
    const OLD_KEYS: &str = r#"{"boxes":["edb7ee82c7730a6ac2b0f6323aad268fb5dc5e1c8efcb38ee8150e4e9b751420f7ddc75cfa3db2f0a9a02e8002a70dfb"],"servers":[{"exchange":"bybit","host":"api.bybit.com"}]}"#;
    /// The next version, which the block does not list, and when the log activated it.
    const NEXT_BOX: &str = "adefced5176599612a2d3d135dcfcce5305c95a85296e2a59788bb6bf1f1a2ccd6315e199505653dfc96460717ee1301";
    const NEXT_BOX_AT: UnixMillis = 1_797_337_337_000;
    const STORED_ARN: &str =
        "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-4000-8000-0000000000e1";

    /// The listed version until [`NEXT_BOX_AT`], then the next one.
    struct TwoVersions;
    impl super::super::old_keys::OldBoxes for TwoVersions {
        fn in_force(&self, pcr0: &str, at: UnixMillis) -> Option<bool> {
            Some(if at < NEXT_BOX_AT {
                OLD_KEYS.contains(pcr0)
            } else {
                pcr0 == NEXT_BOX
            })
        }
    }

    /// One key's chain as S3 holds it: each file's bytes and S3's time.
    #[derive(Clone)]
    struct Files(Vec<(Vec<u8>, UnixMillis)>);
    impl Files {
        fn chain(&self) -> Vec<box_rulebook::records::Stored<pb_formats::keys::KeyRecord>> {
            let read = |(bytes, at): &(Vec<u8>, UnixMillis)| {
                let f: pb_formats::keys::KeyRecordFile =
                    pb_formats::canonical::from_slice_checked(bytes).unwrap();
                box_rulebook::records::Stored {
                    record: f.record,
                    last_modified: *at,
                }
            };
            self.0.iter().map(read).collect()
        }
    }
    impl super::super::intake::KeyRecords for Files {
        async fn newest(
            &self,
            _: &KeyRef,
        ) -> Result<Option<pb_formats::keys::KeyRecord>, super::super::intake::StoreError> {
            Ok(self.chain().pop().map(|s| s.record))
        }
        async fn last_statement_at(
            &self,
            _: &KeyRef,
        ) -> Result<Option<UnixMillis>, super::super::intake::StoreError> {
            Ok(super::super::old_keys::last_statement_at(&self.chain()))
        }
    }

    /// A key connected, checked and attached to [`FUND`] by the approver of [`rulebook`], built by the record code and
    /// stored in canonical form. `host`: what its connect names. `attached`: when S3 stored the last file.
    fn stored_key(host: Option<&str>, attached: UnixMillis) -> Files {
        use box_records::Clock;
        use keys_intake::records::{checked_record, connect_record, next_record};
        use pb_formats::record::{BoxFileSignature, BoxRecord, RecordBody};
        use pb_formats::statement::{KeyIntake, SignedStatement, Statement, StatementBody as B};
        let t0 = NOW - 10_000;
        let at = |ms: i64| box_records::testing::FixedClock::at(ms).now();
        let signed = |body: B| -> SignedStatement {
            let statement = Statement {
                v: FORMAT_VERSION,
                identity: Hash32::of(b"approver"),
                keys_host: "keys.example".into(),
                issued_at: t0,
                nonce: pb_formats::B64u::encode(&[1; 16]),
                body,
            };
            serde_json::from_value(serde_json::json!({
                "statement": statement,
                "assertion": {
                    "credential_id": "AA", "authenticator_data": "AA", "client_data_json": "AA", "signature": "AA"
                }
            }))
            .unwrap()
        };
        let connect = signed(B::ConnectKey {
            exchange: Exchange::Bybit,
            intake: KeyIntake::Pasted,
            key_spec: pb_formats::KeySpec::HmacSha256,
            exchange_key_id: Some("XKEYID-1".into()),
            label: None,
            canary_role: None,
            tenant: host.map(|_| Hash32::of(FUND)),
            exchange_host: host.map(Into::into),
        });
        let (first, _) = connect_record(&connect, STORED_ARN, None, None, at(t0)).unwrap();
        let key_ref = first.record.key_ref.clone();
        let door = ["203.0.113.10".to_string()];
        let check = BoxRecord {
            v: FORMAT_VERSION,
            at: t0 + 1_000,
            box_pcr0: NEXT_BOX.into(),
            boot_id: pb_formats::B64u::encode(&[2; 16]),
            seq: 1,
            record_key_id: Hash32::of(b"record key"),
            tenant: None,
            identity: None,
            body: RecordBody::KeyCheck {
                key_ref: key_ref.clone(),
                exchange_key_id: "XKEYID-1".into(),
                checked_seq: 1,
                verification: pb_formats::keys::KeyVerification {
                    trade_only: true,
                    withdrawals_disabled: true,
                    ip_restricted: Some(true),
                    ip_locked_to: door.to_vec(),
                    checked_at: t0 + 1_000,
                    source_ip_refused: false,
                },
            },
            sig: pb_formats::B64u::encode(&[3; 8]),
        };
        let (second, _) = checked_record(&first.record, &check, &door, at(t0 + 1_000)).unwrap();
        let attach = signed(B::AttachToTenant {
            key_ref,
            tenant: Hash32::of(FUND),
        });
        let (third, _) = next_record(&second.record, &attach, None, at(t0 + 2_000)).unwrap();
        let files = [(first, t0), (second, t0 + 1_000), (third, attached)];
        let store = |(mut f, at): (pb_formats::keys::KeyRecordFile, UnixMillis)| {
            f.box_signature = Some(BoxFileSignature {
                record_key_id: Hash32::of(b"record key"),
                sig: pb_formats::B64u::encode(&[4; 8]),
            });
            (pb_formats::canonical::canonical_bytes(&f).unwrap(), at)
        };
        Files(files.map(store).to_vec())
    }

    /// No key here has a passphrase, so nothing asks KMS for an account.
    struct UnusedKms;
    impl super::super::intake::IntakeKms for UnusedKms {
        async fn create_key(
            &self,
            _: &str,
            _: &str,
            _: bool,
            _: &str,
            _: &[(String, String)],
            _: &str,
        ) -> Result<(String, String), box_aws::http::CallError> {
            unreachable!()
        }
        async fn get_public_key(
            &self,
            _: &str,
            _: &str,
        ) -> Result<(Vec<u8>, String), box_aws::http::CallError> {
            unreachable!()
        }
        async fn get_parameters_for_import(
            &self,
            _: &str,
            _: &str,
            _: &str,
        ) -> Result<(Vec<u8>, Vec<u8>, String), box_aws::http::CallError> {
            unreachable!()
        }
        async fn import_key_material(
            &self,
            _: &str,
            _: &[u8],
            _: &[u8],
            _: &str,
        ) -> Result<String, box_aws::http::CallError> {
            unreachable!()
        }
        async fn schedule_key_deletion(
            &self,
            _: &str,
            _: &str,
        ) -> Result<String, box_aws::http::CallError> {
            unreachable!()
        }
        async fn generate_mac(
            &self,
            _: &str,
            _: &str,
            _: &[u8],
            _: &str,
        ) -> Result<(Vec<u8>, String), box_aws::http::CallError> {
            unreachable!()
        }
        async fn passphrase_data_key(
            &self,
            _: &str,
            _: &[(String, String)],
            _: &str,
        ) -> Result<(keys_intake::ports::PassphraseDataKey, String), box_aws::http::CallError>
        {
            unreachable!()
        }
        async fn describe_key_state(
            &self,
            _: &str,
            _: &str,
        ) -> Result<String, box_aws::http::CallError> {
            unreachable!()
        }
    }

    type StoredRecorder = box_records::Recorder<
        Arc<box_records::testing::MemoryLedger>,
        box_records::testing::FixedClock,
    >;

    /// The production accounts over these files, with the development config's `old_keys`.
    fn stored_accounts(
        files: &Files,
    ) -> IntakeAccounts<UnusedKms, Files, StoredRecorder, Files, Owners> {
        accounts_over(files, files.clone(), Owners::default())
    }

    /// What the ledger lists per identity; an identity without an entry can't be listed.
    #[derive(Clone, Default)]
    struct Owners(Arc<Mutex<HashMap<IdentityId, Vec<KeyRef>>>>);
    impl super::super::intake::KeysOfOwner for Owners {
        async fn keys_of(&self, owner: &IdentityId) -> Result<Vec<KeyRef>, String> {
            let keys = self.0.lock().unwrap().get(owner).cloned();
            keys.ok_or_else(|| "the ledger is away".into())
        }
    }

    fn accounts_over<N>(
        files: &Files,
        records: N,
        owners: Owners,
    ) -> IntakeAccounts<UnusedKms, Files, StoredRecorder, N, Owners> {
        let recorder = box_records::Recorder::with_clock(
            box_records::RecordKey::from_seed(&[7; 32]).unwrap(),
            NEXT_BOX.into(),
            Arc::new(box_records::testing::MemoryLedger::new()),
            box_records::testing::FixedClock::at(NOW),
        )
        .unwrap();
        let old: box_ex_core::host::OldKeys = serde_json::from_str(OLD_KEYS).unwrap();
        assert_eq!(old.check(), Ok(()));
        IntakeAccounts {
            accounts: Arc::new(super::super::intake::BoxAccounts::new(
                Arc::new(UnusedKms),
                files.clone(),
                Arc::new(recorder),
                STORED_ARN.into(),
            )),
            records: Arc::new(records),
            old_keys: super::super::old_keys::OldKeyRule::new(Some(old), Arc::new(TwoVersions)),
            owner_keys: Arc::new(owners),
        }
    }

    /// An order and its status query for the key in these files, while the integration in force lists `listed`.
    async fn order_on_stored_key(files: &Files, listed: &'static str, ok: bool) {
        let (log, dials): (Log, Log) = Default::default();
        let p = BoxOrderPorts::new(
            Arc::new(Aws(None)),
            Arc::new(Dials(Ex(log.clone(), false), dials.clone())),
            Arc::new(stored_accounts(files)),
            Arc::new(Books),
            Arc::new(Lists(Some(listed))),
            Arc::new(Index(vec![])),
            Arc::new(Recs::new(&log)),
            Arc::new(AccountIndexes::new()),
        );
        let o = stored_order();
        let (checked, status) = (p.check(&o, 1).await, p.order_status(&o).await);
        let dials = dials.lock().unwrap().clone();
        if ok {
            assert!(checked.is_ok(), "{checked:?}");
            assert_eq!(dials, ["plan api.bybit.com", "status api.bybit.com"]);
        } else {
            assert_eq!(checked, Err(RefusalReason::ExchangeHostNotApproved));
            assert_eq!(status, Status::Unreachable);
            assert!(dials.is_empty(), "{dials:?}");
        }
    }

    fn stored_order() -> OrderRequest {
        OrderRequest {
            key_ref: keys_intake::records::key_ref_of(STORED_ARN),
            ..order(1)
        }
    }

    /// A key whose stored connect names its server and fund trades there by that name alone, with `old_keys` in place,
    /// and only while the integration in force lists the server.
    #[tokio::test]
    async fn a_stored_key_that_names_its_server_needs_no_old_keys_rule() {
        // Its last statement is stored under the version `old_keys` does not list, and under the one it does.
        for stored in [NEXT_BOX_AT + 60_000, NEXT_BOX_AT - 60_000] {
            let files = stored_key(Some("api.bybit.com"), stored);
            let newest: serde_json::Value = serde_json::from_slice(&files.0[2].0).unwrap();
            let record = &newest["record"];
            assert_eq!(record["exchange_host"], "api.bybit.com");
            assert_eq!(record["host_tenant"], Hash32::of(FUND).0);
            assert_eq!(record["status"]["state"], "active");
            let ka = stored_accounts(&files).account_for(&stored_order()).await;
            let ka = ka.unwrap_or_else(|e| panic!("{e:?}"));
            assert!(ka.server.is_some() && ka.old_server.is_none());
            order_on_stored_key(&files, "api.bybit.com", true).await;
            order_on_stored_key(&files, "api.eu.bybit.com", false).await;
        }
    }

    /// A stored key without a server: the same files trade or not by when S3 stored the last signed statement.
    #[tokio::test]
    async fn a_stored_key_without_a_server_trades_only_if_last_signed_under_a_listed_version() {
        for (stored, ok) in [
            (NEXT_BOX_AT - 1, true),
            (NEXT_BOX_AT, false),
            (NEXT_BOX_AT + 60_000, false),
        ] {
            let files = stored_key(None, stored);
            let newest = String::from_utf8(files.0[2].0.clone()).unwrap();
            assert!(!newest.contains("exchange_host") && !newest.contains("host_tenant"));
            let ka = stored_accounts(&files).account_for(&stored_order()).await;
            let ka = ka.unwrap_or_else(|e| panic!("{e:?}"));
            assert!(ka.server.is_none() && ka.old_server.is_some() == ok);
            order_on_stored_key(&files, "api.bybit.com", ok).await;
            order_on_stored_key(&files, "api.eu.bybit.com", false).await;
        }
    }

    /// What the log answers, for a check and for a status query; logs the fund's `accept_fast_lane` it was asked with.
    struct Says(Result<Approval, RefusalReason>, Mutex<Vec<bool>>);
    impl OffSwitches for Says {
        async fn check(
            &self,
            _: &OrderRequest,
            _: &IdentityId,
            accept_fast_lane: bool,
        ) -> Result<Approval, RefusalReason> {
            lock(&self.1).push(accept_fast_lane);
            self.0.clone()
        }
        fn approval(&self, _: Exchange, accept_fast_lane: bool) -> ApprovalFuture<'_> {
            lock(&self.1).push(accept_fast_lane);
            let r = self.0.clone();
            Box::pin(async move { r })
        }
    }

    /// Its root is an empty DER sequence: well formed, and no certificate.
    fn integration(exchange: &str, host: &str) -> pb_formats::integration::Integration {
        serde_json::from_value(serde_json::json!({
            "exchange": exchange,
            "hosts": [{ "api": host, "private_stream": null, "tls_roots": ["MAA"] }],
            "settle_window_ms": 20000,
            "recv_window_ms": null,
            "not_definite": [],
            "refuse_permissions": []
        }))
        .unwrap()
    }

    /// The key's server must also be in the exchange's integration in force for the fund, at every order and status
    /// query; an older key's pinned server too. Otherwise nothing is dialled.
    #[tokio::test]
    async fn an_order_goes_only_to_a_server_the_integration_in_force_lists() {
        let good = "api.bybit.example";
        let other = "api.eu.bybit.example";
        let load = |x: &str, h: &str| Entry::load(&integration(x, h), |_| Ok(())).unwrap();
        let entry = |x: &str, h: &str| {
            Ok(Approval::Entry {
                in_force: Some(load(x, h)),
                newest: load(x, h),
            })
        };
        let waits = |in_force: Option<Entry>| {
            Ok(Approval::Entry {
                in_force,
                newest: load("bybit", good),
            })
        };
        let not_approved = RefusalReason::ExchangeHostNotApproved;
        for (why, says, refused) in [
            ("listed", entry("bybit", good), None),
            (
                "another server",
                entry("bybit", other),
                Some(not_approved.clone()),
            ),
            (
                "another exchange's entry",
                entry("okx", good),
                Some(not_approved.clone()),
            ),
            ("no entry", Ok(Approval::Nothing), Some(not_approved)),
            (
                "only in the entry the fund waits for",
                waits(Some(load("bybit", other))),
                Some(RefusalReason::WaitingPeriod),
            ),
            (
                "the first entry, and the fund waits for it",
                waits(None),
                Some(RefusalReason::WaitingPeriod),
            ),
            (
                "an unreadable log",
                Err(RefusalReason::S3Unavailable),
                Some(RefusalReason::S3Unavailable),
            ),
        ] {
            let mut old = key_record(None, None);
            old.tenant = Some(Hash32::of(FUND));
            let mut rb = rulebook();
            rb.accept_fast_lane = true;
            rb.approvers.identities = vec![old.owner.clone()];
            let named = key_record(Some(FUND), Some(good));
            for (kind, key) in [("named", named), ("pinned", old)] {
                let (log, dials): (Log, Log) = Default::default();
                let off = Arc::new(Says(says.clone(), Mutex::default()));
                let p = BoxOrderPorts::new(
                    Arc::new(Aws(None)),
                    Arc::new(Dials(Ex(log.clone(), false), dials.clone())),
                    Arc::new(OldKeyed(key)),
                    Arc::new(BooksWith(rb.clone())),
                    off.clone(),
                    Arc::new(Index(vec![])),
                    Arc::new(Recs::new(&log)),
                    Arc::new(AccountIndexes::new()),
                );
                let o = order(1);
                let (checked, status) = (p.check(&o, 1).await, p.order_status(&o).await);
                let dials = dials.lock().unwrap().clone();
                match &refused {
                    None => {
                        assert!(checked.is_ok(), "{why}, {kind}: {checked:?}");
                        assert_eq!(dials, [format!("plan {good}"), format!("status {good}")]);
                    }
                    Some(reason) => {
                        assert_eq!(checked, Err(reason.clone()), "{why}, {kind}");
                        assert_eq!(status, Status::Unreachable, "{why}, {kind}");
                        assert!(dials.is_empty(), "{why}, {kind}: {dials:?}");
                    }
                }
                // Both reads are for this fund's own rule.
                assert_eq!(*lock(&off.1), [true, true], "{why}, {kind}");
            }
        }
    }

    /// The settle window is the one of the server the order's status was last asked at; before any answer, the longest.
    #[tokio::test]
    async fn the_settle_window_is_the_approved_servers() {
        let log: Log = Arc::default();
        let p = ports_books(&log, Books);
        let (o, other) = (order(1), order(2));
        assert_eq!(p.settle_window(&o), crate::orders::MAX_SETTLE_WINDOW);
        assert_eq!(p.order_status(&o).await, Status::NotFound);
        assert_eq!(p.settle_window(&o), Duration::from_secs(15));
        assert_eq!(p.settle_window(&other), crate::orders::MAX_SETTLE_WINDOW);
    }

    /// The config's roots stand in only on the development log, and only while it never activated an integration of the
    /// exchange. An entry the box refuses approves nothing on any log.
    #[test]
    fn only_a_development_log_without_an_entry_uses_the_configs_roots() {
        let nothing = |a: Approval| matches!(a, Approval::Nothing);
        let never = FundIntegration {
            in_force: None,
            newest: None,
        };
        assert!(nothing(approval_of(never.clone(), false)));
        assert!(matches!(approval_of(never, true), Approval::ConfigRoots));
        let bad = IntegrationInForce {
            seq: 4,
            integration_seq: 2,
            fast_lane: true,
            stored_at: NOW,
            integration: Box::new(integration("bybit", "api.bybit.example")),
        };
        for in_force in [None, Some(bad.clone())] {
            for dev_log in [false, true] {
                let found = FundIntegration {
                    in_force: in_force.clone(),
                    newest: Some(bad.clone()),
                };
                assert!(nothing(approval_of(found, dev_log)));
            }
        }
    }

    #[tokio::test]
    async fn a_no_rulebook_tenants_order_is_refused_on_dev_and_on_prod() {
        // The version-0 path is gone: ServiceBooks maps NoRuleBook to its refusal and reads no log setting,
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

    /// A band is for an order's own price: a market order has none and goes out as the market order it is.
    #[tokio::test]
    async fn a_market_order_under_a_band_is_sent_as_it_is() {
        let log: Log = Arc::default();
        let mut rb = rulebook();
        rb.defaults.price_band_bps = Some(30);
        let clock = crate::trusted_time::TrustedClock::new();
        clock.observe_ms(NOW);
        let ports = Arc::new(ports_books(&log, BooksWith(rb)));
        let o = Arc::new(Orders::new(ports, OrderConfig::default(), clock).unwrap());
        let r = o.handle(caller(), order(1)).await.unwrap();
        assert!(matches!(r.outcome, OrderOutcome::Sent { .. }), "{r:?}");
        assert_eq!(sent_count(&log), 1);
    }

    /// A daily cap of exactly 10^15 is how older rule books say "no limit": nothing is counted for it, so an order passes
    /// with neither a readable index nor known switches. One dollar less is a cap, and waits for the count.
    #[tokio::test]
    async fn the_old_no_limit_daily_cap_needs_no_turnover_count() {
        struct NoIndex;
        impl IndexSource for NoIndex {
            async fn rebuild(
                &self,
                _: &AccountIndex,
                _: UnixMillis,
            ) -> Result<(AccountIndex, Vec<Recorded>), RefusalReason> {
                Err(RefusalReason::TurnoverNotYetCounted)
            }
            fn switches(&self) -> Option<OrderSwitches> {
                None
            }
            fn now(&self) -> Option<UnixMillis> {
                Some(NOW)
            }
            fn own_pcr0(&self) -> String {
                "1".repeat(96)
            }
            fn alarm(&self, _: &'static str, _: &str) {}
        }
        let log: Log = Arc::default();
        for (cap, want) in [
            ("1000000000000000", Ok(())),
            ("999999999999999", Err(RefusalReason::TurnoverNotYetCounted)),
        ] {
            let mut rb = rulebook();
            rb.defaults.daily_turnover_usd = Some(d(cap));
            let p = BoxOrderPorts::new(
                Arc::new(Aws(None)),
                Arc::new(Ex(log.clone(), false)),
                Arc::new(Accts),
                Arc::new(BooksWith(rb)),
                Arc::new(Open(None)),
                Arc::new(NoIndex),
                Arc::new(Recs::new(&log)),
                Arc::new(AccountIndexes::new()),
            );
            assert_eq!(p.check(&order(1), 1).await.map(|_| ()), want, "cap {cap}");
        }
    }

    #[tokio::test]
    async fn a_rulebook_with_no_caps_trades_without_box_limits() {
        // Leverage 20× is over the test rule book's 10×…
        let log: Log = Arc::default();
        let mut o = order(1);
        o.leverage = Some(d("20"));
        assert_eq!(
            ports_books(&log, Books).check(&o, 1).await.unwrap_err(),
            RefusalReason::LeverageTooHigh
        );
        // …and approved under the silent v1's rules: every cap None.
        let mut rb = rulebook();
        rb.accept_fast_lane = true;
        rb.defaults = AccountRules {
            markets: None,
            max_order_notional_usd: None,
            max_leverage: None,
            daily_turnover_usd: None,
            price_band_bps: None,
        };
        // No band means no band check: the market order is approved (it goes out as the exchange's own market
        // order).
        assert_eq!(o.order_type, OrderType::Market);
        assert!(ports_books(&log, BooksWith(rb.clone()))
            .check(&o, 1)
            .await
            .is_ok());
        // A band lets the market order pass, and a limit order inside it; one outside is refused.
        rb.defaults.price_band_bps = Some(30);
        let ports = ports_books(&log, BooksWith(rb.clone()));
        assert!(ports.check(&o, 1).await.is_ok());
        let limit = OrderRequest {
            order_type: OrderType::Limit,
            price: Some(d("100000")),
            ..o.clone()
        };
        assert!(ports.check(&limit, 1).await.is_ok());
        let outside = OrderRequest {
            price: Some(d("100301")),
            ..limit.clone()
        };
        assert_eq!(
            ports.check(&outside, 1).await,
            Err(RefusalReason::PriceOutsideBand)
        );
        // The band value that older rule books carry for "no limit" is no band.
        rb.defaults.price_band_bps = Some(box_limits::NO_BAND_BPS);
        assert!(ports_books(&log, BooksWith(rb)).check(&o, 1).await.is_ok());
    }

    // ---- the exchange's fills against the approvals on record

    /// The test exchange with a list of fills per key (client order ids), or none to be had.
    struct Filled {
        ex: Ex,
        fills: Mutex<HashMap<KeyRef, Vec<String>>>,
        down: std::sync::atomic::AtomicBool,
        reads: Mutex<Vec<RecordTarget>>,
        symbols: Mutex<Vec<String>>,
    }
    impl OrderExchange for Filled {
        type Prepared = String;
        async fn plan(
            &self,
            to: &KeyServer,
            o: &OrderRequest,
            b: Option<u32>,
        ) -> Result<(Decimal, OrderPlan), RefusalReason> {
            self.ex.plan(to, o, b).await
        }
        async fn sign(
            &self,
            to: &KeyServer,
            a: &Account,
            p: &OrderPlan,
        ) -> Sign<String, KmsReceipt> {
            self.ex.sign(to, a, p).await
        }
        async fn send(&self, p: String) -> Sent {
            self.ex.send(p).await
        }
        async fn order_status(
            &self,
            _: &OrderCtx,
            _: &KeyServer,
            _: &Account,
            _: &OrderRequest,
        ) -> Status {
            Status::NotFound
        }
        async fn order_size(
            &self,
            _: &OrderCtx,
            _: &KeyServer,
            _: &Account,
            _: &OrderRequest,
        ) -> Option<box_ex_core::Amount> {
            Some(box_ex_core::Amount::ONE)
        }
        async fn fills_of(
            &self,
            record: RecordTarget,
            _: &KeyServer,
            _: &Account,
            symbols: &[String],
            since: UnixMillis,
        ) -> Result<Vec<ExchangeOrder>, RefusalReason> {
            assert_eq!(since, box_limits::index::query_since(NOW));
            let key = match &record {
                RecordTarget::Order(c) => c.key_ref.clone(),
                RecordTarget::Key { key_ref, .. } => key_ref.clone(),
            };
            self.reads.lock().unwrap().push(record);
            *self.symbols.lock().unwrap() = symbols.to_vec();
            if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(RefusalReason::ExchangeUnavailable);
            }
            let fills = self.fills.lock().unwrap().get(&key).cloned();
            Ok(fills
                .unwrap_or_default()
                .into_iter()
                .map(|client_order_id| ExchangeOrder { client_order_id })
                .collect())
        }
        fn settle_window(&self, _: &KeyServer) -> Duration {
            Duration::from_secs(15)
        }
    }

    /// A ledger whose rows can change, answering each account its own; keeps the alarms as the box prints them. The last
    /// two: keys whose rows can't be read, and keys whose rows never come.
    struct Rows(
        Mutex<Vec<pb_formats::api::OrderRecord>>,
        Log,
        Mutex<BTreeSet<KeyRef>>,
        Mutex<BTreeSet<KeyRef>>,
    );
    impl IndexSource for Rows {
        async fn rebuild(
            &self,
            index: &AccountIndex,
            now: UnixMillis,
        ) -> Result<(AccountIndex, Vec<Recorded>), RefusalReason> {
            let a = index.account();
            while self.3.lock().unwrap().contains(&a.key_ref) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            if self.2.lock().unwrap().contains(&a.key_ref) {
                return Err(RefusalReason::TurnoverNotYetCounted);
            }
            let rows = self.0.lock().unwrap().clone();
            let own = rows.into_iter().filter(|r| {
                matches!(
                    &r.record.body,
                    pb_formats::record::RecordBody::OrderDecision { tenant, key_ref, .. }
                        if *tenant == a.tenant && *key_ref == a.key_ref
                )
            });
            Index(own.collect()).rebuild(index, now).await
        }
        fn switches(&self) -> Option<OrderSwitches> {
            // The version that signs here was never off.
            Some(OrderSwitches::from_parts(
                Vec::<String>::new(),
                BTreeMap::from([(self.own_pcr0(), vec![(0, None)])]),
                NOW,
            ))
        }
        fn now(&self) -> Option<UnixMillis> {
            Some(NOW)
        }
        fn own_pcr0(&self) -> String {
            "1".repeat(96)
        }
        fn alarm(&self, source: &'static str, detail: &str) {
            self.1
                .lock()
                .unwrap()
                .push(format!("caphub-box ALARM {source}: {detail:?}"));
        }
    }

    type FillPorts = BoxOrderPorts<Filled, Accts, BooksWith, Open, Rows, Recs, Aws>;

    /// A started box: the fund's daily cap, what the ledger has, and the ids on the fills of [`order`]'s key.
    fn box_with(
        cap: Option<&str>,
        rows: Vec<pb_formats::api::OrderRecord>,
        fills: Vec<String>,
    ) -> Arc<FillPorts> {
        let mut rb = rulebook();
        rb.defaults.daily_turnover_usd = cap.map(d);
        let log: Log = Arc::default();
        Arc::new(BoxOrderPorts::new(
            Arc::new(Aws(None)),
            Arc::new(Filled {
                ex: Ex(log.clone(), false),
                fills: Mutex::new(HashMap::from([(order(1).key_ref, fills)])),
                down: Default::default(),
                reads: Mutex::default(),
                symbols: Mutex::default(),
            }),
            Arc::new(Accts),
            Arc::new(BooksWith(rb)),
            Arc::new(Open(None)),
            Arc::new(Rows(
                Mutex::new(rows),
                Arc::default(),
                Mutex::default(),
                Mutex::default(),
            )),
            Arc::new(Recs::new(&log)),
            Arc::new(AccountIndexes::new()),
        ))
    }

    impl<A: Accounts> BoxOrderPorts<Filled, A, BooksWith, Open, Rows, Recs, Aws> {
        fn fill(&self, client_order_id: String) {
            let key = order(1).key_ref;
            let mut f = self.exchange.fills.lock().unwrap();
            f.entry(key).or_default().push(client_order_id);
        }
        fn exchange_down(&self, down: bool) {
            let f = &self.exchange.down;
            f.store(down, std::sync::atomic::Ordering::SeqCst);
        }
        fn alarms(&self) -> Vec<String> {
            self.source.1.lock().unwrap().clone()
        }
        async fn try_order(&self, o: &OrderRequest) -> Result<(), RefusalReason> {
            self.check(o, 1).await.map(|_| ())
        }
    }

    /// The client order id an exchange keeps for a request.
    fn cid(request_id: &str) -> String {
        request_id.replace('-', "")
    }

    fn change(n: u16, action: pb_formats::order::ChangeAction) -> OrderRequest {
        OrderRequest {
            order_type: OrderType::Limit,
            price: Some(d("100000")),
            change: Some(pb_formats::order::OrderChange {
                action,
                exchange_order_id: "ex-1".into(),
                kind: pb_formats::order::OrderIdKind::Order,
            }),
            ..order(n)
        }
    }

    async fn approved_row(o: &OrderRequest) -> pb_formats::api::OrderRecord {
        let notional_usd = d("100");
        ledger_row(o, NOW - 900, Decision::Approved { notional_usd }).await
    }

    fn fill_alarm(request_id: &str) -> String {
        format!(
            "caphub-box ALARM fills cross-check: \"fill without an approval: key_ref {}, request_id {request_id}\"",
            order(1).key_ref.0
        )
    }

    const CAPS: [Option<&str>; 2] = [None, Some("1000")];

    /// With a daily cap or without: a fill under a box id nobody approved stops new orders and amends of its key, on
    /// the first order after a start too. Cancels go through, and so do the orders of the fund's other keys.
    #[tokio::test]
    async fn a_fill_without_an_approval_stops_its_key_only() {
        use pb_formats::order::ChangeAction::{Amend, Cancel};
        let ghost = order(99).request_id;
        for cap in CAPS {
            // Twice: a restarted box reads the same fills again.
            for _ in 0..2 {
                let p = box_with(cap, vec![], vec![cid(&ghost)]);
                let stopped = Err(RefusalReason::UnrecordedFill);
                assert_eq!(p.try_order(&order(1)).await, stopped, "{cap:?}");
                assert_eq!(p.try_order(&order(2)).await, stopped, "{cap:?}");
                assert_eq!(p.try_order(&change(3, Amend)).await, stopped, "{cap:?}");
                assert_eq!(p.try_order(&change(4, Cancel)).await, Ok(()), "{cap:?}");
                let other = OrderRequest {
                    key_ref: Hash32::of(b"another key"),
                    ..order(5)
                };
                assert_eq!(p.try_order(&other).await, Ok(()), "{cap:?}");
                assert_eq!(p.alarms(), [fill_alarm(&ghost)], "said once");
            }
        }
    }

    /// The fill appears while the box runs: the next round finds it, with no order asking.
    #[tokio::test]
    async fn the_next_round_finds_a_faked_fill_without_a_new_order() {
        let ghost = order(99).request_id;
        for cap in CAPS {
            let p = box_with(cap, vec![], vec![]);
            assert_eq!(p.try_order(&order(1)).await, Ok(()), "{cap:?}");
            p.fill(cid(&ghost));
            let rounds = p.spawn_fill_checks(Duration::from_millis(5), Vec::new);
            for _ in 0..400 {
                if !p.alarms().is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            rounds.abort();
            assert_eq!(p.alarms(), [fill_alarm(&ghost)], "{cap:?}");
            assert_eq!(
                p.try_order(&order(2)).await,
                Err(RefusalReason::UnrecordedFill),
                "{cap:?}"
            );
        }
    }

    /// A key that has placed nothing in this boot is checked too, in its owner's stream; one in order rests until the
    /// next check is due, a stopped one comes up in every round.
    #[tokio::test]
    async fn every_known_key_is_checked_in_its_turn() {
        let key = order(1).key_ref;
        let due = BTreeSet::from([key.clone()]);
        let p = box_with(None, vec![], vec![]);
        assert_eq!(p.fills_due(vec![key.clone()]), due);
        p.check_key_fills(&key).await;
        assert_eq!(
            *p.exchange.reads.lock().unwrap(),
            [RecordTarget::Key {
                owner: Hash32::of(b"owner"),
                key_ref: key.clone()
            }]
        );
        assert!(p.fills_due(vec![key.clone()]).is_empty());
        p.fill(cid(&order(99).request_id));
        p.check_key_fills(&key).await;
        assert_eq!(p.fills_due(vec![]), due, "stopped");
    }

    /// The fills are asked for in every symbol the key has approved orders in, from the ledger and from this boot.
    #[tokio::test]
    async fn the_fills_are_read_in_the_symbols_the_key_has_orders_in() {
        let earlier = OrderRequest {
            symbol: "linear:ETHUSDT".into(),
            ..order(7)
        };
        let p = box_with(None, vec![approved_row(&earlier).await], vec![]);
        let asked = || p.exchange.symbols.lock().unwrap().clone();
        p.try_order(&order(1)).await.unwrap();
        assert_eq!(asked(), ["linear:ETHUSDT"], "from the first read on");
        p.record_approved(&order(1), 1, &d("100")).await.unwrap();
        p.check_key_fills(&order(1).key_ref).await;
        assert_eq!(asked(), ["linear:BTCUSDT", "linear:ETHUSDT"]);
    }

    /// The stop ends when a check finds the approval, and not because the fill is no longer listed.
    #[tokio::test]
    async fn a_stop_ends_only_with_the_approval() {
        let (o, key) = (order(99), order(1).key_ref);
        let p = box_with(None, vec![], vec![cid(&o.request_id)]);
        let stopped = Err(RefusalReason::UnrecordedFill);
        assert_eq!(p.try_order(&order(1)).await, stopped);
        p.exchange.fills.lock().unwrap().clear();
        p.check_key_fills(&key).await;
        assert_eq!(p.try_order(&order(1)).await, stopped, "the fill is gone");
        p.exchange_down(true);
        p.check_key_fills(&key).await;
        assert_eq!(p.try_order(&order(1)).await, stopped, "nothing to read");
        p.exchange_down(false);
        let row = approved_row(&o).await;
        p.source.0.lock().unwrap().push(row);
        p.check_key_fills(&key).await;
        assert_eq!(p.try_order(&order(1)).await, Ok(()));
    }

    /// Fills with an approval say nothing: this box's own, one another running box wrote to the ledger meanwhile, and
    /// those of an amended order, which carry the id of the order and not the amend's. Nor do fills without a box id.
    #[tokio::test]
    async fn approved_fills_and_fills_without_a_box_id_do_not_stop_a_key() {
        use pb_formats::order::ChangeAction::Amend;
        let key = order(1).key_ref;
        for cap in CAPS {
            let earlier = order(7);
            let p = box_with(
                cap,
                vec![approved_row(&earlier).await],
                vec![cid(&earlier.request_id), String::new(), "by-hand-17".into()],
            );
            let own = order(1);
            assert_eq!(p.try_order(&own).await, Ok(()), "{cap:?}");
            p.record_approved(&own, 1, &d("100")).await.unwrap();
            p.fill(cid(&own.request_id));
            // Amended after a part of it filled; the rest fills under the same id.
            let amend = change(2, Amend);
            assert_eq!(p.try_order(&amend).await, Ok(()), "{cap:?}");
            p.record_approved(&amend, 1, &d("100")).await.unwrap();
            p.fill(cid(&own.request_id));
            let elsewhere = order(8);
            let rows = [
                approved_row(&own).await,
                approved_row(&amend).await,
                approved_row(&elsewhere).await,
            ];
            p.source.0.lock().unwrap().extend(rows);
            p.fill(cid(&elsewhere.request_id));
            p.check_key_fills(&key).await;
            assert_eq!(p.try_order(&order(3)).await, Ok(()), "{cap:?}");
            assert_eq!(p.alarms(), Vec::<String>::new(), "{cap:?}");
        }
    }

    /// An approval a later refusal took back does not answer for a fill.
    #[tokio::test]
    async fn a_fill_of_a_refused_order_stops_its_key() {
        let o = order(7);
        let refusal = RefusalReason::KmsUnavailable;
        let rows = vec![
            approved_row(&o).await,
            ledger_row(&o, NOW - 800, Decision::Refused { refusal }).await,
        ];
        let p = box_with(None, rows, vec![cid(&o.request_id)]);
        assert_eq!(
            p.try_order(&order(1)).await,
            Err(RefusalReason::UnrecordedFill)
        );
        assert_eq!(p.alarms(), [fill_alarm(&o.request_id)]);
    }

    /// Looking for a missing approval never loses the known ones: a ledger that no longer shows them is not believed.
    #[tokio::test]
    async fn a_ledger_that_hides_approvals_does_not_replace_the_index() {
        let p = box_with(Some("1000"), vec![], vec![]);
        let own = order(1);
        p.try_order(&own).await.unwrap();
        p.record_approved(&own, 1, &d("600")).await.unwrap();
        p.fill(cid(&order(99).request_id));
        p.check_key_fills(&own.key_ref).await;
        let off = p.source.switches().unwrap();
        let a = account_of(&own.tenant, &own.key_ref);
        assert!(p.indexes.lock(&a).await.stands(&own.request_id, &off));
    }

    /// Fills that can't be read refuse an order or an amend only where the turnover is needed; the next one asks again.
    /// A cancel counts no turnover.
    #[tokio::test]
    async fn unreadable_fills_refuse_orders_only_under_a_daily_cap() {
        use pb_formats::order::ChangeAction::{Amend, Cancel};
        for (cap, want) in [
            (None, Ok(())),
            (Some("1000"), Err(RefusalReason::TurnoverNotYetCounted)),
        ] {
            let p = box_with(cap, vec![], vec![]);
            p.exchange_down(true);
            assert_eq!(p.try_order(&order(1)).await, want, "{cap:?}");
            assert_eq!(p.try_order(&order(2)).await, want, "{cap:?}");
            assert_eq!(p.try_order(&change(3, Amend)).await, want, "{cap:?}");
            assert_eq!(p.try_order(&change(4, Cancel)).await, Ok(()), "{cap:?}");
            // A failed round after a clean one: the same.
            p.exchange_down(false);
            assert_eq!(p.try_order(&order(1)).await, Ok(()), "{cap:?}");
            p.exchange_down(true);
            p.check_key_fills(&order(1).key_ref).await;
            assert_eq!(p.try_order(&order(1)).await, want, "{cap:?}");
            assert_eq!(p.alarms(), Vec::<String>::new(), "one failure is none");
        }
    }

    /// An older key's fills are read at its pinned server under the same conditions as its orders, else nowhere.
    #[tokio::test]
    async fn an_old_keys_fills_are_read_only_where_it_may_trade() {
        let mut rec = key_record(None, None);
        rec.tenant = Some(Hash32::of(FUND));
        let mut rb = rulebook();
        rb.approvers.identities = vec![rec.owner.clone()];
        let listed = Some("api.bybit.example");
        for (entry, approver, reads) in [
            (listed, true, 1),
            (Some("api.eu.bybit.example"), true, 0),
            (None, true, 0),
            (listed, false, 0),
        ] {
            let log: Log = Arc::default();
            let exchange = Arc::new(Filled {
                ex: Ex(log.clone(), false),
                fills: Mutex::default(),
                down: Default::default(),
                reads: Mutex::default(),
                symbols: Mutex::default(),
            });
            let p = BoxOrderPorts::new(
                Arc::new(Aws(None)),
                exchange.clone(),
                Arc::new(OldKeyed(rec.clone())),
                Arc::new(BooksWith(if approver { rb.clone() } else { rulebook() })),
                Arc::new(Lists(entry)),
                Arc::new(Index(vec![])),
                Arc::new(Recs::new(&log)),
                Arc::new(AccountIndexes::new()),
            );
            p.check_key_fills(&order(1).key_ref).await;
            let got = exchange.reads.lock().unwrap().len();
            assert_eq!(got, reads, "entry {entry:?}, approver {approver}");
        }
    }

    /// A key's fills are read only at a server the exchange's integration in force lists; an unreadable log is no answer.
    #[tokio::test]
    async fn fills_are_read_only_at_an_approved_server() {
        let list = |h: &str| {
            let e = Entry::load(&integration("bybit", h), |_| Ok(())).unwrap();
            Ok(Approval::Entry {
                in_force: Some(e.clone()),
                newest: e,
            })
        };
        for (why, says, reads) in [
            ("listed", list("api.bybit.example"), 1),
            ("not listed", list("api.eu.bybit.example"), 0),
            ("no entry", Ok(Approval::Nothing), 0),
            ("an unreadable log", Err(RefusalReason::S3Unavailable), 0),
        ] {
            let log: Log = Arc::default();
            let exchange = Arc::new(Filled {
                ex: Ex(log.clone(), false),
                fills: Mutex::default(),
                down: Default::default(),
                reads: Mutex::default(),
                symbols: Mutex::default(),
            });
            let p = BoxOrderPorts::new(
                Arc::new(Aws(None)),
                exchange.clone(),
                Arc::new(Accts),
                Arc::new(Books),
                Arc::new(Says(says, Mutex::default())),
                Arc::new(Index(vec![])),
                Arc::new(Recs::new(&log)),
                Arc::new(AccountIndexes::new()),
            );
            p.check_key_fills(&order(1).key_ref).await;
            let got = exchange.reads.lock().unwrap().len();
            assert_eq!(got, reads, "{why}");
        }
    }

    /// Several failed rounds in a row raise one alarm; a round that succeeds starts the count again.
    #[tokio::test]
    async fn fills_that_stay_unreadable_raise_an_alarm() {
        let key = order(1).key_ref;
        let p = box_with(None, vec![], vec![]);
        p.exchange_down(true);
        for _ in 1..FILLS_FAILED_ALARM {
            p.check_key_fills(&key).await;
        }
        p.exchange_down(false);
        p.check_key_fills(&key).await;
        p.exchange_down(true);
        for _ in 1..FILLS_FAILED_ALARM {
            p.check_key_fills(&key).await;
        }
        assert_eq!(p.alarms(), Vec::<String>::new());
        p.check_key_fills(&key).await;
        p.check_key_fills(&key).await;
        assert_eq!(
            p.alarms(),
            [format!(
                "caphub-box ALARM fills cross-check: \"fills not readable, 3 times in a row: key_ref {}\"",
                key.0
            )]
        );
        assert_eq!(p.try_order(&order(1)).await, Ok(()), "never a stop");
    }

    /// Findings closer together than the alarm sink lets through go out together, none lost.
    #[tokio::test]
    async fn findings_wait_for_the_next_alarm_line() {
        let p = box_with(None, vec![], vec![]);
        for x in ["a", "b", "c"] {
            assert!(p.raise(x.into()));
        }
        let first = "caphub-box ALARM fills cross-check: \"a\"".to_string();
        assert_eq!(p.alarms(), std::slice::from_ref(&first));
        lock(&p.fill_alarms).last = None;
        p.send_alarms();
        let rest = "caphub-box ALARM fills cross-check: \"b; c\"".to_string();
        assert_eq!(p.alarms(), [first, rest]);
        for i in 0..FILL_ALARMS_PER_LINE {
            assert!(p.raise(i.to_string()));
        }
        assert!(!p.raise("one too many".into()), "to be raised again later");
    }

    /// The order's size goes to the size limit; its value goes to the daily cap and into the record.
    #[tokio::test]
    async fn the_size_and_the_value_reach_their_own_limits() {
        let log: Log = Arc::default();
        for (max_size, daily, want) in [
            (SIZE, "600", Ok(d("600"))),
            ("59.99", "600", Err(RefusalReason::OrderTooLarge)),
            (SIZE, "599.99", Err(RefusalReason::DailyTurnoverExceeded)),
        ] {
            let mut rb = rulebook();
            rb.defaults.max_order_notional_usd = Some(d(max_size));
            rb.defaults.daily_turnover_usd = Some(d(daily));
            let p = ports_books(&log, BooksWith(rb));
            assert_eq!(p.check(&order(1), 1).await, want, "{max_size} {daily}");
        }
    }

    // ---- several keys of one exchange account

    /// Key records by key; `None`: can't be read now.
    /// Keys whose record takes 2 s to read (a store under load), for the test with many known keys.
    static SLOW_KEYS: std::sync::LazyLock<Mutex<BTreeSet<KeyRef>>> =
        std::sync::LazyLock::new(Mutex::default);
    #[derive(Clone, Default)]
    struct Records(Arc<Mutex<HashMap<KeyRef, Option<pb_formats::keys::KeyRecord>>>>);
    impl super::super::intake::KeyRecords for Records {
        async fn newest(
            &self,
            k: &KeyRef,
        ) -> Result<Option<pb_formats::keys::KeyRecord>, super::super::intake::StoreError> {
            if SLOW_KEYS.lock().unwrap().contains(k) {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            match self.0.lock().unwrap().get(k) {
                None => Ok(None),
                Some(Some(r)) => Ok(Some(r.clone())),
                Some(None) => Err(super::super::intake::StoreError::Unavailable("away".into())),
            }
        }
    }

    /// Any key may trade here; the fund's other keys are found by the production code.
    struct FundKeys {
        records: Records,
        owners: Owners,
        real: IntakeAccounts<UnusedKms, Files, StoredRecorder, Records, Owners>,
    }
    impl Accounts for FundKeys {
        async fn account_for(&self, o: &OrderRequest) -> Result<KeyAccount, RefusalReason> {
            Accts.account_for(o).await
        }
        async fn key_account(
            &self,
            k: &KeyRef,
        ) -> Result<Option<(TenantId, KeyAccount)>, RefusalReason> {
            Accts.key_account(k).await
        }
        async fn belongs(&self, _: &TenantId, _: &KeyRef) -> Belongs {
            Belongs::ToFund
        }
        async fn other_keys(
            &self,
            tenant: &TenantId,
            key_ref: &KeyRef,
            exchange: Exchange,
            owners: Vec<IdentityId>,
            known: Vec<KeyRef>,
            found: tokio::sync::mpsc::UnboundedSender<KeyRef>,
        ) {
            self.real
                .other_keys(tenant, key_ref, exchange, owners, known, found)
                .await
        }
    }

    type KeysPorts = BoxOrderPorts<Filled, FundKeys, BooksWith, Open, Rows, Recs, Aws>;

    fn old_key() -> KeyRef {
        Hash32::of(b"the replaced key")
    }

    fn under(key: &KeyRef, o: OrderRequest) -> OrderRequest {
        OrderRequest {
            key_ref: key.clone(),
            ..o
        }
    }

    /// Two keys on one exchange account: that of [`order`] and [`old_key`], the latter's record as `change` leaves
    /// it (connected for the fund at the order's exchange, since removed, listed by the ledger for its owner). Both
    /// see `fills`.
    fn two_keys(
        cap: Option<&str>,
        rows: Vec<pb_formats::api::OrderRecord>,
        fills: Vec<String>,
        change: impl Fn(&mut pb_formats::keys::KeyRecord),
    ) -> Arc<KeysPorts> {
        let mut rec = key_record(Some(FUND), Some("api.bybit.example"));
        rec.key_ref = old_key();
        rec.status = pb_formats::keys::KeyStatus::Removed;
        assert_eq!(rec.exchange, order(1).exchange);
        change(&mut rec);
        let records = Records::default();
        records.0.lock().unwrap().insert(old_key(), Some(rec));
        let owners = Owners::default();
        let list = vec![order(1).key_ref, old_key()];
        owners.0.lock().unwrap().insert(Hash32::of(b"owner"), list);
        let mut rb = rulebook();
        rb.defaults.daily_turnover_usd = cap.map(d);
        let log: Log = Arc::default();
        Arc::new(BoxOrderPorts::new(
            Arc::new(Aws(None)),
            Arc::new(Filled {
                ex: Ex(log.clone(), false),
                fills: Mutex::new(HashMap::from([
                    (order(1).key_ref, fills.clone()),
                    (old_key(), fills),
                ])),
                down: Default::default(),
                reads: Mutex::default(),
                symbols: Mutex::default(),
            }),
            Arc::new(FundKeys {
                real: accounts_over(&Files(vec![]), records.clone(), owners.clone()),
                records,
                owners,
            }),
            Arc::new(BooksWith(rb)),
            Arc::new(Open(None)),
            Arc::new(Rows(
                Mutex::new(rows),
                Arc::default(),
                Mutex::default(),
                Mutex::default(),
            )),
            Arc::new(Recs::new(&log)),
            Arc::new(AccountIndexes::new()),
        ))
    }

    /// A replaced key trades at once: the account's earlier fills have their approvals under the key it replaces, which
    /// the owner has removed.
    #[tokio::test]
    async fn a_replaced_key_trades() {
        for cap in CAPS {
            let before = under(&old_key(), order(7));
            let rows = vec![approved_row(&before).await];
            let p = two_keys(cap, rows, vec![cid(&before.request_id)], |_| {});
            assert_eq!(p.try_order(&order(1)).await, Ok(()), "{cap:?}");
            p.check_key_fills(&order(1).key_ref).await;
            assert_eq!(p.try_order(&order(2)).await, Ok(()), "{cap:?}");
            assert_eq!(p.alarms(), Vec::<String>::new(), "{cap:?}");
        }
    }

    /// Two keys on one account trade side by side, and checks of both at the same time finish.
    #[tokio::test]
    async fn two_keys_of_one_account_both_trade() {
        for cap in CAPS {
            let (a, b) = (order(1).key_ref, old_key());
            let p = two_keys(cap, vec![], vec![], |r| {
                r.status = pb_formats::keys::KeyStatus::Active;
            });
            p.accounts.records.0.lock().unwrap().insert(a.clone(), {
                let mut r = key_record(Some(FUND), Some("api.bybit.example"));
                r.key_ref = a.clone();
                Some(r)
            });
            for n in [1, 3, 5] {
                for o in [order(n), under(&b, order(n + 1))] {
                    assert_eq!(p.try_order(&o).await, Ok(()), "{cap:?} {n}");
                    p.record_approved(&o, 1, &d("10")).await.unwrap();
                    let row = approved_row(&o).await;
                    p.source.0.lock().unwrap().push(row);
                    for key in [&a, &b] {
                        let mut f = p.exchange.fills.lock().unwrap();
                        f.entry(key.clone()).or_default().push(cid(&o.request_id));
                    }
                    let both = async { tokio::join!(p.check_key_fills(&a), p.check_key_fills(&b)) };
                    let done = tokio::time::timeout(Duration::from_secs(20), both).await;
                    assert!(done.is_ok(), "the two checks wait for each other");
                }
            }
            assert_eq!(p.try_order(&order(20)).await, Ok(()), "{cap:?}");
            assert_eq!(p.try_order(&under(&b, order(21))).await, Ok(()), "{cap:?}");
            assert_eq!(p.alarms(), Vec::<String>::new(), "{cap:?}");
        }
    }

    /// What can't be read answers for no fill, and the key is free again with the first check that can read it: the
    /// list of the owner's keys, the other key's record, its orders in the ledger.
    #[tokio::test]
    async fn a_key_stopped_for_want_of_a_read_gets_free_by_itself() {
        let (key, before) = (order(1).key_ref, under(&old_key(), order(7)));
        let stopped = Err(RefusalReason::UnrecordedFill);
        for what in ["list", "record", "orders"] {
            let rows = vec![approved_row(&before).await];
            let p = two_keys(None, rows, vec![cid(&before.request_id)], |_| {});
            let list = p.accounts.owners.0.lock().unwrap().clone();
            let record = p.accounts.records.0.lock().unwrap().clone();
            match what {
                "list" => p.accounts.owners.0.lock().unwrap().clear(),
                "record" => drop(p.accounts.records.0.lock().unwrap().insert(old_key(), None)),
                _ => drop(p.source.2.lock().unwrap().insert(old_key())),
            }
            assert_eq!(p.try_order(&order(1)).await, stopped, "{what}");
            p.check_key_fills(&key).await;
            assert_eq!(p.try_order(&order(2)).await, stopped, "{what}");
            assert!(p.fills_due(vec![]).contains(&key), "{what}: every round");
            *p.accounts.owners.0.lock().unwrap() = list;
            *p.accounts.records.0.lock().unwrap() = record;
            p.source.2.lock().unwrap().clear();
            p.check_key_fills(&key).await;
            assert_eq!(p.try_order(&order(3)).await, Ok(()), "{what}");
            assert_eq!(p.alarms(), [fill_alarm(&before.request_id)], "{what}");
        }
    }

    /// Only a key of the same fund at the same exchange answers, and only for what stands under that fund.
    #[tokio::test]
    async fn another_funds_key_or_another_exchanges_answers_for_nothing() {
        let before = under(&old_key(), order(7));
        let theirs = OrderRequest {
            tenant: Hash32::of(b"another fund"),
            ..before.clone()
        };
        type Change = fn(&mut pb_formats::keys::KeyRecord);
        let other_fund: Change = |r| {
            r.host_tenant = Some(Hash32::of(b"another fund"));
            r.tenant = r.host_tenant.clone();
        };
        let cases: [(&str, &OrderRequest, Change); 4] = [
            ("another fund's key", &theirs, other_fund),
            ("the same, rows under this fund", &before, other_fund),
            ("this fund's key, approved for another", &theirs, |_| {}),
            ("another exchange's key", &before, |r| {
                r.exchange = Exchange::Okx
            }),
        ];
        for (why, o, change) in cases {
            let rows = vec![approved_row(o).await];
            let p = two_keys(None, rows, vec![cid(&before.request_id)], change);
            // Named by the ledger's list and by the box's own.
            let known = p.spawn_fill_checks(Duration::from_secs(3600), || vec![old_key()]);
            let stopped = Err(RefusalReason::UnrecordedFill);
            assert_eq!(p.try_order(&order(1)).await, stopped, "{why}");
            p.check_key_fills(&order(1).key_ref).await;
            assert_eq!(p.try_order(&order(2)).await, stopped, "{why}");
            assert_eq!(p.alarms(), [fill_alarm(&before.request_id)], "{why}");
            known.abort();
        }
    }

    /// The fund's other key answers even when the box knows hundreds of keys whose records are slow to read: it is
    /// checked the moment the owner's list names it, not after every known key was looked at (e2e, 2026-12-20: 190
    /// known keys took longer than the whole budget, and the main account stopped).
    #[tokio::test(start_paused = true)]
    async fn the_funds_other_key_answers_among_many_slow_known_keys() {
        let slow: Vec<KeyRef> = (0..300u32)
            .map(|i| Hash32::of(format!("a slow known key {i}").as_bytes()))
            .collect();
        SLOW_KEYS.lock().unwrap().extend(slow.iter().cloned());
        for cap in CAPS {
            let before = under(&old_key(), order(7));
            let rows = vec![approved_row(&before).await];
            let p = two_keys(cap, rows, vec![cid(&before.request_id)], |r| {
                r.status = pb_formats::keys::KeyStatus::Active;
            });
            let all = slow.clone();
            let known = p.spawn_fill_checks(Duration::from_secs(3600), move || all.clone());
            let started = tokio::time::Instant::now();
            assert_eq!(p.try_order(&order(1)).await, Ok(()), "{cap:?}");
            p.check_key_fills(&order(1).key_ref).await;
            assert_eq!(p.try_order(&order(2)).await, Ok(()), "{cap:?}");
            assert_eq!(p.alarms(), Vec::<String>::new(), "{cap:?}");
            assert!(
                started.elapsed() < OTHER_KEYS_TIME,
                "{cap:?}: took {:?}",
                started.elapsed()
            );
            known.abort();
        }
    }

    /// One fill without an approval anywhere stops the key, whatever the other key answers for; so does one whose
    /// approval was taken back. Found while the key trades too.
    #[tokio::test]
    async fn a_fill_nobody_approved_still_stops_a_replaced_key() {
        let before = under(&old_key(), order(7));
        let back = under(&old_key(), order(8));
        let refusal = RefusalReason::KmsUnavailable;
        for (why, ghost, rows) in [
            ("no approval", order(99), vec![]),
            (
                "taken back",
                back.clone(),
                vec![
                    approved_row(&back).await,
                    ledger_row(&back, NOW - 800, Decision::Refused { refusal }).await,
                ],
            ),
        ] {
            let mut all = vec![approved_row(&before).await];
            all.extend(rows);
            let p = two_keys(None, all, vec![cid(&before.request_id)], |_| {});
            assert_eq!(p.try_order(&order(1)).await, Ok(()), "{why}");
            p.fill(cid(&ghost.request_id));
            p.check_key_fills(&order(1).key_ref).await;
            let stopped = Err(RefusalReason::UnrecordedFill);
            assert_eq!(p.try_order(&order(2)).await, stopped, "{why}");
            p.check_key_fills(&order(1).key_ref).await;
            assert_eq!(p.try_order(&order(3)).await, stopped, "{why}");
            assert_eq!(p.alarms(), [fill_alarm(&ghost.request_id)], "{why}");
        }
    }

    /// A replaced key that trades, with the other key known to the box; then an unapproved fill. Answers the box, the
    /// other key's account and the check under way, which gets no answer about the other key from the ledger.
    async fn searching() -> (Arc<KeysPorts>, tokio::task::JoinHandle<()>) {
        let before = under(&old_key(), order(7));
        let rows = vec![approved_row(&before).await];
        let p = two_keys(None, rows, vec![cid(&before.request_id)], |_| {});
        assert_eq!(p.try_order(&order(1)).await, Ok(()));
        // The other key has placed an order in this boot too.
        assert_eq!(p.try_order(&under(&old_key(), order(2))).await, Ok(()));
        p.check_key_fills(&order(1).key_ref).await;
        p.source.3.lock().unwrap().insert(old_key());
        p.fill(cid(&order(99).request_id));
        let check = tokio::spawn({
            let p = p.clone();
            async move { p.check_key_fills(&order(1).key_ref).await }
        });
        (p, check)
    }

    async fn soon<T: PartialEq>(want: &T, ask: impl AsyncFn() -> T) -> T {
        for _ in 0..200 {
            if ask().await == *want {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        ask().await
    }

    /// An unapproved fill stops its key at once, also while somebody holds the other key's account and while the ledger
    /// gives no answer about it.
    #[tokio::test]
    async fn a_new_unapproved_fill_stops_before_anything_is_waited_for() {
        let stopped = Err(RefusalReason::UnrecordedFill);
        let tenant = order(1).tenant;
        let before = under(&old_key(), order(7));
        let rows = vec![approved_row(&before).await];
        let p = two_keys(None, rows, vec![cid(&before.request_id)], |_| {});
        assert_eq!(p.try_order(&order(1)).await, Ok(()));
        p.check_key_fills(&order(1).key_ref).await;
        let held = p.indexes.lock(&account_of(&tenant, &old_key())).await;
        p.source.3.lock().unwrap().insert(old_key());
        p.fill(cid(&order(99).request_id));
        let check = tokio::spawn({
            let p = p.clone();
            async move { p.check_key_fills(&order(1).key_ref).await }
        });
        let got = soon(&stopped, async || p.try_order(&order(3)).await).await;
        assert_eq!(got, stopped);
        assert!(!check.is_finished(), "still searching");
        drop(held);
        p.source.3.lock().unwrap().clear();
        check.await.unwrap();
        assert_eq!(p.try_order(&order(4)).await, stopped);
    }

    /// While one key is stopped and looked into, the fund's other key trades without waiting for that.
    #[tokio::test]
    async fn a_stopped_key_holds_up_no_other_key() {
        let (p, check) = searching().await;
        let stopped = Err(RefusalReason::UnrecordedFill);
        let got = soon(&stopped, async || p.try_order(&order(3)).await).await;
        assert_eq!(got, stopped);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!check.is_finished(), "still searching");
        let other = under(&old_key(), order(4));
        let in_time = tokio::time::timeout(Duration::from_secs(2), p.try_order(&other)).await;
        assert_eq!(in_time, Ok(Ok(())), "the other key waited");
        p.source.3.lock().unwrap().clear();
        check.await.unwrap();
    }

    /// What the other key answered for from memory stays answered while somebody holds its account and the ledger gives no
    /// answer: two keys in use don't stop each other for a moment.
    #[tokio::test]
    async fn an_old_answer_holds_while_the_other_key_is_busy() {
        let (a, b) = (order(1).key_ref, old_key());
        let p = two_keys(None, vec![], vec![], |r| {
            r.status = pb_formats::keys::KeyStatus::Active;
        });
        assert_eq!(p.try_order(&order(1)).await, Ok(()));
        let theirs = under(&b, order(2));
        assert_eq!(p.try_order(&theirs).await, Ok(()));
        p.record_approved(&theirs, 1, &d("10")).await.unwrap();
        let row = approved_row(&theirs).await;
        p.source.0.lock().unwrap().push(row);
        p.fill(cid(&theirs.request_id));
        // Twice: found, then answered from memory.
        p.check_key_fills(&a).await;
        p.check_key_fills(&a).await;
        let held = p.indexes.lock(&account_of(&order(1).tenant, &b)).await;
        p.source.3.lock().unwrap().insert(b.clone());
        let check = tokio::spawn({
            let p = p.clone();
            async move { p.check_key_fills(&order(1).key_ref).await }
        });
        for n in 3..40 {
            assert_eq!(p.try_order(&order(n)).await, Ok(()), "{n}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!check.is_finished(), "still searching");
        drop(held);
        p.source.3.lock().unwrap().clear();
        check.await.unwrap();
        assert_eq!(p.try_order(&order(50)).await, Ok(()));
        assert_eq!(p.alarms(), Vec::<String>::new());
    }

    /// The search ends by itself when the ledger never answers, and the key stays stopped.
    #[tokio::test(start_paused = true)]
    async fn a_search_without_an_answer_ends() {
        let (p, check) = searching().await;
        // However many keys there are, once for all of them.
        for n in 0..5 {
            let k = Hash32::of(&[n]);
            lock(&p.fills)
                .get_mut(&(order(1).tenant, order(1).key_ref))
                .unwrap()
                .others
                .insert(k);
        }
        let in_time = tokio::time::timeout(OTHER_KEYS_TIME * 2, check).await;
        assert!(in_time.is_ok(), "the search never ended");
        let stopped = Err(RefusalReason::UnrecordedFill);
        assert_eq!(p.try_order(&order(3)).await, stopped);
    }

    /// A ledger that can't be read doesn't stop a key whose fills it has answered for before; one that can be read and
    /// no longer has the approval does.
    #[tokio::test]
    async fn an_answer_is_taken_back_only_by_the_ledger() {
        let before = under(&old_key(), order(7));
        let rows = vec![approved_row(&before).await];
        let p = two_keys(None, rows, vec![cid(&before.request_id)], |_| {});
        assert_eq!(p.try_order(&order(1)).await, Ok(()));
        p.source.2.lock().unwrap().insert(old_key());
        p.check_key_fills(&order(1).key_ref).await;
        assert_eq!(p.try_order(&order(2)).await, Ok(()), "not readable");
        p.source.2.lock().unwrap().clear();
        p.source.0.lock().unwrap().clear();
        p.check_key_fills(&order(1).key_ref).await;
        let stopped = Err(RefusalReason::UnrecordedFill);
        assert_eq!(p.try_order(&order(3)).await, stopped, "no longer there");
    }

    /// An index read anew while a check runs is checked itself: the check under way doesn't speak for it.
    #[tokio::test]
    async fn a_check_does_not_speak_for_an_index_read_meanwhile() {
        let (p, check) = searching().await;
        let o = order(1);
        let a = account_of(&o.tenant, &o.key_ref);
        let stopped = Err(RefusalReason::UnrecordedFill);
        let got = soon(&stopped, async || p.try_order(&order(3)).await).await;
        assert_eq!(got, stopped);
        {
            let mut ix = p.indexes.lock(&a).await;
            *ix = AccountIndex::new(a.clone());
            p.ensure_rebuilt(&mut ix).await.unwrap();
        }
        p.source.3.lock().unwrap().clear();
        check.await.unwrap();
        let read = lock(&p.fills)[&(a.tenant, a.key_ref)].read;
        assert_eq!(read, FillsRead::Due);
    }

    /// Every fill is looked at, however many the other key answers for.
    #[tokio::test]
    async fn many_approved_fills_hide_none() {
        let before: Vec<_> = (100..100 + MAX_OPEN_FILLS as u16 + 50)
            .map(|n| under(&old_key(), order(n)))
            .collect();
        let mut rows = vec![];
        for o in &before {
            rows.push(approved_row(o).await);
        }
        let fills: Vec<_> = before.iter().map(|o| cid(&o.request_id)).collect();
        let p = two_keys(None, rows.clone(), fills.clone(), |_| {});
        assert_eq!(p.try_order(&order(1)).await, Ok(()));
        // The last one by its id has no approval.
        let last = before.iter().map(|o| &o.request_id).max().unwrap();
        let at = before.iter().position(|o| o.request_id == *last).unwrap();
        rows.remove(at);
        let p = two_keys(None, rows, fills, |_| {});
        let stopped = Err(RefusalReason::UnrecordedFill);
        assert_eq!(p.try_order(&order(1)).await, stopped);
        assert_eq!(p.alarms(), [fill_alarm(last)]);
    }

    // ---- nothing is kept for names anybody can invent

    /// The fund and key of [`order`], and no other.
    struct OnlyOne;
    impl Accounts for OnlyOne {
        async fn account_for(&self, o: &OrderRequest) -> Result<KeyAccount, RefusalReason> {
            Accts.account_for(o).await
        }
        async fn key_account(
            &self,
            k: &KeyRef,
        ) -> Result<Option<(TenantId, KeyAccount)>, RefusalReason> {
            Accts.key_account(k).await
        }
        async fn belongs(&self, tenant: &TenantId, key_ref: &KeyRef) -> Belongs {
            let mut key = key_record(Some(FUND), None);
            key.tenant = Some(Hash32::of(FUND));
            if *key_ref == order(1).key_ref {
                belongs_to(&key, tenant)
            } else {
                Belongs::No
            }
        }
    }

    type OnePorts = BoxOrderPorts<Ex, OnlyOne, BooksWith, Open, Index, Recs, Aws>;

    fn one_fund(max_kept: usize) -> (Arc<OnePorts>, Arc<Orders<OnePorts>>) {
        let log: Log = Arc::default();
        let mut rb = rulebook();
        rb.defaults.daily_turnover_usd = None;
        let mut ports = BoxOrderPorts::new(
            Arc::new(Aws(None)),
            Arc::new(Ex(log.clone(), false)),
            Arc::new(OnlyOne),
            Arc::new(BooksWith(rb)),
            Arc::new(Open(None)),
            Arc::new(Index(vec![])),
            Arc::new(Recs::new(&log)),
            Arc::new(AccountIndexes::new()),
        );
        ports.max_kept = max_kept;
        let ports = Arc::new(ports);
        let clock = crate::trusted_time::TrustedClock::new();
        clock.observe_ms(NOW);
        let orders = Orders::new(ports.clone(), OrderConfig::default(), clock).unwrap();
        (ports, Arc::new(orders))
    }

    /// 100,000 invented funds and keys, every name of the right form: all are answered, the real fund's orders go
    /// through in between, and afterwards only the real fund has entries anywhere.
    #[tokio::test]
    async fn a_flood_of_invented_names_leaves_nothing_behind() {
        use pb_formats::api::ApiErrorCode::Malformed;
        let (p, o) = one_fund(MAX_KEPT_REQUESTS);
        for n in 0..100_000u32 {
            let name = Hash32::of(&n.to_be_bytes());
            let mut invented = order(1);
            match n % 3 {
                0 => invented.tenant = name,
                1 => invented.key_ref = name,
                _ => (invented.tenant, invented.key_ref) = (name.clone(), name),
            }
            let e = o.handle(caller(), invented).await.unwrap_err();
            assert_eq!(e.code, Malformed);
            if n % 10_000 == 0 {
                let real = order(1 + (n / 10_000) as u16);
                let r = o.handle(caller(), real).await.unwrap();
                assert!(matches!(r.outcome, OrderOutcome::Sent { .. }), "{r:?}");
            }
        }
        // An order's task gives its place back just after its answer.
        while o.in_flight() > 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!((o.uncertain(), o.tenant_locks()), (0, 0));
        assert_eq!(p.indexes.len(), 1);
        assert_eq!(lock(&p.fills).len(), 1);
        assert_eq!(lock(&p.hashes).funds.len(), 1);
        assert_eq!(lock(&p.hashes).requests.len(), 10);
        assert_eq!(lock(&p.written).len(), 10);
        assert_eq!(lock(&p.pending).len(), 0);
        assert_eq!(lock(&p.asked).len(), 0);
        assert_eq!(lock(&p.rounds).len(), 0);
    }

    /// Past the ceiling a new request is turned away before anything is checked or written. A known one is still
    /// answered: nothing is forgotten to make room.
    #[tokio::test]
    async fn past_the_memory_ceiling_new_requests_wait_and_known_ones_are_answered() {
        use pb_formats::api::ApiErrorCode::LedgerUnavailable;
        let (p, o) = one_fund(8);
        let mut answers = vec![];
        for n in 0..7 {
            answers.push(o.handle(caller(), order(n)).await.unwrap());
        }
        let e = o.handle(caller(), order(7)).await.unwrap_err();
        assert_eq!(e.code, LedgerUnavailable);
        assert_eq!(lock(&p.hashes).requests.len(), 7);
        for (n, first) in answers.iter().enumerate() {
            let again = o.handle(caller(), order(n as u16)).await.unwrap();
            assert_eq!(&again, first);
        }
    }

    /// The last of the room is not for the fund that already has the most. What leaves the window makes room again.
    #[test]
    fn one_fund_cannot_take_all_the_room() {
        let key = |fund: &[u8], at: i64, n: u16| OrderKey {
            tenant: Hash32::of(fund),
            key_ref: Hash32::of(b"key"),
            request_id: uuid7(at, n),
        };
        let found = || {
            (
                Decision::Sent {
                    exchange_order_id: "x".into(),
                },
                Hash32::of(b"r"),
            )
        };
        let mut kept = Kept::default();
        for n in 0..13 {
            kept.add(key(b"large", NOW, n), found());
            kept.add(key(b"large", NOW, n), found());
        }
        kept.add(key(b"small", NOW - 1, 0), found());
        let (large, small) = (Hash32::of(b"large"), Hash32::of(b"small"));
        let room = |k: &Kept, fund| k.has_room(fund, k.requests.len(), 16);
        assert_eq!(kept.requests.len(), 14);
        assert_eq!((room(&kept, &large), room(&kept, &small)), (false, true));
        kept.add(key(b"small", NOW, 1), found());
        kept.add(key(b"small", NOW, 2), found());
        assert_eq!(
            (room(&kept, &large), room(&kept, &small)),
            (false, false),
            "full"
        );
        kept.retain(|k| k.tenant == small);
        assert_eq!(kept.funds, HashMap::from([(small.clone(), 3)]));
        assert!(room(&kept, &large));
    }

    /// A key that was detached or removed is still known as the fund's, so its open orders are found after a restart.
    #[test]
    fn whose_key_it_is_comes_from_the_record() {
        let (fund, other) = (Hash32::of(FUND), Hash32::of(b"other"));
        let key = |tenant: Option<&Hash32>, host: Option<&[u8]>| {
            let mut k = key_record(host, None);
            k.tenant = tenant.cloned();
            k
        };
        for (why, k, want) in [
            ("attached", key(Some(&fund), Some(FUND)), Belongs::ToFund),
            ("detached", key(None, Some(FUND)), Belongs::ToFund),
            (
                "an older key, attached",
                key(Some(&fund), None),
                Belongs::ToFund,
            ),
            ("an older key, detached", key(None, None), Belongs::Unclear),
            (
                "another fund's",
                key(Some(&other), Some(b"other")),
                Belongs::No,
            ),
        ] {
            assert_eq!(belongs_to(&k, &fund), want, "{why}");
        }
    }
}
