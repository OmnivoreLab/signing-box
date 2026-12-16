//! The per-account order index (FORMATS §40.1–40.4, §13.12, §14.7, §52.9, §61.4, §64.6,
//! §67.10–67.12).
//!
//! Before an account's first order in a boot, box-main reads every page of the box's own
//! `order_decision` records from [`query_since`] (00:00 UTC yesterday − 5 minutes, by record time
//! or ledger arrival time, §67.11), each page verified through the [`PageVerifier`] port, and the
//! exchange's own fills for the account. From them box-limits rebuilds the `request_id` index.
//! Fail closed: a missing or failed page, a record that is not this account's, or a box-tagged
//! exchange fill without a counted record → `TurnoverNotYetCounted`.
//!
//! Each decision is kept with its signer's PCR0, and whether that box version is switched off is
//! asked at each use ([`Switches`], §67.12): an off switch that lands after the rebuild applies at
//! once. A switched-off version's records may only restrict (§61.4): its approvals count today
//! whatever dates they claim, its refusals never subtract and never replace an answer.

use crate::exact;
use crate::request_id::{
    day_start, request_id_of_client_order_id, uuid_v7_millis, DAY_MS, FUTURE_SLACK_MS,
};
use pb_formats::api::BoxOrdersResponse;
use pb_formats::order::RefusalReason;
use pb_formats::record::{BoxRecord, Decision, RecordBody};
use pb_formats::{Hash32, KeyRef, TenantId, UnixMillis};
use rust_decimal::Decimal as D;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Deref;

const NOT_COUNTED: RefusalReason = RefusalReason::TurnoverNotYetCounted;

/// Where the restart query starts (§40.3, §64.6): 00:00 UTC yesterday, less the 5 minutes a
/// request_id may run ahead of its record, so a retry never misses its original.
pub fn query_since(now: UnixMillis) -> UnixMillis {
    day_start(now) - DAY_MS - FUTURE_SLACK_MS
}

/// Whether a box version is switched off NOW (§67.12). box-main answers from the current release
/// log (box-freshness) at every use; never a value frozen at rebuild time.
pub trait Switches {
    fn switched_off(&self, pcr0: &str) -> bool;
    /// Whether that version was switched off at time `at` (its off periods from the release-log
    /// switch history, pb-releaselog `box_version_periods`; periods are half-open `[from, to)`, an
    /// off period being the gap between two on periods). §71.7: a record its signer wrote while
    /// switched off stays restrict-only even after an on_switch: that version may have been
    /// compromised then. Required:an implementation that forgot it would fail open.
    fn off_at(&self, pcr0: &str, at: UnixMillis) -> bool;
    /// Whether that version was switched off at ANY moment of `[from, to)` (same history as
    /// [`Self::off_at`]). §71.7 (v0.29): the record time is the signer's own claim, so a record is
    /// also restrict-only when its signer was off at any moment of its ledger arrival day, which a
    /// version cannot back-date. Required, like `off_at`. Any part of `[from, to)` the switch
    /// history does not cover yet (after the snapshot, or in the future) counts as switched off
    /// (box-records review): an unknown interval never un-restricts a record.
    fn off_during(&self, pcr0: &str, from: UnixMillis, to: UnixMillis) -> bool;
    /// Up to when the switch history is known: the release log's coverage at the snapshot (no later than trusted
    /// now). §71.7 asks about moments of the arrival day that have happened; the rest of today is asked again, with
    /// a fresh snapshot, at the next use. Required: an implementation that answered "the future" would make every
    /// record that arrived today restrict-only (QA, 3b-2b).
    fn covered_until(&self) -> UnixMillis;
}

/// Switch state from a closure with NO switch history: `off_at` is always false, so §71.7 never
/// applies. Only for callers that truly have no history (tests, the spec harness); box-main
/// implements [`Switches`] over the release log, `off_at` included. Spelled out on purpose so that
/// skipping the history is a visible choice, never a default.
pub struct NoHistory<F>(pub F);

impl<F: Fn(&str) -> bool> Switches for NoHistory<F> {
    fn switched_off(&self, pcr0: &str) -> bool {
        (self.0)(pcr0)
    }
    fn off_at(&self, _pcr0: &str, _at: UnixMillis) -> bool {
        false
    }
    fn off_during(&self, _pcr0: &str, _from: UnixMillis, _to: UnixMillis) -> bool {
        false
    }
    fn covered_until(&self) -> UnixMillis {
        UnixMillis::MAX
    }
}

/// Verifies ledger pages (§56.2). box-main wires box-records' `verify_page` into it.
/// box-limits itself does no cryptography and no I/O.
pub trait PageVerifier {
    type Verified: Deref<Target = BoxRecord>;
    /// One freshness snapshot held across all of an account's pages (§61.9).
    type Snapshot;
    /// Take the snapshot before the first page; a log that is not fresh fails.
    fn snapshot(&mut self) -> Result<Self::Snapshot, String>;
    /// Every record of the page, verified under `snapshot`, in order; any failure fails the page.
    fn verify(
        &mut self,
        snapshot: &Self::Snapshot,
        page: &BoxOrdersResponse,
    ) -> Result<Vec<Self::Verified>, String>;
    /// After the last page: the snapshot is still the current one. If not, the load fails and
    /// box-main restarts it from the first page.
    fn unchanged(&self, snapshot: &Self::Snapshot) -> bool;
    /// PCR0 of the box version whose verified record key signed this record (box-records'
    /// `VerifiedRecord::signer_pcr0`): what switched-off status is asked about at each use.
    fn signer_pcr0(&self, record: &Self::Verified) -> String;
}

/// One account: a tenant's attached key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub tenant: TenantId,
    pub key_ref: KeyRef,
}

/// An order the exchange reports as filled (or placed) for the account, by client order id.
/// box-main passes the exchange's fills since the index window (§57.7 `fills_since`), not its
/// whole order history: an order the exchange rejected was never placed.
#[derive(Clone, Debug)]
pub struct ExchangeOrder {
    pub client_order_id: String,
}

/// One `request_id` in the index: the decision a repeat is answered with, the order hash a
/// repeat must match (otherwise 409 `RequestIdConflict`, §40.1), the rule-book version and the
/// instrument (for `order_status` on approved-but-unresolved entries, §52.6).
#[derive(Clone, Debug, PartialEq)]
pub struct IndexEntry {
    pub decision: Decision,
    pub order_hash: Hash32,
    pub rulebook_version: u64,
    pub symbol: String,
}

/// What a request_id lookup finds.
#[derive(Debug, PartialEq)]
pub enum Lookup {
    New,
    /// The same order again: answer with its entry (§23.5).
    Repeat(IndexEntry),
    /// The same request_id with another order: 409 `RequestIdConflict` (§40.1).
    Conflict,
}

/// One recorded decision, oldest first within its request.
#[derive(Clone, Debug, PartialEq)]
struct Dec {
    decision: Decision,
    /// Approved notional, if an approval.
    notional: Option<D>,
    /// PCR0 of the box version that signed it.
    pcr0: String,
    /// Its record time (the box's trusted time when it decided).
    decided_at: UnixMillis,
    /// The UTC days (midnight, ms) the ledger says the record arrived (§71.7, v0.29); empty for
    /// this boot's own decisions and for the spec harness. The ledger's unsigned claim: it can only
    /// make a record restrict-only, and that never lowers the count (`counted` is monotone). For the
    /// answer: an APPROVAL turning restrict-only never changes it (§61.4); a refusal or `sent`
    /// turning restrict-only no longer replaces it (§71.7), so the answer falls back to the newest
    /// active decision. Every day seen counts; a day that is not a UTC midnight in `0..=today`
    /// fails the rebuild (a future day is no honest ledger's, and would let a ledger lift an active
    /// refusal).
    arrived: Vec<UnixMillis>,
}

#[derive(Clone, Debug, PartialEq)]
struct Request {
    order_hash: Hash32,
    rulebook_version: u64,
    symbol: String,
    /// The request_id's own time (UUIDv7, §40.2).
    at: UnixMillis,
    /// The UTC day this request was loaded or decided in this boot: a switched-off approval
    /// returned by the ledger stays counted through it whatever dates it claims (§61.4).
    loaded_day: UnixMillis,
    decisions: Vec<Dec>,
}

impl Request {
    fn approved(&self) -> bool {
        self.decisions.iter().any(|d| d.notional.is_some())
    }

    /// USD it counts toward turnover in the UTC day starting `day` (None: any day), given who is
    /// switched off now (§14.7, §61.4, §67.12). Active approvals count on their own decision day,
    /// unless an active refusal came last and no `sent` exists (from any signer); restrict-only
    /// approvals count on every day while the request is in the index, and refusals by a
    /// restrict-only signer never subtract.
    fn counted(&self, day: Option<UnixMillis>, off: &dyn Switches) -> D {
        self.counted_as(day, off, |d| d.notional)
    }

    /// An approval stands, whatever it is worth (a cancel is worth 0).
    fn stands(&self, off: &dyn Switches) -> bool {
        self.counted_as(None, off, |d| d.notional.map(|_| D::ONE)) > D::ZERO
    }

    fn counted_as(
        &self,
        day: Option<UnixMillis>,
        off: &dyn Switches,
        worth: impl Fn(&Dec) -> Option<D>,
    ) -> D {
        let mut active_max: Option<D> = None;
        let mut off_max: Option<D> = None;
        let mut refused = false;
        // A `sent` from any signer proves the order was placed: an active refusal no longer
        // un-counts the request's approvals (QA of §71.7, finding 1: never undercount an
        // open order, even on a dishonest all-active ledger).
        let placed = self
            .decisions
            .iter()
            .any(|d| matches!(d.decision, Decision::Sent { .. }));
        for d in &self.decisions {
            if restrict_only(off, d) {
                // §67.10: counted on `day` while EITHER date (or the day the ledger returned it) is
                // in that day's window; on any day for the fills cross-check.
                let ws = day.map(|s| s - DAY_MS);
                let in_window =
                    ws.is_none_or(|w| d.decided_at >= w || self.at >= w || self.loaded_day >= w);
                if let (Some(n), true) = (worth(d), in_window) {
                    off_max = Some(off_max.map_or(n, |m| m.max(n)));
                }
                // Monotone (QA of e2502ad, finding 2): a record becoming restrict-only must never
                // lower the count. An approval after an active refusal re-approves the request
                // whoever signed it, so that refusal no longer un-counts the active approvals.
                if d.notional.is_some() {
                    refused = false;
                }
                continue;
            }
            if let Some(n) = worth(d) {
                if day.is_none_or(|s| day_start(d.decided_at) == s) {
                    active_max = Some(active_max.map_or(n, |m| m.max(n)));
                }
            }
            refused = matches!(d.decision, Decision::Refused { .. });
        }
        let active = if refused && !placed { None } else { active_max };
        active.max(off_max).unwrap_or(D::ZERO)
    }

    /// The answer a repeat gets: the newest active decision. With only switched-off decisions
    /// (whose order that version controls by back-dating), the most restrictive answer: `sent`,
    /// else `approved`, else the first (§61.4), so a placed order is never
    /// answered `refused` and resubmitted.
    fn entry(&self, off: &dyn Switches) -> IndexEntry {
        let off_pick = || {
            let pick =
                |want: fn(&Decision) -> bool| self.decisions.iter().find(|d| want(&d.decision));
            pick(|d| matches!(d, Decision::Sent { .. }))
                .or_else(|| pick(|d| matches!(d, Decision::Approved { .. })))
                .or(self.decisions.first())
        };
        let newest_active = self.decisions.iter().rev().find(|d| !restrict_only(off, d));
        // A placed order is never answered `refused`: a `sent` from any signer wins over an active
        // refusal (QA of §71.7, finding 1).
        let sent = self
            .decisions
            .iter()
            .find(|d| matches!(d.decision, Decision::Sent { .. }));
        // §61.4: a restrict-only approval never changes the answer. An `approved` answer to a repeat
        // can lead box-main to resolve and place the order, so it may only move an answer toward
        // `refused` (unlike `counted`, where counting more is the restrictive direction).
        let d = match newest_active {
            Some(a) if matches!(a.decision, Decision::Refused { .. }) && sent.is_some() => sent,
            Some(a) => Some(a),
            None => off_pick(),
        }
        .expect("a request has a decision");
        IndexEntry {
            decision: d.decision.clone(),
            order_hash: self.order_hash.clone(),
            rulebook_version: self.rulebook_version,
            symbol: self.symbol.clone(),
        }
    }
}

/// §61.4, §71.7: a decision only restricts when its signer is switched off now, was switched off
/// when it wrote it, or was switched off at any moment of the day the ledger received it that has
/// happened (up to [`Switches::covered_until`]). History that does not reach the arrival day at all
/// is unknown, so the decision restricts.
fn restrict_only(off: &dyn Switches, d: &Dec) -> bool {
    let covered = off.covered_until();
    off.switched_off(&d.pcr0)
        || off.off_at(&d.pcr0, d.decided_at)
        || d.arrived.iter().any(|&a| {
            let to = a.saturating_add(DAY_MS).min(covered);
            to <= a || off.off_during(&d.pcr0, a, to)
        })
}

/// One account's index after [`rebuild`]; kept current with [`AccountIndex::apply`].
///
/// box-main holds a per-account lock from [`crate::check`] through the `approved` ledger write to
/// [`AccountIndex::apply`]: two orders interleaving there would both pass the cap.
#[derive(Clone, Debug, PartialEq)]
pub struct AccountIndex {
    account: Account,
    requests: BTreeMap<String, Request>,
    /// Built from every page of the ledger this boot (§40.4); only then may it back a check.
    rebuilt: bool,
}

/// Rebuild from raw ledger pages, verifying each through `verifier` under one snapshot (§52.9,
/// §61.9). `off` is the switch state now, for the fills cross-check.
pub fn rebuild<P: PageVerifier>(
    verifier: &mut P,
    account: &Account,
    pages: &[Result<BoxOrdersResponse, String>],
    exchange_orders: &[ExchangeOrder],
    off: &dyn Switches,
    now: UnixMillis,
) -> Result<AccountIndex, RefusalReason> {
    let snapshot = verifier.snapshot().map_err(|_| NOT_COUNTED)?;
    let mut verified = Vec::with_capacity(pages.len());
    let mut arrivals = Vec::with_capacity(pages.len());
    for p in pages {
        let p = p.as_ref().map_err(|_| NOT_COUNTED)?;
        let records = verifier.verify(&snapshot, p).map_err(|_| NOT_COUNTED)?;
        // §71.7: each verified record keeps the ledger arrival day of its own row. The port returns
        // the page's records in order; anything else fails closed.
        if records.len() != p.records.len()
            || records
                .iter()
                .zip(&p.records)
                .any(|(v, row)| **v != row.record)
        {
            return Err(NOT_COUNTED);
        }
        // The arrival day is a UTC midnight no later than today (pb-ledger keeps arrival to the day,
        // §68.2; nothing arrives in the future). Anything else is not an honest ledger's: fail closed
        // (QA of e2502ad and f427d38: never compute on it; a future day would let a ledger make an
        // active refusal restrict-only).
        if p.records.iter().any(|o| {
            o.arrived_day_ms < 0
                || o.arrived_day_ms.rem_euclid(DAY_MS) != 0
                || o.arrived_day_ms > day_start(now)
        }) {
            return Err(NOT_COUNTED);
        }
        arrivals.push(
            p.records
                .iter()
                .map(|o| o.arrived_day_ms)
                .collect::<Vec<_>>(),
        );
        verified.push(Ok(VerifiedPage {
            records,
            next_cursor: p.next_cursor.clone(),
        }));
    }
    // §61.9: the switch state changed mid-read; box-main restarts the load.
    if !verifier.unchanged(&snapshot) {
        return Err(NOT_COUNTED);
    }
    rebuild_pages(
        &verified,
        &arrivals,
        &|r| verifier.signer_pcr0(r),
        account,
        exchange_orders,
        off,
        now,
    )
}

/// A page already verified by the port.
#[derive(Clone, Debug)]
pub struct VerifiedPage<R> {
    pub records: Vec<R>,
    /// `None` marks the last page (§40.4).
    pub next_cursor: Option<String>,
}

/// Rebuild from pages the port already verified. Spec harness only (feature `harness`): box-main
/// must use [`rebuild`], which also holds one freshness snapshot across the pages.
#[cfg(any(test, feature = "harness"))]
pub fn rebuild_verified<R: Deref<Target = BoxRecord>>(
    pages: &[Result<VerifiedPage<R>, String>],
    account: &Account,
    exchange_orders: &[ExchangeOrder],
    off: &dyn Switches,
    now: UnixMillis,
) -> Result<AccountIndex, RefusalReason> {
    rebuild_pages(
        pages,
        &[],
        &|r: &R| r.box_pcr0.clone(),
        account,
        exchange_orders,
        off,
        now,
    )
}

/// `arrivals[i][j]`: the ledger arrival day of page i's record j (§71.7); empty when not known (the
/// spec harness).
fn rebuild_pages<R: Deref<Target = BoxRecord>>(
    pages: &[Result<VerifiedPage<R>, String>],
    arrivals: &[Vec<UnixMillis>],
    pcr0_of: &dyn Fn(&R) -> String,
    account: &Account,
    exchange_orders: &[ExchangeOrder],
    off: &dyn Switches,
    now: UnixMillis,
) -> Result<AccountIndex, RefusalReason> {
    if pages.is_empty() {
        return Err(NOT_COUNTED);
    }
    let mut seen: Vec<(&BoxRecord, String, Option<UnixMillis>)> = Vec::new();
    for (i, p) in pages.iter().enumerate() {
        let p = p.as_ref().map_err(|_| NOT_COUNTED)?;
        if p.next_cursor.is_none() != (i + 1 == pages.len()) {
            // Truncated (a cursor with nothing after it) or pages past the last one.
            return Err(NOT_COUNTED);
        }
        let arrived = |j: usize| arrivals.get(i).and_then(|a| a.get(j)).copied();
        seen.extend(
            p.records
                .iter()
                .enumerate()
                .map(|(j, r)| (&**r, pcr0_of(r), arrived(j))),
        );
    }
    let index = AccountIndex::from_records(account, seen, now)?;
    if !index.unrecorded_fills(exchange_orders, off, now).is_empty() {
        return Err(NOT_COUNTED);
    }
    Ok(index)
}

/// Today's turnover (UTC day of `now`) from one account's verified records. Spec harness only
/// (feature `harness`): it checks neither page completeness nor the snapshot.
#[cfg(any(test, feature = "harness"))]
pub fn turnover_today<R: Deref<Target = BoxRecord>>(
    records: &[R],
    off: &dyn Switches,
    account: &Account,
    now: UnixMillis,
) -> Result<D, RefusalReason> {
    AccountIndex::from_records(
        account,
        records
            .iter()
            .map(|r| (&**r, r.box_pcr0.clone(), None))
            .collect(),
        now,
    )?
    .turnover_today(now, off)
}

fn notional_of(d: &Decision) -> Result<Option<D>, RefusalReason> {
    match d {
        Decision::Approved { notional_usd } => {
            let n = exact::parse("notional_usd", notional_usd).map_err(|_| NOT_COUNTED)?;
            // 0 is a cancel.
            if n < D::ZERO {
                return Err(NOT_COUNTED);
            }
            Ok(Some(n))
        }
        _ => Ok(None),
    }
}

impl AccountIndex {
    /// An empty index that has NOT been rebuilt: [`crate::check`] refuses it with
    /// `TurnoverNotYetCounted` (never turnover 0 for an account never read).
    pub fn new(account: Account) -> Self {
        AccountIndex {
            account,
            requests: BTreeMap::new(),
            rebuilt: false,
        }
    }

    /// Rebuilt from every page this boot.
    pub fn is_rebuilt(&self) -> bool {
        self.rebuilt
    }

    pub fn account(&self) -> &Account {
        &self.account
    }

    fn from_records(
        account: &Account,
        mut seen: Vec<(&BoxRecord, String, Option<UnixMillis>)>,
        now: UnixMillis,
    ) -> Result<Self, RefusalReason> {
        // Oldest first; the ledger's order does not matter.
        seen.sort_by(|(a, ..), (b, ..)| {
            (a.at, &a.boot_id.0, a.seq).cmp(&(b.at, &b.boot_id.0, b.seq))
        });
        // §71.7: every arrival day the ledger gave any copy of a record counts (restrict-only is
        // an OR over them), normalised to its UTC day.
        let mut days: BTreeMap<(String, u64), BTreeSet<UnixMillis>> = BTreeMap::new();
        for (r, _, a) in &seen {
            let d = days.entry((r.boot_id.0.clone(), r.seq)).or_default();
            d.extend(a.map(day_start));
        }
        // §61.9: a ledger may repeat a valid record: each counts once. Two different records in
        // one (boot, seq) slot are not a box's: fail closed.
        let mut slots: BTreeMap<(String, u64), &BoxRecord> = BTreeMap::new();
        let mut index = AccountIndex::new(account.clone());
        index.rebuilt = true;
        for (r, pcr0, _) in seen {
            match slots.get(&(r.boot_id.0.clone(), r.seq)) {
                Some(prev) if *prev == r => continue,
                Some(_) => return Err(NOT_COUNTED),
                None => {
                    slots.insert((r.boot_id.0.clone(), r.seq), r);
                }
            }
            let RecordBody::OrderDecision {
                request_id,
                tenant,
                key_ref,
                symbol,
                rulebook_version,
                order_hash,
                decision,
                ..
            } = &r.body
            else {
                return Err(NOT_COUNTED);
            };
            if *tenant != account.tenant
                || *key_ref != account.key_ref
                || r.tenant.as_ref() != Some(tenant)
            {
                return Err(NOT_COUNTED);
            }
            // Everything the ledger returned is kept (its query is by record time OR arrival
            // time, §67.11): a back-dated switched-off approval still counts (§61.4).
            let entry = IndexEntry {
                decision: decision.clone(),
                order_hash: order_hash.clone(),
                rulebook_version: *rulebook_version,
                symbol: symbol.clone(),
            };
            let arrived = days
                .get(&(r.boot_id.0.clone(), r.seq))
                .map(|d| d.iter().copied().collect())
                .unwrap_or_default();
            index.merge(request_id, entry, r.at, &pcr0, arrived, now)?;
        }
        Ok(index)
    }

    /// Fold one decision (newer than any already merged for it) into the index. `decided_at` is
    /// its trusted time (the record's `at`, or now for [`Self::apply`]).
    fn merge(
        &mut self,
        request_id: &str,
        e: IndexEntry,
        decided_at: UnixMillis,
        pcr0: &str,
        arrived: Vec<UnixMillis>,
        now: UnixMillis,
    ) -> Result<(), RefusalReason> {
        let at = uuid_v7_millis(request_id).ok_or(NOT_COUNTED)?;
        let notional = notional_of(&e.decision)?;
        // `sent` without a prior `approved` is not an honest box's ledger: a withheld approval
        // would leave a placed order uncounted.
        if matches!(e.decision, Decision::Sent { .. })
            && !self.requests.get(request_id).is_some_and(Request::approved)
        {
            return Err(NOT_COUNTED);
        }
        let r = self
            .requests
            .entry(request_id.to_string())
            .or_insert_with(|| Request {
                order_hash: e.order_hash.clone(),
                rulebook_version: e.rulebook_version,
                symbol: e.symbol.clone(),
                at,
                loaded_day: day_start(now),
                decisions: Vec::new(),
            });
        // One request_id is one order: the box never records another under it. (The rule-book
        // version may differ between decisions; the order hash covers the version the order was
        // made against.)
        if r.order_hash != e.order_hash || r.symbol != e.symbol {
            return Err(NOT_COUNTED);
        }
        r.loaded_day = r.loaded_day.max(day_start(now));
        r.decisions.push(Dec {
            decision: e.decision,
            notional,
            pcr0: pcr0.to_string(),
            decided_at,
            arrived,
        });
        Ok(())
    }

    /// Look up a request_id with the canonical hash of the order now submitted under it.
    pub fn lookup(&self, request_id: &str, order_hash: &Hash32, off: &dyn Switches) -> Lookup {
        match self.requests.get(request_id) {
            None => Lookup::New,
            Some(r) if &r.order_hash == order_hash => Lookup::Repeat(r.entry(off)),
            Some(_) => Lookup::Conflict,
        }
    }

    pub fn get(&self, request_id: &str, off: &dyn Switches) -> Option<IndexEntry> {
        self.requests.get(request_id).map(|r| r.entry(off))
    }

    /// An approval of this request stands: recorded, and not taken back by a later refusal.
    pub fn stands(&self, request_id: &str, off: &dyn Switches) -> bool {
        self.requests.get(request_id).is_some_and(|r| r.stands(off))
    }

    /// §13.12: the request ids of box-tagged fills (the client id is a UUIDv7) for which no approval stands. Only ids
    /// inside the index window: an order placed before it (a resting GTC order) has no record left to find here. A fill
    /// of an amended order carries the id of the order, so the order's own approval answers for it.
    pub fn unrecorded_fills(
        &self,
        fills: &[ExchangeOrder],
        off: &dyn Switches,
        now: UnixMillis,
    ) -> BTreeSet<String> {
        let window = day_start(now) - DAY_MS;
        fills
            .iter()
            .filter_map(|o| request_id_of_client_order_id(&o.client_order_id))
            .filter(|rid| uuid_v7_millis(rid).is_some_and(|t| t >= window))
            .filter(|rid| !self.stands(rid, off))
            .collect()
    }

    /// Every approval that stands in `old` for a request inside the window stands here too: this index, read from the
    /// ledger just now, may replace `old` without losing turnover.
    pub fn covers(&self, old: &AccountIndex, off: &dyn Switches, now: UnixMillis) -> bool {
        let window = day_start(now) - DAY_MS;
        old.requests
            .iter()
            .all(|(id, r)| r.at < window || !r.stands(off) || self.stands(id, off))
    }

    /// The symbols the account has orders in: of every request ever approved for a value, also one refused later (the
    /// exchange may have it all the same). A cancel is worth nothing and names no order of the box's.
    pub fn symbols(&self) -> BTreeSet<String> {
        let worth = |d: &Dec| d.notional.is_some_and(|n| n > D::ZERO);
        self.requests
            .values()
            .filter(|r| r.decisions.iter().any(worth))
            .map(|r| r.symbol.clone())
            .collect()
    }

    /// The request_ids in the index.
    pub fn request_ids(&self) -> impl Iterator<Item = &String> {
        self.requests.keys()
    }

    /// Record a decision this box (`pcr0`) just wrote, after the ledger accepted it, so the index
    /// and turnover stay current without re-reading the ledger. `now` is trusted now at the
    /// decision (§47): an approval counts in that UTC day.
    pub fn apply(
        &mut self,
        request_id: &str,
        entry: IndexEntry,
        pcr0: &str,
        now: UnixMillis,
    ) -> Result<(), RefusalReason> {
        self.merge(request_id, entry, now, pcr0, Vec::new(), now)
    }

    /// Drop requests outside the window (00:00 UTC yesterday onwards). A request stays while
    /// EITHER its request_id time, any of its decision times, or the day it was loaded or decided
    /// in this boot is in the window (§67.10): a back-dated switched-off approval cannot drop out
    /// of today's turnover.
    pub fn prune(&mut self, now: UnixMillis) {
        let window = day_start(now) - DAY_MS;
        // The load day keeps every approved request, whatever the switch state NOW: its signer may
        // be switched off later (§67.12), and then a back-dated approval must still count (§67.10).
        self.requests.retain(|_, r| {
            r.at >= window
                || r.decisions.iter().any(|d| d.decided_at >= window)
                || (r.approved() && r.loaded_day >= window)
        });
    }

    /// Turnover counted in the UTC day of `now`, exact, with the switch state now.
    pub fn turnover_today(&self, now: UnixMillis, off: &dyn Switches) -> Result<D, RefusalReason> {
        let start = day_start(now);
        self.requests.values().try_fold(D::ZERO, |sum, r| {
            exact::add(sum, r.counted(Some(start), off)).map_err(|_| NOT_COUNTED)
        })
    }
}
