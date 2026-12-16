//! box-limits ports over the ledger and the release log.
//!
//! Owner: caphub-box-rulebook-3b. See [`super`] for the rules.
//!
//! Duties (box-main acceptance list, STATUS.md):
//! - `PageVerifier` over box-records' `verify_page` (`OrderRecord` slices unchanged, §71.7), using one snapshot across an
//!   account's pages (§61.9). Pages come from [`crate::box_orders::fetch_box_orders`].
//! - `Switches::off_at` from pb-releaselog `box_version_periods` (§71.7), never `box_limits::NoHistory`.
//! - A fresh snapshot per order. box-limits' `harness` must never reach the image.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use box_limits::index::{Account, AccountIndex, ExchangeOrder};
use box_records::{
    verify_page, PinVerifier, SignerCache, VerifiedRecord, VersionSnapshot, VersionStatus,
};
use pb_formats::api::{BoxOrdersResponse, HeadOwner};
use pb_formats::order::RefusalReason;
use pb_formats::{KeyRef, TenantId, UnixMillis};

use crate::box_orders::fetch_box_orders;

use super::BoxDeps;

/// One version's on periods, `[from, to)` in release-log visible time (§36); `to` = None while open.
type Periods = Vec<(UnixMillis, Option<UnixMillis>)>;

/// box-limits' [`box_limits::Switches`] for ONE order (§67.12, §71.7), taken fresh from the release log at the
/// start of the order and never kept: the switched-off set now, and every version's on periods. Anything the
/// history does not cover counts as switched off: before a version's first activation, between its periods, and
/// after `horizon` (trusted now at the time of taking), so an unknown interval never un-restricts a record.
#[derive(Clone, Debug)]
pub struct OrderSwitches {
    off_now: BTreeSet<String>,
    periods: BTreeMap<String, Periods>,
    horizon: UnixMillis,
}

impl OrderSwitches {
    /// From the release log now. `None` (refuse the order: fail closed) while the log is not fresh or there is no
    /// trusted time yet.
    pub fn take(deps: &BoxDeps) -> Option<Self> {
        let now = UnixMillis::try_from(deps.trusted_now()?.ms()).ok()?;
        let report = deps.release_log.report()?;
        // The history is known up to the release log's own reading (its last S3 answer), never past trusted now.
        let covered = deps.release_log.newest_server_time()?.min(now);
        Some(Self::from_parts(
            report.box_versions_off.keys().cloned(),
            report.box_version_periods,
            covered,
        ))
    }

    pub(crate) fn from_parts(
        off_now: impl IntoIterator<Item = String>,
        mut periods: BTreeMap<String, Periods>,
        horizon: UnixMillis,
    ) -> Self {
        for p in periods.values_mut() {
            p.sort_by_key(|(from, _)| *from);
        }
        OrderSwitches {
            off_now: off_now.into_iter().collect(),
            periods,
            horizon,
        }
    }

    /// The version's on periods, each clipped to the horizon (an open one ends there).
    fn on_periods(&self, pcr0: &str) -> impl Iterator<Item = (UnixMillis, UnixMillis)> + '_ {
        let h = self.horizon;
        self.periods
            .get(pcr0)
            .into_iter()
            .flatten()
            .map(move |&(from, to)| (from, to.map_or(h, |t| t.min(h))))
            .filter(|(from, to)| from < to)
    }
}

impl box_limits::Switches for OrderSwitches {
    fn switched_off(&self, pcr0: &str) -> bool {
        self.off_now.contains(pcr0)
    }

    fn off_at(&self, pcr0: &str, at: UnixMillis) -> bool {
        !self
            .on_periods(pcr0)
            .any(|(from, to)| from <= at && at < to)
    }

    fn covered_until(&self) -> UnixMillis {
        self.horizon
    }

    fn off_during(&self, pcr0: &str, from: UnixMillis, to: UnixMillis) -> bool {
        if from >= to {
            return false;
        }
        // Covered only if the sorted on periods reach from `from` to `to` without a gap.
        let mut reached = from;
        for (f, t) in self.on_periods(pcr0) {
            if f <= reached && t > reached {
                reached = t;
            }
            if reached >= to {
                return false;
            }
        }
        true
    }
}

/// box-limits' [`box_limits::PageVerifier`] over box-records' `verify_page`: every record of a page verified
/// against the pinned record keys of its signers (`pins`: box-main's attestation-backed pin verifier), under one
/// release-log [`VersionSnapshot`] taken before the first page and checked unchanged after the last (§61.9). The
/// page's `OrderRecord`s go to box-records as they came, so each keeps its ledger arrival day (§71.7).
pub struct LedgerPages<'a, P, V> {
    cache: &'a mut SignerCache,
    pins: &'a P,
    versions: &'a V,
    owner: HeadOwner,
}

impl<'a, P: PinVerifier, V: VersionStatus> LedgerPages<'a, P, V> {
    pub fn new(
        cache: &'a mut SignerCache,
        pins: &'a P,
        versions: &'a V,
        tenant: &TenantId,
    ) -> Self {
        LedgerPages {
            cache,
            pins,
            versions,
            owner: HeadOwner::Tenant(tenant.clone()),
        }
    }
}

/// The release-log view an account load holds across its pages (box-records' snapshot, wrapped: never re-exported
/// or renamed, §71.13).
pub struct PageSnapshot(VersionSnapshot);

impl<P: PinVerifier, V: VersionStatus> box_limits::PageVerifier for LedgerPages<'_, P, V> {
    type Verified = VerifiedRecord;
    type Snapshot = PageSnapshot;

    fn snapshot(&mut self) -> Result<PageSnapshot, String> {
        VersionSnapshot::take(self.versions)
            .map(PageSnapshot)
            .map_err(|e| format!("{e:?}"))
    }

    fn verify(
        &mut self,
        _snapshot: &PageSnapshot,
        page: &BoxOrdersResponse,
    ) -> Result<Vec<VerifiedRecord>, String> {
        verify_page(
            self.cache,
            self.pins,
            &self.owner,
            &page.signers,
            &page.records,
        )
        .map_err(|e| format!("{e:?}"))
    }

    fn unchanged(&self, snapshot: &PageSnapshot) -> bool {
        snapshot.0.still_current(self.versions).is_ok()
    }

    fn signer_pcr0(&self, record: &VerifiedRecord) -> String {
        record.signer_pcr0().to_owned()
    }
}

/// One account's index behind its order lock.
type SharedIndex = Arc<tokio::sync::Mutex<AccountIndex>>;

/// The per-account indexes, each behind its own lock (§71.6): box-main holds an account's guard from box-limits'
/// `check()` through the `approved` ledger write to `AccountIndex::apply`, so two orders on one account never
/// interleave there and both pass the cap. Orders on different accounts run in parallel. Verified signers are kept
/// for the boot (box-records' cache: only pins that passed verification enter it).
#[derive(Default)]
pub struct AccountIndexes {
    accounts: std::sync::Mutex<HashMap<(TenantId, KeyRef), SharedIndex>>,
    signers: std::sync::Mutex<SignerCache>,
}

impl AccountIndexes {
    pub fn new() -> Self {
        Self::default()
    }

    /// The account's guard; waits while another order on the same account holds it. Hold it until `apply` (or the
    /// refusal) is done.
    pub async fn lock(&self, account: &Account) -> tokio::sync::OwnedMutexGuard<AccountIndex> {
        let slot = {
            let mut m = self
                .accounts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            m.entry((account.tenant.clone(), account.key_ref.clone()))
                .or_insert_with(|| {
                    Arc::new(tokio::sync::Mutex::new(AccountIndex::new(account.clone())))
                })
                .clone()
        };
        slot.lock_owned().await
    }

    /// The account's guard if it has an index and nobody holds it now. Never waits and makes no index.
    pub fn try_lock(
        &self,
        account: &Account,
    ) -> Option<tokio::sync::OwnedMutexGuard<AccountIndex>> {
        let slot = self
            .slots()
            .get(&(account.tenant.clone(), account.key_ref.clone()))
            .cloned();
        slot?.try_lock_owned().ok()
    }

    /// Whether the account has an index in this boot. [`Self::lock`] makes one, so it is called only for a key that is
    /// known to be the fund's.
    pub fn has(&self, account: &Account) -> bool {
        self.slots()
            .contains_key(&(account.tenant.clone(), account.key_ref.clone()))
    }

    pub fn len(&self) -> usize {
        self.slots().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drops what has left the window from every index not in use now; one in use drops its own with its next record.
    pub fn prune(&self, now: UnixMillis) {
        let all: Vec<SharedIndex> = self.slots().values().cloned().collect();
        for ix in all {
            if let Ok(mut ix) = ix.try_lock() {
                ix.prune(now);
            }
        }
    }

    fn slots(&self) -> std::sync::MutexGuard<'_, HashMap<(TenantId, KeyRef), SharedIndex>> {
        self.accounts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Under the account's guard: rebuild its index from every ledger page if this boot has not yet (§40.4, §56.2).
    /// `exchange_orders` are the exchange's fills since the window start (§57.7). Any failure leaves the index
    /// un-rebuilt, so `check()` refuses with `TurnoverNotYetCounted` (never a partial index).
    pub async fn ensure_rebuilt<P: PinVerifier, V: VersionStatus>(
        &self,
        deps: &BoxDeps,
        pins: &P,
        versions: &V,
        index: &mut AccountIndex,
        exchange_orders: &[ExchangeOrder],
    ) -> Result<(), RefusalReason> {
        if index.is_rebuilt() {
            return Ok(());
        }
        let not_counted = || RefusalReason::TurnoverNotYetCounted;
        let now = deps.trusted_now().ok_or_else(not_counted)?;
        let now = UnixMillis::try_from(now.ms()).map_err(|_| not_counted())?;
        let account = index.account().clone();
        let pages = fetch_box_orders(
            &*deps.ledger,
            &account.tenant,
            &account.key_ref,
            box_limits::index::query_since(now),
        )
        .await;
        let off = OrderSwitches::take(deps).ok_or_else(not_counted)?;
        let mut cache = self
            .signers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut verifier = LedgerPages::new(&mut cache, pins, versions, &account.tenant);
        *index = box_limits::index::rebuild(
            &mut verifier,
            &account,
            &pages,
            exchange_orders,
            &off,
            now,
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use box_limits::Switches;

    const A: &str = "a";
    const NOW: UnixMillis = 10_000;

    fn sw(periods: &[(&str, Periods)], off: &[&str]) -> OrderSwitches {
        OrderSwitches::from_parts(
            off.iter().map(|s| s.to_string()),
            periods
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
            NOW,
        )
    }

    #[test]
    fn off_now_is_the_effective_off_set() {
        let s = sw(&[(A, vec![(0, None)])], &["b"]);
        assert!(!s.switched_off(A));
        assert!(s.switched_off("b"));
    }

    #[test]
    fn off_at_is_the_gaps_between_on_periods() {
        // On [100, 200) and [300, open): off before 100, in [200, 300), and from the horizon on.
        let s = sw(&[(A, vec![(300, None), (100, Some(200))])], &[]);
        for (at, off) in [
            (99, true),
            (100, false),
            (199, false),
            (200, true),
            (299, true),
            (300, false),
            (NOW - 1, false),
            (NOW, true),
            (NOW + 1, true),
        ] {
            assert_eq!(s.off_at(A, at), off, "at {at}");
        }
        assert!(s.off_at("never-activated", 150));
    }

    #[test]
    fn off_during_needs_the_whole_interval_on() {
        let s = sw(
            &[(A, vec![(100, Some(200)), (200, Some(300)), (400, None)])],
            &[],
        );
        assert!(!s.off_during(A, 100, 300), "adjacent periods cover it");
        assert!(!s.off_during(A, 150, 250));
        assert!(s.off_during(A, 250, 450), "the gap [300, 400)");
        assert!(s.off_during(A, 50, 150), "before the first activation");
        assert!(!s.off_during(A, 400, NOW));
        assert!(s.off_during(A, 400, NOW + 1), "past the horizon is unknown");
        assert!(s.off_during(A, NOW + 5, NOW + 10), "wholly in the future");
        assert!(s.off_during("never-activated", 100, 200));
        assert!(!s.off_during(A, 150, 150), "an empty interval");
    }

    #[test]
    fn a_closed_period_ending_after_the_horizon_is_clipped() {
        let s = sw(&[(A, vec![(0, Some(NOW + 1_000))])], &[]);
        assert!(!s.off_at(A, NOW - 1));
        assert!(s.off_at(A, NOW));
        assert!(s.off_during(A, NOW - 10, NOW + 10));
    }

    fn account(n: u8) -> Account {
        Account {
            tenant: pb_formats::Hash32::of(&[n]),
            key_ref: pb_formats::Hash32::of(&[n, 1]),
        }
    }

    #[tokio::test]
    async fn one_order_at_a_time_per_account() {
        let ix = Arc::new(AccountIndexes::new());
        let held = ix.lock(&account(1)).await;
        // Another account is not blocked.
        let other =
            tokio::time::timeout(std::time::Duration::from_millis(50), ix.lock(&account(2))).await;
        assert!(other.is_ok());
        // The same account waits until the guard is dropped.
        let ix2 = ix.clone();
        let waiter = tokio::spawn(async move { ix2.lock(&account(1)).await.account().clone() });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            !waiter.is_finished(),
            "the second order on the account must wait"
        );
        assert!(!held.is_rebuilt(), "a new index is never counted from");
        drop(held);
        assert_eq!(waiter.await.unwrap(), account(1));
    }

    /// Release-log heads answered in turn (`None` = not fresh), through box-transport's real `VersionStatus`.
    struct Log(std::sync::Mutex<Vec<Option<u64>>>);
    impl super::super::version_status::LogView for Log {
        fn head_seq(&self) -> Option<u64> {
            self.0.lock().unwrap().remove(0)
        }
        fn switched_off(&self) -> Option<Vec<pb_formats::releaselog::SwitchScope>> {
            Some(vec![])
        }
    }

    struct NoPins;
    impl PinVerifier for NoPins {
        fn pin_from_attestation(
            &self,
            _: &pb_formats::B64u,
            _: &pb_formats::B64u,
        ) -> Option<pb_formats::record::PinnedRecordKey> {
            None
        }
    }

    #[test]
    fn the_page_snapshot_must_be_fresh_and_unchanged() {
        use box_limits::PageVerifier;
        // Each snapshot reads the head twice: not fresh; seq 7; seq 7 again (unchanged); seq 8 (changed).
        let v = super::super::version_status::ReleaseLogVersions(Log(std::sync::Mutex::new(vec![
            None,
            Some(7),
            Some(7),
            Some(7),
            Some(7),
            Some(8),
            Some(8),
        ])));
        let mut cache = SignerCache::new();
        let mut p = LedgerPages::new(&mut cache, &NoPins, &v, &account(1).tenant);
        assert!(p.snapshot().is_err(), "not fresh");
        let snap = p.snapshot().unwrap();
        assert!(p.unchanged(&snap));
        assert!(
            !p.unchanged(&snap),
            "a release-log change restarts the load"
        );
        // An empty page verifies to nothing; a page whose signer has no valid pin fails.
        let empty = BoxOrdersResponse {
            v: pb_formats::FORMAT_VERSION,
            signers: vec![],
            records: vec![],
            next_cursor: None,
        };
        assert_eq!(p.verify(&snap, &empty).unwrap(), vec![]);
    }

    // Audit rank 4 (§40.4, §52.9, §61.9, §54) through box-limits' real rebuild over this adapter: a page that didn't
    // answer (p3 503) refuses TurnoverNotYetCounted with no partial index; a release-log change between the first
    // and the last page refuses (the load restarts on the next order); the control, every page read under one
    // unchanged log, counts. (A page whose signer isn't a pinned, activated version fails verify_page: box-records'
    // formats_52_9_* and pin.rs' pcr0_not_activated_is_refused.)
    #[test]
    fn formats_40_4_the_index_counts_only_after_every_page_under_one_log() {
        // An empty page naming the next cursor (§71.56), or the last page (no cursor).
        let empty = |next: Option<&str>| {
            Ok(BoxOrdersResponse {
                v: pb_formats::FORMAT_VERSION,
                signers: vec![],
                records: vec![],
                next_cursor: next.map(Into::into),
            })
        };
        let off = sw(&[(A, vec![(0, None)])], &[]);
        let run = |heads: Vec<Option<u64>>, pages: Vec<Result<BoxOrdersResponse, String>>| {
            let v =
                super::super::version_status::ReleaseLogVersions(Log(std::sync::Mutex::new(heads)));
            let mut cache = SignerCache::new();
            let mut p = LedgerPages::new(&mut cache, &NoPins, &v, &account(1).tenant);
            box_limits::index::rebuild(&mut p, &account(1), &pages, &[], &off, NOW).map(|_| ())
        };
        let stable = || vec![Some(7); 4];
        assert_eq!(
            run(
                stable(),
                vec![empty(Some("c1")), empty(Some("c2")), Err("HTTP 503".into())]
            ),
            Err(RefusalReason::TurnoverNotYetCounted),
            "p3 answered 503"
        );
        assert_eq!(
            run(
                vec![Some(7), Some(7), Some(8), Some(8)],
                vec![empty(Some("c1")), empty(None)]
            ),
            Err(RefusalReason::TurnoverNotYetCounted),
            "the release log changed between pages"
        );
        assert_eq!(
            run(stable(), vec![empty(Some("c1")), empty(None)]),
            Ok(()),
            "every page read, log unchanged"
        );
    }

    #[test]
    fn the_history_is_covered_up_to_the_horizon() {
        let s = sw(&[(A, vec![(0, None)])], &[]);
        assert_eq!(s.covered_until(), NOW);
    }
}
