//! The box's view of the release log: pb-releaselog's `LogVerifier` fed from S3 (FORMATS 24, 34–36,
//! 45.4). One follower per box. Every query answers "stopped" (None / false) unless the newest
//! refresh reached the end of the log: entry 1 not found, a pause, a failed or cancelled refresh
//! all count as not fresh (FORMATS 24.8).

use crate::store::{Bucket, Fetched, ObjectStore};
use pb_formats::releaselog::{Pcr0AllowList, SwitchScope};
use pb_formats::{Exchange, Hash32, UnixMillis};
use pb_releaselog::{
    Activation, Alarm, AlarmKind, IntegrationInForce, LogVerifier, Outcome, Pause, StoredEntry,
    MAX_OBJECT_BYTES,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Mutex;

/// Most ordinary alarms kept for the box's alarm path between drains (the total is counted).
pub const MAX_PENDING_ALARMS: usize = 256;
/// Most high-severity alarms (equivocation) kept between drains; never displaced by ordinary ones.
/// Unlike ordinary alarms, the FIRST ones are kept (the first equivocation is the evidence); later
/// ones are still counted in `high_total`.
pub const MAX_PENDING_HIGH_ALARMS: usize = 64;
/// Most distinct signing keys whose single-signer forks are grouped (FORMATS 69.6). Forks are
/// validly signed by a key-set member, so the real number is the size of the key sets; beyond
/// this, further keys' forks are counted in `total` only.
pub const MAX_FORK_SIGNERS: usize = 1024;
/// Most first-per-key forks kept between drains. A fork that finds no room is lost but counted per
/// key; its key is not marked reported, so that key's NEXT fork is kept (if it forks again).
pub const MAX_PENDING_FORK_ALARMS: usize = 64;

/// The result of one refresh.
#[derive(Clone, Debug, PartialEq)]
pub enum RefreshState {
    /// The reader reached the end of the log.
    Fresh { head_seq: u64 },
    /// The reader could not move forward right now (transient; retried on the next refresh).
    Paused(String),
}

/// A box-local alarm from the follower (in addition to pb-releaselog's per-key alarms).
#[derive(Clone, Debug, PartialEq)]
pub enum FollowerAlarm {
    Log(Alarm),
    /// Longer keys exist under a release-log entry key (raised once per key).
    JunkUnderPrefix {
        key: String,
    },
    /// A release-log object over 1 MiB (FORMATS 35.2): a no-op, not downloaded. pb-releaselog's
    /// own alarm for it carries the hash of a stand-in, so this one names the key and real size.
    Oversized {
        key: String,
        size: u64,
    },
    /// A read failed; the reader paused.
    Paused {
        key: String,
        reason: String,
    },
}

impl FollowerAlarm {
    /// Equivocation: people investigate (FORMATS 24.2).
    pub fn high_severity(&self) -> bool {
        matches!(self, FollowerAlarm::Log(a) if a.high_severity())
    }
}

/// What `drain_alarms` hands the box's alarm path.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DrainedAlarms {
    /// High-severity alarms first; never dropped for ordinary ones.
    pub high: Vec<FollowerAlarm>,
    pub ordinary: Vec<FollowerAlarm>,
    /// All alarms raised since the last drain, including any not kept.
    pub total: u64,
    /// High-severity alarms raised since the last drain, including any not kept.
    pub high_total: u64,
    /// The first single-signer fork (FORMATS 69.6) of each signing key the follower ever saw, in
    /// their own keep-FIRST queue (at most [`MAX_PENDING_FORK_ALARMS`] per drain): one key holds at
    /// most one slot, and no flood of other ordinary alarms can push a fork out.
    pub forks: Vec<FollowerAlarm>,
    /// Single-signer forks raised since the last drain, per signing key id (SHA-256 of the public
    /// key, hex), including every one not kept in `forks`. The box's alarm path alarms on any
    /// non-zero count: a later, different fork by an already-reported key appears only here.
    pub single_signer_forks: BTreeMap<String, u64>,
}

#[derive(Default)]
struct Alarms {
    drained: DrainedAlarms,
    /// The last key a junk alarm was raised for (the end-of-log key is listed on every order).
    junk_alarmed: Option<String>,
    /// Signing keys whose first single-signer fork was already kept (for the follower's life).
    fork_signers_kept: std::collections::BTreeSet<String>,
}

/// The release-log follower.
pub struct ReleaseLogFollower {
    verifier: Mutex<LogVerifier>,
    /// Serialises refreshes: one walk of the log at a time, across awaits (FORMATS 45.3).
    refreshing: tokio::sync::Mutex<()>,
    alarms: Mutex<Alarms>,
    /// The newest refresh reached the end of the log. Cleared when a refresh starts failing or is
    /// dropped before it finishes, so the previous "fresh" never outlives a newer attempt.
    last_ok: AtomicBool,
    /// The newest S3 server time (`Date` header) the follower's own listings carried: AWS time
    /// read after the order arrived (FORMATS 47). `i64::MIN` = none yet.
    newest_server_time: AtomicI64,
}

/// One exchange's integration as it counts for one fund, from one read of the log.
#[derive(Clone, Debug, PartialEq)]
pub struct FundIntegration {
    /// What is in force for the fund. None: nothing may be sent to the exchange for it.
    pub in_force: Option<IntegrationInForce>,
    /// The newest activation, which a fund that does not accept the fast lane may have to wait for. None: this log
    /// never activated an integration of the exchange.
    pub newest: Option<IntegrationInForce>,
}

/// Clears `last_ok` unless the refresh walk completed (a dropped refresh future, e.g. a timeout).
struct WalkGuard<'a> {
    last_ok: &'a AtomicBool,
    done: bool,
}

impl Drop for WalkGuard<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.last_ok.store(false, Ordering::SeqCst);
        }
    }
}

impl ReleaseLogFollower {
    /// `trust_root` = SHA-256 of entry 1's stored bytes, from the box image
    /// (release/trust-root.sha256, FORMATS 16).
    pub fn new(trust_root: Hash32) -> Self {
        ReleaseLogFollower {
            verifier: Mutex::new(LogVerifier::new(trust_root)),
            refreshing: tokio::sync::Mutex::new(()),
            last_ok: AtomicBool::new(false),
            alarms: Mutex::new(Alarms::default()),
            newest_server_time: AtomicI64::new(i64::MIN),
        }
    }

    fn fresh(&self, v: &LogVerifier) -> bool {
        self.last_ok.load(Ordering::SeqCst) && v.is_fresh()
    }

    fn v(&self) -> std::sync::MutexGuard<'_, LogVerifier> {
        self.verifier.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn al(&self) -> std::sync::MutexGuard<'_, Alarms> {
        self.alarms.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn alarm(&self, a: FollowerAlarm) {
        let mut al = self.al();
        let d = &mut al.drained;
        d.total += 1;
        if a.high_severity() {
            d.high_total += 1;
            if d.high.len() < MAX_PENDING_HIGH_ALARMS {
                d.high.push(a);
            }
        } else {
            // Single-signer forks are grouped per signing key (FORMATS 69.6): the first one of each
            // key is kept in its own keep-first queue, the rest only counted, so one key cannot
            // push out other alarms and no other alarms can push out a fork.
            if let FollowerAlarm::Log(Alarm {
                kind: AlarmKind::SingleSignerFork { key_id, .. },
                ..
            }) = &a
            {
                let id = key_id.0.clone();
                let known = al.fork_signers_kept.contains(&id);
                let counted = al.drained.single_signer_forks.contains_key(&id);
                // A NEW key is counted only while each map holds fewer than MAX_FORK_SIGNERS keys
                // (beyond: `total` only). Reported keys are always counted, so the per-drain map
                // holds at most 2 * MAX_FORK_SIGNERS keys.
                if !known
                    && (al.fork_signers_kept.len() >= MAX_FORK_SIGNERS
                        || (!counted && al.drained.single_signer_forks.len() >= MAX_FORK_SIGNERS))
                {
                    return;
                }
                let keep = !known && al.drained.forks.len() < MAX_PENDING_FORK_ALARMS;
                let d = &mut al.drained;
                *d.single_signer_forks.entry(id.clone()).or_insert(0) += 1;
                if keep {
                    d.forks.push(a);
                    al.fork_signers_kept.insert(id);
                }
                return;
            }
            let d = &mut al.drained;
            // The same pause repeated (an outage, one per order) is one alarm until it changes.
            if matches!(a, FollowerAlarm::Paused { .. }) && d.ordinary.last() == Some(&a) {
                return;
            }
            // Keep the newest: drop the oldest ordinary alarm (as pb-releaselog does).
            if d.ordinary.len() == MAX_PENDING_ALARMS {
                d.ordinary.remove(0);
            }
            d.ordinary.push(a);
        }
    }

    /// The newest S3 server time seen by this follower's listings, if any (FORMATS 47).
    pub fn newest_server_time(&self) -> Option<UnixMillis> {
        match self.newest_server_time.load(Ordering::SeqCst) {
            i64::MIN => None,
            t => Some(t),
        }
    }

    /// The key the next refresh starts at. A pause leaves it where it was, so nothing read before is read again.
    pub fn next_key(&self) -> String {
        self.v().next_key()
    }

    /// Read the log from the next unread key to its end (or to a pause). The walk starts after
    /// this call (FORMATS 45.3), so a `Fresh` answer is fresh for the caller.
    pub async fn refresh(&self, store: &impl ObjectStore) -> RefreshState {
        let _walk = self.refreshing.lock().await;
        let mut guard = WalkGuard {
            last_ok: &self.last_ok,
            done: false,
        };
        let state = self.walk(store).await;
        self.last_ok.store(
            matches!(state, RefreshState::Fresh { .. }),
            Ordering::SeqCst,
        );
        guard.done = true;
        state
    }

    async fn walk(&self, store: &impl ObjectStore) -> RefreshState {
        loop {
            let key = self.v().next_key();
            let entry = match self.read_key(store, &key).await {
                Ok(entry) => entry,
                Err(reason) => {
                    self.alarm(FollowerAlarm::Paused {
                        key,
                        reason: reason.clone(),
                    });
                    return RefreshState::Paused(reason);
                }
            };
            let pushed = self.v().push(&entry);
            match pushed {
                Ok(p) => {
                    for a in p.alarms {
                        self.alarm(FollowerAlarm::Log(a));
                    }
                    if p.outcome == Outcome::EndOfLog {
                        // One locked read: the head and whether the view is settled.
                        let (head, unsettled) = {
                            let v = self.v();
                            (v.head().map(|(seq, _)| seq), v.unsettled())
                        };
                        if let Some(seq) = unsettled {
                            return RefreshState::Paused(format!(
                                "the entry for seq {seq} is signed by too few keys to act on and cannot be read here: not fresh until an \
                                 entry signed by 2 keys applies"
                            ));
                        }
                        return match head {
                            Some(head_seq) => RefreshState::Fresh { head_seq },
                            None => RefreshState::Paused("entry 1 not found".into()),
                        };
                    }
                }
                Err(pause) => {
                    let reason = pause_text(&pause);
                    self.alarm(FollowerAlarm::Paused {
                        key,
                        reason: reason.clone(),
                    });
                    return RefreshState::Paused(reason);
                }
            }
        }
    }

    /// List one release-log key and fetch its oldest version (the object, FORMATS 24.4). An `Err`
    /// is a transient pause. A listing that contradicts itself is never guessed at.
    async fn read_key(&self, store: &impl ObjectStore, key: &str) -> Result<StoredEntry, String> {
        let listing = store
            .list_key(Bucket::ReleaseLog, key)
            .await
            .map_err(|e| e.to_string())?;
        if let Some(t) = listing.server_time {
            self.newest_server_time.fetch_max(t, Ordering::SeqCst);
        }
        if listing.junk_under_prefix {
            let mut al = self.al();
            if al.junk_alarmed.as_deref() != Some(key) {
                al.junk_alarmed = Some(key.to_owned());
                drop(al);
                self.alarm(FollowerAlarm::JunkUnderPrefix {
                    key: key.to_owned(),
                });
            }
        }
        if listing.truncated {
            // box-main pages to the oldest at release-log keys (FORMATS 45.4); a truncated answer
            // here is a client bug: never guess the object.
            return Err("release-log listing truncated".into());
        }
        let versions = u32::try_from(listing.total_versions).unwrap_or(u32::MAX);
        let delete_markers = u32::try_from(listing.delete_markers).unwrap_or(u32::MAX);
        let Some(oldest) = listing.oldest else {
            if versions > 0 || !listing.versions.is_empty() {
                // Versions exist but the oldest is missing: never read that as the end of the log.
                return Err("listing counts versions but names no oldest".into());
            }
            // No object version: the end of the log (a marker-only key too, FORMATS 35.1).
            return Ok(StoredEntry {
                key: key.to_owned(),
                stored_at: 0,
                versions: 0,
                delete_markers,
                bytes: Ok(Vec::new()),
                full_object_checksum: false,
            });
        };
        if versions == 0 {
            return Err("listing names an oldest version but counts none".into());
        }
        let fetched = store
            .get_version(
                Bucket::ReleaseLog,
                key,
                &oldest.version_id,
                MAX_OBJECT_BYTES as u64,
            )
            .await;
        let (bytes, full_object_checksum) = match fetched {
            Ok(Fetched::Body {
                bytes,
                full_object_checksum,
            }) => (Ok(bytes), full_object_checksum),
            // Over the limit: a no-op by pb-releaselog's own size rule (FORMATS 35.2). Hand it an
            // object one byte over the limit instead of downloading the real one. A "too large"
            // answer for a size within the limit (1 MiB itself is allowed) is a client bug: pause.
            Ok(Fetched::TooLarge { size }) if size > MAX_OBJECT_BYTES as u64 => {
                self.alarm(FollowerAlarm::Oversized {
                    key: key.to_owned(),
                    size,
                });
                (Ok(vec![0u8; MAX_OBJECT_BYTES + 1]), true)
            }
            Ok(Fetched::TooLarge { size }) => {
                return Err(format!("TooLarge for {size} bytes, within the limit"));
            }
            Err(e) => (Err(e.to_string()), false),
        };
        Ok(StoredEntry {
            key: key.to_owned(),
            stored_at: oldest.last_modified,
            versions,
            delete_markers,
            bytes,
            full_object_checksum,
        })
    }

    /// The reader is caught up and not paused (FORMATS 24.8).
    pub fn is_fresh(&self) -> bool {
        self.fresh(&self.v())
    }

    /// seq of the last valid entry, while fresh: the `log_seq` a stop record carries when read
    /// after the stop decision (FORMATS 27.2).
    pub fn head_seq(&self) -> Option<u64> {
        let v = self.v();
        if !self.fresh(&v) {
            return None;
        }
        v.head().map(|(seq, _)| seq)
    }

    /// FORMATS 27.2: an applied `on_switch` with exactly this scope and seq > `after_seq`. False
    /// while not fresh. Answers from the last refresh: box-main's adapter for box-rulebook's
    /// `SwitchReader` calls [`Self::refresh_now`] first (None → not fresh → keep the stop).
    pub fn on_switch_after(&self, scope: &SwitchScope, after_seq: u64) -> bool {
        let v = self.v();
        self.fresh(&v) && v.on_switch_after(scope, after_seq)
    }

    /// Off switches in force; None while not fresh (then stop everything).
    pub fn switched_off(&self) -> Option<Vec<SwitchScope>> {
        let v = self.v();
        if !self.fresh(&v) {
            return None;
        }
        v.switched_off().map(<[SwitchScope]>::to_vec)
    }

    /// pb-releaselog's whole report at the head (every activation with its `stored_at`, off and on
    /// switches, …), e.g. for the door installer picking the version in force at a given time
    /// (FORMATS 71.24). None while not fresh, like every other answer.
    pub fn report(&self) -> Option<pb_releaselog::LogReport> {
        let v = self.v();
        if !self.fresh(&v) {
            return None;
        }
        v.report()
    }

    /// FORMATS 29.1 / 34.3 / 36: does a box-file signature by box version `pcr0` still count for a
    /// file stored at `file_stored_at` (S3 LastModified)? None while not fresh. The answer is
    /// pb-releaselog's own rule, unchanged (parity-tested). FORMATS 69.8 (counts only while
    /// activated and outside every off period, even after a later on_switch) is not applied here:
    /// whether `pcr0` was ever activated is the
    /// caller's pin check.
    pub fn box_file_counts(&self, pcr0: &str, file_stored_at: UnixMillis) -> Option<bool> {
        let v = self.v();
        if !self.fresh(&v) {
            return None;
        }
        v.report().map(|r| r.box_file_counts(pcr0, file_stored_at))
    }

    /// FORMATS 31: the box versions the log currently allows. None while not fresh.
    pub fn pcr0_allow_list(&self) -> Option<Pcr0AllowList> {
        let v = self.v();
        if !self.fresh(&v) {
            return None;
        }
        v.report().map(|r| r.pcr0_allow_list())
    }

    /// The latest valid activation of `pcr0` (FORMATS 45.2 needs its fast-lane flag and visible
    /// time). None while not fresh or never activated.
    pub fn activation_of(&self, pcr0: &str) -> Option<Activation> {
        let v = self.v();
        if !self.fresh(&v) {
            return None;
        }
        latest_activation(&v.report()?.activations, pcr0)
    }

    /// Off switches in force, the activation of `pcr0` and the exchange's integration for a fund with this
    /// `accept_fast_lane`, from ONE locked read of the verifier, so a concurrent refresh cannot pair answers from
    /// different states. None while not fresh.
    pub fn order_view(
        &self,
        pcr0: &str,
        exchange: Exchange,
        accept_fast_lane: bool,
    ) -> Option<(Vec<SwitchScope>, Option<Activation>, FundIntegration)> {
        let v = self.v();
        if !self.fresh(&v) {
            return None;
        }
        let off = v.switched_off()?.to_vec();
        let activation = latest_activation(&v.report()?.activations, pcr0);
        let integration = self.fund_integration(&v, exchange, accept_fast_lane);
        Some((off, activation, integration))
    }

    fn fund_integration(
        &self,
        v: &LogVerifier,
        exchange: Exchange,
        accept_fast_lane: bool,
    ) -> FundIntegration {
        // AWS time, as for the version's own fast-lane rule; never a clock the host controls.
        let now = self.newest_server_time();
        FundIntegration {
            in_force: v.integration(exchange, accept_fast_lane, now),
            newest: v.integration(exchange, true, now),
        }
    }

    /// The exchange's integration for a fund with this `accept_fast_lane`, at the last refresh. None while not fresh.
    pub fn integration(
        &self,
        exchange: Exchange,
        accept_fast_lane: bool,
    ) -> Option<FundIntegration> {
        let v = self.v();
        self.fresh(&v)
            .then(|| self.fund_integration(&v, exchange, accept_fast_lane))
    }

    /// [`Self::integration`] of every exchange the log ever activated one for, from ONE locked read. None while not
    /// fresh.
    pub fn integrations(&self, accept_fast_lane: bool) -> Option<Vec<FundIntegration>> {
        let v = self.v();
        if !self.fresh(&v) {
            return None;
        }
        Some(
            v.report()?
                .integrations
                .keys()
                .map(|e| self.fund_integration(&v, *e, accept_fast_lane))
                .collect(),
        )
    }

    /// Alarms raised since the last drain, and how many were raised in total (some may have been
    /// dropped beyond MAX_PENDING_ALARMS).
    pub fn drain_alarms(&self) -> DrainedAlarms {
        std::mem::take(&mut self.al().drained)
    }
}

fn pause_text(p: &Pause) -> String {
    p.to_string()
}

/// The latest (highest seq) valid activation of `pcr0`: off/on switches add no activations, so this
/// is the one the box runs under (FORMATS 45.2).
pub fn latest_activation(activations: &[Activation], pcr0: &str) -> Option<Activation> {
    activations
        .iter()
        .filter(|a| a.pcr0 == pcr0)
        .max_by_key(|a| a.seq)
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fork(key: u64, signer: &str) -> FollowerAlarm {
        FollowerAlarm::Log(Alarm {
            key,
            stored_hash: None,
            kind: AlarmKind::SingleSignerFork {
                seq: key,
                what: "off_switch fork",
                signer: signer.into(),
                key_id: Hash32::of(signer.as_bytes()),
            },
        })
    }

    fn id(s: &str) -> String {
        Hash32::of(s.as_bytes()).0
    }

    fn pause(k: usize) -> FollowerAlarm {
        FollowerAlarm::Paused {
            key: format!("k{k}"),
            reason: "down".into(),
        }
    }

    #[test]
    fn formats_69_6_one_key_signing_300_forks_holds_one_slot_and_another_keys_fork_survives() {
        let f = ReleaseLogFollower::new(Hash32::of(b"root"));
        f.alarm(fork(1, "engineer-b"));
        for k in 0..300 {
            f.alarm(fork(100 + k, "engineer-a"));
        }
        let d = f.drain_alarms();
        assert_eq!(
            d.forks,
            vec![fork(1, "engineer-b"), fork(100, "engineer-a")]
        );
        assert!(d.ordinary.is_empty());
        assert_eq!(d.total, 301, "every fork is counted");
        assert_eq!(
            d.single_signer_forks,
            BTreeMap::from([(id("engineer-a"), 300), (id("engineer-b"), 1)])
        );
        assert_eq!(
            d.high_total, 0,
            "a single-signer fork is not an equivocation"
        );
        // Later forks by a key already reported are only counted, in later drains too.
        f.alarm(fork(500, "engineer-a"));
        let d = f.drain_alarms();
        assert!(d.forks.is_empty() && d.ordinary.is_empty());
        assert_eq!(
            d.single_signer_forks,
            BTreeMap::from([(id("engineer-a"), 1)])
        );
        assert_eq!(d.total, 1);
    }

    #[test]
    fn formats_69_6_a_flood_of_other_ordinary_alarms_never_pushes_out_a_fork() {
        let f = ReleaseLogFollower::new(Hash32::of(b"root"));
        f.alarm(fork(1, "engineer-a"));
        for k in 0..(MAX_PENDING_ALARMS * 2) {
            f.alarm(pause(k));
        }
        f.alarm(fork(2, "engineer-b"));
        let d = f.drain_alarms();
        assert_eq!(d.forks, vec![fork(1, "engineer-a"), fork(2, "engineer-b")]);
        assert_eq!(d.ordinary.len(), MAX_PENDING_ALARMS);
    }

    #[test]
    fn formats_69_6_forks_beyond_one_drains_queue_are_counted_and_the_keys_next_fork_kept() {
        let f = ReleaseLogFollower::new(Hash32::of(b"root"));
        let n = MAX_PENDING_FORK_ALARMS + 6;
        for i in 0..n {
            f.alarm(fork(i as u64, &format!("s{i}")));
        }
        let d = f.drain_alarms();
        assert_eq!(d.forks.len(), MAX_PENDING_FORK_ALARMS);
        assert_eq!(d.single_signer_forks.len(), n, "every key is counted");
        // A key that found no room is not marked as reported: its next fork is kept.
        let late = format!("s{}", n - 1);
        f.alarm(fork(999, &late));
        let d = f.drain_alarms();
        assert_eq!(d.forks, vec![fork(999, &late)]);
    }

    #[test]
    fn formats_69_6_the_per_drain_count_map_is_bounded_even_when_the_fork_queue_is_full() {
        // Few keys reported so far, many new keys in one drain: the fork queue fills at 64, and
        // the per-key counts stop at MAX_FORK_SIGNERS keys; the rest count in `total` only.
        let f = ReleaseLogFollower::new(Hash32::of(b"root"));
        let n = MAX_FORK_SIGNERS * 2;
        for i in 0..n {
            f.alarm(fork(i as u64, &format!("s{i}")));
        }
        // A key already counted this drain keeps being counted.
        f.alarm(fork(9_999, "s0"));
        let d = f.drain_alarms();
        assert_eq!(d.total, n as u64 + 1);
        assert_eq!(d.forks.len(), MAX_PENDING_FORK_ALARMS);
        assert_eq!(d.single_signer_forks.len(), MAX_FORK_SIGNERS);
        assert_eq!(d.single_signer_forks[&id("s0")], 2);
    }

    #[test]
    fn formats_69_6_fork_grouping_holds_at_most_max_fork_signers_keys() {
        let f = ReleaseLogFollower::new(Hash32::of(b"root"));
        let mut next = 0;
        while next < MAX_FORK_SIGNERS {
            for _ in 0..MAX_PENDING_FORK_ALARMS {
                f.alarm(fork(next as u64, &format!("s{next}")));
                next += 1;
            }
            f.drain_alarms();
        }
        // Every slot is taken: a new key's fork is only counted in `total`.
        f.alarm(fork(1, "one-too-many"));
        let d = f.drain_alarms();
        assert_eq!(d.total, 1);
        assert!(d.forks.is_empty() && d.single_signer_forks.is_empty());
    }
}
