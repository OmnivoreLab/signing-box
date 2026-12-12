//! Statement replay claims (FORMATS 5.6, 13.2, 20.3), backing keys-passkeys' `NonceLedger`
//! (agreed with caphub-keys-passkeys). box-main wraps these calls in its `NonceLedger` impl, so
//! neither crate depends on the other.
//!
//! - A claim on `(identity, statement_hash)` is atomic: at most one caller ever gets `Ok(true)`,
//!   including concurrent callers in this boot. The set lives in memory for this boot, so a ledger
//!   operator cannot hide a claim by withholding records.
//! - Each entry lives until its statement can no longer pass the freshness check (`issued_at` + 5
//!   min; for seeded acceptances `at` + 10 min). The claim re-checks freshness with the same clock
//!   reading it prunes with, and refuses while the clock is behind the newest reading it has seen,
//!   so a host that steps the enclave clock cannot make the set forget a claim.
//! - After a restart the set is not ready (every claim → `Err`) until box-main seeds it from this
//!   box's own verified `StatementAccepted` records (backfilled ones included) and calls
//!   [`Recorder::mark_replay_ready_after_seed`]. A genuine first boot calls
//!   [`Recorder::mark_replay_ready_first_boot`] instead.
//! - The halted check is best-effort (the recorder can halt right after it): the FORMATS 21.1
//!   guarantee comes from the `StatementAccepted` write that must follow, which fails closed.
//! - Size is capped; at the cap, claims fail closed. Call `claim_statement` only after the
//!   statement's signature verified, so unauthenticated input cannot fill the set.

use crate::ledger::{Clock, LedgerWriter};
use crate::recorder::Recorder;
use pb_formats::record::{BoxRecord, RecordBody};
use pb_formats::{Hash32, IdentityId, UnixMillis};
use std::collections::{BTreeSet, HashMap};

/// FORMATS 5.6: a statement is fresh while `|now − issued_at| ≤ 5 min`.
pub const FRESHNESS_MS: i64 = 5 * 60 * 1000;
/// How far back a still-valid statement's earlier acceptance can lie (20.3: `not_before =
/// issued_at − 5 min`, and every acceptance is within ±5 minutes of `issued_at`).
pub const REPLAY_WINDOW_MS: i64 = 2 * FRESHNESS_MS;
/// At most this many live claims; at the cap every new claim fails closed.
pub const MAX_REPLAY_CLAIMS: usize = 100_000;
/// A clock reading this far behind the newest one seen makes claims fail closed.
pub const CLOCK_STEP_BACK_TOLERANCE_MS: i64 = 2_000;

/// The box cannot tell whether the statement was already accepted; the statement is refused
/// (box-main maps it to keys-passkeys' `ReplayCheckUnavailable` → 503 `LedgerUnavailable`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayUnavailable;

impl std::fmt::Display for ReplayUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("replay check unavailable")
    }
}
impl std::error::Error for ReplayUnavailable {}

type Key = (IdentityId, Hash32);

#[derive(Clone, Copy)]
struct Entry {
    expiry: UnixMillis,
    /// Came from seeding (an acceptance of a previous boot): never released.
    seeded: bool,
}

pub(crate) struct ReplayState {
    ready: bool,
    /// When the recorder was created: the earliest an unseeded set can vouch for.
    booted_at: UnixMillis,
    /// Acceptances at or after this time are known (seeded or claimed this boot).
    covered_from: Option<UnixMillis>,
    newest_now: UnixMillis,
    entries: HashMap<Key, Entry>,
    by_expiry: BTreeSet<(UnixMillis, Key)>,
}

impl ReplayState {
    pub(crate) fn new(booted_at: UnixMillis) -> Self {
        ReplayState {
            ready: false,
            booted_at,
            covered_from: None,
            newest_now: booted_at,
            entries: HashMap::new(),
            by_expiry: BTreeSet::new(),
        }
    }

    fn insert(&mut self, key: Key, expiry: UnixMillis, seeded: bool) -> bool {
        if let Some(old) = self.entries.get(&key).copied() {
            if old.expiry >= expiry {
                return false;
            }
            self.by_expiry.remove(&(old.expiry, key.clone()));
        }
        let new = !self.entries.contains_key(&key);
        self.by_expiry.insert((expiry, key.clone()));
        self.entries.insert(key, Entry { expiry, seeded });
        new
    }

    fn prune(&mut self, now: UnixMillis) {
        while let Some((expiry, key)) = self.by_expiry.first().cloned() {
            if expiry >= now {
                break;
            }
            self.by_expiry.pop_first();
            self.entries.remove(&key);
        }
    }
}

impl<W: LedgerWriter, C: Clock> Recorder<W, C> {
    /// Claim `(identity, statement_hash)`. `Ok(true)`: newly claimed, go ahead. `Ok(false)`:
    /// already claimed or accepted. `Err`: the box cannot tell, so the statement is refused.
    /// `not_before` = `issued_at − 5 min` (as keys-passkeys' `NonceLedger::claim` passes it).
    pub fn claim_statement(
        &self,
        identity: &IdentityId,
        statement_hash: &Hash32,
        not_before: UnixMillis,
    ) -> Result<bool, ReplayUnavailable> {
        if self.health().halted {
            return Err(ReplayUnavailable);
        }
        let now = self.now_millis();
        let mut state = self.replay_state();
        if !state.ready {
            return Err(ReplayUnavailable);
        }
        if now
            < state
                .newest_now
                .saturating_sub(CLOCK_STEP_BACK_TOLERANCE_MS)
        {
            return Err(ReplayUnavailable);
        }
        state.newest_now = state.newest_now.max(now);
        // Freshness again, with the clock reading used for pruning (FORMATS 5.6).
        let issued_at = not_before.saturating_add(FRESHNESS_MS);
        if (i128::from(now) - i128::from(issued_at)).abs() > i128::from(FRESHNESS_MS) {
            return Err(ReplayUnavailable);
        }
        // An earlier acceptance at or after not_before must be known to the set.
        if state.covered_from.is_none_or(|from| not_before < from) {
            return Err(ReplayUnavailable);
        }
        // Prune only what is stale for every clock reading still accepted (down to newest − tolerance):
        // pruning at `now` would drop entries a slightly earlier accepted reading still needs.
        let floor = state
            .newest_now
            .saturating_sub(CLOCK_STEP_BACK_TOLERANCE_MS);
        state.prune(floor);
        let key = (identity.clone(), statement_hash.clone());
        if state.entries.contains_key(&key) {
            return Ok(false);
        }
        if state.entries.len() >= MAX_REPLAY_CLAIMS {
            return Err(ReplayUnavailable);
        }
        state.insert(key, issued_at.saturating_add(FRESHNESS_MS), false);
        Ok(true)
    }

    /// Give back a claim whose S3 write was **definitely** refused (after the FORMATS 21.1
    /// re-read), so the user can retry. Never call it once S3 holds the object. Acceptances
    /// seeded from a previous boot are never released.
    pub fn release_statement(&self, identity: &IdentityId, statement_hash: &Hash32) {
        let mut state = self.replay_state();
        let key = (identity.clone(), statement_hash.clone());
        if let Some(entry) = state.entries.get(&key).copied() {
            if !entry.seeded {
                state.entries.remove(&key);
                state.by_expiry.remove(&(entry.expiry, key));
            }
        }
    }

    /// Seed the set after a restart with this box's own `StatementAccepted` records whose `at` is
    /// at or after `window_start` (use `now − REPLAY_WINDOW_MS`). The records must already be
    /// verified (`verify_record` against a pin); other record kinds are ignored. Returns how many
    /// statements were added. May be called several times; the set then vouches only from the
    /// latest `window_start` given (fail closed). Refused once the set is ready.
    pub fn seed_accepted_statements<'a>(
        &self,
        records: impl IntoIterator<Item = &'a BoxRecord>,
        window_start: UnixMillis,
    ) -> Result<usize, ReplayUnavailable> {
        let mut state = self.replay_state();
        if state.ready {
            return Err(ReplayUnavailable);
        }
        state.covered_from = Some(
            state
                .covered_from
                .map_or(window_start, |from| from.max(window_start)),
        );
        let mut added = 0;
        for record in records {
            if record.at < window_start {
                continue;
            }
            if let RecordBody::StatementAccepted {
                statement_hash,
                identity,
                ..
            } = &record.body
            {
                // Fresh until at most `at` + 10 min (its issued_at is within 5 min of `at`).
                let key = (identity.clone(), statement_hash.clone());
                if state.insert(key, record.at.saturating_add(REPLAY_WINDOW_MS), true) {
                    added += 1;
                }
            }
        }
        Ok(added)
    }

    /// Open the set after [`Self::seed_accepted_statements`]. Refused if nothing was seeded: a
    /// restart that skips seeding must not accept replays of the previous boot.
    pub fn mark_replay_ready_after_seed(&self) -> Result<(), ReplayUnavailable> {
        let mut state = self.replay_state();
        if state.covered_from.is_none() {
            return Err(ReplayUnavailable);
        }
        state.ready = true;
        Ok(())
    }

    /// Open the set on a deployment's very first boot (the ledger knows no previous boot): nothing
    /// could have been accepted before, so any fresh statement may be claimed.
    pub fn mark_replay_ready_first_boot(&self) {
        let mut state = self.replay_state();
        let from = state.booted_at.saturating_sub(REPLAY_WINDOW_MS);
        state.covered_from = Some(state.covered_from.map_or(from, |c| c.max(from)));
        state.ready = true;
    }
}

impl ReplayState {
    /// The newest clock reading any claim used (at least the boot time).
    pub(crate) fn newest_reading(&self) -> UnixMillis {
        self.newest_now
    }
}
