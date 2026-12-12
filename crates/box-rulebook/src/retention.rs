//! Retention of chain objects (FORMATS §51; SPEC "Rule books → Retention").
//!
//! Objects are written with the bucket's default retention (no header). When the box accepts or
//! adopts number N+1 of a rule-book, identity or key chain, it extends N's retain-until to
//! `max(current, now + 10 years)`. The head in force is extended to `now + 10 years` whenever
//! less than a year is left, so nothing in force can lapse. Failures never fail the caller (N+1
//! is durable and in force); the adapter alarms on every failure and box-rulebook retries at
//! every maintenance pass. `now` is always the caller's trusted now (§47).

use crate::env::Env;
use crate::ports::*;
use pb_formats::UnixMillis;
use std::collections::{BTreeMap, BTreeSet};

/// 10 years, as days (leap days included generously).
pub const TEN_YEARS_MS: i64 = 3_653 * 24 * 60 * 60 * 1000;
/// A head in force with less than this left is extended.
pub const ONE_YEAR_MS: i64 = 365 * 24 * 60 * 60 * 1000;

/// An exact object version.
pub(crate) type ObjectRef = (String, String);

#[derive(Default)]
pub(crate) struct RetentionState {
    /// Replaced versions still to be extended to now + 10 years.
    replaced: BTreeSet<ObjectRef>,
    /// The version in force per chain (by S3 prefix).
    heads: BTreeMap<String, ObjectRef>,
    /// The version the head replaced (N−1) per chain (by its key's folder): checked and, when
    /// short, extended at every pass (§67.4), so a failed extension is simply retried.
    preds: BTreeMap<String, ObjectRef>,
    /// Predecessors displaced from `preds` by a newer head before a pass confirmed them: checked
    /// like `preds` until one succeeds.
    displaced: BTreeSet<ObjectRef>,
    /// retain-until values this process has read or set.
    known: BTreeMap<ObjectRef, UnixMillis>,
}

impl<S, C, V, B, L, W, X> Env<S, C, V, B, L, W, X>
where
    S: ObjectStore,
    C: TenantCipher,
    V: StatementVerifier,
    B: BoxKeys,
    L: LedgerReader,
    W: RecordWriter,
    X: SwitchReader,
{
    /// `key`@`version_id` was replaced by a newer number: extend it at the next pass.
    pub(crate) fn note_replaced(&self, key: &str, version_id: &str) {
        if let Ok(mut r) = self.retention.lock() {
            r.replaced.insert((key.to_string(), version_id.to_string()));
            let folder = key.rsplit_once('/').map_or(key, |(f, _)| f).to_string();
            let new = (key.to_string(), version_id.to_string());
            if let Some(old) = r.preds.insert(folder, new.clone()) {
                if old != new {
                    r.displaced.insert(old);
                }
            }
        }
    }

    /// At a load: `key`@`version_id` is the version the head replaced (N−1). Checked at every pass and
    /// extended only while short (§67.4), so repeated loads cost no extra retention calls (test
    /// review of 856d0ba); adoption and writes use [`Self::note_replaced`] (extend once to now+10y).
    pub(crate) fn note_pred(&self, key: &str, version_id: &str) {
        if let Ok(mut r) = self.retention.lock() {
            let folder = key.rsplit_once('/').map_or(key, |(f, _)| f).to_string();
            let new = (key.to_string(), version_id.to_string());
            if let Some(old) = r.preds.insert(folder, new.clone()) {
                if old != new {
                    r.displaced.insert(old);
                }
            }
        }
    }

    /// `key`@`version_id` is the version in force of the chain under `prefix`.
    pub(crate) fn note_head(&self, prefix: &str, key: &str, version_id: &str) {
        if let Ok(mut r) = self.retention.lock() {
            r.heads.insert(
                prefix.to_string(),
                (key.to_string(), version_id.to_string()),
            );
        }
    }

    /// Versions still waiting for an extension (for box-main's health view and tests).
    pub fn retention_backlog(&self) -> usize {
        self.retention.lock().map(|r| r.replaced.len()).unwrap_or(0)
    }

    async fn extend(&self, obj: &ObjectRef, until: UnixMillis) -> bool {
        let known = self
            .retention
            .lock()
            .ok()
            .and_then(|r| r.known.get(obj).copied());
        if known.is_some_and(|k| k >= until) {
            return true;
        }
        match self.store.extend_retention(&obj.0, &obj.1, until).await {
            Ok(()) => {
                if let Ok(mut r) = self.retention.lock() {
                    let e = r.known.entry(obj.clone()).or_insert(until);
                    *e = (*e).max(until);
                }
                true
            }
            // The adapter has alarmed; retried at the next pass.
            Err(_) => false,
        }
    }

    /// One maintenance pass (§51): extend every replaced version and every head with less than a
    /// year left. Best effort: failures stay queued and are retried at the next pass.
    pub async fn maintain_retention(&self, now: UnixMillis) {
        let until = now.saturating_add(TEN_YEARS_MS);
        #[allow(clippy::type_complexity)]
        let (replaced, heads, preds, displaced): (
            Vec<ObjectRef>,
            Vec<ObjectRef>,
            Vec<ObjectRef>,
            Vec<ObjectRef>,
        ) = match self.retention.lock() {
            Ok(r) => (
                r.replaced.iter().cloned().collect(),
                r.heads.values().cloned().collect(),
                r.preds.values().cloned().collect(),
                r.displaced.iter().cloned().collect(),
            ),
            Err(_) => return,
        };
        for obj in replaced {
            if self.extend(&obj, until).await {
                if let Ok(mut r) = self.retention.lock() {
                    r.replaced.remove(&obj);
                }
            }
        }
        // §67.4: the head's predecessor at every pass, extended while it has less than 9 years
        // left (a replaced version is set to now + 10 years); the head while it has less than 1.
        for obj in preds {
            self.keep_at_least(&obj, now.saturating_add(TEN_YEARS_MS - ONE_YEAR_MS), until)
                .await;
        }
        for obj in displaced {
            if self
                .keep_at_least(&obj, now.saturating_add(TEN_YEARS_MS - ONE_YEAR_MS), until)
                .await
            {
                if let Ok(mut r) = self.retention.lock() {
                    r.displaced.remove(&obj);
                }
            }
        }
        for obj in heads {
            self.keep_at_least(&obj, now.saturating_add(ONE_YEAR_MS), until)
                .await;
        }
    }

    /// Extend `obj` to `until` when its retain-until is before `floor`. A retain-until that cannot
    /// be read is treated as short and extended anyway (§67.4): compliance mode only
    /// lengthens, and the `known` cache keeps it to one call per object per process.
    /// True when `obj` is known to be kept until at least `floor` (already, or extended now).
    async fn keep_at_least(&self, obj: &ObjectRef, floor: UnixMillis, until: UnixMillis) -> bool {
        let known = self
            .retention
            .lock()
            .ok()
            .and_then(|r| r.known.get(obj).copied());
        let current = match known {
            Some(k) => Some(k),
            None => match self.store.retain_until(&obj.0, &obj.1).await {
                Ok(v) => {
                    if let (Some(v), Ok(mut r)) = (v, self.retention.lock()) {
                        r.known.insert(obj.clone(), v);
                    }
                    v
                }
                Err(_) => None,
            },
        };
        if matches!(current, Some(c) if c >= floor) {
            return true;
        }
        self.extend(obj, until).await
    }
}
