//! Everything the rule-book and record code needs: the ports, the box's configuration (keys hosts,
//! mode C rule-book keys), and the per-process state shared by rule books and identity/key chains
//! (heads seen, stops).
//!
//! Stops (FORMATS §17.3, §19, §27.2, §32.2): a detected stop is enforced in memory at once. The box
//! then reads the release log afresh and writes `TenantStopped` / `ChainStopped` carrying that
//! read's `log_seq`; if the read or the write fails the subject stays refused and both are retried
//! at the next use. At first use of a subject the box reads its own ledger records; a recorded stop
//! holds until the release log carries an `on_switch` with the matching scope and seq > `log_seq`.
//! No clocks are compared.

use crate::error::{RuleBookError, Stop};
use crate::ports::*;
use pb_formats::api::HeadOwner;
use pb_formats::record::{RecordBody, RecordHead};
use pb_formats::releaselog::SwitchScope;
use pb_formats::{Hash32, IdentityId, TenantId};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// What a stop applies to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Subject {
    Tenant(TenantId),
    Identity(Hash32),
    /// (key_ref, owner identity): key heads and stops live in the owner's ledger stream (§19.7).
    Key(Hash32, IdentityId),
}

impl Subject {
    /// Ledger `RecordHead.chain` name and id.
    pub fn chain(&self) -> (&'static str, &Hash32) {
        match self {
            Subject::Tenant(t) => ("rulebook", t),
            Subject::Identity(i) => ("identity", i),
            Subject::Key(k, _) => ("key", k),
        }
    }

    /// Whose ledger stream holds this subject's heads and stops (§19.7).
    pub fn owner(&self) -> HeadOwner {
        match self {
            Subject::Tenant(t) => HeadOwner::Tenant(t.clone()),
            Subject::Identity(i) | Subject::Key(_, i) => HeadOwner::Identity(i.clone()),
        }
    }

    /// The release-log scope whose `on_switch` clears a stop of this subject (§19.2).
    pub fn scope(&self) -> SwitchScope {
        match self {
            Subject::Tenant(t) => SwitchScope::Tenant { tenant: t.clone() },
            Subject::Identity(i) => SwitchScope::Identity {
                identity: i.clone(),
            },
            Subject::Key(k, _) => SwitchScope::Account { key_ref: k.clone() },
        }
    }
}

#[derive(Clone, Debug)]
struct StopState {
    /// Distinguishes successive stops of one subject: a clear removes only the stop it checked.
    generation: u64,
    stop: Stop,
    /// The release-log seq the stop was taken at (§27.2); None until a fresh read succeeded.
    log_seq: Option<u64>,
    /// Whether the stop record reached the ledger (or is queued / dropped there; never resent).
    recorded: bool,
}

pub struct Env<S, C, V, B, L, W, X> {
    pub store: S,
    pub cipher: C,
    pub verifier: V,
    pub box_keys: B,
    pub ledger: L,
    pub writer: W,
    pub switches: X,
    /// FORMATS §13.5: the keys hosts this box serves (the mode A host).
    pub keys_hosts: BTreeSet<String>,
    /// FORMATS §27.1: mode C keys host → that tenant's rule-book KMS key ARN. Configuration covered
    /// by PCRs; the only mode C keys KMS is ever asked to decrypt under.
    pub mode_c_rulebook_keys: BTreeMap<String, String>,
    /// FORMATS §52.7: the door's egress IPs (image configuration); a key's reported IP lock must be
    /// exactly this set.
    pub door_ips: BTreeSet<String>,
    pub(crate) seen_heads: Mutex<BTreeMap<(String, Hash32), u64>>,
    stops: Mutex<BTreeMap<Subject, StopState>>,
    generations: AtomicU64,
    views: Mutex<BTreeMap<Subject, LedgerView>>,
    pub(crate) retention: Mutex<crate::retention::RetentionState>,
}

fn poisoned<T>(_: T) -> RuleBookError {
    RuleBookError::Internal("lock poisoned".into())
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
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: S,
        cipher: C,
        verifier: V,
        box_keys: B,
        ledger: L,
        writer: W,
        switches: X,
        keys_hosts: BTreeSet<String>,
    ) -> Result<Self, String> {
        check_mode_a_keys(&cipher.mode_a_arns(), &cipher.mode_a_arn())?;
        Ok(Env {
            store,
            cipher,
            verifier,
            box_keys,
            ledger,
            writer,
            switches,
            keys_hosts,
            mode_c_rulebook_keys: BTreeMap::new(),
            door_ips: BTreeSet::new(),
            seen_heads: Mutex::new(BTreeMap::new()),
            stops: Mutex::new(BTreeMap::new()),
            generations: AtomicU64::new(1),
            views: Mutex::new(BTreeMap::new()),
            retention: Mutex::new(Default::default()),
        })
    }

    /// Configure mode C tenants (§27.1): keys host → rule-book KMS key ARN. Each host must also
    /// be one of `keys_hosts`.
    pub fn with_mode_c_rulebook_keys(
        mut self,
        keys: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        for (host, arn) in &keys {
            if !self.keys_hosts.contains(host) {
                return Err(format!(
                    "mode C keys host {host} is not one of the served keys hosts"
                ));
            }
            if !is_kms_key_arn(arn) {
                return Err(format!(
                    "mode C key for {host} is not a KMS key ARN (arn:aws:kms:<region>:<account>:key/<id>)"
                ));
            }
            // A mode C key equal to a mode A key would quietly make the tenant a box-key tenant.
            if self.cipher.mode_a_arns().contains(arn) {
                return Err(format!("mode C key for {host} is a mode A key"));
            }
        }
        self.mode_c_rulebook_keys = keys;
        Ok(self)
    }

    /// Configure the door's egress IPs (§52.7). Each must parse as an IP address.
    pub fn with_door_ips(mut self, ips: BTreeSet<String>) -> Result<Self, String> {
        for ip in &ips {
            if ip.parse::<std::net::IpAddr>().is_err() {
                return Err(format!("door IP {ip} is not an IP address"));
            }
        }
        self.door_ips = ips;
        Ok(self)
    }

    fn next_generation(&self) -> u64 {
        self.generations.fetch_add(1, Ordering::SeqCst)
    }

    /// The ledger's view of a subject, read once per process (start / first use, §17.3).
    pub(crate) async fn first_view(&self, subject: &Subject) -> Result<LedgerView, RuleBookError> {
        if let Some(v) = self.views.lock().map_err(poisoned)?.get(subject) {
            return Ok(v.clone());
        }
        let (chain, id) = subject.chain();
        let view = self
            .ledger
            .view(chain, id, &subject.owner())
            .await
            .map_err(crate::error::dependency_error)?;
        if let Some(rs) = &view.stop {
            let mut stops = self.stops.lock().map_err(poisoned)?;
            let generation = self.next_generation();
            // §32.2: a stop record with log_seq 0 is refused as a clearing reference. The stop
            // itself still holds (fail closed); it is re-recorded with a fresh log_seq.
            let valid = rs.log_seq >= 1;
            stops.entry(subject.clone()).or_insert(StopState {
                generation,
                stop: Stop {
                    reason: rs.reason,
                    version: view.head.unwrap_or(0),
                    detail: "recorded in the ledger".into(),
                },
                log_seq: valid.then_some(rs.log_seq),
                recorded: valid,
            });
        }
        // Nothing is kept for a subject the ledger has no record of: anybody can name one. It is read again next time.
        if view != LedgerView::default() {
            self.views
                .lock()
                .map_err(poisoned)?
                .insert(subject.clone(), view.clone());
        }
        Ok(view)
    }

    /// Drop the cached ledger view so the next use reads the ledger again (§71.14: a record that
    /// had not landed yet may have since). Stops already taken from the view stay in force: they
    /// live in `stops`, which a fresh view only adds to.
    pub(crate) fn forget_view(&self, subject: &Subject) {
        if let Ok(mut m) = self.views.lock() {
            m.remove(subject);
        }
    }

    /// After a head record reached the ledger: raise the cached ledger head (§21).
    pub(crate) fn bump_view_head(&self, subject: &Subject, seq: u64) {
        if let Ok(mut m) = self.views.lock() {
            let v = m.entry(subject.clone()).or_default();
            v.head = Some(v.head.unwrap_or(0).max(seq));
        }
    }

    /// Refuse if the subject is stopped and not cleared. Retries an unrecorded stop's record.
    pub(crate) async fn guard(&self, subject: &Subject) -> Result<(), RuleBookError> {
        self.first_view(subject).await?;
        let state = self.stops.lock().map_err(poisoned)?.get(subject).cloned();
        let Some(state) = state else { return Ok(()) };
        let log_seq = match (state.recorded, state.log_seq) {
            (true, Some(s)) => s,
            _ => {
                self.record_stop(subject, &state).await;
                return Err(self.stopped(subject, state.stop));
            }
        };
        let cleared = self
            .switches
            .on_switch_after(&subject.scope(), log_seq)
            .await
            .map_err(RuleBookError::S3Unavailable)?;
        if !cleared {
            return Err(self.stopped(subject, state.stop));
        }
        let mut m = self.stops.lock().map_err(poisoned)?;
        // Remove only the stop that was checked: a new stop raised meanwhile stays in force.
        if m.get(subject).map(|s| s.generation) == Some(state.generation) {
            m.remove(subject);
            Ok(())
        } else {
            let s = m.get(subject).map(|s| s.stop.clone()).unwrap_or(state.stop);
            Err(self.stopped(subject, s))
        }
    }

    fn stopped(&self, subject: &Subject, stop: Stop) -> RuleBookError {
        match subject {
            Subject::Tenant(t) => RuleBookError::TenantStopped {
                tenant: t.clone(),
                stop,
            },
            Subject::Identity(id) | Subject::Key(id, _) => RuleBookError::RecordChainBroken {
                subject: id.clone(),
                stop,
            },
        }
    }

    /// §27.2: take `log_seq` from a fresh release-log read (once), then write the stop record.
    /// Failures leave the stop in force for a retry at the next use.
    async fn record_stop(&self, subject: &Subject, state: &StopState) {
        let log_seq = match state.log_seq {
            Some(s) => s,
            None => match self.switches.latest_seq().await {
                Ok(s) if s >= 1 => {
                    self.update(subject, state.generation, |st| st.log_seq = Some(s));
                    s
                }
                _ => return,
            },
        };
        let stop = &state.stop;
        let (tenant, identity, body) = match subject {
            Subject::Tenant(t) => (
                Some(t),
                None,
                RecordBody::TenantStopped {
                    tenant: t.clone(),
                    reason: stop.reason,
                    version: stop.version,
                    log_seq,
                },
            ),
            Subject::Identity(i) => (
                None,
                Some(i),
                RecordBody::ChainStopped {
                    head: RecordHead {
                        chain: "identity".into(),
                        id: i.clone(),
                        seq: stop.version,
                    },
                    reason: stop.reason,
                    log_seq,
                },
            ),
            Subject::Key(k, owner) => (
                None,
                Some(owner),
                RecordBody::ChainStopped {
                    head: RecordHead {
                        chain: "key".into(),
                        id: k.clone(),
                        seq: stop.version,
                    },
                    reason: stop.reason,
                    log_seq,
                },
            ),
        };
        match self.writer.write(tenant, identity, body).await {
            // Landed, or queued (it will land unchanged): recorded.
            Ok(()) | Err(WriteError::Queued) => {
                self.update(subject, state.generation, |st| st.recorded = true)
            }
            // Dropped (it will never land) or failed: the stop stays in force and unrecorded, and
            // is written again at the next use (a dropped stop must not count).
            Err(WriteError::Dropped(_)) | Err(WriteError::Failed(_)) => {}
        }
    }

    fn update(&self, subject: &Subject, generation: u64, f: impl FnOnce(&mut StopState)) {
        if let Ok(mut m) = self.stops.lock() {
            if let Some(s) = m.get_mut(subject).filter(|s| s.generation == generation) {
                f(s);
            }
        }
    }

    /// Turn a newly detected problem into a stop in force at once, then record it (§19.1, §27.2).
    pub(crate) async fn stop(&self, subject: &Subject, stop: Stop) -> RuleBookError {
        // The same stop already in force: nothing new to record. Anything else (including a stop
        // that is being cleared concurrently) becomes a new generation and is recorded.
        let state = match self.stops.lock() {
            Ok(mut m) => {
                if m.get(subject).is_some_and(|s| s.stop == stop) {
                    None
                } else {
                    let st = StopState {
                        generation: self.next_generation(),
                        stop: stop.clone(),
                        log_seq: None,
                        recorded: false,
                    };
                    m.insert(subject.clone(), st.clone());
                    Some(st)
                }
            }
            Err(_) => return RuleBookError::Internal("lock poisoned".into()),
        };
        if let Some(st) = state {
            self.record_stop(subject, &st).await;
        }
        self.stopped(subject, stop)
    }

    /// The stop in force for a subject in this process, if any.
    pub fn stop_of(&self, subject: &Subject) -> Option<Stop> {
        self.stops.lock().ok()?.get(subject).map(|s| s.stop.clone())
    }

    /// How many subjects (funds, identities, keys) this process keeps something for.
    pub fn kept(&self) -> usize {
        let views = self.views.lock().map_or(0, |m| m.len());
        let stops = self.stops.lock().map_or(0, |m| m.len());
        let heads = self.seen_heads.lock().map_or(0, |m| m.len());
        views.max(stops).max(heads)
    }

    /// Whether the stop for this subject has been recorded in the ledger.
    pub fn stop_recorded(&self, subject: &Subject) -> bool {
        self.stops
            .lock()
            .ok()
            .and_then(|m| m.get(subject).map(|s| s.recorded))
            .unwrap_or(false)
    }
}

/// A KMS key ARN in its one canonical form, `arn:aws:kms:<region>:<12-digit account>:key/<id>`:
/// never an alias. The shared definition (pb-formats, §71.17/§71.18), so the box, the release tool
/// and box-eif agree on it.
pub(crate) fn is_kms_key_arn(s: &str) -> bool {
    pb_formats::releaselog::is_kms_key_arn(s)
}

/// §71.15 / §71.17, checked when the box is configured, in every build (never a
/// debug_assert): the image's mode A list passes the shared check (non-empty, only KMS key ARNs,
/// no duplicates), and its last entry is the key new versions are encrypted under.
pub(crate) fn check_mode_a_keys(list: &[String], newest: &str) -> Result<(), String> {
    use pb_formats::releaselog::{check_mode_a_kms_arns, ModeAListError as E};
    check_mode_a_kms_arns(list, None).map_err(|e| match e {
        E::Empty => "the mode A rule-book key list is empty".to_string(),
        E::NotAKeyArn(a) => format!("mode A key {a} is not a KMS key ARN"),
        E::Duplicate(a) => format!("the mode A rule-book key list holds a key twice: {a}"),
        other => format!("the mode A rule-book key list is refused: {other:?}"),
    })?;
    if list.last().map(String::as_str) != Some(newest) {
        return Err("the mode A encrypt key is not the last entry of the mode A key list".into());
    }
    Ok(())
}
