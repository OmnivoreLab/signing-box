//! Build, sign and write the box's records. A record "counts" only once the ledger confirmed it
//! (FORMATS.md sections 8 and 14, SPEC "Proof Ledger").
//!
//! Sequence (FORMATS 14): every record carries this boot's `boot_id` and a gap-free `seq`. A seq is
//! taken only together with a successful signature, so signing never leaves a gap. A record whose
//! write fails is kept, in order, in a pending queue and written again (on every later commit and
//! by [`Recorder::flush_pending`]), so a ledger outage leaves no permanent gap either. The ledger
//! de-duplicates by record hash, so re-sending is safe.

use crate::key::{KeyError, RecordKey};
use crate::ledger::{Clock, LedgerError, LedgerWriter};
use crate::validate;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use pb_formats::canonical::{canonical_hash, CanonicalError};
use pb_formats::keys::KeyVerification;
use pb_formats::order::{OrderOutcome, OrderRequest, OrderResponse, RefusalReason};
use pb_formats::record::{BoxRecord, Decision, KmsOp, RecordBody, RecordHead, StopReason};
use pb_formats::{B64u, Decimal, Hash32, IdentityId, KeyRef, TenantId, UnixMillis, FORMAT_VERSION};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// The last valid release-log seq from a fresh read made after a stop decision (FORMATS 27.2;
/// `>= 1`, 32.2). A newtype so it can never be swapped with a rule-book version or another `u64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LogSeq(pub u64);

/// Length of `boot_id` in bytes (FORMATS 14).
pub const BOOT_ID_LEN: usize = 16;
/// Once this many records wait for the ledger, no new optional record (approvals, balances,
/// statements, refusals before approval, …) is created: the action is refused with
/// `LedgerUnavailable`. Must-keep records (a KMS call, an order sent or rejected by the exchange,
/// a refusal after approval) are always kept, because they describe something that already
/// happened; with no new approvals their number is bounded by the orders already in flight.
/// The cap is soft: concurrent callers that pass the check together can exceed it by their number.
pub const MAX_PENDING_OPTIONAL: usize = 1024;
/// While the ledger answered "unreachable" less than this long ago, `commit` does not first try to
/// write the queue again (the box's timer does, via [`Recorder::flush_pending`]).
pub const FLUSH_BACKOFF_MS: i64 = 1_000;

#[derive(Debug)]
pub enum RecordError {
    /// The caller passed something that must never be recorded (bad hash, empty AWS request id,
    /// …). A box bug: the action is refused.
    Invalid(&'static str),
    Encoding(CanonicalError),
    Key(KeyError),
    /// Signed, but the ledger did not confirm it. The action is refused with `LedgerUnavailable`.
    /// The record itself stays inside the recorder's queue and is written later; callers get only
    /// its hash, never the signed record (so it cannot leak out of the box through a log).
    Ledger {
        record_hash: Hash32,
        error: LedgerError,
    },
    /// The ledger has been down long enough that the pending queue is full; nothing was created.
    Backlog,
    /// The ledger refused a record outright (not "unavailable"): the recorder takes no new
    /// optional records until the box restarts. Nothing was created.
    Halted,
}

impl RecordError {
    /// The record was signed and is queued: it will be retried until the ledger takes it, with the
    /// `at` / `seq` / hash in the error. Callers must not re-send it (that would sign a second
    /// record with a new seq). True only for a transient ledger failure; a final ledger answer
    /// (stream closed, refused, bad receipt) drops the record instead (see [`LedgerError`]).
    pub fn is_queued(&self) -> bool {
        matches!(self, RecordError::Ledger { error, .. } if error.is_transient())
    }

    /// The refusal reason for a recording failure: `LedgerUnavailable` when the ledger cannot take
    /// the record (FORMATS 8, 14), `Internal` for a box fault.
    ///
    /// On the order path (FORMATS 23.2) this is only half the answer: if **no** record for the
    /// order exists (neither a check's `refused` nor the `approved` could be written), the box
    /// answers HTTP 503 `ApiError{LedgerUnavailable}` and does nothing; a `refused`
    /// `LedgerUnavailable` answer is given only when `approved` exists and the `KmsCall` write
    /// failed. After a failed `approved` this recorder still queues a compensating refusal, because
    /// an ambiguous write may have landed.
    pub fn refusal(&self) -> RefusalReason {
        match self {
            RecordError::Ledger { .. } | RecordError::Backlog | RecordError::Halted => {
                RefusalReason::LedgerUnavailable
            }
            _ => RefusalReason::Internal,
        }
    }
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordError::Invalid(what) => write!(f, "refusing to record: {what}"),
            RecordError::Encoding(e) => write!(f, "canonical encoding failed: {e:?}"),
            RecordError::Key(e) => write!(f, "record signing failed: {e}"),
            RecordError::Ledger { error, .. } => write!(f, "{error}"),
            RecordError::Backlog => f.write_str("ledger backlog full"),
            RecordError::Halted => f.write_str("recorder halted after the ledger refused a record"),
        }
    }
}
impl std::error::Error for RecordError {}

/// A record the ledger confirmed.
#[derive(Clone, Debug, PartialEq)]
pub struct Committed {
    pub record: BoxRecord,
    /// Canonical hash of the signed record (`BoxRecord::hash()`).
    pub record_hash: Hash32,
}

impl Committed {
    /// The order API answer for a final `sent` / `refused` decision record; `None` otherwise
    /// (an `approved` record is not an answer by itself).
    pub fn order_response(&self) -> Option<OrderResponse> {
        order_response_for(&self.record, &self.record_hash)
    }
}

fn order_response_for(record: &BoxRecord, record_hash: &Hash32) -> Option<OrderResponse> {
    match &record.body {
        RecordBody::OrderDecision {
            request_id,
            decision,
            ..
        } => {
            let outcome = match decision {
                Decision::Sent { exchange_order_id } => OrderOutcome::Sent {
                    exchange_order_id: exchange_order_id.clone(),
                },
                Decision::Refused { refusal } => OrderOutcome::Refused {
                    refusal: refusal.clone(),
                },
                Decision::Approved { .. } => return None,
            };
            Some(OrderResponse {
                v: FORMAT_VERSION,
                request_id: request_id.clone(),
                outcome,
                record_hash: record_hash.clone(),
            })
        }
        _ => None,
    }
}

/// Records that describe something irreversible that already happened, and so are never refused
/// for backlog: a KMS call, an order the exchange took or rejected, a tenant or chain stop
/// (FORMATS 19.1: written before the stop takes effect, retried if it fails), and a chain head
/// written after its S3 object (FORMATS 21.1: `StatementAccepted { head: Some }`,
/// `EnforcingVersion`). Refusals after an approval are kept too; they come through
/// [`Recorder::order_refused_after_approval`].
fn must_keep(body: &RecordBody) -> bool {
    matches!(
        body,
        RecordBody::KmsCall { .. }
            | RecordBody::TenantStopped { .. }
            | RecordBody::ChainStopped { .. }
            | RecordBody::StatementAccepted { head: Some(_), .. }
            | RecordBody::EnforcingVersion { .. }
            | RecordBody::OrderDecision {
                decision: Decision::Sent { .. }
                    | Decision::Refused {
                        refusal: RefusalReason::ExchangeRejected { .. }
                    },
                ..
            }
    )
}

struct State {
    next_seq: u64,
    /// Signed records not yet confirmed by the ledger, oldest first.
    pending: VecDeque<(BoxRecord, Hash32)>,
    /// Set once the ledger refused a record outright; no new optional records after that.
    halted: bool,
    /// Records dropped because their ledger stream was closed (crypto-shredded).
    dropped_stream_closed: u64,
    /// When the ledger last answered "unreachable".
    last_unreachable_at: Option<UnixMillis>,
    /// Signed records whose write is being awaited right now (neither confirmed nor queued).
    in_flight: usize,
}

/// What the box should report about its recorder (health check, swap readiness).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecorderHealth {
    /// Queued for a retry.
    pub pending: usize,
    /// Being written right now.
    pub in_flight: usize,
    /// Nothing queued and nothing in flight: the only state in which the box may be stopped or
    /// swapped (stop serving first, then flush until this holds).
    pub drained: bool,
    /// The ledger refused a record outright. Stays set until the box restarts; must-keep records
    /// are still written. The box must raise an alarm on this, not only answer 503.
    pub halted: bool,
    pub dropped_stream_closed: u64,
    /// False → the box answers new actions with 503 / `LedgerUnavailable`.
    pub accepting_new_actions: bool,
}

/// Signs and writes the box's records.
pub struct Recorder<W, C> {
    key: RecordKey,
    box_pcr0: String,
    boot_id: B64u,
    writer: W,
    clock: C,
    state: Mutex<State>,
    /// Only one flush at a time, so a failed flush can put its record back at the head without
    /// reordering the queue.
    flushing: AtomicBool,
    /// Set by the one successful `start` call.
    started: AtomicBool,
    /// Statement replay claims of this boot (see `replay`).
    replay: Mutex<crate::replay::ReplayState>,
}

impl<W: LedgerWriter, C: Clock> Recorder<W, C> {
    /// One recorder per box start: a fresh random `boot_id`, `seq` from 1. `box_pcr0` is the running
    /// box's attested PCR0; an all-zero (debug-mode) PCR0 is refused. `clock` is required: there is
    /// no host-clock default (FORMATS 67.13); box-main passes its trusted clock (FORMATS 47).
    ///
    /// ```compile_fail,E0599
    /// // No constructor without a clock...
    /// let _ = box_records::Recorder::<std::sync::Arc<box_records::testing::MemoryLedger>, box_records::testing::FixedClock>::new;
    /// ```
    /// ```compile_fail,E0425
    /// // ...and no host clock to default to.
    /// let _ = box_records::SystemClock;
    /// ```
    pub fn with_clock(
        key: RecordKey,
        box_pcr0: String,
        writer: W,
        clock: C,
    ) -> Result<Self, RecordError> {
        validate::pcr0(&box_pcr0)?;
        let mut boot = [0u8; BOOT_ID_LEN];
        SystemRandom::new()
            .fill(&mut boot)
            .map_err(|_| RecordError::Key(KeyError::Rng))?;
        let booted_at = crate::ledger::millis(clock.now());
        Ok(Recorder {
            key,
            box_pcr0,
            boot_id: B64u::encode(&boot),
            writer,
            clock,
            flushing: AtomicBool::new(false),
            started: AtomicBool::new(false),
            replay: Mutex::new(crate::replay::ReplayState::new(booted_at)),
            state: Mutex::new(State {
                next_seq: 1,
                pending: VecDeque::new(),
                halted: false,
                dropped_stream_closed: 0,
                last_unreachable_at: None,
                in_flight: 0,
            }),
        })
    }

    pub(crate) fn replay_state(&self) -> std::sync::MutexGuard<'_, crate::replay::ReplayState> {
        self.replay.lock().unwrap_or_else(|p| p.into_inner())
    }
    pub(crate) fn now_millis(&self) -> UnixMillis {
        crate::ledger::millis(self.clock.now())
    }
    pub(crate) fn box_pcr0(&self) -> &str {
        &self.box_pcr0
    }
    pub(crate) fn record_key(&self) -> &RecordKey {
        &self.key
    }
    pub fn record_key_id(&self) -> &Hash32 {
        self.key.record_key_id()
    }
    pub fn record_public_key(&self) -> &[u8] {
        self.key.public_key()
    }
    pub fn boot_id(&self) -> &B64u {
        &self.boot_id
    }
    pub fn writer(&self) -> &W {
        &self.writer
    }
    /// Signed records the ledger has not confirmed yet: queued plus in flight. The box must not be
    /// swapped or stopped while this is non-zero: they live only in memory (stop serving, flush,
    /// then stop once [`RecorderHealth::drained`]).
    pub fn pending_len(&self) -> usize {
        let s = self.lock();
        s.pending.len() + s.in_flight
    }

    pub fn health(&self) -> RecorderHealth {
        let s = self.lock();
        RecorderHealth {
            pending: s.pending.len(),
            in_flight: s.in_flight,
            drained: s.pending.is_empty() && s.in_flight == 0,
            halted: s.halted,
            dropped_stream_closed: s.dropped_stream_closed,
            accepting_new_actions: !s.halted && s.pending.len() < MAX_PENDING_OPTIONAL,
        }
    }

    /// Apply the policy for a write that failed. `front`: the record came from the head of the queue.
    /// The record was in flight; it no longer is.
    fn on_write_failure(&self, record: BoxRecord, hash: Hash32, error: &LedgerError, front: bool) {
        let mut s = self.lock();
        s.in_flight = s.in_flight.saturating_sub(1);
        match error {
            LedgerError::Unreachable => {
                s.last_unreachable_at = Some(self.now_millis());
                if front {
                    s.pending.push_front((record, hash));
                } else {
                    s.pending.push_back((record, hash));
                }
            }
            // The stream is gone for good; the record can never land. The seq gap it leaves is
            // visible to the ledger and the watchers, which is right: the record was not written.
            LedgerError::StreamClosed => {
                s.dropped_stream_closed += 1;
                // The box's own stream (no tenant, no identity: Startup, unseal KMS calls) is never
                // shredded; a "closed" answer there means a record of the box itself is lost: stop.
                if record.tenant.is_none() && record.identity.is_none() {
                    s.halted = true;
                }
            }
            // A final refusal: never retried (it would block every record behind it) and the box
            // stops taking new actions until someone looks (fail closed).
            LedgerError::Refused { .. } | LedgerError::BadReceipt => s.halted = true,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // A panic while holding the lock cannot leave State half-updated (each update is one
        // statement), so a poisoned lock is still consistent.
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Sign `body` for the given streams, then write it. `Ok` means the ledger confirmed it.
    pub async fn commit(
        &self,
        tenant: Option<TenantId>,
        identity: Option<IdentityId>,
        body: RecordBody,
    ) -> Result<Committed, RecordError> {
        let keep = must_keep(&body);
        self.commit_with(tenant, identity, body, keep).await
    }

    async fn commit_with(
        &self,
        tenant: Option<TenantId>,
        identity: Option<IdentityId>,
        body: RecordBody,
        keep: bool,
    ) -> Result<Committed, RecordError> {
        // Older records first, so the ledger sees seqs as close to in order as we can manage; but
        // not while the ledger was just found unreachable (the box's timer retries then).
        let recently_unreachable = {
            let s = self.lock();
            s.last_unreachable_at
                .is_some_and(|t| self.now_millis().saturating_sub(t) < FLUSH_BACKOFF_MS)
        };
        if !recently_unreachable {
            let _ = self.flush_pending().await;
        }
        if !keep {
            let s = self.lock();
            if s.halted {
                return Err(RecordError::Halted);
            }
            if s.pending.len() >= MAX_PENDING_OPTIONAL {
                return Err(RecordError::Backlog);
            }
        }
        let signed = self.sign_next(tenant, identity, body)?;
        let mut guard = InFlight {
            state: &self.state,
            item: Some(signed),
            front: false,
        };
        let result = {
            let (record, record_hash) = guard.item.as_ref().expect("in flight");
            self.writer.write(record, record_hash).await
        };
        let (record, record_hash) = guard.take();
        match result {
            Ok(()) => {
                let mut s = self.lock();
                debug_assert!(s.in_flight > 0);
                s.in_flight = s.in_flight.saturating_sub(1);
                Ok(Committed {
                    record,
                    record_hash,
                })
            }
            Err(error) => {
                self.on_write_failure(record, record_hash.clone(), &error, false);
                Err(RecordError::Ledger { record_hash, error })
            }
        }
    }

    /// Write queued records, oldest first, until one fails. Returns how many were written.
    /// The box calls this on a timer while `pending_len() > 0` (FORMATS 14.5: retry until it
    /// succeeds). A record the ledger refuses outright is removed from the queue (see
    /// [`LedgerError`]), so it never blocks the records behind it.
    pub async fn flush_pending(&self) -> Result<usize, LedgerError> {
        if self.flushing.swap(true, Ordering::AcqRel) {
            return Ok(0); // another flush is running; it keeps the order
        }
        struct Release<'a>(&'a AtomicBool);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _release = Release(&self.flushing);
        let mut written = 0;
        loop {
            let next = {
                let mut s = self.lock();
                let item = s.pending.pop_front();
                if item.is_some() {
                    s.in_flight += 1;
                }
                item
            };
            let Some(item) = next else {
                return Ok(written);
            };
            let mut guard = InFlight {
                state: &self.state,
                item: Some(item),
                front: true,
            };
            let result = {
                let (record, hash) = guard.item.as_ref().expect("in flight");
                self.writer.write(record, hash).await
            };
            let (record, hash) = guard.take();
            match result {
                Ok(()) => {
                    let mut s = self.lock();
                    debug_assert!(s.in_flight > 0);
                    s.in_flight = s.in_flight.saturating_sub(1);
                    written += 1;
                }
                Err(e) if e.is_transient() => {
                    self.on_write_failure(record, hash, &e, true);
                    return Err(e);
                }
                Err(e) => self.on_write_failure(record, hash, &e, true),
            }
        }
    }

    /// Validate, take the next seq and sign, atomically: a seq is used only by a signed record.
    fn sign_next(
        &self,
        tenant: Option<TenantId>,
        identity: Option<IdentityId>,
        body: RecordBody,
    ) -> Result<(BoxRecord, Hash32), RecordError> {
        validate::record_shape(&self.box_pcr0, tenant.as_ref(), identity.as_ref(), &body)?;
        // Written records only (older ones without it still verify on read): every new
        // EnforcingVersion names its rule-book key (FORMATS 71.14).
        if matches!(
            body,
            RecordBody::EnforcingVersion {
                rulebook_kms_key_arn: None,
                ..
            }
        ) {
            return Err(RecordError::Invalid(
                "new EnforcingVersion without its rule-book key ARN",
            ));
        }
        // A record is never stamped earlier than the newest clock reading a replay claim used: a
        // host stepping the clock back between a claim and its StatementAccepted would otherwise
        // make the record look older than its claim and let a later boot seed it wrongly (replay
        // across a restart). Replay lock first, released before the state lock.
        let floor = self.replay_state().newest_reading();
        let mut state = self.lock();
        let mut record = BoxRecord {
            v: FORMAT_VERSION,
            at: self.now_millis().max(floor),
            box_pcr0: self.box_pcr0.clone(),
            boot_id: self.boot_id.clone(),
            seq: state.next_seq,
            record_key_id: self.key.record_key_id().clone(),
            tenant,
            identity,
            body,
            sig: B64u(String::new()),
        };
        let bytes = record.signing_bytes().map_err(RecordError::Encoding)?;
        record.sig = B64u::encode(&self.key.sign(&bytes).map_err(RecordError::Key)?);
        let record_hash = record.hash().map_err(RecordError::Encoding)?;
        state.next_seq += 1;
        state.in_flight += 1;
        Ok((record, record_hash))
    }

    /// Box start (crate-internal, used by `start`): validate every start record, then sign them as
    /// seq 1, 2, … in one step under the state lock and queue them in order, before any await. So
    /// a cancelled or timed-out `start` can lose nothing, no other record can take seq 1, and the
    /// ledger receives Startup first. `Ok(None)`: not the recorder's first and only start. A
    /// signing failure signs nothing and halts the recorder.
    pub(crate) fn queue_start_records(
        &self,
        bodies: Vec<RecordBody>,
    ) -> Result<Option<Vec<Hash32>>, RecordError> {
        for body in &bodies {
            validate::record_shape(&self.box_pcr0, None, None, body)?;
        }
        if self.started.swap(true, Ordering::AcqRel) {
            return Ok(None);
        }
        let floor = self.replay_state().newest_reading();
        let mut state = self.lock();
        if state.next_seq != 1 {
            return Ok(None);
        }
        let at = self.now_millis().max(floor);
        let mut signed = Vec::with_capacity(bodies.len());
        for (i, body) in bodies.into_iter().enumerate() {
            let mut record = BoxRecord {
                v: FORMAT_VERSION,
                at,
                box_pcr0: self.box_pcr0.clone(),
                boot_id: self.boot_id.clone(),
                seq: 1 + i as u64,
                record_key_id: self.key.record_key_id().clone(),
                tenant: None,
                identity: None,
                body,
                sig: B64u(String::new()),
            };
            let result = record
                .signing_bytes()
                .map_err(RecordError::Encoding)
                .and_then(|bytes| self.key.sign(&bytes).map_err(RecordError::Key))
                .and_then(|sig| {
                    record.sig = B64u::encode(&sig);
                    record.hash().map_err(RecordError::Encoding)
                });
            match result {
                Ok(hash) => signed.push((record, hash)),
                Err(e) => {
                    state.halted = true;
                    return Err(e);
                }
            }
        }
        state.next_seq += signed.len() as u64;
        let hashes = signed.iter().map(|(_, h)| h.clone()).collect();
        state.pending.extend(signed);
        Ok(Some(hashes))
    }

    /// Stop taking new optional records (as after a final ledger refusal); must-keep records are
    /// still written. Used when a box start fails for good.
    pub(crate) fn halt(&self) {
        self.lock().halted = true;
    }
    // ---- one helper per record kind ----

    /// Box start: written once the record key is unsealed, before the box serves anything.
    /// `prev_boot` = the previous boot's `boot_id` and last `seq` **exactly as the ledger reported
    /// them** at start (`None` on a 404), and `prev_verified` = whether the box could verify the
    /// ledger's previous-boot record (signature under a pinned key, shape, version). The box
    /// starts either way; watchers alarm on `false` (FORMATS 16, 30).
    /// Low level, for tests only: production starts go through [`Self::start`], which verifies the
    /// previous boot, guards seq 1 and records the unseal KMS calls atomically.
    #[cfg(feature = "test-util")]
    pub async fn startup(
        &self,
        activation_seq: u64,
        prev_boot: Option<(B64u, u64)>,
        prev_verified: bool,
    ) -> Result<Committed, RecordError> {
        // FORMATS 32.1: nothing the ledger returns can stop a start. Unrepresentable values are
        // dropped; a "verified" claim that fails the strict check is recorded as unverified.
        let (prev_boot, prev_verified) = validate::normalize_prev_boot(prev_boot, prev_verified);
        let (prev_boot_id, prev_last_seq) = match prev_boot {
            Some((id, seq)) => (Some(id), Some(seq)),
            None => (None, None),
        };
        let body = RecordBody::Startup {
            pcr0: self.box_pcr0.clone(),
            activation_seq,
            prev_boot_id,
            prev_last_seq,
            prev_verified,
        };
        self.commit(None, None, body).await
    }

    /// Every KMS call that reached, or may have reached, AWS (FORMATS 14.2, 61.1): with AWS's request
    /// id when the answer arrived, `""` when it was lost (the watcher then matches by
    /// `client_nonce`, which the call carried in its User-Agent). Never default a missing id to
    /// `""` for a call whose answer arrived. Write it before using the KMS result;
    /// a failed write means: do not send, refuse `LedgerUnavailable`, then record the refusal with
    /// [`Self::order_decision`]. The record stays queued until the ledger takes it.
    #[allow(clippy::too_many_arguments)] // one per KmsCall field (FORMATS 8, 61.1)
    pub async fn kms_call(
        &self,
        op: KmsOp,
        key_ref: Option<KeyRef>,
        aws_request_id: &str,
        client_nonce: &str,
        order_request_id: Option<&str>,
        tenant: Option<TenantId>,
        identity: Option<IdentityId>,
    ) -> Result<Committed, RecordError> {
        let body = RecordBody::KmsCall {
            op,
            key_ref,
            aws_request_id: aws_request_id.to_owned(),
            order_request_id: order_request_id.map(str::to_owned),
            statement_hash: None,
            kms_key_arn: None,
            client_nonce: client_nonce.to_owned(),
        };
        self.commit(tenant, identity, body).await
    }

    /// Claim a key-intake statement BEFORE the intake's first KMS call (FORMATS 52.1). Returns the
    /// [`IntakeClaim`] only once the ledger CONFIRMED the claim: any `Err` (even a queued one)
    /// means no KMS call may happen. Refused like any new action while the recorder is halted or
    /// backlogged; once signed, the record is retried until it lands. A resubmission of the same
    /// statement resumes on the KMS key its earlier `KmsCall` records name (box-main seeds that
    /// from its own records, scoped by identity AND statement hash).
    pub async fn intake_started(
        &self,
        statement_hash: Hash32,
        identity: IdentityId,
    ) -> Result<IntakeClaim, RecordError> {
        let body = RecordBody::IntakeStarted {
            statement_hash: statement_hash.clone(),
            identity: identity.clone(),
        };
        let committed = self.commit(None, Some(identity.clone()), body).await?;
        Ok(IntakeClaim {
            statement_hash,
            identity,
            record_hash: committed.record_hash,
        })
    }

    /// The intake's CreateKey call (FORMATS 52.1, 55.1): records the new key's ARN (not secret)
    /// and its `key_ref` = SHA-256 of that ARN, so after a restart box-main rebuilds statement → key
    /// from the claim plus this record, and an abandoned intake's key can always be found and
    /// deleted (52.4). The only way to record an intake CreateKey. `None` with a request id: AWS
    /// answered with an error, no key exists. `None` with `""`: the answer was lost (61.1), so a key
    /// MAY exist whose ARN the box never saw; it is found through CloudTrail by this record's
    /// `client_nonce` (abandoned-key cleanup must do that lookup), and a resubmission cannot resume
    /// on it.
    pub async fn intake_create_key(
        &self,
        kms_key_arn: Option<&str>,
        aws_request_id: &str,
        client_nonce: &str,
        claim: &IntakeClaim,
    ) -> Result<Committed, RecordError> {
        let body = RecordBody::KmsCall {
            op: KmsOp::CreateKey,
            key_ref: kms_key_arn.map(|arn| Hash32::of(arn.as_bytes())),
            aws_request_id: aws_request_id.to_owned(),
            order_request_id: None,
            statement_hash: Some(claim.statement_hash.clone()),
            kms_key_arn: kms_key_arn.map(str::to_owned),
            client_nonce: client_nonce.to_owned(),
        };
        self.commit(None, Some(claim.identity.clone()), body).await
    }

    /// A KMS call made for a key intake other than CreateKey (GetPublicKey, GetParametersForImport,
    /// ImportKeyMaterial, ScheduleKeyDeletion, …; CreateKey goes through
    /// [`Self::intake_create_key`]): like [`Self::kms_call`], and names the intake
    /// statement it serves (FORMATS 52.1). Takes the confirmed claim, so no intake KMS call can be
    /// recorded for a statement that was not claimed first, or under another identity.
    pub async fn intake_kms_call(
        &self,
        op: KmsOp,
        key_ref: Option<KeyRef>,
        aws_request_id: &str,
        client_nonce: &str,
        claim: &IntakeClaim,
    ) -> Result<Committed, RecordError> {
        if op == KmsOp::CreateKey {
            return Err(RecordError::Invalid(
                "an intake CreateKey goes through intake_create_key",
            ));
        }
        let body = RecordBody::KmsCall {
            op,
            key_ref,
            aws_request_id: aws_request_id.to_owned(),
            order_request_id: None,
            statement_hash: Some(claim.statement_hash.clone()),
            kms_key_arn: None,
            client_nonce: client_nonce.to_owned(),
        };
        self.commit(None, Some(claim.identity.clone()), body).await
    }

    /// One step of an order's life (FORMATS 14): `approved` before anything irreversible, then
    /// `sent` or `refused`. `order_hash` is the canonical hash of the `OrderRequest` as received.
    ///
    /// If an `approved` write fails, the order is refused, and a `refused { ledger_unavailable }`
    /// record for the same request is queued at once, so turnover (approved minus refused, FORMATS
    /// 14.7) never counts an order that was never sent, even if the approved write actually landed.
    pub async fn order_decision(
        &self,
        order: &OrderRequest,
        key_owner: Option<IdentityId>,
        rulebook_version: u64,
        decision: Decision,
    ) -> Result<Committed, RecordError> {
        let approved = matches!(decision, Decision::Approved { .. });
        let body = order_body(order, rulebook_version, decision)?;
        // Armed before the approved write; fires if the write fails in a way that may still have
        // landed, or if this future is dropped mid-write (cancellation, timeout).
        let mut compensation = Compensation {
            recorder: self,
            armed: None,
        };
        if approved {
            let refused = Decision::Refused {
                refusal: RefusalReason::LedgerUnavailable,
            };
            compensation.armed = Some((
                order.tenant.clone(),
                key_owner.clone(),
                order_body(order, rulebook_version, refused)?,
            ));
        }
        let result = self
            .commit(Some(order.tenant.clone()), key_owner, body)
            .await;
        match &result {
            // The approved record may have landed: net it out (FORMATS 14.7).
            Err(RecordError::Ledger {
                error: LedgerError::Unreachable | LedgerError::BadReceipt,
                ..
            }) => compensation.fire(),
            // Written, or certainly not written (refused, stream closed, backlog, halted, invalid):
            // a refusal would have no matching approval (FORMATS 23.2).
            _ => compensation.armed = None,
        }
        result
    }

    /// A refusal for an order whose `approved` record was already written: the `KmsCall` record
    /// could not be written (`LedgerUnavailable`, FORMATS 14.2 / 23.2), KMS failed
    /// (`KmsUnavailable`, 23.3), or an unknown send outcome resolved as not placed (23.4). Kept
    /// like a must-keep record: turnover counts approved notional minus these refusals (14.7), so
    /// it must never be dropped.
    pub async fn order_refused_after_approval(
        &self,
        order: &OrderRequest,
        key_owner: Option<IdentityId>,
        rulebook_version: u64,
        refusal: RefusalReason,
    ) -> Result<Committed, RecordError> {
        let body = order_body(order, rulebook_version, Decision::Refused { refusal })?;
        self.commit_with(Some(order.tenant.clone()), key_owner, body, true)
            .await
    }

    /// Test-account balance, read every few minutes (SPEC "Checks the box runs" 5).
    pub async fn balance(
        &self,
        key_ref: KeyRef,
        asset: &str,
        amount: Decimal,
        tenant: Option<TenantId>,
    ) -> Result<Committed, RecordError> {
        self.commit(
            tenant,
            None,
            RecordBody::Balance {
                key_ref,
                asset: asset.to_owned(),
                amount,
            },
        )
        .await
    }

    /// Result of the exchange-side key check (trade-only, withdrawals off, IP lock). `exchange_key_id`
    /// and `checked_seq` name exactly what was checked: the exchange API key id and the KeyRecord
    /// seq it belonged to when the check started (FORMATS 39.4, 41), so a check that finishes after a
    /// ReplaceKey cannot vouch for the new key.
    pub async fn key_check(
        &self,
        key_ref: KeyRef,
        verification: KeyVerification,
        exchange_key_id: &str,
        checked_seq: u64,
        owner: Option<IdentityId>,
    ) -> Result<Committed, RecordError> {
        self.commit(
            None,
            owner,
            RecordBody::KeyCheck {
                key_ref,
                verification,
                exchange_key_id: exchange_key_id.to_owned(),
                checked_seq,
            },
        )
        .await
    }

    /// FORMATS 71.139: a key check that did not conclude, with its class (see `pb_formats::record::key_check_class_ok`).
    pub async fn key_check_failing(
        &self,
        key_ref: KeyRef,
        checked_seq: u64,
        exchange_key_id: &str,
        class: &str,
        failures: u32,
        owner: Option<IdentityId>,
    ) -> Result<Committed, RecordError> {
        self.commit(
            None,
            owner,
            RecordBody::KeyCheckFailing {
                key_ref,
                checked_seq,
                exchange_key_id: exchange_key_id.to_owned(),
                class: class.to_owned(),
                failures,
            },
        )
        .await
    }

    /// The acceptance of a statement (FORMATS 5; replay key = `statement_hash`, FORMATS 13.2).
    ///
    /// With `head` (the statement advances an identity / key / rule-book chain): call only **after**
    /// the chain object is confirmed in S3 (FORMATS 21.1: S3 first, then this record; an ambiguous
    /// S3 write is settled by re-reading the key). Must-keep: if the write fails it is retried until
    /// it lands; the user is told "accepted" only once this returns `Ok`.
    ///
    /// Without `head` (a statement that advances no chain): written before the change is applied;
    /// optional, refused under backlog.
    pub async fn statement_accepted(
        &self,
        statement_hash: Hash32,
        identity: IdentityId,
        statement_kind: &str,
        tenant: Option<TenantId>,
        head: Option<RecordHead>,
    ) -> Result<Committed, RecordError> {
        self.statement_record(
            statement_hash,
            identity,
            statement_kind,
            tenant,
            head,
            false,
        )
        .await
    }

    /// A `StatementAccepted` written while adopting an S3 head that was ahead of the ledger
    /// (FORMATS 21.3: a crash between the S3 write and the ledger write), after its proof was
    /// verified. `backfilled = true` tells readers it was not written at live acceptance.
    pub async fn statement_backfilled(
        &self,
        statement_hash: Hash32,
        identity: IdentityId,
        statement_kind: &str,
        tenant: Option<TenantId>,
        head: RecordHead,
    ) -> Result<Committed, RecordError> {
        self.statement_record(
            statement_hash,
            identity,
            statement_kind,
            tenant,
            Some(head),
            true,
        )
        .await
    }

    async fn statement_record(
        &self,
        statement_hash: Hash32,
        identity: IdentityId,
        statement_kind: &str,
        tenant: Option<TenantId>,
        head: Option<RecordHead>,
        backfilled: bool,
    ) -> Result<Committed, RecordError> {
        let body = RecordBody::StatementAccepted {
            statement_hash,
            identity: identity.clone(),
            statement_kind: statement_kind.to_owned(),
            head,
            backfilled,
        };
        self.commit(tenant, Some(identity), body).await
    }

    /// A tenant stop (FORMATS 19.1, 27.2), written **before** the box acts on it. `log_seq` = the
    /// last valid release-log seq from a fresh read made after the stop decision; only an
    /// on_switch with a higher seq clears the stop. Must-keep: if the write fails, the box refuses
    /// the tenant's operations anyway and this record stays queued.
    pub async fn tenant_stopped(
        &self,
        tenant: TenantId,
        reason: StopReason,
        version: u64,
        log_seq: LogSeq,
    ) -> Result<Committed, RecordError> {
        self.commit(
            Some(tenant.clone()),
            None,
            RecordBody::TenantStopped {
                tenant,
                reason,
                version,
                log_seq: log_seq.0,
            },
        )
        .await
    }

    /// An identity or key chain stop (FORMATS 19.1, 27.2), same rules as [`Self::tenant_stopped`].
    /// `identity` = the identity stream the chain belongs to, when known.
    pub async fn chain_stopped(
        &self,
        head: RecordHead,
        reason: StopReason,
        log_seq: LogSeq,
        identity: Option<IdentityId>,
    ) -> Result<Committed, RecordError> {
        self.commit(
            None,
            identity,
            RecordBody::ChainStopped {
                head,
                reason,
                log_seq: log_seq.0,
            },
        )
        .await
    }
    /// "tenant T: enforcing version N" (SPEC "Rule books"). Call only after the rule-book version is
    /// confirmed in S3 (FORMATS 21.1); must-keep, retried until it lands. `rulebook_kms_key_arn` is
    /// the KMS key ARN the version is encrypted under (FORMATS 71.14): required here, so every new
    /// record carries it and a later version 1 can be bound to it through the ledger.
    pub async fn enforcing_version(
        &self,
        tenant: TenantId,
        version: u64,
        rulebook_hash: Hash32,
        rulebook_kms_key_arn: String,
    ) -> Result<Committed, RecordError> {
        self.commit(
            Some(tenant.clone()),
            None,
            RecordBody::EnforcingVersion {
                tenant,
                version,
                rulebook_hash,
                rulebook_kms_key_arn: Some(rulebook_kms_key_arn),
            },
        )
        .await
    }
}

fn order_body(
    order: &OrderRequest,
    rulebook_version: u64,
    decision: Decision,
) -> Result<RecordBody, RecordError> {
    Ok(RecordBody::OrderDecision {
        request_id: order.request_id.clone(),
        tenant: order.tenant.clone(),
        key_ref: order.key_ref.clone(),
        rulebook_version,
        order_hash: canonical_hash(order).map_err(RecordError::Encoding)?,
        decision,
        symbol: order.symbol.clone(),
        change: order.change.clone(),
    })
}

/// Owns a signed record while its write is awaited. If the future is dropped before the write
/// resolves (cancelled, timed out), the record is not lost: it goes back to the queue as if the
/// ledger had been unreachable, and stops counting as in flight.
struct InFlight<'a> {
    state: &'a Mutex<State>,
    item: Option<(BoxRecord, Hash32)>,
    front: bool,
}

impl InFlight<'_> {
    /// Hand the record back to the caller, who settles the in-flight count.
    fn take(&mut self) -> (BoxRecord, Hash32) {
        self.item.take().expect("in flight")
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if let Some(item) = self.item.take() {
            let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
            s.in_flight = s.in_flight.saturating_sub(1);
            if self.front {
                s.pending.push_front(item);
            } else {
                s.pending.push_back(item);
            }
        }
    }
}

/// Queues `refused { ledger_unavailable }` for an order whose `approved` write may have landed
/// (FORMATS 14.7). Fires explicitly after an ambiguous failure, or on drop if the order call was
/// cancelled while the approved write was in flight.
struct Compensation<'a, W: LedgerWriter, C: Clock> {
    recorder: &'a Recorder<W, C>,
    armed: Option<(TenantId, Option<IdentityId>, RecordBody)>,
}

impl<W: LedgerWriter, C: Clock> Compensation<'_, W, C> {
    fn fire(&mut self) {
        if let Some((tenant, identity, body)) = self.armed.take() {
            if let Ok((rec, hash)) = self.recorder.sign_next(Some(tenant), identity, body) {
                let mut s = self.recorder.lock();
                s.in_flight = s.in_flight.saturating_sub(1);
                s.pending.push_back((rec, hash));
            }
        }
    }
}

impl<W: LedgerWriter, C: Clock> Drop for Compensation<'_, W, C> {
    fn drop(&mut self) {
        self.fire();
    }
}

/// Proof that a key-intake statement was claimed and the ledger confirmed it (FORMATS 52.1).
/// Obtained only from [`Recorder::intake_started`] (Ok), or from a verified `IntakeStarted` record
/// of this box when resuming after a restart ([`IntakeClaim::from_verified_record`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntakeClaim {
    statement_hash: Hash32,
    identity: IdentityId,
    record_hash: Hash32,
}

impl IntakeClaim {
    pub fn statement_hash(&self) -> &Hash32 {
        &self.statement_hash
    }
    pub fn identity(&self) -> &IdentityId {
        &self.identity
    }
    /// Hash of the confirmed `IntakeStarted` record.
    pub fn record_hash(&self) -> &Hash32 {
        &self.record_hash
    }
    /// Resume an intake after a restart from an `IntakeStarted` record read back from the ledger
    /// through [`crate::verify_page`] (the type is the proof it verified under an attested,
    /// activated signer, in the identity's stream). None for any other record kind, a record filed
    /// outside its identity's stream, or one signed by a version switched off in `now`, a release
    /// log snapshot taken at resumption (FORMATS 67.12).
    pub fn from_verified_record(
        record: &crate::signers::VerifiedRecord,
        now: &crate::signers::VersionSnapshot,
    ) -> Option<IntakeClaim> {
        // Resuming adopts that intake's KMS key: permissive, so never on a record from a box
        // version switched off (FORMATS 61.4: such records may only restrict).
        if record.signer_switched_off(now) {
            return None;
        }
        let record = record.record();
        match &record.body {
            RecordBody::IntakeStarted {
                statement_hash,
                identity,
            } if record.identity.as_ref() == Some(identity) => Some(IntakeClaim {
                statement_hash: statement_hash.clone(),
                identity: identity.clone(),
                record_hash: record.hash().ok()?,
            }),
            _ => None,
        }
    }
}

/// A fresh client nonce for one KMS call (FORMATS 61.1): 128 bits from the system CSPRNG as 32
/// lowercase hex. Put it in the call's User-Agent, then pass it to the call's record. `None` only if
/// the CSPRNG fails (make no KMS call then).
pub fn new_client_nonce() -> Option<String> {
    let mut b = [0u8; 16];
    SystemRandom::new().fill(&mut b).ok()?;
    Some(b.iter().map(|x| format!("{x:02x}")).collect())
}
