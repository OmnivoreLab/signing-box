//! Self-proving chained records in S3: `identities/<identity>/<seq:012>.json`
//! holds an `IdentityRecordFile`, `keys/<key_ref>/<seq:012>.json` a `KeyRecordFile`. Each is the
//! record plus the proof that authorised it. A reader accepts seq N+1 only if its proof verifies
//! against seq N and the record is exactly what that proof allows; otherwise that chain is broken
//! (and every tenant it approves for stops).
//!
//! Deciding to make a change stays with the statement owners: keys-passkeys builds identity records
//! (and verifies identity chains, behind [`StatementVerifier`]), keys-intake builds key records.
//! They hand the next file and its `StatementAccepted { head }` to [`Env::append_identity`] /
//! [`Env::append_key`], which refuse anything the reader would not accept, write S3 first and then
//! the ledger record. Key-chain transitions are checked here.

use crate::env::{Env, Subject};
use crate::error::{RuleBookError, Stop};
use crate::ports::*;
use crate::scan::{scan_chain, ScanProblem};
use pb_formats::canonical::{canonical_bytes, canonical_hash};
use pb_formats::identity::{IdentityRecord, IdentityRecordFile};
use pb_formats::keys::{KeyProof, KeyRecord, KeyRecordFile, KeyStatus};
use pb_formats::record::{BoxFileSignature, RecordBody, RecordHead, StopReason};
use pb_formats::statement::{KeyIntake, StatementBody};
use pb_formats::time::TrustedNow;
use pb_formats::{Hash32, IdentityId, KeyRef, TenantId, UnixMillis, FORMAT_VERSION};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::collections::BTreeSet;

/// The `RuleBookError::InvalidRecord` text for a key chain whose seq 1 object has several S3 versions or a
/// delete marker (`stored_key_owner`): the key stays unusable. The one copy of the text; box-main matches on it
/// to alarm.
pub const KEY_SEQ1_AMBIGUOUS: &str = "key chain seq 1 is ambiguous";

/// A verified record and S3's time for its object.
#[derive(Clone, Debug, PartialEq)]
pub struct Stored<R> {
    pub record: R,
    pub last_modified: UnixMillis,
}

/// The identity record that was newest at S3 time `t`.
pub fn record_at(chain: &[Stored<IdentityRecord>], t: UnixMillis) -> Option<&IdentityRecord> {
    chain
        .iter()
        .rev()
        .find(|s| s.last_modified <= t)
        .map(|s| &s.record)
}

fn bad(m: impl Into<String>) -> String {
    m.into()
}

fn canon<T: Serialize>(v: &T) -> Result<Hash32, String> {
    canonical_hash(v).map_err(|e| e.to_string())
}

fn link(prev: Option<(u64, &Hash32)>, seq: u64, prev_hash: Option<&Hash32>) -> Result<(), String> {
    match prev {
        None if seq != 1 || prev_hash.is_some() => {
            Err(bad("first record must be seq 1 without prev_hash"))
        }
        None => Ok(()),
        Some((pseq, _)) if seq != pseq + 1 => Err(format!("seq must be {}", pseq + 1)),
        Some((_, phash)) if prev_hash != Some(phash) => {
            Err(bad("prev_hash does not equal the previous record's hash"))
        }
        Some(_) => Ok(()),
    }
}

// ------------------------------------------------------------------ key records

pub fn key_shape(r: &KeyRecord) -> Result<(), String> {
    if r.v != FORMAT_VERSION {
        return Err(format!("unknown format version {}", r.v));
    }
    if !r.key_ref.is_valid()
        || !r.owner.is_valid()
        || !r.cause.is_valid()
        || r.tenant.as_ref().is_some_and(|t| !t.is_valid())
    {
        return Err(bad("key_ref, owner, cause and tenant must be valid hashes"));
    }
    if r.key_ref != Hash32::of(r.kms_key_arn.as_bytes()) {
        return Err(bad("key_ref must be SHA-256 of kms_key_arn"));
    }
    // Only a bring-your-own key awaiting its id has none; a public key belongs to bring-your-own.
    match (&r.exchange_key_id, &r.status) {
        (Some(_), KeyStatus::AwaitingKeyId) => {
            return Err(bad("a key awaiting its id has no exchange_key_id"));
        }
        (Some(id), _) if id.trim().is_empty() => return Err(bad("exchange_key_id missing")),
        (Some(_), _) => {}
        // Removed while still awaiting it (RemoveKey works in AwaitingKeyId).
        (None, KeyStatus::AwaitingKeyId | KeyStatus::Removed)
            if r.intake == KeyIntake::BringYourOwn && r.public_key.is_some() => {}
        (None, _) => return Err(bad("exchange_key_id missing")),
    }
    if r.public_key.is_some() && r.intake != KeyIntake::BringYourOwn {
        return Err(bad("only a bring-your-own key records a public key"));
    }
    Ok(())
}

/// `prev` with the per-version fields of `r`: anything else differing is an unauthorised change.
/// This includes `passphrase`: only ConnectKey and ReplaceKey may set it, RemoveKey clears
/// it, every other transition carries it unchanged.
fn carried(prev: &KeyRecord, r: &KeyRecord) -> KeyRecord {
    let mut e = prev.clone();
    e.seq = r.seq;
    e.prev_hash = r.prev_hash.clone();
    e.cause = r.cause.clone();
    e.at = r.at;
    e
}

/// Is `file` a valid successor of `prev` (None = first record)? `owner` is the owner's
/// identity record that was newest at this key object's S3 time.
/// `door_ips` = the door's egress IPs from the image configuration.
pub fn check_key_transition<V: StatementVerifier, B: BoxKeys>(
    prev: Option<&KeyRecord>,
    file: &KeyRecordFile,
    owner: Option<&IdentityRecord>,
    verifier: &V,
    box_keys: &B,
    door_ips: &BTreeSet<String>,
) -> Result<(), String> {
    let r = &file.record;
    key_shape(r)?;
    let prev_link = match prev {
        Some(p) => Some((p.seq, canon(p)?)),
        None => None,
    };
    link(
        prev_link.as_ref().map(|(s, h)| (*s, h)),
        r.seq,
        r.prev_hash.as_ref(),
    )?;
    if let Some(p) = prev {
        if matches!(p.status, KeyStatus::Removed) {
            return Err(bad("a removed key takes no further records"));
        }
        if r.at < p.at {
            return Err(bad("time must not go backwards"));
        }
    }
    let refused = |e| format!("proof refused: {e:?}");
    match &file.proof {
        KeyProof::Statement { signed } => {
            let st = &signed.statement;
            let owner_id: &IdentityId = prev.map(|p| &p.owner).unwrap_or(&r.owner);
            if st.identity != *owner_id {
                return Err(bad("statement is not by the key's owner"));
            }
            let owner = owner.ok_or_else(|| bad("owner has no identity record at this time"))?;
            verifier.verify_stored(signed, owner).map_err(refused)?;
            if r.cause != canon(st)? {
                return Err(bad("cause must be the statement hash"));
            }
            match (&st.body, prev) {
                (
                    StatementBody::ConnectKey {
                        exchange,
                        intake,
                        key_spec,
                        exchange_key_id,
                        label: _,
                        ..
                    }
                    | StatementBody::ConnectKeyNewTenant {
                        exchange,
                        intake,
                        key_spec,
                        exchange_key_id,
                        label: _,
                        ..
                    },
                    None,
                ) => {
                    if r.exchange != *exchange
                        || r.intake != *intake
                        || r.key_spec != *key_spec
                        || r.exchange_key_id != *exchange_key_id
                        || (r.host_tenant.as_ref(), r.exchange_host.as_ref())
                            != named_server_of(&st.body)
                    {
                        return Err(bad("record differs from the connect statement"));
                    }
                    // The sealed passphrase of a new key is
                    // bound to THIS key, as for ReplaceKey.
                    if r.passphrase
                        .as_ref()
                        .is_some_and(|sp| sp.context.key_ref != r.key_ref)
                    {
                        return Err(bad("the sealed passphrase is bound to another key"));
                    }
                    // A first-key statement connects the key already attached to the tenant
                    // its v1 creates (T = rulebook_hash); a plain connect starts unattached.
                    let tenant = match &st.body {
                        StatementBody::ConnectKeyNewTenant { rulebook_hash, .. } => {
                            Some(rulebook_hash)
                        }
                        _ => None,
                    };
                    // Without an id the key awaits it (bring-your-own); with one it is pending its check.
                    let fresh = if r.exchange_key_id.is_none() {
                        KeyStatus::AwaitingKeyId
                    } else {
                        KeyStatus::PendingVerification
                    };
                    if r.tenant.as_ref() != tenant
                        || r.canary_role != connect_role(&st.body)
                        || r.verification.is_some()
                        || r.status != fresh
                    {
                        return Err(bad(
                            "a new key starts unverified, pending verification, attached only by a first-key statement",
                        ));
                    }
                }
                (
                    StatementBody::ReplaceKey {
                        key_ref,
                        intake,
                        key_spec,
                        exchange_key_id,
                    },
                    Some(p),
                ) => {
                    let mut e = carried(p, r);
                    e.intake = *intake;
                    e.key_spec = *key_spec;
                    e.exchange_key_id = exchange_key_id.clone();
                    e.verification = None;
                    // A bring-your-own replace keeps its KMS key and public key and awaits a new id.
                    e.status = if exchange_key_id.is_none() {
                        KeyStatus::AwaitingKeyId
                    } else {
                        KeyStatus::PendingVerification
                    };
                    // A replacement may set or change the sealed passphrase, but only one
                    // sealed for THIS key: an envelope bound to another key_ref is refused.
                    if r.passphrase
                        .as_ref()
                        .is_some_and(|sp| sp.context.key_ref != p.key_ref)
                    {
                        return Err(bad("the sealed passphrase is bound to another key"));
                    }
                    e.passphrase = r.passphrase.clone();
                    if *key_ref != p.key_ref || *r != e {
                        return Err(bad("record differs from the replace statement"));
                    }
                }
                // Bring-your-own step 2 (setting the exchange key id): only a key awaiting its id takes one.
                (
                    StatementBody::SetExchangeKeyId {
                        key_ref,
                        exchange_key_id,
                    },
                    Some(p),
                ) => {
                    if p.status != KeyStatus::AwaitingKeyId || p.intake != KeyIntake::BringYourOwn {
                        return Err(bad("only a bring-your-own key awaiting its id takes one"));
                    }
                    let mut e = carried(p, r);
                    e.exchange_key_id = Some(exchange_key_id.clone());
                    e.verification = None;
                    e.status = KeyStatus::PendingVerification;
                    if *key_ref != p.key_ref || *r != e {
                        return Err(bad("record differs from the set-exchange-key-id statement"));
                    }
                }
                (StatementBody::RemoveKey { key_ref }, Some(p)) => {
                    let mut e = carried(p, r);
                    e.status = KeyStatus::Removed;
                    // A removed key keeps no passphrase.
                    e.passphrase = None;
                    if *key_ref != p.key_ref || *r != e {
                        return Err(bad("record differs from the remove statement"));
                    }
                }
                (StatementBody::AttachToTenant { key_ref, tenant }, Some(p)) => {
                    let mut e = carried(p, r);
                    e.tenant = Some(tenant.clone());
                    if *key_ref != p.key_ref || p.tenant.is_some() || *r != e {
                        return Err(bad("attach must name this key, start unattached and change only the tenant"));
                    }
                }
                (StatementBody::DetachFromTenant { key_ref, tenant }, Some(p)) => {
                    let mut e = carried(p, r);
                    e.tenant = None;
                    if *key_ref != p.key_ref || p.tenant.as_ref() != Some(tenant) || *r != e {
                        return Err(bad("detach must name this key and its current tenant and change only the tenant"));
                    }
                }
                _ => return Err(bad("statement kind does not fit this seq")),
            }
        }
        KeyProof::BoxCheck { record } => {
            let p = prev.ok_or_else(|| bad("a box check cannot start a key"))?;
            box_keys
                .verify_record(record)
                .map_err(|e| format!("box record refused: {e}"))?;
            let verification = match &record.body {
                // The check names the key version it verified (seq N and its exchange key id).
                RecordBody::KeyCheck {
                    key_ref,
                    exchange_key_id,
                    checked_seq,
                    verification,
                } if *key_ref == p.key_ref
                    && *checked_seq == p.seq
                    && p.exchange_key_id.as_deref() == Some(exchange_key_id.as_str()) =>
                {
                    verification
                }
                _ => return Err(bad("box record is not a key check of this key version")),
            };
            if r.cause != canon(record)? {
                return Err(bad("cause must be the box record hash"));
            }
            // Defence in depth next to the key-version check above: a check made before the version it moves forward
            // cannot apply to it.
            if r.at <= p.at || verification.checked_at < p.at || record.at < p.at {
                return Err(bad("box check predates the key version it applies to"));
            }
            let ok = verification.trade_only && verification.withdrawals_disabled && {
                // The IP-lock rule, from the one shared implementation (contracts-v0.26).
                let door: Vec<String> = door_ips.iter().cloned().collect();
                pb_formats::keys::ip_lock_acceptable(verification, &door)
            };
            let status_ok = match &r.status {
                KeyStatus::Active => ok,
                KeyStatus::Refused { .. } => true,
                _ => false,
            };
            let mut e = carried(p, r);
            e.verification = Some(verification.clone());
            e.status = r.status.clone();
            if !status_ok || *r != e {
                return Err(bad(
                    "record differs from the box check (status or other fields)",
                ));
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ the store

/// A file type stored as a numbered chain per subject.
pub trait ChainFile: Serialize + DeserializeOwned + Clone + Send + Sync {
    /// Top-level S3 prefix.
    const DIR: &'static str;
    /// `statement_kind` for head records this crate writes itself (the backfill after a crash between the S3 write and the ledger write).
    const KIND: &'static str;
    fn subject(&self) -> &Hash32;
    fn seq(&self) -> u64;
    fn cause(&self) -> &Hash32;
    /// Identity whose ledger stream the head record goes to.
    fn owner(&self) -> &IdentityId;
    /// The box's signature on this file.
    fn box_signature(&self) -> Option<&BoxFileSignature>;
    fn with_box_signature(&self, sig: Option<BoxFileSignature>) -> Self;
    /// The stop subject this file belongs to (keys carry their owner: the ledger finds key heads
    /// and stops in the owner's stream).
    fn subject_of(&self) -> Subject;
}
impl ChainFile for IdentityRecordFile {
    const DIR: &'static str = "identities";
    const KIND: &'static str = "identity_record";
    fn subject(&self) -> &Hash32 {
        &self.record.identity
    }
    fn seq(&self) -> u64 {
        self.record.seq
    }
    fn cause(&self) -> &Hash32 {
        &self.record.cause
    }
    fn owner(&self) -> &IdentityId {
        &self.record.identity
    }
    fn subject_of(&self) -> Subject {
        Subject::Identity(self.record.identity.clone())
    }
    fn box_signature(&self) -> Option<&BoxFileSignature> {
        self.box_signature.as_ref()
    }
    fn with_box_signature(&self, sig: Option<BoxFileSignature>) -> Self {
        let mut f = self.clone();
        f.box_signature = sig;
        f
    }
}
impl ChainFile for KeyRecordFile {
    const DIR: &'static str = "keys";
    const KIND: &'static str = "key_record";
    fn subject(&self) -> &Hash32 {
        &self.record.key_ref
    }
    fn seq(&self) -> u64 {
        self.record.seq
    }
    fn cause(&self) -> &Hash32 {
        &self.record.cause
    }
    fn owner(&self) -> &IdentityId {
        &self.record.owner
    }
    fn subject_of(&self) -> Subject {
        Subject::Key(self.record.key_ref.clone(), self.record.owner.clone())
    }
    fn box_signature(&self) -> Option<&BoxFileSignature> {
        self.box_signature.as_ref()
    }
    fn with_box_signature(&self, sig: Option<BoxFileSignature>) -> Self {
        let mut f = self.clone();
        f.box_signature = sig;
        f
    }
}

/// The bytes the box signs for a chain file.
pub fn payload_of<F: ChainFile>(f: &F) -> Result<Vec<u8>, RuleBookError> {
    box_file_payload(&f.with_box_signature(None)).map_err(RuleBookError::Internal)
}

pub fn prefix_of<F: ChainFile>(subject: &Hash32) -> String {
    format!("{}/{}/", F::DIR, subject.0)
}
pub fn key_of<F: ChainFile>(subject: &Hash32, seq: u64) -> String {
    format!("{}/{}/{seq:012}.json", F::DIR, subject.0)
}

/// The `RecordHead` a file produces.
pub fn head_of<F: ChainFile>(f: &F) -> RecordHead {
    let s = f.subject_of();
    let (chain, id) = s.chain();
    RecordHead {
        chain: chain.into(),
        id: id.clone(),
        seq: f.seq(),
    }
}

fn s3(e: StoreError) -> RuleBookError {
    RuleBookError::S3Unavailable(e.0)
}

/// The box-signature verdicts of files that [`Env::files_of`] has just verified, one by one,
/// with `BoxKeys::verify_file` at their S3 times (it refuses any file that does not verify, so
/// every file it returns has a valid signature over exactly its own payload).
fn verdicts_of<F: ChainFile>(verified: &[F]) -> Result<BoxVerdicts, RuleBookError> {
    let mut v = BoxVerdicts::default();
    for f in verified {
        if let Some(sig) = f.box_signature() {
            v.insert(&payload_of(f)?, sig);
        }
    }
    Ok(v)
}

/// Whether a failed write may give its replay claim back: only when nothing can have reached S3
/// in any way. Written (`Ok`, a pending head record) or unknown (S3 unreachable, possibly
/// mid-write) keeps it: the statement stays used, and the user signs a new one.
fn certainly_unwritten(r: &Result<(), RuleBookError>) -> bool {
    !matches!(
        r,
        Ok(()) | Err(RuleBookError::WrittenHeadPending(_) | RuleBookError::S3Unavailable(_))
    )
}

/// An identity chain's files with S3 times, and its verified form (None when empty).
type IdentityFiles<C> = (Vec<(IdentityRecordFile, UnixMillis)>, Option<C>);

fn detected(
    subject: &Subject,
    reason: StopReason,
    seq: u64,
    detail: impl Into<String>,
) -> RuleBookError {
    RuleBookError::Detected(subject.clone(), Stop::new(reason, seq, detail))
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
    /// Turn an internal `Detected` into a recorded stop; pass everything else through.
    pub(crate) async fn finish<T>(&self, r: Result<T, RuleBookError>) -> Result<T, RuleBookError> {
        match r {
            Err(RuleBookError::Detected(subject, stop)) => Err(self.stop(&subject, stop).await),
            other => other,
        }
    }

    /// Raw files of a chain, oldest first, with S3 times: structure, canonical form and the
    /// rollback check. Empty if the subject does not exist.
    async fn files_of<F: ChainFile>(
        &self,
        subject: &Subject,
    ) -> Result<Vec<(F, UnixMillis)>, RuleBookError> {
        let id = subject.chain().1;
        let slots = scan_chain(&self.store, &prefix_of::<F>(id))
            .await
            .map_err(s3)?
            .map_err(|p| match p {
                ScanProblem::Gap { missing } => {
                    detected(subject, StopReason::Gap, missing, "seq missing")
                }
                ScanProblem::Duplicate { n } => {
                    detected(subject, StopReason::Duplicate, n, "stored more than once")
                }
                ScanProblem::Deleted { n } => {
                    detected(subject, StopReason::Deleted, n, "delete marker")
                }
                ScanProblem::BadName { key } => detected(
                    subject,
                    StopReason::Unreadable,
                    0,
                    format!("unexpected object {key}"),
                ),
            })?;
        self.check_head(subject, slots.len() as u64).await?;
        let mut out = Vec::with_capacity(slots.len());
        for s in &slots {
            let unreadable = |d: String| detected(subject, StopReason::Unreadable, s.n, d);
            let bytes = self
                .store
                .get_version(&s.key, &s.version_id)
                .await
                .map_err(s3)?
                .ok_or_else(|| {
                    detected(subject, StopReason::Deleted, s.n, "object version vanished")
                })?;
            let f: F = pb_formats::canonical::from_slice_checked(&bytes)
                .map_err(|e| unreadable(format!("json: {e}")))?;
            if canonical_bytes(&f).ok().as_deref() != Some(&bytes[..]) {
                return Err(unreadable("not canonical JSON".into()));
            }
            if f.subject() != id || f.seq() != s.n {
                return Err(detected(
                    subject,
                    StopReason::BrokenChain,
                    s.n,
                    "holds another subject or number",
                ));
            }
            // Only files the box itself accepted and signed exist.
            let sig = f.box_signature().cloned().ok_or_else(|| {
                detected(subject, StopReason::InvalidProof, s.n, "no box signature")
            })?;
            let valid = self
                .box_keys
                .verify_file(&payload_of(&f)?, &sig, s.last_modified)
                .await
                .map_err(crate::error::dependency_error)?;
            if !valid {
                return Err(detected(
                    subject,
                    StopReason::InvalidProof,
                    s.n,
                    "box signature does not verify",
                ));
            }
            out.push((f, s.last_modified));
        }
        // Retention is extended only once every record verified (never extend
        // junk): the head in force, and the record it replaced (N−1), checked at every pass and
        // extended only while short.
        if let Some(last) = slots.last() {
            self.note_head(&prefix_of::<F>(id), &last.key, &last.version_id);
        }
        if let [.., prev, _] = &slots[..] {
            self.note_pred(&prev.key, &prev.version_id);
        }
        Ok(out)
    }

    /// S3's head must not be behind the newest head this box's ledger records
    /// name, nor behind what this process has already seen.
    async fn check_head(&self, subject: &Subject, s3_len: u64) -> Result<(), RuleBookError> {
        let (chain, id) = subject.chain();
        let k = (chain.to_string(), id.clone());
        let view = self.first_view(subject).await?;
        let seen = self
            .seen_heads
            .lock()
            .map_err(|_| RuleBookError::Internal("lock".into()))?
            .get(&k)
            .copied()
            .unwrap_or(0);
        let floor = seen.max(view.head.unwrap_or(0));
        if s3_len < floor {
            return Err(detected(
                subject,
                StopReason::Rollback,
                floor,
                format!("S3 holds {s3_len} records, the box has recorded {floor}"),
            ));
        }
        let mut m = self
            .seen_heads
            .lock()
            .map_err(|_| RuleBookError::Internal("lock".into()))?;
        // No entry for a subject S3 has nothing of: anybody can name one.
        if s3_len > 0 {
            let e = m.entry(k).or_insert(0);
            *e = (*e).max(s3_len);
        }
        Ok(())
    }

    /// S3 ahead of the ledger (a crash between the two writes) — the chain has just been
    /// verified, so write the missing head record. Best effort: retried at the next read.
    async fn backfill_head<F: ChainFile>(&self, newest: Option<&F>) {
        let Some(f) = newest else { return };
        let subject = f.subject_of();
        let ledger_head = match self.first_view(&subject).await {
            Ok(v) => v.head.unwrap_or(0),
            Err(_) => return,
        };
        if f.seq() <= ledger_head {
            return;
        }
        let body = RecordBody::StatementAccepted {
            statement_hash: f.cause().clone(),
            identity: f.owner().clone(),
            statement_kind: F::KIND.into(),
            head: Some(head_of(f)),
            backfilled: true,
        };
        match self.writer.write(None, Some(f.owner()), body).await {
            Ok(()) | Err(WriteError::Queued) => self.bump_view_head(&subject, f.seq()),
            // Dropped: never lands, and resending would be refused again. Failed: retried at the
            // next read.
            Err(_) => {}
        }
    }

    async fn identity_files(
        &self,
        identity: &IdentityId,
    ) -> Result<IdentityFiles<V::Chain>, RuleBookError> {
        let subject = Subject::Identity(identity.clone());
        self.guard(&subject).await?;
        let files = self.files_of::<IdentityRecordFile>(&subject).await?;
        if files.is_empty() {
            // No such identity (keys-passkeys refuses to verify an empty chain by design).
            return Ok((files, None));
        }
        let plain: Vec<IdentityRecordFile> = files.iter().map(|(f, _)| f.clone()).collect();
        let box_signed = verdicts_of(&plain)?;
        let chain = self
            .verifier
            .verify_identity_chain(&plain, &box_signed)
            .map_err(|(seq, e)| {
                detected(&subject, StopReason::InvalidProof, seq, format!("{e:?}"))
            })?;
        self.backfill_head(plain.last()).await;
        Ok((files, Some(chain)))
    }

    /// The identity chain with its keys-passkeys verified form (`None` = no such identity): the
    /// records (with S3 times) for stored checks, the `Chain` for live ones.
    pub async fn identity_chain_verified(
        &self,
        identity: &IdentityId,
    ) -> Result<(Vec<Stored<IdentityRecord>>, Option<V::Chain>), RuleBookError> {
        // A canary identity named in the measured box-config resolves from the config only; any
        // identities/<canary>/ object in S3 is never read.
        if let Some(c) = self.verifier.config_identity(identity) {
            let (chain, record) = c.map_err(RuleBookError::Statement)?;
            return Ok((
                vec![Stored {
                    record,
                    last_modified: 0,
                }],
                Some(chain),
            ));
        }
        let r = self.identity_files(identity).await;
        let (files, chain) = self.finish(r).await?;
        let records = files
            .into_iter()
            .map(|(f, t)| Stored {
                record: f.record,
                last_modified: t,
            })
            .collect();
        Ok((records, chain))
    }

    /// Whole identity chain, every transition verified by keys-passkeys. Empty = no such
    /// identity. A broken chain is recorded as `ChainStopped` and refused until an `on_switch`.
    pub async fn identity_chain(
        &self,
        identity: &IdentityId,
    ) -> Result<Vec<Stored<IdentityRecord>>, RuleBookError> {
        Ok(self.identity_chain_verified(identity).await?.0)
    }

    async fn key_chain_inner(
        &self,
        key_ref: &KeyRef,
        owner: &IdentityId,
    ) -> Result<Vec<Stored<KeyRecord>>, RuleBookError> {
        let subject = Subject::Key(key_ref.clone(), owner.clone());
        self.guard(&subject).await?;
        let files = self.files_of::<KeyRecordFile>(&subject).await?;
        let Some((first, _)) = files.first() else {
            return Ok(Vec::new());
        };
        let owner_chain = match self.identity_chain(&first.record.owner).await {
            Ok(c) => c,
            Err(e @ RuleBookError::RecordChainBroken { .. }) => {
                return Err(detected(
                    &subject,
                    StopReason::InvalidProof,
                    1,
                    format!("owner: {e}"),
                ))
            }
            Err(e) => return Err(e),
        };
        let mut out: Vec<Stored<KeyRecord>> = Vec::with_capacity(files.len());
        let mut causes = BTreeSet::new();
        for (f, t) in &files {
            let seq = f.record.seq;
            if f.record.owner != *owner {
                return Err(detected(
                    &subject,
                    StopReason::InvalidProof,
                    seq,
                    "record names another owner",
                ));
            }
            // A proof authorises one transition only: a replayed statement (e.g. a second attach
            // reusing the first one's statement after a detach) is refused.
            if !causes.insert(f.record.cause.clone()) {
                return Err(detected(
                    &subject,
                    StopReason::InvalidProof,
                    seq,
                    "proof used twice in this chain",
                ));
            }
            let owner = record_at(&owner_chain, *t);
            check_key_transition(
                out.last().map(|s| &s.record),
                f,
                owner,
                &self.verifier,
                &self.box_keys,
                &self.door_ips,
            )
            .map_err(|e| detected(&subject, StopReason::InvalidProof, seq, e))?;
            out.push(Stored {
                record: f.record.clone(),
                last_modified: *t,
            });
        }
        self.backfill_head(files.last().map(|(f, _)| f)).await;
        Ok(out)
    }

    /// The owner named by a key chain's stored seq 1 (unverified; [`Self::key_chain`] then verifies
    /// the whole chain under it). None if seq 1 is absent or unreadable.
    pub async fn stored_key_owner(
        &self,
        key_ref: &KeyRef,
    ) -> Result<Option<IdentityId>, RuleBookError> {
        let key = key_of::<KeyRecordFile>(key_ref, 1);
        let versions: Vec<ObjectVersion> = self
            .store
            .list_versions(&key)
            .await
            .map_err(s3)?
            .into_iter()
            .filter(|v| v.key == key)
            .collect();
        let v = match &versions[..] {
            [] => return Ok(None),
            [v] if !v.delete_marker => v,
            // Several versions or a delete marker: which stream the owner's records are in is not
            // known, so refuse rather than guess (the chain read under the true owner stops it).
            _ => return Err(RuleBookError::InvalidRecord(KEY_SEQ1_AMBIGUOUS.into())),
        };
        let bytes = self
            .store
            .get_version(&key, &v.version_id)
            .await
            .map_err(s3)?;
        Ok(bytes
            .and_then(|b| pb_formats::canonical::from_slice_checked::<KeyRecordFile>(&b).ok())
            .map(|f| f.record.owner))
    }

    /// Whole key chain, every transition verified against the owner's identity at that S3 time.
    /// `owner` is the identity that owns the key (its ledger stream holds the key's heads and stops,
    /// and is read for them); every record must name it.
    pub async fn key_chain(
        &self,
        key_ref: &KeyRef,
        owner: &IdentityId,
    ) -> Result<Vec<Stored<KeyRecord>>, RuleBookError> {
        let r = self.key_chain_inner(key_ref, owner).await;
        self.finish(r).await
    }

    /// Write identity seq 1 (an identity is registered only once). `write` is
    /// keys-passkeys' accepted registration (live challenge checked there); its head record is
    /// written after the S3 put.
    /// `now` = the box's trusted now, used for retention.
    pub async fn create_identity(
        &self,
        write: &V::IdentityWrite,
        now: TrustedNow,
    ) -> Result<(), RuleBookError> {
        let (file, accepted) = self.verifier.identity_write_parts(write);
        self.refuse_config_identity(&file.record.identity)?;
        self.verifier
            .verify_identity_append(&[], &BoxVerdicts::default(), write)
            .map_err(|e| RuleBookError::InvalidRecord(format!("{e:?}")))?;
        let r = self.put_new(file, accepted.clone()).await;
        self.maintain_retention(now_ms(now)).await;
        r
    }

    /// Nothing is ever written for a canary identity from the box-config.
    fn refuse_config_identity(&self, identity: &IdentityId) -> Result<(), RuleBookError> {
        if self.verifier.config_identity(identity).is_some() {
            return Err(RuleBookError::InvalidRecord(
                "a canary identity from the box-config is never written".into(),
            ));
        }
        Ok(())
    }

    /// Append the next identity record. `write` is keys-passkeys' accepted transition (live
    /// statement with its replay claim, or a recovery); re-checked against the stored chain here.
    /// `now` = the box's trusted now, used for retention.
    pub async fn append_identity(
        &self,
        write: &V::IdentityWrite,
        now: TrustedNow,
    ) -> Result<(), RuleBookError> {
        let (file, accepted) = self.verifier.identity_write_parts(write);
        self.refuse_config_identity(&file.record.identity)?;
        let r = self.identity_files(&file.record.identity).await;
        let (files, _) = self.finish(r).await?;
        if files.is_empty() {
            return Err(RuleBookError::UnknownIdentity(file.record.identity.clone()));
        }
        let prefix: Vec<IdentityRecordFile> = files.into_iter().map(|(f, _)| f).collect();
        let box_signed = verdicts_of(&prefix)?;
        self.verifier
            .verify_identity_append(&prefix, &box_signed, write)
            .map_err(|e| RuleBookError::InvalidRecord(format!("{e:?}")))?;
        let r = self.put(file, accepted.clone()).await;
        // Certainly not written (refused, or another version landed first): give back the passkey
        // statement's replay claim so the user can re-sign.
        if certainly_unwritten(&r) {
            if let Some(signed) = self.verifier.identity_write_statement(write) {
                self.verifier.release(signed);
            }
        }
        self.maintain_retention(now_ms(now)).await;
        r
    }

    /// The live check of a key statement (every statement check, with its replay claim) against the owner's
    /// verified chain, before the box signs anything. Box-check proofs need none.
    pub(crate) async fn key_statement_live(
        &self,
        file: &KeyRecordFile,
        owner: &IdentityId,
        now: TrustedNow,
    ) -> Result<Option<pb_formats::statement::SignedStatement>, RuleBookError> {
        let KeyProof::Statement { signed } = &file.proof else {
            return Ok(None);
        };
        let (_, chain) = self.identity_chain_verified(owner).await?;
        let chain = chain.ok_or_else(|| RuleBookError::UnknownIdentity(owner.clone()))?;
        self.verifier
            .verify_live(signed, &chain, now)
            .map_err(RuleBookError::from)?;
        Ok(Some(signed.clone()))
    }

    /// The live check of an apply-path key statement whose replay claim keys-intake took
    /// before any KMS work. A statement proof needs its claim, and a box-check proof takes none.
    async fn key_statement_claimed(
        &self,
        file: &KeyRecordFile,
        owner: &IdentityId,
        now: TrustedNow,
        claimed: Option<&V::ReplayClaimed>,
    ) -> Result<(), RuleBookError> {
        match (&file.proof, claimed) {
            (KeyProof::Statement { signed }, Some(c)) => {
                let (_, chain) = self.identity_chain_verified(owner).await?;
                let chain = chain.ok_or_else(|| RuleBookError::UnknownIdentity(owner.clone()))?;
                self.verifier
                    .verify_live_claimed(signed, &chain, now, c)
                    .map_err(RuleBookError::from)
            }
            (KeyProof::Statement { .. }, None) => Err(RuleBookError::InvalidRecord(
                "a key statement is written only with the replay claim keys-intake took (claimed before sealing)"
                    .into(),
            )),
            (_, Some(_)) => Err(RuleBookError::InvalidRecord(
                "a replay claim was given for a record without a statement".into(),
            )),
            (_, None) => Ok(()),
        }
    }

    pub(crate) fn release_unwritten(
        &self,
        r: &Result<(), RuleBookError>,
        claimed: Option<&pb_formats::statement::SignedStatement>,
    ) {
        if let Some(signed) = claimed {
            if certainly_unwritten(r) {
                self.verifier.release(signed);
            }
        }
    }

    /// Write key seq 1: a `ConnectKey` statement by the owner, checked live here (`now`) and
    /// against the owner's newest record; then its head record.
    /// `now` = the box's trusted now.
    pub async fn create_key(
        &self,
        file: &KeyRecordFile,
        accepted: RecordBody,
        now: TrustedNow,
    ) -> Result<(), RuleBookError> {
        // A first-key statement is written only with its v1 (`Service::connect_new_tenant`).
        if let KeyProof::Statement { signed } = &file.proof {
            if matches!(
                signed.statement.body,
                StatementBody::ConnectKeyNewTenant { .. }
            ) {
                return Err(RuleBookError::InvalidRecord(
                    "a first-key statement is written with its rule book".into(),
                ));
            }
        }
        let claimed = self
            .key_statement_live(file, &file.record.owner, now)
            .await?;
        let r = self.create_key_claimed(file, accepted, now).await;
        self.release_unwritten(&r, claimed.as_ref());
        r
    }

    /// [`Self::create_key`] after the caller's live check of the statement, whose replay claim the
    /// caller holds and gives back on a certainly-unwritten result.
    pub(crate) async fn create_key_claimed(
        &self,
        file: &KeyRecordFile,
        accepted: RecordBody,
        now: TrustedNow,
    ) -> Result<(), RuleBookError> {
        let r = async {
            let owner = self.identity_chain(&file.record.owner).await?;
            check_key_transition(
                None,
                file,
                owner.last().map(|s| &s.record),
                &self.verifier,
                &self.box_keys,
                &self.door_ips,
            )
            .map_err(RuleBookError::InvalidRecord)?;
            self.put_new(file, accepted).await
        }
        .await;
        self.maintain_retention(now_ms(now)).await;
        r
    }

    /// Append the next key record, with its proof (a statement, or a box check), to an intact
    /// chain; then its head record. A statement proof comes from keys-intake's apply path with
    /// `claimed`, the replay claim it took before any KMS work: checked live here without
    /// claiming again, consumed by the write, and given back only when the write certainly did not
    /// reach S3. A box-check proof takes `None`.
    /// `now` = the box's trusted now.
    pub async fn append_key(
        &self,
        file: &KeyRecordFile,
        accepted: RecordBody,
        claimed: Option<V::ReplayClaimed>,
        now: TrustedNow,
    ) -> Result<(), RuleBookError> {
        let r = self
            .append_key_inner(file, accepted, claimed.as_ref(), now)
            .await;
        if let Some(c) = claimed {
            if certainly_unwritten(&r) {
                self.verifier.release_claimed(c);
            }
        }
        self.maintain_retention(now_ms(now)).await;
        r
    }

    /// A statement that attaches the key to a fund, or changes the exchange account of a key attached to one, is
    /// signed by an approver in that fund's newest rule book, as a connect is. Read and verified now, before the
    /// replay claim, so a refusal leaves the statement unused. Other statements and box checks: `Ok`.
    async fn fund_approves(
        &self,
        file: &KeyRecordFile,
        owner: &IdentityId,
    ) -> Result<(), RuleBookError> {
        let KeyProof::Statement { signed } = &file.proof else {
            return Ok(());
        };
        let fund = match &signed.statement.body {
            StatementBody::AttachToTenant { tenant, .. } => Some(tenant.clone()),
            StatementBody::ReplaceKey { .. } | StatementBody::SetExchangeKeyId { .. } => self
                .key_chain(&file.record.key_ref, owner)
                .await?
                .last()
                .and_then(|s| s.record.tenant.clone()),
            _ => None,
        };
        let Some(fund) = fund else {
            return Ok(());
        };
        let approvers = self.load_chain(&fund).await?.rulebook.approvers.identities;
        if !approvers.contains(&signed.statement.identity) {
            return Err(RuleBookError::Statement(
                pb_formats::api::StatementRefusal::NotAllowedForIdentity,
            ));
        }
        Ok(())
    }

    async fn append_key_inner(
        &self,
        file: &KeyRecordFile,
        accepted: RecordBody,
        claimed: Option<&V::ReplayClaimed>,
        now: TrustedNow,
    ) -> Result<(), RuleBookError> {
        // The owner comes from the stored chain, never from the caller's record.
        let owner = self
            .stored_key_owner(&file.record.key_ref)
            .await?
            .unwrap_or_else(|| file.record.owner.clone());
        if file.record.owner != owner {
            return Err(RuleBookError::InvalidRecord("owner never changes".into()));
        }
        self.fund_approves(file, &owner).await?;
        self.key_statement_claimed(file, &owner, now, claimed)
            .await?;
        let chain = self.key_chain(&file.record.key_ref, &owner).await?;
        let last = chain
            .last()
            .ok_or_else(|| RuleBookError::InvalidRecord("no such key chain".into()))?;
        if chain.iter().any(|s| s.record.cause == file.record.cause) {
            return Err(RuleBookError::InvalidRecord(
                "proof already used in this chain".into(),
            ));
        }
        let owner_chain = self.identity_chain(&last.record.owner).await?;
        check_key_transition(
            Some(&last.record),
            file,
            owner_chain.last().map(|s| &s.record),
            &self.verifier,
            &self.box_keys,
            &self.door_ips,
        )
        .map_err(RuleBookError::InvalidRecord)?;
        self.put(file, accepted).await
    }

    async fn put_new<F: ChainFile>(
        &self,
        f: &F,
        accepted: RecordBody,
    ) -> Result<(), RuleBookError> {
        // One first record per subject, ever: a stopped subject stays stopped, and a subject
        // the box's own ledger already names (its objects hard-deleted) is a rollback, not new.
        let subject = f.subject_of();
        self.guard(&subject).await?;
        if !self
            .store
            .list_versions(&prefix_of::<F>(f.subject()))
            .await
            .map_err(s3)?
            .is_empty()
        {
            return Err(RuleBookError::RecordExists(f.subject().clone()));
        }
        // Nothing in S3: only new if the box's ledger names no head for it either.
        let r = self.check_head(&subject, 0).await;
        self.finish(r).await?;
        self.put(f, accepted).await
    }

    /// Conditional S3 write (an ambiguous reply is settled by re-reading the key), then the
    /// head record. The head record must be `StatementAccepted { head }` naming exactly this write.
    async fn put<F: ChainFile>(&self, f: &F, accepted: RecordBody) -> Result<(), RuleBookError> {
        let head = head_of(f);
        match &accepted {
            RecordBody::StatementAccepted {
                head: Some(h),
                statement_hash,
                identity,
                backfilled: false,
                ..
            } if *h == head && statement_hash == f.cause() && identity == f.owner() => {}
            _ => {
                return Err(RuleBookError::InvalidRecord(
                    "head record must be StatementAccepted naming this write, its cause and owner"
                        .into(),
                ))
            }
        }
        // The box signs every chain file it writes (callers pass box_signature = None).
        let sig = self
            .box_keys
            .sign_file(&payload_of(f)?)
            .map_err(RuleBookError::Internal)?;
        let signed = f.with_box_signature(Some(sig));
        let key = key_of::<F>(f.subject(), f.seq());
        let bytes =
            canonical_bytes(&signed).map_err(|e| RuleBookError::InvalidRecord(e.to_string()))?;
        match self.put_settled(&key, &bytes).await? {
            Some(PutOutcome::Created { version_id }) => {
                // This write replaced seq N; extend it, and keep the new head alive.
                if f.seq() > 1 {
                    let prev_key = key_of::<F>(f.subject(), f.seq() - 1);
                    if let Ok(vs) = self.store.list_versions(&prev_key).await {
                        if let Some(v) = vs.iter().find(|v| v.key == prev_key && !v.delete_marker) {
                            self.note_replaced(&prev_key, &v.version_id);
                        }
                    }
                }
                self.note_head(&prefix_of::<F>(f.subject()), &key, &version_id);
            }
            _ if f.seq() == 1 => return Err(RuleBookError::RecordExists(f.subject().clone())),
            _ => return Err(RuleBookError::VersionTaken { version: f.seq() }),
        }
        {
            // In S3 now: never fail from here on before the ledger step, or a caller would treat
            // the write as certainly unwritten and release its replay claim (QA).
            let mut m = self
                .seen_heads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let e = m
                .entry((head.chain.clone(), f.subject().clone()))
                .or_insert(0);
            *e = (*e).max(f.seq());
        }
        // In S3 now; "accepted" only once the head record landed. A queued record will land
        // unchanged (never resent); a dropped or failed one is backfilled at the next read.
        match self.writer.write(None, Some(f.owner()), accepted).await {
            Ok(()) => {
                self.bump_view_head(&f.subject_of(), f.seq());
                Ok(())
            }
            Err(WriteError::Queued) => {
                self.bump_view_head(&f.subject_of(), f.seq());
                Err(RuleBookError::WrittenHeadPending(
                    "head record queued, not yet landed".into(),
                ))
            }
            Err(e) => Err(RuleBookError::WrittenHeadPending(e.to_string())),
        }
    }

    /// `put_if_absent`, with the rule for an ambiguous reply: re-read the key; identical bytes
    /// = written, different bytes = not ours, nothing = not written (refuse as S3 unavailable).
    pub(crate) async fn put_settled(
        &self,
        key: &str,
        bytes: &[u8],
    ) -> Result<Option<PutOutcome>, RuleBookError> {
        match self.store.put_if_absent(key, bytes).await {
            Ok(o @ PutOutcome::Created { .. }) => Ok(Some(o)),
            Ok(PutOutcome::AlreadyExists) => Ok(None),
            Err(e) => {
                let versions: Vec<ObjectVersion> = self
                    .store
                    .list_versions(key)
                    .await
                    .map_err(s3)?
                    .into_iter()
                    .filter(|v| v.key == key)
                    .collect();
                if let [v] = &versions[..] {
                    if !v.delete_marker
                        && self
                            .store
                            .get_version(key, &v.version_id)
                            .await
                            .map_err(s3)?
                            .as_deref()
                            == Some(bytes)
                    {
                        return Ok(Some(PutOutcome::Created {
                            version_id: v.version_id.clone(),
                        }));
                    }
                    return Ok(None);
                }
                Err(s3(e))
            }
        }
    }
}

/// The (tenant, exchange server) a connect statement names: for a first key, the tenant its rule book creates.
fn named_server_of(body: &StatementBody) -> (Option<&TenantId>, Option<&String>) {
    match body {
        StatementBody::ConnectKey {
            tenant,
            exchange_host,
            ..
        } => (tenant.as_ref(), exchange_host.as_ref()),
        // The tenant counts only with a server: a first key connected before servers were named carries neither.
        StatementBody::ConnectKeyNewTenant {
            rulebook_hash,
            exchange_host,
            ..
        } => (
            exchange_host.as_ref().map(|_| rulebook_hash),
            exchange_host.as_ref(),
        ),
        _ => (None, None),
    }
}

/// The canary role a connect statement names (None for any other statement or a first-key statement).
fn connect_role(body: &StatementBody) -> Option<pb_formats::keys::CanaryRole> {
    match body {
        StatementBody::ConnectKey { canary_role, .. } => *canary_role,
        _ => None,
    }
}
