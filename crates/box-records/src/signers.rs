//! Ledger read results (FORMATS 19.5, 39, 40.4, 52.9, 54): every record pb-ledger returns is
//! re-verified under a signer the box verified itself. pb-ledger lists each record key once per
//! page with the attestation it was pinned from (`RecordSigner`); a ledger cannot produce a valid
//! AWS attestation binding its own key to an activated PCR0, so a ledger-supplied key never counts.
//!
//! box-main's ledger adapter calls [`verify_page`] on every page of `BoxOrdersResponse`,
//! `BoxKeysResponse` (and box-heads results) before anything reaches box-limits or keys-intake,
//! pages to `next_cursor = None`, and treats any error as "not yet counted" (fail closed).

use crate::startup::PinVerifier;
use crate::verify::verify_record;
use pb_formats::api::{HeadOwner, OrderRecord, RecordSigner};
use pb_formats::record::{BoxRecord, PinnedRecordKey};
use pb_formats::{Hash32, UnixMillis};
use std::collections::BTreeMap;

/// A ledger record that verified under a signer the box verified itself, and sits in the stream it
/// was queried from. Only [`verify_page`] makes one.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedRecord {
    record: BoxRecord,
    /// PCR0 of the box version that signed it, from the attestation-verified pin.
    signer_pcr0: String,
    /// The day it reached the ledger, on order pages only (FORMATS 71.7).
    arrived_day_ms: Option<UnixMillis>,
}

/// One record of a ledger page: a bare record (`BoxKeysResponse`, box-heads results) or an order
/// record with its ledger arrival day (`BoxOrdersResponse`, FORMATS 71.7).
pub trait PageRecord {
    fn record(&self) -> &BoxRecord;
    /// UTC midnight (ms) of the day the record reached the ledger, where the page carries it.
    fn arrived_day_ms(&self) -> Option<UnixMillis>;
}

impl PageRecord for BoxRecord {
    fn record(&self) -> &BoxRecord {
        self
    }
    fn arrived_day_ms(&self) -> Option<UnixMillis> {
        None
    }
}

impl PageRecord for OrderRecord {
    fn record(&self) -> &BoxRecord {
        &self.record
    }
    fn arrived_day_ms(&self) -> Option<UnixMillis> {
        Some(self.arrived_day_ms)
    }
}

/// One UTC day in milliseconds.
pub const DAY_MS: UnixMillis = 86_400_000;

impl VerifiedRecord {
    /// The day the record reached the ledger (UTC midnight, ms), from an order page (FORMATS 71.7);
    /// `None` on other pages. It is pb-ledger's claim, not signed: [`verify_page`] only checks it
    /// is a UTC midnight. box-limits treats a record whose signer was switched off at its record
    /// time OR at any moment of this day as restrict-only.
    pub fn arrived_day_ms(&self) -> Option<UnixMillis> {
        self.arrived_day_ms
    }
    pub fn record(&self) -> &BoxRecord {
        &self.record
    }
    pub fn into_record(self) -> BoxRecord {
        self.record
    }
    /// PCR0 of the box version that signed it, from the signer pin the box verified itself.
    pub fn signer_pcr0(&self) -> &str {
        &self.signer_pcr0
    }
    /// Is the box version that signed it switched off in `now`, a snapshot taken when the answer
    /// is USED (FORMATS 67.12): at each order, never frozen when an index was rebuilt, so an off
    /// switch that lands later applies at once. Such a version could backdate its own `at`, so its
    /// records may only make the box MORE restrictive (FORMATS 61.4, 67.10): its approvals count
    /// and its request ids stay in the duplicate index, its refusals never reduce counted
    /// turnover. Keep [`Self::signer_pcr0`] with whatever is derived from the record and ask again.
    pub fn signer_switched_off(&self, now: &VersionSnapshot) -> bool {
        now.switched_off(&self.signer_pcr0)
    }
}

impl std::ops::Deref for VerifiedRecord {
    type Target = BoxRecord;
    fn deref(&self) -> &BoxRecord {
        &self.record
    }
}

/// The release log as box-freshness last read it (FORMATS 34, 61.4, 61.9). box-main answers from a
/// fresh read: the head seq and every PCR0 a `BoxVersion` off switch in force names. `None` = not
/// fresh (the read is refused).
pub trait VersionStatus: Send + Sync {
    fn snapshot(&self) -> Option<VersionSnapshot>;
}

/// One view of the release log (FORMATS 34, 61.4, 67.12). Take one where a switched-off answer is
/// used (each order) and ask [`VerifiedRecord::signer_switched_off`] against it. A caller that
/// must see one unchanged state across several steps checks [`VersionSnapshot::still_current`]
/// after the last one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionSnapshot {
    log_seq: u64,
    switched_off: std::collections::BTreeSet<String>,
}

impl VersionSnapshot {
    /// For box-main's [`VersionStatus`] implementation (from box-freshness) and tests only. A
    /// snapshot is a view at one moment: use it for one order or one resumption, never keep it.
    pub fn new(log_seq: u64, switched_off: impl IntoIterator<Item = String>) -> Self {
        VersionSnapshot {
            log_seq,
            switched_off: switched_off.into_iter().collect(),
        }
    }
    /// Take one now; `NotFresh` if the release log is not fresh.
    pub fn take(versions: &impl VersionStatus) -> Result<Self, PageError> {
        versions.snapshot().ok_or(PageError::NotFresh)
    }
    pub fn log_seq(&self) -> u64 {
        self.log_seq
    }
    pub fn switched_off(&self, pcr0: &str) -> bool {
        self.switched_off.contains(pcr0)
    }
    /// After the last step: Ok only if a fresh snapshot now equals this one, so every step saw the
    /// state that still holds. Otherwise restart.
    pub fn still_current(&self, versions: &impl VersionStatus) -> Result<(), PageError> {
        match versions.snapshot() {
            None => Err(PageError::NotFresh),
            Some(now) if now == *self => Ok(()),
            Some(_) => Err(PageError::FreshnessChanged),
        }
    }
}

/// Most verified signers kept (one per box version that wrote records; far fewer in practice).
pub const MAX_CACHED_SIGNERS: usize = 1024;

/// Signers verified so far in this boot, by record key id. Verifying an attestation is costly; the
/// same few record keys sign every page. Only a pin that passed [`PinVerifier`] and matched the
/// ledger's claims is ever stored. `pinned_at` is the ledger's own claim (not attested): never
/// rely on it.
#[derive(Debug, Default)]
pub struct SignerCache {
    verified: BTreeMap<Hash32, PinnedRecordKey>,
}

impl SignerCache {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.verified.len()
    }
    pub fn is_empty(&self) -> bool {
        self.verified.is_empty()
    }
}

/// Why a page was refused. Every kind refuses the WHOLE page: the caller treats the result as not
/// read (FORMATS 40.4 `TurnoverNotYetCounted`, 54 `Busy`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PageError {
    /// A signer's attestation did not verify, or the ledger's pin disagrees with it.
    BadSigner { record_key_id: Hash32 },
    /// The same record key listed twice with different pins or documents.
    ConflictingSigner { record_key_id: Hash32 },
    /// A record names a key no verified signer has.
    UnknownSigner { record_key_id: Hash32 },
    /// A record does not verify under its signer.
    BadRecord { index: usize },
    /// A record outside the stream that was queried.
    WrongStream { index: usize },
    /// A ledger arrival day that is not a UTC midnight (FORMATS 71.7).
    BadArrival { index: usize },
    /// More distinct signers than [`MAX_CACHED_SIGNERS`].
    TooManySigners,
    /// From [`VersionSnapshot::take`] / [`VersionSnapshot::still_current`] (never from
    /// [`verify_page`]): the release log is not fresh, so whether a signer is switched off cannot
    /// be told.
    NotFresh,
    /// From [`VersionSnapshot::still_current`]: the release log moved since the snapshot.
    FreshnessChanged,
}

impl std::fmt::Display for PageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ledger page refused: {self:?}")
    }
}
impl std::error::Error for PageError {}

/// Verify one ledger page. Every signer is checked (also one no record uses), then every record
/// under its verified signer and against the queried stream. `Ok` holds every record, in order.
/// `records` is a `BoxOrdersResponse`'s `&[OrderRecord]` (each arrival day carried through to
/// [`VerifiedRecord::arrived_day_ms`], FORMATS 71.7) or another page's `&[BoxRecord]`.
pub fn verify_page<R: PageRecord>(
    cache: &mut SignerCache,
    pins: &impl PinVerifier,
    owner: &HeadOwner,
    signers: &[RecordSigner],
    records: &[R],
) -> Result<Vec<VerifiedRecord>, PageError> {
    // Cheap bound before any attestation is verified.
    if signers.len() > MAX_CACHED_SIGNERS {
        return Err(PageError::TooManySigners);
    }
    // Signers first, into a page-local set: nothing enters the cache unless the whole page passes.
    let mut page: BTreeMap<Hash32, PinnedRecordKey> = BTreeMap::new();
    for s in signers {
        let id = s.pinned.record_key_id.clone();
        if let Some(seen) = page.get(&id) {
            if *seen != s.pinned || s.pinned.attestation_sha256 != doc_hash(s)? {
                return Err(PageError::ConflictingSigner { record_key_id: id });
            }
            continue;
        }
        if let Some(known) = cache.verified.get(&id) {
            // Already verified: the ledger must name the same pin (and document) again.
            if *known != s.pinned || s.pinned.attestation_sha256 != doc_hash(s)? {
                return Err(PageError::ConflictingSigner { record_key_id: id });
            }
        } else if !signer_verifies(pins, s) {
            return Err(PageError::BadSigner { record_key_id: id });
        }
        page.insert(id, s.pinned.clone());
    }
    let mut out = Vec::with_capacity(records.len());
    for (index, item) in records.iter().enumerate() {
        let r = item.record();
        // The arrival day is pb-ledger's unsigned claim: only its shape is checked. No order check
        // against `at`: clocks at midnight may honestly put arrival a day before the record time.
        let arrived_day_ms = item.arrived_day_ms();
        // Within the contract integer range (FORMATS 1), so a consumer adding a day cannot overflow.
        let max = crate::validate::MAX_SAFE_INTEGER as UnixMillis;
        if arrived_day_ms.is_some_and(|d| !(0..=max).contains(&d) || d % DAY_MS != 0) {
            return Err(PageError::BadArrival { index });
        }
        let pin = page
            .get(&r.record_key_id)
            .or_else(|| cache.verified.get(&r.record_key_id))
            .ok_or_else(|| PageError::UnknownSigner {
                record_key_id: r.record_key_id.clone(),
            })?;
        if verify_record(r, pin).is_err() {
            return Err(PageError::BadRecord { index });
        }
        let in_stream = match owner {
            HeadOwner::Tenant(t) => r.tenant.as_ref() == Some(t),
            HeadOwner::Identity(i) => r.identity.as_ref() == Some(i),
        };
        if !in_stream {
            return Err(PageError::WrongStream { index });
        }
        out.push(VerifiedRecord {
            record: r.clone(),
            signer_pcr0: pin.pcr0.clone(),
            arrived_day_ms,
        });
    }
    let new = page
        .keys()
        .filter(|k| !cache.verified.contains_key(*k))
        .count();
    if cache.verified.len() + new > MAX_CACHED_SIGNERS {
        return Err(PageError::TooManySigners);
    }
    cache.verified.extend(page);
    Ok(out)
}

fn doc_hash(s: &RecordSigner) -> Result<Hash32, PageError> {
    s.attestation_document
        .decode()
        .map(|d| Hash32::of(&d))
        .map_err(|_| PageError::BadSigner {
            record_key_id: s.pinned.record_key_id.clone(),
        })
}

/// The ledger's pin counts only if it is exactly the pin the attestation yields for its key
/// (FORMATS 19.5, 52.9): same comparison as [`crate::Recorder::start`].
fn signer_verifies(pins: &impl PinVerifier, s: &RecordSigner) -> bool {
    let Ok(doc) = s.attestation_document.decode() else {
        return false;
    };
    let Some(derived) =
        pins.pin_from_attestation(&s.attestation_document, &s.pinned.record_public_key)
    else {
        return false;
    };
    let given = &s.pinned;
    derived.pcr0 == given.pcr0
        && derived.record_key_id == given.record_key_id
        && derived.record_public_key == given.record_public_key
        && given.attestation_sha256 == Hash32::of(&doc)
        // The pin must also be self-consistent (key id = SHA-256 of the key).
        && given
            .record_public_key
            .decode()
            .is_ok_and(|k| Hash32::of(&k) == given.record_key_id)
}
