//! Test doubles for this crate and for other crates' tests (feature `test-util`; never in a release
//! build). The real ledger writer is the mTLS client to pb-ledger.

use crate::key::{KeyError, RecordKey};
use crate::ledger::{Clock, LedgerError, LedgerWriter};
use pb_formats::record::BoxRecord;
use pb_formats::{Hash32, UnixMillis};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Mutex;

/// Sign raw bytes with a record key, outside any recorder (vectors and tamper tests only).
pub fn sign_raw(key: &RecordKey, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
    key.sign(msg)
}

/// In-memory ledger. `set_failing(true)` makes every write fail as if the ledger were down;
/// `refuse_seq` makes writes of one seq fail with a given (e.g. permanent) error.
#[derive(Default)]
pub struct MemoryLedger {
    records: Mutex<Vec<(BoxRecord, Hash32)>>,
    failing: AtomicBool,
    by_seq: Mutex<HashMap<u64, LedgerError>>,
}

impl MemoryLedger {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set_failing(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }
    pub fn refuse_seq(&self, seq: u64, error: LedgerError) {
        self.by_seq.lock().expect("ledger mutex").insert(seq, error);
    }
    pub fn clear_refusals(&self) {
        self.by_seq.lock().expect("ledger mutex").clear();
    }
    pub fn records(&self) -> Vec<(BoxRecord, Hash32)> {
        self.records.lock().expect("ledger mutex").clone()
    }
    pub fn seqs(&self) -> Vec<u64> {
        self.records().iter().map(|(r, _)| r.seq).collect()
    }
}

impl LedgerWriter for MemoryLedger {
    async fn write(&self, record: &BoxRecord, record_hash: &Hash32) -> Result<(), LedgerError> {
        if let Some(e) = self.by_seq.lock().expect("ledger mutex").get(&record.seq) {
            return Err(e.clone());
        }
        if self.failing.load(Ordering::SeqCst) {
            return Err(LedgerError::Unreachable);
        }
        self.records
            .lock()
            .expect("ledger mutex")
            .push((record.clone(), record_hash.clone()));
        Ok(())
    }
}

/// A clock the test sets.
pub struct FixedClock(pub AtomicI64);

impl FixedClock {
    pub fn at(ms: UnixMillis) -> Self {
        FixedClock(AtomicI64::new(ms))
    }
    pub fn advance(&self, ms: i64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    // §71.13: test-util helper, listed in scripts/gated-constructors.list (owner: box-records).
    #[allow(clippy::disallowed_methods)]
    fn now(&self) -> pb_formats::time::TrustedNow {
        // Test double only (FORMATS 67.15 allows tests to construct trusted time).
        let ms = u64::try_from(self.0.load(Ordering::SeqCst)).unwrap_or(0);
        pb_formats::time::TrustedNow::from_trusted_clock(ms)
    }
}

/// Run a future built only from the doubles above (which never wait) without an async runtime.
/// Panics instead of hanging if the future is still pending after a bounded number of polls.
pub fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    for _ in 0..1000 {
        if let std::task::Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::yield_now();
    }
    panic!("block_on: future not ready; test-util doubles must not wait on I/O");
}

/// A pin as a verifier would hold it after checking an attestation (tests only: real pins come
/// from a verified attestation document, FORMATS 10 and 16).
pub fn test_pin(key: &RecordKey, pcr0: &str) -> pb_formats::record::PinnedRecordKey {
    pb_formats::record::PinnedRecordKey {
        pcr0: pcr0.to_owned(),
        record_key_id: key.record_key_id().clone(),
        record_public_key: pb_formats::B64u::encode(key.public_key()),
        attestation_sha256: Hash32::of(b"test attestation"),
        pinned_at: 0,
    }
}

/// The `RecordSigner` pb-ledger would list for `key` (its document is the stand-in whose hash
/// [`test_pin`] carries).
pub fn test_signer(key: &RecordKey, pcr0: &str) -> pb_formats::api::RecordSigner {
    pb_formats::api::RecordSigner {
        pinned: test_pin(key, pcr0),
        attestation_document: pb_formats::B64u::encode(b"test attestation"),
    }
}

/// A [`crate::PinVerifier`] like box-main's: each "attestation" (by document bytes) attests one PCR0
/// and one record-key hash; a candidate key counts only if its hash is the attested one.
#[derive(Default)]
pub struct AttestedPins {
    /// document bytes → (pcr0, SHA-256 of the attested record key)
    pub attested: Vec<(Vec<u8>, String, Hash32)>,
}

impl AttestedPins {
    pub fn of(keys: &[(&RecordKey, &str)]) -> Self {
        // The stand-in document is shared, so attest by key: one entry per key, same document.
        AttestedPins {
            attested: keys
                .iter()
                .map(|(k, p)| {
                    (
                        b"test attestation".to_vec(),
                        (*p).to_owned(),
                        k.record_key_id().clone(),
                    )
                })
                .collect(),
        }
    }
}

impl crate::PinVerifier for AttestedPins {
    fn pin_from_attestation(
        &self,
        attestation_document: &pb_formats::B64u,
        record_public_key: &pb_formats::B64u,
    ) -> Option<pb_formats::record::PinnedRecordKey> {
        let doc = attestation_document.decode().ok()?;
        let key = record_public_key.decode().ok()?;
        let id = Hash32::of(&key);
        let (_, pcr0, attested) = self
            .attested
            .iter()
            .find(|(d, _, a)| *d == doc && *a == id)?;
        Some(pb_formats::record::PinnedRecordKey {
            pcr0: pcr0.clone(),
            record_key_id: attested.clone(),
            record_public_key: record_public_key.clone(),
            attestation_sha256: Hash32::of(&doc),
            pinned_at: 0,
        })
    }
}

/// A [`crate::VersionStatus`]: the PCR0s switched off now; `fresh: false` answers None.
pub struct Versions {
    pub off: Vec<String>,
    pub fresh: bool,
}

impl Versions {
    pub fn all_on() -> Self {
        Versions {
            off: vec![],
            fresh: true,
        }
    }
}

impl Versions {
    /// Its snapshot at release-log seq 1 (tests that do not move the log).
    // §71.13: test-util helper, listed in scripts/gated-constructors.list (owner: box-records).
    #[allow(clippy::disallowed_methods)]
    pub fn snap(&self) -> crate::VersionSnapshot {
        crate::VersionSnapshot::new(1, self.off.clone())
    }
}

impl crate::VersionStatus for Versions {
    fn snapshot(&self) -> Option<crate::VersionSnapshot> {
        self.fresh.then(|| self.snap())
    }
}
