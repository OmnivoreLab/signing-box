//! Checking a box record: the rule every reader applies (pb-ledger on ingest, box-limits when
//! recounting turnover after a restart, the watcher, `caphub verify`).

use crate::key::verify_ml_dsa_65;
use crate::validate;
use pb_formats::record::{BoxRecord, PinnedRecordKey};
use pb_formats::{Hash32, FORMAT_VERSION};

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    UnknownVersion(u16),
    /// The record's `record_key_id` has no pin (FORMATS 16), or is not SHA-256 of the key given.
    WrongKey,
    /// The pin itself is inconsistent (its key id is not SHA-256 of its key, or its PCR0 is bad).
    BadPin,
    /// PCR0 malformed or all zeros, or a body / stream field invalid.
    Invalid(&'static str),
    /// The record's PCR0 is not the PCR0 its key was pinned with (another box version).
    WrongBox,
    Encoding,
    BadSignature,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for VerifyError {}

/// Verify a record against a key pinned from a verified attestation (FORMATS 10, 16). This is the
/// check every reader uses: key id, PCR0, shape and ML-DSA-65 signature must all match the pin.
pub fn verify_record(record: &BoxRecord, pin: &PinnedRecordKey) -> Result<(), VerifyError> {
    let public_key = pin
        .record_public_key
        .decode()
        .map_err(|_| VerifyError::BadPin)?;
    if pin.record_key_id != Hash32::of(&public_key) || validate::pcr0(&pin.pcr0).is_err() {
        return Err(VerifyError::BadPin);
    }
    if record.record_key_id != pin.record_key_id {
        return Err(VerifyError::WrongKey);
    }
    if record.box_pcr0 != pin.pcr0 {
        return Err(VerifyError::WrongBox);
    }
    verify_record_signature(record, &public_key)
}

/// Lower level: shape and signature against a raw public key, with no PCR0 binding. Use only with
/// a key you already trust for this box version (e.g. the running box re-reading its own records);
/// every other reader uses [`verify_record`] with a pin.
pub fn verify_record_signature(
    record: &BoxRecord,
    record_public_key: &[u8],
) -> Result<(), VerifyError> {
    if record.v != FORMAT_VERSION {
        return Err(VerifyError::UnknownVersion(record.v));
    }
    if record.record_key_id != Hash32::of(record_public_key) {
        return Err(VerifyError::WrongKey);
    }
    validate::boot_and_seq(&record.boot_id, record.seq)
        .map_err(|e| VerifyError::Invalid(invalid_what(e)))?;
    validate::record_shape(
        &record.box_pcr0,
        record.tenant.as_ref(),
        record.identity.as_ref(),
        &record.body,
    )
    .map_err(|e| VerifyError::Invalid(invalid_what(e)))?;
    let sig = record.sig.decode().map_err(|_| VerifyError::BadSignature)?;
    let bytes = record.signing_bytes().map_err(|_| VerifyError::Encoding)?;
    if verify_ml_dsa_65(record_public_key, &bytes, &sig) {
        Ok(())
    } else {
        Err(VerifyError::BadSignature)
    }
}

fn invalid_what(e: crate::recorder::RecordError) -> &'static str {
    match e {
        crate::recorder::RecordError::Invalid(w) => w,
        _ => "invalid",
    }
}

/// A problem in the per-boot record sequence (FORMATS 14): how a withheld record shows up.
#[derive(Debug, PartialEq, Eq)]
pub enum SeqProblem {
    /// Seqs `from..=to` are missing in this boot (between seen records, or before the first one).
    Gap { boot_id: String, from: u64, to: u64 },
    /// The same seq appears with two different records in one boot.
    Repeat { boot_id: String, seq: u64 },
}

/// Check the per-boot sequences of a set of records (already signature-checked). Records may
/// arrive in any order; identical copies (same record hash) are ignored. The newest seq of each
/// boot cannot be checked for withholding here: readers compare it with later records or alarm
/// when a boot goes quiet.
pub fn check_sequences<'a>(records: impl IntoIterator<Item = &'a BoxRecord>) -> Vec<SeqProblem> {
    use std::collections::{BTreeMap, HashMap};
    // Keyed by box version and boot: another box version reusing a boot_id is a different sequence.
    let mut boots: HashMap<(String, String), BTreeMap<u64, Hash32>> = HashMap::new();
    let mut problems = Vec::new();
    for r in records {
        let Ok(h) = r.hash() else { continue };
        let seqs = boots
            .entry((r.record_key_id.0.clone(), r.boot_id.0.clone()))
            .or_default();
        match seqs.get(&r.seq) {
            Some(existing) if *existing != h => problems.push(SeqProblem::Repeat {
                boot_id: r.boot_id.0.clone(),
                seq: r.seq,
            }),
            Some(_) => {}
            None => {
                seqs.insert(r.seq, h);
            }
        }
    }
    let mut boot_ids: Vec<_> = boots.keys().cloned().collect();
    boot_ids.sort();
    for b in boot_ids {
        let mut expected = 1u64;
        for &seq in boots[&b].keys() {
            if seq > expected {
                problems.push(SeqProblem::Gap {
                    boot_id: b.1.clone(),
                    from: expected,
                    to: seq - 1,
                });
            }
            expected = seq.saturating_add(1);
        }
    }
    problems
}
