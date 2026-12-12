//! The box's signature on every chain file it writes to S3 (FORMATS 29): identity, key and
//! rule-book files, signed with the record key over `BOX_FILE_SIGNING_PREFIX` ‖ the canonical bytes
//! of the file with `box_signature` = null.
//!
//! Two shapes, producing identical signatures:
//! - typed: [`Recorder::sign_box_file`] / [`verify_box_file`] on the pb-formats file types;
//! - payload: [`Recorder::sign_box_file_payload`] / [`verify_box_file_payload`] on the unsigned
//!   canonical bytes, for callers whose ports do not depend on these types (box-rulebook).
//!
//! The payload calls accept only bytes that are exactly the canonical encoding of one of the three
//! file types with no signature, so the record key can never be used to sign arbitrary bytes.
//!
//! Whether the signing key's box version was activated and not switched off when the object was
//! stored (FORMATS 29.1, 34.3) is the caller's check: this crate has no release-log view.

use crate::key::verify_ml_dsa_65;
use crate::ledger::{Clock, LedgerWriter};
use crate::recorder::{RecordError, Recorder};
use crate::verify::VerifyError;
use pb_formats::canonical::canonical_bytes;
use pb_formats::identity::IdentityRecordFile;
use pb_formats::keys::KeyRecordFile;
use pb_formats::record::{BoxFileSignature, PinnedRecordKey, BOX_FILE_SIGNING_PREFIX};
use pb_formats::rulebook::RuleBookFile;
use pb_formats::{B64u, Hash32};
use serde::de::DeserializeOwned;
use serde::Serialize;

/// A chain file the box signs (FORMATS 29.1).
pub trait BoxSignedFile: Serialize + DeserializeOwned + Clone {
    fn box_signature(&self) -> Option<&BoxFileSignature>;
    fn set_box_signature(&mut self, signature: Option<BoxFileSignature>);
}

macro_rules! box_signed_file {
    ($t:ty) => {
        impl BoxSignedFile for $t {
            fn box_signature(&self) -> Option<&BoxFileSignature> {
                self.box_signature.as_ref()
            }
            fn set_box_signature(&mut self, signature: Option<BoxFileSignature>) {
                self.box_signature = signature;
            }
        }
    };
}
box_signed_file!(IdentityRecordFile);
box_signed_file!(KeyRecordFile);
box_signed_file!(RuleBookFile);

/// Canonical bytes of the file with `box_signature` = null: what the signature covers (after the
/// prefix).
pub fn unsigned_bytes<F: BoxSignedFile>(file: &F) -> Result<Vec<u8>, RecordError> {
    let mut unsigned = file.clone();
    unsigned.set_box_signature(None);
    canonical_bytes(&unsigned).map_err(RecordError::Encoding)
}

fn signing_input(unsigned: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(BOX_FILE_SIGNING_PREFIX.len() + unsigned.len());
    msg.extend_from_slice(BOX_FILE_SIGNING_PREFIX);
    msg.extend_from_slice(unsigned);
    msg
}

/// True when `unsigned` is exactly the canonical encoding of an unsigned `F`.
fn is_canonical_unsigned<F: BoxSignedFile>(unsigned: &[u8]) -> bool {
    match pb_formats::canonical::from_slice_checked::<F>(unsigned) {
        Ok(file) => {
            file.box_signature().is_none()
                && canonical_bytes(&file).is_ok_and(|bytes| bytes == unsigned)
        }
        Err(_) => false,
    }
}

/// The payload guard: one of the three chain-file types, unsigned, in canonical form.
fn is_unsigned_chain_file(unsigned: &[u8]) -> bool {
    is_canonical_unsigned::<IdentityRecordFile>(unsigned)
        || is_canonical_unsigned::<KeyRecordFile>(unsigned)
        || is_canonical_unsigned::<RuleBookFile>(unsigned)
}

impl<W: LedgerWriter, C: Clock> Recorder<W, C> {
    /// Sign a chain file right before it is written to S3 (FORMATS 29.1, then 21.1). Sets
    /// `box_signature`, replacing any previous one. Synchronous; writes nothing to the ledger.
    pub fn sign_box_file<F: BoxSignedFile>(&self, file: &mut F) -> Result<(), RecordError> {
        let unsigned = unsigned_bytes(file)?;
        let signature = self.sign_unsigned_file(&unsigned)?;
        file.set_box_signature(Some(signature));
        Ok(())
    }

    /// As [`Self::sign_box_file`], on the canonical bytes of the file with `box_signature` = null.
    /// Refuses (`Invalid`) anything that is not exactly such a file.
    pub fn sign_box_file_payload(&self, unsigned: &[u8]) -> Result<BoxFileSignature, RecordError> {
        if !is_unsigned_chain_file(unsigned) {
            return Err(RecordError::Invalid(
                "not the canonical bytes of an unsigned chain file",
            ));
        }
        self.sign_unsigned_file(unsigned)
    }

    fn sign_unsigned_file(&self, unsigned: &[u8]) -> Result<BoxFileSignature, RecordError> {
        let sig = self
            .record_key()
            .sign(&signing_input(unsigned))
            .map_err(RecordError::Key)?;
        Ok(BoxFileSignature {
            record_key_id: self.record_key_id().clone(),
            sig: B64u::encode(&sig),
        })
    }
}

/// Verify a stored chain file's `box_signature` against a pinned record key (FORMATS 29.1, 16).
/// Refuses a file without a signature. The activation / switch-off check is the caller's.
pub fn verify_box_file<F: BoxSignedFile>(
    file: &F,
    pin: &PinnedRecordKey,
) -> Result<(), VerifyError> {
    let signature = file.box_signature().ok_or(VerifyError::BadSignature)?;
    let unsigned = unsigned_bytes(file).map_err(|_| VerifyError::Encoding)?;
    verify_signature(&unsigned, signature, pin)
}

/// As [`verify_box_file`], on the canonical bytes of the file with `box_signature` = null. Bytes
/// that are not such a file never verify.
pub fn verify_box_file_payload(
    unsigned: &[u8],
    signature: &BoxFileSignature,
    pin: &PinnedRecordKey,
) -> Result<(), VerifyError> {
    if !is_unsigned_chain_file(unsigned) {
        return Err(VerifyError::Invalid(
            "not the canonical bytes of an unsigned chain file",
        ));
    }
    verify_signature(unsigned, signature, pin)
}

fn verify_signature(
    unsigned: &[u8],
    signature: &BoxFileSignature,
    pin: &PinnedRecordKey,
) -> Result<(), VerifyError> {
    let public_key = pin
        .record_public_key
        .decode()
        .map_err(|_| VerifyError::BadPin)?;
    if pin.record_key_id != Hash32::of(&public_key) || crate::validate::pcr0(&pin.pcr0).is_err() {
        return Err(VerifyError::BadPin);
    }
    if signature.record_key_id != pin.record_key_id {
        return Err(VerifyError::WrongKey);
    }
    let sig = signature
        .sig
        .decode()
        .map_err(|_| VerifyError::BadSignature)?;
    if verify_ml_dsa_65(&public_key, &signing_input(unsigned), &sig) {
        Ok(())
    } else {
        Err(VerifyError::BadSignature)
    }
}
