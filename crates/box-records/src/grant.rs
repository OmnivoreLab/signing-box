//! FORMATS §71.146: the box signs a my-events read grant with its record key, under
//! [`READ_GRANT_SIGNING_PREFIX`](pb_formats::record::READ_GRANT_SIGNING_PREFIX).
use crate::key::{verify_ml_dsa_65, KeyError, RecordKey};
use pb_formats::record::LedgerReadGrant;
use pb_formats::B64u;

impl RecordKey {
    /// Sets `record_key_id` to this key's and `sig` to ML-DSA-65 over the grant's signing bytes. A grant of the
    /// wrong shape is never signed.
    pub fn sign_read_grant(&self, grant: &mut LedgerReadGrant) -> Result<(), KeyError> {
        grant.record_key_id = self.record_key_id().clone();
        if !grant.shape_ok() {
            return Err(KeyError::Sign);
        }
        let bytes = grant.signing_bytes().map_err(|_| KeyError::Sign)?;
        grant.sig = Some(B64u::encode(&self.sign(&bytes)?));
        Ok(())
    }
}

/// The grant's signature verifies under `public_key` (which the caller has pinned for the live box). Shape and
/// expiry are the caller's to check.
pub fn verify_read_grant(public_key: &[u8], grant: &LedgerReadGrant) -> bool {
    let Some(sig) = grant.sig.as_ref().and_then(|s| s.decode().ok()) else {
        return false;
    };
    grant
        .signing_bytes()
        .is_ok_and(|b| verify_ml_dsa_65(public_key, &b, &sig))
}

impl<W: crate::ledger::LedgerWriter, C: crate::ledger::Clock> crate::recorder::Recorder<W, C> {
    /// FORMATS §71.146: sign a read grant with this boot's record key (the key the ledger pins for the live box).
    pub fn sign_read_grant(&self, grant: &mut LedgerReadGrant) -> Result<(), KeyError> {
        self.record_key().sign_read_grant(grant)
    }
}
