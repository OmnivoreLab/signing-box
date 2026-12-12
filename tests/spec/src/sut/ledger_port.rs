//! box-records' ledger verifier (F§19.5, §40.4, §52.9, §61.4, §61.9): `box_records::verify_page`, which
//! box-main's ledger adapter calls on every page before anything reaches box-limits. It verifies each
//! `RecordSigner`'s attestation through a `PinVerifier` (box-attest-seal's Nitro verifier in the box;
//! here a stand-in that knows which documents the harness's attestation root signed), then every
//! record under its verified signer and against the queried stream. Whether a signer's box version is
//! switched off is asked of each verified record when it is used (F§67.12), never fixed at verification.

use box_records::{PinVerifier, SignerCache, VersionSnapshot};
use pb_formats::api::{BoxOrdersResponse, HeadOwner};
use pb_formats::record::{BoxRecord, PinnedRecordKey};
use pb_formats::{B64u, Hash32};

/// A stand-in for box-attest-seal's attestation verifier: the attestation documents the harness's
/// attestation root signed, each binding one PCR0 to one record key, and the PCR0s activated per the
/// release log. A document yields a pin only for its own key and only if its PCR0 is activated.
#[derive(Clone, Debug, Default)]
pub struct Attestations {
    /// (document bytes, PCR0, SHA-256 of the attested record key)
    pub attested: Vec<(Vec<u8>, String, Hash32)>,
    pub activated: Vec<String>,
}

impl PinVerifier for Attestations {
    fn pin_from_attestation(
        &self,
        attestation_document: &B64u,
        record_public_key: &B64u,
    ) -> Option<PinnedRecordKey> {
        let doc = attestation_document.decode().ok()?;
        let key = record_public_key.decode().ok()?;
        let id = Hash32::of(&key);
        let (_, pcr0, _) = self
            .attested
            .iter()
            .find(|(d, _, k)| *d == doc && *k == id)?;
        if !self.activated.contains(pcr0) {
            return None;
        }
        Some(PinnedRecordKey {
            pcr0: pcr0.clone(),
            record_key_id: id,
            record_public_key: record_public_key.clone(),
            attestation_sha256: Hash32::of(&doc),
            pinned_at: 0,
        })
    }
}

/// Verifies one `BoxOrdersResponse` page for `owner`'s stream. Ok = every record, in order, each with
/// whether its signer's version is switched off at use, given the PCR0s in `switched_off` (its records
/// only restrict, F§61.4, §67.10, §67.12); Err = the page must not count.
/// `VersionSnapshot::new` is box-main-only outside test code (F§70.13, §71.13); this harness crate is test
/// code, and the allow stays on this one function.
#[allow(clippy::disallowed_methods)]
pub fn verify_page(
    page: &BoxOrdersResponse,
    attestations: &Attestations,
    switched_off: &[String],
    owner: &HeadOwner,
) -> Result<Vec<(BoxRecord, bool)>, String> {
    let mut cache = SignerCache::new();
    let now = VersionSnapshot::new(1, switched_off.iter().cloned());
    box_records::verify_page(
        &mut cache,
        attestations,
        owner,
        &page.signers,
        &page
            .records
            .iter()
            .map(|o| o.record.clone())
            .collect::<Vec<_>>(),
    )
    .map(|records| {
        records
            .into_iter()
            .map(|r| {
                let off = r.signer_switched_off(&now);
                (r.into_record(), off)
            })
            .collect()
    })
    .map_err(|e| format!("{e:?}"))
}
