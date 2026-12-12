//! The box's TLS key pin (FORMATS §10, §27.3, §33).
//!
//! PB never chains the box's certificate to a CA. It fetches `/.well-known/attestation?nonce=…` from the keys host,
//! verifies the document (box-attest-seal's verifier, §25), and pins `SHA-256(SPKI)` for the PCR0 the document
//! names. The order link then accepts only a certificate with that SPKI, and only while that PCR0 is still on the
//! allow-list (§33.2). TLS's own `CertificateVerify` proves possession (§33.1, [`crate::tls`]).

use box_attest_seal::verify::{verify_document, CheckTime, TrustAnchor, VerifyError};
use pb_formats::attestation::AttestationResponse;
use pb_formats::{Hash32, FORMAT_VERSION};
use sha2::{Digest, Sha256};
use std::sync::RwLock;

use crate::allow::AllowFile;

/// A verified pin: the box version's TLS key and the PCR0 that vouches for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxPin {
    pub spki_sha256: Hash32,
    pub pcr0: String,
    pub record_key_id: Hash32,
    /// The box version's ML-DSA-65 record public key, bound by the same attestation (user_data[32..64]). Used to
    /// verify box-signed records PB reads (FORMATS §10 "Who trusts the record key").
    pub record_public_key: pb_formats::B64u,
    /// SHA-256 of the attestation document the pin came from.
    pub attestation_sha256: Hash32,
}

impl BoxPin {
    /// The pin in pb-formats' form, for box-records' `verify_record`.
    pub fn record_key(&self) -> pb_formats::record::PinnedRecordKey {
        pb_formats::record::PinnedRecordKey {
            pcr0: self.pcr0.clone(),
            record_key_id: self.record_key_id.clone(),
            record_public_key: self.record_public_key.clone(),
            attestation_sha256: self.attestation_sha256.clone(),
            pinned_at: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinError {
    UnsupportedVersion,
    /// The response's nonce or the document's signed nonce is not ours.
    Nonce,
    Document(VerifyError),
    Malformed(&'static str),
    /// `user_data[0..32]`, `tls_spki_sha256` and the SPKI on the connection the response came over disagree.
    TlsKey,
    /// `user_data[32..64]`, `record_key_id` and SHA-256(`record_public_key`) disagree.
    RecordKey,
    /// The document's PCR0 is all zeros (a debug-mode enclave) or not on the allow-list.
    Pcr0NotActivated,
    /// `local_standin` disagrees with the root the document chained to, or a stand-in document in a build that
    /// does not accept one (FORMATS §10, §13.8).
    StandinFlag,
    /// A second TLS key for a PCR0 that is already pinned (FORMATS §33.2): the same image launched elsewhere, or a
    /// re-seal bug. Refused, with an alarm; the existing pin stays.
    SecondKeyForPcr0,
}

/// Verify a live attestation response that arrived over a connection whose server SPKI hash is `conn_spki`.
pub fn verify_response(
    resp: &AttestationResponse,
    nonce: &[u8; 32],
    conn_spki: &Hash32,
    anchor: &TrustAnchor,
    allow: &AllowFile,
    now_ms: i64,
) -> Result<BoxPin, PinError> {
    if resp.v != FORMAT_VERSION {
        return Err(PinError::UnsupportedVersion);
    }
    if resp.nonce.decode().ok().as_deref() != Some(&nonce[..]) {
        return Err(PinError::Nonce);
    }
    let doc = resp
        .document
        .decode()
        .map_err(|_| PinError::Malformed("document not base64url"))?;
    let v = verify_document(&doc, anchor, CheckTime::At(now_ms)).map_err(PinError::Document)?;
    if v.nonce.as_deref() != Some(&nonce[..]) {
        return Err(PinError::Nonce);
    }
    // A stand-in document is accepted only by a local build, and only when it chained to the stand-in root.
    let standin_anchor = !matches!(anchor, TrustAnchor::Aws);
    if resp.local_standin != v.local_standin || v.local_standin != standin_anchor {
        return Err(PinError::StandinFlag);
    }
    let ud = v.user_data.as_deref().ok_or(PinError::TlsKey)?;
    if ud.len() != 64 {
        return Err(PinError::Malformed("user_data is not 64 bytes"));
    }
    let ud_spki = Hash32(hex::encode(&ud[..32]));
    if ud_spki != resp.tls_spki_sha256 || &ud_spki != conn_spki {
        return Err(PinError::TlsKey);
    }
    let pk = resp
        .record_public_key
        .decode()
        .map_err(|_| PinError::Malformed("record_public_key not base64url"))?;
    let pk_hash = Sha256::digest(&pk);
    if ud[32..] != pk_hash[..] || hex::encode(pk_hash) != resp.record_key_id.0 {
        return Err(PinError::RecordKey);
    }
    let pcr0 = v.pcr0_hex();
    if pcr0.is_empty() || pcr0.bytes().all(|c| c == b'0') || !allow.allows(&pcr0) {
        return Err(PinError::Pcr0NotActivated);
    }
    Ok(BoxPin {
        spki_sha256: ud_spki,
        pcr0,
        record_key_id: resp.record_key_id.clone(),
        record_public_key: resp.record_public_key.clone(),
        attestation_sha256: Hash32::of(&doc),
    })
}

/// Pins by PCR0. Exactly one TLS key per PCR0 (FORMATS §33.2).
#[derive(Default)]
pub struct PinStore {
    pins: RwLock<Vec<BoxPin>>,
}

impl PinStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a verified pin. The same pin again is a no-op; a different key for a pinned PCR0 is refused.
    pub fn insert(&self, pin: BoxPin) -> Result<(), PinError> {
        let mut pins = self.pins.write().unwrap_or_else(|p| p.into_inner());
        match pins.iter().find(|p| p.pcr0 == pin.pcr0) {
            // The same key re-attested (a fresh document) is the same pin.
            Some(p) if p.spki_sha256 == pin.spki_sha256 && p.record_key_id == pin.record_key_id => {
                Ok(())
            }
            Some(_) => Err(PinError::SecondKeyForPcr0),
            None => {
                pins.push(pin);
                Ok(())
            }
        }
    }

    /// The pin for a certificate whose SPKI hash is `spki`, if its PCR0 is still allowed.
    pub fn live_pin(&self, spki: &Hash32, allow: &AllowFile) -> Option<BoxPin> {
        let pins = self.pins.read().unwrap_or_else(|p| p.into_inner());
        pins.iter()
            .find(|p| &p.spki_sha256 == spki && allow.allows(&p.pcr0))
            .cloned()
    }

    /// The live pin whose record key is `record_key_id` (for verifying box-signed records).
    pub fn live_by_record_key(&self, record_key_id: &Hash32, allow: &AllowFile) -> Option<BoxPin> {
        let pins = self.pins.read().unwrap_or_else(|p| p.into_inner());
        pins.iter()
            .find(|p| &p.record_key_id == record_key_id && allow.allows(&p.pcr0))
            .cloned()
    }

    /// Whether any pin is live (for health output and to decide whether to fetch an attestation first).
    pub fn any_live(&self, allow: &AllowFile) -> bool {
        let pins = self.pins.read().unwrap_or_else(|p| p.into_inner());
        pins.iter().any(|p| allow.allows(&p.pcr0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(spki: &[u8], pcr0: char) -> BoxPin {
        BoxPin {
            spki_sha256: Hash32::of(spki),
            pcr0: pcr0.to_string().repeat(96),
            record_key_id: Hash32::of(b"rk"),
            record_public_key: pb_formats::B64u::encode(b"pk"),
            attestation_sha256: Hash32::of(b"doc"),
        }
    }

    // FORMATS §33.2: exactly one TLS key per PCR0; a second one is refused and the first stays.
    #[test]
    fn second_key_for_a_pinned_pcr0_is_refused() {
        let s = PinStore::new();
        s.insert(pin(b"a", 'a')).unwrap();
        s.insert(pin(b"a", 'a')).unwrap();
        assert_eq!(s.insert(pin(b"b", 'a')), Err(PinError::SecondKeyForPcr0));
        s.insert(pin(b"b", 'b')).unwrap();
        assert_eq!(s.pins.read().unwrap().len(), 2);
    }
}
