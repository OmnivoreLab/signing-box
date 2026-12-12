//! Authenticator data, parsed exactly (FORMATS 4.2 / 5.4):
//! `rpIdHash(32) | flags(1) | signCount(4) | [attested credential data] | [extensions]`.
//! Attested credential data = `aaguid(16) | credIdLen(2, big-endian) | credId | COSE_Key`.
//! The flags decide which optional parts must be present. Any byte left over is refused.

use crate::cbor;
use crate::error::Refusal;

pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
pub const FLAG_BE: u8 = 0x08;
pub const FLAG_BS: u8 = 0x10;
pub const FLAG_AT: u8 = 0x40;
pub const FLAG_ED: u8 = 0x80;

#[derive(Debug)]
pub struct AttestedCredential<'a> {
    pub aaguid: [u8; 16],
    pub credential_id: &'a [u8],
    /// Exact COSE_Key bytes as the authenticator wrote them (the identity is their SHA-256).
    pub cose_key: &'a [u8],
}

#[derive(Debug)]
pub struct AuthenticatorData<'a> {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    /// Not enforced: synced passkeys report 0 (FORMATS 5.4).
    pub sign_count: u32,
    pub attested: Option<AttestedCredential<'a>>,
}

impl<'a> AuthenticatorData<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, Refusal> {
        if raw.len() < 37 || raw.len() > crate::MAX_AUTHENTICATOR_DATA {
            return Err(Refusal::Malformed("authenticator data length"));
        }
        let rp_id_hash: [u8; 32] = raw[..32].try_into().expect("length checked");
        let flags = raw[32];
        let sign_count = u32::from_be_bytes(raw[33..37].try_into().expect("length checked"));
        let mut pos = 37;

        let attested = if flags & FLAG_AT != 0 {
            if raw.len() < pos + 18 {
                return Err(Refusal::Malformed("attested credential data"));
            }
            let aaguid: [u8; 16] = raw[pos..pos + 16].try_into().expect("length checked");
            let id_len = u16::from_be_bytes([raw[pos + 16], raw[pos + 17]]) as usize;
            pos += 18;
            if id_len == 0 || id_len > crate::MAX_CREDENTIAL_ID || raw.len() < pos + id_len {
                return Err(Refusal::Malformed("credential id length"));
            }
            let credential_id = &raw[pos..pos + id_len];
            pos += id_len;
            let (_, used) =
                cbor::decode_prefix(&raw[pos..]).map_err(|_| Refusal::UnsupportedKey)?;
            let cose_key = &raw[pos..pos + used];
            pos += used;
            Some(AttestedCredential {
                aaguid,
                credential_id,
                cose_key,
            })
        } else {
            None
        };

        if flags & FLAG_ED != 0 {
            let (ext, used) =
                cbor::decode_prefix(&raw[pos..]).map_err(|_| Refusal::Malformed("extensions"))?;
            cbor::as_map(&ext).map_err(|_| Refusal::Malformed("extensions"))?;
            pos += used;
        }
        if pos != raw.len() {
            return Err(Refusal::Malformed("trailing bytes in authenticator data"));
        }
        Ok(AuthenticatorData {
            rp_id_hash,
            flags,
            sign_count,
            attested,
        })
    }

    /// FORMATS 4.2 / 5.4: rpIdHash is SHA-256 of the exact keys host; UP and UV are set; BS is
    /// never set without BE.
    pub fn check_rp_and_flags(&self, expected_rp_id_hash: &[u8; 32]) -> Result<(), Refusal> {
        if aws_lc_rs::constant_time::verify_slices_are_equal(&self.rp_id_hash, expected_rp_id_hash)
            .is_err()
        {
            return Err(Refusal::RpIdHashMismatch);
        }
        if self.flags & FLAG_UP == 0 {
            return Err(Refusal::UserNotPresent);
        }
        if self.flags & FLAG_UV == 0 {
            return Err(Refusal::UserNotVerified);
        }
        if self.flags & FLAG_BS != 0 && self.flags & FLAG_BE == 0 {
            return Err(Refusal::InvalidBackupFlags);
        }
        Ok(())
    }
}
