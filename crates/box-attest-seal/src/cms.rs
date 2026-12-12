//! KMS `CiphertextForRecipient`: CMS EnvelopedData (RFC 5652) encrypted to the box's one-time
//! RSA-2048 key (FORMATS §26.5).
//!
//! Accepted shape, nothing else:
//!
//! ContentInfo(envelopedData) -> EnvelopedData (no originatorInfo, no unprotectedAttrs) ->
//! exactly one KeyTransRecipientInfo (rid not interpreted; AWS does not document it) with
//! RSAES-OAEP whose parameters are absent or exactly SHA-256 / MGF1-SHA-256 / empty label ->
//! EncryptedContentInfo(id-data, AES-256-CBC with a 16-byte IV, primitive [0] content, PKCS#7).
//! The data key inside must be exactly 32 bytes.
//!
//! The DER reader is strict: single-byte tags, definite minimal lengths, no trailing bytes.

use crate::seal::{RecipientKey, SealError, DATA_KEY_LEN};
use aws_lc_rs::cipher::{DecryptionContext, PaddedBlockDecryptingKey, UnboundCipherKey, AES_256};
use aws_lc_rs::iv::FixedLength;
use zeroize::Zeroizing;

const OID_ENVELOPED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03];
const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_RSAES_OAEP: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x07];
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
const OID_P_SPECIFIED: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x09];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

const SEQ: u8 = 0x30;
const SET: u8 = 0x31;
const INT: u8 = 0x02;
const OCTETS: u8 = 0x04;
const OID: u8 = 0x06;
const NULL: u8 = 0x05;
const CTX0_CONS: u8 = 0xa0;
const CTX0_PRIM: u8 = 0x80;
const CTX1_CONS: u8 = 0xa1;
const CTX2_CONS: u8 = 0xa2;

/// Upper bound for a CiphertextForRecipient (a 32-byte data key is about 470 bytes).
pub const MAX_CMS_LEN: usize = 8 * 1024;

fn bad(m: &'static str) -> SealError {
    SealError::Crypto(m)
}

/// Strict DER cursor.
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.0.first().copied()
    }

    fn tlv(&mut self) -> Result<(u8, &'a [u8]), SealError> {
        let b = self.0;
        let (&tag, rest) = b.split_first().ok_or(bad("CMS: truncated"))?;
        if tag & 0x1f == 0x1f {
            return Err(bad("CMS: multi-byte tag"));
        }
        let (&l0, rest) = rest.split_first().ok_or(bad("CMS: truncated"))?;
        let (len, rest) = if l0 < 0x80 {
            (l0 as usize, rest)
        } else {
            let n = (l0 & 0x7f) as usize;
            if n == 0 {
                return Err(bad("CMS: indefinite length"));
            }
            if n > 4 || rest.len() < n {
                return Err(bad("CMS: bad length"));
            }
            let (lb, rest) = rest.split_at(n);
            if lb[0] == 0 {
                return Err(bad("CMS: non-minimal length"));
            }
            let len = lb.iter().fold(0usize, |a, b| (a << 8) | *b as usize);
            if len < 0x80 {
                return Err(bad("CMS: non-minimal length"));
            }
            (len, rest)
        };
        if rest.len() < len {
            return Err(bad("CMS: truncated"));
        }
        let (v, rest) = rest.split_at(len);
        self.0 = rest;
        Ok((tag, v))
    }

    fn expect(&mut self, tag: u8, what: &'static str) -> Result<&'a [u8], SealError> {
        match self.tlv()? {
            (t, v) if t == tag => Ok(v),
            _ => Err(bad(what)),
        }
    }

    fn done(&self, what: &'static str) -> Result<(), SealError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(bad(what))
        }
    }
}

/// AlgorithmIdentifier whose parameters must be absent or NULL; returns the OID.
fn alg_no_params<'a>(v: &'a [u8], what: &'static str) -> Result<&'a [u8], SealError> {
    let mut d = Der(v);
    let oid = d.expect(OID, what)?;
    if !d.is_empty() {
        let p = d.expect(NULL, what)?;
        if !p.is_empty() {
            return Err(bad(what));
        }
    }
    d.done(what)?;
    Ok(oid)
}

/// RSAES-OAEP AlgorithmIdentifier: params absent, or exactly SHA-256 / MGF1(SHA-256) / empty label.
fn check_oaep(alg: &[u8]) -> Result<(), SealError> {
    let mut d = Der(alg);
    if d.expect(OID, "CMS: key encryption OID")? != OID_RSAES_OAEP {
        return Err(bad("CMS: key encryption is not RSAES-OAEP"));
    }
    if d.is_empty() {
        return Ok(());
    }
    let params = d.expect(SEQ, "CMS: OAEP params")?;
    d.done("CMS: OAEP trailing data")?;
    let mut p = Der(params);
    // hashFunc [0]: must be present (its default is SHA-1).
    if p.peek_tag() != Some(CTX0_CONS) {
        return Err(bad("CMS: OAEP hash must be SHA-256"));
    }
    let h = p.expect(CTX0_CONS, "CMS: OAEP hash must be SHA-256")?;
    let mut h = Der(h);
    if alg_no_params(h.expect(SEQ, "CMS: OAEP hash")?, "CMS: OAEP hash")? != OID_SHA256 {
        return Err(bad("CMS: OAEP hash must be SHA-256"));
    }
    h.done("CMS: OAEP hash")?;
    // maskGenFunc [1]: must be present (its default is MGF1-SHA-1).
    if p.peek_tag() != Some(CTX1_CONS) {
        return Err(bad("CMS: OAEP MGF must be MGF1-SHA-256"));
    }
    let m = p.expect(CTX1_CONS, "CMS: OAEP MGF must be MGF1-SHA-256")?;
    let mut m = Der(m);
    let mut mgf = Der(m.expect(SEQ, "CMS: OAEP MGF")?);
    m.done("CMS: OAEP MGF")?;
    if mgf.expect(OID, "CMS: OAEP MGF")? != OID_MGF1 {
        return Err(bad("CMS: OAEP MGF must be MGF1"));
    }
    if alg_no_params(mgf.expect(SEQ, "CMS: OAEP MGF hash")?, "CMS: OAEP MGF hash")? != OID_SHA256 {
        return Err(bad("CMS: OAEP MGF must be MGF1-SHA-256"));
    }
    mgf.done("CMS: OAEP MGF")?;
    // pSourceFunc [2]: optional; if present, pSpecified with an empty label.
    if p.peek_tag() == Some(CTX2_CONS) {
        let mut s = Der(p.expect(CTX2_CONS, "CMS: OAEP label")?);
        let mut ps = Der(s.expect(SEQ, "CMS: OAEP label")?);
        s.done("CMS: OAEP label")?;
        if ps.expect(OID, "CMS: OAEP label")? != OID_P_SPECIFIED
            || !ps.expect(OCTETS, "CMS: OAEP label")?.is_empty()
        {
            return Err(bad("CMS: OAEP label must be empty"));
        }
        ps.done("CMS: OAEP label")?;
    }
    p.done("CMS: OAEP params trailing data")
}

/// Open KMS's `CiphertextForRecipient` with the one-time key. Returns the 32-byte data key.
/// Maximum nesting depth accepted when normalizing BER.
const MAX_BER_DEPTH: usize = 16;

/// Real KMS `CiphertextForRecipient` is BER, as streaming CMS encoders emit it: indefinite-length constructed
/// values ending in end-of-contents, and the encrypted content as a constructed `[0]` of OCTET STRING chunks. This
/// re-encodes it as DER (definite minimal lengths; a constructed `[0]`/OCTET STRING whose children are all
/// primitive OCTET STRINGs becomes one primitive value of their concatenation), so the strict parser below
/// still checks every OID, the OAEP parameters, CBC and the IV unchanged. DER input comes out byte-identical.
fn ber_to_der(input: &[u8]) -> Result<Vec<u8>, SealError> {
    let (out, rest) = ber_value(input, 0)?;
    if !rest.is_empty() {
        return Err(bad("CMS: trailing bytes"));
    }
    Ok(out)
}

fn der_header(tag: u8, len: usize, out: &mut Vec<u8>) {
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

/// One BER value -> (DER encoding, remaining input).
fn ber_value(b: &[u8], depth: usize) -> Result<(Vec<u8>, &[u8]), SealError> {
    if depth > MAX_BER_DEPTH {
        return Err(bad("CMS: nesting too deep"));
    }
    let (&tag, rest) = b.split_first().ok_or(bad("CMS: truncated"))?;
    if tag & 0x1f == 0x1f {
        return Err(bad("CMS: multi-byte tag"));
    }
    let constructed = tag & 0x20 != 0;
    let (&l0, mut rest) = rest.split_first().ok_or(bad("CMS: truncated"))?;
    // Children (constructed) or contents (primitive).
    let mut children: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut prim: &[u8] = &[];
    if l0 == 0x80 {
        if !constructed {
            return Err(bad("CMS: indefinite length on a primitive"));
        }
        loop {
            if rest.len() >= 2 && rest[0] == 0 && rest[1] == 0 {
                rest = &rest[2..];
                break;
            }
            if rest.is_empty() {
                return Err(bad("CMS: missing end-of-contents"));
            }
            let (child, r) = ber_value(rest, depth + 1)?;
            children.push((child[0], child));
            rest = r;
        }
    } else {
        let (len, r) = if l0 < 0x80 {
            (l0 as usize, rest)
        } else {
            let n = (l0 & 0x7f) as usize;
            if n == 0 || n > 4 || rest.len() < n {
                return Err(bad("CMS: bad length"));
            }
            let (lb, r) = rest.split_at(n);
            (lb.iter().fold(0usize, |a, x| (a << 8) | *x as usize), r)
        };
        if r.len() < len {
            return Err(bad("CMS: truncated"));
        }
        let (v, r) = r.split_at(len);
        rest = r;
        if constructed {
            let mut c = v;
            while !c.is_empty() {
                let (child, cr) = ber_value(c, depth + 1)?;
                children.push((child[0], child));
                c = cr;
            }
        } else {
            prim = v;
        }
    }
    let mut out = Vec::new();
    if !constructed {
        der_header(tag, prim.len(), &mut out);
        out.extend_from_slice(prim);
        return Ok((out, rest));
    }
    // A chunked string ([0] IMPLICIT OCTET STRING, or constructed OCTET STRING): all children primitive OCTET
    // STRINGs -> one primitive value.
    if (tag == 0xa0 || tag == 0x24)
        && !children.is_empty()
        && children.iter().all(|(t, _)| *t == 0x04)
    {
        let mut data = Vec::new();
        for (_, c) in &children {
            let (_, v) = Der(c).tlv()?;
            data.extend_from_slice(v);
        }
        der_header(tag & !0x20, data.len(), &mut out);
        out.extend_from_slice(&data);
        return Ok((out, rest));
    }
    let body: Vec<u8> = children.into_iter().flat_map(|(_, c)| c).collect();
    der_header(tag, body.len(), &mut out);
    out.extend_from_slice(&body);
    Ok((out, rest))
}

pub fn open_ciphertext_for_recipient(
    rk: &RecipientKey,
    cms: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    if cms.len() > MAX_CMS_LEN {
        return Err(bad("CMS: too large"));
    }
    // KMS answers in BER (indefinite lengths, chunked content); the checks below run on its DER form.
    let der = ber_to_der(cms)?;
    let mut top = Der(&der);
    let ci = top.expect(SEQ, "CMS: ContentInfo")?;
    top.done("CMS: trailing bytes")?;
    let mut ci = Der(ci);
    if ci.expect(OID, "CMS: content type")? != OID_ENVELOPED_DATA {
        return Err(bad("CMS: not EnvelopedData"));
    }
    let mut content = Der(ci.expect(CTX0_CONS, "CMS: content")?);
    ci.done("CMS: ContentInfo trailing data")?;
    let mut ed = Der(content.expect(SEQ, "CMS: EnvelopedData")?);
    content.done("CMS: content trailing data")?;

    let ver = ed.expect(INT, "CMS: EnvelopedData version")?;
    if ver != [0] && ver != [2] {
        return Err(bad("CMS: EnvelopedData version"));
    }
    let mut recips = Der(ed.expect(SET, "CMS: recipientInfos (no originatorInfo allowed)")?);
    let eci = ed.expect(SEQ, "CMS: EncryptedContentInfo")?;
    ed.done("CMS: unexpected fields after EncryptedContentInfo")?;

    let mut ktri = Der(recips.expect(SEQ, "CMS: recipient must be KeyTransRecipientInfo")?);
    recips.done("CMS: exactly one recipient")?;
    let kv = ktri.expect(INT, "CMS: KTRI version")?;
    if kv != [0] && kv != [2] {
        return Err(bad("CMS: KTRI version"));
    }
    match ktri.tlv()? {
        (SEQ, _) | (CTX0_PRIM, _) => {}
        _ => return Err(bad("CMS: KTRI rid")),
    }
    check_oaep(ktri.expect(SEQ, "CMS: key encryption algorithm")?)?;
    let encrypted_key = ktri.expect(OCTETS, "CMS: encryptedKey")?;
    ktri.done("CMS: KTRI trailing data")?;

    let mut eci = Der(eci);
    if eci.expect(OID, "CMS: inner content type")? != OID_DATA {
        return Err(bad("CMS: inner content type must be id-data"));
    }
    let mut alg = Der(eci.expect(SEQ, "CMS: content encryption algorithm")?);
    if alg.expect(OID, "CMS: content encryption OID")? != OID_AES256_CBC {
        return Err(bad("CMS: content encryption must be AES-256-CBC"));
    }
    let iv = alg.expect(OCTETS, "CMS: AES-CBC IV")?;
    alg.done("CMS: AES-CBC params trailing data")?;
    let iv: [u8; 16] = iv
        .try_into()
        .map_err(|_| bad("CMS: AES-CBC IV must be 16 bytes"))?;
    let content = eci.expect(CTX0_PRIM, "CMS: encryptedContent must be primitive [0]")?;
    eci.done("CMS: EncryptedContentInfo trailing data")?;
    if content.is_empty() || content.len() % 16 != 0 {
        return Err(bad("CMS: encryptedContent length"));
    }

    let cek = rk.decrypt_key_transport(encrypted_key)?;
    if cek.len() != 32 {
        return Err(bad("CMS: content key must be 32 bytes"));
    }
    let key = UnboundCipherKey::new(&AES_256, &cek).map_err(|_| bad("CMS: AES key"))?;
    let key = PaddedBlockDecryptingKey::cbc_pkcs7(key).map_err(|_| bad("CMS: AES key"))?;
    let mut buf = Zeroizing::new(content.to_vec());
    let n = key
        .decrypt(&mut buf, DecryptionContext::Iv128(FixedLength::from(iv)))
        .map_err(|_| bad("CMS: AES-CBC decrypt or padding"))?
        .len();
    if n != DATA_KEY_LEN {
        return Err(bad("CMS: data key must be 32 bytes"));
    }
    Ok(Zeroizing::new(buf[..n].to_vec()))
}

#[cfg(test)]
pub(crate) mod build {
    //! Independent DER builder for CiphertextForRecipient, used by tests to play KMS.
    use super::*;
    use aws_lc_rs::cipher::{EncryptionContext, PaddedBlockEncryptingKey};
    use aws_lc_rs::rsa::{OaepPublicEncryptingKey, PublicEncryptingKey, OAEP_SHA256_MGF1SHA256};

    pub fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match v.len() {
            l if l < 0x80 => out.push(l as u8),
            l if l < 0x100 => out.extend([0x81, l as u8]),
            l => out.extend([0x82, (l >> 8) as u8, l as u8]),
        }
        out.extend_from_slice(v);
        out
    }

    pub fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }

    pub fn alg(oid: &[u8], params: Option<Vec<u8>>) -> Vec<u8> {
        let mut c = tlv(OID, oid);
        if let Some(p) = params {
            c.extend(p);
        }
        tlv(SEQ, &c)
    }

    pub fn oaep_sha256_params() -> Vec<u8> {
        tlv(
            SEQ,
            &cat(&[
                tlv(CTX0_CONS, &alg(OID_SHA256, None)),
                tlv(CTX1_CONS, &alg(OID_MGF1, Some(alg(OID_SHA256, None)))),
                tlv(CTX2_CONS, &alg(OID_P_SPECIFIED, Some(tlv(OCTETS, b"")))),
            ]),
        )
    }

    /// Knobs for building well-formed and malformed replies.
    #[derive(Clone)]
    pub struct Spec {
        pub content_type: &'static [u8],
        pub key_alg: Vec<u8>,
        pub cek: Vec<u8>,
        pub plaintext: Vec<u8>,
        pub content_alg_oid: &'static [u8],
        pub iv: Vec<u8>,
        pub recipients: usize,
        pub content_tag: u8,
        pub extra_after_eci: Option<Vec<u8>>,
    }

    impl Spec {
        pub fn good(plaintext: &[u8]) -> Self {
            Spec {
                content_type: OID_ENVELOPED_DATA,
                key_alg: alg(OID_RSAES_OAEP, Some(oaep_sha256_params())),
                cek: vec![0x11; 32],
                plaintext: plaintext.to_vec(),
                content_alg_oid: OID_AES256_CBC,
                iv: vec![0x22; 16],
                recipients: 1,
                content_tag: CTX0_PRIM,
                extra_after_eci: None,
            }
        }

        pub fn build(&self, recipient_spki: &[u8]) -> Vec<u8> {
            let pk = OaepPublicEncryptingKey::new(
                PublicEncryptingKey::from_der(recipient_spki).unwrap(),
            )
            .unwrap();
            let mut ek = vec![0u8; pk.ciphertext_size()];
            let ek = pk
                .encrypt(&OAEP_SHA256_MGF1SHA256, &self.cek, &mut ek, None)
                .unwrap()
                .to_vec();
            let ktri = tlv(
                SEQ,
                &cat(&[
                    tlv(INT, &[2]),
                    tlv(CTX0_PRIM, &[0x33; 20]),
                    self.key_alg.clone(),
                    tlv(OCTETS, &ek),
                ]),
            );
            let recips = tlv(SET, &vec![ktri; self.recipients].concat());
            let ct = if self.cek.len() == 32 && self.iv.len() == 16 {
                let k = PaddedBlockEncryptingKey::cbc_pkcs7(
                    UnboundCipherKey::new(&AES_256, &self.cek).unwrap(),
                )
                .unwrap();
                let mut buf = self.plaintext.clone();
                let iv: [u8; 16] = self.iv.clone().try_into().unwrap();
                k.less_safe_encrypt(&mut buf, EncryptionContext::Iv128(FixedLength::from(iv)))
                    .unwrap();
                buf
            } else {
                vec![0u8; 48]
            };
            let eci = tlv(
                SEQ,
                &cat(&[
                    tlv(OID, OID_DATA),
                    alg(self.content_alg_oid, Some(tlv(OCTETS, &self.iv))),
                    tlv(self.content_tag, &ct),
                ]),
            );
            let mut ed = cat(&[tlv(INT, &[2]), recips, eci]);
            if let Some(x) = &self.extra_after_eci {
                ed.extend_from_slice(x);
            }
            tlv(
                SEQ,
                &cat(&[tlv(OID, self.content_type), tlv(CTX0_CONS, &tlv(SEQ, &ed))]),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    fn rk() -> RecipientKey {
        RecipientKey::generate().unwrap()
    }

    // FORMATS §26.5: KMS's CMS reply opens to the 32-byte data key.
    /// Re-encode DER the way streaming CMS encoders (and KMS) emit BER: every constructed value with indefinite
    /// length + end-of-contents, and a primitive [0] (the encrypted content) as a constructed [0] of 16-byte
    /// OCTET STRING chunks.
    fn to_ber(der: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut d = Der(der);
        while !d.is_empty() {
            let (tag, v) = d.tlv().unwrap();
            if tag & 0x20 != 0 {
                out.extend_from_slice(&[tag, 0x80]);
                out.extend(to_ber(v));
                out.extend_from_slice(&[0, 0]);
            } else if tag == CTX0_PRIM {
                out.extend_from_slice(&[0xa0, 0x80]);
                for c in v.chunks(16) {
                    let mut h = Vec::new();
                    der_header(0x04, c.len(), &mut h);
                    out.extend(h);
                    out.extend_from_slice(c);
                }
                out.extend_from_slice(&[0, 0]);
            } else {
                der_header(tag, v.len(), &mut out);
                out.extend_from_slice(v);
            }
        }
        out
    }

    // KMS's CiphertextForRecipient is BER. The same reply in streamed BER
    // (indefinite lengths, chunked [0] content) opens to the same key; DER is unchanged by normalizing; broken BER
    // is refused.
    #[test]
    fn opens_streamed_ber_reply() {
        let k = rk();
        let der = Spec::good(&[0x5a; 32]).build(k.spki_der());
        let ber = to_ber(&der);
        assert_ne!(ber, der);
        assert!(
            ber.windows(2).any(|w| w == [0x30, 0x80]),
            "indefinite-length SEQUENCE present"
        );
        assert_eq!(ber_to_der(&ber).unwrap(), der, "normalizes to the DER form");
        assert_eq!(
            ber_to_der(&der).unwrap(),
            der,
            "DER passes through unchanged"
        );
        assert_eq!(
            &*open_ciphertext_for_recipient(&k, &ber).unwrap(),
            &[0x5a; 32]
        );
        // Missing end-of-contents, trailing bytes, and an indefinite primitive are refused.
        assert!(open_ciphertext_for_recipient(&k, &ber[..ber.len() - 2]).is_err());
        let mut trail = ber.clone();
        trail.push(0);
        assert!(open_ciphertext_for_recipient(&k, &trail).is_err());
        assert!(ber_to_der(&[0x04, 0x80, 0x00, 0x00]).is_err());
        // Deep nesting is bounded.
        let mut deep = vec![];
        for _ in 0..40 {
            deep.extend_from_slice(&[0x30, 0x80]);
        }
        assert!(ber_to_der(&deep).is_err());
    }

    #[test]
    fn opens_well_formed_reply() {
        let k = rk();
        let cms = Spec::good(&[0x5a; 32]).build(k.spki_der());
        assert_eq!(
            &*open_ciphertext_for_recipient(&k, &cms).unwrap(),
            &[0x5a; 32]
        );
    }

    #[test]
    fn oaep_params_may_be_absent() {
        let k = rk();
        let mut s = Spec::good(&[1; 32]);
        s.key_alg = alg(OID_RSAES_OAEP, None);
        assert_eq!(
            &*open_ciphertext_for_recipient(&k, &s.build(k.spki_der())).unwrap(),
            &[1; 32]
        );
    }

    fn err(k: &RecipientKey, cms: &[u8]) -> &'static str {
        match open_ciphertext_for_recipient(k, cms) {
            Err(SealError::Crypto(m)) => m,
            other => panic!("expected a CMS refusal, got {other:?}"),
        }
    }

    #[test]
    fn foreign_or_tampered_refused() {
        let k = rk();
        let other = rk();
        let cms = Spec::good(&[1; 32]).build(other.spki_der());
        assert_eq!(
            err(&k, &cms),
            "RSA-OAEP decrypt",
            "reply for another one-time key"
        );
        let mut cms = Spec::good(&[1; 32]).build(k.spki_der());
        let n = cms.len();
        cms[n - 3] ^= 1;
        assert_eq!(
            err(&k, &cms),
            "CMS: AES-CBC decrypt or padding",
            "tampered content"
        );
    }

    #[test]
    fn structure_negatives() {
        let k = rk();
        let refuse = |s: Spec, want: &str| assert_eq!(err(&k, &s.build(k.spki_der())), want);
        let g = Spec::good(&[1; 32]);
        refuse(
            Spec {
                content_type: OID_DATA,
                ..g.clone()
            },
            "CMS: not EnvelopedData",
        );
        refuse(
            Spec {
                recipients: 2,
                ..g.clone()
            },
            "CMS: exactly one recipient",
        );
        refuse(
            Spec {
                recipients: 0,
                ..g.clone()
            },
            "CMS: truncated",
        );
        refuse(
            Spec {
                content_alg_oid: &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02],
                ..g.clone()
            },
            "CMS: content encryption must be AES-256-CBC",
        );
        refuse(
            Spec {
                iv: vec![0; 12],
                ..g.clone()
            },
            "CMS: AES-CBC IV must be 16 bytes",
        );
        refuse(
            Spec {
                content_tag: CTX0_CONS,
                ..g.clone()
            },
            // A constructed [0] that isn't OCTET STRING chunks is refused while normalizing BER.
            "CMS: bad length",
        );
        refuse(
            Spec {
                cek: vec![0x11; 16],
                ..g.clone()
            },
            "CMS: content key must be 32 bytes",
        );
        refuse(
            Spec {
                plaintext: vec![1; 16],
                ..g.clone()
            },
            "CMS: data key must be 32 bytes",
        );
        refuse(
            Spec {
                extra_after_eci: Some(tlv(CTX1_CONS, b"")),
                ..g.clone()
            },
            "CMS: unexpected fields after EncryptedContentInfo",
        );
        let sha1 = [0x2b, 0x0e, 0x03, 0x02, 0x1a];
        let p = tlv(
            SEQ,
            &cat(&[
                tlv(CTX0_CONS, &alg(&sha1, None)),
                tlv(CTX1_CONS, &alg(OID_MGF1, Some(alg(&sha1, None)))),
            ]),
        );
        refuse(
            Spec {
                key_alg: alg(OID_RSAES_OAEP, Some(p)),
                ..g.clone()
            },
            "CMS: OAEP hash must be SHA-256",
        );
        let p = tlv(SEQ, &tlv(CTX0_CONS, &alg(OID_SHA256, None)));
        refuse(
            Spec {
                key_alg: alg(OID_RSAES_OAEP, Some(p)),
                ..g.clone()
            },
            "CMS: OAEP MGF must be MGF1-SHA-256",
        );
        let p = tlv(
            SEQ,
            &tlv(CTX1_CONS, &alg(OID_MGF1, Some(alg(OID_SHA256, None)))),
        );
        refuse(
            Spec {
                key_alg: alg(OID_RSAES_OAEP, Some(p)),
                ..g.clone()
            },
            "CMS: OAEP hash must be SHA-256",
        );
        let p = tlv(
            SEQ,
            &cat(&[
                tlv(CTX0_CONS, &alg(OID_SHA256, None)),
                tlv(CTX1_CONS, &alg(OID_MGF1, Some(alg(OID_SHA256, None)))),
                tlv(CTX2_CONS, &alg(OID_P_SPECIFIED, Some(tlv(OCTETS, b"lbl")))),
            ]),
        );
        refuse(
            Spec {
                key_alg: alg(OID_RSAES_OAEP, Some(p)),
                ..g.clone()
            },
            "CMS: OAEP label must be empty",
        );
        refuse(
            Spec {
                key_alg: alg(
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
                    None,
                ),
                ..g.clone()
            },
            "CMS: key encryption is not RSAES-OAEP",
        );
    }

    #[test]
    fn der_strictness() {
        let k = rk();
        let good = Spec::good(&[1; 32]).build(k.spki_der());
        // The cases below rebuild the outer header; they assume its 2-byte long-form length.
        assert_eq!(
            &good[..2],
            &[0x30, 0x82],
            "outer SEQUENCE uses a 2-byte length"
        );
        let mut trailing = good.clone();
        trailing.push(0);
        assert_eq!(err(&k, &trailing), "CMS: trailing bytes");
        assert_eq!(err(&k, &good[..good.len() - 1]), "CMS: truncated");
        let mut indef = vec![0x30, 0x80];
        indef.extend_from_slice(&good[4..]);
        indef.extend([0, 0]);
        // BER (what KMS sends): an indefinite length is accepted and opens.
        assert_eq!(
            &*open_ciphertext_for_recipient(&k, &indef).unwrap(),
            &[1; 32]
        );
        let inner = &good[4..];
        let mut nonmin = vec![
            0x30,
            0x83,
            0x00,
            (inner.len() >> 8) as u8,
            inner.len() as u8,
        ];
        nonmin.extend_from_slice(inner);
        // BER allows a non-minimal length too; it is normalized before parsing.
        assert_eq!(
            &*open_ciphertext_for_recipient(&k, &nonmin).unwrap(),
            &[1; 32]
        );
        assert_eq!(err(&k, &[]), "CMS: truncated");
        assert_eq!(err(&k, &vec![0x30; MAX_CMS_LEN + 1]), "CMS: too large");
    }

    // One-off cross-check against aws-gate's vector (not committed: it holds a private key).
    // Copy local-stack's ciphertext_for_recipient.json to vectors/local-only/ and run with --ignored.
    //
    //
    //
    //
    //
    //
    //
    //
    //
    //
    //
    //
    //
    //
    //
    //
    //
    //
    //
    //
    //
}
