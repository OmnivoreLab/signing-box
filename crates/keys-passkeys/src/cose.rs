//! COSE public keys (FORMATS 4.3). Only these are accepted:
//! - ES256: kty EC2 (2), alg -7, crv P-256 (1), x and y of 32 bytes each, a valid curve point;
//! - EdDSA: kty OKP (1), alg -8, crv Ed25519 (6), x of 32 bytes;
//! - RS256: kty RSA (3), alg -257, n of 2048 to 4096 bits, e = 65537 (FORMATS 20.5).
//!
//! The key map must hold exactly those labels, in CTAP2 canonical order. Extra parameters and
//! other orders are refused, so one key has one byte encoding and therefore one identity (the
//! identity is SHA-256 of these bytes). Non-canonical and small-order Ed25519 points are refused.

use crate::cbor;
use crate::error::Refusal;
use aws_lc_rs::signature::{self, ParsedPublicKey, RsaPublicKeyComponents};

const KTY: i64 = 1;
const ALG: i64 = 3;
const CRV_OR_N: i64 = -1;
const X_OR_E: i64 = -2;
const Y: i64 = -3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoseAlg {
    Es256,
    EdDsa,
    Rs256,
}

impl CoseAlg {
    pub fn cose_id(self) -> i64 {
        match self {
            CoseAlg::Es256 => -7,
            CoseAlg::EdDsa => -8,
            CoseAlg::Rs256 => -257,
        }
    }
}

/// A parsed, validated passkey public key.
#[derive(Clone)]
pub struct CosePublicKey {
    alg: CoseAlg,
    key: ParsedPublicKey,
}

impl std::fmt::Debug for CosePublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CosePublicKey")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

impl CosePublicKey {
    /// Parses exactly one COSE_Key with nothing after it.
    pub fn parse(bytes: &[u8]) -> Result<Self, Refusal> {
        let value = cbor::decode_exact(bytes).map_err(|_| Refusal::UnsupportedKey)?;
        let map = cbor::as_map(&value).map_err(|_| Refusal::UnsupportedKey)?;
        // One key, one encoding, one identity (FORMATS 4.3): labels in CTAP2 canonical order.
        if !cbor::keys_canonically_ordered(map) {
            return Err(Refusal::UnsupportedKey);
        }
        let int = |label| cbor::get_int(map, label).and_then(cbor::as_i128);
        let bytes_of = |label| cbor::get_int(map, label).and_then(cbor::as_bytes);
        let only_labels = |labels: &[i64]| {
            map.len() == labels.len() && labels.iter().all(|l| cbor::get_int(map, *l).is_some())
        };

        match (int(KTY), int(ALG)) {
            (Some(2), Some(-7)) => {
                if !only_labels(&[KTY, ALG, CRV_OR_N, X_OR_E, Y]) || int(CRV_OR_N) != Some(1) {
                    return Err(Refusal::UnsupportedKey);
                }
                let (x, y) = match (bytes_of(X_OR_E), bytes_of(Y)) {
                    (Some(x), Some(y)) if x.len() == 32 && y.len() == 32 => (x, y),
                    _ => return Err(Refusal::UnsupportedKey),
                };
                let mut point = Vec::with_capacity(65);
                point.push(0x04);
                point.extend_from_slice(x);
                point.extend_from_slice(y);
                // Rejects points that are not on the curve.
                let key = ParsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, point)
                    .map_err(|_| Refusal::UnsupportedKey)?;
                Ok(CosePublicKey {
                    alg: CoseAlg::Es256,
                    key,
                })
            }
            (Some(1), Some(-8)) => {
                if !only_labels(&[KTY, ALG, CRV_OR_N, X_OR_E]) || int(CRV_OR_N) != Some(6) {
                    return Err(Refusal::UnsupportedKey);
                }
                let x = match bytes_of(X_OR_E) {
                    Some(x) if x.len() == 32 => x,
                    _ => return Err(Refusal::UnsupportedKey),
                };
                if !ed25519_point_acceptable(x) {
                    return Err(Refusal::UnsupportedKey);
                }
                let key = ParsedPublicKey::new(&signature::ED25519, x)
                    .map_err(|_| Refusal::UnsupportedKey)?;
                Ok(CosePublicKey {
                    alg: CoseAlg::EdDsa,
                    key,
                })
            }
            (Some(3), Some(-257)) => {
                if !only_labels(&[KTY, ALG, CRV_OR_N, X_OR_E]) {
                    return Err(Refusal::UnsupportedKey);
                }
                let (n, e) = match (bytes_of(CRV_OR_N), bytes_of(X_OR_E)) {
                    (Some(n), Some(e)) => (n, e),
                    _ => return Err(Refusal::UnsupportedKey),
                };
                if !rsa_modulus_ok(n) || !rsa_exponent_ok(e) {
                    return Err(Refusal::UnsupportedKey);
                }
                let key = RsaPublicKeyComponents { n, e }
                    .to_parsed_public_key(&signature::RSA_PKCS1_2048_8192_SHA256)
                    .map_err(|_| Refusal::UnsupportedKey)?;
                Ok(CosePublicKey {
                    alg: CoseAlg::Rs256,
                    key,
                })
            }
            _ => Err(Refusal::UnsupportedKey),
        }
    }

    pub fn alg(&self) -> CoseAlg {
        self.alg
    }

    /// Verifies a WebAuthn signature over `message` (authenticatorData || SHA-256(clientDataJSON)).
    /// ES256 signatures are ASN.1 DER, EdDSA signatures are 64 raw bytes, RS256 is PKCS#1 v1.5.
    pub fn verify(&self, message: &[u8], sig: &[u8]) -> Result<(), Refusal> {
        if sig.is_empty() || sig.len() > crate::MAX_SIGNATURE {
            return Err(Refusal::BadSignature);
        }
        self.key
            .verify_sig(message, sig)
            .map_err(|_| Refusal::BadSignature)
    }
}

/// FORMATS 20.5: big-endian modulus without a leading zero byte, 2048 to 4096 bits.
fn rsa_modulus_ok(n: &[u8]) -> bool {
    let Some(&first) = n.first() else {
        return false;
    };
    if first == 0 {
        return false;
    }
    let bits = (n.len() - 1) * 8 + (8 - first.leading_zeros() as usize);
    (2048..=4096).contains(&bits)
}

/// FORMATS 20.5: e = 65537, encoded as the three bytes 01 00 01.
fn rsa_exponent_ok(e: &[u8]) -> bool {
    e == [0x01, 0x00, 0x01]
}

/// Ed25519 public key encodings that are refused (as in FORMATS 18.2 for release-log keys):
/// - non-canonical: the y coordinate (sign bit cleared) is not below p = 2^255 - 19;
/// - small order: y is that of a point of order 1, 2, 4 or 8. No private key stands behind such
///   a point, and signatures "by" it can be forged.
fn ed25519_point_acceptable(x: &[u8]) -> bool {
    let Ok(bytes) = <[u8; 32]>::try_from(x) else {
        return false;
    };
    let mut y = bytes;
    y[31] &= 0x7f;
    // y >= p  <=>  y[31] == 0x7f, y[1..31] all 0xff, y[0] >= 0xed (little-endian).
    if y[31] == 0x7f && y[1..31].iter().all(|b| *b == 0xff) && y[0] >= 0xed {
        return false;
    }
    !SMALL_ORDER_Y.contains(&y)
}

/// y coordinates (little-endian, sign bit cleared) of the Ed25519 points of small order.
const SMALL_ORDER_Y: [[u8; 32]; 5] = [
    // y = 0: the two points of order 4.
    [0; 32],
    // y = 1: the identity (order 1).
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    // y = p - 1: the point of order 2.
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // The four points of order 8 have y = Y8 (two of them) or y = p - Y8 (the other two).
    // Y8:
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    // p - Y8:
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
];

#[cfg(test)]
mod tests {
    use super::*;

    /// Little-endian 256-bit addition, for checking the table without a bignum crate.
    fn add_le(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for i in 0..32 {
            let s = a[i] as u16 + b[i] as u16 + carry;
            out[i] = s as u8;
            carry = s >> 8;
        }
        out
    }

    /// A modulus of exactly `bits` bits: top bit set, the rest ones.
    fn modulus(bits: usize) -> Vec<u8> {
        let len = bits.div_ceil(8);
        let mut n = vec![0xffu8; len];
        n[0] = 0xff >> (len * 8 - bits);
        n
    }

    #[test]
    fn formats_20_5_rsa_modulus_bounds_are_inclusive() {
        for bits in [2047, 2048, 2049, 3072, 4095, 4096, 4097] {
            let n = modulus(bits);
            assert_eq!(
                (n.len() - 1) * 8 + (8 - n[0].leading_zeros() as usize),
                bits
            );
            assert_eq!(
                rsa_modulus_ok(&n),
                (2048..=4096).contains(&bits),
                "{bits} bits"
            );
        }
        // 4097 bits as the audit wrote it: 01 then 512 bytes of ff.
        assert!(!rsa_modulus_ok(&[vec![0x01], vec![0xff; 512]].concat()));
        // A leading zero byte is refused (not the shortest encoding), even if the value fits.
        assert!(!rsa_modulus_ok(&[vec![0x00], modulus(2048)].concat()));
        assert!(!rsa_modulus_ok(&[]));
    }

    #[test]
    fn formats_20_5_small_order_table_is_consistent() {
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        // y = p - 1 plus 1 is p; the two order-8 values sum to p.
        assert_eq!(add_le(&SMALL_ORDER_Y[2], &SMALL_ORDER_Y[1]), p);
        assert_eq!(add_le(&SMALL_ORDER_Y[3], &SMALL_ORDER_Y[4]), p);
        for y in SMALL_ORDER_Y {
            assert!(!ed25519_point_acceptable(&y));
            let mut signed = y;
            signed[31] |= 0x80; // the sign of x does not matter
            assert!(!ed25519_point_acceptable(&signed));
        }
        // Non-canonical: y >= p.
        assert!(!ed25519_point_acceptable(&p));
        let mut p_plus_1 = p;
        p_plus_1[0] = 0xee;
        assert!(!ed25519_point_acceptable(&p_plus_1));
        // An ordinary point (the base point, y = 4/5) is fine.
        let base = hex_32("5866666666666666666666666666666666666666666666666666666666666666");
        assert!(ed25519_point_acceptable(&base));
    }

    fn hex_32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }
}
