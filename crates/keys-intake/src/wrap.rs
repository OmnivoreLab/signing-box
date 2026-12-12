//! Wrapping imported key material for KMS `ImportKeyMaterial`, under the RSA-4096 wrapping public
//! key that `GetParametersForImport` returned (FORMATS 42.2):
//! - HMAC key material: `RSAES_OAEP_SHA_256`, i.e. OAEP with SHA-256 and MGF1-SHA-256, directly.
//! - Asymmetric private keys (PKCS#8 DER): `RSA_AES_KEY_WRAP_SHA_256`. A fresh 256-bit AES key
//!   wraps the material with AES key wrap with padding (RFC 5649). That AES key is encrypted with
//!   RSAES_OAEP_SHA_256. The result is the encrypted AES key followed by the wrapped material.
//!   The AES key is wiped afterwards.

use crate::ports::WrappingAlgorithm;
use aws_lc_rs::key_wrap::{KeyEncryptionKey, KeyWrapPadded, AES_256};
use aws_lc_rs::rsa::{OaepPublicEncryptingKey, PublicEncryptingKey, OAEP_SHA256_MGF1SHA256};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WrapError {
    /// The wrapping key is not an RSA-4096 SubjectPublicKeyInfo.
    BadWrappingKey,
    /// The key material is empty or too large for the wrapping algorithm.
    BadMaterial,
    Crypto,
}

fn oaep_key(spki: &[u8]) -> Result<OaepPublicEncryptingKey, WrapError> {
    let pk = PublicEncryptingKey::from_der(spki).map_err(|_| WrapError::BadWrappingKey)?;
    if pk.key_size_bits() != 4096 {
        return Err(WrapError::BadWrappingKey);
    }
    OaepPublicEncryptingKey::new(pk).map_err(|_| WrapError::BadWrappingKey)
}

/// Most key material RSAES_OAEP_SHA_256 carries under the RSA-4096 wrapping key:
/// 512 - 2 * 32 - 2 bytes.
pub const MAX_OAEP_MATERIAL: usize = 446;

fn oaep_encrypt(key: &OaepPublicEncryptingKey, plaintext: &[u8]) -> Result<Vec<u8>, WrapError> {
    if plaintext.is_empty() || plaintext.len() > key.max_plaintext_size(&OAEP_SHA256_MGF1SHA256) {
        return Err(WrapError::BadMaterial);
    }
    let mut out = vec![0u8; key.ciphertext_size()];
    let n = key
        .encrypt(&OAEP_SHA256_MGF1SHA256, plaintext, &mut out, None)
        .map_err(|_| WrapError::Crypto)?
        .len();
    out.truncate(n);
    Ok(out)
}

/// Largest key material accepted for the hybrid wrap (PKCS#8 of an RSA-4096 key is about 2.4 KiB).
const MAX_ASYMMETRIC_MATERIAL: usize = 8 * 1024;

/// Encrypts `material` for `ImportKeyMaterial` with `alg`. The caller wipes `material` afterwards.
pub fn wrap_for_import(
    alg: WrappingAlgorithm,
    wrapping_public_key_spki: &[u8],
    material: &[u8],
) -> Result<Vec<u8>, WrapError> {
    let key = oaep_key(wrapping_public_key_spki)?;
    match alg {
        WrappingAlgorithm::RsaesOaepSha256 => oaep_encrypt(&key, material),
        WrappingAlgorithm::RsaAesKeyWrapSha256 => {
            if material.is_empty() || material.len() > MAX_ASYMMETRIC_MATERIAL {
                return Err(WrapError::BadMaterial);
            }
            // Filled in place, so no unwiped temporary copy of the AES key is left behind.
            let mut aes: Zeroizing<[u8; 32]> = Zeroizing::new([0u8; 32]);
            aws_lc_rs::rand::SecureRandom::fill(
                &aws_lc_rs::rand::SystemRandom::new(),
                aes.as_mut(),
            )
            .map_err(|_| WrapError::Crypto)?;
            let mut out = oaep_encrypt(&key, aes.as_ref())?;
            let kek =
                KeyEncryptionKey::new(&AES_256, aes.as_ref()).map_err(|_| WrapError::Crypto)?;
            let mut wrapped = vec![0u8; material.len() + 16];
            let n = kek
                .wrap_with_padding(material, &mut wrapped)
                .map_err(|_| WrapError::Crypto)?
                .len();
            out.extend_from_slice(&wrapped[..n]);
            Ok(out)
        }
    }
}
