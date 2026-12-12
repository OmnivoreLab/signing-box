//! Sealing an exchange passphrase into the key record (FORMATS 42.1). The data key comes from
//! KMS `GenerateDataKey` + Recipient under the dedicated passphrase key (box-main's
//! [`crate::ports::KmsPort::passphrase_data_key`]). AES-256-GCM uses a random 96-bit nonce and
//! AAD = canonical `PassphraseContext`. Only an attested, activated box can open it: `Decrypt` +
//! Recipient, with the image's passphrase-key ARN only.

use crate::ports::PassphraseDataKey;
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use pb_formats::envelope::{PassphraseContext, SealedPassphrase};
use pb_formats::{B64u, KeyRef};

/// `SealedPassphrase.alg`.
pub const ALG: &str = "AES-256-GCM";
/// `PassphraseContext.kind`.
pub const KIND: &str = "passphrase";

/// The KMS EncryptionContext for a key's passphrase data key (FORMATS 42.1).
pub fn kms_context(key_ref: &KeyRef) -> Vec<(String, String)> {
    vec![
        ("pb:kind".into(), KIND.into()),
        ("pb:key_ref".into(), key_ref.0.clone()),
    ]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealError;

/// Seals `passphrase` for `key_ref` with `data_key`. The data key's plaintext is wiped when
/// `data_key` drops.
pub fn seal_passphrase(
    data_key: &PassphraseDataKey,
    key_ref: &KeyRef,
    passphrase: &[u8],
) -> Result<SealedPassphrase, SealError> {
    if data_key.plaintext.len() != 32 {
        return Err(SealError);
    }
    let context = PassphraseContext {
        kind: KIND.into(),
        key_ref: key_ref.clone(),
    };
    let aad = pb_formats::canonical::canonical_bytes(&context).map_err(|_| SealError)?;
    let nonce: [u8; 12] = aws_lc_rs::rand::generate(&aws_lc_rs::rand::SystemRandom::new())
        .map_err(|_| SealError)?
        .expose();
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &data_key.plaintext).map_err(|_| SealError)?,
    );
    // Room for the tag up front: growing the buffer later would leave a plaintext copy behind.
    let mut buf =
        zeroize::Zeroizing::new(Vec::with_capacity(passphrase.len() + AES_256_GCM.tag_len()));
    buf.extend_from_slice(passphrase);
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut *buf,
    )
    .map_err(|_| SealError)?;
    Ok(SealedPassphrase {
        alg: ALG.into(),
        kms_key_arn: data_key.kms_key_arn.clone(),
        encrypted_data_key: B64u::encode(&data_key.encrypted_data_key),
        nonce: B64u::encode(&nonce),
        context,
        ciphertext: B64u::encode(&buf),
    })
}

/// An opened exchange passphrase: wiped on drop.
pub type OpenedPassphrase = zeroize::Zeroizing<String>;

/// Opens a [`SealedPassphrase`] from key record `key_ref` with its data key's plaintext (KMS `Decrypt` + Recipient
/// under the image's passphrase key, context [`kms_context`]). Refuses another algorithm, a context naming another
/// kind or key, a nonce that isn't 96 bits, and anything that fails authentication. The passphrase is wiped on drop.
/// Used per request only: the exchange adapters sign with it and drop it (FORMATS 42.1).
pub fn open_passphrase(
    data_key: &[u8],
    sealed: &SealedPassphrase,
    key_ref: &KeyRef,
) -> Result<OpenedPassphrase, SealError> {
    if data_key.len() != 32
        || sealed.alg != ALG
        || sealed.context.kind != KIND
        || &sealed.context.key_ref != key_ref
    {
        return Err(SealError);
    }
    let nonce: [u8; 12] = sealed
        .nonce
        .decode()
        .map_err(|_| SealError)?
        .try_into()
        .map_err(|_| SealError)?;
    let aad = pb_formats::canonical::canonical_bytes(&sealed.context).map_err(|_| SealError)?;
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, data_key).map_err(|_| SealError)?);
    let mut buf = zeroize::Zeroizing::new(sealed.ciphertext.decode().map_err(|_| SealError)?);
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| SealError)?;
    let text = std::str::from_utf8(plain).map_err(|_| SealError)?;
    Ok(zeroize::Zeroizing::new(text.to_owned()))
}
