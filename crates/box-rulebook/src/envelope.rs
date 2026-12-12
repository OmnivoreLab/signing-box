//! Rule-book envelope encryption (FORMATS §3, contracts-v0.1; key ownership §15, contracts-v0.5):
//! KMS `GenerateDataKey` (AES-256) under the tenant's KMS key with EncryptionContext
//! `{pb:kind, pb:tenant, pb:seq}`, then AES-256-GCM with a 12-byte random nonce and
//! AAD = canonical bytes of `EncryptionContext`. Stored as canonical `envelope::EncryptedObject`.

use crate::ports::{CipherError, KmsReceipt, TenantCipher};
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use pb_formats::canonical::canonical_bytes;
use pb_formats::envelope::{EncryptedObject, EncryptionContext};
use pb_formats::{B64u, TenantId, FORMAT_VERSION};
use std::collections::BTreeMap;
use std::future::Future;
/// Re-exported: [`TenantKms`] hands data keys over in it, so implementors need no zeroize dependency of their own.
pub use zeroize::Zeroizing;

pub const KIND_RULEBOOK: &str = "rulebook";
pub const ALG: &str = "AES-256-GCM";

/// A fresh data key from KMS `GenerateDataKey`.
pub struct DataKey {
    pub plaintext: Zeroizing<[u8; 32]>,
    /// KMS CiphertextBlob.
    pub encrypted: Vec<u8>,
    pub receipt: KmsReceipt,
}

/// The KMS calls the envelope needs (box-main implements them over the AWS SDK; inside the
/// enclave with `Recipient`, so plaintext data keys reach only the box).
pub trait TenantKms: Send + Sync {
    /// The rule-book key to use (§15, §67.1). Mode C (`mode_c_key` set): that ARN, never changed.
    /// Mode A: the ONE box-wide rule-book key whose ARN comes from the image; the binding to a
    /// tenant is the exact context `{pb:kind, pb:tenant, pb:seq}` (§50.6). The box creates no keys,
    /// aliases or tags. The key is checked (box-awsrules: template policy and tags, cached for one
    /// refresh) before every use (§15.1, §43); a failed check, AccessDenied, KeyState and other
    /// live-settings faults are `CipherError::Settings`: refused, retried and alarmed, never a
    /// tenant stop (§67.6).
    fn rulebook_key(
        &self,
        mode_c_key: Option<&str>,
    ) -> impl Future<Output = Result<(String, Vec<KmsReceipt>), CipherError>> + Send;
    /// The mode A key's ARN, from the image: the newest of [`Self::mode_a_arns`].
    fn mode_a_arn(&self) -> String;
    /// Every mode A key ARN the image has ever used, grow-only (§71.15).
    fn mode_a_arns(&self) -> Vec<String>;
    /// The same per-use check for a key already known (before `Decrypt`).
    fn check_key(
        &self,
        key_arn: &str,
    ) -> impl Future<Output = Result<Vec<KmsReceipt>, CipherError>> + Send;
    fn generate_data_key(
        &self,
        key_arn: &str,
        context: &BTreeMap<String, String>,
    ) -> impl Future<Output = Result<DataKey, CipherError>> + Send;
    /// KMS `Decrypt` with `KeyId = key_arn` ALWAYS (without it KMS would use
    /// whatever key the unsigned ciphertext blob embeds, defeating the allow-list, §26.3/§27.1).
    /// Faults of the stored object (`IncorrectKeyException`, `InvalidCiphertextException`) are
    /// `CipherError::Rejected`; AccessDenied, KeyState and other settings faults are
    /// `CipherError::Settings` (§67.6); network faults and throttling are `Unavailable`.
    fn decrypt_data_key(
        &self,
        key_arn: &str,
        encrypted: &[u8],
        context: &BTreeMap<String, String>,
    ) -> impl Future<Output = Result<(Zeroizing<[u8; 32]>, KmsReceipt), CipherError>> + Send;
}

impl<T: TenantKms> TenantKms for &T {
    fn rulebook_key(
        &self,
        mode_c_key: Option<&str>,
    ) -> impl Future<Output = Result<(String, Vec<KmsReceipt>), CipherError>> + Send {
        (**self).rulebook_key(mode_c_key)
    }
    fn mode_a_arn(&self) -> String {
        (**self).mode_a_arn()
    }
    fn mode_a_arns(&self) -> Vec<String> {
        (**self).mode_a_arns()
    }
    fn check_key(
        &self,
        key_arn: &str,
    ) -> impl Future<Output = Result<Vec<KmsReceipt>, CipherError>> + Send {
        (**self).check_key(key_arn)
    }
    fn generate_data_key(
        &self,
        key_arn: &str,
        context: &BTreeMap<String, String>,
    ) -> impl Future<Output = Result<DataKey, CipherError>> + Send {
        (**self).generate_data_key(key_arn, context)
    }
    fn decrypt_data_key(
        &self,
        key_arn: &str,
        encrypted: &[u8],
        context: &BTreeMap<String, String>,
    ) -> impl Future<Output = Result<(Zeroizing<[u8; 32]>, KmsReceipt), CipherError>> + Send {
        (**self).decrypt_data_key(key_arn, encrypted, context)
    }
}

/// KMS EncryptionContext map for one rule-book version.
pub fn kms_context(ctx: &EncryptionContext) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("pb:kind".to_string(), ctx.kind.clone()),
        ("pb:tenant".to_string(), ctx.tenant.0.clone()),
        ("pb:seq".to_string(), ctx.seq.to_string()),
    ])
}

pub struct EnvelopeCipher<K> {
    kms: K,
    rng: SystemRandom,
}

impl<K: TenantKms> EnvelopeCipher<K> {
    pub fn new(kms: K) -> Self {
        EnvelopeCipher {
            kms,
            rng: SystemRandom::new(),
        }
    }
}

/// KMS Decrypt's CiphertextBlob limit (bytes).
pub const MAX_ENCRYPTED_DATA_KEY: usize = 6144;

fn rejected(m: impl Into<String>) -> CipherError {
    CipherError::rejected(m)
}

fn aead_key(k: &[u8; 32]) -> Result<LessSafeKey, CipherError> {
    UnboundKey::new(&AES_256_GCM, k)
        .map(LessSafeKey::new)
        .map_err(|_| rejected("bad data key"))
}

fn context_for(tenant: &TenantId, version: u64) -> EncryptionContext {
    EncryptionContext {
        kind: KIND_RULEBOOK.into(),
        tenant: tenant.clone(),
        seq: version,
    }
}

impl<K: TenantKms> TenantCipher for EnvelopeCipher<K> {
    async fn encrypt(
        &self,
        tenant: &TenantId,
        version: u64,
        mode_c_key: Option<&str>,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, String, Vec<KmsReceipt>), CipherError> {
        let context = context_for(tenant, version);
        let aad = canonical_bytes(&context).map_err(|e| rejected(e.to_string()))?;
        let (arn, mut receipts) = self.kms.rulebook_key(mode_c_key).await?;
        let dk = self
            .kms
            .generate_data_key(&arn, &kms_context(&context))
            .await
            .map_err(|e| e.after(receipts.clone()))?;
        receipts.push(dk.receipt.clone());
        // From here a failure still reports every KMS call made (§52.5, §61.1).
        let fail = |m: &str| rejected(m).after(receipts.clone());
        let mut nonce = [0u8; NONCE_LEN];
        self.rng.fill(&mut nonce).map_err(|_| fail("rng"))?;
        let mut buf = plaintext.to_vec();
        aead_key(&dk.plaintext)
            .map_err(|e| e.after(receipts.clone()))?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad[..]),
                &mut buf,
            )
            .map_err(|_| fail("seal"))?;
        let obj = EncryptedObject {
            v: FORMAT_VERSION,
            alg: ALG.into(),
            kms_key_arn: arn.clone(),
            encrypted_data_key: B64u::encode(&dk.encrypted),
            nonce: B64u::encode(&nonce),
            context,
            ciphertext: B64u::encode(&buf),
        };
        Ok((
            canonical_bytes(&obj).map_err(|e| fail(&e.to_string()))?,
            arn,
            receipts,
        ))
    }

    async fn decrypt(
        &self,
        tenant: &TenantId,
        version: u64,
        allowed_keys: &[String],
        stored: &[u8],
    ) -> Result<(Vec<u8>, String, Vec<KmsReceipt>), CipherError> {
        let obj: EncryptedObject = pb_formats::canonical::from_slice_checked(stored)
            .map_err(|e| rejected(format!("envelope: {e}")))?;
        if obj.v != FORMAT_VERSION || obj.alg != ALG {
            return Err(rejected("unsupported envelope version or algorithm"));
        }
        let expected = context_for(tenant, version);
        // Checked before KMS is asked: an object moved to another name or tenant is refused here.
        if obj.context != expected {
            return Err(rejected(
                "encryption context does not match the object's name",
            ));
        }
        // §26.3 / §27.1: only a key the box already knows; refused before KMS is called.
        if !allowed_keys.contains(&obj.kms_key_arn) {
            return Err(rejected("envelope names another KMS key"));
        }
        let nonce: [u8; NONCE_LEN] = obj
            .nonce
            .decode()
            .ok()
            .and_then(|n| n.try_into().ok())
            .ok_or_else(|| rejected("nonce"))?;
        let edk = obj
            .encrypted_data_key
            .decode()
            .map_err(|_| rejected("encrypted_data_key"))?;
        // KMS takes a CiphertextBlob of 1..=6144 bytes. Anything else is refused here, so a junk
        // blob in the object is an object fault, never a KMS ValidationException that an adapter
        // might class as a settings fault.
        if !(1..=MAX_ENCRYPTED_DATA_KEY).contains(&edk.len()) {
            return Err(rejected("encrypted_data_key length"));
        }
        let mut buf = obj
            .ciphertext
            .decode()
            .map_err(|_| rejected("ciphertext"))?;
        // The per-use key check comes first (§15.1).
        let mut receipts = self.kms.check_key(&obj.kms_key_arn).await?;
        let (key, receipt) = self
            .kms
            .decrypt_data_key(&obj.kms_key_arn, &edk, &kms_context(&expected))
            .await
            .map_err(|e| e.after(receipts.clone()))?;
        receipts.push(receipt);
        // The Decrypt reached AWS: a failure from here still reports it (§52.5).
        let fail = |m: String| rejected(m).after(receipts.clone());
        let aad = canonical_bytes(&expected).map_err(|e| fail(e.to_string()))?;
        let pt = aead_key(&key)
            .map_err(|e| e.after(receipts.clone()))?
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad[..]),
                &mut buf,
            )
            .map_err(|_| fail("authentication failed".into()))?;
        Ok((pt.to_vec(), obj.kms_key_arn, receipts))
    }

    fn mode_a_arn(&self) -> String {
        self.kms.mode_a_arn()
    }

    fn mode_a_arns(&self) -> Vec<String> {
        self.kms.mode_a_arns()
    }
}
