//! Envelope for objects stored encrypted in S3 (rule books). Envelope encryption: KMS GenerateDataKey
//! (AES-256) under the tenant's KMS key, then AES-256-GCM locally; KMS Encrypt alone is limited to 4 KB.

use crate::common::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Bound into both KMS (as EncryptionContext `pb:kind`, `pb:tenant`, `pb:seq`, all strings) and
/// AES-GCM (as AAD = canonical bytes of this struct). A mismatch on decrypt → refuse.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EncryptionContext {
    /// `rulebook`.
    pub kind: String,
    /// The tenant id (for version 1, the id derived from that version's hash).
    pub tenant: TenantId,
    /// Rule-book version.
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EncryptedObject {
    pub v: u16,
    /// `AES-256-GCM`.
    pub alg: String,
    pub kms_key_arn: String,
    /// KMS CiphertextBlob of the data key.
    pub encrypted_data_key: B64u,
    /// 12 random bytes.
    pub nonce: B64u,
    pub context: EncryptionContext,
    /// AES-256-GCM ciphertext with the 16-byte tag appended. Plaintext = canonical bytes of the object
    /// (for rule books: `RuleBookFile`). Hashes and chains are always over the plaintext, never this.
    pub ciphertext: B64u,
}

/// AAD and KMS EncryptionContext for the sealed box keys (contracts-v0.10):
/// `{"pb:kind":"box-seal","pb:pcr0":<hex96>}`; AAD = canonical bytes of this struct.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SealContext {
    /// `box-seal`.
    pub kind: String,
    /// 96 lowercase hex characters.
    pub pcr0: String,
}

/// Stored at `sealed/<pcr0 hex96>/box-keys-<n:04>.json` (signing account; Object Lock; If-None-Match), one valid file per box
/// version. The plaintext layout is private to box-attest-seal.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SealedBoxKeys {
    pub v: u16,
    /// `AES-256-GCM`.
    pub alg: String,
    /// Informational only: the box decrypts with the sealing-key ARN baked into its image, never this value.
    pub kms_key_arn: String,
    pub encrypted_data_key: B64u,
    pub nonce: B64u,
    pub context: SealContext,
    pub ciphertext: B64u,
}

/// AAD and KMS EncryptionContext for a sealed exchange passphrase (contracts-v0.24):
/// `{"pb:kind":"passphrase","pb:key_ref":<hex>}`; AAD = canonical bytes of this struct.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PassphraseContext {
    /// `passphrase`.
    pub kind: String,
    pub key_ref: KeyRef,
}

/// Envelope for an exchange passphrase: KMS GenerateDataKey + Recipient under the passphrase key (ARN from
/// the image), then AES-256-GCM. Only an attested, activated box can open it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SealedPassphrase {
    /// `AES-256-GCM`.
    pub alg: String,
    /// Informational only; the box decrypts with the passphrase-key ARN from its image, never with this field, so a planted file cannot choose the key.
    pub kms_key_arn: String,
    pub encrypted_data_key: B64u,
    pub nonce: B64u,
    pub context: PassphraseContext,
    pub ciphertext: B64u,
}
