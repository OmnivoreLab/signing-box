//! GET /.well-known/attestation?nonce=<base64url 32 bytes> on the keys host.

use crate::common::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AttestationResponse {
    pub v: u16,
    /// Echo of the caller's nonce (also inside the signed document).
    pub nonce: B64u,
    /// COSE_Sign1 attestation document exactly as returned by the Nitro Secure Module.
    pub document: B64u,
    /// SHA-256 of the box's TLS certificate SubjectPublicKeyInfo = the document's `user_data` bytes 0..32.
    pub tls_spki_sha256: Hash32,
    /// SHA-256 of `record_public_key` = the document's `user_data` bytes 32..64 (contracts-v0.1).
    pub record_key_id: Hash32,
    /// The box's ML-DSA-65 record public key (raw FIPS 204 encoding), bound to the box's code by the document.
    pub record_public_key: B64u,
    /// SHA-256 (lowercase hex) of the DER of the attestation root the box's measured config pins
    /// (`attestation.root_pem`). Verifiers check the document against their own pinned root, never this value.
    pub attestation_root_sha256: Hash32,
}

/// GET /.well-known/attestation/login-authority?nonce=<base64url 32 bytes> on the keys host (contracts-v0.20):
/// attests the box's login CA certificate. The document's `user_data` = SHA-256(`LOGIN_AUTHORITY_PREFIX` || ca_cert_der), 32 bytes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LoginAuthorityAttestation {
    pub v: u16,
    pub nonce: B64u,
    pub document: B64u,
    /// The exact CA certificate bytes the managers register as the Roles Anywhere trust anchor.
    pub ca_cert_der: B64u,
}

/// Domain separation for the login-authority `user_data` (distinct from the main attestation's 64-byte layout).
pub const LOGIN_AUTHORITY_PREFIX: &[u8] = b"caphub-login-authority-v1\n";

/// GET /.well-known/aws-settings?nonce=<base64url 32 bytes> on the keys host (contracts-v0.24):
/// what the box read from AWS at its last settings check. `user_data` = SHA-256(`AWS_SETTINGS_PREFIX` ||
/// canonical bytes of `AwsSettingsBody`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AwsSettingsReadout {
    pub v: u16,
    pub nonce: B64u,
    pub body: AwsSettingsBody,
    pub document: B64u,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AwsSettingsBody {
    pub read_at: UnixMillis,
    /// Sorted by (kind, arn).
    pub items: Vec<AwsSettingsItem>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AwsSettingsItem {
    /// e.g. `kms_key_policy`, `kms_grants`, `iam_role_policy`, `iam_trust_policy`, `ra_trust_anchor`, `ra_profile`.
    pub kind: String,
    pub arn: String,
    /// SHA-256 of the normalized JSON document as read.
    pub document_sha256: Hash32,
}

/// Domain separation for the AWS-settings read-out `user_data`.
pub const AWS_SETTINGS_PREFIX: &[u8] = b"caphub-aws-settings-v1\n";
