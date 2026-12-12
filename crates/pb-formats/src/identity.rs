//! Key-store identities. In the box, a passkey IS the identity; the box holds no Caphub user IDs,
//! names or emails. Records are stored in S3 (Object Lock), numbered and chained per identity.

use crate::common::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub credential_id: B64u,
    /// COSE_Key bytes of the passkey's public key.
    pub cose_public_key: B64u,
    pub added_at: UnixMillis,
}

/// One version of an identity. S3 key: `identities/<identity>/<seq zero-padded to 12>.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdentityRecord {
    pub v: u16,
    /// SHA-256 of the FIRST credential's COSE public key; never changes.
    pub identity: IdentityId,
    pub seq: u64,
    /// Canonical hash of the previous record; None only for seq 1.
    pub prev_hash: Option<Hash32>,
    pub keys_host: String,
    pub credentials: Vec<Credential>,
    /// SHA-256 of the recovery code (the code itself is shown once and never stored).
    pub recovery_code_hash: Hash32,
    /// Hash of the registration, statement or recovery request that produced this version.
    pub cause: Hash32,
    pub at: UnixMillis,
}

/// First registration (WebAuthn create). The box issues the challenge; one first registration per identity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdentityRegistration {
    pub v: u16,
    pub keys_host: String,
    /// Challenge the box issued for this ceremony (32 random bytes).
    pub challenge: B64u,
    pub credential_id: B64u,
    pub attestation_object: B64u,
    pub client_data_json: B64u,
    /// SHA-256 of a 128-bit random recovery code generated and shown in the user's browser.
    pub recovery_code_hash: Hash32,
    /// Which identity this registration recovers (contracts-v0.12, FORMATS §28.1). None for a first
    /// registration (stored seq 1); Some(identity) inside a RecoveryRequest for that same identity.
    /// Covered by `possession`, so a stored registration cannot be replayed into another identity.
    pub recovers: Option<IdentityId>,
    /// Proof of possession (contracts-v0.8, FORMATS §20.1): a webauthn.get() by the NEW credential over
    /// challenge = SHA-256(canonical registration with `possession` = null). Required; `null` only while
    /// the challenge is being computed.
    pub possession: Option<crate::statement::WebAuthnAssertion>,
}

/// Recovery when every passkey is lost: the code plus a new passkey registration. Never via SSO or email.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecoveryRequest {
    pub v: u16,
    pub identity: IdentityId,
    /// Sent once over TLS to the box and compared by hash. Never logged; stored only after it is spent,
    /// as the proof of the recovery transition (FORMATS §20.4).
    pub recovery_code: RecoveryCode,
    pub new_registration: IdentityRegistration,
}

/// What is stored at `identities/<identity>/<seq:012>.json` (contracts-v0.6): the record plus the
/// proof that authorised it, so anyone can verify each transition offline against the previous record.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdentityRecordFile {
    pub record: IdentityRecord,
    pub proof: IdentityProof,
    /// The box's signature over this file (contracts-v0.13, FORMATS §29). `None` only while computing it.
    pub box_signature: Option<crate::record::BoxFileSignature>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IdentityProof {
    /// seq 1.
    Registration { registration: IdentityRegistration },
    /// AddPasskey / RemovePasskey, signed by a credential of the PREVIOUS record.
    Statement {
        signed: crate::statement::SignedStatement,
        /// AddPasskey only: the NEW credential's assertion over the same statement challenge (§20.1).
        co_signature: Option<crate::statement::WebAuthnAssertion>,
    },
    /// Recovery. The code is spent by this transition (the new record carries a new hash), so storing
    /// it is harmless and lets verifiers check SHA-256(normalised code) against the previous record.
    Recovery { request: RecoveryRequest },
}

/// A recovery code. Debug output is redacted so it never reaches logs (contracts-v0.8).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct RecoveryCode(pub String);

impl std::fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryCode(<redacted>)")
    }
}
