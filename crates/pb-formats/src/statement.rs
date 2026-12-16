//! Passkey-signed statements. PB builds them; the keys page's generic screen shows them word for
//! word; the user signs with their passkey; the box verifies (see FORMATS.md "Verifying a statement").

use crate::common::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub v: u16,
    /// The identity (passkey) that signs this statement.
    pub identity: IdentityId,
    /// Exact keys host the passkey is bound to, e.g. `keys.example.com` or a mode C tenant's host.
    pub keys_host: String,
    pub issued_at: UnixMillis,
    /// 16 random bytes; single use.
    pub nonce: B64u,
    pub body: StatementBody,
}

/// What the user is approving. Secrets never appear in a statement.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StatementBody {
    AddPasskey {
        credential_id: B64u,
        cose_public_key: B64u,
    },
    RemovePasskey {
        credential_id: B64u,
    },
    /// Connect a new exchange key. For `pasted`, the secret travels separately over TLS to the box.
    /// `exchange_key_id`: required (Some) for `pasted`; must be None for `bring_your_own`, whose id the exchange
    /// issues only after the shown public key is registered, and which `SetExchangeKeyId` sets (FORMATS §71.125).
    /// `Some(x)` encodes exactly as the former plain field.
    ConnectKey {
        exchange: Exchange,
        intake: KeyIntake,
        key_spec: KeySpec,
        exchange_key_id: Option<String>,
        label: Option<String>,
        /// FORMATS 71.140: a canary identity's key role (G must be Active; W/X/N refused). None: W/X/N, as before.
        /// Omitted when None, so existing statements and hashes are unchanged.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        canary_role: Option<crate::keys::CanaryRole>,
        /// The tenant this key is for; the signer must be one of its approvers. Omitted when None (existing statements
        /// and hashes are unchanged); a connect without it is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tenant: Option<TenantId>,
        /// The only exchange server this key is ever used at: a bare host name, dialled on 443. Omitted when None; then
        /// refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exchange_host: Option<String>,
    },
    /// `exchange_key_id`: as for ConnectKey (FORMATS §71.125).
    ReplaceKey {
        key_ref: KeyRef,
        intake: KeyIntake,
        key_spec: KeySpec,
        exchange_key_id: Option<String>,
    },
    RemoveKey {
        key_ref: KeyRef,
    },
    AttachToTenant {
        key_ref: KeyRef,
        tenant: TenantId,
    },
    DetachFromTenant {
        key_ref: KeyRef,
        tenant: TenantId,
    },
    /// FORMATS §71.121: the tenant's FIRST key, in one approval. Creates rule-book version 1 (canonical hash
    /// `rulebook_hash`; `tenant` None, approvers exactly `{1, [identity]}`, same `keys_host`) and connects this
    /// key already attached to the tenant derived from it. Refused once that tenant exists with another v1.
    ConnectKeyNewTenant {
        exchange: Exchange,
        intake: KeyIntake,
        key_spec: KeySpec,
        /// As for ConnectKey (FORMATS §71.125).
        exchange_key_id: Option<String>,
        label: Option<String>,
        rulebook_hash: Hash32,
        /// The only exchange server this key is ever used at, as for ConnectKey. Omitted when None; then refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exchange_host: Option<String>,
    },
    /// FORMATS §71.125: set the exchange key id of a bring-your-own key that is `AwaitingKeyId`, after the user
    /// registered its shown public key at the exchange. Signed by the key's owner; refused in any other state.
    SetExchangeKeyId {
        key_ref: KeyRef,
        exchange_key_id: String,
    },
    /// Approve rule-book version `version` whose canonical hash is `rulebook_hash`.
    /// `tenant` is None only for version 1 (the tenant id is derived from it).
    RuleBookVersion {
        tenant: Option<TenantId>,
        version: u64,
        rulebook_hash: Hash32,
    },
    /// FORMATS §71.146: read the identity's own ledger records. Never a state change: only the read route accepts
    /// it. `challenge`: the box's one-time read challenge (32 bytes); `reader_pub`: the browser's X25519 key (32
    /// raw bytes). Identity and issued_at are the Statement's own.
    ReadMyEvents {
        challenge: B64u,
        reader_pub: B64u,
        /// FORMATS §71.149: an older page. Per granted stream, only records with `seq < before[stream]`; each key a
        /// stream the grant carries, each value ≥ 1. Omitted when None (the newest page; hashes unchanged).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before: Option<std::collections::BTreeMap<String, u64>>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeyIntake {
    /// KMS creates the key pair; the client registers the public half at the exchange.
    BringYourOwn,
    /// Exchange-made secret pasted on the keys page, imported into KMS, wiped from the box.
    Pasted,
}

/// A WebAuthn assertion (navigator.credentials.get result), all fields base64url.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnAssertion {
    pub credential_id: B64u,
    pub authenticator_data: B64u,
    pub client_data_json: B64u,
    pub signature: B64u,
    pub user_handle: Option<B64u>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignedStatement {
    pub statement: Statement,
    pub assertion: WebAuthnAssertion,
}

impl Statement {
    /// The WebAuthn challenge = SHA-256 of the statement's canonical bytes (raw 32 bytes).
    pub fn challenge(&self) -> Result<[u8; 32], crate::canonical::CanonicalError> {
        use sha2::{Digest, Sha256};
        let bytes = crate::canonical::canonical_bytes(self)?;
        Ok(Sha256::digest(bytes).into())
    }
    pub fn hash(&self) -> Result<Hash32, crate::canonical::CanonicalError> {
        crate::canonical::canonical_hash(self)
    }
}
