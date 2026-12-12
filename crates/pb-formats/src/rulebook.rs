//! Tenant rule books: the limits the box enforces. Signed by the tenant's passkey(s) through
//! `RuleBookVersion` statements; written to S3 by the box; numbered and chained.

use crate::common::*;
use crate::statement::SignedStatement;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Approvers {
    /// Signatures required. 1 in this version.
    pub threshold: u8,
    pub identities: Vec<IdentityId>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AccountRules {
    /// None = every market the exchange offers.
    pub markets: Option<Vec<String>>,
    /// None = no box cap (FORMATS §71.121). `Some(x)` encodes exactly as the former plain field.
    pub max_order_notional_usd: Option<Decimal>,
    /// None = no box cap (§71.121).
    pub max_leverage: Option<Decimal>,
    /// None = no box cap (§71.121).
    pub daily_turnover_usd: Option<Decimal>,
    /// Allowed distance from the exchange's own price, in basis points. None = a limit order is never refused
    /// for its price; market orders are still priced as IOC limits at the reference ±500 bps (§71.111/§71.121).
    pub price_band_bps: Option<u32>,
}

/// One rule-book version. S3 key: `rulebooks/<tenant>/<version zero-padded to 12>.json` (holding a `RuleBookFile`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleBook {
    pub v: u16,
    /// None only in version 1; from version 2 on, the tenant id derived from version 1.
    pub tenant: Option<TenantId>,
    pub version: u64,
    /// Canonical hash of the previous `RuleBook`; None only for version 1.
    pub prev_hash: Option<Hash32>,
    /// Display name the tenant signs (shown next to its fingerprint).
    pub tenant_name: String,
    pub keys_host: String,
    /// Mode C only: the tenant's own KMS key that encrypts its rule books (cross-account).
    /// None = mode A: the box's per-tenant key found by alias `alias/pb/rulebook/<tenant hex>`.
    /// Set in version 1 and never changed (contracts-v0.5).
    pub rulebook_kms_key_arn: Option<String>,
    pub approvers: Approvers,
    /// Whether this tenant accepts box versions activated through the fast lane.
    pub accept_fast_lane: bool,
    /// Applies to attached keys without their own entry.
    pub defaults: AccountRules,
    /// Per attached key (`KeyRef` hex) overrides.
    pub accounts: BTreeMap<String, AccountRules>,
    pub issued_at: UnixMillis,
}

/// What is stored: the rule book plus the approving statements.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleBookFile {
    pub rulebook: RuleBook,
    pub approvals: Vec<SignedStatement>,
    /// The box's signature over this file (contracts-v0.13, FORMATS §29). `None` only while computing it.
    pub box_signature: Option<crate::record::BoxFileSignature>,
}

impl RuleBook {
    pub fn hash(&self) -> Result<Hash32, crate::canonical::CanonicalError> {
        crate::canonical::canonical_hash(self)
    }
    /// Tenant id = hash of version 1. Returns None for other versions.
    pub fn tenant_id_if_genesis(
        &self,
    ) -> Option<Result<TenantId, crate::canonical::CanonicalError>> {
        (self.version == 1 && self.tenant.is_none()).then(|| self.hash())
    }
}

/// Signed by the box's record key; published so watchers can compare with the newest signed version.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EnforcedVersion {
    pub tenant: TenantId,
    pub version: u64,
    pub rulebook_hash: Hash32,
    pub since: UnixMillis,
}
