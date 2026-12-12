//! Proof Ledger stream verification contract (contracts-v0.24, FORMATS §49). The ledger's read API keeps its
//! current encodings (§49.2); the signed epoch root below follows pb-formats conventions.

use crate::common::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Leaf domain, a contract constant (never configuration, never taken from a server or bundle).
pub const LEAF_DOMAIN: &[u8] = b"pb-ledger-leaf-v1";
/// Domain of the tag-key commitment: SHA-256(TAGKEY_DOMAIN || u16be(len(stream)) || stream || tag_key[32]).
pub const TAGKEY_DOMAIN: &[u8] = b"pb-ledger-tagkey-v1";
/// Signing-bytes prefix of an epoch root statement.
pub const ROOT_SIGNING_PREFIX: &[u8] = b"pb-ledger-root-v1\n";
/// How far past the last served record a verifier probes the public tag index for withheld records.
pub const WITHHOLDING_LOOKAHEAD: u64 = 16;

/// The ledger's signed statement about one closed epoch.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EpochRootStatement {
    pub v: u16,
    /// `pb-ledger-<env>` (`local`, `dev`, `staging`, `prod`).
    pub log_id: String,
    pub epoch: u64,
    pub epoch_root: Hash32,
    pub anchor_hash: Hash32,
    pub leaf_count: u32,
    pub leaf_set_hash: Hash32,
    pub closed_at: UnixMillis,
    /// SHA-256 of the raw ML-DSA-65 public key of the ledger root key.
    pub root_key_id: Hash32,
}

/// Stored publicly at `epochs/<n>.root.json`. `sig` = ML-DSA-65 (FIPS 204 pure, empty context) over
/// `ROOT_SIGNING_PREFIX` || canonical bytes of `statement`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EpochRoot {
    pub statement: EpochRootStatement,
    pub sig: B64u,
}

/// `signing-box/release/ledger-root-key.<env>.json`: the pinned ledger root key for one environment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LedgerRootKeyPin {
    pub v: u16,
    pub log_id: String,
    /// Every root key this log has used, oldest first (contracts-v0.41, FORMATS §71.49). The first has
    /// `from_epoch` 1; `from_epoch` strictly increases. A root for epoch n verifies only under the key with the
    /// largest `from_epoch` ≤ n.
    pub keys: Vec<LedgerRootKey>,
}

/// One root key of a [`LedgerRootKeyPin`] (FORMATS §71.49).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LedgerRootKey {
    pub from_epoch: u64,
    pub root_key_id: Hash32,
    /// Raw ML-DSA-65 public key (FIPS 204 encoding).
    pub public_key: B64u,
    /// The KMS key ARN that holds it (operations account); informational.
    pub kms_key_arn: String,
}

/// `signing-box/release/ledger-anchor.<env>.json`: where an environment's roots are anchored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LedgerAnchorPin {
    pub v: u16,
    pub log_id: String,
    /// Every anchor contract this log has used, oldest first (contracts-v0.29, FORMATS §71.25). The first has
    /// `from_epoch` 1; each later one starts where the previous one stops being trusted.
    pub deployments: Vec<AnchorDeployment>,
}

/// One anchor contract of a [`LedgerAnchorPin`] (FORMATS §71.25).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnchorDeployment {
    /// First epoch anchored on this contract; strictly increasing across `deployments`, the first is 1.
    pub from_epoch: u64,
    /// The chain this deployment lives on (contracts-v0.47, FORMATS §71.61): 31337 local (anvil), 80002
    /// Polygon Amoy, 137 Polygon PoS. A cut-over may move chains.
    pub chain_id: u64,
    /// 0x-prefixed, EIP-55 checksummed contract address.
    pub contract: String,
}
