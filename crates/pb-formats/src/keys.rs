//! Connected exchange keys. Secrets live only in KMS; these records hold no secret material.

use crate::common::*;
use crate::statement::KeyIntake;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyVerification {
    pub trade_only: bool,
    pub withdrawals_disabled: bool,
    /// Whether the exchange reports an IP restriction at all; None = the exchange doesn't report it
    /// (FORMATS §52.7).
    pub ip_restricted: Option<bool>,
    /// IPs the exchange reports the key is locked to (empty when it doesn't report the list).
    pub ip_locked_to: Vec<String>,
    pub checked_at: UnixMillis,
    /// FORMATS 71.138: the exchange refused the check call itself because the box's egress IP is not in the key's
    /// list (Bybit 10010, OKX 50110). When set, every other field is a worst-case placeholder, never a fact read from
    /// the exchange; `ip_lock_acceptable` is false. Omitted when false, so existing bodies and hashes are unchanged.
    #[serde(default, skip_serializing_if = "is_false")]
    pub source_ip_refused: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl KeyVerification {
    /// FORMATS 71.138: the exchange refused the check call from the box's egress IP. Nothing was read from the
    /// exchange; every other field is the worst case.
    pub fn source_ip_refused(checked_at: UnixMillis) -> Self {
        KeyVerification {
            trade_only: false,
            withdrawals_disabled: false,
            ip_restricted: Some(true),
            ip_locked_to: vec![],
            checked_at,
            source_ip_refused: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyStatus {
    /// FORMATS §71.125: a bring-your-own key whose KMS key pair exists and whose public key was shown, but whose
    /// exchange key id is not set yet (`exchange_key_id` None). Counts as unverified for §52.3; never checked or used.
    AwaitingKeyId,
    PendingVerification,
    Active,
    Refused {
        reason: String,
    },
    Removed,
}

/// One version of a key's record. S3 key: `keys/<key_ref>/<seq zero-padded to 12>.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyRecord {
    pub v: u16,
    pub key_ref: KeyRef,
    /// The KMS key holding this exchange secret (our account in mode A, the tenant's in mode C).
    /// `key_ref` = SHA-256 of this string (contracts-v0.5).
    pub kms_key_arn: String,
    pub seq: u64,
    pub prev_hash: Option<Hash32>,
    pub owner: IdentityId,
    pub exchange: Exchange,
    /// The exchange's public key identifier (not secret). None only while `AwaitingKeyId` (FORMATS §71.125);
    /// `Some(x)` encodes exactly as the former plain field.
    pub exchange_key_id: Option<String>,
    pub key_spec: KeySpec,
    pub intake: KeyIntake,
    pub tenant: Option<TenantId>,
    pub status: KeyStatus,
    pub verification: Option<KeyVerification>,
    /// Hash of the signed statement that produced this version.
    pub cause: Hash32,
    pub at: UnixMillis,
    /// The exchange passphrase (e.g. OKX), sealed to the box (contracts-v0.24, FORMATS §42.1). Set at
    /// connect/replace, carried unchanged by other transitions, cleared on remove.
    pub passphrase: Option<crate::envelope::SealedPassphrase>,
    /// FORMATS §71.125: for `bring_your_own`, the KMS public key (SubjectPublicKeyInfo DER) the user registers at the
    /// exchange. Omitted when None, so records without it encode exactly as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<B64u>,
    /// FORMATS 71.140: the role the connect statement named for a canary key, carried by every later version.
    /// None: expected refused (W/X/N), as before. Omitted when None.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_role: Option<CanaryRole>,
    /// The tenant the connect statement named (for a first key, the one it creates): `exchange_host` counts only for
    /// it. Carried by every later version. Omitted when None.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_tenant: Option<TenantId>,
    /// The only exchange server this key is used at, from its connect statement. Carried by every later version. None:
    /// the key cannot be used. Omitted when None.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exchange_host: Option<String>,
}

/// FORMATS 71.140: a canary key's role. G (good) must be Active; W (withdrawals), X (IP lock elsewhere) and N (no IP
/// lock) must be refused. Serialized as "G", "W", "X", "N".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum CanaryRole {
    G,
    W,
    X,
    N,
}

impl CanaryRole {
    /// Whether a key in this role must be refused by its exchange check (W/X/N), or accepted (G).
    pub fn expects_refused(role: Option<CanaryRole>) -> bool {
        role != Some(CanaryRole::G)
    }
}

/// What is stored at `keys/<key_ref>/<seq:012>.json` (contracts-v0.6).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyRecordFile {
    pub record: KeyRecord,
    pub proof: KeyProof,
    /// The box's signature over this file (contracts-v0.13, FORMATS §29). `None` only while computing it.
    pub box_signature: Option<crate::record::BoxFileSignature>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyProof {
    /// Connect, replace, remove, attach, detach: signed by the identity that owns the key.
    Statement {
        signed: crate::statement::SignedStatement,
    },
    /// A box decision (verification result), as a box-signed record under a pinned record key.
    BoxCheck { record: crate::record::BoxRecord },
}

/// The §52.7 activation rule, shared by every crate that decides it (contracts-v0.26, FORMATS §55.3).
/// Refused: `ip_restricted == Some(false)`, or a reported list that is not exactly `door_ips` (raw string
/// comparison, as sets; duplicates in either list refuse). Allowed: no IP data (None + empty), or a
/// restriction reported without its list (Some(true) + empty).
pub fn ip_lock_acceptable(v: &KeyVerification, door_ips: &[String]) -> bool {
    // FORMATS 71.138: the exchange refused the call from the door IP, so the key is not locked to it.
    if v.source_ip_refused {
        return false;
    }
    // A misconfigured image with no door IPs activates nothing (fail closed in every case).
    if door_ips.is_empty() {
        return false;
    }
    // A door list with duplicates is a misconfigured image too: fail closed in every case.
    {
        let mut seen = std::collections::BTreeSet::new();
        if !door_ips.iter().all(|d| seen.insert(d.as_str())) {
            return false;
        }
    }
    if v.ip_restricted == Some(false) {
        return false;
    }
    if v.ip_locked_to.is_empty() {
        return true;
    }
    fn unique(xs: &[String]) -> Option<std::collections::BTreeSet<&str>> {
        let mut set = std::collections::BTreeSet::new();
        for x in xs {
            if !set.insert(x.as_str()) {
                return None;
            }
        }
        Some(set)
    }
    match (unique(&v.ip_locked_to), unique(door_ips)) {
        (Some(reported), Some(door)) => reported == door,
        _ => false,
    }
}
