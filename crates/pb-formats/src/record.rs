//! The box's own records, written to the Proof Ledger before an order counts (failed write = refuse).
//! Signed with the box's ML-DSA-65 record key over canonical bytes with `sig` set to "".

use crate::common::*;
use crate::keys::KeyVerification;
use crate::order::RefusalReason;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KmsOp {
    Sign,
    GenerateMac,
    Decrypt,
    GenerateDataKey,
    Encrypt,
    CreateKey,
    GetPublicKey,
    GetParametersForImport,
    ImportKeyMaterial,
    /// Exchange keys only, after RemoveKey or an intake that ended without a stored key (FORMATS §52.4).
    ScheduleKeyDeletion,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "decision", rename_all = "snake_case", deny_unknown_fields)]
pub enum Decision {
    /// Written BEFORE the KMS call and the send (contracts-v0.3). Turnover counts approved notional.
    /// 0 for a cancel.
    Approved {
        notional_usd: Decimal,
    },
    Sent {
        exchange_order_id: String,
    },
    Refused {
        refusal: RefusalReason,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecordBody {
    Startup {
        pcr0: String,
        activation_seq: u64,
        /// The previous boot as the ledger reported it at start (contracts-v0.5).
        prev_boot_id: Option<B64u>,
        prev_last_seq: Option<u64>,
        /// Whether the box could verify the ledger's previous-boot record (contracts-v0.14, FORMATS §30).
        /// The box starts either way; watchers alarm on false.
        prev_verified: bool,
    },
    OrderDecision {
        request_id: String,
        tenant: TenantId,
        key_ref: KeyRef,
        /// The instrument, so an unresolved order can be looked up after a restart (FORMATS §52.6).
        symbol: String,
        rulebook_version: u64,
        order_hash: Hash32,
        decision: Decision,
        /// Set when the request cancelled or amended an existing order; absent for a new order, and on older records,
        /// which re-encode byte-identically.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        change: Option<crate::order::OrderChange>,
    },
    /// Every KMS call, with AWS's request id, so the watcher can match AWS's log to these records.
    KmsCall {
        op: KmsOp,
        key_ref: Option<KeyRef>,
        aws_request_id: String,
        order_request_id: Option<String>,
        /// The intake statement this call serves (key intake only; FORMATS §52.1).
        statement_hash: Option<Hash32>,
        /// Set on CreateKey only: the new key's ARN, so a resumed intake finds the same key after a restart
        /// (contracts-v0.26, FORMATS §55.1). Not secret.
        kms_key_arn: Option<String>,
        /// 32 lowercase hex chars (128 random bits), also sent in the request's User-Agent, so the watcher can
        /// match a call whose answer was lost via CloudTrail's userAgent (contracts-v0.27, FORMATS §61.1).
        client_nonce: String,
    },
    /// Written BEFORE any KMS call of a key intake: claims the statement (FORMATS §52.1).
    IntakeStarted {
        statement_hash: Hash32,
        identity: IdentityId,
    },
    Balance {
        key_ref: KeyRef,
        asset: String,
        amount: Decimal,
    },
    KeyCheck {
        key_ref: KeyRef,
        verification: KeyVerification,
        /// The exchange API key id and the KeyRecord seq this check verified (contracts-v0.22, FORMATS §39.4).
        exchange_key_id: String,
        checked_seq: u64,
    },
    /// FORMATS 71.139: a key check that did not conclude, written on the first failure of a streak, when the class
    /// changes, and once when the key leaves the rounds; the next `KeyCheck` ends the streak. `class` is
    /// "unavailable", "rejected:<the exchange's numeric code>" or "internal", never exchange text.
    KeyCheckFailing {
        key_ref: KeyRef,
        checked_seq: u64,
        exchange_key_id: String,
        class: String,
        failures: u32,
    },
    StatementAccepted {
        statement_hash: Hash32,
        identity: IdentityId,
        statement_kind: String,
        /// The stored record this acceptance produced (contracts-v0.6), so a rolled-back S3 head is detectable.
        head: Option<RecordHead>,
        /// Written while adopting an S3 head that was ahead of the ledger (§21.3), not at live acceptance.
        backfilled: bool,
    },
    /// A tenant stopped by a chain/rule-book check (contracts-v0.7). Cleared only by a later on_switch.
    TenantStopped {
        tenant: TenantId,
        reason: StopReason,
        version: u64,
        /// Last valid release-log seq from a fresh read made after the stop decision (contracts-v0.11,
        /// FORMATS §27.2). Only an on_switch with a higher seq clears this stop.
        log_seq: u64,
    },
    /// An identity or key chain stopped by a check (contracts-v0.7).
    ChainStopped {
        head: RecordHead,
        reason: StopReason,
        /// As for TenantStopped (contracts-v0.11).
        log_seq: u64,
    },
    EnforcingVersion {
        tenant: TenantId,
        version: u64,
        rulebook_hash: Hash32,
        /// The KMS key ARN the version is encrypted under (contracts-v0.29, FORMATS §71.14). Always set on new
        /// records; absent on older ones, which re-encode byte-identically.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rulebook_kms_key_arn: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BoxRecord {
    pub v: u16,
    pub at: UnixMillis,
    /// PCR0 of the running box version.
    pub box_pcr0: String,
    /// 16 random bytes chosen at box start (contracts-v0.3).
    pub boot_id: B64u,
    /// 1, 2, 3 … per boot, no gaps (contracts-v0.3). Verifiers alarm on a gap within a boot.
    pub seq: u64,
    /// SHA-256 of the record key's public key (new for every box version).
    pub record_key_id: Hash32,
    /// Ledger streams this record belongs to.
    pub tenant: Option<TenantId>,
    pub identity: Option<IdentityId>,
    pub body: RecordBody,
    /// ML-DSA-65 signature, base64url. Empty while computing the signing bytes.
    pub sig: B64u,
}

impl BoxRecord {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, crate::canonical::CanonicalError> {
        let mut unsigned = self.clone();
        unsigned.sig = B64u(String::new());
        crate::canonical::canonical_bytes(&unsigned)
    }
    pub fn hash(&self) -> Result<Hash32, crate::canonical::CanonicalError> {
        crate::canonical::canonical_hash(self)
    }
}

/// A record key that a verifier may trust (FORMATS §16): a candidate key becomes a pin only if its SHA-256
/// equals user_data[32..64] of an attestation document verified per §25 whose PCR0 is activated.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PinnedRecordKey {
    pub pcr0: String,
    pub record_key_id: Hash32,
    pub record_public_key: B64u,
    /// SHA-256 of the attestation document the key was taken from.
    pub attestation_sha256: Hash32,
    pub pinned_at: UnixMillis,
}

/// Which stored chain a box decision advanced, and to which number (contracts-v0.6).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordHead {
    /// `identity`, `key` or `rulebook`.
    pub chain: String,
    pub id: Hash32,
    pub seq: u64,
}

/// Why a tenant or chain was stopped (contracts-v0.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    Gap,
    Duplicate,
    Deleted,
    Unreadable,
    BrokenChain,
    BadApproval,
    InvalidProof,
    Rollback,
    Replaced,
}

/// The box's signature on a chain object it writes to S3 (identity, key, rule-book files), made with
/// its record key (contracts-v0.13, FORMATS §29).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BoxFileSignature {
    pub record_key_id: Hash32,
    /// ML-DSA-65 over `BOX_FILE_SIGNING_PREFIX` || canonical bytes of the file with `box_signature` = null.
    pub sig: B64u,
}

/// Domain separation from box records, which the same key signs.
pub const BOX_FILE_SIGNING_PREFIX: &[u8] = b"caphub-box-file-v1\n";

/// FORMATS 71.139: the classes of a `KeyCheckFailing`: "unavailable", "internal", or "rejected:" followed by the
/// exchange's numeric code (an optional leading '-', then 1–12 digits; Binance codes are negative). Never text.
pub fn key_check_class_ok(class: &str) -> bool {
    match class {
        "unavailable" | "internal" => true,
        _ => class.strip_prefix("rejected:").is_some_and(|code| {
            let digits = code.strip_prefix('-').unwrap_or(code);
            (1..=12).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
        }),
    }
}

/// FORMATS §71.146: domain separation of the read grant from box records (raw JCS, starting with `{`) and box files
/// ([`BOX_FILE_SIGNING_PREFIX`]), which the same record key signs.
pub const READ_GRANT_SIGNING_PREFIX: &[u8] = b"caphub-ledger-read-grant-v1\n";

/// Every prefix the record key signs under (records themselves have none and start with `{`).
pub const RECORD_KEY_SIGNING_PREFIXES: &[&[u8]] =
    &[BOX_FILE_SIGNING_PREFIX, READ_GRANT_SIGNING_PREFIX];

/// FORMATS §71.146: the grant scope.
pub const READ_GRANT_SCOPE: &str = "read-own";
/// FORMATS §71.146: a grant lives at most this long.
pub const READ_GRANT_MAX_TTL_MS: i64 = 10 * 60 * 1000;
/// FORMATS §71.146: at most this many streams per grant.
pub const READ_GRANT_MAX_STREAMS: usize = 16;

/// FORMATS §71.146: the box's grant for one my-events read, verified by the ledger before any data read.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LedgerReadGrant {
    pub v: u16,
    /// `pb-ledger-<env>`.
    pub log_id: String,
    pub identity: IdentityId,
    /// `identity:<identity>` exactly once, then `tenant:<64 hex>` entries; decided by the box only.
    pub streams: Vec<String>,
    /// [`READ_GRANT_SCOPE`].
    pub scope: String,
    /// 32 random bytes; single use at the ledger.
    pub nonce: B64u,
    pub issued_at: UnixMillis,
    /// At most `issued_at` + [`READ_GRANT_MAX_TTL_MS`].
    pub expires_at: UnixMillis,
    /// From the `ReadMyEvents` statement: the page's X25519 HPKE key (32 bytes).
    pub reader_pub: B64u,
    /// FORMATS §71.149: copied byte-for-byte from the statement; present only when the statement has it. Each key a
    /// stream in `streams`, each value ≥ 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<std::collections::BTreeMap<String, u64>>,
    pub record_key_id: Hash32,
    /// ML-DSA-65 over [`READ_GRANT_SIGNING_PREFIX`] || JCS(grant with `"sig": null`). `None` only while signing.
    pub sig: Option<B64u>,
}

impl LedgerReadGrant {
    /// The bytes the record key signs: the prefix, then the canonical grant with `"sig": null` present.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, crate::canonical::CanonicalError> {
        let mut unsigned = self.clone();
        unsigned.sig = None;
        let mut out = READ_GRANT_SIGNING_PREFIX.to_vec();
        out.extend(crate::canonical::canonical_bytes(&unsigned)?);
        Ok(out)
    }

    /// The shape the ledger enforces (FORMATS §71.146): v, scope, TTL, and streams = `identity:<identity>` exactly
    /// once plus distinct `tenant:<64 lowercase hex>`, at most [`READ_GRANT_MAX_STREAMS`]. Signature not checked.
    pub fn shape_ok(&self) -> bool {
        let own = format!("identity:{}", self.identity.0);
        let tenant_ok = |s: &str| {
            s.strip_prefix("tenant:").is_some_and(|h| {
                h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
        };
        let mut seen = std::collections::BTreeSet::new();
        self.v == 1
            && self.scope == READ_GRANT_SCOPE
            && self.expires_at > self.issued_at
            && self.expires_at.saturating_sub(self.issued_at) <= READ_GRANT_MAX_TTL_MS
            && !self.streams.is_empty()
            && self.streams.len() <= READ_GRANT_MAX_STREAMS
            && self.streams.iter().filter(|s| **s == own).count() == 1
            && self.streams.iter().all(|s| *s == own || tenant_ok(s))
            && self.streams.iter().all(|s| seen.insert(s.as_str()))
            && before_ok(self.before.as_ref(), &self.streams)
    }
}

/// FORMATS §71.149: `before` names only streams in `streams` (a map: each at most once), every value ≥ 1. An empty map
/// is refused (absent means the newest page).
pub fn before_ok(
    before: Option<&std::collections::BTreeMap<String, u64>>,
    streams: &[String],
) -> bool {
    match before {
        None => true,
        Some(b) => !b.is_empty() && b.iter().all(|(k, v)| *v >= 1 && streams.contains(k)),
    }
}
