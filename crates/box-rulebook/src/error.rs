use crate::env::Subject;
use pb_formats::api::{ApiError, ApiErrorCode, StatementRefusal};
use pb_formats::order::RefusalReason;
use pb_formats::record::StopReason;
use pb_formats::{Hash32, TenantId, FORMAT_VERSION};
use std::fmt;

/// A stop: the contract reason (written in `TenantStopped` / `ChainStopped`), the version or seq
/// where it was found, and a local detail (never written to records).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stop {
    pub reason: StopReason,
    pub version: u64,
    pub detail: String,
}

impl Stop {
    pub fn new(reason: StopReason, version: u64, detail: impl Into<String>) -> Self {
        Stop {
            reason,
            version,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} at {}: {}", self.reason, self.version, self.detail)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum RuleBookError {
    // ---- a submitted version or record is refused (tenant keeps running) ----
    UnknownFormatVersion(u16),
    WrongVersion {
        expected: u64,
        got: u64,
    },
    PrevHashMismatch,
    TenantMismatch,
    KeysHostChanged,
    /// FORMATS §13.5: the keys host is not one this box serves.
    KeysHostNotServed(String),
    InvalidRuleBook(String),
    ThresholdNotMet {
        need: u8,
        got: usize,
    },
    ApprovalMismatch(String),
    NotApprover(Hash32),
    UnknownIdentity(Hash32),
    /// The passkey verifier refused an approval statement.
    Statement(StatementRefusal),
    /// Someone else wrote this number first (`If-None-Match` refused). Reload and retry.
    VersionTaken {
        version: u64,
    },
    // ---- stopped (recorded in the ledger, §19) ----
    TenantStopped {
        tenant: TenantId,
        stop: Stop,
    },
    /// An identity or key chain is stopped (§17.1, §19).
    RecordChainBroken {
        subject: Hash32,
        stop: Stop,
    },
    /// Internal: a stop condition found but not yet recorded. Public entry points turn it into
    /// `TenantStopped` / `RecordChainBroken` after writing the stop record; never returned to callers.
    Detected(Subject, Stop),
    NoRuleBook(TenantId),
    /// §71.14: version 1 names a mode C key but the ledger has no record for the tenant yet (a
    /// genuine v1 sits briefly between its S3 write and its `EnforcingVersion`). Refused and
    /// retried with an alarm ("unledgered mode C version 1"), no KMS call; never a stop.
    UnledgeredModeC(TenantId),
    // ---- identity and key records ----
    RecordExists(Hash32),
    InvalidRecord(String),
    // ---- dependencies unreachable: refuse, do not stop ----
    S3Unavailable(String),
    KmsUnavailable(String),
    LedgerUnavailable(String),
    /// FORMATS §71.158: a record or file is signed by a box version whose PCR0 is absent from this boot's release
    /// report, so it can never be verified (or re-signed) by this boot. Terminal for the boot, never a stop.
    Stranded(String),
    /// The change is in S3 (durable, box-signed) but its ledger head record has not landed yet:
    /// not acknowledged (§21.1); backfilled or delivered later (§21.3). Its replay claim is spent.
    WrittenHeadPending(String),
    Internal(String),
}

impl RuleBookError {
    /// Refusal reason for the order API when an order hits this error.
    pub fn refusal(&self) -> RefusalReason {
        match self {
            RuleBookError::TenantStopped { .. }
            | RuleBookError::RecordChainBroken { .. }
            | RuleBookError::Detected(..) => RefusalReason::TenantStopped,
            RuleBookError::NoRuleBook(_) | RuleBookError::UnledgeredModeC(_) => {
                RefusalReason::RuleBookUnavailable
            }
            RuleBookError::S3Unavailable(_) => RefusalReason::S3Unavailable,
            RuleBookError::KmsUnavailable(_) | RuleBookError::Stranded(_) => {
                RefusalReason::RuleBookUnavailable
            }
            RuleBookError::LedgerUnavailable(_) | RuleBookError::WrittenHeadPending(_) => {
                RefusalReason::LedgerUnavailable
            }
            _ => RefusalReason::Internal,
        }
    }

    /// FORMATS §12: a decided refusal (HTTP 200 + outcome body) or an `ApiError` (400 / 503).
    pub fn to_api(&self) -> Result<StatementRefusal, ApiError> {
        let err = |code, detail: String| {
            Err(ApiError {
                v: FORMAT_VERSION,
                code,
                detail,
                never_sent: false,
            })
        };
        Ok(match self {
            RuleBookError::UnknownFormatVersion(v) => {
                return err(ApiErrorCode::UnsupportedVersion, format!("v = {v}"))
            }
            RuleBookError::InvalidRuleBook(d) | RuleBookError::InvalidRecord(d) => {
                StatementRefusal::Malformed { detail: d.clone() }
            }
            RuleBookError::WrongVersion { .. } | RuleBookError::VersionTaken { .. } => {
                StatementRefusal::RuleBookVersionMismatch
            }
            RuleBookError::PrevHashMismatch => StatementRefusal::RuleBookPrevHashMismatch,
            RuleBookError::TenantMismatch => StatementRefusal::RuleBookTenantMismatch,
            RuleBookError::KeysHostChanged | RuleBookError::KeysHostNotServed(_) => {
                StatementRefusal::KeysHostMismatch
            }
            RuleBookError::ThresholdNotMet { .. } => StatementRefusal::ApprovalThresholdNotMet,
            RuleBookError::ApprovalMismatch(d) => StatementRefusal::Malformed { detail: d.clone() },
            RuleBookError::NotApprover(_) => StatementRefusal::ApproverNotAuthorized,
            RuleBookError::UnknownIdentity(_) => StatementRefusal::UnknownIdentity,
            RuleBookError::Statement(r) => r.clone(),
            RuleBookError::TenantStopped { .. } | RuleBookError::Detected(..) => {
                StatementRefusal::TenantStopped
            }
            RuleBookError::NoRuleBook(_) => StatementRefusal::RuleBookTenantMismatch,
            RuleBookError::RecordExists(_) => StatementRefusal::RegistrationExists,
            RuleBookError::RecordChainBroken { .. } => StatementRefusal::NotAllowedForIdentity,
            RuleBookError::S3Unavailable(d) => return err(ApiErrorCode::S3Unavailable, d.clone()),
            RuleBookError::KmsUnavailable(d) => {
                return err(ApiErrorCode::KmsUnavailable, d.clone())
            }
            RuleBookError::LedgerUnavailable(d)
            | RuleBookError::WrittenHeadPending(d)
            | RuleBookError::Stranded(d) => return err(ApiErrorCode::LedgerUnavailable, d.clone()),
            RuleBookError::UnledgeredModeC(_) => {
                return err(ApiErrorCode::LedgerUnavailable, self.to_string())
            }
            RuleBookError::Internal(_) => StatementRefusal::Internal,
        })
    }

    /// Dependency failures: refuse now, never stop anything.
    pub fn is_unavailable(&self) -> bool {
        matches!(
            self,
            RuleBookError::S3Unavailable(_)
                | RuleBookError::KmsUnavailable(_)
                | RuleBookError::LedgerUnavailable(_)
                | RuleBookError::WrittenHeadPending(_)
                | RuleBookError::UnledgeredModeC(_)
                | RuleBookError::Stranded(_)
        )
    }
}

impl fmt::Display for RuleBookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuleBookError::UnknownFormatVersion(v) => write!(f, "unknown format version {v}"),
            RuleBookError::WrongVersion { expected, got } => {
                write!(f, "version must be {expected}, got {got}")
            }
            RuleBookError::PrevHashMismatch => write!(
                f,
                "prev_hash does not equal the hash of the current version"
            ),
            RuleBookError::TenantMismatch => write!(f, "tenant id does not match"),
            RuleBookError::KeysHostChanged => {
                write!(f, "keys_host differs from the current version")
            }
            RuleBookError::KeysHostNotServed(h) => {
                write!(f, "keys host {h} is not served by this box")
            }
            RuleBookError::InvalidRuleBook(d) => write!(f, "invalid rule book: {d}"),
            RuleBookError::ThresholdNotMet { need, got } => {
                write!(f, "{got} valid distinct approvals, {need} required")
            }
            RuleBookError::ApprovalMismatch(d) => {
                write!(f, "approval does not match this version: {d}")
            }
            RuleBookError::NotApprover(id) => {
                write!(f, "identity {} is not an approver", id.short())
            }
            RuleBookError::UnknownIdentity(id) => {
                write!(f, "identity {} has no record", id.short())
            }
            RuleBookError::Statement(r) => write!(f, "statement refused: {r:?}"),
            RuleBookError::VersionTaken { version } => {
                write!(f, "number {version} was already written")
            }
            RuleBookError::TenantStopped { tenant, stop } => {
                write!(f, "tenant {} stopped: {stop}", tenant.short())
            }
            RuleBookError::RecordChainBroken { subject, stop } => {
                write!(f, "chain of {} stopped: {stop}", subject.short())
            }
            RuleBookError::Detected(s, stop) => write!(f, "{s:?} would stop: {stop}"),
            RuleBookError::NoRuleBook(t) => write!(f, "tenant {} has no rule book", t.short()),
            RuleBookError::UnledgeredModeC(t) => write!(
                f,
                "unledgered mode C version 1 for tenant {} (retry; alarm)",
                t.short()
            ),
            RuleBookError::RecordExists(id) => write!(f, "{} already exists", id.short()),
            RuleBookError::InvalidRecord(d) => write!(f, "invalid record: {d}"),
            RuleBookError::S3Unavailable(d) => write!(f, "S3 unavailable: {d}"),
            RuleBookError::KmsUnavailable(d) => write!(f, "KMS unavailable: {d}"),
            RuleBookError::Stranded(d) => write!(f, "stranded: {d}"),
            RuleBookError::LedgerUnavailable(d) => write!(f, "ledger unavailable: {d}"),
            RuleBookError::WrittenHeadPending(d) => write!(f, "written; ledger head pending: {d}"),
            RuleBookError::Internal(d) => write!(f, "internal: {d}"),
        }
    }
}
impl std::error::Error for RuleBookError {}

/// FORMATS §71.158: the marker box-main's pin check puts in a dependency error when the signer's PCR0 is absent from
/// this boot's release report (no box running this report can verify it).
pub const STRANDED_SIGNER: &str = "stranded signer: pcr0 not in the release report: ";

/// A ledger, pin or file-verification error as a [`RuleBookError`]: stranded when it carries [`STRANDED_SIGNER`],
/// otherwise a transient `LedgerUnavailable`.
pub fn dependency_error(e: String) -> RuleBookError {
    if e.contains(STRANDED_SIGNER) {
        RuleBookError::Stranded(e)
    } else {
        RuleBookError::LedgerUnavailable(e)
    }
}

/// The signer PCR0 a stranded error names (the text after [`STRANDED_SIGNER`]); empty if it names none.
pub fn stranded_signer(e: &str) -> &str {
    e.split_once(STRANDED_SIGNER)
        .map(|(_, rest)| rest.split_whitespace().next().unwrap_or(""))
        .unwrap_or("")
}
