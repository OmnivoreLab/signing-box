//! Intake refusals and unavailability, in the contract's terms.

use pb_formats::api::{ApiErrorCode, StatementRefusal};
use std::fmt;

#[derive(Clone, Debug, PartialEq)]
pub enum IntakeError {
    /// A decided refusal (HTTP 200, `outcome: refused`).
    Refused(StatementRefusal),
    /// A dependency could not answer (HTTP 503): KMS, the ledger, S3.
    Unavailable(ApiErrorCode, String),
}

impl IntakeError {
    pub fn not_allowed() -> Self {
        IntakeError::Refused(StatementRefusal::NotAllowedForIdentity)
    }
    pub fn malformed(detail: impl Into<String>) -> Self {
        IntakeError::Refused(StatementRefusal::Malformed {
            detail: detail.into(),
        })
    }
    pub fn key_check(detail: impl Into<String>) -> Self {
        IntakeError::Refused(StatementRefusal::KeyCheckFailed {
            detail: detail.into(),
        })
    }
    pub fn kms(detail: impl Into<String>) -> Self {
        IntakeError::Unavailable(ApiErrorCode::KmsUnavailable, detail.into())
    }
    pub fn ledger(detail: impl Into<String>) -> Self {
        IntakeError::Unavailable(ApiErrorCode::LedgerUnavailable, detail.into())
    }
    pub fn s3(detail: impl Into<String>) -> Self {
        IntakeError::Unavailable(ApiErrorCode::S3Unavailable, detail.into())
    }

    /// Contract form: `Ok` = a decided refusal; `Err` = an API error code (503).
    pub fn to_api(&self) -> Result<StatementRefusal, ApiErrorCode> {
        match self {
            IntakeError::Refused(r) => Ok(r.clone()),
            IntakeError::Unavailable(code, _) => Err(*code),
        }
    }
}

impl fmt::Display for IntakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IntakeError::Refused(r) => write!(f, "refused: {r:?}"),
            IntakeError::Unavailable(code, d) => write!(f, "unavailable ({code:?}): {d}"),
        }
    }
}

impl std::error::Error for IntakeError {}
