//! Where records go: the Proof Ledger. The transport (mutual TLS 1.3 to pb-ledger's ingest endpoint)
//! plugs in behind [`LedgerWriter`]; this crate only defines the gate.

use pb_formats::record::BoxRecord;
use pb_formats::time::TrustedNow;
use pb_formats::Hash32;
use std::future::Future;

/// Why a ledger write failed. Every variant means the action does not take effect
/// (SPEC "Proof Ledger": "a failed write fails the action"). Only [`LedgerError::Unreachable`] is
/// transient; the others are final answers about this record and are never retried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LedgerError {
    /// No answer, or "unavailable" (connect, TLS, timeout, 503). Retried.
    Unreachable,
    /// The stream the record belongs to was crypto-shredded (409). The record can never land.
    StreamClosed,
    /// The ledger refused this record (400, 422, other status). Something is wrong with the box or
    /// the ledger; the box stops taking new actions.
    Refused { status: u16 },
    /// HTTP 200, but the receipt is unreadable or names another record. Treated like `Refused`.
    BadReceipt,
}

impl LedgerError {
    pub fn is_transient(&self) -> bool {
        matches!(self, LedgerError::Unreachable)
    }
}

impl std::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LedgerError::Unreachable => f.write_str("ledger unreachable"),
            LedgerError::StreamClosed => f.write_str("ledger stream closed"),
            LedgerError::Refused { status } => {
                write!(f, "ledger refused the record (HTTP {status})")
            }
            LedgerError::BadReceipt => f.write_str("ledger receipt does not match the record"),
        }
    }
}
impl std::error::Error for LedgerError {}

/// Writes one signed record to the Proof Ledger.
///
/// Contract for implementers: return `Ok(())` **only** after the ledger has confirmed a durable
/// write of exactly this record (same canonical hash). Anything else, including a timeout or an
/// ambiguous answer, is an error.
pub trait LedgerWriter: Send + Sync {
    fn write(
        &self,
        record: &BoxRecord,
        record_hash: &Hash32,
    ) -> impl Future<Output = Result<(), LedgerError>> + Send;
}

impl<T: LedgerWriter> LedgerWriter for std::sync::Arc<T> {
    fn write(
        &self,
        record: &BoxRecord,
        record_hash: &Hash32,
    ) -> impl Future<Output = Result<(), LedgerError>> + Send {
        (**self).write(record, record_hash)
    }
}

/// The box's clock. It yields [`TrustedNow`] (FORMATS 47, 65.2, 67.15), which only box-main's
/// trusted-clock module can construct: the running maximum of authenticated AWS response times.
/// There is no host-clock default (FORMATS 67.13), so a record's `at` never comes from the
/// enclave's own unauthenticated clock.
pub trait Clock: Send + Sync {
    fn now(&self) -> TrustedNow;
}

/// A trusted time as a record time (`UnixMillis`). Times beyond `i64::MAX` ms cannot occur; they
/// saturate (and are refused as records later, being beyond 2^53 - 1).
pub(crate) fn millis(t: TrustedNow) -> pb_formats::UnixMillis {
    i64::try_from(t.ms()).unwrap_or(i64::MAX)
}
