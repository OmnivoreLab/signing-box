//! The box → Proof Ledger ingest protocol, as agreed with the Proof Ledger (7 Dec 2026):
//!
//! * `POST /v1/box-records`, mutual TLS 1.3 (X25519MLKEM768 only), body = one pb-formats `BoxRecord`
//!   as canonical JSON, at most 32 KiB.
//! * `200` = durably committed (in every stream the record names). Receipt
//!   `{"v":1,"record_hash":…,"receipts":[…],"duplicate"?:true}`; only `record_hash` is checked: it is
//!   `BoxRecord::hash()` of the signed record and must equal ours.
//! * 400 malformed / too large, 409 stream closed (crypto-shredded), 422 bad signature or key not
//!   pinned: not retried. 503 (incl. a half-written two-stream record): retried.
//! * Re-sending the same record returns the same receipt (idempotent on `record_hash`), so retries
//!   are safe.
//! * Anything other than a matching 200 → the write failed → the action is refused
//!   (`LedgerUnavailable`).
//!
//! The TLS connection itself (box-transport's outbound connector through the door's vsock-proxy)
//! sits behind [`LedgerTransport`]; this module owns only the protocol rules.

use crate::ledger::{LedgerError, LedgerWriter};
use pb_formats::canonical::{canonical_bytes, from_slice_checked};
use pb_formats::record::BoxRecord;
use pb_formats::{Hash32, FORMAT_VERSION};
use std::future::Future;

pub const INGEST_PATH: &str = "/v1/box-records";
/// The ledger caps one record at 32 KiB (it wraps it in a 64 KiB envelope).
pub const MAX_RECORD_BYTES: usize = 32 * 1024;
/// Receipts are small; anything bigger is not a receipt.
pub const MAX_RECEIPT_BYTES: usize = 16 * 1024;

/// One HTTP exchange with the ledger over the box's mutual-TLS connection.
pub trait LedgerTransport: Send + Sync {
    /// POST `body` (`application/json`) to `path`; return the status code and response body.
    /// `Err` = no complete HTTP response (connect, TLS, timeout, reset). Implementations must
    /// apply their own timeout.
    fn post(
        &self,
        path: &str,
        body: &[u8],
    ) -> impl Future<Output = Result<(u16, Vec<u8>), String>> + Send;
}

#[derive(serde::Deserialize)]
struct Receipt {
    v: u16,
    record_hash: Hash32,
}

/// [`LedgerWriter`] over the ledger's HTTP ingest endpoint.
pub struct HttpLedgerWriter<T> {
    transport: T,
    attempts: u32,
}

impl<T: LedgerTransport> HttpLedgerWriter<T> {
    /// `attempts` ≥ 1: how many times to send when the transport fails or the ledger answers 503.
    /// Safe because ingest is idempotent on `record_hash`.
    pub fn new(transport: T, attempts: u32) -> Self {
        HttpLedgerWriter {
            transport,
            attempts: attempts.max(1),
        }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }
}

fn check_receipt(body: &[u8], expected: &Hash32) -> Result<(), LedgerError> {
    if body.len() > MAX_RECEIPT_BYTES {
        return Err(LedgerError::BadReceipt);
    }
    // Contract JSON from outside: refused at parse time if it holds a duplicate key, a float or an
    // integer beyond 2^53 - 1 (FORMATS 1).
    let r: Receipt = from_slice_checked(body).map_err(|_| LedgerError::BadReceipt)?;
    if r.v != FORMAT_VERSION || &r.record_hash != expected {
        return Err(LedgerError::BadReceipt);
    }
    Ok(())
}

impl<T: LedgerTransport> LedgerWriter for HttpLedgerWriter<T> {
    async fn write(&self, record: &BoxRecord, record_hash: &Hash32) -> Result<(), LedgerError> {
        // The ledger's answer text and transport error text are never echoed into errors or logs:
        // only the status code travels (it is not ours to trust or to print).
        let body = canonical_bytes(record).map_err(|_| LedgerError::Refused { status: 0 })?;
        if body.len() > MAX_RECORD_BYTES {
            return Err(LedgerError::Refused { status: 413 });
        }
        for _ in 0..self.attempts {
            match self.transport.post(INGEST_PATH, &body).await {
                Ok((200, resp)) => return check_receipt(&resp, record_hash),
                // Unavailable (incl. a half-written two-stream record): transient, retry.
                Ok((503, _)) | Err(_) => continue,
                Ok((409, _)) => return Err(LedgerError::StreamClosed),
                // 400 / 422 / anything else: a final refusal of this record.
                Ok((status, _)) => return Err(LedgerError::Refused { status }),
            }
        }
        Err(LedgerError::Unreachable)
    }
}
