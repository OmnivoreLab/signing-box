//! What can go wrong in an adapter, in the terms the box answers with.

use crate::ports::KmsError;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum AdapterError {
    /// The request cannot be expressed on this exchange as it stands: unknown category, a quantity off
    /// the lot step or below the minimum, a price that would need rounding, a bad request id. Refused as
    /// `Malformed`; nothing was sent.
    #[error("malformed: {0}")]
    Malformed(String),
    /// The exchange could not be reached, or did not answer (FORMATS §55.2 `ExchangeUnavailable`).
    #[error("exchange unavailable: {0}")]
    ExchangeUnavailable(String),
    /// No trusted time yet (FORMATS §47): no request is built until the box has seen an AWS response.
    #[error("no trusted time yet")]
    NoTrustedTime,
    /// A KMS call failed. Its receipt, if it reached AWS, is already in the caller's receipt list.
    #[error("kms: {0}")]
    Kms(KmsError),
    /// The exchange answered with an error (e.g. the key is unknown or not allowed).
    #[error("exchange error {code}: {message}")]
    Exchange { code: String, message: String },
    /// The exchange answered in a shape the adapter does not understand. Treated as unavailable by
    /// callers that must not guess (never as success).
    #[error("unexpected exchange answer: {0}")]
    Protocol(String),
}

impl From<KmsError> for AdapterError {
    fn from(e: KmsError) -> Self {
        AdapterError::Kms(e)
    }
}

pub fn malformed(msg: impl Into<String>) -> AdapterError {
    AdapterError::Malformed(msg.into())
}

pub fn protocol(msg: impl Into<String>) -> AdapterError {
    AdapterError::Protocol(msg.into())
}
