//! box-rulebook: the box's rule books and identity records.
//!
//! - Accepts a new rule-book version only per FORMATS.md section 6 (version + 1, previous hash,
//!   tenant id, unchanged keys host, threshold of distinct passkey approvals by the current approvers).
//! - Writes versions to S3 with `If-None-Match: *`, encrypted with the tenant's KMS key.
//! - Reads and checks the S3 chains (FORMATS.md section 3): a gap, two copies of one number,
//!   an unreadable object or a bad signature stops that tenant.
//! - Publishes "tenant T: enforcing version N" as a box record.
//! - Reads and appends identity records (passkey = identity), chain-checked.
//!
//! All I/O goes through the traits in [`ports`] so the box wires in the real S3, KMS, passkey
//! verifier (keys-passkeys) and ledger writer (box-records). Every SPEC rule covered here is named
//! in the tests.

pub mod accept;
pub mod chain;
pub mod env;
pub mod envelope;
pub mod error;
pub mod paths;
pub mod ports;
pub mod records;
pub mod retention;
pub mod scan;
pub mod service;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

#[cfg(test)]
mod tests;

pub use env::{Env, Subject};
pub use error::{dependency_error, RuleBookError, Stop, STRANDED_SIGNER};
pub use service::{Accepted, CarryOver, RuleBooks};
