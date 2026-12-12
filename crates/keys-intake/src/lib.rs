//! Connecting exchange keys (SPEC "Exchange keys"; FORMATS 15.3, 17.1, 21, 29, 39.4, 41).
//!
//! Every client exchange key lives in AWS KMS. The box only ever receives signatures. This crate
//! turns an accepted passkey statement into the KMS work and the next key record:
//! - `ConnectKey`, bring your own: KMS `CreateKey` (asymmetric) + `GetPublicKey`. The public half
//!   goes back to the user to register at the exchange.
//! - `ConnectKey`, pasted exchange-made secret: KMS `CreateKey` (origin EXTERNAL; HMAC, or a pasted
//!   P-256/RSA private key) +
//!   `GetParametersForImport` + wrap (RSA-OAEP-SHA256, or RSA-AES key wrap for PKCS#8) +
//!   `ImportKeyMaterial`. The secret is wiped on every exit path. An exchange passphrase is sealed into the key record (FORMATS 42.1).
//! - `ReplaceKey` (new exchange key id for the same KMS key), `RemoveKey`, `AttachToTenant`,
//!   `DetachFromTenant`.
//! - The exchange-side key check (trade only, withdrawals off, locked to the door's IP), recorded
//!   as a box `KeyCheck` and applied as the next version (FORMATS 39.4).
//!
//! The crate stays lean. It holds no business logic, does no I/O of its own and never decides on
//! orders. Everything outside it is a port ([`ports`]) that box-main wires: KMS, the ledger record
//! of every KMS call, the passkey-statement pre-flight (keys-passkeys), the exchange adapters
//! (box-ex-*) and passphrase storage. Key-chain storage and the authoritative transition check
//! belong to box-rulebook (`Env::create_key` / `Env::append_key`). The files built here are
//! exactly what its `check_key_transition` accepts.
//!
//! Order of work for a `ConnectKey` (FORMATS 52): input checks; the statement pre-flight; the
//! secret's form and type; the [`ports::IntakeGuard`] (one KMS key per statement, one unverified
//! bring-your-own key per identity); for a pasted secret, the exchange check with the in-enclave
//! plaintext; the `IntakeStarted` claim, confirmed by the ledger; then KMS, every call recorded under it. The next `KeyRecordFile` and its
//! `StatementAccepted` go to box-rulebook, which takes the replay claim, signs the file (29) and
//! writes S3 first, then the ledger head (21). Keys that will never be used are retired with
//! `ScheduleKeyDeletion` (52.4).

pub mod error;
pub mod intake;
pub mod ports;
pub mod records;
pub mod seal;
pub mod wrap;

pub use error::IntakeError;
pub use intake::{
    discard_pasted, Applied, Connected, Intake, IntakeConfig, Prepared, CANARY_ACCEPTED,
    IMPORT_SETTLE_WAITS_MS,
};
pub use records::{checked_record, connect_record, next_record, CHAIN_KEY, KIND_KEY_CHECK};

/// Largest pasted secret accepted, in bytes: room for an RSA-4096 private key as base64 or PEM.
/// HMAC material is further limited by the wrapping (see [`wrap::MAX_OAEP_MATERIAL`]).
pub const MAX_PASTED_LEN: usize = 8 * 1024;
/// Largest exchange passphrase accepted, in bytes.
pub const MAX_PASSPHRASE_LEN: usize = 512;
