//! Passkeys inside the box (SPEC "Passkeys and identity"; FORMATS.md sections 4-5).
//!
//! In the box a passkey **is** the identity. This crate is the one library that checks passkey
//! signatures. It verifies WebAuthn registrations (`webauthn.create`) and signed statements
//! (`webauthn.get`) for the exact keys host. It also builds and validates `IdentityRecord`s:
//! first registration, add or remove a passkey, recovery by code. And it produces the static
//! `/.well-known/webauthn` document that lists the docs site as a related origin.
//!
//! The crate is pure. It does no S3, ledger or network I/O. Callers pass in the newest identity
//! record, a clock value and a [`statement::NonceLedger`] backed by the box's own
//! `StatementAccepted` records. Storage of identity records belongs to box-rulebook's chained
//! S3 store.
//!
//! Entry points:
//! - at submission: [`verify_registration`], [`verify_statement`], [`submit_passkey_statement`],
//!   [`verify_recovery`]. Each identity change returns a [`Transition`]: write its
//!   `IdentityRecordFile` to S3 first, then its `StatementAccepted` (with `head`) to the ledger (FORMATS 21);
//! - re-checking stored data (FORMATS 17, 19.3): [`IdentityChain`] re-derives every stored identity
//!   version from its proof; [`verify_registration_stored`] is the "stored" registration mode;
//!   [`verify_statement_signature`] re-checks a stored statement (e.g. a rule-book approval)
//!   against the identity record in force at the object's S3 time.
//!
//! Every refusal is a [`Refusal`] value. [`Refusal::rule`] names the FORMATS.md step that refused.

pub mod authdata;
mod cbor;
pub mod challenge;
pub mod clientdata;
pub mod config;
pub mod cose;
pub mod error;
pub mod identity;
pub mod link;
pub mod read;
pub mod registration;
pub mod statement;

pub use challenge::{ChallengeSource, ChallengeStore, ConsumedBy, PbChallengeStatus};
pub use config::{ConfigError, KeysHost, PasskeyConfig, RelatedOrigin};
pub use error::Refusal;
pub use identity::{
    normalize_recovery_code, recovery_code_hash, submit_passkey_statement, verify_recovery,
    BoxSignatureCheck, ChainError, IdentityChain, Transition, CHAIN_IDENTITY,
};
pub use link::verify_link;
/// Trusted time (FORMATS 47, 65.2, 67.15): every function here that judges time takes it, never a
/// plain integer. Only box-main's trusted clock makes one.
pub use pb_formats::time::TrustedNow;
pub use read::{verify_read_my_events, VerifiedRead};
pub use registration::{
    first_identity_record, possession_challenge, verify_registration, verify_registration_stored,
    RegistrationFacts, VerifiedRegistration,
};
pub use statement::{
    verify_related_origin_assertion, verify_statement, verify_statement_preflight,
    verify_statement_signature, BodyPolicy, NonceLedger, ReplayCheckUnavailable,
    StatementSignature, VerifiedStatement,
};

/// Largest accepted `clientDataJSON`, in bytes.
pub const MAX_CLIENT_DATA_JSON: usize = 4096;
/// Largest accepted authenticator data, in bytes.
pub const MAX_AUTHENTICATOR_DATA: usize = 4096;
/// Largest accepted attestation object, in bytes.
pub const MAX_ATTESTATION_OBJECT: usize = 8192;
/// Largest accepted signature, in bytes (an RSA-4096 signature is 512 bytes).
pub const MAX_SIGNATURE: usize = 512;
/// WebAuthn's limit on credential id length, in bytes.
pub const MAX_CREDENTIAL_ID: usize = 1023;
/// Most credentials one identity may hold. This bounds the record size.
pub const MAX_CREDENTIALS: usize = 20;
/// FORMATS 5.6: a statement's `issued_at` must be within this many milliseconds of box time.
pub const STATEMENT_SKEW_MS: i64 = 5 * 60 * 1000;
/// Statement nonces are 16 random bytes.
pub const STATEMENT_NONCE_LEN: usize = 16;

/// Trusted time as Unix milliseconds, for comparisons with the records' own times.
pub(crate) fn millis(now: TrustedNow) -> pb_formats::UnixMillis {
    i64::try_from(now.ms()).unwrap_or(i64::MAX)
}

/// Decodes base64url (strict: no padding, no stray bits) and refuses empty values or values
/// longer than `max_bytes`. The length is checked before decoding so nothing large is allocated.
pub(crate) fn decode_limited(
    b: &pb_formats::B64u,
    max_bytes: usize,
    what: &'static str,
) -> Result<Vec<u8>, Refusal> {
    if b.0.is_empty() || b.0.len() > max_bytes.div_ceil(3) * 4 {
        return Err(Refusal::Malformed(what));
    }
    let bytes = b.decode().map_err(|_| Refusal::Malformed(what))?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(Refusal::Malformed(what));
    }
    Ok(bytes)
}
