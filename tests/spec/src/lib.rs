//! PB spec test suite (see RULES.md and README.md).
//!
//! - `catalog`: parses RULES.md and the `// covers:` lines of the tests (shared by the meta tests and
//!   the `spec-report` binary that writes COVERAGE.md).
//! - `fixtures`: deterministic test material built only from pb-formats types: a software passkey
//!   (ES256 / EdDSA) producing WebAuthn registrations and assertions, ML-DSA-65 release-log key sets,
//!   rule-book chains, recovery codes.
//! - `sut`: ports to the system under test. A port returns the real component when it is wired;
//!   otherwise it panics with `PENDING(<blocker>)`, so the test is red with a clear reason.
//!
//! Shared types come from pb-formats only; nothing here redefines a contract type.

pub mod catalog;
pub mod fixtures;
pub mod stack;
pub mod sut;
