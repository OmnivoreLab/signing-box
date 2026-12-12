//! The box's proof, sealing and login.
//!
//! - [`attest`]: attestation responses (`GET /.well-known/attestation`, FORMATS §10) and PCR checks.
//! - The `local-standin` feature provides a software stand-in of the Nitro
//!   Secure Module. It must never reach the enclave build: combining it with `nitro` fails to compile.

#[cfg(all(feature = "local-standin", feature = "nitro"))]
compile_error!(
    "box-attest-seal: feature `local-standin` must never be combined with `nitro` (the enclave/EIF build). \
     SPEC Testing: the stand-in exists only behind a flag release builds never have."
);

pub mod attest;
pub mod boxkeys;
pub mod cms;
//
//
pub mod login;
#[cfg(feature = "nitro")]
pub mod nitro;
pub mod seal;
#[cfg(feature = "local-standin")]
pub mod standin;
pub mod verify;

pub use attest::{AttestError, Attester, PcrSet};

/// True when this build carries the local stand-in. Exposed so the box can log it at start
/// and so tests can assert release-shaped builds never report it.
pub const LOCAL_STANDIN_BUILD: bool = cfg!(feature = "local-standin");

/// True when this build has the Nitro Secure Module attester (`nitro`). Exposed so box-main can assert at compile
/// time that its own `nitro` image switch is on whenever this is, so an EIF built with only
/// `box-attest-seal/nitro` can't silently take box-main's test trust root (FORMATS §71.39).
pub const NITRO_BUILD: bool = cfg!(feature = "nitro");
