//! The box's proof, sealing and login.
//!
//! - [`attest`]: attestation responses (`GET /.well-known/attestation`, FORMATS §10) and PCR checks.
//! - [`verify`]: attestation document verification against a root pinned by configuration
//!   ([`verify::TrustAnchor::from_pem`]).
//! - `nitro` (feature `nitro`, always on in box-main): the Nitro Secure Module device attester (`/dev/nsm`), the box's
//!   only attester.

pub mod attest;
pub mod boxkeys;
pub mod cms;
pub mod login;
#[cfg(feature = "nitro")]
pub mod nitro;
pub mod seal;
pub mod verify;

pub use attest::{AttestError, Attester, PcrSet};

/// True when this build has the Nitro Secure Module attester (`nitro`).
pub const NITRO_BUILD: bool = cfg!(feature = "nitro");
