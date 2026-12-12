//! The box's AWS settings check (SPEC "Checks the box runs" 2: before signing anything, AWS's key
//! rules, grants, IAM roles and login-trust settings must match; any failed read stops it).
//!
//! Lean by design (box gate): reads and comparisons only, never remediation.
//!
//! - [`policy`]: normalizing AWS policy documents and rendering the image's templates.

pub mod bucket;
pub mod check;
pub mod policy;
pub mod readout;
pub mod templates;

//
//
