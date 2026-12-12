//! The attestation root the sidecar trusts (FORMATS §10, §13.8, §71.197).
//!
//! The sidecar follows one release log, whose trust root is baked in at build time (`CAPHUB_PBBC_TRUST_ROOT`, like
//! the door's; ci/pb-box-client/build.sh <prod|dev|capdev>). Which attestation root it trusts is decided by the BUILD,
//! never by anything a deployment sets (§71.197); a staging/prod build holds no `dev-log` code path and no capdev constant:
//! - default build (LOG=`prod|dev`, staging and prod): the compiled AWS Nitro Enclaves root ONLY.
//!   `PBBC_ATTESTATION_ROOT_PEM` being set at all, even to the AWS root, is a boot error;
//! - `dev-log` feature (LOG=capdev only; the build refuses it for `prod`/`dev` and requires it for capdev):
//!   `PBBC_ATTESTATION_ROOT_PEM` is required (one PEM certificate) and pinned.

use box_attest_seal::verify::TrustAnchor;
use pb_formats::Hash32;

/// A root PEM file is at most this large (one certificate is ~1 KiB).
pub const MAX_ROOT_PEM_BYTES: usize = 64 * 1024;

/// The environment variable naming the attestation root PEM file (`dev-log` builds only).
pub const ENV_ROOT_PEM: &str = "PBBC_ATTESTATION_ROOT_PEM";

/// FORMATS §71.197, `dev-log` builds only: printed at startup. scripts/check-binary-no-standin.sh refuses its text
/// (`dev-log build (FORMATS 71.197)`, as in box-main's marker) in a binary unless ALLOW_DEV_LOG=1 (capdev builds), so
/// a `dev-log` build is visible in the artefact. No default-build string holds it.
#[cfg(feature = "dev-log")]
pub const DEV_LOG_BUILD_MARKER: &str =
    "pb-box-client: dev-log build (FORMATS 71.197): PBBC_ATTESTATION_ROOT_PEM is required and pinned";

/// The release-log trust root baked into this build (`option_env!("CAPHUB_PBBC_TRUST_ROOT")` in main.rs): required,
/// exactly 64 lowercase hex. A binary built without one never starts (main.rs calls this before anything else); unit
/// tests pass the root they want instead of baking one.
pub fn baked_trust_root(baked: Option<&str>) -> Result<Hash32, String> {
    const MISSING: &str = "this pb-box-client was built without CAPHUB_PBBC_TRUST_ROOT \
                           (ci/pb-box-client/build.sh); refusing to start (FORMATS §71.197)";
    const MALFORMED: &str =
        "the baked CAPHUB_PBBC_TRUST_ROOT is not 64 lowercase hex; refusing to start";
    let h = Hash32(baked.ok_or(MISSING)?.to_string());
    if !h.is_valid() {
        return Err(MALFORMED.into());
    }
    Ok(h)
}

/// FORMATS §71.197, default (staging/prod) build: the compiled AWS Nitro root only. `env_set` says whether
/// `PBBC_ATTESTATION_ROOT_PEM` is set: if so, refuse to start. `read_pem` is never called.
#[cfg(not(feature = "dev-log"))]
pub fn select(
    env_set: bool,
    _read_pem: impl FnOnce() -> Result<String, String>,
) -> Result<AttestationRoot, String> {
    if env_set {
        return Err(format!(
            "{ENV_ROOT_PEM} is set, but this is a staging/prod sidecar build: it trusts the compiled AWS Nitro root \
             only and takes no attestation root from the environment (FORMATS §71.197)"
        ));
    }
    Ok(AttestationRoot::aws())
}

/// FORMATS §71.197, `dev-log` (capdev) build: `PBBC_ATTESTATION_ROOT_PEM` is required; `read_pem` reads it.
#[cfg(feature = "dev-log")]
pub fn select(
    env_set: bool,
    read_pem: impl FnOnce() -> Result<String, String>,
) -> Result<AttestationRoot, String> {
    if !env_set {
        return Err(format!(
            "{ENV_ROOT_PEM} is required in a dev-log (capdev) build: one PEM certificate (FORMATS §71.197)"
        ));
    }
    let pem = read_pem()?;
    AttestationRoot::from_pem(&pem).map_err(|e| format!("{ENV_ROOT_PEM}: {e}"))
}

/// The pinned root: the verifier's anchor, and SHA-256 (lowercase hex) of the root certificate's DER, which a box
/// reports as `attestation_root_sha256`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationRoot {
    pub anchor: TrustAnchor,
    pub sha256: Hash32,
}

impl AttestationRoot {
    /// Pin the root in `pem`: exactly one certificate (box-attest-seal's `TrustAnchor::from_pem` rules). Generic
    /// pinning, used by `dev-log` builds ([`select`]) and tests.
    pub fn from_pem(pem: &str) -> Result<Self, String> {
        let anchor = TrustAnchor::from_pem(pem).map_err(|e| format!("attestation root: {e}"))?;
        let sha256 = anchor.root_sha256();
        Ok(AttestationRoot { anchor, sha256 })
    }

    /// The compiled AWS Nitro Enclaves root (box-attest-seal's `TrustAnchor::aws_nitro`).
    pub fn aws() -> Self {
        let anchor = TrustAnchor::aws_nitro();
        let sha256 = anchor.root_sha256();
        AttestationRoot { anchor, sha256 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use box_attest_seal::verify::AWS_NITRO_ROOT_G1_SHA256;

    fn root_pem() -> String {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.self_signed(&key).unwrap().pem()
    }

    /// The committed staging (`dev` log) root.
    const STAGING_ROOT: &str = "f1402fc97f2adecbdf446f69bb8ccf0ec60003acd2c45a2d70732ae51b0f59b9";

    #[cfg(not(feature = "dev-log"))]
    fn never_read() -> Result<String, String> {
        panic!("the root file must not be read in a staging/prod build")
    }

    // The AWS Nitro root, whose fingerprint is the one AWS documents.
    #[test]
    fn default_is_the_aws_nitro_root() {
        let r = AttestationRoot::aws();
        assert_eq!(r.sha256.0, AWS_NITRO_ROOT_G1_SHA256);
        assert_eq!(r.anchor, TrustAnchor::aws_nitro());
    }

    // A configured root is pinned as given; its hash is SHA-256 of its DER.
    #[test]
    fn configured_root_is_pinned() {
        let pem = root_pem();
        let r = AttestationRoot::from_pem(&pem).unwrap();
        use rustls::pki_types::{pem::PemObject, CertificateDer};
        use sha2::{Digest, Sha256};
        let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        assert_eq!(r.sha256.0, hex::encode(Sha256::digest(der.as_ref())));
        assert_ne!(r.sha256, AttestationRoot::aws().sha256);
    }

    // Not one certificate: refused, never "trust nothing" or "trust the first".
    #[test]
    fn bad_root_files_are_refused() {
        assert!(AttestationRoot::from_pem("").is_err());
        assert!(AttestationRoot::from_pem("not a pem").is_err());
        let two = format!("{}{}", root_pem(), root_pem());
        assert!(AttestationRoot::from_pem(&two).is_err());
    }

    // A release binary without a well-formed baked root never starts.
    #[test]
    fn formats_71_197_baked_trust_root_is_required() {
        assert!(baked_trust_root(None).is_err());
        assert!(baked_trust_root(Some("")).is_err());
        assert!(baked_trust_root(Some(&STAGING_ROOT.to_uppercase())).is_err());
        assert!(baked_trust_root(Some(&format!("{STAGING_ROOT}\n"))).is_err());
        assert_eq!(
            baked_trust_root(Some(STAGING_ROOT)).unwrap().0,
            STAGING_ROOT
        );
    }

    // Staging/prod build + PBBC_ATTESTATION_ROOT_PEM set (whatever it holds, even the AWS root): refuse to start,
    // naming §71.197, without reading the file.
    #[cfg(not(feature = "dev-log"))]
    #[test]
    fn formats_71_197_release_build_with_env_root_refuses_to_start() {
        let e = select(true, never_read).unwrap_err();
        assert!(e.contains("71.197") && e.contains(ENV_ROOT_PEM), "{e}");
    }

    // Staging/prod build without env root: the compiled AWS Nitro root only.
    #[cfg(not(feature = "dev-log"))]
    #[test]
    fn formats_71_197_release_build_uses_aws_nitro_only() {
        assert_eq!(select(false, never_read).unwrap(), AttestationRoot::aws());
    }

    // `dev-log` (capdev) build + env root: pinned as given; a bad file is refused.
    #[cfg(feature = "dev-log")]
    #[test]
    fn formats_71_197_dev_log_build_with_env_root_is_pinned() {
        let pem = root_pem();
        let got = select(true, || Ok(pem.clone())).unwrap();
        assert_eq!(got, AttestationRoot::from_pem(&pem).unwrap());
        assert_ne!(got, AttestationRoot::aws());
        assert!(select(true, || Ok("not a pem".into())).is_err());
    }

    // `dev-log` (capdev) build without env root: refuse to start.
    #[cfg(feature = "dev-log")]
    #[test]
    fn formats_71_197_dev_log_build_without_env_root_refuses_to_start() {
        let e = select(false, || panic!("not set, not read")).unwrap_err();
        assert!(e.contains(ENV_ROOT_PEM) && e.contains("71.197"), "{e}");
    }

    // `dev-log` build: its startup marker holds the text the binary scan refuses in a `prod`/`dev` binary.
    #[cfg(feature = "dev-log")]
    #[test]
    fn formats_71_197_dev_log_build_marker_is_scanned() {
        let scan = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../scripts/check-binary-no-standin.sh"
        ))
        .unwrap();
        const TEXT: &str = "dev-log build (FORMATS 71.197)";
        assert!(DEV_LOG_BUILD_MARKER.contains(TEXT));
        assert!(
            scan.contains(&format!("\"{TEXT}\"")),
            "the scan refuses {TEXT:?}"
        );
    }
}
