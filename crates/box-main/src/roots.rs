//! Public root CAs the box trusts (FORMATS §71.29, §71.192, §71.197).
//!
//! §71.197: no `dev-log` config can change what staging or prod trust. Their trust anchors come only from code (compiled
//! in, so measured in PCR0) and never from config data a `dev-log` build's config could rewrite:
//!
//! - AWS endpoints: Amazon Trust Services Root CA 1–4. The PEM bundle is committed in `roots/` and compiled into the
//!   binary; a test pins the bundle's SHA-256 and each root's published fingerprint.
//! - Attestation: the AWS Nitro Enclaves root G1, compiled into box-attest-seal (`AWS_NITRO_ROOT_PEM`).
//!
//! The `dev-log` path is a BUILD INPUT, not source: only a box-main built with the `dev-log` feature (capdev only:
//! the capdev box image and the capdev x86_64 EIF) has that path, and its one `capdev` log root is the compile-time
//! environment value `CAPHUB_BOX_DEV_LOG_ROOT` (release/trust-root.capdev.sha256). In such a build a config whose
//! `release_log_trust_root_sha256` equals it takes its AWS and attestation roots from config (`aws.roots_pem`,
//! `attestation.root_pem`, then required). Every staging/prod build (`--features nitro`, no `dev-log`) has no
//! `dev-log` path and no `dev-log` constant. Every config not on the `dev-log` path (any config, in a build without `dev-log`)
//! trusts exactly the compiled roots; it may repeat them (byte-equal bundle, same-DER attestation root) or leave them
//! out, and anything else is refused at config load, so the box does not start
//! ([`crate::config::BoxConfig::validate`]).
//!
//! Exchanges: a root list per exchange in the box config, so a CA change is a config release. No webpki-roots and no
//! system store, anywhere.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use rustls::RootCertStore;

/// Amazon Root CA 1–4, PEM, from <https://www.amazontrust.com/repository/>.
pub const AMAZON_ROOTS_PEM: &[u8] = include_bytes!("../roots/amazon-root-ca-1-4.pem");

/// SHA-256 of each root's DER: Amazon Trust Services' published fingerprints, in order.
pub const AMAZON_ROOT_FINGERPRINTS: [&str; 4] = [
    "8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e",
    "1ba5b2aa8c65401a82960118f80bec4f62304d83cec4713a19c39c011ea46db4",
    "18ce6cfe7bf14e60b2e347b8dfe868cb31d02ebb3ada271569f50343b46db3a4",
    "e35d28419ed02025cfa69038cd623962458da5c695fbdea3c22b0bfb25897092",
];

/// FORMATS §71.197, `dev-log` builds only: the `capdev` log's trust root, a build input (the compile-time environment
/// value `CAPHUB_BOX_DEV_LOG_ROOT`, release/trust-root.capdev.sha256; the rehearsal forks the capdev log, so it has the
/// same root). Checked at compile time to be 64 lowercase hex.
#[cfg(feature = "dev-log")]
pub const DEV_LOG_TRUST_ROOT: &str = env!("CAPHUB_BOX_DEV_LOG_ROOT");

#[cfg(feature = "dev-log")]
const _: () = assert!(
    is_hex64(DEV_LOG_TRUST_ROOT),
    "CAPHUB_BOX_DEV_LOG_ROOT must be 64 lowercase hex (release/trust-root.capdev.sha256)"
);

/// FORMATS §71.197, `dev-log` builds only: the release logs on the `dev-log` path, by trust root: exactly the build input.
#[cfg(feature = "dev-log")]
pub const DEV_LOG_TRUST_ROOTS: [&str; 1] = [DEV_LOG_TRUST_ROOT];

/// FORMATS §71.197, `dev-log` builds only: printed at startup. scripts/check-binary-no-standin.sh refuses the text
/// `dev-log` in a `prod`/`dev` binary, so this string marks a `dev-log` build in the artefact (no other box-main string holds it).
#[cfg(feature = "dev-log")]
pub const DEV_LOG_BUILD_MARKER: &str =
    "caphub-box: dev-log build (FORMATS 71.197): a config on the dev log supplies its own AWS and attestation roots";

#[cfg(feature = "dev-log")]
const fn is_hex64(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 64 {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        if !(b[i].is_ascii_digit() || (b[i] >= b'a' && b[i] <= b'f')) {
            return false;
        }
        i += 1;
    }
    true
}

/// FORMATS §71.197: whether this config is on the `dev-log` path. Only in a `dev-log` build, and only when its trust root
/// is in `DEV_LOG_TRUST_ROOTS`; a build without `dev-log` has no `dev-log` path (always false). Only then does the
/// config supply its own AWS and attestation roots.
pub fn is_dev_log(cfg: &crate::config::BoxConfig) -> bool {
    is_dev_log_root(&cfg.release_log_trust_root_sha256)
}

/// [`is_dev_log`] on a bare trust root: exact match only (no trimming, no case folding).
#[cfg(feature = "dev-log")]
pub fn is_dev_log_root(root: &str) -> bool {
    DEV_LOG_TRUST_ROOTS.contains(&root)
}

/// [`is_dev_log`] on a bare trust root: a build without `dev-log` has no `dev-log` path.
#[cfg(not(feature = "dev-log"))]
pub fn is_dev_log_root(_root: &str) -> bool {
    false
}

/// The Amazon roots as DER certificates.
pub fn amazon_root_certs() -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(AMAZON_ROOTS_PEM)
        .collect::<Result<_, _>>()
        .expect("the compiled-in Amazon root bundle is PEM (pinned by a test)")
}

/// The compiled Amazon root store and nothing else.
pub fn aws_roots() -> RootCertStore {
    let mut store = RootCertStore::empty();
    let (added, _) = store.add_parsable_certificates(amazon_root_certs());
    assert_eq!(
        added,
        AMAZON_ROOT_FINGERPRINTS.len(),
        "every Amazon root is usable"
    );
    store
}

/// The root store for every AWS endpoint ([`crate::aws_http::BoxAwsHttp`]), §71.197: off the `dev-log` path exactly the
/// compiled Amazon roots (the config's `aws.roots_pem` was checked absent or byte-equal at load, and is re-checked
/// here); on the `capdev` log (`dev-log` builds only) exactly the config's `aws.roots_pem`.
pub fn aws_roots_for_config(cfg: &crate::config::BoxConfig) -> Result<RootCertStore, String> {
    cfg.check_trust_anchors().map_err(|e| e.0)?;
    #[cfg(feature = "dev-log")]
    if is_dev_log(cfg) {
        let mut store = RootCertStore::empty();
        for c in cfg.aws.roots().map_err(|e| e.0)? {
            store.add(c).map_err(|e| format!("aws.roots_pem: {e}"))?;
        }
        return Ok(store);
    }
    Ok(aws_roots())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    // §71.29: the compiled-in bundle is exactly the committed one, and holds exactly Amazon Root CA 1–4 by their
    // published fingerprints (a changed or added root fails here).
    #[test]
    fn aws_roots_are_amazon_root_ca_1_to_4() {
        assert_eq!(
            hex::encode(Sha256::digest(AMAZON_ROOTS_PEM)),
            "36dba8e4b8041cd14b9d60158893963301bcbb92e1c456847784de2acb5bd550"
        );
        let fps: Vec<String> = amazon_root_certs()
            .iter()
            .map(|c| hex::encode(Sha256::digest(c.as_ref())))
            .collect();
        assert_eq!(fps, AMAZON_ROOT_FINGERPRINTS);
        assert_eq!(aws_roots().len(), 4);
    }

    // §71.29: the release check's fixture (tests/fixtures at the repo root) is byte-identical to the compiled bundle.
    #[test]
    fn amazon_fixture_is_the_compiled_bundle() {
        assert_eq!(
            crate::config::tests::AMAZON_ROOTS_PEM.as_bytes(),
            AMAZON_ROOTS_PEM
        );
    }

    // §71.197 (`dev-log` builds; the test run sets CAPHUB_BOX_DEV_LOG_ROOT from release/trust-root.capdev.sha256): the
    // `dev-log` path is exactly the capdev log's root, nothing else; staging's root is not on it.
    #[cfg(feature = "dev-log")]
    #[test]
    fn dev_log_trust_roots_are_exactly_capdev() {
        assert_eq!(
            DEV_LOG_TRUST_ROOTS,
            ["37e1b1189c3215b0998eb602cee768b504b2ab6572a97c748b556d7b4f77a3b4"]
        );
        assert_eq!(
            include_str!("../../../release/trust-root.capdev.sha256").trim(),
            DEV_LOG_TRUST_ROOTS[0]
        );
        assert!(!is_dev_log_root(
            include_str!("../../../release/trust-root.dev.sha256").trim()
        ));
        assert!(!is_dev_log_root(&DEV_LOG_TRUST_ROOTS[0].to_uppercase()));
        assert!(!is_dev_log_root(&format!("{}\n", DEV_LOG_TRUST_ROOTS[0])));
    }

    // §71.197: off the `dev-log` path the AWS root store is the compiled Amazon four whatever the config says (absent or
    // equal); in a `dev-log` build, on the capdev log, it is exactly the config's bundle. Without `dev-log` even the capdev
    // root is not on the `dev-log` path.
    #[test]
    fn aws_roots_compiled_off_dev_config_on_dev() {
        let c = crate::config::tests::sample_config();
        assert!(!is_dev_log(&c));
        assert_eq!(aws_roots_for_config(&c).unwrap().len(), 4);
        let c = crate::config::tests::staging_without_roots();
        assert_eq!(aws_roots_for_config(&c).unwrap().len(), 4);
        #[cfg(feature = "dev-log")]
        {
            let c = crate::config::tests::capdev_with_own_roots();
            assert!(is_dev_log(&c));
            assert_eq!(aws_roots_for_config(&c).unwrap().len(), 1);
        }
        #[cfg(not(feature = "dev-log"))]
        assert!(!is_dev_log_root(crate::config::tests::CAPDEV_LOG_ROOT));
    }
}
