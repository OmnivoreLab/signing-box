//! Public root CAs the box trusts (FORMATS §71.29).
//!
//! - AWS endpoints: only Amazon Trust Services Root CA 1–4. The PEM bundle is committed in `roots/` and compiled into
//!   the binary, so it is measured in PCR0. A test pins the bundle's SHA-256 and each root's published fingerprint.
//! - Exchanges: a root list per exchange in the box config (also measured), so a CA change is a config release.
//!
//! No webpki-roots and no system store, anywhere.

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

/// The Amazon roots as DER certificates.
pub fn amazon_root_certs() -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(AMAZON_ROOTS_PEM)
        .collect::<Result<_, _>>()
        .expect("the compiled-in Amazon root bundle is PEM (pinned by a test)")
}

/// The root store for every AWS endpoint ([`crate::aws_http::BoxAwsHttp`]): the Amazon roots and nothing else.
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

/// The local stack's aws-gate TLS CA (PEM file path), set per session by the local stack's session-init.
pub const ENV_STANDIN_AWS_CA: &str = "PB_AWS_TLS_CA";

/// The AWS roots for this build (§71.29). Every build trusts Amazon Root CA 1–4. Only a `local-standin` build also
/// trusts `standin_ca_pem` (the local aws-gate's dedicated CA, `CN=PB LOCAL AWS-GATE TLS CA - NOT AWS`), read at run
/// time and never compiled in. Every other build ignores it, so an enclave image can't be pointed at another CA.
pub fn aws_roots_for_build(standin_ca_pem: Option<&[u8]>) -> Result<RootCertStore, String> {
    #[allow(unused_mut)]
    let mut roots = aws_roots();
    #[cfg(feature = "local-standin")]
    if let Some(pem) = standin_ca_pem {
        for c in CertificateDer::pem_slice_iter(pem) {
            let c = c.map_err(|e| format!("{ENV_STANDIN_AWS_CA}: {e}"))?;
            roots
                .add(c)
                .map_err(|e| format!("{ENV_STANDIN_AWS_CA}: {e}"))?;
        }
    }
    #[cfg(not(feature = "local-standin"))]
    let _ = standin_ca_pem;
    Ok(roots)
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

    // §71.29: only a local-standin build adds the local aws-gate CA; any other build ignores it (Amazon roots only).
    #[test]
    fn standin_aws_ca_only_in_local_builds() {
        let ca = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap()
            .pem();
        let n = aws_roots_for_build(Some(ca.as_bytes())).unwrap().len();
        assert_eq!(
            n,
            if cfg!(feature = "local-standin") {
                5
            } else {
                4
            }
        );
        assert_eq!(aws_roots_for_build(None).unwrap().len(), 4);
    }
}
