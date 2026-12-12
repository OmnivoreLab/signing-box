//! FORMATS §10: `tls_spki_sha256` = SHA-256 over the leaf's whole SubjectPublicKeyInfo DER (SEQUENCE TLV,
//! AlgorithmIdentifier included). The fixture is pb-formats/vectors/attestation.tls_spki_sha256.json (shared with
//! box-attest-seal and caphub-verify).

use box_transport::identity::spki_sha256;
use pb_formats::B64u;
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256};

const FIXTURE: &str = include_str!("../../pb-formats/vectors/attestation.tls_spki_sha256.json");

fn field<'a>(json: &'a str, key: &str) -> &'a str {
    let k = format!("\"{key}\": \"");
    let start = json.find(&k).unwrap_or_else(|| panic!("missing {key}")) + k.len();
    &json[start..start + json[start..].find('"').unwrap()]
}

#[test]
fn fixture_matches_extractor() {
    let cert = B64u(field(FIXTURE, "cert_der_b64u").to_owned())
        .decode()
        .unwrap();
    let spki = B64u(field(FIXTURE, "spki_der_b64u").to_owned())
        .decode()
        .unwrap();
    let want = field(FIXTURE, "spki_sha256");
    // The SPKI bytes appear verbatim inside the certificate, start with SEQUENCE, and hash to the expected value.
    assert!(cert.windows(spki.len()).any(|w| w == spki.as_slice()));
    assert_eq!(spki[0], 0x30);
    let hex: String = Sha256::digest(&spki)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(hex, want);
    assert_eq!(
        spki_sha256(&CertificateDer::from(cert.clone())).unwrap().0,
        want
    );
    // Negative: hashing the whole certificate or the bare EC point is not the rule.
    assert_ne!(pb_formats::Hash32::of(&cert).0, want);
    assert_ne!(pb_formats::Hash32::of(&spki[spki.len() - 65..]).0, want);
}

// Prints a fresh vector; run once with `--ignored --nocapture` to (re)create the fixture.
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
