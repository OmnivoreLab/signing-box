//! level: component
//! Attestation verification (F§10, F§25) through every wired verifier, against the shared vectors
//! box-attest-seal generated (`crates/pb-formats/vectors/attestation.vectors.json`).

use pb_formats::B64u;
use pb_spec_tests::sut::attestation::{assert_all_agree, Case};
use std::path::Path;

fn cases() -> Vec<Case> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/pb-formats/vectors/attestation.vectors.json");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("json");
    v["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .map(|c| Case {
            name: c["name"].as_str().unwrap().into(),
            document: B64u(c["document_b64u"].as_str().unwrap().into())
                .decode()
                .unwrap(),
            root_der: B64u(c["root_der_b64u"].as_str().unwrap().into())
                .decode()
                .unwrap(),
            expect_accept: c["expect"] == "accept",
        })
        .collect()
}

// covers: SPEC-BOX-19, SPEC-BOX-26, SPEC-BOX-27
#[test]
#[ignore = "spec gate"]
fn every_attestation_verifier_agrees_with_the_shared_vectors() {
    assert_all_agree(&cases());
}
