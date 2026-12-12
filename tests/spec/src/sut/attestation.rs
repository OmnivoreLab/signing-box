//! Attestation-document verifiers (F§10, F§25). Two independent implementations (box-attest-seal's
//! `verify_document`, and `caphub verify`) must agree on every shared vector in
//! `crates/pb-formats/vectors/attestation.vectors.json`. Each case is judged at the document's own
//! signed timestamp (F§25.2) against the case's own stand-in root.

use super::pending;

/// One shared vector case.
#[derive(Clone, Debug)]
pub struct Case {
    pub name: String,
    pub document: Vec<u8>,
    pub root_der: Vec<u8>,
    pub expect_accept: bool,
}

/// accept (true) / refuse (false) for a COSE_Sign1 attestation document, pinned root DER, judged at
/// the document's own timestamp.
pub type Verifier = fn(document: &[u8], root_der: &[u8]) -> bool;

/// Every wired verifier in this workspace. `caphub verify` (verify repo) runs the same file itself.
pub fn verifiers() -> Vec<(&'static str, Verifier)> {
    Vec::new()
}

#[track_caller]
pub fn assert_all_agree(cases: &[Case]) {
    let vs = verifiers();
    if vs.is_empty() {
        pending(
            "box-attestation-seal",
            "verify_document not wired yet (box-attest-seal is not on integration)",
        );
    }
    let mut wrong = Vec::new();
    for (name, verify) in vs {
        for c in cases {
            if verify(&c.document, &c.root_der) != c.expect_accept {
                wrong.push(format!(
                    "{name}: {} expected {}",
                    c.name,
                    if c.expect_accept { "accept" } else { "refuse" }
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "verifier disagrees with the shared vectors:\n{}",
        wrong.join("\n")
    );
}
