//! Writes stand-in attestation fixtures for verifiers (pb-ledger, cli-verify, aws-gate).
//!
//! Usage: standin_vectors <out_dir> <record_public_key_b64u>
//!
//! FORMATS §13.8: the root is ephemeral; only `root.pem` (public) is written and the root's
//! private key is dropped when this process exits. Re-running produces a new root.

use box_attest_seal::attest::{
    attestation_response, attestation_user_data, AttestRequest, Attester, PCR_LEN,
};
use box_attest_seal::standin::StandinAttester;
use ciborium::value::Value;
use pb_formats::attestation::AttestationResponse;
use pb_formats::B64u;
use std::path::Path;

fn write_json(dir: &Path, name: &str, r: &AttestationResponse) {
    std::fs::write(
        dir.join(name),
        serde_json::to_string_pretty(r).unwrap() + "\n",
    )
    .unwrap();
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(
        args.len(),
        3,
        "usage: standin_vectors <out_dir> <record_public_key_b64u>"
    );
    let out = Path::new(&args[1]);
    std::fs::create_dir_all(out).unwrap();
    let record_pk = B64u(args[2].clone()).decode().expect("record pk base64url");

    // Ephemeral stand-in root; key never leaves this process.
    let root_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(
        rcgen::DnType::CommonName,
        "PB LOCAL STAND-IN ROOT - NOT AWS (fixture)",
    );
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let root_pem = p.self_signed(&root_kp).unwrap().pem();
    std::fs::write(out.join("root.pem"), &root_pem).unwrap();

    // A TLS key whose SPKI the response binds (public part only is written).
    let tls_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let tls_spki = rcgen::PublicKeyData::subject_public_key_info(&tls_kp);
    std::fs::write(out.join("tls_spki.der"), &tls_spki).unwrap();

    let pcrs = [[0x5a; PCR_LEN], [0x5b; PCR_LEN], [0x5c; PCR_LEN]];
    let a = StandinAttester::new(&root_pem, &root_kp.serialize_pem(), pcrs).unwrap();
    drop(root_kp);
    let nonce = B64u::encode(&[0x42; 32]).0;

    let ok = attestation_response(&a, &nonce, &tls_spki, &record_pk).unwrap();
    write_json(out, "response.valid.json", &ok);

    // Payload byte flipped: COSE signature must fail.
    let mut doc: Value =
        ciborium::de::from_reader(ok.document.decode().unwrap().as_slice()).unwrap();
    let arr = doc.as_array_mut().unwrap();
    let mut payload = arr[2].as_bytes().unwrap().clone();
    let n = payload.len();
    payload[n - 1] ^= 1;
    arr[2] = Value::Bytes(payload);
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&doc, &mut bytes).unwrap();
    write_json(
        out,
        "response.tampered_payload.json",
        &AttestationResponse {
            document: B64u::encode(&bytes),
            ..ok.clone()
        },
    );

    // Different record key than the one bound in user_data[32..64].
    let mut other_pk = record_pk.clone();
    other_pk[0] ^= 1;
    write_json(
        out,
        "response.wrong_record_key.json",
        &AttestationResponse {
            record_public_key: B64u::encode(&other_pk),
            record_key_id: pb_formats::Hash32::of(&other_pk),
            ..ok.clone()
        },
    );

    // Outer nonce differs from the signed one.
    write_json(
        out,
        "response.nonce_mismatch.json",
        &AttestationResponse {
            nonce: B64u::encode(&[0x43; 32]),
            ..ok.clone()
        },
    );

    // Claims not to be a stand-in while chaining to the stand-in root.
    write_json(
        out,
        "response.standin_flag_false.json",
        &AttestationResponse {
            local_standin: false,
            ..ok.clone()
        },
    );

    // Signed by a different stand-in root than root.pem.
    let other_root = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let other_pem = p.self_signed(&other_root).unwrap().pem();
    let b = StandinAttester::new(&other_pem, &other_root.serialize_pem(), pcrs).unwrap();
    write_json(
        out,
        "response.other_root.json",
        &attestation_response(&b, &nonce, &tls_spki, &record_pk).unwrap(),
    );

    // Recipient-shaped document (public_key set) for aws-gate.
    let rdoc = a
        .attest(&AttestRequest {
            user_data: b"",
            nonce: [0x44; 32],
            public_key: Some(&tls_spki),
        })
        .unwrap();
    std::fs::write(out.join("recipient_doc.cbor"), &rdoc).unwrap();

    let ud = attestation_user_data(&tls_spki, &record_pk);
    let ts = {
        let v: Value = ciborium::de::from_reader(ok.document.decode().unwrap().as_slice()).unwrap();
        let payload: Value =
            ciborium::de::from_reader(v.as_array().unwrap()[2].as_bytes().unwrap().as_slice())
                .unwrap();
        payload
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("timestamp"))
            .unwrap()
            .1
            .as_integer()
            .map(i128::from)
            .unwrap()
    };
    let manifest = serde_json::json!({
        "description": "Stand-in attestation fixtures (FORMATS §10, §13.8). Verify with root.pem only and a local flag. Leaf is valid 3 hours: verify at verify_at_ms, not at wall-clock time.",
        "verify_at_ms": ts,
        "expected_pcrs_hex": [hex::encode(pcrs[0]), hex::encode(pcrs[1]), hex::encode(pcrs[2])],
        "nonce_b64u": nonce,
        "user_data_hex": hex::encode(ud),
        "cases": {
            "response.valid.json": "accept (local flag, local_standin=true)",
            "response.tampered_payload.json": "refuse: COSE signature",
            "response.wrong_record_key.json": "refuse: SHA-256(record_public_key) != user_data[32..64]",
            "response.nonce_mismatch.json": "refuse: nonce differs from document nonce / caller nonce",
            "response.standin_flag_false.json": "refuse: chains to stand-in root but local_standin=false",
            "response.other_root.json": "refuse: does not chain to root.pem",
            "recipient_doc.cbor": "raw COSE_Sign1 with public_key = tls_spki.der bytes (Recipient shape), nonce 0x44*32"
        }
    });
    std::fs::write(
        out.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap() + "\n",
    )
    .unwrap();
    eprintln!("wrote fixtures to {}", out.display());
}
