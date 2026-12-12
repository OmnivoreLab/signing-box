//! Regenerate `vectors/record.kms_call.signed.json` (FORMATS.md section 8) from pb-formats'
//! `record.kms_call.unsigned.json`. Test-only seed; never a real key.
//! Run: scripts/cargo.sh run -q -p box-records --example make_signed_vector > crates/box-records/vectors/record.kms_call.signed.json
use box_records::RecordKey;
use pb_formats::record::BoxRecord;
use pb_formats::{B64u, Hash32};

/// PCR0 for the vector: non-zero (all-zero PCR0 = debug box, refused by verifiers).
const VECTOR_PCR0: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

/// The test seed is SHA-256 of this label (not stored in the vector).
const VECTOR_SEED_LABEL: &str = "caphub box-records test vector record key";

fn main() {
    let unsigned_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../pb-formats/vectors/record.kms_call.unsigned.json"
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(unsigned_path).unwrap()).unwrap();
    let mut rec: BoxRecord = serde_json::from_value(v["object"].clone()).unwrap();

    // FORMATS 61.8: committed vectors hold public values only, even for test keys. The test seed is
    // SHA-256 of a fixed label, derived here and never written to the vector.
    let digest =
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, VECTOR_SEED_LABEL.as_bytes());
    let seed: [u8; 32] = digest.as_ref().try_into().unwrap();
    let key = RecordKey::from_seed(&seed).unwrap();
    rec.box_pcr0 = VECTOR_PCR0.into();
    rec.record_key_id = key.record_key_id().clone();
    rec.sig = B64u(String::new());
    let signing_bytes = rec.signing_bytes().unwrap();
    rec.sig = B64u::encode(&box_records::testing::sign_raw(&key, &signing_bytes).unwrap());

    let mut tampered = rec.clone();
    tampered.at += 1;

    let out = serde_json::json!({
        "description": "BoxRecord kms_call signed with ML-DSA-65 (FIPS 204, pure mode, empty context, hedged). Built from pb-formats record.kms_call.unsigned with box_pcr0 set non-zero and record_key_id = SHA-256(public_key). Test key: its seed is SHA-256 of a fixed label in box-records' make_signed_vector example and is not in this file (FORMATS 61.8).",
        "public_key_b64u": B64u::encode(key.public_key()).0,
        "record_key_id": key.record_key_id().0,
        "object": rec,
        "canonical": String::from_utf8(pb_formats::canonical::canonical_bytes(&rec).unwrap()).unwrap(),
        "signing_bytes": String::from_utf8(signing_bytes.clone()).unwrap(),
        "signing_bytes_sha256": Hash32::of(&signing_bytes).0,
        "record_hash": rec.hash().unwrap().0,
        "tampered_object": tampered,
        "tampered_expect": "bad_signature",
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
