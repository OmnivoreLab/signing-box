//! Regenerate `pb-formats/vectors/record.read_grant.signed.json` (FORMATS §71.146). Test-only seed; never a real key.
//! Run: scripts/cargo.sh run -q -p box-records --example make_read_grant_vector > crates/pb-formats/vectors/record.read_grant.signed.json
use box_records::RecordKey;
use pb_formats::record::{LedgerReadGrant, READ_GRANT_MAX_TTL_MS, READ_GRANT_SCOPE};
use pb_formats::{B64u, Hash32};

/// The same test seed label as `make_signed_vector` (SHA-256 of it; not stored in the vector, FORMATS 61.8).
const VECTOR_SEED_LABEL: &str = "caphub box-records test vector record key";

fn main() {
    let digest =
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, VECTOR_SEED_LABEL.as_bytes());
    let seed: [u8; 32] = digest.as_ref().try_into().unwrap();
    let key = RecordKey::from_seed(&seed).unwrap();
    let identity =
        Hash32("7e1d9a3c5b2f4e6a8c0d1f3e5a7b9c2d4e6f8a0b1c3d5e7f9a2b4c6d8e0f1a3b".into());
    let issued_at = 1_796_600_000_000;
    let mut grant = LedgerReadGrant {
        v: 1,
        log_id: "pb-ledger-test".into(),
        identity: identity.clone(),
        streams: vec![
            format!("identity:{}", identity.0),
            "tenant:c4a1e2b3d5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9a".into(),
        ],
        scope: READ_GRANT_SCOPE.into(),
        nonce: B64u::encode(&core::array::from_fn::<u8, 32, _>(|i| i as u8)),
        issued_at,
        expires_at: issued_at + READ_GRANT_MAX_TTL_MS,
        reader_pub: B64u::encode(&core::array::from_fn::<u8, 32, _>(|i| 0x80 | i as u8)),
        before: None,
        record_key_id: Hash32(String::new()),
        sig: None,
    };
    key.sign_read_grant(&mut grant).unwrap();
    let signing_bytes = grant.signing_bytes().unwrap();
    // FORMATS 71.149: an older page (the same grant with `before`, signed again).
    let mut paged = grant.clone();
    paged.before = Some(std::collections::BTreeMap::from([
        (paged.streams[0].clone(), 2001),
        (paged.streams[1].clone(), 7),
    ]));
    paged.sig = None;
    key.sign_read_grant(&mut paged).unwrap();
    let paged_signing_bytes = paged.signing_bytes().unwrap();
    let mut paged_tampered = paged.clone();
    paged_tampered
        .before
        .as_mut()
        .unwrap()
        .insert(paged.streams[0].clone(), 2002);
    let mut tampered = grant.clone();
    tampered
        .streams
        .push("tenant:00000000000000000000000000000000000000000000000000000000000000aa".into());
    let mut wrong_prefix = signing_bytes.clone();
    wrong_prefix.splice(
        0..pb_formats::record::READ_GRANT_SIGNING_PREFIX.len(),
        *b"caphub-box-file-v1\n",
    );
    let out = serde_json::json!({
        "description": "FORMATS 71.146 LedgerReadGrant signed with ML-DSA-65 (FIPS 204, pure mode, empty context, hedged) by the box record key. signing_bytes = \"caphub-ledger-read-grant-v1\\n\" || JCS(grant with \"sig\": null). Test key: the same seed as record.kms_call.signed (SHA-256 of a fixed label in box-records' examples; not in this file, FORMATS 61.8). tampered_object (a widened stream list) and wrong_prefix_signing_bytes must both fail verification. paged_object: FORMATS 71.149, the same grant for an older page with `before` (signed; paged_signing_bytes); paged_tampered_object (a changed before value) must fail.",
        "public_key_b64u": B64u::encode(key.public_key()).0,
        "record_key_id": key.record_key_id().0,
        "object": grant,
        "signing_bytes": String::from_utf8(signing_bytes.clone()).unwrap(),
        "signing_bytes_sha256": Hash32::of(&signing_bytes).0,
        "paged_object": paged,
        "paged_signing_bytes": String::from_utf8(paged_signing_bytes).unwrap(),
        "paged_tampered_object": paged_tampered,
        "paged_tampered_expect": "bad_signature",
        "tampered_object": tampered,
        "tampered_expect": "bad_signature",
        "wrong_prefix_signing_bytes": String::from_utf8(wrong_prefix).unwrap(),
        "wrong_prefix_expect": "bad_signature",
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
