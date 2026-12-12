//! FORMATS 29: the box signs every chain file it writes (identity, key, rule-book files) with its
//! record key, and verifies stored ones against a pinned key.

use box_records::testing::{block_on, sign_raw, test_pin, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::canonical::canonical_bytes;
use pb_formats::identity::IdentityRecordFile;
use pb_formats::keys::KeyRecordFile;
use pb_formats::record::{BoxFileSignature, KmsOp, BOX_FILE_SIGNING_PREFIX};
use pb_formats::rulebook::RuleBookFile;
use pb_formats::Hash32;
use serde_json::json;
use std::sync::Arc;

const SEED: [u8; 32] = [7u8; 32];
const PCR0: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

fn h(s: &str) -> Hash32 {
    Hash32::of(s.as_bytes())
}

fn recorder_with(seed: [u8; 32]) -> Recorder<Arc<MemoryLedger>, FixedClock> {
    Recorder::with_clock(
        RecordKey::from_seed(&seed).unwrap(),
        PCR0.into(),
        Arc::new(MemoryLedger::new()),
        FixedClock::at(1),
    )
    .unwrap()
}

fn recorder() -> Recorder<Arc<MemoryLedger>, FixedClock> {
    recorder_with(SEED)
}

fn pin() -> pb_formats::record::PinnedRecordKey {
    test_pin(&RecordKey::from_seed(&SEED).unwrap(), PCR0)
}

fn vector(name: &str) -> serde_json::Value {
    let path = format!(
        "{}/../pb-formats/vectors/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["object"].clone()
}

fn signed_statement() -> serde_json::Value {
    json!({
        "statement": vector("statement.connect_key"),
        "assertion": {
            "credential_id": "AQID",
            "authenticator_data": "AQID",
            "client_data_json": "AQID",
            "signature": "AQID",
            "user_handle": null
        }
    })
}

fn rulebook_file() -> RuleBookFile {
    serde_json::from_value(json!({
        "rulebook": vector("rulebook.v1"),
        "approvals": [signed_statement()],
        "box_signature": null
    }))
    .unwrap()
}

fn identity_file() -> IdentityRecordFile {
    serde_json::from_value(json!({
        "record": {
            "v": 1,
            "identity": h("identity").0,
            "seq": 2,
            "prev_hash": h("prev").0,
            "keys_host": "keys.capcore.dev",
            "credentials": [{"credential_id": "AQID", "cose_public_key": "AQID", "added_at": 5}],
            "recovery_code_hash": h("code").0,
            "cause": h("cause").0,
            "at": 6
        },
        "proof": {"kind": "statement", "signed": signed_statement(), "co_signature": null},
        "box_signature": null
    }))
    .unwrap()
}

fn key_file() -> KeyRecordFile {
    let r = recorder();
    let check = block_on(r.kms_call(
        KmsOp::Sign,
        Some(h("key")),
        "11111111-2222-3333-4444-555555555555",
        "00112233445566778899aabbccddeeff",
        None,
        None,
        None,
    ))
    .unwrap()
    .record;
    serde_json::from_value(json!({
        "record": {
            "v": 1,
            "key_ref": h("arn").0,
            "kms_key_arn": "arn",
            "seq": 1,
            "prev_hash": null,
            "owner": h("identity").0,
            "exchange": "bybit",
            "exchange_key_id": "XBAPIKEY-EXAMPLE",
            "key_spec": "rsa2048",
            "intake": "bring_your_own",
            "tenant": null,
            "status": {"state": "pending_verification"},
            "verification": null,
            "cause": h("cause").0,
            "at": 7
        },
        "proof": {"kind": "box_check", "record": check},
        "box_signature": null
    }))
    .unwrap()
}

fn sign_verify<F: BoxSignedFile + std::fmt::Debug>(mut file: F) {
    let r = recorder();
    r.sign_box_file(&mut file).unwrap();
    let sig = file.box_signature().unwrap().clone();
    assert_eq!(sig.record_key_id, *r.record_key_id());
    verify_box_file(&file, &pin()).unwrap();
    // The signature covers the file with box_signature = null, under the file prefix.
    let unsigned = unsigned_bytes(&file).unwrap();
    let mut msg = BOX_FILE_SIGNING_PREFIX.to_vec();
    msg.extend_from_slice(&unsigned);
    assert!(verify_ml_dsa_65(
        r.record_public_key(),
        &msg,
        &sig.sig.decode().unwrap()
    ));
    assert!(!verify_ml_dsa_65(
        r.record_public_key(),
        &unsigned,
        &sig.sig.decode().unwrap()
    ));
}

// ---------- positives ----------

#[test]
fn formats_29_1_box_signs_and_verifies_every_chain_file_type() {
    sign_verify(identity_file());
    sign_verify(key_file());
    sign_verify(rulebook_file());
}

#[test]
fn formats_29_1_typed_and_payload_signatures_are_interchangeable() {
    let r = recorder();
    let mut file = rulebook_file();
    let unsigned = canonical_bytes(&file).unwrap();
    let payload_sig = r.sign_box_file_payload(&unsigned).unwrap();
    r.sign_box_file(&mut file).unwrap();
    let typed_sig = file.box_signature().unwrap().clone();
    // Same signing input: each verifies the other's signature.
    verify_box_file_payload(&unsigned, &typed_sig, &pin()).unwrap();
    file.box_signature = Some(payload_sig.clone());
    verify_box_file(&file, &pin()).unwrap();
    assert_eq!(unsigned_bytes(&file).unwrap(), unsigned);
    assert_eq!(payload_sig.record_key_id, typed_sig.record_key_id);
}

#[test]
fn formats_29_1_signing_replaces_an_existing_signature() {
    let r = recorder();
    let mut file = key_file();
    file.box_signature = Some(BoxFileSignature {
        record_key_id: h("old"),
        sig: pb_formats::B64u("AA".into()),
    });
    r.sign_box_file(&mut file).unwrap();
    verify_box_file(&file, &pin()).unwrap();
}

// ---------- negatives ----------

#[test]
fn formats_29_1_unsigned_or_tampered_file_is_refused() {
    let r = recorder();
    let file = identity_file();
    assert_eq!(
        verify_box_file(&file, &pin()),
        Err(VerifyError::BadSignature)
    );
    let mut signed = file.clone();
    r.sign_box_file(&mut signed).unwrap();
    let mut tampered = signed.clone();
    tampered.record.seq += 1;
    assert_eq!(
        verify_box_file(&tampered, &pin()),
        Err(VerifyError::BadSignature)
    );
    let mut tampered = signed;
    tampered.record.keys_host = "keys.evil.example".into();
    assert_eq!(
        verify_box_file(&tampered, &pin()),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn formats_29_1_file_signed_by_another_key_or_under_a_bad_pin_is_refused() {
    let mut file = rulebook_file();
    recorder_with([9u8; 32]).sign_box_file(&mut file).unwrap();
    assert_eq!(verify_box_file(&file, &pin()), Err(VerifyError::WrongKey));
    // Claiming our key id does not help: the signature fails.
    file.box_signature.as_mut().unwrap().record_key_id = pin().record_key_id;
    assert_eq!(
        verify_box_file(&file, &pin()),
        Err(VerifyError::BadSignature)
    );
    // An inconsistent pin, or one for a debug box, is refused before anything else.
    let mut bad = pin();
    bad.record_key_id = h("other");
    assert_eq!(verify_box_file(&file, &bad), Err(VerifyError::BadPin));
    assert_eq!(
        verify_box_file(
            &file,
            &test_pin(&RecordKey::from_seed(&SEED).unwrap(), &"0".repeat(96))
        ),
        Err(VerifyError::BadPin)
    );
}

#[test]
fn formats_29_1_a_signature_without_the_file_prefix_is_not_a_file_signature() {
    // Domain separation: the same key signs records and files; a signature made without the file
    // prefix (e.g. lifted from a record) never verifies as a file signature.
    let r = recorder();
    let file = rulebook_file();
    let unsigned = unsigned_bytes(&file).unwrap();
    let key = RecordKey::from_seed(&SEED).unwrap();
    let raw = sign_raw(&key, &unsigned).unwrap();
    let forged = BoxFileSignature {
        record_key_id: r.record_key_id().clone(),
        sig: pb_formats::B64u::encode(&raw),
    };
    assert_eq!(
        verify_box_file_payload(&unsigned, &forged, &pin()),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn formats_29_1_payload_signing_refuses_anything_but_an_unsigned_canonical_chain_file() {
    let r = recorder();
    let file = rulebook_file();
    let canonical = canonical_bytes(&file).unwrap();
    // Pretty-printed (not canonical), with an extra field, already signed, or arbitrary bytes.
    let pretty = serde_json::to_vec_pretty(&file).unwrap();
    let mut extra: serde_json::Value = serde_json::from_slice(&canonical).unwrap();
    extra["note"] = json!("x");
    let extra = canonical_bytes(&extra).unwrap();
    let mut signed = file.clone();
    r.sign_box_file(&mut signed).unwrap();
    let signed = canonical_bytes(&signed).unwrap();
    let record = canonical_bytes(&key_file().proof).unwrap();
    for bad in [
        pretty,
        extra,
        signed,
        b"anything".to_vec(),
        Vec::new(),
        record,
    ] {
        assert!(matches!(
            r.sign_box_file_payload(&bad),
            Err(RecordError::Invalid(_))
        ));
    }
    // And such bytes never verify, even with a valid-looking signature.
    let sig = r.sign_box_file_payload(&canonical).unwrap();
    assert!(matches!(
        verify_box_file_payload(b"anything", &sig, &pin()),
        Err(VerifyError::Invalid(_))
    ));
}

#[test]
fn formats_29_1_signing_writes_nothing_to_the_ledger() {
    let ledger = Arc::new(MemoryLedger::new());
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        ledger.clone(),
        FixedClock::at(1),
    )
    .unwrap();
    let mut file = identity_file();
    r.sign_box_file(&mut file).unwrap();
    r.sign_box_file_payload(&canonical_bytes(&rulebook_file()).unwrap())
        .unwrap();
    assert!(ledger.records().is_empty());
    assert_eq!(r.pending_len(), 0);
}

// ---------- proposed gap tests ----------

fn payload_roundtrip<F: BoxSignedFile>(mut file: F) {
    let r = recorder();
    let unsigned = unsigned_bytes(&file).unwrap();
    let sig = r.sign_box_file_payload(&unsigned).unwrap();
    verify_box_file_payload(&unsigned, &sig, &pin()).unwrap();
    file.set_box_signature(Some(sig));
    verify_box_file(&file, &pin()).unwrap();
}

#[test]
fn formats_29_1_payload_signing_accepts_every_chain_file_type() {
    payload_roundtrip(identity_file());
    payload_roundtrip(key_file());
    payload_roundtrip(rulebook_file());
}

fn prefixed_sig(bytes: &[u8]) -> BoxFileSignature {
    let mut msg = BOX_FILE_SIGNING_PREFIX.to_vec();
    msg.extend_from_slice(bytes);
    BoxFileSignature {
        record_key_id: pin().record_key_id,
        sig: pb_formats::B64u::encode(
            &sign_raw(&RecordKey::from_seed(&SEED).unwrap(), &msg).unwrap(),
        ),
    }
}

#[test]
fn formats_29_1_payload_verify_refuses_a_valid_signature_over_non_canonical_bytes() {
    let file = rulebook_file();
    let mut trailing = canonical_bytes(&file).unwrap();
    trailing.push(b'\n');
    for (what, bytes) in [
        ("pretty", serde_json::to_vec_pretty(&file).unwrap()),
        ("trailing newline", trailing),
    ] {
        let sig = prefixed_sig(&bytes);
        assert!(
            matches!(
                verify_box_file_payload(&bytes, &sig, &pin()),
                Err(VerifyError::Invalid(_))
            ),
            "{what}"
        );
    }
}

#[test]
fn formats_29_1_payload_signing_refuses_near_canonical_bytes() {
    let r = recorder();
    let file = rulebook_file();
    let canonical = canonical_bytes(&file).unwrap();
    let mut trailing = canonical.clone();
    trailing.push(b'\n');
    let mut v: serde_json::Value = serde_json::from_slice(&canonical).unwrap();
    v.as_object_mut().unwrap().remove("box_signature");
    let omitted = canonical_bytes(&v).unwrap();
    let struct_order = serde_json::to_vec(&file).unwrap();
    assert_ne!(struct_order, canonical);
    for (what, bad) in [
        ("trailing newline", trailing),
        ("box_signature omitted", omitted),
        ("struct key order", struct_order),
    ] {
        assert!(
            matches!(r.sign_box_file_payload(&bad), Err(RecordError::Invalid(_))),
            "{what}"
        );
    }
}

#[test]
fn formats_29_1_dropping_an_approval_from_a_signed_rule_book_is_refused() {
    let r = recorder();
    let mut file = rulebook_file();
    r.sign_box_file(&mut file).unwrap();
    file.approvals.clear();
    assert_eq!(
        verify_box_file(&file, &pin()),
        Err(VerifyError::BadSignature)
    );
}
