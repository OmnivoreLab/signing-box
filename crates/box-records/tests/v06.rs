//! contracts-v0.5 / v0.6: pinned record keys (FORMATS 16), boot chaining in Startup (FORMATS 16),
//! chain heads in StatementAccepted (FORMATS 17.3).

use box_records::testing::{block_on, sign_raw, test_pin, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::record::{BoxRecord, KmsOp, RecordBody, RecordHead};
use pb_formats::{B64u, Hash32};
use std::sync::Arc;

const SEED: [u8; 32] = [7u8; 32];
const PCR0: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const REQ: &str = "11111111-2222-3333-4444-555555555555";

fn h(s: &str) -> Hash32 {
    Hash32::of(s.as_bytes())
}

fn recorder() -> (Recorder<Arc<MemoryLedger>, FixedClock>, Arc<MemoryLedger>) {
    let ledger = Arc::new(MemoryLedger::new());
    (
        Recorder::with_clock(
            RecordKey::from_seed(&SEED).unwrap(),
            PCR0.into(),
            ledger.clone(),
            FixedClock::at(1),
        )
        .unwrap(),
        ledger,
    )
}

fn key() -> RecordKey {
    RecordKey::from_seed(&SEED).unwrap()
}

fn one_record() -> BoxRecord {
    let (r, _) = recorder();
    block_on(r.kms_call(
        KmsOp::Sign,
        Some(h("key")),
        REQ,
        "00112233445566778899aabbccddeeff",
        None,
        None,
        None,
    ))
    .unwrap()
    .record
}

fn resign(mut rec: BoxRecord) -> BoxRecord {
    rec.sig = B64u(String::new());
    rec.sig = B64u::encode(&sign_raw(&key(), &rec.signing_bytes().unwrap()).unwrap());
    rec
}

// ---------- pinned record keys ----------

#[test]
fn formats_16_record_verifies_against_its_pin() {
    verify_record(&one_record(), &test_pin(&key(), PCR0)).unwrap();
}

#[test]
fn formats_16_record_without_a_pin_for_its_key_is_refused() {
    let other = RecordKey::from_seed(&[9u8; 32]).unwrap();
    assert_eq!(
        verify_record(&one_record(), &test_pin(&other, PCR0)),
        Err(VerifyError::WrongKey)
    );
}

#[test]
fn formats_16_record_from_another_pcr0_than_pinned_is_refused() {
    assert_eq!(
        verify_record(&one_record(), &test_pin(&key(), &"b".repeat(96))),
        Err(VerifyError::WrongBox)
    );
}

#[test]
fn formats_16_inconsistent_pin_is_refused() {
    let rec = one_record();
    let mut pin = test_pin(&key(), PCR0);
    pin.record_key_id = h("not the key");
    assert_eq!(verify_record(&rec, &pin), Err(VerifyError::BadPin));
    let mut pin = test_pin(&key(), PCR0);
    pin.record_public_key = B64u("!!".into());
    assert_eq!(verify_record(&rec, &pin), Err(VerifyError::BadPin));
    // A pin for a debug box (all-zero PCR0) is never valid.
    assert_eq!(
        verify_record(&rec, &test_pin(&key(), &"0".repeat(96))),
        Err(VerifyError::BadPin)
    );
    // Swapping in another key under the right id fails too.
    let other = RecordKey::from_seed(&[9u8; 32]).unwrap();
    let mut pin = test_pin(&key(), PCR0);
    pin.record_public_key = B64u::encode(other.public_key());
    assert_eq!(verify_record(&rec, &pin), Err(VerifyError::BadPin));
}

#[test]
fn formats_16_pinned_verifier_still_checks_the_signature() {
    let mut rec = one_record();
    rec.at += 1;
    assert_eq!(
        verify_record(&rec, &test_pin(&key(), PCR0)),
        Err(VerifyError::BadSignature)
    );
}

// ---------- boot chaining ----------

#[test]
fn formats_16_startup_carries_the_previous_boot_as_the_ledger_reported_it() {
    let (r, ledger) = recorder();
    let prev = B64u::encode(&[0x11u8; 16]);
    block_on(r.startup(4, Some((prev.clone(), 42)), true)).unwrap();
    let rec = &ledger.records()[0].0;
    assert!(
        matches!(&rec.body, RecordBody::Startup { prev_boot_id: Some(p), prev_last_seq: Some(42), activation_seq: 4, prev_verified: true, .. } if *p == prev)
    );
    verify_record(rec, &test_pin(&key(), PCR0)).unwrap();
    // First boot the ledger knows: both absent.
    let (r, _) = recorder();
    block_on(r.startup(4, None, false)).unwrap();
}

#[test]
fn formats_32_1_startup_with_a_bad_verified_report_starts_unverified() {
    // FORMATS 32.1: a "verified" claim that fails the strict check never stops the start.
    for (len, seq) in [(8usize, 3u64), (16, 0)] {
        let (r, ledger) = recorder();
        let id = B64u::encode(&vec![1u8; len]);
        block_on(r.startup(1, Some((id.clone(), seq)), true)).unwrap();
        assert!(matches!(
            &ledger.records()[0].0.body,
            RecordBody::Startup { prev_boot_id: Some(p), prev_last_seq: Some(s), prev_verified: false, .. }
                if *p == id && *s == seq
        ));
    }
    let (r, ledger) = recorder();
    // Readers refuse a signed Startup with only one of the two fields.
    block_on(r.startup(1, None, false)).unwrap();
    let mut rec = ledger.records()[0].0.clone();
    if let RecordBody::Startup { prev_last_seq, .. } = &mut rec.body {
        *prev_last_seq = Some(5);
    }
    assert!(matches!(
        verify_record(&resign(rec), &test_pin(&key(), PCR0)),
        Err(VerifyError::Invalid(_))
    ));
}

// ---------- chain heads ----------

fn head(chain: &str, seq: u64) -> RecordHead {
    RecordHead {
        chain: chain.into(),
        id: h("chain id"),
        seq,
    }
}

#[test]
fn formats_17_3_statement_accepted_carries_the_chain_head() {
    let (r, ledger) = recorder();
    for chain in ["identity", "key", "rulebook"] {
        block_on(r.statement_accepted(
            h(chain),
            h("id"),
            "connect_key",
            None,
            Some(head(chain, 3)),
        ))
        .unwrap();
    }
    for (rec, _) in ledger.records() {
        assert!(matches!(
            &rec.body,
            RecordBody::StatementAccepted {
                head: Some(RecordHead { seq: 3, .. }),
                ..
            }
        ));
        verify_record(&rec, &test_pin(&key(), PCR0)).unwrap();
    }
}

#[test]
fn formats_17_3_malformed_head_is_refused() {
    let (r, ledger) = recorder();
    for bad in [
        head("tenant", 1),
        head("identity", 0),
        RecordHead {
            chain: "key".into(),
            id: Hash32("X".into()),
            seq: 1,
        },
    ] {
        let res = block_on(r.statement_accepted(h("s"), h("id"), "connect_key", None, Some(bad)));
        assert!(matches!(res, Err(RecordError::Invalid(_))));
    }
    assert!(ledger.records().is_empty());
}

#[test]
fn formats_8_pb_formats_vector_verifies_against_its_pin() {
    // The copy published in pb-formats (contracts-v0.5) must verify with this crate.
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../pb-formats/vectors/record.kms_call.signed.json"
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let rec: BoxRecord = serde_json::from_value(v["object"].clone()).unwrap();
    let pin = pb_formats::record::PinnedRecordKey {
        pcr0: rec.box_pcr0.clone(),
        record_key_id: Hash32(v["record_key_id"].as_str().unwrap().into()),
        record_public_key: B64u(v["public_key_b64u"].as_str().unwrap().into()),
        attestation_sha256: h("vector"),
        pinned_at: 0,
    };
    verify_record(&rec, &pin).unwrap();
}

/// FORMATS §71.146: the published read-grant vector verifies; the tampered grant and the wrong prefix do not.
#[test]
fn formats_71_146_read_grant_vector_verifies() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../pb-formats/vectors/record.read_grant.signed.json"
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let pk = B64u(v["public_key_b64u"].as_str().unwrap().into())
        .decode()
        .unwrap();
    let g: pb_formats::record::LedgerReadGrant =
        serde_json::from_value(v["object"].clone()).unwrap();
    assert!(g.shape_ok());
    assert_eq!(g.record_key_id.0, v["record_key_id"].as_str().unwrap());
    assert_eq!(
        g.signing_bytes().unwrap(),
        v["signing_bytes"].as_str().unwrap().as_bytes()
    );
    assert!(box_records::verify_read_grant(&pk, &g));
    let t: pb_formats::record::LedgerReadGrant =
        serde_json::from_value(v["tampered_object"].clone()).unwrap();
    assert!(!box_records::verify_read_grant(&pk, &t));
    let sig = g.sig.as_ref().unwrap().decode().unwrap();
    assert!(!box_records::verify_ml_dsa_65(
        &pk,
        v["wrong_prefix_signing_bytes"].as_str().unwrap().as_bytes(),
        &sig
    ));
    // A grant of the wrong shape is never signed.
    let mut bad = g.clone();
    bad.streams.retain(|s| s.starts_with("tenant:"));
    let key = box_records::RecordKey::from_seed(&[7u8; 32]).unwrap();
    assert!(key.sign_read_grant(&mut bad).is_err());
}

/// FORMATS §71.149: the vector's paged grant verifies with its `before`; a changed `before` value does not.
#[test]
fn formats_71_149_paged_read_grant_vector_verifies() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../pb-formats/vectors/record.read_grant.signed.json"
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let pk = B64u(v["public_key_b64u"].as_str().unwrap().into())
        .decode()
        .unwrap();
    let g: pb_formats::record::LedgerReadGrant =
        serde_json::from_value(v["paged_object"].clone()).unwrap();
    assert!(g.shape_ok() && g.before.is_some());
    assert_eq!(
        g.signing_bytes().unwrap(),
        v["paged_signing_bytes"].as_str().unwrap().as_bytes()
    );
    assert!(box_records::verify_read_grant(&pk, &g));
    let t: pb_formats::record::LedgerReadGrant =
        serde_json::from_value(v["paged_tampered_object"].clone()).unwrap();
    assert!(!box_records::verify_read_grant(&pk, &t));
}
