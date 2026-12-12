//! contracts-v0.22: key checks name the API key and KeyRecord seq they verified (FORMATS 39.4).

use box_records::testing::{block_on, test_pin, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::keys::KeyVerification;
use pb_formats::record::RecordBody;
use pb_formats::Hash32;
use std::sync::Arc;

const SEED: [u8; 32] = [7u8; 32];
const PCR0: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

fn h(s: &str) -> Hash32 {
    Hash32::of(s.as_bytes())
}

fn recorder() -> (Recorder<Arc<MemoryLedger>, FixedClock>, Arc<MemoryLedger>) {
    let ledger = Arc::new(MemoryLedger::new());
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        ledger.clone(),
        FixedClock::at(1),
    )
    .unwrap();
    (r, ledger)
}

fn kv() -> KeyVerification {
    KeyVerification {
        source_ip_refused: false,
        trade_only: true,
        withdrawals_disabled: true,
        ip_restricted: Some(true),
        ip_locked_to: vec!["203.0.113.7".into()],
        checked_at: 1,
    }
}

#[test]
fn formats_39_4_key_check_names_the_api_key_and_seq_it_verified() {
    let (r, ledger) = recorder();
    block_on(r.key_check(h("key"), kv(), "XBAPIKEY-A", 3, None)).unwrap();
    let rec = &ledger.records()[0].0;
    assert!(matches!(
        &rec.body,
        RecordBody::KeyCheck { exchange_key_id, checked_seq: 3, .. } if exchange_key_id == "XBAPIKEY-A"
    ));
    verify_record(rec, &test_pin(&RecordKey::from_seed(&SEED).unwrap(), PCR0)).unwrap();
    // Both are signed: swapping in key B or another seq breaks the signature.
    for edit in [0, 1] {
        let mut t = rec.clone();
        if let RecordBody::KeyCheck {
            exchange_key_id,
            checked_seq,
            ..
        } = &mut t.body
        {
            if edit == 0 {
                *exchange_key_id = "XBAPIKEY-B".into();
            } else {
                *checked_seq = 4;
            }
        }
        assert_eq!(
            verify_record(&t, &test_pin(&RecordKey::from_seed(&SEED).unwrap(), PCR0)),
            Err(VerifyError::BadSignature)
        );
    }
}

#[test]
fn formats_39_4_key_check_without_a_real_key_or_seq_is_refused() {
    let (r, ledger) = recorder();
    for (exchange_key_id, seq) in [("", 1u64), ("XBAPIKEY-A", 0), ("bad\nid", 1)] {
        assert!(matches!(
            block_on(r.key_check(h("key"), kv(), exchange_key_id, seq, None)),
            Err(RecordError::Invalid(_))
        ));
    }
    assert!(ledger.records().is_empty());
}

#[test]
fn formats_39_4_exchange_key_id_is_bounded_to_256_bytes_without_control_characters() {
    let (r, ledger) = recorder();
    block_on(r.key_check(h("key"), kv(), &"a".repeat(256), 1, None)).unwrap();
    for bad in [
        "a".repeat(257),
        "tab\there".into(),
        "nul\0".into(),
        "esc\u{1b}".into(),
    ] {
        assert!(
            matches!(
                block_on(r.key_check(h("key"), kv(), &bad, 1, None)),
                Err(RecordError::Invalid(_))
            ),
            "{bad:?}"
        );
    }
    assert_eq!(ledger.records().len(), 1);
}

#[test]
fn formats_39_4_readers_refuse_a_signed_key_check_with_seq_zero() {
    let (r, ledger) = recorder();
    block_on(r.key_check(h("key"), kv(), "XBAPIKEY-A", 1, None)).unwrap();
    let key = RecordKey::from_seed(&SEED).unwrap();
    let mut rec = ledger.records()[0].0.clone();
    if let RecordBody::KeyCheck { checked_seq, .. } = &mut rec.body {
        *checked_seq = 0;
    }
    rec.sig = pb_formats::B64u(String::new());
    rec.sig = pb_formats::B64u::encode(
        &box_records::testing::sign_raw(&key, &rec.signing_bytes().unwrap()).unwrap(),
    );
    assert!(matches!(
        verify_record(&rec, &test_pin(&key, PCR0)),
        Err(VerifyError::Invalid(_))
    ));
}
