//! Negatives added after the test and security reviews (7 Dec). Each test names the
//! FORMATS / SPEC rule it covers.

use box_records::testing::{block_on, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::keys::KeyVerification;
use pb_formats::order::{OrderRequest, OrderType, RefusalReason, Side};
use pb_formats::record::{BoxRecord, Decision, KmsOp, RecordBody};
use pb_formats::{Decimal, Exchange, Hash32, FORMAT_VERSION};
use std::sync::Arc;

/// A rule-book KMS key ARN (FORMATS 71.14).
const RB_ARN: &str =
    "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

const SEED: [u8; 32] = [7u8; 32];
const PCR0: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const REQ: &str = "11111111-2222-3333-4444-555555555555";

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

fn order() -> OrderRequest {
    OrderRequest {
        v: FORMAT_VERSION,
        request_id: "pb-1".into(),
        tenant: h("tenant"),
        key_ref: h("key"),
        rulebook_version_seen: 1,
        exchange: Exchange::Binance,
        symbol: "BTCUSDT".into(),
        side: Side::Buy,
        order_type: OrderType::Market,
        qty: Decimal("1".into()),
        price: None,
        leverage: None,
        reduce_only: false,
        time_in_force: None,
        margin_mode: None,
        trigger: None,
        take_profit: None,
        stop_loss: None,
        change: None,
    }
}

/// Re-sign a modified record with the real key, so only the shape rules can refuse it.
fn resign(mut rec: BoxRecord) -> BoxRecord {
    let k = RecordKey::from_seed(&SEED).unwrap();
    rec.sig = pb_formats::B64u(String::new());
    rec.sig = pb_formats::B64u::encode(
        &box_records::testing::sign_raw(&k, &rec.signing_bytes().unwrap()).unwrap(),
    );
    rec
}

fn pk() -> Vec<u8> {
    RecordKey::from_seed(&SEED).unwrap().public_key().to_vec()
}

fn good_order_record() -> BoxRecord {
    let (r, _) = recorder();
    block_on(r.order_decision(
        &order(),
        Some(h("id")),
        1,
        Decision::Approved {
            notional_usd: Decimal("10".into()),
        },
    ))
    .unwrap()
    .record
}

fn invalid(rec: &BoxRecord) -> bool {
    matches!(
        verify_record_signature(rec, &pk()),
        Err(VerifyError::Invalid(_))
    )
}

// ---------- readers: streams and shape ----------

#[test]
fn formats_8_reader_refuses_invalid_stream_hashes() {
    let mut rec = good_order_record();
    rec.tenant = Some(Hash32("NOT-A-HASH".into()));
    assert!(invalid(&resign(rec)));
    let mut rec = good_order_record();
    rec.identity = Some(Hash32("A".repeat(64)));
    assert!(invalid(&resign(rec)));
}

#[test]
fn spec_proof_ledger_reader_refuses_record_filed_in_wrong_stream() {
    let mut rec = good_order_record();
    rec.tenant = Some(h("other tenant"));
    assert!(invalid(&resign(rec)));
    let mut rec = good_order_record();
    rec.tenant = None;
    assert!(invalid(&resign(rec)));

    let (r, ledger) = recorder();
    block_on(r.enforcing_version(h("tenant"), 2, h("rb"), RB_ARN.into())).unwrap();
    block_on(r.statement_accepted(h("st"), h("id"), "connect_key", None, None)).unwrap();
    let recs: Vec<BoxRecord> = ledger.records().into_iter().map(|(r, _)| r).collect();
    let mut ev = recs[0].clone();
    ev.tenant = Some(h("other"));
    assert!(invalid(&resign(ev)));
    let mut st = recs[1].clone();
    st.identity = Some(h("other"));
    assert!(invalid(&resign(st)));
}

#[test]
fn spec_proof_ledger_recorder_refuses_to_file_a_record_in_another_stream() {
    let (r, ledger) = recorder();
    let body = RecordBody::EnforcingVersion {
        tenant: h("tenant"),
        version: 1,
        rulebook_hash: h("rb"),
        rulebook_kms_key_arn: Some(RB_ARN.into()),
    };
    assert!(matches!(
        block_on(r.commit(Some(h("other")), None, body)),
        Err(RecordError::Invalid(_))
    ));
    let body = RecordBody::StatementAccepted {
        statement_hash: h("s"),
        identity: h("id"),
        statement_kind: "k".into(),
        head: None,
        backfilled: false,
    };
    assert!(matches!(
        block_on(r.commit(None, Some(h("other")), body)),
        Err(RecordError::Invalid(_))
    ));
    assert!(ledger.records().is_empty());
}

#[test]
fn spec_box_checks_1_reader_refuses_startup_pcr0_mismatch() {
    let (r, ledger) = recorder();
    block_on(r.startup(5, None, false)).unwrap();
    let mut rec = ledger.records()[0].0.clone();
    verify_record_signature(&rec, &pk()).unwrap();
    rec.body = RecordBody::Startup {
        pcr0: "c".repeat(96),
        activation_seq: 5,
        prev_boot_id: None,
        prev_last_seq: None,
        prev_verified: false,
    };
    assert!(invalid(&resign(rec)));
    // And the recorder cannot be asked to write one.
    let body = RecordBody::Startup {
        pcr0: "c".repeat(96),
        activation_seq: 5,
        prev_boot_id: None,
        prev_last_seq: None,
        prev_verified: false,
    };
    assert!(matches!(
        block_on(r.commit(None, None, body)),
        Err(RecordError::Invalid(_))
    ));
}

#[test]
fn spec_watchers_reader_refuses_signed_kms_call_without_usable_request_id() {
    let (r, ledger) = recorder();
    block_on(r.kms_call(
        KmsOp::Sign,
        Some(h("key")),
        REQ,
        "00112233445566778899aabbccddeeff",
        None,
        None,
        None,
    ))
    .unwrap();
    let good = ledger.records()[0].0.clone();
    for bad in [
        // "" is a lost answer, valid since v0.27 (FORMATS 61.1; see tests/v027.rs).
        "11111111-2222-3333-4444-55555555555A",
        "11111111222233334444555555555555",
    ] {
        let mut rec = good.clone();
        if let RecordBody::KmsCall { aws_request_id, .. } = &mut rec.body {
            *aws_request_id = bad.into();
        }
        assert!(invalid(&resign(rec)), "{bad:?}");
    }
}

#[test]
fn formats_1_unknown_version_zero_is_refused() {
    let mut rec = good_order_record();
    rec.v = 0;
    assert_eq!(
        verify_record_signature(&rec, &pk()),
        Err(VerifyError::UnknownVersion(0))
    );
}

#[test]
fn formats_8_bit_flipped_signature_is_refused() {
    let rec = good_order_record();
    let mut sig = rec.sig.decode().unwrap();
    sig[100] ^= 1;
    let mut t = rec.clone();
    t.sig = pb_formats::B64u::encode(&sig);
    assert_eq!(
        verify_record_signature(&t, &pk()),
        Err(VerifyError::BadSignature)
    );
    // Tampering identity or PCR0 (to another valid value) breaks the signature too.
    let mut t = rec.clone();
    t.identity = Some(h("other"));
    assert_eq!(
        verify_record_signature(&t, &pk()),
        Err(VerifyError::BadSignature)
    );
    let mut t = rec;
    t.box_pcr0 = "b".repeat(96);
    assert_eq!(
        verify_record_signature(&t, &pk()),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn spec_proof_ledger_replayed_record_keeps_its_hash_so_the_ledger_deduplicates() {
    // Replay of a whole record is harmless: identical hash (ledger de-duplicates) and identical seq
    // (check_sequences ignores identical copies). Replay of a *statement* is refused by the
    // statement verifier (box-rulebook / keys-passkeys) from these StatementAccepted records
    // (FORMATS 13.2); that check is not this crate's.
    let rec = good_order_record();
    let replay: BoxRecord =
        serde_json::from_slice(&pb_formats::canonical::canonical_bytes(&rec).unwrap()).unwrap();
    assert_eq!(replay.hash().unwrap(), rec.hash().unwrap());
    verify_record_signature(&replay, &pk()).unwrap();
    assert!(check_sequences([&rec, &replay]).is_empty());
}

// ---------- recorder: ledger down for every record kind ----------

#[test]
fn spec_proof_ledger_every_record_kind_refuses_when_ledger_unreachable() {
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    let kv = KeyVerification {
        source_ip_refused: false,
        trade_only: true,
        withdrawals_disabled: true,
        ip_restricted: Some(true),
        ip_locked_to: vec!["203.0.113.7".into()],
        checked_at: 1,
    };
    let results = vec![
        block_on(r.startup(1, None, false)),
        block_on(r.kms_call(
            KmsOp::GenerateMac,
            Some(h("key")),
            REQ,
            "00112233445566778899aabbccddeeff",
            None,
            None,
            None,
        )),
        block_on(r.order_decision(
            &order(),
            None,
            1,
            Decision::Approved {
                notional_usd: Decimal("1".into()),
            },
        )),
        block_on(r.order_decision(
            &order(),
            None,
            1,
            Decision::Sent {
                exchange_order_id: "e".into(),
            },
        )),
        block_on(r.balance(h("key"), "USDT", Decimal("1".into()), None)),
        block_on(r.key_check(h("key"), kv, "XBAPIKEY-EXAMPLE", 1, None)),
        block_on(r.statement_accepted(h("s"), h("id"), "connect_key", None, None)),
        block_on(r.enforcing_version(h("tenant"), 1, h("rb"), RB_ARN.into())),
    ];
    for res in results {
        let e = res.unwrap_err();
        assert!(matches!(e, RecordError::Ledger { .. }), "{e:?}");
        assert_eq!(e.refusal(), RefusalReason::LedgerUnavailable);
    }
}

// ---------- validation boundaries ----------

#[test]
fn spec_watchers_aws_request_id_must_be_a_lowercase_uuid() {
    let (r, ledger) = recorder();
    let kms = |id: &str| {
        block_on(r.kms_call(
            KmsOp::Sign,
            Some(h("key")),
            id,
            "00112233445566778899aabbccddeeff",
            None,
            None,
            None,
        ))
    };
    assert!(kms(REQ).is_ok());
    for bad in [
        "11111111-2222-3333-4444-55555555555",   // 35
        "11111111-2222-3333-4444-5555555555555", // 37
        "ABCDEF12-2222-3333-4444-555555555555",  // upper case
        "11111111_2222_3333_4444_555555555555",
        "g1111111-2222-3333-4444-555555555555",
    ] {
        let e = kms(bad).unwrap_err();
        assert!(matches!(e, RecordError::Invalid(_)), "{bad:?}");
        assert_eq!(e.refusal(), RefusalReason::Internal);
    }
    assert_eq!(ledger.records().len(), 1);
}

#[test]
fn spec_watchers_signing_kms_calls_must_name_the_key() {
    let (r, _) = recorder();
    for op in [KmsOp::Sign, KmsOp::GenerateMac] {
        assert!(matches!(
            block_on(r.kms_call(
                op,
                None,
                REQ,
                "00112233445566778899aabbccddeeff",
                None,
                None,
                None
            )),
            Err(RecordError::Invalid(_))
        ));
    }
    // Box-level calls (unsealing) carry no client key.
    block_on(r.kms_call(
        KmsOp::Decrypt,
        None,
        REQ,
        "00112233445566778899aabbccddeeff",
        None,
        None,
        None,
    ))
    .unwrap();
}

#[test]
fn text_fields_length_boundary() {
    let (r, _) = recorder();
    let ok = "a".repeat(256);
    let too_long = "a".repeat(257);
    block_on(r.balance(h("key"), &ok, Decimal("1".into()), None)).unwrap();
    assert!(matches!(
        block_on(r.balance(h("key"), &too_long, Decimal("1".into()), None)),
        Err(RecordError::Invalid(_))
    ));
    assert!(matches!(
        block_on(r.balance(h("key"), "US\nDT", Decimal("1".into()), None)),
        Err(RecordError::Invalid(_))
    ));
}

#[test]
fn formats_12_refusal_free_text_is_short_and_printable() {
    let (r, ledger) = recorder();
    let refuse =
        |refusal| block_on(r.order_decision(&order(), None, 1, Decision::Refused { refusal }));
    refuse(RefusalReason::ExchangeRejected {
        code: "10001".into(),
    })
    .unwrap();
    refuse(RefusalReason::Malformed {
        detail: "qty not a decimal".into(),
    })
    .unwrap();
    for bad in [
        RefusalReason::Malformed {
            detail: "x".repeat(65),
        },
        RefusalReason::Malformed {
            detail: "line\nbreak".into(),
        },
        RefusalReason::ExchangeRejected { code: "é".into() },
    ] {
        assert!(matches!(refuse(bad), Err(RecordError::Invalid(_))));
    }
    assert_eq!(ledger.records().len(), 2);
}

#[test]
fn key_check_ips_must_be_ip_addresses() {
    let (r, _) = recorder();
    let kv = |ips: Vec<&str>| KeyVerification {
        source_ip_refused: false,
        trade_only: true,
        withdrawals_disabled: true,
        ip_restricted: Some(true),
        ip_locked_to: ips.into_iter().map(String::from).collect(),
        checked_at: 1,
    };
    block_on(r.key_check(
        h("key"),
        kv(vec!["203.0.113.7", "2001:db8::1"]),
        "XBAPIKEY-EXAMPLE",
        1,
        None,
    ))
    .unwrap();
    assert!(matches!(
        block_on(r.key_check(h("key"), kv(vec!["not an ip"]), "XBAPIKEY-EXAMPLE", 1, None)),
        Err(RecordError::Invalid(_))
    ));
    assert!(matches!(
        block_on(r.key_check(Hash32("x".into()), kv(vec![]), "XBAPIKEY-EXAMPLE", 1, None)),
        Err(RecordError::Invalid(_))
    ));
}

#[test]
fn bad_hashes_are_refused_with_invalid() {
    let (r, ledger) = recorder();
    let upper = Hash32("A".repeat(64));
    let e = block_on(r.statement_accepted(upper.clone(), h("id"), "connect_key", None, None))
        .unwrap_err();
    assert!(matches!(e, RecordError::Invalid(_)));
    assert_eq!(e.refusal(), RefusalReason::Internal);
    assert!(matches!(
        block_on(r.enforcing_version(upper.clone(), 1, h("rb"), RB_ARN.into())),
        Err(RecordError::Invalid(_))
    ));
    assert!(matches!(
        block_on(r.enforcing_version(h("t"), 1, upper, RB_ARN.into())),
        Err(RecordError::Invalid(_))
    ));
    assert!(ledger.records().is_empty());
}

// ---------- test-util ----------

#[test]
#[should_panic(expected = "future not ready")]
fn block_on_panics_instead_of_hanging() {
    block_on(std::future::pending::<()>());
}
