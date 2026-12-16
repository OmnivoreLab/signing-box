//! box-records tests. Each test names the SPEC / FORMATS rule it covers.
//! SPEC = SPEC.md; FORMATS = crates/pb-formats/FORMATS.md.

use box_records::testing::{block_on, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::keys::KeyVerification;
use pb_formats::order::{OrderOutcome, OrderRequest, OrderType, RefusalReason, Side};
use pb_formats::record::{BoxRecord, Decision, KmsOp, RecordBody};
use pb_formats::{B64u, Decimal, Exchange, Hash32, FORMAT_VERSION};
use std::sync::Arc;

/// A rule-book KMS key ARN (FORMATS 71.14).
const RB_ARN: &str =
    "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

const SEED: [u8; 32] = [7u8; 32];
const PCR0: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const T0: i64 = 1_796_600_000_123;

fn h(s: &str) -> Hash32 {
    Hash32::of(s.as_bytes())
}

fn recorder() -> (Recorder<Arc<MemoryLedger>, FixedClock>, Arc<MemoryLedger>) {
    let ledger = Arc::new(MemoryLedger::new());
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        ledger.clone(),
        FixedClock::at(T0),
    )
    .unwrap();
    (r, ledger)
}

fn order() -> OrderRequest {
    OrderRequest {
        v: FORMAT_VERSION,
        request_id: "pb-7f3a91".into(),
        tenant: h("tenant"),
        key_ref: h("arn:aws:kms:eu-central-1:000000000000:key/test"),
        rulebook_version_seen: 3,
        exchange: Exchange::Bybit,
        symbol: "BTCUSDT".into(),
        side: Side::Buy,
        order_type: OrderType::Limit,
        qty: Decimal("0.01".into()),
        price: Some(Decimal("50000".into())),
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

fn kms(r: &Recorder<Arc<MemoryLedger>, FixedClock>, id: &str) -> Result<Committed, RecordError> {
    block_on(r.kms_call(
        KmsOp::GenerateMac,
        Some(h("key")),
        id,
        "00112233445566778899aabbccddeeff",
        Some("pb-7f3a91"),
        Some(h("tenant")),
        None,
    ))
}

// ---------- record key ----------

#[test]
fn spec_box_keys_record_key_is_ml_dsa_65_and_rebuilds_from_sealed_seed() {
    // SPEC "Its keys": record-signing key ML-DSA-65, sealed (seed hand-off to box-attest-seal).
    let a = RecordKey::from_seed(&SEED).unwrap();
    let b = RecordKey::from_seed(&SEED).unwrap();
    assert_eq!(a.public_key().len(), ML_DSA_65_PUBLIC_KEY_LEN);
    assert_eq!(a.public_key(), b.public_key());
    // FORMATS 2: record_key_id = SHA-256(public key bytes).
    assert_eq!(*a.record_key_id(), Hash32::of(a.public_key()));
}

#[test]
fn spec_box_keys_new_key_per_box_version_differs() {
    // box-attest-seal draws a fresh seed per box version; different seeds → different keys and ids.
    let a = RecordKey::from_seed(&SEED).unwrap();
    let b = RecordKey::from_seed(&[8u8; 32]).unwrap();
    assert_ne!(a.public_key(), b.public_key());
    assert_ne!(a.record_key_id(), b.record_key_id());
}

#[test]
fn record_key_debug_shows_only_the_key_id() {
    let k = RecordKey::from_seed(&SEED).unwrap();
    assert_eq!(
        format!("{k:?}"),
        format!(
            "RecordKey {{ record_key_id: {:?}, .. }}",
            k.record_key_id().0
        )
    );
}

#[test]
fn formats_7_ml_dsa_signatures_verify_and_reject_wrong_message_or_key() {
    let k = RecordKey::from_seed(&SEED).unwrap();
    let other = RecordKey::from_seed(&[8u8; 32]).unwrap();
    let sig = box_records::testing::sign_raw(&k, b"msg").unwrap();
    assert_eq!(sig.len(), ML_DSA_65_SIGNATURE_LEN);
    assert!(verify_ml_dsa_65(k.public_key(), b"msg", &sig));
    assert!(!verify_ml_dsa_65(k.public_key(), b"msh", &sig));
    assert!(!verify_ml_dsa_65(other.public_key(), b"msg", &sig));
    assert!(!verify_ml_dsa_65(
        k.public_key(),
        b"msg",
        &sig[..sig.len() - 1]
    ));
    assert!(!verify_ml_dsa_65(&k.public_key()[1..], b"msg", &sig));
}

// ---------- signing and verifying records ----------

#[test]
fn formats_8_record_signed_over_signing_bytes_with_empty_sig() {
    let (r, _) = recorder();
    let c = kms(&r, "11111111-2222-3333-4444-555555555555").unwrap();
    let mut unsigned = c.record.clone();
    unsigned.sig = B64u(String::new());
    assert_eq!(
        c.record.signing_bytes().unwrap(),
        pb_formats::canonical::canonical_bytes(&unsigned).unwrap()
    );
    assert!(verify_ml_dsa_65(
        r.record_public_key(),
        &c.record.signing_bytes().unwrap(),
        &c.record.sig.decode().unwrap()
    ));
    verify_record_signature(&c.record, r.record_public_key()).unwrap();
    let pin = box_records::testing::test_pin(&RecordKey::from_seed(&SEED).unwrap(), PCR0);
    verify_record(&c.record, &pin).unwrap();
    assert_eq!(c.record.at, T0);
    assert_eq!(c.record.box_pcr0, PCR0);
    assert_eq!(c.record_hash, c.record.hash().unwrap());
}

#[test]
fn formats_8_tampered_record_is_refused() {
    let (r, _) = recorder();
    let c = kms(&r, "11111111-2222-3333-4444-555555555555").unwrap();
    let pk = r.record_public_key();

    let mut t = c.record.clone();
    if let RecordBody::KmsCall { aws_request_id, .. } = &mut t.body {
        *aws_request_id = "99999999-2222-3333-4444-555555555555".into();
    }
    assert_eq!(
        verify_record_signature(&t, pk),
        Err(VerifyError::BadSignature)
    );

    let mut t = c.record.clone();
    t.at += 1;
    assert_eq!(
        verify_record_signature(&t, pk),
        Err(VerifyError::BadSignature)
    );

    let mut t = c.record.clone();
    t.tenant = Some(h("other tenant"));
    assert_eq!(
        verify_record_signature(&t, pk),
        Err(VerifyError::BadSignature)
    );

    let mut t = c.record.clone();
    t.sig = B64u("not base64!".into());
    assert_eq!(
        verify_record_signature(&t, pk),
        Err(VerifyError::BadSignature)
    );

    let mut t = c.record.clone();
    t.sig = B64u(String::new());
    assert_eq!(
        verify_record_signature(&t, pk),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn formats_8_forged_record_with_claimed_key_id_is_refused() {
    // PB stores records but can never forge them (SPEC "Proof Ledger").
    let (r, _) = recorder();
    let attacker = Recorder::with_clock(
        RecordKey::from_seed(&[9u8; 32]).unwrap(),
        PCR0.into(),
        MemoryLedger::new(),
        FixedClock::at(T0),
    )
    .unwrap();
    let mut forged = block_on(attacker.commit(
        Some(h("tenant")),
        None,
        RecordBody::Balance {
            key_ref: h("key"),
            asset: "USDT".into(),
            amount: Decimal("100".into()),
        },
    ))
    .unwrap()
    .record;
    // Wrong key id → WrongKey.
    assert_eq!(
        verify_record_signature(&forged, r.record_public_key()),
        Err(VerifyError::WrongKey)
    );
    // Claim the real box's key id → signature fails.
    forged.record_key_id = r.record_key_id().clone();
    assert_eq!(
        verify_record_signature(&forged, r.record_public_key()),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn formats_1_unknown_version_is_refused() {
    let (r, _) = recorder();
    let mut rec = kms(&r, "11111111-2222-3333-4444-555555555555")
        .unwrap()
        .record;
    rec.v = 2;
    assert_eq!(
        verify_record_signature(&rec, r.record_public_key()),
        Err(VerifyError::UnknownVersion(2))
    );
}

#[test]
fn spec_box_checks_1_record_from_other_box_version_is_refused_by_pinned_reader() {
    let (r, _) = recorder();
    let rec = kms(&r, "11111111-2222-3333-4444-555555555555")
        .unwrap()
        .record;
    let other_pcr = "b".repeat(96);
    let pin = box_records::testing::test_pin(&RecordKey::from_seed(&SEED).unwrap(), &other_pcr);
    assert_eq!(verify_record(&rec, &pin), Err(VerifyError::WrongBox));
    let _ = r;
}

#[test]
fn spec_box_checks_1_debug_mode_box_never_records() {
    // SPEC "Checks the box runs" 1: a debug-mode box (all-zero fingerprint) gets nothing.
    let zeros = "0".repeat(96);
    let e = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        zeros.clone(),
        MemoryLedger::new(),
        FixedClock::at(T0),
    )
    .err()
    .unwrap();
    assert!(matches!(e, RecordError::Invalid(_)));
    assert!(Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        "A".repeat(96),
        MemoryLedger::new(),
        FixedClock::at(T0)
    )
    .is_err());
    assert!(Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        "a".repeat(95),
        MemoryLedger::new(),
        FixedClock::at(T0)
    )
    .is_err());

    // A record claiming an all-zero PCR0 is refused by readers even if correctly signed.
    let (r, _) = recorder();
    let k = RecordKey::from_seed(&SEED).unwrap();
    let mut rec = kms(&r, "11111111-2222-3333-4444-555555555555")
        .unwrap()
        .record;
    rec.box_pcr0 = zeros;
    rec.sig =
        B64u::encode(&box_records::testing::sign_raw(&k, &rec.signing_bytes().unwrap()).unwrap());
    assert!(matches!(
        verify_record_signature(&rec, k.public_key()),
        Err(VerifyError::Invalid(_))
    ));
}

#[test]
fn ml_dsa_signing_is_hedged_and_both_signatures_verify() {
    let k = RecordKey::from_seed(&SEED).unwrap();
    let a = box_records::testing::sign_raw(&k, b"same bytes").unwrap();
    let b = box_records::testing::sign_raw(&k, b"same bytes").unwrap();
    assert_ne!(a, b, "hedged signing");
    assert!(verify_ml_dsa_65(k.public_key(), b"same bytes", &a));
    assert!(verify_ml_dsa_65(k.public_key(), b"same bytes", &b));
}

// ---------- the ledger gate ----------

#[test]
fn formats_8_failed_ledger_write_refuses_with_ledger_unavailable() {
    // FORMATS 8 / SPEC "Proof Ledger": a failed write fails the action.
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    let e = kms(&r, "11111111-2222-3333-4444-555555555555").unwrap_err();
    assert_eq!(e.refusal(), RefusalReason::LedgerUnavailable);
    assert!(matches!(e, RecordError::Ledger { .. }));
    // The signed record never leaves the recorder through the error; it stays queued.
    assert!(!format!("{e:?}").contains("sig"));
    assert_eq!(r.pending_len(), 1);

    let e = block_on(r.order_decision(
        &order(),
        None,
        3,
        Decision::Sent {
            exchange_order_id: "x1".into(),
        },
    ))
    .unwrap_err();
    assert_eq!(e.refusal(), RefusalReason::LedgerUnavailable);

    // Both failed records stay queued (FORMATS 14: no permanent seq gap) and land first once the
    // ledger is back.
    assert_eq!(r.pending_len(), 2);
    ledger.set_failing(false);
    // The box timer retries the queue (commit itself backs off right after an outage).
    assert_eq!(block_on(r.flush_pending()).unwrap(), 2);
    kms(&r, "11111111-2222-3333-4444-555555555555").unwrap();
    assert_eq!(r.pending_len(), 0);
    let seqs: Vec<u64> = ledger.records().iter().map(|(rec, _)| rec.seq).collect();
    assert_eq!(seqs, vec![1, 2, 3]);
}

#[test]
fn formats_8_committed_record_is_exactly_what_the_ledger_received() {
    let (r, ledger) = recorder();
    let c = kms(&r, "11111111-2222-3333-4444-555555555555").unwrap();
    let got = ledger.records();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, c.record);
    assert_eq!(got[0].1, c.record_hash);
}

// ---------- KMS call records ----------

#[test]
fn spec_exchange_keys_every_kms_call_recorded_with_aws_request_id() {
    let (r, ledger) = recorder();
    for (i, op) in [
        KmsOp::Sign,
        KmsOp::GenerateMac,
        KmsOp::Decrypt,
        KmsOp::GenerateDataKey,
        KmsOp::ImportKeyMaterial,
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("11111111-2222-3333-4444-55555555555{i}");
        let c = block_on(r.kms_call(
            op,
            Some(h("key")),
            &id,
            "00112233445566778899aabbccddeeff",
            None,
            None,
            None,
        ))
        .unwrap();
        match &c.record.body {
            RecordBody::KmsCall {
                op: got,
                aws_request_id,
                ..
            } => {
                assert_eq!(*got, op);
                assert_eq!(*aws_request_id, id);
            }
            _ => panic!("wrong kind"),
        }
    }
    assert_eq!(ledger.records().len(), 5);
}

#[test]
fn spec_watchers_kms_call_without_usable_request_id_is_refused_and_not_written() {
    // A request id that is present must be AWS's (SPEC "Watchers"); empty is allowed only as a
    // lost answer, matched by nonce (FORMATS 61.1, tested in v027).
    let (r, ledger) = recorder();
    for bad in [" ", "abc def", "id\n", &"a".repeat(129), "../../x", "ü"] {
        let e = kms(&r, bad).unwrap_err();
        assert!(matches!(e, RecordError::Invalid(_)), "{bad:?}");
        assert_eq!(e.refusal(), RefusalReason::Internal);
    }
    assert!(ledger.records().is_empty());
}

#[test]
fn kms_call_with_malformed_key_ref_is_refused() {
    let (r, ledger) = recorder();
    let e = block_on(r.kms_call(
        KmsOp::Sign,
        Some(Hash32("xyz".into())),
        "11111111-2222-3333-4444-555555555555",
        "00112233445566778899aabbccddeeff",
        None,
        None,
        None,
    ))
    .unwrap_err();
    assert!(matches!(e, RecordError::Invalid(_)));
    assert!(ledger.records().is_empty());
}

// ---------- order decisions ----------

#[test]
fn spec_proof_ledger_order_sent_record_and_response_share_record_hash() {
    let (r, ledger) = recorder();
    let o = order();
    let owner = h("identity");
    let c = block_on(r.order_decision(
        &o,
        Some(owner.clone()),
        3,
        Decision::Sent {
            exchange_order_id: "ex-1".into(),
        },
    ))
    .unwrap();
    match &c.record.body {
        RecordBody::OrderDecision {
            request_id,
            tenant,
            key_ref,
            rulebook_version,
            order_hash,
            ..
        } => {
            assert_eq!(request_id, "pb-7f3a91");
            assert_eq!(*tenant, o.tenant);
            assert_eq!(*key_ref, o.key_ref);
            assert_eq!(*rulebook_version, 3);
            assert_eq!(
                *order_hash,
                pb_formats::canonical::canonical_hash(&o).unwrap()
            );
        }
        _ => panic!("wrong kind"),
    }
    // Streams: tenant and client (SPEC "Proof Ledger" structure).
    assert_eq!(c.record.tenant, Some(o.tenant.clone()));
    assert_eq!(c.record.identity, Some(owner));
    let resp = c.order_response().unwrap();
    assert_eq!(resp.record_hash, c.record_hash);
    assert_eq!(resp.request_id, o.request_id);
    assert_eq!(
        resp.outcome,
        OrderOutcome::Sent {
            exchange_order_id: "ex-1".into()
        }
    );
    assert_eq!(ledger.records().len(), 1);
}

#[test]
fn spec_proof_ledger_order_refused_record_carries_reason() {
    let (r, _) = recorder();
    let c = block_on(r.order_decision(
        &order(),
        None,
        3,
        Decision::Refused {
            refusal: RefusalReason::OrderTooLarge,
        },
    ))
    .unwrap();
    assert_eq!(
        c.order_response().unwrap().outcome,
        OrderOutcome::Refused {
            refusal: RefusalReason::OrderTooLarge
        }
    );
    verify_record_signature(&c.record, r.record_public_key()).unwrap();
}

#[test]
fn order_decision_with_empty_exchange_order_id_or_request_id_is_refused() {
    let (r, ledger) = recorder();
    assert!(block_on(r.order_decision(
        &order(),
        None,
        3,
        Decision::Sent {
            exchange_order_id: String::new()
        }
    ))
    .is_err());
    let mut o = order();
    o.request_id = String::new();
    assert!(block_on(r.order_decision(
        &o,
        None,
        3,
        Decision::Refused {
            refusal: RefusalReason::Internal
        }
    ))
    .is_err());
    let mut o = order();
    o.tenant = Hash32("not-a-hash".into());
    assert!(block_on(r.order_decision(
        &o,
        None,
        3,
        Decision::Refused {
            refusal: RefusalReason::Internal
        }
    ))
    .is_err());
    assert!(ledger.records().is_empty());
}

#[test]
fn order_response_only_for_order_decisions() {
    let (r, _) = recorder();
    assert!(kms(&r, "11111111-2222-3333-4444-555555555555")
        .unwrap()
        .order_response()
        .is_none());
}

// ---------- other record kinds ----------

#[test]
fn spec_box_checks_5_balance_records_signed_and_amount_validated() {
    let (r, ledger) = recorder();
    let c =
        block_on(r.balance(h("key"), "USDT", Decimal("12.50".into()), Some(h("tenant")))).unwrap();
    verify_record_signature(&c.record, r.record_public_key()).unwrap();
    for bad in ["", "1.", ".5", "1e3", "NaN", "1,5"] {
        assert!(
            block_on(r.balance(h("key"), "USDT", Decimal(bad.into()), None)).is_err(),
            "{bad:?}"
        );
    }
    assert!(block_on(r.balance(h("key"), "", Decimal("1".into()), None)).is_err());
    assert_eq!(ledger.records().len(), 1);
}

#[test]
fn startup_key_check_statement_and_enforcing_version_records() {
    let (r, ledger) = recorder();
    let s = block_on(r.startup(42, None, false)).unwrap();
    assert_eq!(
        s.record.body,
        RecordBody::Startup {
            pcr0: PCR0.into(),
            activation_seq: 42,
            prev_boot_id: None,
            prev_last_seq: None,
            prev_verified: false
        }
    );

    let kv = KeyVerification {
        source_ip_refused: false,
        trade_only: true,
        withdrawals_disabled: true,
        ip_restricted: Some(true),
        ip_locked_to: vec!["203.0.113.7".into()],
        checked_at: T0,
    };
    block_on(r.key_check(h("key"), kv, "XBAPIKEY-EXAMPLE", 1, Some(h("identity")))).unwrap();

    let st =
        block_on(r.statement_accepted(h("statement"), h("identity"), "connect_key", None, None))
            .unwrap();
    assert_eq!(st.record.identity, Some(h("identity")));

    let ev = block_on(r.enforcing_version(h("tenant"), 4, h("rulebook"), RB_ARN.into())).unwrap();
    assert_eq!(ev.record.tenant, Some(h("tenant")));
    assert!(block_on(r.enforcing_version(h("tenant"), 0, h("rulebook"), RB_ARN.into())).is_err());

    for (rec, _) in ledger.records() {
        verify_record_signature(&rec, r.record_public_key()).unwrap();
    }
    assert_eq!(ledger.records().len(), 4);
}

#[test]
fn statement_with_bad_hash_is_refused() {
    let (r, ledger) = recorder();
    assert!(block_on(r.statement_accepted(
        Hash32("ABC".into()),
        h("identity"),
        "connect_key",
        None,
        None
    ))
    .is_err());
    assert!(block_on(r.statement_accepted(h("s"), h("identity"), "", None, None)).is_err());
    assert!(ledger.records().is_empty());
}

// ---------- shared vector ----------

#[test]
fn vector_record_kms_call_signed_verifies() {
    // FORMATS 8; cross-language vector (pb-ledger verifies the same file in Go).
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/vectors/record.kms_call.signed.json"
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    // FORMATS 61.8: the vector holds public values only; the test seed is SHA-256 of a fixed label.
    assert!(v.get("seed_hex").is_none(), "no seed in a committed vector");
    let seed: [u8; 32] = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        b"caphub box-records test vector record key",
    )
    .as_ref()
    .try_into()
    .unwrap();
    let key = RecordKey::from_seed(&seed).unwrap();
    let pk = B64u(v["public_key_b64u"].as_str().unwrap().into())
        .decode()
        .unwrap();
    assert_eq!(pk, key.public_key(), "seed → public key");
    assert_eq!(v["record_key_id"].as_str().unwrap(), key.record_key_id().0);
    let rec: BoxRecord = serde_json::from_value(v["object"].clone()).unwrap();
    assert_eq!(
        String::from_utf8(pb_formats::canonical::canonical_bytes(&rec).unwrap()).unwrap(),
        v["canonical"].as_str().unwrap()
    );
    assert_eq!(
        String::from_utf8(rec.signing_bytes().unwrap()).unwrap(),
        v["signing_bytes"].as_str().unwrap()
    );
    assert_eq!(
        Hash32::of(&rec.signing_bytes().unwrap()).0,
        v["signing_bytes_sha256"].as_str().unwrap()
    );
    assert_eq!(rec.hash().unwrap().0, v["record_hash"].as_str().unwrap());
    verify_record_signature(&rec, &pk).unwrap();
    let tampered: BoxRecord = serde_json::from_value(v["tampered_object"].clone()).unwrap();
    assert_eq!(
        verify_record_signature(&tampered, &pk),
        Err(VerifyError::BadSignature)
    );
}

/// A clock the test moves after the recorder is built.
struct Moving(Arc<FixedClock>);
impl Clock for Moving {
    fn now(&self) -> pb_formats::time::TrustedNow {
        self.0.now()
    }
}

struct NoPins;
impl PinVerifier for NoPins {
    fn pin_from_attestation(
        &self,
        _: &B64u,
        _: &B64u,
    ) -> Option<pb_formats::record::PinnedRecordKey> {
        None
    }
}

#[test]
fn formats_47_every_record_time_is_the_trusted_clock_at_signing() {
    // FORMATS 47, 67.15: `at` is read from Clock::now when each record is signed, never cached at
    // construction: the startup batch at T0, later records at T0 + the time that passed.
    let clock = Arc::new(FixedClock::at(T0));
    let ledger = Arc::new(MemoryLedger::new());
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        ledger.clone(),
        Moving(clock.clone()),
    )
    .unwrap();
    clock.advance(5);
    let calls = [UnsealCall {
        op: KmsOp::Decrypt,
        aws_request_id: "aaaaaaaa-2222-3333-4444-555555555555".into(),
        client_nonce: "00112233445566778899aabbccddeeff".into(),
    }];
    let input = StartInput {
        activation_seq: 9,
        latest: None,
        unseal_kms_calls: &calls,
    };
    block_on(r.start(input, &NoPins)).unwrap();
    let ats: Vec<_> = ledger.records().iter().map(|(x, _)| x.at).collect();
    assert_eq!(ats, vec![T0 + 5, T0 + 5], "Startup and its unseal call");
    clock.advance(1_000);
    let c = block_on(r.kms_call(
        KmsOp::GenerateMac,
        Some(h("key")),
        "bbbbbbbb-2222-3333-4444-555555555555",
        "00112233445566778899aabbccddeeff",
        Some("pb-7f3a91"),
        Some(h("tenant")),
        None,
    ))
    .unwrap();
    assert_eq!(c.record.at, T0 + 1_005);
}

#[test]
fn formats_71_14_enforcing_version_records_its_rule_book_key_arn() {
    let (r, ledger) = recorder();
    let ev = block_on(r.enforcing_version(h("tenant"), 4, h("rulebook"), RB_ARN.into())).unwrap();
    assert!(matches!(
        &ev.record.body,
        RecordBody::EnforcingVersion { rulebook_kms_key_arn: Some(a), .. } if a == RB_ARN
    ));
    // Not an ARN: refused before signing.
    for bad in ["", "arn:aws:kms:eu-central-1:1:key/x", "not-an-arn"] {
        assert!(
            matches!(
                block_on(r.enforcing_version(h("tenant"), 5, h("rulebook"), bad.into())),
                Err(RecordError::Invalid(_))
            ),
            "{bad}"
        );
    }
    // A new record without the ARN is refused, even through the generic commit.
    let none = RecordBody::EnforcingVersion {
        tenant: h("tenant"),
        version: 5,
        rulebook_hash: h("rulebook"),
        rulebook_kms_key_arn: None,
    };
    assert!(matches!(
        block_on(r.commit(Some(h("tenant")), None, none)),
        Err(RecordError::Invalid(_))
    ));
    assert_eq!(ledger.records().len(), 1);
}

#[test]
fn formats_71_14_an_older_record_without_the_arn_still_verifies_and_re_encodes_identically() {
    // Sign a pre-v0.29 EnforcingVersion (no ARN) the way an older box did, then read it back.
    let (r, ledger) = recorder();
    block_on(r.enforcing_version(h("tenant"), 4, h("rulebook"), RB_ARN.into())).unwrap();
    let mut old = ledger.records()[0].0.clone();
    if let RecordBody::EnforcingVersion {
        rulebook_kms_key_arn,
        ..
    } = &mut old.body
    {
        *rulebook_kms_key_arn = None;
    }
    let bytes = pb_formats::canonical::canonical_bytes(&old).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("rulebook_kms_key_arn"));
    let back: BoxRecord = pb_formats::canonical::from_slice_checked(&bytes).unwrap();
    assert_eq!(
        pb_formats::canonical::canonical_bytes(&back).unwrap(),
        bytes
    );
    // Its shape still passes the read-side checks (the signature is the ledger test's concern).
    assert!(validate::record_shape(PCR0, back.tenant.as_ref(), None, &back.body).is_ok());
}
