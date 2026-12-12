//! contracts-v0.11 – v0.14 record fields: stops carry `log_seq` (FORMATS 27.2), statements carry
//! `backfilled` (FORMATS 21.3, 29), Startup carries `prev_verified` (FORMATS 30).

use box_records::testing::{block_on, sign_raw, test_pin, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::record::{RecordBody, RecordHead, StopReason};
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

fn pin() -> pb_formats::record::PinnedRecordKey {
    test_pin(&RecordKey::from_seed(&SEED).unwrap(), PCR0)
}

#[test]
fn formats_27_2_stops_carry_the_release_log_seq() {
    let (r, ledger) = recorder();
    block_on(r.tenant_stopped(h("t"), StopReason::Rollback, 3, LogSeq(41))).unwrap();
    let head = RecordHead {
        chain: "key".into(),
        id: h("k"),
        seq: 2,
    };
    block_on(r.chain_stopped(head, StopReason::InvalidProof, LogSeq(42), None)).unwrap();
    let recs = ledger.records();
    assert!(matches!(
        recs[0].0.body,
        RecordBody::TenantStopped { log_seq: 41, .. }
    ));
    assert!(matches!(
        recs[1].0.body,
        RecordBody::ChainStopped { log_seq: 42, .. }
    ));
    for (rec, _) in recs {
        verify_record(&rec, &pin()).unwrap();
    }
}

#[test]
fn formats_21_3_live_acceptance_is_not_backfilled_and_adoption_is() {
    let (r, ledger) = recorder();
    let head = || RecordHead {
        chain: "identity".into(),
        id: h("i"),
        seq: 3,
    };
    block_on(r.statement_accepted(h("s1"), h("i"), "add_passkey", None, Some(head()))).unwrap();
    block_on(r.statement_backfilled(h("s2"), h("i"), "add_passkey", None, head())).unwrap();
    let recs = ledger.records();
    assert!(matches!(
        &recs[0].0.body,
        RecordBody::StatementAccepted {
            backfilled: false,
            ..
        }
    ));
    assert!(matches!(
        &recs[1].0.body,
        RecordBody::StatementAccepted {
            backfilled: true,
            head: Some(_),
            ..
        }
    ));
    // A backfill always adopts a head.
    let body = RecordBody::StatementAccepted {
        statement_hash: h("s3"),
        identity: h("i"),
        statement_kind: "k".into(),
        head: None,
        backfilled: true,
    };
    assert!(matches!(
        block_on(r.commit(None, Some(h("i")), body)),
        Err(RecordError::Invalid(_))
    ));
}

/// What the box wrote into its Startup record.
fn written(ledger: &MemoryLedger) -> (Option<B64u>, Option<u64>, bool) {
    match &ledger.records()[0].0.body {
        RecordBody::Startup {
            prev_boot_id,
            prev_last_seq,
            prev_verified,
            ..
        } => (prev_boot_id.clone(), *prev_last_seq, *prev_verified),
        other => panic!("not a Startup: {other:?}"),
    }
}

/// Start with what the ledger reported; the start must always succeed (FORMATS 30, 32.1).
fn start_with(prev: Option<(B64u, u64)>, verified: bool) -> (Option<B64u>, Option<u64>, bool) {
    let (r, ledger) = recorder();
    block_on(r.startup(4, prev, verified)).unwrap();
    verify_record(&ledger.records()[0].0, &pin()).unwrap();
    written(&ledger)
}

#[test]
fn formats_30_verified_previous_boot_is_recorded_as_verified() {
    let prev = B64u::encode(&[0x11u8; 16]);
    assert_eq!(
        start_with(Some((prev.clone(), 9)), true),
        (Some(prev), Some(9), true)
    );
}

#[test]
fn formats_30_2_unverified_report_is_recorded_as_given() {
    let odd = B64u::encode(&[0x33u8; 7]);
    assert_eq!(
        start_with(Some((odd.clone(), 0)), false),
        (Some(odd), Some(0), false)
    );
    // The largest seq canonical JSON carries is recorded as given (FORMATS 1, 32.1, 62.1).
    let big = B64u::encode(&[0x44u8; 64]);
    let max = box_records::validate::MAX_SAFE_INTEGER;
    assert_eq!(
        start_with(Some((big.clone(), max)), false),
        (Some(big), Some(max), false)
    );
    let empty = B64u(String::new());
    assert_eq!(
        start_with(Some((empty.clone(), 3)), false),
        (Some(empty), Some(3), false)
    );
}

#[test]
fn formats_32_1_unrepresentable_report_still_starts_with_no_previous_boot() {
    // A seq beyond 2^53 - 1 cannot be canonicalised (FORMATS 1, v0.27): no previous boot, and the
    // start still succeeds (30, 62.1).
    let id = B64u::encode(&[0x44u8; 16]);
    for seq in [box_records::validate::MAX_SAFE_INTEGER + 1, u64::MAX] {
        for verified in [false, true] {
            assert_eq!(
                start_with(Some((id.clone(), seq)), verified),
                (None, None, false),
                "{seq}"
            );
        }
    }
    // Not base64url, non-canonical (trailing bits, padding), or longer than 64 bytes.
    for bad in [
        B64u("!".into()),
        B64u("AB".into()),
        B64u("AA==".into()),
        B64u::encode(&[0u8; 65]),
        B64u("x".repeat(10_000)),
    ] {
        for verified in [false, true] {
            assert_eq!(
                start_with(Some((bad.clone(), 5)), verified),
                (None, None, false),
                "{bad:?}"
            );
        }
    }
}

#[test]
fn formats_32_1_verified_claim_failing_the_strict_check_is_recorded_unverified() {
    // seq 0, or an id that is representable but not a 16-byte boot id.
    let ok_id = B64u::encode(&[0x11u8; 16]);
    assert_eq!(
        start_with(Some((ok_id.clone(), 0)), true),
        (Some(ok_id), Some(0), false)
    );
    for len in [15usize, 17] {
        let id = B64u::encode(&vec![0x22u8; len]);
        assert_eq!(
            start_with(Some((id.clone(), 4)), true),
            (Some(id), Some(4), false),
            "{len}"
        );
    }
    // Verified with nothing reported → unverified, and the box still starts.
    assert_eq!(start_with(None, true), (None, None, false));
    // 404, not verified.
    assert_eq!(start_with(None, false), (None, None, false));
}

#[test]
fn formats_32_1_readers_still_refuse_inconsistent_startup_records() {
    // The recorder never writes these, but a forged/hand-built record must not pass a reader.
    let (r, ledger) = recorder();
    block_on(r.startup(4, None, false)).unwrap();
    let key = RecordKey::from_seed(&SEED).unwrap();
    let bad_bodies = [
        (None, None, true),
        (Some(B64u("!".into())), Some(1), false),
        (Some(B64u::encode(&[1u8; 16])), Some(0), true),
        (Some(B64u::encode(&[1u8; 16])), None, false),
        (None, Some(3), false),
        (Some(B64u::encode(&[0u8; 65])), Some(3), false),
    ];
    for (id, seq, verified) in bad_bodies {
        let mut rec = ledger.records()[0].0.clone();
        if let RecordBody::Startup {
            prev_boot_id,
            prev_last_seq,
            prev_verified,
            ..
        } = &mut rec.body
        {
            *prev_boot_id = id.clone();
            *prev_last_seq = seq;
            *prev_verified = verified;
        }
        rec.sig = B64u(String::new());
        rec.sig = B64u::encode(&sign_raw(&key, &rec.signing_bytes().unwrap()).unwrap());
        assert!(
            matches!(verify_record(&rec, &pin()), Err(VerifyError::Invalid(_))),
            "{id:?} {seq:?} {verified}"
        );
    }
}

#[test]
fn formats_32_2_stop_with_log_seq_zero_is_refused() {
    let (r, ledger) = recorder();
    assert!(matches!(
        block_on(r.tenant_stopped(h("t"), StopReason::Gap, 1, LogSeq(0))),
        Err(RecordError::Invalid(_))
    ));
    let head = RecordHead {
        chain: "key".into(),
        id: h("k"),
        seq: 1,
    };
    assert!(matches!(
        block_on(r.chain_stopped(head, StopReason::Gap, LogSeq(0), None)),
        Err(RecordError::Invalid(_))
    ));
    assert!(ledger.records().is_empty());
    block_on(r.tenant_stopped(h("t"), StopReason::Gap, 1, LogSeq(1))).unwrap();
}

#[test]
fn formats_21_3_backfilled_heads_are_kept_through_an_outage_and_verify() {
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    for _ in 0..MAX_PENDING_OPTIONAL {
        let _ = block_on(r.balance(h("k"), "USDT", pb_formats::Decimal("1".into()), None));
    }
    let head = RecordHead {
        chain: "rulebook".into(),
        id: h("tenant"),
        seq: 4,
    };
    let e = block_on(r.statement_backfilled(
        h("s"),
        h("i"),
        "rule_book_version",
        Some(h("tenant")),
        head,
    ))
    .unwrap_err();
    assert!(e.is_queued(), "backfilled heads are must-keep");
    ledger.set_failing(false);
    block_on(r.flush_pending()).unwrap();
    let (rec, _) = ledger
        .records()
        .into_iter()
        .find(|(x, _)| {
            matches!(
                x.body,
                RecordBody::StatementAccepted {
                    backfilled: true,
                    ..
                }
            )
        })
        .unwrap();
    verify_record(&rec, &pin()).unwrap();
}

#[test]
fn formats_21_3_backfill_with_a_disallowed_chain_or_wrong_stream_is_refused() {
    let (r, ledger) = recorder();
    let bad = RecordHead {
        chain: "tenant".into(),
        id: h("t"),
        seq: 1,
    };
    assert!(matches!(
        block_on(r.statement_backfilled(h("s"), h("i"), "k", None, bad)),
        Err(RecordError::Invalid(_))
    ));
    // Filed outside the statement's identity stream.
    let body = RecordBody::StatementAccepted {
        statement_hash: h("s"),
        identity: h("i"),
        statement_kind: "k".into(),
        head: Some(RecordHead {
            chain: "key".into(),
            id: h("k"),
            seq: 1,
        }),
        backfilled: true,
    };
    assert!(matches!(
        block_on(r.commit(None, Some(h("other")), body)),
        Err(RecordError::Invalid(_))
    ));
    assert!(ledger.records().is_empty());
}

#[test]
fn formats_27_2_log_seq_is_inside_the_signature() {
    let (r, ledger) = recorder();
    block_on(r.tenant_stopped(h("t"), StopReason::Gap, 1, LogSeq(5))).unwrap();
    let head = RecordHead {
        chain: "key".into(),
        id: h("k"),
        seq: 1,
    };
    block_on(r.chain_stopped(head, StopReason::Gap, LogSeq(6), None)).unwrap();
    for (mut rec, _) in ledger.records() {
        match &mut rec.body {
            RecordBody::TenantStopped { log_seq, .. }
            | RecordBody::ChainStopped { log_seq, .. } => *log_seq += 1,
            _ => unreachable!(),
        }
        assert_eq!(verify_record(&rec, &pin()), Err(VerifyError::BadSignature));
    }
}

#[test]
fn formats_30_prev_fields_and_backfilled_are_inside_the_signature() {
    let (r, ledger) = recorder();
    block_on(r.startup(4, Some((B64u::encode(&[1u8; 16]), 3)), true)).unwrap();
    let head = RecordHead {
        chain: "key".into(),
        id: h("k"),
        seq: 1,
    };
    block_on(r.statement_backfilled(h("s"), h("i"), "k", None, head)).unwrap();
    let recs = ledger.records();
    let mut start = recs[0].0.clone();
    if let RecordBody::Startup { prev_verified, .. } = &mut start.body {
        *prev_verified = false;
    }
    assert_eq!(
        verify_record(&start, &pin()),
        Err(VerifyError::BadSignature)
    );
    let mut st = recs[1].0.clone();
    if let RecordBody::StatementAccepted { backfilled, .. } = &mut st.body {
        *backfilled = false;
    }
    assert_eq!(verify_record(&st, &pin()), Err(VerifyError::BadSignature));
}

#[test]
fn formats_19_1_is_queued_only_for_a_transient_ledger_failure() {
    // box-rulebook relies on this flag: true means "will land, don't resend".
    for (error, queued) in [
        (LedgerError::Unreachable, true),
        (LedgerError::StreamClosed, false),
        (LedgerError::Refused { status: 422 }, false),
        (LedgerError::BadReceipt, false),
    ] {
        let (r, ledger) = recorder();
        ledger.refuse_seq(1, error.clone());
        let e = block_on(r.tenant_stopped(h("t"), StopReason::Gap, 1, LogSeq(3))).unwrap_err();
        assert!(matches!(e, RecordError::Ledger { .. }), "{error:?}");
        assert_eq!(e.is_queued(), queued, "{error:?}");
        assert_eq!(r.pending_len(), usize::from(queued), "{error:?}");
    }
    assert!(!RecordError::Backlog.is_queued());
    assert!(!RecordError::Halted.is_queued());
    assert!(!RecordError::Invalid("x").is_queued());
}
