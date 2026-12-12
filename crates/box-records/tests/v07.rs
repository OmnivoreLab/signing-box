//! contracts-v0.7: stop records (FORMATS 19.1).

use box_records::testing::{block_on, test_pin, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::record::{RecordBody, RecordHead, StopReason};
use pb_formats::{Decimal, Hash32};
use std::sync::Arc;

const SEED: [u8; 32] = [7u8; 32];
const PCR0: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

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

fn pin() -> pb_formats::record::PinnedRecordKey {
    test_pin(&RecordKey::from_seed(&SEED).unwrap(), PCR0)
}

#[test]
fn formats_19_1_tenant_stop_is_recorded_in_the_tenant_stream() {
    let (r, ledger) = recorder();
    let c = block_on(r.tenant_stopped(h("tenant"), StopReason::Rollback, 7, LogSeq(11))).unwrap();
    assert_eq!(c.record.tenant, Some(h("tenant")));
    assert!(matches!(
        c.record.body,
        RecordBody::TenantStopped {
            reason: StopReason::Rollback,
            version: 7,
            ..
        }
    ));
    verify_record(&ledger.records()[0].0, &pin()).unwrap();
    // Version 0 is allowed: a tenant may be stopped before any version is usable.
    block_on(r.tenant_stopped(h("tenant"), StopReason::Gap, 0, LogSeq(11))).unwrap();
}

#[test]
fn formats_19_1_chain_stop_is_for_identity_and_key_chains_only() {
    let (r, ledger) = recorder();
    for chain in ["identity", "key"] {
        let head = RecordHead {
            chain: chain.into(),
            id: h("id"),
            seq: 2,
        };
        block_on(r.chain_stopped(head, StopReason::InvalidProof, LogSeq(11), Some(h("owner"))))
            .unwrap();
    }
    for bad in [
        RecordHead {
            chain: "rulebook".into(),
            id: h("t"),
            seq: 2,
        },
        RecordHead {
            chain: "key".into(),
            id: Hash32("x".into()),
            seq: 2,
        },
        RecordHead {
            chain: "key".into(),
            id: h("k"),
            seq: 0,
        },
    ] {
        assert!(matches!(
            block_on(r.chain_stopped(bad, StopReason::BrokenChain, LogSeq(11), None)),
            Err(RecordError::Invalid(_))
        ));
    }
    assert_eq!(ledger.records().len(), 2);
    for (rec, _) in ledger.records() {
        verify_record(&rec, &pin()).unwrap();
    }
}

#[test]
fn formats_19_1_stop_records_are_kept_through_an_outage_and_backlog() {
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    for _ in 0..MAX_PENDING_OPTIONAL {
        let _ = block_on(r.kms_call(
            pb_formats::record::KmsOp::Sign,
            Some(h("key")),
            "11111111-2222-3333-4444-555555555555",
            "00112233445566778899aabbccddeeff",
            None,
            None,
            None,
        ));
    }
    // Optional records are refused now; stops are still created and queued.
    assert!(matches!(
        block_on(r.balance(h("key"), "USDT", Decimal("1".into()), None)),
        Err(RecordError::Backlog)
    ));
    let e =
        block_on(r.tenant_stopped(h("tenant"), StopReason::Deleted, 3, LogSeq(11))).unwrap_err();
    assert!(matches!(e, RecordError::Ledger { .. }));
    let head = RecordHead {
        chain: "identity".into(),
        id: h("id"),
        seq: 4,
    };
    assert!(matches!(
        block_on(r.chain_stopped(head, StopReason::Rollback, LogSeq(11), None)),
        Err(RecordError::Ledger { .. })
    ));
    assert_eq!(r.pending_len(), MAX_PENDING_OPTIONAL + 2);
    ledger.set_failing(false);
    block_on(r.flush_pending()).unwrap();
    assert!(ledger
        .records()
        .iter()
        .any(|(rec, _)| matches!(rec.body, RecordBody::TenantStopped { .. })));
    assert!(ledger
        .records()
        .iter()
        .any(|(rec, _)| matches!(rec.body, RecordBody::ChainStopped { .. })));
}

#[test]
fn formats_19_1_tenant_stop_filed_in_another_stream_is_refused() {
    let (r, ledger) = recorder();
    let body = RecordBody::TenantStopped {
        tenant: h("tenant"),
        reason: StopReason::Gap,
        version: 1,
        log_seq: 11,
    };
    assert!(matches!(
        block_on(r.commit(Some(h("other")), None, body)),
        Err(RecordError::Invalid(_))
    ));
    assert!(ledger.records().is_empty());
}
