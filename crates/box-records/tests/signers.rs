//! FORMATS 19.5, 40.4, 52.9, 61.4: ledger read results count only under signers the box verified
//! itself, in the stream that was queried, and a whole page fails on any doubt.
// §71.13: these tests build VersionSnapshot directly (test code; owner: box-records).
#![allow(clippy::disallowed_methods)]

use box_records::testing::{
    block_on, sign_raw, test_signer, AttestedPins, FixedClock, MemoryLedger, Versions,
};
use box_records::*;
use pb_formats::api::{HeadOwner, RecordSigner};
use pb_formats::order::{OrderRequest, OrderType, Side};
use pb_formats::record::{BoxRecord, Decision};
use pb_formats::{B64u, Decimal, Exchange, Hash32, FORMAT_VERSION};
use std::sync::Arc;

const PCR0_A: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const PCR0_B: &str = "b1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

fn h(s: &str) -> Hash32 {
    Hash32::of(s.as_bytes())
}

fn key(seed: u8) -> RecordKey {
    RecordKey::from_seed(&[seed; 32]).unwrap()
}

fn order(id: &str) -> OrderRequest {
    OrderRequest {
        v: FORMAT_VERSION,
        request_id: id.into(),
        tenant: h("tenant"),
        key_ref: h("key"),
        rulebook_version_seen: 1,
        exchange: Exchange::Okx,
        symbol: "BTC-USDT-SWAP".into(),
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

/// Two order decisions in the tenant stream, signed by the box version `pcr0` with `seed`.
fn decisions(seed: u8, pcr0: &str) -> Vec<BoxRecord> {
    let ledger = Arc::new(MemoryLedger::new());
    let r =
        Recorder::with_clock(key(seed), pcr0.into(), ledger.clone(), FixedClock::at(1)).unwrap();
    for id in ["pb-1", "pb-2"] {
        block_on(r.order_decision(
            &order(id),
            None,
            1,
            Decision::Approved {
                notional_usd: Decimal("1".into()),
            },
        ))
        .unwrap();
    }
    ledger.records().into_iter().map(|(r, _)| r).collect()
}

fn tenant() -> HeadOwner {
    HeadOwner::Tenant(h("tenant"))
}

fn both_pins() -> AttestedPins {
    AttestedPins::of(&[(&key(1), PCR0_A), (&key(2), PCR0_B)])
}

fn page(signers: &[RecordSigner], records: &[BoxRecord]) -> Result<Vec<VerifiedRecord>, PageError> {
    verify_page(
        &mut SignerCache::new(),
        &both_pins(),
        &tenant(),
        signers,
        records,
    )
}

#[test]
fn formats_52_9_records_from_attested_signers_verify_in_order() {
    let (a, b) = (decisions(1, PCR0_A), decisions(2, PCR0_B));
    let records: Vec<BoxRecord> = [a[0].clone(), b[0].clone(), a[1].clone(), b[1].clone()].into();
    let signers = [test_signer(&key(1), PCR0_A), test_signer(&key(2), PCR0_B)];
    let mut cache = SignerCache::new();
    let out = verify_page(&mut cache, &both_pins(), &tenant(), &signers, &records).unwrap();
    assert_eq!(
        out.iter().map(|v| v.record().clone()).collect::<Vec<_>>(),
        records
    );
    assert!(out
        .iter()
        .all(|v| !v.signer_switched_off(&Versions::all_on().snap())));
    assert_eq!(cache.len(), 2);
    // A later page may rely on signers verified earlier in this boot.
    let next = verify_page(&mut cache, &both_pins(), &tenant(), &[], &a).unwrap();
    assert_eq!(next.len(), 2);
    // An empty last page is fine.
    assert_eq!(page(&[], &[]).unwrap(), vec![]);
}

#[test]
fn formats_52_9_a_record_without_a_verified_signer_fails_the_page() {
    let a = decisions(1, PCR0_A);
    assert_eq!(
        page(&[], &a),
        Err(PageError::UnknownSigner {
            record_key_id: key(1).record_key_id().clone()
        })
    );
    // Listing another key does not help.
    assert!(matches!(
        page(&[test_signer(&key(2), PCR0_B)], &a),
        Err(PageError::UnknownSigner { .. })
    ));
}

#[test]
fn formats_52_9_a_ledger_supplied_key_never_counts() {
    // The attestation binds only key 1 (by hash): a ledger key with key 1's id but its own bytes,
    // a key nobody attested, or a pin naming another PCR0 is refused, used by a record or not.
    let a = decisions(1, PCR0_A);
    let pins = AttestedPins::of(&[(&key(1), PCR0_A)]);
    let run = |signers: &[RecordSigner], records: &[BoxRecord]| {
        verify_page(&mut SignerCache::new(), &pins, &tenant(), signers, records)
    };
    let mut swapped = test_signer(&key(1), PCR0_A);
    swapped.pinned.record_public_key = B64u::encode(key(3).public_key());
    assert!(matches!(
        run(&[swapped], &a),
        Err(PageError::BadSigner { .. })
    ));
    // Unattested signer, unused by any record: strict, the page fails.
    assert!(matches!(
        run(
            &[test_signer(&key(1), PCR0_A), test_signer(&key(9), PCR0_B)],
            &a
        ),
        Err(PageError::BadSigner { .. })
    ));
    let mut wrong_pcr0 = test_signer(&key(1), PCR0_A);
    wrong_pcr0.pinned.pcr0 = PCR0_B.into();
    assert!(matches!(
        run(&[wrong_pcr0], &a),
        Err(PageError::BadSigner { .. })
    ));
    // The pin's document hash must be the listed document's.
    let mut other_doc = test_signer(&key(1), PCR0_A);
    other_doc.pinned.attestation_sha256 = h("another document");
    assert!(matches!(
        run(&[other_doc], &a),
        Err(PageError::BadSigner { .. })
    ));
    let mut bad_doc = test_signer(&key(1), PCR0_A);
    bad_doc.attestation_document = B64u("!!".into());
    assert!(matches!(
        run(&[bad_doc], &a),
        Err(PageError::BadSigner { .. })
    ));
}

#[test]
fn formats_52_9_a_signer_listed_twice_differently_fails_the_page() {
    let a = decisions(1, PCR0_A);
    let s = test_signer(&key(1), PCR0_A);
    let mut s2 = s.clone();
    s2.pinned.pinned_at = 5;
    assert!(
        page(&[s.clone(), s.clone()], &a).is_ok(),
        "an exact repeat is harmless"
    );
    assert!(matches!(
        page(&[s.clone(), s2.clone()], &a),
        Err(PageError::ConflictingSigner { .. })
    ));
    // Also against a signer cached from an earlier page.
    let mut cache = SignerCache::new();
    verify_page(&mut cache, &both_pins(), &tenant(), &[s], &a).unwrap();
    assert!(matches!(
        verify_page(&mut cache, &both_pins(), &tenant(), &[s2], &a),
        Err(PageError::ConflictingSigner { .. })
    ));
}

#[test]
fn formats_40_4_a_bad_record_fails_the_whole_page_and_caches_nothing() {
    let mut a = decisions(1, PCR0_A);
    a[1].at += 1; // edited after signing
    let mut cache = SignerCache::new();
    assert_eq!(
        verify_page(
            &mut cache,
            &both_pins(),
            &tenant(),
            &[test_signer(&key(1), PCR0_A)],
            &a
        ),
        Err(PageError::BadRecord { index: 1 })
    );
    assert!(cache.is_empty(), "nothing from a refused page is kept");
    // A record signed by key 1 but claiming another box version does not verify either.
    let mut wrong_box = decisions(1, PCR0_A);
    wrong_box[0].box_pcr0 = PCR0_B.into();
    wrong_box[0].sig =
        B64u::encode(&sign_raw(&key(1), &wrong_box[0].signing_bytes().unwrap()).unwrap());
    assert!(matches!(
        page(&[test_signer(&key(1), PCR0_A)], &wrong_box),
        Err(PageError::BadRecord { index: 0 })
    ));
}

#[test]
fn formats_19_7_records_outside_the_queried_stream_fail_the_page() {
    let a = decisions(1, PCR0_A);
    let s = [test_signer(&key(1), PCR0_A)];
    let run = |owner: HeadOwner| verify_page(&mut SignerCache::new(), &both_pins(), &owner, &s, &a);
    assert!(run(tenant()).is_ok());
    assert_eq!(
        run(HeadOwner::Tenant(h("other"))),
        Err(PageError::WrongStream { index: 0 })
    );
    assert_eq!(
        run(HeadOwner::Identity(h("tenant"))),
        Err(PageError::WrongStream { index: 0 })
    );
}

#[test]
fn formats_61_4_a_switched_off_signer_is_answered_against_the_snapshot_given() {
    let (a, b) = (decisions(1, PCR0_A), decisions(2, PCR0_B));
    let signers = [test_signer(&key(1), PCR0_A), test_signer(&key(2), PCR0_B)];
    let records = [a[0].clone(), b[0].clone()];
    let out = verify_page(
        &mut SignerCache::new(),
        &both_pins(),
        &tenant(),
        &signers,
        &records,
    )
    .unwrap();
    // The signer's PCR0 is the one from its verified pin.
    assert_eq!(
        out.iter()
            .map(VerifiedRecord::signer_pcr0)
            .collect::<Vec<_>>(),
        [PCR0_A, PCR0_B]
    );
    let off_b = Versions {
        off: vec![PCR0_B.into()],
        fresh: true,
    }
    .snap();
    let answer = |now: &VersionSnapshot| {
        out.iter()
            .map(|v| v.signer_switched_off(now))
            .collect::<Vec<_>>()
    };
    assert_eq!(answer(&off_b), [false, true]);
    assert_eq!(answer(&Versions::all_on().snap()), [false, false]);
    // Without a fresh release log it cannot be told: no snapshot, so no answer.
    let stale = Versions {
        off: vec![],
        fresh: false,
    };
    assert_eq!(VersionSnapshot::take(&stale), Err(PageError::NotFresh));
}

#[test]
fn formats_67_12_an_off_switch_after_the_read_applies_at_once() {
    use std::sync::Mutex;
    /// The release log as box-freshness would report it, movable over time.
    struct Log(Mutex<Option<VersionSnapshot>>);
    impl VersionStatus for Log {
        fn snapshot(&self) -> Option<VersionSnapshot> {
            self.0.lock().unwrap().clone()
        }
    }
    let (a, b) = (decisions(1, PCR0_A), decisions(2, PCR0_B));
    let signers = [test_signer(&key(1), PCR0_A), test_signer(&key(2), PCR0_B)];
    let log = Log(Mutex::new(Some(VersionSnapshot::new(7, []))));
    let mut cache = SignerCache::new();
    // An index is rebuilt from two pages while nothing is switched off...
    let p1 = verify_page(&mut cache, &both_pins(), &tenant(), &signers, &a).unwrap();
    let p2 = verify_page(&mut cache, &both_pins(), &tenant(), &[], &b).unwrap();
    let at_rebuild = VersionSnapshot::take(&log).unwrap();
    assert!(p1
        .iter()
        .chain(&p2)
        .all(|v| !v.signer_switched_off(&at_rebuild)));
    // ...then B is switched off. The next order asks again, with a snapshot taken then: B's
    // records are switched off at once, with no re-read of the ledger.
    *log.0.lock().unwrap() = Some(VersionSnapshot::new(8, [PCR0_B.to_owned()]));
    let at_order = VersionSnapshot::take(&log).unwrap();
    assert!(p1.iter().all(|v| !v.signer_switched_off(&at_order)));
    assert!(p2.iter().all(|v| v.signer_switched_off(&at_order)));
    // A step that needs one unchanged state sees that the log moved.
    assert_eq!(
        at_rebuild.still_current(&log),
        Err(PageError::FreshnessChanged)
    );
    assert_eq!(at_order.still_current(&log), Ok(()));
    // The log going stale: no snapshot, so no answer at all (fail closed).
    *log.0.lock().unwrap() = None;
    assert_eq!(VersionSnapshot::take(&log), Err(PageError::NotFresh));
    assert_eq!(at_order.still_current(&log), Err(PageError::NotFresh));
}

#[test]
fn formats_52_9_a_relisted_signer_must_carry_the_same_document() {
    let a = decisions(1, PCR0_A);
    let s = test_signer(&key(1), PCR0_A);
    let mut other_doc = s.clone();
    other_doc.attestation_document = B64u::encode(b"another document");
    // Twice in one page.
    assert!(matches!(
        page(&[s.clone(), other_doc.clone()], &a),
        Err(PageError::ConflictingSigner { .. })
    ));
    // Against the cache.
    let mut cache = SignerCache::new();
    verify_page(&mut cache, &both_pins(), &tenant(), &[s], &a).unwrap();
    assert!(matches!(
        verify_page(&mut cache, &both_pins(), &tenant(), &[other_doc], &a),
        Err(PageError::ConflictingSigner { .. })
    ));
}

#[test]
fn formats_52_9_too_many_signers_fails_before_any_attestation_is_checked() {
    struct Panics;
    impl PinVerifier for Panics {
        fn pin_from_attestation(
            &self,
            _: &B64u,
            _: &B64u,
        ) -> Option<pb_formats::record::PinnedRecordKey> {
            panic!("no attestation may be verified for an oversized signer list")
        }
    }
    let signers = vec![test_signer(&key(1), PCR0_A); MAX_CACHED_SIGNERS + 1];
    assert_eq!(
        verify_page(
            &mut SignerCache::new(),
            &Panics,
            &tenant(),
            &signers,
            &[] as &[BoxRecord]
        ),
        Err(PageError::TooManySigners)
    );
}

// ---------- order pages carry the ledger arrival day (FORMATS 71.7) ----------

fn order_page(records: &[BoxRecord], days: &[i64]) -> Vec<pb_formats::api::OrderRecord> {
    records
        .iter()
        .zip(days)
        .map(|(r, d)| pb_formats::api::OrderRecord {
            record: r.clone(),
            arrived_day_ms: *d,
        })
        .collect()
}

#[test]
fn formats_71_7_an_order_page_carries_each_records_arrival_day() {
    let a = decisions(1, PCR0_A);
    let signers = [test_signer(&key(1), PCR0_A)];
    let d0 = 20_000 * DAY_MS;
    let page = order_page(&a[..2], &[d0, d0 + DAY_MS]);
    let out = verify_page(
        &mut SignerCache::new(),
        &both_pins(),
        &tenant(),
        &signers,
        &page,
    )
    .unwrap();
    assert_eq!(
        out.iter()
            .map(VerifiedRecord::arrived_day_ms)
            .collect::<Vec<_>>(),
        [Some(d0), Some(d0 + DAY_MS)]
    );
    assert_eq!(out[0].record(), &a[0]);
    // Bare-record pages (keys, heads) carry none.
    let bare = verify_page(
        &mut SignerCache::new(),
        &both_pins(),
        &tenant(),
        &signers,
        &a[..1],
    )
    .unwrap();
    assert_eq!(bare[0].arrived_day_ms(), None);
}

#[test]
fn formats_71_7_an_arrival_day_that_is_not_a_utc_midnight_refuses_the_page() {
    let a = decisions(1, PCR0_A);
    let signers = [test_signer(&key(1), PCR0_A)];
    let d0 = 20_000 * DAY_MS;
    // Beyond 2^53 - 1 (a midnight far beyond the contract range) is refused too.
    let beyond = (validate::MAX_SAFE_INTEGER as i64 / DAY_MS + 1) * DAY_MS;
    for bad in [
        d0 + 1,
        d0 - 1,
        -DAY_MS,
        i64::MIN,
        beyond,
        i64::MAX / DAY_MS * DAY_MS,
    ] {
        let page = order_page(&a[..2], &[d0, bad]);
        assert_eq!(
            verify_page(
                &mut SignerCache::new(),
                &both_pins(),
                &tenant(),
                &signers,
                &page
            ),
            Err(PageError::BadArrival { index: 1 }),
            "{bad}"
        );
    }
    // Day 0 (1970-01-01) is a midnight; an arrival before the record's own day is not refused
    // (clocks at midnight), only its shape is checked.
    let page = order_page(&a[..1], &[0]);
    assert!(verify_page(
        &mut SignerCache::new(),
        &both_pins(),
        &tenant(),
        &signers,
        &page
    )
    .is_ok());
}
