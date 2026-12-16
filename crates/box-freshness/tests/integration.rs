//! An exchange's integration as it counts for a fund, read from the log now. The fixture is one signed log: entry 4
//! (Bybit, one host) is activated normally; two days later, by the fast lane, entry 8 (Bybit, a second host and a longer
//! settle window) and entry 11 (OKX, its first).

mod common;

use box_freshness::*;
use common::VectorStore;
use pb_formats::order::RefusalReason;
use pb_formats::{Exchange, Hash32};
use pb_releaselog::{IntegrationInForce, FOURTEEN_DAYS_MS};
use std::future::Future;

const DAY: i64 = 24 * 60 * 60 * 1000;
const FAST_AT: i64 = 1_796_600_000_000 + 16 * DAY;

fn log() -> (ReleaseLogFollower, VectorStore) {
    let s: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/integration.json")).unwrap();
    let root = Hash32(s["trust_root"].as_str().unwrap().into());
    let mut store = VectorStore::from(&s);
    store.now = Some(FAST_AT);
    (ReleaseLogFollower::new(root), store)
}

/// The hosts and the settle window.
fn facts(i: &Option<IntegrationInForce>) -> Option<(Vec<&str>, u32)> {
    let i = &i.as_ref()?.integration;
    let hosts = i.hosts.iter().map(|h| h.api.as_str()).collect();
    Some((hosts, i.settle_window_ms))
}

#[tokio::test]
async fn a_fund_without_the_fast_lane_gets_the_stricter_until_the_wait_is_over() {
    let (f, mut store) = log();
    let old = "api.bybit.example";
    let both = || Some((vec![old, "api.eu.bybit.example"], 30_000));
    let okx = || Some((vec!["api.okx.example"], 15_000));
    for (now, over) in [
        (FAST_AT, false),
        (FAST_AT + FOURTEEN_DAYS_MS - 1, false),
        (FAST_AT + FOURTEEN_DAYS_MS, true),
    ] {
        store.now = Some(now);
        for accept in [false, true] {
            let all = accept || over;
            let r = f.read_integration(&store, Exchange::Bybit, accept).await;
            let r = r.unwrap();
            // The longer settle window reaches every fund at once, the new host does not.
            let held = Some((vec![old], 30_000));
            assert_eq!(facts(&r.in_force), if all { both() } else { held }, "{now}");
            assert_eq!(facts(&r.newest), both(), "{now}");
            // The exchange's first: none until the wait is over.
            let r = f.read_integration(&store, Exchange::Okx, accept).await;
            let r = r.unwrap();
            assert_eq!(facts(&r.in_force), if all { okx() } else { None }, "{now}");
            assert_eq!(facts(&r.newest), okx(), "{now}");
            // One exchange's entry says nothing about another.
            let r = f.read_integration(&store, Exchange::Deribit, accept).await;
            let r = r.unwrap();
            assert_eq!((r.in_force, r.newest), (None, None));
        }
    }
}

/// All exchanges at once give what each gives alone.
#[tokio::test]
async fn all_integrations_follow_the_funds_fast_lane_rule() {
    let (f, mut store) = log();
    for (now, accept, want) in [
        (FAST_AT, false, vec![Some(1), None]),
        (FAST_AT, true, vec![Some(2), Some(1)]),
        (FAST_AT + FOURTEEN_DAYS_MS, false, vec![Some(2), Some(1)]),
    ] {
        store.now = Some(now);
        let all = f.read_integrations(&store, accept).await.unwrap();
        // Bybit, OKX: the number of hosts in force.
        let hosts: Vec<Option<usize>> = all
            .iter()
            .map(|i| facts(&i.in_force).map(|(h, _)| h.len()))
            .collect();
        assert_eq!(hosts, want, "{now} {accept}");
        for i in &all {
            let exchange = i.newest.as_ref().unwrap().integration.exchange;
            assert_eq!(f.integration(exchange, accept).as_ref(), Some(i));
        }
    }
}

#[tokio::test]
async fn the_order_check_gives_the_integration_of_the_same_read() {
    let (f, store) = log();
    let (tenant, key, owner) = (
        Hash32::of(b"tenant"),
        Hash32::of(b"key"),
        Hash32::of(b"owner"),
    );
    let pcr0 = "a1".repeat(48);
    for (accept_fast_lane, hosts) in [(false, 1), (true, 2)] {
        let o = OrderScope {
            tenant: &tenant,
            accept_fast_lane,
            exchange: Exchange::Bybit,
            key_ref: &key,
            owner_identity: &owner,
            own_pcr0: &pcr0,
        };
        let r = f.check_order_integration(&store, &o).await.unwrap();
        assert_eq!(facts(&r.in_force).unwrap().0.len(), hosts);
        assert_eq!(facts(&r.newest).unwrap().0.len(), 2);
    }
}

/// A log that cannot be read now gives no integration, also right after a good read.
#[tokio::test]
async fn an_unreadable_log_gives_no_integration() {
    struct Down;
    impl ObjectStore for Down {
        fn list_key(
            &self,
            _: Bucket,
            _: &str,
        ) -> impl Future<Output = Result<KeyListing, StoreError>> + Send {
            std::future::ready(Err(StoreError::Unavailable("down".into())))
        }
        fn get_version(
            &self,
            _: Bucket,
            _: &str,
            _: &str,
            _: u64,
        ) -> impl Future<Output = Result<Fetched, StoreError>> + Send {
            std::future::ready(Err(StoreError::NotFound))
        }
    }
    let (f, store) = log();
    assert!(f.integration(Exchange::Bybit, true).is_none());
    assert!(f.integrations(true).is_none());
    let good = f.read_integration(&store, Exchange::Bybit, true).await;
    assert!(good.unwrap().in_force.is_some());
    let e = f
        .read_integration(&Down, Exchange::Bybit, true)
        .await
        .unwrap_err();
    assert_eq!(e.reason(), RefusalReason::S3Unavailable);
    assert!(f.integration(Exchange::Bybit, true).is_none());
    let e = f.read_integrations(&Down, true).await.unwrap_err();
    assert_eq!(e.reason(), RefusalReason::S3Unavailable);
    assert!(f.integrations(true).is_none());
}
