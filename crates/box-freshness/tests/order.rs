//! The release-log check before every order (FORMATS 45.2, 45.3, 45.5): read after the order
//! arrived, off switches covering the order, own version activated, fast lane against the trusted
//! now (47).

mod common;

use box_freshness::*;
use common::{scenarios, Counting, VectorStore};
use pb_formats::order::RefusalReason;
use pb_formats::releaselog::SwitchScope;
use pb_formats::{Exchange, Hash32};
use pb_releaselog::FOURTEEN_DAYS_MS;
use std::future::Future;

fn h(s: &str) -> Hash32 {
    Hash32::of(s.as_bytes())
}

/// A fresh follower on a named scenario.
async fn fresh(name: &str) -> (ReleaseLogFollower, VectorStore) {
    let (_, s) = scenarios().into_iter().find(|(n, _)| n == name).unwrap();
    let store = VectorStore::from(&s);
    let f = ReleaseLogFollower::new(Hash32(s["trust_root"].as_str().unwrap().into()));
    assert!(
        matches!(f.refresh(&store).await, RefreshState::Fresh { .. }),
        "{name}"
    );
    (f, store)
}

struct Ids {
    tenant: Hash32,
    key_ref: Hash32,
    owner: Hash32,
}

fn ids() -> Ids {
    Ids {
        tenant: h("tenant"),
        key_ref: h("key"),
        owner: h("owner"),
    }
}

fn order<'a>(ids: &'a Ids, pcr0: &'a str, accept_fast_lane: bool) -> OrderScope<'a> {
    OrderScope {
        tenant: &ids.tenant,
        accept_fast_lane,
        exchange: Exchange::Bybit,
        key_ref: &ids.key_ref,
        owner_identity: &ids.owner,
        own_pcr0: pcr0,
    }
}

/// An activated, not switched-off PCR0 of the scenario, and whether it came through the fast lane.
fn activated(f: &ReleaseLogFollower, fast_lane: bool) -> Option<(String, i64)> {
    f.pcr0_allow_list()?.entries.into_iter().find_map(|e| {
        let a = f.activation_of(&e.pcr0)?;
        (a.fast_lane == fast_lane).then_some((e.pcr0, a.stored_at))
    })
}

#[tokio::test]
async fn formats_45_2_an_activated_version_may_trade() {
    let (f, store) = fresh("normal_release_to_activation.json").await;
    let (pcr0, _) = activated(&f, false).expect("a normal activation");
    let ids = ids();
    assert_eq!(
        f.check_order(&store, &order(&ids, &pcr0, false)).await,
        Ok(())
    );
}

#[tokio::test]
async fn formats_45_5_a_version_the_log_never_activated_may_not_trade() {
    let (f, store) = fresh("normal_release_to_activation.json").await;
    let ids = ids();
    let e = f
        .check_order(&store, &order(&ids, &"e".repeat(96), true))
        .await
        .unwrap_err();
    assert_eq!(e, Refusal::OffSwitch);
    assert_eq!(e.reason(), RefusalReason::OffSwitch);
}

#[tokio::test]
async fn formats_45_2_fast_lane_version_waits_14_days_by_aws_time() {
    let (f, mut store) = fresh("fast_lane.json").await;
    let (pcr0, visible) = activated(&f, true).expect("a fast-lane activation");
    let ids = ids();
    // A tenant that accepts the fast lane trades at once.
    store.now = Some(visible);
    assert_eq!(
        f.check_order(&store, &order(&ids, &pcr0, true)).await,
        Ok(())
    );
    // Refused for 14 days after the activation's visible time, measured by S3's own Date header
    // on this check's listings (FORMATS 45.2, 47). The time only moves forward.
    let o = order(&ids, &pcr0, false);
    store.now = Some(visible);
    assert_eq!(f.check_order(&store, &o).await, Err(Refusal::WaitingPeriod));
    store.now = Some(visible + FOURTEEN_DAYS_MS - 1);
    assert_eq!(f.check_order(&store, &o).await, Err(Refusal::WaitingPeriod));
    store.now = Some(visible + FOURTEEN_DAYS_MS);
    assert_eq!(f.check_order(&store, &o).await, Ok(()));
    // An earlier S3 time later on cannot reinstate or lift anything: the trusted time never goes back.
    store.now = Some(visible);
    assert_eq!(f.check_order(&store, &o).await, Ok(()));
}

#[tokio::test]
async fn formats_47_without_any_aws_time_a_fast_lane_refusal_stands() {
    let (_, s) = scenarios()
        .into_iter()
        .find(|(n, _)| n == "fast_lane.json")
        .unwrap();
    let mut store = VectorStore::from(&s);
    store.now = None;
    // Strip every server time: a store whose listings carry no Date header.
    struct NoTime<'a>(&'a VectorStore);
    impl ObjectStore for NoTime<'_> {
        fn list_key(
            &self,
            b: Bucket,
            k: &str,
        ) -> impl Future<Output = Result<KeyListing, StoreError>> + Send {
            let r = futures_ready(self.0, b, k);
            std::future::ready(r.map(|mut l| {
                l.server_time = None;
                l
            }))
        }
        fn get_version(
            &self,
            b: Bucket,
            k: &str,
            v: &str,
            m: u64,
        ) -> impl Future<Output = Result<Fetched, StoreError>> + Send {
            self.0.get_version(b, k, v, m)
        }
    }
    fn futures_ready(s: &VectorStore, b: Bucket, k: &str) -> Result<KeyListing, StoreError> {
        let mut fut = std::pin::pin!(s.list_key(b, k));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(r) => r,
            std::task::Poll::Pending => unreachable!(),
        }
    }
    let f = ReleaseLogFollower::new(Hash32(s["trust_root"].as_str().unwrap().into()));
    let store = NoTime(&store);
    assert!(matches!(
        f.refresh(&store).await,
        RefreshState::Fresh { .. }
    ));
    let (pcr0, _) = activated(&f, true).unwrap();
    let ids = ids();
    assert_eq!(f.newest_server_time(), None);
    assert_eq!(
        f.check_order(&store, &order(&ids, &pcr0, false)).await,
        Err(Refusal::WaitingPeriod)
    );
}

#[test]
fn formats_45_5_every_off_switch_scope_covers_exactly_its_orders() {
    let ids = ids();
    let pcr0 = "a".repeat(96);
    let o = order(&ids, &pcr0, true);
    let yes = [
        SwitchScope::All,
        SwitchScope::Exchange {
            exchange: Exchange::Bybit,
        },
        SwitchScope::Tenant {
            tenant: ids.tenant.clone(),
        },
        SwitchScope::Account {
            key_ref: ids.key_ref.clone(),
        },
        SwitchScope::Identity {
            identity: ids.owner.clone(),
        },
        SwitchScope::BoxVersion { pcr0: pcr0.clone() },
    ];
    for s in &yes {
        assert!(covers(s, &o), "{s:?}");
    }
    let no = [
        SwitchScope::Exchange {
            exchange: Exchange::Okx,
        },
        SwitchScope::Tenant { tenant: h("other") },
        SwitchScope::Account {
            key_ref: h("other"),
        },
        SwitchScope::Identity {
            identity: h("other"),
        },
        SwitchScope::BoxVersion {
            pcr0: "b".repeat(96),
        },
    ];
    for s in &no {
        assert!(!covers(s, &o), "{s:?}");
    }
}

#[tokio::test]
async fn formats_24_8_an_off_switch_in_any_scenario_refuses_exactly_the_orders_it_covers() {
    // Every scenario that ends with an off switch in force: an order it covers is refused, one it
    // does not cover trades.
    let mut checked = 0;
    let mut uncovered = 0;
    for (name, s) in scenarios() {
        let store = VectorStore::from(&s);
        let f = ReleaseLogFollower::new(Hash32(s["trust_root"].as_str().unwrap().into()));
        if !matches!(f.refresh(&store).await, RefreshState::Fresh { .. }) {
            continue;
        }
        let Some(off) = f.switched_off().filter(|o| !o.is_empty()) else {
            continue;
        };
        let Some((pcr0, _)) = activated(&f, false).or_else(|| activated(&f, true)) else {
            continue;
        };
        let mut ids = ids();
        let mut exchange = Exchange::Bybit;
        let mut own = pcr0.clone();
        match &off[0] {
            SwitchScope::All => {}
            SwitchScope::Exchange { exchange: e } => exchange = *e,
            SwitchScope::Tenant { tenant } => ids.tenant = tenant.clone(),
            SwitchScope::Account { key_ref } => ids.key_ref = key_ref.clone(),
            SwitchScope::Identity { identity } => ids.owner = identity.clone(),
            SwitchScope::BoxVersion { pcr0 } => own = pcr0.clone(),
        }
        let mut o = order(&ids, &own, true);
        o.exchange = exchange;
        assert_eq!(
            f.check_order(&store, &o).await,
            Err(Refusal::OffSwitch),
            "{name}: {:?}",
            off[0]
        );
        checked += 1;
        // An order no switch in force covers still trades: an off switch is not a global stop.
        let plain_ids = self::ids();
        let plain = order(&plain_ids, &pcr0, true);
        if !off.iter().any(|s| covers(s, &plain)) {
            assert_eq!(
                f.check_order(&store, &plain).await,
                Ok(()),
                "{name}: {off:?}"
            );
            uncovered += 1;
        }
    }
    assert!(checked > 0, "no scenario ends with an off switch in force");
    assert!(
        uncovered > 0,
        "no scenario has an off switch that leaves some orders alone"
    );
}

#[tokio::test]
async fn formats_45_3_every_order_reads_the_release_log_again() {
    let (f, store) = fresh("normal_release_to_activation.json").await;
    let (pcr0, _) = activated(&f, false).unwrap();
    let counting = Counting {
        inner: &store,
        lists: Default::default(),
    };
    let ids = ids();
    for _ in 0..3 {
        f.check_order(&counting, &order(&ids, &pcr0, false))
            .await
            .unwrap();
    }
    assert!(
        counting.lists.load(std::sync::atomic::Ordering::SeqCst) >= 3,
        "no reuse window"
    );
}

#[tokio::test]
async fn formats_13_1_store_down_refuses_with_s3_unavailable() {
    struct Down;
    impl ObjectStore for Down {
        fn list_key(
            &self,
            _: Bucket,
            _: &str,
        ) -> impl Future<Output = Result<KeyListing, StoreError>> + Send {
            std::future::ready(Err(StoreError::Denied("403".into())))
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
    // Even after a fresh read, a failing read at order time refuses (no reuse, 24.8).
    let (f, _) = fresh("normal_release_to_activation.json").await;
    let (pcr0, _) = activated(&f, false).unwrap();
    let ids = ids();
    let e = f
        .check_order(&Down, &order(&ids, &pcr0, false))
        .await
        .unwrap_err();
    assert!(matches!(e, Refusal::S3Unavailable(_)));
    assert_eq!(e.reason(), RefusalReason::S3Unavailable);
    assert!(!f.is_fresh());
    // Every answer is stopped after a failed read, not the previous fresh state.
    assert_eq!(f.head_seq(), None);
    assert_eq!(f.switched_off(), None);
    assert_eq!(f.box_file_counts(&pcr0, 0), None);
    assert_eq!(f.pcr0_allow_list(), None);
    assert!(f.activation_of(&pcr0).is_none());
    assert!(!f.on_switch_after(&SwitchScope::All, 0));
}

#[tokio::test]
async fn formats_27_2_refresh_now_gives_the_head_seq_after_a_read() {
    let (f, store) = fresh("normal_release_to_activation.json").await;
    assert_eq!(f.refresh_now(&store).await, f.head_seq());
    assert!(f.head_seq().is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn formats_45_3_concurrent_orders_each_read_the_log_and_agree() {
    let (f, store) = fresh("normal_release_to_activation.json").await;
    let (pcr0, _) = activated(&f, false).expect("a normal activation");
    let f = std::sync::Arc::new(f);
    let store = std::sync::Arc::new(store);
    let tasks: Vec<_> = (0..16)
        .map(|_| {
            let (f, store, pcr0) = (f.clone(), store.clone(), pcr0.clone());
            tokio::spawn(async move {
                let ids = ids();
                for _ in 0..50 {
                    f.check_order(&*store, &order(&ids, &pcr0, false))
                        .await
                        .unwrap();
                    // A version the log never activated is refused under the same load.
                    assert_eq!(
                        f.check_order(&*store, &order(&ids, "never", false)).await,
                        Err(Refusal::OffSwitch)
                    );
                }
            })
        })
        .collect();
    for t in tasks {
        t.await.unwrap();
    }
    assert!(f.is_fresh());
}
