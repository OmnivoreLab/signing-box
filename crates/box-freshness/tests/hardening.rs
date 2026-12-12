//! Hardening (FORMATS 24, 24.8, 35.2, 45.4): contradictory listings pause, the size
//! limit is checked, junk alarms once per key, high-severity alarms survive floods, and a cancelled
//! refresh never leaves an old "fresh" standing.

mod common;

use box_freshness::*;
use common::{scenarios, VectorStore};
use pb_formats::Hash32;
use pb_releaselog::{entry_key, MAX_OBJECT_BYTES};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// The scenario's S3, with injectable defects.
struct Faulty {
    inner: VectorStore,
    /// Listing for one key, replacing the real one.
    listing_override: Mutex<Option<(String, KeyListing)>>,
    /// Read answer for one key, replacing the real one.
    fetch_override: Mutex<Option<(String, Fetched)>>,
    junk_everywhere: AtomicBool,
    down: AtomicBool,
    /// Distinct failure reasons (a varied outage), so pause alarms are not collapsed.
    vary: AtomicBool,
    calls: std::sync::atomic::AtomicUsize,
    fetches: std::sync::atomic::AtomicUsize,
    hang: AtomicBool,
}

impl Faulty {
    fn new(inner: VectorStore) -> Self {
        Faulty {
            inner,
            listing_override: Mutex::new(None),
            fetch_override: Mutex::new(None),
            junk_everywhere: AtomicBool::new(false),
            down: AtomicBool::new(false),
            vary: AtomicBool::new(false),
            calls: Default::default(),
            fetches: Default::default(),
            hang: AtomicBool::new(false),
        }
    }
}

fn ready<T>(fut: impl Future<Output = T>) -> T {
    let mut fut = std::pin::pin!(fut);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => unreachable!("in-memory store"),
    }
}

impl ObjectStore for Faulty {
    fn list_key(
        &self,
        b: Bucket,
        k: &str,
    ) -> impl Future<Output = Result<KeyListing, StoreError>> + Send {
        let hang = self.hang.load(Ordering::SeqCst);
        let r = if self.down.load(Ordering::SeqCst) {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            Err(StoreError::Unavailable(
                if self.vary.load(Ordering::SeqCst) {
                    format!("down #{n}")
                } else {
                    "down".into()
                },
            ))
        } else if let Some((key, l)) = self
            .listing_override
            .lock()
            .unwrap()
            .clone()
            .filter(|(key, _)| key == k)
        {
            let _ = key;
            Ok(l)
        } else {
            ready(self.inner.list_key(b, k)).map(|mut l| {
                l.junk_under_prefix |= self.junk_everywhere.load(Ordering::SeqCst);
                l
            })
        };
        async move {
            if hang {
                std::future::pending::<()>().await;
            }
            r
        }
    }
    fn get_version(
        &self,
        b: Bucket,
        k: &str,
        v: &str,
        m: u64,
    ) -> impl Future<Output = Result<Fetched, StoreError>> + Send {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let r = match self
            .fetch_override
            .lock()
            .unwrap()
            .clone()
            .filter(|(key, _)| key == k)
        {
            Some((_, f)) => Ok(f),
            None => ready(self.inner.get_version(b, k, v, m)),
        };
        std::future::ready(r)
    }
}

fn scenario(name: &str) -> (Hash32, VectorStore, usize) {
    let (_, s) = scenarios().into_iter().find(|(n, _)| n == name).unwrap();
    let keys = s["objects"].as_array().unwrap().len();
    (
        Hash32(s["trust_root"].as_str().unwrap().into()),
        VectorStore::from(&s),
        keys,
    )
}

#[tokio::test]
async fn formats_45_4_a_listing_that_counts_versions_but_names_no_oldest_pauses() {
    let (root, store, keys) = scenario("normal_release_to_activation.json");
    let store = Faulty::new(store);
    // The end-of-log key "has" a version, but the client lost the oldest: never read it as the end.
    let end = entry_key(keys as u64 + 1);
    *store.listing_override.lock().unwrap() = Some((
        end,
        KeyListing {
            total_versions: 1,
            ..KeyListing::default()
        },
    ));
    let f = ReleaseLogFollower::new(root);
    assert!(matches!(f.refresh(&store).await, RefreshState::Paused(r) if r.contains("no oldest")));
    assert!(!f.is_fresh());
}

#[tokio::test]
async fn formats_35_2_too_large_is_believed_only_above_the_limit() {
    let (root, store, _) = scenario("normal_release_to_activation.json");
    let store = Faulty::new(store);
    // Exactly 1 MiB is allowed (35.2): a client calling it too large is a bug → pause.
    *store.fetch_override.lock().unwrap() = Some((
        entry_key(2),
        Fetched::TooLarge {
            size: MAX_OBJECT_BYTES as u64,
        },
    ));
    let f = ReleaseLogFollower::new(root.clone());
    assert!(
        matches!(f.refresh(&store).await, RefreshState::Paused(r) if r.contains("within the limit"))
    );
    // One byte more: a no-op, the reader moves on (and the rest of the log no longer chains).
    *store.fetch_override.lock().unwrap() = Some((
        entry_key(2),
        Fetched::TooLarge {
            size: MAX_OBJECT_BYTES as u64 + 1,
        },
    ));
    let f = ReleaseLogFollower::new(root);
    assert!(matches!(
        f.refresh(&store).await,
        RefreshState::Fresh { .. }
    ));
    assert_eq!(
        f.head_seq(),
        Some(1),
        "entry 2 was a no-op, later entries do not chain"
    );
    let d = f.drain_alarms();
    assert!(d.ordinary.contains(&FollowerAlarm::Oversized {
        key: entry_key(2),
        size: MAX_OBJECT_BYTES as u64 + 1,
    }));
}

#[tokio::test]
async fn formats_24_junk_under_the_end_key_alarms_once() {
    let (root, store, _) = scenario("normal_release_to_activation.json");
    let store = Faulty::new(store);
    let f = ReleaseLogFollower::new(root);
    assert!(matches!(
        f.refresh(&store).await,
        RefreshState::Fresh { .. }
    ));
    f.drain_alarms();
    store.junk_everywhere.store(true, Ordering::SeqCst);
    for _ in 0..10 {
        assert!(matches!(
            f.refresh(&store).await,
            RefreshState::Fresh { .. }
        ));
    }
    let d = f.drain_alarms();
    let junk = d
        .ordinary
        .iter()
        .filter(|a| matches!(a, FollowerAlarm::JunkUnderPrefix { .. }))
        .count();
    assert_eq!(
        junk, 1,
        "the end-of-log key is listed on every order; one alarm per key"
    );
}

#[tokio::test]
async fn formats_24_2_high_severity_alarms_survive_a_flood_and_the_newest_are_kept() {
    let (root, store, _) = scenario("equivocation_under_old_key_set.json");
    let store = Faulty::new(store);
    let f = ReleaseLogFollower::new(root);
    // A varied outage floods the ordinary buffer with distinct pause alarms.
    store.down.store(true, Ordering::SeqCst);
    store.vary.store(true, Ordering::SeqCst);
    let flood = MAX_PENDING_ALARMS + 50;
    for _ in 0..flood {
        let _ = f.refresh(&store).await;
    }
    store.down.store(false, Ordering::SeqCst);
    let _ = f.refresh(&store).await;
    let d = f.drain_alarms();
    assert_eq!(d.ordinary.len(), MAX_PENDING_ALARMS);
    // The newest are kept: the first 50 pauses were dropped, the last one is still there.
    let reasons: Vec<String> = d
        .ordinary
        .iter()
        .filter_map(|a| match a {
            FollowerAlarm::Paused { reason, .. } => Some(reason.clone()),
            _ => None,
        })
        .collect();
    assert!(!reasons.iter().any(|r| r.ends_with("#0")), "oldest dropped");
    assert!(
        reasons
            .iter()
            .any(|r| r.ends_with(&format!("#{}", flood - 1))),
        "newest kept"
    );
    // High severity survives regardless.
    assert!(d.high_total >= 1, "the scenario raises an equivocation");
    assert!(!d.high.is_empty() && d.high.iter().all(FollowerAlarm::high_severity));
    assert!(d.total > d.ordinary.len() as u64);
}

#[tokio::test]
async fn formats_24_8_a_repeated_identical_pause_is_one_alarm() {
    let (root, store, _) = scenario("normal_release_to_activation.json");
    let store = Faulty::new(store);
    let f = ReleaseLogFollower::new(root);
    store.down.store(true, Ordering::SeqCst);
    for _ in 0..100 {
        let _ = f.refresh(&store).await;
    }
    let d = f.drain_alarms();
    assert_eq!(
        d.ordinary.len(),
        1,
        "an outage, one pause per order, is one alarm"
    );
    assert_eq!(d.total, 100, "but every pause is counted");
}

#[tokio::test]
async fn formats_24_8_a_cancelled_refresh_leaves_every_answer_stopped() {
    let (root, store, _) = scenario("normal_release_to_activation.json");
    let store = Faulty::new(store);
    let f = ReleaseLogFollower::new(root);
    assert!(matches!(
        f.refresh(&store).await,
        RefreshState::Fresh { .. }
    ));
    assert!(f.is_fresh() && f.head_seq().is_some());
    // The next refresh hangs at S3 and is dropped (e.g. a timeout around check_order).
    store.hang.store(true, Ordering::SeqCst);
    {
        let fut = f.refresh(&store);
        let mut fut = std::pin::pin!(fut);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(fut.as_mut().poll(&mut cx).is_pending());
    }
    assert!(!f.is_fresh());
    assert_eq!(f.head_seq(), None);
    assert_eq!(f.switched_off(), None);
    assert_eq!(f.box_file_counts("x", 0), None);
    // A later successful refresh restores the answers.
    store.hang.store(false, Ordering::SeqCst);
    assert!(matches!(
        f.refresh(&store).await,
        RefreshState::Fresh { .. }
    ));
    assert!(f.is_fresh());
}

#[tokio::test]
async fn formats_45_4_a_truncated_listing_pauses_without_fetching_anything() {
    let (root, store, _) = scenario("normal_release_to_activation.json");
    let store = Faulty::new(store);
    let first = ready(store.inner.list_key(Bucket::ReleaseLog, &entry_key(1))).unwrap();
    *store.listing_override.lock().unwrap() = Some((
        entry_key(1),
        KeyListing {
            truncated: true,
            ..first
        },
    ));
    let f = ReleaseLogFollower::new(root);
    assert!(matches!(f.refresh(&store).await, RefreshState::Paused(r) if r.contains("truncated")));
    assert_eq!(
        store.fetches.load(Ordering::SeqCst),
        0,
        "never guesses the object"
    );
    assert!(!f.is_fresh());
}

#[tokio::test]
async fn formats_45_4_a_listing_that_names_an_oldest_but_counts_no_versions_pauses() {
    let (root, store, _) = scenario("normal_release_to_activation.json");
    let store = Faulty::new(store);
    let first = ready(store.inner.list_key(Bucket::ReleaseLog, &entry_key(1))).unwrap();
    assert!(first.oldest.is_some());
    *store.listing_override.lock().unwrap() = Some((
        entry_key(1),
        KeyListing {
            total_versions: 0,
            ..first
        },
    ));
    let f = ReleaseLogFollower::new(root);
    assert!(
        matches!(f.refresh(&store).await, RefreshState::Paused(r) if r.contains("counts none"))
    );
    assert_eq!(store.fetches.load(Ordering::SeqCst), 0);
    assert!(!f.is_fresh());
}
