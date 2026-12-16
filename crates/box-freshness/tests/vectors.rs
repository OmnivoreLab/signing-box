//! FORMATS 24, 34–36, 45.4: the follower reads spec-tests' release-log scenarios (the vectors
//! pb-releaselog tests against) through an in-memory S3, and must reach exactly the state that
//! pb-releaselog reaches reading the same objects directly: same pause point, same head, same off
//! switches and activations. This tests box-freshness's S3 translation (listing → oldest version →
//! StoredEntry), not the validation rules themselves.

mod common;

use box_freshness::*;
use common::{scenarios, VectorStore};
use pb_formats::Hash32;
use pb_releaselog::{entry_key, key_number, LogVerifier, Outcome, StoredEntry};
use serde_json::Value;
use std::future::Future;
/// pb-releaselog's own reading of the scenario (as its spec_vectors test does).
fn direct(s: &Value) -> LogVerifier {
    let store = VectorStore::from(s);
    let mut v = LogVerifier::new(Hash32(s["trust_root"].as_str().unwrap().into()));
    loop {
        let key = v.next_key();
        let k = key_number(&key).unwrap();
        let se = match store.objects.get(&key) {
            None => StoredEntry {
                key: entry_key(k),
                stored_at: 0,
                versions: 0,
                delete_markers: 0,
                bytes: Ok(vec![]),
                full_object_checksum: true,
            },
            Some(o) => StoredEntry {
                key: key.clone(),
                stored_at: o.stored_at,
                versions: o.versions.len() as u32,
                delete_markers: u32::from(o.delete_marker),
                bytes: if !o.fetchable || o.checksum == "mismatch" {
                    Err("unfetchable".into())
                } else {
                    o.versions.first().cloned().ok_or_else(|| "none".into())
                },
                full_object_checksum: o.checksum != "missing",
            },
        };
        match v.push(&se) {
            Ok(p) if p.outcome == Outcome::EndOfLog => return v,
            Ok(_) => {}
            Err(_) => return v,
        }
    }
}

#[tokio::test]
async fn formats_24_follower_matches_pb_releaselog_on_every_spec_scenario() {
    let all = scenarios();
    assert!(all.len() >= 40, "found {} scenarios", all.len());
    for (name, s) in all {
        let store = VectorStore::from(&s);
        let follower = ReleaseLogFollower::new(Hash32(s["trust_root"].as_str().unwrap().into()));
        let state = follower.refresh(&store).await;
        let want = direct(&s);
        let paused_at = s["expected"]["paused_at"].as_u64();
        match (&state, paused_at) {
            (RefreshState::Paused(_), Some(_)) => {}
            (RefreshState::Fresh { head_seq }, None) => {
                assert_eq!(Some(*head_seq), want.head().map(|h| h.0), "{name}: head");
            }
            (RefreshState::Paused(r), None) if want.head().is_none() => {
                // No entry 1 at all: never fresh (FORMATS 24.8).
                assert!(r.contains("entry 1"), "{name}: {r}");
            }
            (RefreshState::Paused(r), None) if want.unsettled().is_some() => {
                // One key signed an entry this build cannot read: the log goes on, but nothing is fresh.
                assert!(r.contains("cannot be read here"), "{name}: {r}");
            }
            other => panic!("{name}: follower {other:?}, expected paused_at {paused_at:?}"),
        }
        assert_eq!(follower.is_fresh(), want.is_fresh(), "{name}: fresh");
        assert_eq!(
            follower.head_seq(),
            want.is_fresh().then(|| want.head().map(|h| h.0)).flatten(),
            "{name}"
        );
        assert_eq!(
            follower.switched_off(),
            want.switched_off().map(<[_]>::to_vec),
            "{name}: off switches"
        );
        let report = want.report();
        let activations = report
            .as_ref()
            .map(|r| r.activations.clone())
            .unwrap_or_default();
        for a in &activations {
            if want.is_fresh() {
                let mine = follower.activation_of(&a.pcr0).unwrap();
                assert!(mine.seq >= a.seq, "{name}: activation of {}", a.pcr0);
            } else {
                assert!(
                    follower.activation_of(&a.pcr0).is_none(),
                    "{name}: not fresh → None"
                );
            }
        }
        if want.is_fresh() {
            assert_eq!(
                follower.pcr0_allow_list(),
                report.map(|r| r.pcr0_allow_list()),
                "{name}"
            );
        } else {
            assert!(
                follower.pcr0_allow_list().is_none() && follower.box_file_counts("x", 0).is_none()
            );
        }
    }
}

#[tokio::test]
async fn formats_24_a_paused_follower_resumes_when_the_read_succeeds() {
    let (_, s) = scenarios()
        .into_iter()
        .find(|(n, _)| n == "checksum_mismatch_pauses.json")
        .unwrap();
    let mut store = VectorStore::from(&s);
    let follower = ReleaseLogFollower::new(Hash32(s["trust_root"].as_str().unwrap().into()));
    assert!(matches!(
        follower.refresh(&store).await,
        RefreshState::Paused(_)
    ));
    assert!(!follower.is_fresh());
    assert_eq!(follower.head_seq(), None);
    // The read succeeds later: the pause never latches (FORMATS 24.5).
    let key = entry_key(3);
    store.objects.get_mut(&key).unwrap().checksum = "ok".into();
    assert!(matches!(
        follower.refresh(&store).await,
        RefreshState::Fresh { .. }
    ));
    assert!(follower.is_fresh());
}

#[tokio::test]
async fn formats_24_8_an_unreachable_store_leaves_every_answer_stopped() {
    struct Down;
    impl ObjectStore for Down {
        fn list_key(
            &self,
            _: Bucket,
            _: &str,
        ) -> impl Future<Output = Result<KeyListing, StoreError>> + Send {
            std::future::ready(Err(StoreError::Unavailable("timeout".into())))
        }
        fn get_version(
            &self,
            _: Bucket,
            _: &str,
            _: &str,
            _: u64,
        ) -> impl Future<Output = Result<Fetched, StoreError>> + Send {
            std::future::ready(Err(StoreError::Unavailable("timeout".into())))
        }
    }
    let follower = ReleaseLogFollower::new(Hash32::of(b"root"));
    assert!(matches!(
        follower.refresh(&Down).await,
        RefreshState::Paused(_)
    ));
    assert_eq!(follower.refresh_now(&Down).await, None);
    assert!(!follower.is_fresh());
    assert_eq!(follower.head_seq(), None);
    assert_eq!(follower.switched_off(), None);
    assert!(!follower.on_switch_after(&pb_formats::releaselog::SwitchScope::All, 0));
    assert_eq!(follower.box_file_counts("x", 0), None);
    let drained = follower.drain_alarms();
    assert!(drained.total >= 2 && matches!(drained.ordinary[0], FollowerAlarm::Paused { .. }));
    assert!(drained.high.is_empty() && drained.high_total == 0);
}
