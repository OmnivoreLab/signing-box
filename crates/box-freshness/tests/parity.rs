//! FORMATS 24, 34.3, 45.2, 45.5: on every caphub-spec-tests release-log scenario, each answer the
//! follower gives equals pb-releaselog's own reading of the same objects: the alarms it raised
//! (equivocation keys as the scenario expects), where it paused, the latest activation of every
//! PCR0, which box files count, and which on switches came after a seq.

mod common;

use box_freshness::*;
use common::{scenarios, VectorStore};
use pb_formats::releaselog::SwitchScope;
use pb_formats::Hash32;
use pb_releaselog::{entry_key, key_number, Alarm, AlarmKind, LogVerifier, Outcome, StoredEntry};
use serde_json::Value;

/// pb-releaselog reading the scenario directly, with every alarm it raised, in order.
fn direct(s: &Value) -> (LogVerifier, Vec<Alarm>) {
    let store = VectorStore::from(s);
    let mut v = LogVerifier::new(Hash32(s["trust_root"].as_str().unwrap().into()));
    let mut alarms = Vec::new();
    loop {
        let key = v.next_key();
        let se = match store.objects.get(&key) {
            None => StoredEntry {
                key: entry_key(key_number(&key).unwrap()),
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
            Ok(p) => {
                alarms.extend(p.alarms);
                if p.outcome == Outcome::EndOfLog {
                    return (v, alarms);
                }
            }
            Err(_) => return (v, alarms),
        }
    }
}

struct Read {
    name: String,
    s: Value,
    follower: ReleaseLogFollower,
    state: RefreshState,
    want: LogVerifier,
    want_alarms: Vec<Alarm>,
}

async fn read_all() -> Vec<Read> {
    let all = scenarios();
    assert_eq!(
        all.len(),
        49,
        "every caphub-spec-tests release-log scenario"
    );
    let mut out = Vec::new();
    for (name, s) in all {
        let store = VectorStore::from(&s);
        let follower = ReleaseLogFollower::new(Hash32(s["trust_root"].as_str().unwrap().into()));
        let state = follower.refresh(&store).await;
        let (want, want_alarms) = direct(&s);
        out.push(Read {
            name,
            s,
            follower,
            state,
            want,
            want_alarms,
        });
    }
    out
}

#[tokio::test]
async fn formats_24_2_alarms_and_equivocations_equal_pb_releaselogs() {
    for r in read_all().await {
        let name = &r.name;
        let d = r.follower.drain_alarms();
        let log = |v: &[FollowerAlarm]| -> Vec<Alarm> {
            v.iter()
                .filter_map(|a| match a {
                    FollowerAlarm::Log(a) => Some(a.clone()),
                    _ => None,
                })
                .collect()
        };
        // An object over 1 MiB is never downloaded: pb-releaselog hashes the stand-in the follower
        // hands it, so that key's hash is not comparable; its Oversized alarm names the key instead.
        let oversized: Vec<u64> = d
            .ordinary
            .iter()
            .filter_map(|a| match a {
                FollowerAlarm::Oversized { key, size } => {
                    assert!(*size > pb_releaselog::MAX_OBJECT_BYTES as u64, "{name}");
                    key_number(key)
                }
                _ => None,
            })
            .collect();
        let comparable = |v: Vec<Alarm>| -> Vec<Alarm> {
            v.into_iter()
                .map(|mut a| {
                    if oversized.contains(&a.key) {
                        a.stored_hash = None;
                    }
                    a
                })
                .collect()
        };
        let (want_high, want_ordinary): (Vec<Alarm>, Vec<Alarm>) = r
            .want_alarms
            .iter()
            .cloned()
            .partition(Alarm::high_severity);
        // FORMATS 69.6: the follower keeps only the first single-signer fork of each signing key,
        // in its own queue, and counts the rest; apply the same grouping to pb-releaselog's raw
        // per-push alarms.
        let mut fork_keys = std::collections::BTreeMap::<String, u64>::new();
        let mut want_forks = Vec::new();
        let want_ordinary: Vec<Alarm> = want_ordinary
            .into_iter()
            .filter(|a| match &a.kind {
                AlarmKind::SingleSignerFork { key_id, .. } => {
                    let n = fork_keys.entry(key_id.0.clone()).or_insert(0);
                    *n += 1;
                    if *n == 1 {
                        want_forks.push(a.clone());
                    }
                    false
                }
                _ => true,
            })
            .collect();
        assert_eq!(d.single_signer_forks, fork_keys, "{name}: forks per key");
        assert_eq!(log(&d.forks), want_forks, "{name}: first fork per key");
        assert_eq!(log(&d.high), want_high, "{name}: high-severity alarms");
        assert_eq!(
            comparable(log(&d.ordinary)),
            comparable(want_ordinary),
            "{name}: ordinary alarms"
        );
        if name.contains("oversized") {
            assert!(
                !oversized.is_empty(),
                "{name}: the oversized object is named"
            );
        }
        let equivocations: Vec<u64> = d
            .high
            .iter()
            .filter_map(|a| match a {
                FollowerAlarm::Log(Alarm {
                    key,
                    kind: AlarmKind::Equivocation { .. },
                    ..
                }) => Some(*key),
                _ => None,
            })
            .collect();
        let expected: Vec<u64> = r.s["expected"]["equivocations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k.as_u64().unwrap())
            .collect();
        assert_eq!(equivocations, expected, "{name}: equivocation keys");
    }
}

#[tokio::test]
async fn formats_24_5_a_pause_is_at_the_key_the_scenario_expects() {
    let mut paused = 0;
    for r in read_all().await {
        let name = &r.name;
        let Some(k) = r.s["expected"]["paused_at"].as_u64() else {
            continue;
        };
        paused += 1;
        assert!(matches!(r.state, RefreshState::Paused(_)), "{name}");
        let d = r.follower.drain_alarms();
        let last_pause = d.ordinary.iter().rev().find_map(|a| match a {
            FollowerAlarm::Paused { key, .. } => Some(key.clone()),
            _ => None,
        });
        assert_eq!(last_pause, Some(entry_key(k)), "{name}: paused key");
        assert_eq!(
            r.want.next_key(),
            entry_key(k),
            "{name}: pb-releaselog agrees"
        );
    }
    assert!(paused > 0, "some scenarios pause");
}

#[tokio::test]
async fn formats_45_2_the_activation_of_every_pcr0_is_pb_releaselogs_latest() {
    for r in read_all().await {
        let name = &r.name;
        let Some(report) = r.want.report() else {
            continue;
        };
        for a in &report.activations {
            let want = latest_activation(&report.activations, &a.pcr0);
            if r.want.is_fresh() {
                assert_eq!(
                    r.follower.activation_of(&a.pcr0),
                    want,
                    "{name}: {}",
                    a.pcr0
                );
            } else {
                assert_eq!(r.follower.activation_of(&a.pcr0), None, "{name}");
            }
        }
        assert_eq!(r.follower.activation_of("never-activated"), None, "{name}");
        // The whole report (§71.24): pb-releaselog's own when fresh, never a stale one. An object
        // over 1 MiB is never downloaded, so hashes derived from it differ (as for alarms); the
        // activations, which the door installer reads, are compared in every scenario.
        let got = r.follower.report();
        let oversized = r
            .follower
            .drain_alarms()
            .ordinary
            .iter()
            .any(|a| matches!(a, FollowerAlarm::Oversized { .. }));
        if !r.want.is_fresh() {
            assert_eq!(got, None, "{name}: report");
        } else if oversized {
            assert_eq!(
                got.map(|g| g.activations),
                Some(report.activations.clone()),
                "{name}"
            );
        } else {
            assert_eq!(got, Some(report.clone()), "{name}: report");
        }
    }
}

#[tokio::test]
async fn formats_34_3_box_files_count_exactly_as_pb_releaselog_says() {
    let mut checked = 0;
    for r in read_all().await {
        let name = &r.name;
        let Some(report) = r.want.report() else {
            continue;
        };
        let fresh = r.want.is_fresh();
        let mut probes: Vec<(String, i64)> = vec![("never-switched-off".into(), 0)];
        for (pcr0, off_at) in &report.box_versions_off {
            for t in [off_at - 1, *off_at, off_at + 1] {
                probes.push((pcr0.clone(), t));
            }
        }
        for (pcr0, t) in probes {
            let want = fresh.then(|| report.box_file_counts(&pcr0, t));
            assert_eq!(
                r.follower.box_file_counts(&pcr0, t),
                want,
                "{name}: {pcr0} at {t}"
            );
            checked += 1;
        }
    }
    // box_version_switched_off switches a box version off; the probes cover "never switched
    // off" on all 49, and t-1, t, t+1 around box_version_switched_off's off time.
    assert!(checked >= 49 + 3, "{checked} probes");
}

#[tokio::test]
async fn formats_34_3_on_switches_after_a_seq_equal_pb_releaselogs() {
    for r in read_all().await {
        let name = &r.name;
        let head = r.want.head().map_or(0, |h| h.0);
        let mut scopes = vec![SwitchScope::All];
        if let Some(report) = r.want.report() {
            scopes.extend(report.switched_off.iter().cloned());
        }
        for scope in &scopes {
            for after in 0..=head + 1 {
                assert_eq!(
                    r.follower.on_switch_after(scope, after),
                    r.want.on_switch_after(scope, after),
                    "{name}: {scope:?} after {after}"
                );
            }
        }
    }
}

#[tokio::test]
async fn formats_45_2_latest_activation_is_the_highest_seq_whatever_the_order() {
    // Built from a real activation: the same PCR0 activated three times, listed out of order.
    let r = read_all()
        .await
        .into_iter()
        .find(|r| {
            r.want
                .report()
                .is_some_and(|rep| !rep.activations.is_empty())
        })
        .unwrap();
    let base = r.want.report().unwrap().activations[0].clone();
    let at = |seq: u64| pb_releaselog::Activation {
        seq,
        ..base.clone()
    };
    let mut other = at(99);
    other.pcr0 = "other".into();
    let list = vec![at(5), at(9), other, at(2)];
    assert_eq!(latest_activation(&list, &base.pcr0), Some(at(9)));
    assert_eq!(latest_activation(&list, "other").map(|a| a.seq), Some(99));
    assert_eq!(latest_activation(&list, "none"), None);
    assert_eq!(latest_activation(&[], &base.pcr0), None);
}
