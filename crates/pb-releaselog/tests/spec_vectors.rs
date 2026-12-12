//! caphub-spec-tests' FORMATS §24/§34/§36 release-log scenarios (signing-box pb/caphub-spec-tests
//! 9fa37d4, tests/spec/vectors/releaselog/*.json, copied byte for byte). Each scenario lists
//! objects per key (versions oldest first, delete marker, fetchable, checksum state) and the
//! expected effect of every key the reader passes (`applied` / `no_op`), the keys raising the
//! high-severity equivocation alarm, and the key where the reader pauses, if any.

use pb_formats::common::{B64u, Hash32};
use pb_releaselog::{entry_key, key_number, AlarmKind, LogVerifier, Outcome, StoredEntry};
use serde_json::Value;

fn stored(o: Option<&Value>, k: u64) -> StoredEntry {
    let Some(o) = o else {
        return StoredEntry {
            key: entry_key(k),
            stored_at: 0,
            versions: 0,
            delete_markers: 0,
            bytes: Err("absent".into()),
            full_object_checksum: true,
        };
    };
    let versions: Vec<Vec<u8>> = o["versions_b64u"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| B64u(v.as_str().unwrap().into()).decode().unwrap())
        .collect();
    // §34.1: "missing" = no full-object checksum (a no-op); "mismatch" = bytes differ from the
    // stored checksum (a pause, like an unreadable object); absent field = "ok".
    let checksum = o["checksum"].as_str().unwrap_or("ok");
    let bytes = if !o["fetchable"].as_bool().unwrap() || checksum == "mismatch" {
        Err("not fetchable or checksum mismatch".to_string())
    } else {
        versions
            .first()
            .cloned()
            .ok_or_else(|| "no version".to_string())
    };
    StoredEntry {
        key: o["key"].as_str().unwrap().into(),
        stored_at: o["s3_stored_at"].as_i64().unwrap(),
        versions: versions.len() as u32,
        delete_markers: u32::from(o["delete_marker"].as_bool().unwrap()),
        bytes,
        full_object_checksum: checksum != "missing",
    }
}

struct Reading {
    effects: Vec<(u64, String)>,
    equivocations: Vec<u64>,
    paused_at: Option<u64>,
}

fn replay(s: &Value) -> Reading {
    let objects = s["objects"].as_array().unwrap();
    let mut v = LogVerifier::new(Hash32(s["trust_root"].as_str().unwrap().into()));
    let mut r = Reading {
        effects: vec![],
        equivocations: vec![],
        paused_at: None,
    };
    for k in 1.. {
        let o = objects
            .iter()
            .find(|o| key_number(o["key"].as_str().unwrap()) == Some(k));
        match v.push(&stored(o, k)) {
            Err(_) => {
                r.paused_at = Some(k);
                break;
            }
            Ok(p) => {
                if p.alarms
                    .iter()
                    .any(|a| matches!(a.kind, AlarmKind::Equivocation { .. }))
                {
                    r.equivocations.push(k);
                }
                match p.outcome {
                    Outcome::Applied => r.effects.push((k, "applied".into())),
                    Outcome::Ignored => r.effects.push((k, "no_op".into())),
                    Outcome::EndOfLog => break,
                }
            }
        }
    }
    r
}

#[test]
fn spec_formats_24_spec_tests_scenarios_match_expected_effects() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/spec");
    let mut n = 0;
    let mut bad = Vec::new();
    for f in std::fs::read_dir(dir).unwrap() {
        let path = f.unwrap().path();
        let s: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let name = s["name"].as_str().unwrap().to_string();
        let exp = &s["expected"];
        let want: Vec<(u64, String)> = exp["effects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e[0].as_u64().unwrap(), e[1].as_str().unwrap().to_string()))
            .collect();
        let want_eq: Vec<u64> = exp["equivocations"]
            .as_array()
            .map(|a| a.iter().map(|k| k.as_u64().unwrap()).collect())
            .unwrap_or_default();
        let want_pause = exp["paused_at"].as_u64();
        let got = replay(&s);
        if got.effects != want || got.paused_at != want_pause || got.equivocations != want_eq {
            bad.push(format!(
                "{name}: got {:?} eq {:?} paused {:?}; want {want:?} eq {want_eq:?} paused {want_pause:?}",
                got.effects, got.equivocations, got.paused_at
            ));
        }
        n += 1;
    }
    assert!(n >= 44, "only {n} scenarios");
    assert!(
        bad.is_empty(),
        "{} scenario(s) differ:\n{}",
        bad.len(),
        bad.join("\n")
    );
}
