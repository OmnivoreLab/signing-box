//! Published cross-language vectors for `Pcr0AllowList` (FORMATS §31), at
//! crates/pb-releaselog/vectors/releaselog.pcr0_allow_list.{empty,multi}.json. pb-ledger (Go) parses
//! the same files. This test holds them to the Rust implementation byte for byte.

use pb_formats::canonical::canonical_bytes;
use pb_formats::common::Hash32;
use pb_formats::releaselog::{Pcr0AllowList, Pcrs, SwitchScope};
use pb_releaselog::{Activation, LogReport};

fn load(name: &str) -> (String, Pcr0AllowList, String) {
    let p = format!(
        "{}/vectors/releaselog.pcr0_allow_list.{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    let list: Pcr0AllowList = serde_json::from_value(v["object"].clone()).unwrap();
    (
        v["canonical"].as_str().unwrap().to_string(),
        list,
        v["sha256"].as_str().unwrap().to_string(),
    )
}

#[test]
fn spec_formats_31_vectors_are_canonical_and_hash_as_published() {
    for name in ["empty", "multi"] {
        let (canonical, list, sha) = load(name);
        assert_eq!(
            canonical_bytes(&list).unwrap(),
            canonical.as_bytes(),
            "{name}"
        );
        assert_eq!(Hash32::of(canonical.as_bytes()).0, sha, "{name}");
        let back: Pcr0AllowList = serde_json::from_str(&canonical).unwrap();
        assert_eq!(back, list, "{name}");
        assert!(
            list.entries.windows(2).all(|w| w[0].pcr0 < w[1].pcr0),
            "{name}: sorted by pcr0"
        );
    }
}

#[test]
fn spec_formats_31_implementation_produces_the_multi_vector() {
    let (canonical, want, _) = load("multi");
    let act = |seq, pcr0: &str| Activation {
        seq,
        release_seq: seq - 1,
        pcr0: pcr0.into(),
        pcrs: Pcrs {
            pcr0: pcr0.into(),
            pcr1: pcr0.into(),
            pcr2: pcr0.into(),
        },
        fast_lane: false,
        stored_at: 0,
    };
    let off_pcr = "dd".repeat(48);
    let rep = LogReport {
        integrations: Default::default(),
        log_id: want.log_id.clone(),
        head_seq: want.log_seq,
        head_hash: want.log_head_hash.clone(),
        keys_read: want.log_seq,
        key_set_version: 1,
        // Unsorted input; a re-activation (seq 7 supersedes 5); a version that is switched off.
        activations: vec![
            act(12, &"c3".repeat(48)),
            act(5, &"a1".repeat(48)),
            act(4, &"5a".repeat(48)),
            act(7, &"a1".repeat(48)),
            act(9, &off_pcr),
        ],
        switched_off: vec![SwitchScope::BoxVersion {
            pcr0: off_pcr.clone(),
        }],
        alarms: vec![],
        alarms_total: 0,
        equivocations_total: 0,
        first_equivocation: None,
        single_signer_forks: Default::default(),
        signed_refused_first: 0,
        stray_keys: vec![],
        beyond_end: vec![],
        fresh: true,
        box_versions_off: [(off_pcr, 1)].into_iter().collect(),
        box_version_periods: Default::default(),
        enrolled_servers: Default::default(),
        break_glass: vec![],
        break_glass_total: 0,
        releases: Default::default(),
        dev_passed: vec![],
        dev_runner_since: None,
        last_off_all: None,
        last_off_box_version: Default::default(),
    };
    let got = rep.pcr0_allow_list();
    assert_eq!(got, want);
    assert_eq!(canonical_bytes(&got).unwrap(), canonical.as_bytes());
}

/// FORMATS §31.5: the v2 builder reproduces the generator's v2 multi vector byte for byte, from the
/// same log state v1 uses (unsorted input, a re-activation, a version switched off) plus the root.
#[test]
fn spec_formats_31_5_implementation_produces_the_v2_multi_vector() {
    use pb_formats::releaselog::{parse_pcr0_allow_list_v2, Pcr0AllowListV2};
    let p = format!(
        "{}/../pb-formats/vectors/releaselog.pcr0_allow_list_v2.multi.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    let canonical = v["canonical"].as_str().unwrap();
    let want: Pcr0AllowListV2 = parse_pcr0_allow_list_v2(canonical.as_bytes()).unwrap();
    let act = |seq, pcr0: &str| Activation {
        seq,
        release_seq: seq - 1,
        pcr0: pcr0.into(),
        pcrs: Pcrs {
            pcr0: pcr0.into(),
            pcr1: pcr0.into(),
            pcr2: pcr0.into(),
        },
        fast_lane: false,
        stored_at: 0,
    };
    let off_pcr = "dd".repeat(48);
    let rep = LogReport {
        integrations: Default::default(),
        log_id: want.log_id.clone(),
        head_seq: want.log_seq,
        head_hash: want.log_head_hash.clone(),
        keys_read: want.log_seq,
        key_set_version: 1,
        activations: vec![
            act(12, &"c3".repeat(48)),
            act(5, &"a1".repeat(48)),
            act(4, &"5a".repeat(48)),
            act(7, &"a1".repeat(48)),
            act(9, &off_pcr),
        ],
        switched_off: vec![SwitchScope::BoxVersion {
            pcr0: off_pcr.clone(),
        }],
        alarms: vec![],
        alarms_total: 0,
        equivocations_total: 0,
        first_equivocation: None,
        single_signer_forks: Default::default(),
        signed_refused_first: 0,
        stray_keys: vec![],
        beyond_end: vec![],
        fresh: true,
        box_versions_off: [(off_pcr, 1)].into_iter().collect(),
        box_version_periods: Default::default(),
        enrolled_servers: Default::default(),
        break_glass: vec![],
        break_glass_total: 0,
        releases: Default::default(),
        dev_passed: vec![],
        dev_runner_since: None,
        last_off_all: None,
        last_off_box_version: Default::default(),
    };
    let got = rep.pcr0_allow_list_v2(want.attestation_root_sha256.clone());
    assert_eq!(got, want);
    assert_eq!(canonical_bytes(&got).unwrap(), canonical.as_bytes());
    // Same entries as v1 from the same state; v1 is unchanged.
    assert_eq!(got.entries, rep.pcr0_allow_list().entries);
    assert_eq!(rep.pcr0_allow_list().v, 1);
}
