//! level: component
//! Release-log reading (S:Release flow; F§7, F§13.9–13.10, F§18.2–18.3, F§24) against every wired
//! reader. Component level: PENDING(box-freshness) until a reader adapter is wired.
//! `spec-test.sh --vectors` also writes each scenario as a JSON vector for readers in other repos
//! (`caphub verify`, `caphub watch`).
//!
//! F§24: nothing anyone writes stops the log. Every object is the next valid entry or a no-op + alarm;
//! only a transient read failure pauses a reader. Expected effects are listed per S3 key, from key 1.

use pb_formats::canonical::canonical_bytes;
use pb_formats::releaselog::*;
use pb_formats::{B64u, Hash32};
use pb_spec_tests::fixtures::releaselog::*;
use pb_spec_tests::fixtures::{DAY, MINUTE, T0};
use pb_spec_tests::sut::release_log::{assert_all_read, Effect, Input, Reading};

const A: Effect = Effect::Applied;
const N: Effect = Effect::NoOp;

fn fx(effects: &[Effect]) -> Vec<(u64, Effect)> {
    effects
        .iter()
        .enumerate()
        .map(|(i, e)| (i as u64 + 1, *e))
        .collect()
}

/// Writes the scenario as a vector (when asked, and then only writes: every scenario of a test is
/// exported even while no reader is wired), otherwise checks every wired reader.
#[track_caller]
fn expect_full(
    name: &str,
    rules: &[&str],
    objects: &[StoredObject],
    trust_root: &Hash32,
    effects: &[Effect],
    paused_at: Option<u64>,
    equivocations: &[u64],
) {
    let reading = Reading {
        effects: fx(effects),
        paused_at,
        equivocations: equivocations.to_vec(),
    };
    if let Ok(dir) = std::env::var("PB_SPEC_WRITE_VECTORS") {
        let objs: Vec<serde_json::Value> = objects
            .iter()
            .map(|o| serde_json::json!({ "key": o.key_name(), "versions_b64u": o.versions.iter().map(|v| B64u::encode(v).0).collect::<Vec<_>>(), "delete_marker": o.delete_marker, "s3_stored_at": o.stored_at, "fetchable": o.fetchable, "checksum": format!("{:?}", o.checksum).to_lowercase() }))
            .collect();
        let v = serde_json::json!({ "name": name, "rules": rules, "format": "FORMATS §24, §34–36 (contracts-v0.21)", "trust_root": trust_root.0, "objects": objs, "expected": reading });
        std::fs::create_dir_all(&dir).expect("vector dir");
        std::fs::write(
            format!("{dir}/{name}.json"),
            serde_json::to_string_pretty(&v).unwrap() + "\n",
        )
        .expect("write vector");
        return;
    }
    assert_all_read(
        &Input {
            trust_root,
            objects,
        },
        &reading,
    );
}

#[track_caller]
fn expect(
    name: &str,
    rules: &[&str],
    objects: &[StoredObject],
    trust_root: &Hash32,
    effects: &[Effect],
    paused_at: Option<u64>,
) {
    expect_full(name, rules, objects, trust_root, effects, paused_at, &[]);
}

#[track_caller]
fn expect_log(
    name: &str,
    rules: &[&str],
    b: &LogBuilder,
    effects: &[Effect],
    paused_at: Option<u64>,
) {
    expect(name, rules, &b.objects, &b.trust_root(), effects, paused_at);
}

#[track_caller]
fn expect_log_equivocating(
    name: &str,
    rules: &[&str],
    b: &LogBuilder,
    effects: &[Effect],
    equivocations: &[u64],
) {
    expect_full(
        name,
        rules,
        &b.objects,
        &b.trust_root(),
        effects,
        None,
        equivocations,
    );
}

fn log(label: &str) -> LogBuilder {
    LogBuilder::new(KeyRing::standard(label))
}

/// key_set, release, run_staging, staging_passed (keys 1–4, all valid); returns the release's seq (2).
fn released(b: &mut LogBuilder) -> u64 {
    let r = b.push(release("r1"), &["engineer-1", "engineer-2"], T0 + DAY);
    b.push(
        EntryBody::RunStaging { release_seq: r },
        &["engineer-1", "engineer-3"],
        T0 + DAY + MINUTE,
    );
    b.push(staging_passed(r), &["staging-runner"], T0 + 2 * DAY);
    r
}

fn junk(i: usize) -> Vec<u8> {
    format!("junk object {i}").into_bytes()
}

// ---------- structure (F§24.1–24.5) ----------

// covers: SPEC-REL-8, SPEC-REL-13, SPEC-REL-14, SPEC-REL-15, SPEC-REL-25
#[test]
#[ignore = "spec gate"]
fn normal_release_to_activation_applies() {
    let mut b = log("happy");
    let r = released(&mut b);
    b.push(
        activation(r, "r1", false, None),
        &["manager-1", "manager-2"],
        T0 + DAY + FOURTEEN_DAYS,
    );
    expect_log(
        "normal_release_to_activation",
        &["SPEC-REL-15"],
        &b,
        &[A, A, A, A, A],
        None,
    );
}

// covers: SPEC-REL-25
#[test]
#[ignore = "spec gate"]
fn entry_one_is_the_first_object_matching_the_trust_root() {
    let mut b = log("root");
    released(&mut b);
    // Two objects written before the genesis: keys shift, they are no-ops.
    let mut objects: Vec<StoredObject> = (1..=2)
        .map(|i| StoredObject {
            key: i,
            versions: vec![junk(i as usize)],
            delete_marker: false,
            stored_at: T0 - DAY,
            fetchable: true,
            checksum: Checksum::Ok,
        })
        .collect();
    objects.extend(b.objects.iter().cloned().map(|mut o| {
        o.key += 2;
        o
    }));
    expect(
        "objects_before_entry_one",
        &["SPEC-REL-25"],
        &objects,
        &b.trust_root(),
        &[N, N, A, A, A, A],
        None,
    );
    // A different pinned root: no object is entry 1, so nothing applies.
    expect(
        "trust_root_matches_nothing",
        &["SPEC-REL-25"],
        &b.objects,
        &Hash32::of(b"another genesis"),
        &[N, N, N, N],
        None,
    );
}

// covers: SPEC-REL-9
#[test]
#[ignore = "spec gate"]
fn the_listing_ends_at_the_first_missing_key() {
    let mut b = log("end");
    released(&mut b);
    b.drop_object(3);
    expect_log(
        "listing_ends_at_missing_key",
        &["SPEC-REL-9"],
        &b,
        &[A, A],
        None,
    );
}

// covers: SPEC-REL-9
#[test]
#[ignore = "spec gate"]
fn with_several_versions_the_oldest_is_the_object() {
    let mut b = log("versions");
    released(&mut b);
    b.object_mut(3).versions.push(junk(0));
    expect_log(
        "newer_version_ignored",
        &["SPEC-REL-9"],
        &b,
        &[A, A, A, A],
        None,
    );
    b.object_mut(3).versions.insert(0, junk(1));
    // Key 3 is now junk; the entry at key 4 chained onto key 3's entry, so it no longer applies either.
    expect_log(
        "older_junk_version_wins",
        &["SPEC-REL-9"],
        &b,
        &[A, A, N, N],
        None,
    );
}

// covers: SPEC-REL-9
#[test]
#[ignore = "spec gate"]
fn delete_markers_are_ignored() {
    let mut b = log("del");
    released(&mut b);
    b.object_mut(3).delete_marker = true;
    expect_log(
        "delete_marker_ignored",
        &["SPEC-REL-9"],
        &b,
        &[A, A, A, A],
        None,
    );
}

// covers: SPEC-REL-9, SPEC-REL-34
#[test]
#[ignore = "spec gate"]
fn an_unreadable_object_pauses_the_reader_until_it_reads() {
    let mut b = log("unfetch");
    released(&mut b);
    b.object_mut(2).fetchable = false;
    expect_log(
        "unfetchable_pauses",
        &["SPEC-REL-9", "SPEC-REL-34"],
        &b,
        &[A],
        Some(2),
    );
    b.object_mut(2).fetchable = true;
    expect_log(
        "unfetchable_resumes",
        &["SPEC-REL-9", "SPEC-REL-34"],
        &b,
        &[A, A, A, A],
        None,
    );
}

// covers: SPEC-REL-26, SPEC-REL-31
#[test]
#[ignore = "spec gate"]
fn junk_non_canonical_and_oversized_objects_are_noops() {
    let mut b = log("bytes");
    b.push_bytes(b"this is not json".to_vec(), T0 + DAY);
    let e = b.sign(
        b.entry(off_switch(scope_exchange()), T0 + DAY),
        &["engineer-1"],
    );
    let mut spaced = serde_json::to_vec_pretty(&e).unwrap();
    spaced.push(b'\n');
    b.push_bytes(spaced, T0 + DAY);
    let mut extra = serde_json::to_value(&e).unwrap();
    extra["x_smuggled"] = "1".into();
    b.push_bytes(canonical_bytes(&extra).unwrap(), T0 + DAY);
    let big = EntryBody::OffSwitch {
        scope: scope_exchange(),
        reason_code: "x".repeat(1_100_000),
    };
    b.push_noop(big, &["engineer-1"], T0 + DAY);
    let mut v2 = b.entry(off_switch(scope_exchange()), T0 + DAY);
    v2.v = 2;
    let v2 = b.sign(v2, &["engineer-1"]);
    b.push_entry(&v2, T0 + DAY, false);
    b.push(off_switch(scope_exchange()), &["engineer-2"], T0 + DAY);
    expect_log(
        "junk_noncanonical_oversized_v2",
        &["SPEC-REL-26", "SPEC-REL-31"],
        &b,
        &[A, N, N, N, N, N, A],
        None,
    );
}

// covers: SPEC-REL-9, SPEC-REL-26
#[test]
#[ignore = "spec gate"]
fn junk_at_every_next_key_never_stops_the_log() {
    let mut b = log("flood");
    for i in 0..6 {
        b.push_bytes(junk(i), T0 + DAY);
    }
    b.push(off_switch(scope_exchange()), &["engineer-1"], T0 + 2 * DAY);
    expect_log(
        "junk_flood",
        &["SPEC-REL-9"],
        &b,
        &[A, N, N, N, N, N, N, A],
        None,
    );
}

// covers: SPEC-REL-33
#[test]
#[ignore = "spec gate"]
fn entries_from_another_log_never_apply() {
    let mut b = log("logid");
    let mut e = b.entry(release("r1"), T0 + DAY);
    e.log_id = Hash32::of(b"a dev or rehearsal log");
    let e = b.sign(e, &["engineer-1", "engineer-2"]);
    b.push_entry(&e, T0 + DAY, false);
    b.push(release("r1"), &["engineer-1", "engineer-2"], T0 + DAY);
    expect_log("other_log_id", &["SPEC-REL-33"], &b, &[A, N, A], None);
}

// ---------- chain and equivocation (F§24.2) ----------

// covers: SPEC-REL-8
#[test]
#[ignore = "spec gate"]
fn validly_signed_entry_with_wrong_prev_hash_is_a_noop() {
    let mut b = log("fork");
    released(&mut b);
    let mut e = b.entry(
        EntryBody::OnSwitch {
            scope: SwitchScope::All,
        },
        T0 + 3 * DAY,
    );
    e.prev_hash = Some(Hash32::of(b"some other head"));
    let e = b.sign(e, &["engineer-1", "engineer-2"]);
    b.push_entry(&e, T0 + 3 * DAY, false);
    b.push(off_switch(scope_exchange()), &["engineer-2"], T0 + 4 * DAY);
    expect_log_equivocating(
        "signed_fork_noop",
        &["SPEC-REL-8"],
        &b,
        &[A, A, A, A, N, A],
        &[5],
    );
}

// covers: SPEC-REL-8
#[test]
#[ignore = "spec gate"]
fn an_already_used_seq_with_different_content_is_a_noop() {
    let mut b = log("equiv");
    released(&mut b);
    let first = b.sign(
        b.entry(off_switch(scope_exchange()), T0 + 3 * DAY),
        &["engineer-1"],
    );
    let second = b.sign(
        b.entry(
            EntryBody::OnSwitch {
                scope: SwitchScope::All,
            },
            T0 + 3 * DAY,
        ),
        &["engineer-1", "engineer-2"],
    );
    b.push_entry(&first, T0 + 3 * DAY, true);
    b.push_entry(&second, T0 + 3 * DAY, false);
    expect_log_equivocating(
        "same_seq_different_content",
        &["SPEC-REL-8"],
        &b,
        &[A, A, A, A, A, N],
        &[6],
    );
}

// covers: SPEC-REL-8
#[test]
#[ignore = "spec gate"]
fn a_replayed_old_entry_is_a_noop() {
    let mut b = log("replay");
    released(&mut b);
    let old = b.bytes_at(2);
    b.push_bytes(old, T0 + 3 * DAY);
    b.push(off_switch(scope_exchange()), &["engineer-1"], T0 + 4 * DAY);
    expect_log(
        "replayed_old_entry",
        &["SPEC-REL-8"],
        &b,
        &[A, A, A, A, N, A],
        None,
    );
}

// covers: SPEC-REL-8, SPEC-REL-10, SPEC-REL-13
#[test]
#[ignore = "spec gate"]
fn under_signed_entry_is_a_noop_and_seq_counts_valid_entries_only() {
    let mut b = log("under");
    b.push_noop(release("r1"), &["engineer-1"], T0 + DAY);
    // The next valid entry carries seq 2 at key 3.
    let s = b.push(off_switch(scope_exchange()), &["engineer-2"], T0 + 2 * DAY);
    assert_eq!(s, 2);
    expect_log(
        "under_signed_release",
        &["SPEC-REL-10", "SPEC-REL-13"],
        &b,
        &[A, N, A],
        None,
    );
}

// covers: SPEC-REL-10
#[test]
#[ignore = "spec gate"]
fn any_invalid_or_unknown_signature_makes_the_entry_a_noop() {
    let mut b = log("badsig");
    let mut e = b.sign(
        b.entry(release("r1"), T0 + DAY),
        &["engineer-1", "engineer-2", "engineer-3"],
    );
    let mut sig = e.signatures[2].sig.decode().unwrap();
    sig[100] ^= 1;
    e.signatures[2].sig = B64u::encode(&sig);
    b.push_entry(&e, T0 + DAY, false);
    let mut e = b.sign(
        b.entry(release("r2"), T0 + 2 * DAY),
        &["engineer-1", "engineer-2"],
    );
    e.signatures
        .push(Signer::ml_dsa("engineer-9", Role::Engineer, "outsider").signature(&e));
    b.push_entry(&e, T0 + 2 * DAY, false);
    let mut e = b.sign(b.entry(release("r3"), T0 + 3 * DAY), &["engineer-1"]);
    e.signatures
        .push(Signer::ml_dsa("engineer-2", Role::Engineer, "impostor").signature(&e));
    b.push_entry(&e, T0 + 3 * DAY, false);
    b.push(release("r4"), &["engineer-1", "engineer-2"], T0 + 4 * DAY);
    expect_log(
        "invalid_or_unknown_signature",
        &["SPEC-REL-10"],
        &b,
        &[A, N, N, N, A],
        None,
    );
}

// ---------- thresholds and signers (F§7, F§13.10, F§18.2) ----------

// covers: SPEC-REL-10, SPEC-REL-13
#[test]
#[ignore = "spec gate"]
fn thresholds_count_distinct_keys_in_the_right_role() {
    let mut b = log("roles");
    b.push_noop(release("twice"), &["engineer-1", "engineer-1"], T0 + DAY);
    b.push_noop(release("managers"), &["manager-1", "manager-2"], T0 + DAY);
    b.push(
        release("extra"),
        &["engineer-1", "engineer-2", "manager-1"],
        T0 + DAY,
    );
    expect_log(
        "threshold_roles",
        &["SPEC-REL-10", "SPEC-REL-13"],
        &b,
        &[A, N, N, A],
        None,
    );
}

// covers: SPEC-REL-13
#[test]
#[ignore = "spec gate"]
fn engineer_entries_need_two_engineers() {
    let mut b = log("eng");
    // run_staging / run_production name a real, earlier release (not the genesis key set).
    let r = b.push(release("r1"), &["engineer-1", "engineer-2"], T0 + DAY);
    let bodies = [
        EntryBody::RunStaging { release_seq: r },
        EntryBody::RunProduction { release_seq: r },
        EntryBody::ServerEnroll {
            server_id: "hz-1".into(),
            ip: "192.0.2.10".into(),
            public_key: B64u::encode(&[7u8; 32]),
        },
        EntryBody::BreakGlass {
            server_id: "hz-1".into(),
            minutes: 60,
            reason: "spec".into(),
        },
    ];
    let mut want = vec![A, A];
    for body in bodies {
        b.push_noop(body.clone(), &["engineer-2"], T0 + DAY);
        b.push(body, &["engineer-2", "engineer-3"], T0 + DAY);
        want.extend([N, A]);
    }
    expect_log("engineer_entries", &["SPEC-REL-13"], &b, &want, None);
}

// covers: SPEC-REL-11, SPEC-TLS-9
#[test]
#[ignore = "spec gate"]
fn signature_algorithm_must_match_the_member() {
    let mut b = LogBuilder::new(KeyRing::standard("alg").with_ed25519("engineer-3", "alg ed"));
    b.push(release("ed"), &["engineer-1", "engineer-3"], T0 + DAY);
    let mut e = b.sign(
        b.entry(release("claimed-ed"), T0 + DAY),
        &["engineer-1", "engineer-2"],
    );
    e.signatures[1].alg = SigAlg::Ed25519;
    b.push_entry(&e, T0 + DAY, false);
    let mut e = b.sign(b.entry(release("ctx"), T0 + DAY), &["engineer-1"]);
    let ctx_sig = pb_spec_tests::fixtures::mldsa::MlDsaKey::from_label("alg engineer-2")
        .sign_with_context(&e.signing_bytes().unwrap(), b"caphub");
    e.signatures.push(EntrySignature {
        signer: "engineer-2".into(),
        alg: SigAlg::MlDsa65,
        sig: B64u::encode(&ctx_sig),
    });
    b.push_entry(&e, T0 + DAY, false);
    expect_log(
        "signature_algorithm",
        &["SPEC-REL-11", "SPEC-TLS-9"],
        &b,
        &[A, A, N, N],
        None,
    );
}

// covers: SPEC-REL-12
#[test]
#[ignore = "spec gate"]
fn engineer_only_key_change_and_the_new_set_in_force() {
    let mut b = log("ks");
    let new_ring = KeyRing::standard("ks").with_rekeyed("engineer-3", "ks engineer-3 v2");
    b.push(
        EntryBody::KeySet {
            set_version: 2,
            members: new_ring.members(),
        },
        &["engineer-1", "engineer-2"],
        T0 + DAY,
    );
    let old_e3 = Signer::ml_dsa("engineer-3", Role::Engineer, "ks engineer-3");
    b.ring = new_ring;
    b.push(
        release("new-e3"),
        &["engineer-1", "engineer-3"],
        T0 + 2 * DAY,
    );
    let mut e = b.sign(b.entry(release("old-e3"), T0 + 2 * DAY), &["engineer-1"]);
    e.signatures.push(old_e3.signature(&e));
    b.push_entry(&e, T0 + 2 * DAY, false);
    let newer = KeyRing::standard("ks")
        .with_rekeyed("engineer-3", "ks engineer-3 v2")
        .with_rekeyed("engineer-2", "ks engineer-2 v2");
    b.push(
        EntryBody::KeySet {
            set_version: 3,
            members: newer.members(),
        },
        &["manager-1", "manager-3"],
        T0 + 3 * DAY,
    );
    expect_log(
        "key_set_engineer_change",
        &["SPEC-REL-12"],
        &b,
        &[A, A, A, N, A],
        None,
    );
}

// covers: SPEC-REL-12
#[test]
#[ignore = "spec gate"]
fn other_key_set_changes_need_two_managers_and_the_next_version() {
    let mut b = log("ks2");
    let mgr_change = KeyRing::standard("ks2").with_rekeyed("manager-3", "ks2 manager-3 v2");
    b.push_noop(
        EntryBody::KeySet {
            set_version: 2,
            members: mgr_change.members(),
        },
        &["engineer-1", "engineer-2"],
        T0 + DAY,
    );
    b.push_noop(
        EntryBody::KeySet {
            set_version: 3,
            members: mgr_change.members(),
        },
        &["manager-1", "manager-2"],
        T0 + DAY,
    );
    b.push(
        EntryBody::KeySet {
            set_version: 2,
            members: mgr_change.members(),
        },
        &["manager-1", "manager-2"],
        T0 + DAY,
    );
    let mut der = KeyRing::standard("ks2").members();
    let mut spki = vec![
        0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
    ];
    spki.extend(der[0].public_key.decode().unwrap());
    der[0].public_key = B64u::encode(&spki);
    b.push_noop(
        EntryBody::KeySet {
            set_version: 3,
            members: der,
        },
        &["manager-1", "manager-2"],
        T0 + DAY,
    );
    expect_log(
        "key_set_manager_change",
        &["SPEC-REL-12"],
        &b,
        &[A, N, N, A, N],
        None,
    );
}

// covers: SPEC-REL-29
#[test]
#[ignore = "spec gate"]
fn key_set_composition_rules() {
    let mut b = log("comp");
    let ring = KeyRing::standard("comp");
    let mut one_manager = ring.members();
    one_manager.retain(|m| !(m.role == Role::Manager && m.id != "manager-1"));
    b.push_noop(
        EntryBody::KeySet {
            set_version: 2,
            members: one_manager,
        },
        &["manager-1", "manager-2"],
        T0 + DAY,
    );
    let mut shared_runner = ring.members();
    let e1 = shared_runner
        .iter()
        .find(|m| m.id == "engineer-1")
        .unwrap()
        .public_key
        .clone();
    shared_runner
        .iter_mut()
        .find(|m| m.id == "staging-runner")
        .unwrap()
        .public_key = e1.clone();
    b.push_noop(
        EntryBody::KeySet {
            set_version: 2,
            members: shared_runner,
        },
        &["manager-1", "manager-2"],
        T0 + DAY,
    );
    let mut two_engineers_one_key = ring.members();
    two_engineers_one_key
        .iter_mut()
        .find(|m| m.id == "engineer-2")
        .unwrap()
        .public_key = e1;
    b.push_noop(
        EntryBody::KeySet {
            set_version: 2,
            members: two_engineers_one_key,
        },
        &["manager-1", "manager-2"],
        T0 + DAY,
    );
    let mut small_order = ring.members();
    let mut identity_point = [0u8; 32];
    identity_point[0] = 1;
    small_order.push(KeySetMember {
        id: "engineer-4".into(),
        role: Role::Engineer,
        alg: SigAlg::Ed25519,
        public_key: B64u::encode(&identity_point),
    });
    b.push_noop(
        EntryBody::KeySet {
            set_version: 2,
            members: small_order,
        },
        &["manager-1", "manager-2"],
        T0 + DAY,
    );
    expect_log(
        "key_set_composition",
        &["SPEC-REL-29"],
        &b,
        &[A, N, N, N, N],
        None,
    );
}

// covers: SPEC-REL-14
#[test]
#[ignore = "spec gate"]
fn staging_passed_needs_the_staging_runner() {
    let mut b = log("stage");
    let r = b.push(release("r1"), &["engineer-1", "engineer-2"], T0 + DAY);
    b.push_noop(
        staging_passed(r),
        &["engineer-1", "engineer-2"],
        T0 + 2 * DAY,
    );
    b.push(staging_passed(r), &["staging-runner"], T0 + 2 * DAY);
    expect_log(
        "staging_passed_signer",
        &["SPEC-REL-14"],
        &b,
        &[A, A, N, A],
        None,
    );
}

// covers: SPEC-REL-15
#[test]
#[ignore = "spec gate"]
fn activation_counts_fourteen_days_from_s3_time_and_needs_staging() {
    let mut b = log("act");
    let r = released(&mut b);
    let rel_stored = T0 + DAY;
    b.claim_created_at = Some(rel_stored + 30 * DAY);
    b.push_noop(
        activation(r, "r1", false, None),
        &["manager-1", "manager-2"],
        rel_stored + FOURTEEN_DAYS - MINUTE,
    );
    b.claim_created_at = None;
    b.push_noop(
        activation(r, "r1", false, None),
        &["manager-1"],
        rel_stored + FOURTEEN_DAYS,
    );
    b.push_noop(
        activation(r, "r1", false, None),
        &["engineer-1", "engineer-2"],
        rel_stored + FOURTEEN_DAYS,
    );
    // S3 stored times only move forward in key order.
    let r2 = b.push(
        release("r2"),
        &["engineer-1", "engineer-2"],
        rel_stored + FOURTEEN_DAYS + MINUTE,
    );
    b.push_noop(
        activation(r2, "r2", false, None),
        &["manager-1", "manager-2"],
        rel_stored + FOURTEEN_DAYS + 2 * MINUTE,
    );
    b.push(
        activation(r, "r1", false, None),
        &["manager-2", "manager-3"],
        rel_stored + FOURTEEN_DAYS + 3 * MINUTE,
    );
    expect_log(
        "activation_rules",
        &["SPEC-REL-15"],
        &b,
        &[A, A, A, A, N, N, N, A, N, A],
        None,
    );
}

// covers: SPEC-REL-16
#[test]
#[ignore = "spec gate"]
fn fast_lane_needs_engineers_and_managers_staging_and_a_reason() {
    let mut b = log("fast");
    let r = released(&mut b);
    let soon = T0 + 3 * DAY;
    b.push_noop(
        activation(r, "r1", true, Some("CVE fix")),
        &["manager-1", "manager-2"],
        soon,
    );
    b.push_noop(
        activation(r, "r1", true, None),
        &["engineer-1", "engineer-2", "manager-1", "manager-2"],
        soon,
    );
    let r2 = b.push(release("r2"), &["engineer-1", "engineer-2"], soon);
    b.push_noop(
        activation(r2, "r2", true, Some("CVE fix")),
        &["engineer-1", "engineer-2", "manager-1", "manager-2"],
        soon + MINUTE,
    );
    b.push(
        activation(r, "r1", true, Some("CVE fix")),
        &["engineer-1", "engineer-3", "manager-2", "manager-3"],
        soon + 2 * MINUTE,
    );
    expect_log(
        "fast_lane",
        &["SPEC-REL-16"],
        &b,
        &[A, A, A, A, N, N, A, N, A],
        None,
    );
}

// covers: SPEC-REL-17
#[test]
#[ignore = "spec gate"]
fn watcher_version_needs_two_managers() {
    let mut b = log("watch");
    let r = b.push(release("w"), &["engineer-1", "engineer-2"], T0 + DAY);
    b.push_noop(
        EntryBody::WatcherVersion { release_seq: r },
        &["engineer-1", "engineer-2"],
        T0 + DAY,
    );
    b.push(
        EntryBody::WatcherVersion { release_seq: r },
        &["manager-1", "manager-3"],
        T0 + DAY,
    );
    expect_log("watcher_version", &["SPEC-REL-17"], &b, &[A, A, N, A], None);
}

// covers: SPEC-REL-18
#[test]
#[ignore = "spec gate"]
fn off_switch_takes_one_signer_and_watcher_off_signs_nothing_else() {
    let mut b = log("off");
    for who in ["engineer-3", "manager-2", "watcher-off"] {
        b.push(off_switch(scope_exchange()), &[who], T0 + DAY);
    }
    b.push_noop(off_switch(scope_exchange()), &["staging-runner"], T0 + DAY);
    b.push_noop(
        release("r"),
        &["engineer-1", "engineer-2", "watcher-off"],
        T0 + DAY,
    );
    b.push_noop(
        EntryBody::OnSwitch {
            scope: scope_exchange(),
        },
        &["engineer-1", "engineer-2", "watcher-off"],
        T0 + DAY,
    );
    expect_log(
        "off_switch_signers",
        &["SPEC-REL-18"],
        &b,
        &[A, A, A, A, N, N, N],
        None,
    );
}

// covers: SPEC-REL-19, SPEC-REL-20
#[test]
#[ignore = "spec gate"]
fn on_switch_needs_two_engineers_and_revoke_one() {
    let mut b = log("on");
    b.push_noop(
        EntryBody::OnSwitch {
            scope: SwitchScope::All,
        },
        &["engineer-1"],
        T0 + DAY,
    );
    b.push_noop(
        EntryBody::OnSwitch {
            scope: SwitchScope::All,
        },
        &["manager-1", "manager-2"],
        T0 + DAY,
    );
    b.push(
        EntryBody::OnSwitch {
            scope: SwitchScope::All,
        },
        &["engineer-1", "engineer-2"],
        T0 + DAY,
    );
    b.push_noop(
        EntryBody::ServerRevoke {
            server_id: "hz-1".into(),
        },
        &["manager-1"],
        T0 + DAY,
    );
    b.push(
        EntryBody::ServerRevoke {
            server_id: "hz-1".into(),
        },
        &["engineer-2"],
        T0 + DAY,
    );
    expect_log(
        "on_switch_and_revoke",
        &["SPEC-REL-19", "SPEC-REL-20"],
        &b,
        &[A, N, N, A, N, A],
        None,
    );
}

// covers: SPEC-REL-30
#[test]
#[ignore = "spec gate"]
fn malformed_switch_scopes_are_noops() {
    let mut b = log("scope");
    let pcr = pcrs("x").pcr0;
    b.push_noop(
        off_switch(SwitchScope::BoxVersion {
            pcr0: pcr.to_uppercase(),
        }),
        &["engineer-1"],
        T0 + DAY,
    );
    b.push_noop(
        off_switch(SwitchScope::BoxVersion {
            pcr0: pcr[..64].into(),
        }),
        &["engineer-1"],
        T0 + DAY,
    );
    b.push_noop(
        off_switch(SwitchScope::Tenant {
            tenant: Hash32("ab".repeat(31)),
        }),
        &["engineer-1"],
        T0 + DAY,
    );
    b.push_noop(
        off_switch(SwitchScope::Account {
            key_ref: Hash32("AB".repeat(32)),
        }),
        &["engineer-1"],
        T0 + DAY,
    );
    b.push(
        off_switch(SwitchScope::BoxVersion { pcr0: pcr }),
        &["engineer-1"],
        T0 + DAY,
    );
    expect_log(
        "malformed_switch_scope",
        &["SPEC-REL-30"],
        &b,
        &[A, N, N, N, N, A],
        None,
    );
}

// covers: SPEC-LP-1
#[test]
#[ignore = "spec gate"]
fn limited_production_founders_need_each_other() {
    let mut b = LogBuilder::new(KeyRing::founders("lp"));
    b.push_noop(release("solo"), &["engineer-1", "manager-1"], T0 + DAY);
    let r = b.push(release("both"), &["engineer-1", "engineer-2"], T0 + DAY);
    b.push(staging_passed(r), &["staging-runner"], T0 + 2 * DAY);
    b.push_noop(
        activation(r, "both", false, None),
        &["manager-1", "engineer-1"],
        T0 + DAY + FOURTEEN_DAYS,
    );
    b.push(
        activation(r, "both", false, None),
        &["manager-1", "manager-2"],
        T0 + DAY + FOURTEEN_DAYS,
    );
    b.push(off_switch(scope_exchange()), &["manager-2"], T0 + 20 * DAY);
    expect_log(
        "limited_production_founders",
        &["SPEC-LP-1"],
        &b,
        &[A, N, A, A, N, A, A],
        None,
    );
}

// ---------- further cases ----------

// covers: SPEC-REL-34
#[test]
#[ignore = "spec gate"]
fn a_wrong_checksum_pauses_and_a_missing_one_is_a_noop() {
    let mut b = log("checksum");
    released(&mut b);
    b.object_mut(3).checksum = Checksum::Mismatch;
    expect_log(
        "checksum_mismatch_pauses",
        &["SPEC-REL-34"],
        &b,
        &[A, A],
        Some(3),
    );
    b.object_mut(3).checksum = Checksum::Ok;
    expect_log(
        "checksum_ok_resumes",
        &["SPEC-REL-34"],
        &b,
        &[A, A, A, A],
        None,
    );
    // F§34.1: no full-object checksum in the metadata is a deterministic no-op, never a pause.
    // Key 3 no longer applies, so key 4 (chained onto it) does not either.
    b.object_mut(3).checksum = Checksum::Missing;
    expect_log(
        "checksum_missing_noop",
        &["SPEC-REL-34"],
        &b,
        &[A, A, N, N],
        None,
    );
}

// covers: SPEC-REL-25
#[test]
#[ignore = "spec gate"]
fn a_pinned_entry_one_that_is_not_a_valid_key_set_applies_nothing() {
    // Pinned genesis signed by only one of its managers: it matches the trust root, but it is not a
    // valid key set (F§13.9 needs 2 of its own managers), so nothing in the log applies.
    let ring = KeyRing::standard("weak-genesis");
    let e = LogEntry {
        v: 1,
        log_id: Hash32::of(b"weak"),
        seq: 1,
        prev_hash: None,
        created_at: T0,
        body: EntryBody::KeySet {
            set_version: 1,
            members: ring.members(),
        },
        signatures: vec![],
    };
    let mut e = e;
    e.signatures.push(ring.get("manager-1").signature(&e));
    let genesis = canonical_bytes(&e).unwrap();
    let root = Hash32::of(&genesis);
    let mut objects = vec![StoredObject {
        key: 1,
        versions: vec![genesis.clone()],
        delete_marker: false,
        stored_at: T0,
        fetchable: true,
        checksum: Checksum::Ok,
    }];
    let mut next = LogEntry {
        v: 1,
        log_id: e.log_id.clone(),
        seq: 2,
        prev_hash: Some(root.clone()),
        created_at: T0 + DAY,
        body: off_switch(scope_exchange()),
        signatures: vec![],
    };
    next.signatures
        .push(ring.get("engineer-1").signature(&next));
    objects.push(StoredObject {
        key: 2,
        versions: vec![canonical_bytes(&next).unwrap()],
        delete_marker: false,
        stored_at: T0 + DAY,
        fetchable: true,
        checksum: Checksum::Ok,
    });
    expect(
        "under_signed_genesis",
        &["SPEC-REL-25"],
        &objects,
        &root,
        &[N, N],
        None,
    );
    // A pinned entry 1 that is not a key_set at all.
    let mut not_ks = LogEntry {
        v: 1,
        log_id: Hash32::of(b"not-ks"),
        seq: 1,
        prev_hash: None,
        created_at: T0,
        body: off_switch(scope_exchange()),
        signatures: vec![],
    };
    not_ks
        .signatures
        .push(ring.get("manager-1").signature(&not_ks));
    not_ks
        .signatures
        .push(ring.get("manager-2").signature(&not_ks));
    let bytes = canonical_bytes(&not_ks).unwrap();
    let root = Hash32::of(&bytes);
    let objects = vec![StoredObject {
        key: 1,
        versions: vec![bytes],
        delete_marker: false,
        stored_at: T0,
        fetchable: true,
        checksum: Checksum::Ok,
    }];
    expect(
        "genesis_not_a_key_set",
        &["SPEC-REL-25"],
        &objects,
        &root,
        &[N],
        None,
    );
}

// covers: SPEC-REL-12
#[test]
#[ignore = "spec gate"]
fn engineers_cannot_change_the_staging_runner_or_watcher_off_keys() {
    let mut b = log("ks3");
    for id in ["staging-runner", "watcher-off"] {
        let changed = KeyRing::standard("ks3").with_rekeyed(id, &format!("ks3 {id} v2"));
        b.push_noop(
            EntryBody::KeySet {
                set_version: 2,
                members: changed.members(),
            },
            &["engineer-1", "engineer-2"],
            T0 + DAY,
        );
    }
    let changed = KeyRing::standard("ks3").with_rekeyed("watcher-off", "ks3 watcher-off v2");
    b.push(
        EntryBody::KeySet {
            set_version: 2,
            members: changed.members(),
        },
        &["manager-1", "manager-2"],
        T0 + 2 * DAY,
    );
    expect_log(
        "key_set_runner_and_watcher_changes",
        &["SPEC-REL-12"],
        &b,
        &[A, N, N, A],
        None,
    );
}

// covers: SPEC-REL-29
#[test]
#[ignore = "spec gate"]
fn more_key_set_composition_rules() {
    let mut b = log("comp2");
    let ring = KeyRing::standard("comp2");
    let key_of = |m: &[pb_formats::releaselog::KeySetMember], id: &str| {
        m.iter().find(|x| x.id == id).unwrap().public_key.clone()
    };
    let mut shared_watcher = ring.members();
    let e1 = key_of(&shared_watcher, "engineer-1");
    shared_watcher
        .iter_mut()
        .find(|m| m.id == "watcher-off")
        .unwrap()
        .public_key = e1;
    b.push_noop(
        EntryBody::KeySet {
            set_version: 2,
            members: shared_watcher,
        },
        &["manager-1", "manager-2"],
        T0 + DAY,
    );
    let mut two_managers_one_key = ring.members();
    let m1 = key_of(&two_managers_one_key, "manager-1");
    two_managers_one_key
        .iter_mut()
        .find(|m| m.id == "manager-2")
        .unwrap()
        .public_key = m1;
    b.push_noop(
        EntryBody::KeySet {
            set_version: 2,
            members: two_managers_one_key,
        },
        &["manager-1", "manager-3"],
        T0 + DAY,
    );
    let mut one_engineer = ring.members();
    one_engineer.retain(|m| !(m.role == Role::Engineer && m.id != "engineer-1"));
    b.push_noop(
        EntryBody::KeySet {
            set_version: 2,
            members: one_engineer,
        },
        &["manager-1", "manager-2"],
        T0 + DAY,
    );
    expect_log(
        "key_set_composition_more",
        &["SPEC-REL-29"],
        &b,
        &[A, N, N, N],
        None,
    );
}

// covers: SPEC-REL-36
#[test]
#[ignore = "spec gate"]
fn release_seq_must_name_an_earlier_valid_release() {
    let mut b = log("relseq");
    let r = b.push(release("r1"), &["engineer-1", "engineer-2"], T0 + DAY);
    b.push_noop(
        EntryBody::RunStaging { release_seq: 1 },
        &["engineer-1", "engineer-2"],
        T0 + DAY,
    );
    b.push_noop(
        EntryBody::RunStaging { release_seq: r + 5 },
        &["engineer-1", "engineer-2"],
        T0 + DAY,
    );
    b.push_noop(staging_passed(1), &["staging-runner"], T0 + DAY);
    b.push(
        EntryBody::RunStaging { release_seq: r },
        &["engineer-1", "engineer-2"],
        T0 + DAY,
    );
    expect_log(
        "release_seq_names_a_release",
        &["SPEC-REL-36"],
        &b,
        &[A, A, N, N, N, A],
        None,
    );
}

// ---------- contracts-v0.17 / v0.18 ----------

// covers: SPEC-REL-9
#[test]
#[ignore = "spec gate"]
fn a_key_with_only_a_delete_marker_ends_the_log() {
    let mut b = log("marker-only");
    released(&mut b);
    let o = b.object_mut(3);
    o.versions.clear();
    o.delete_marker = true;
    expect_log(
        "delete_marker_only_key_ends_log",
        &["SPEC-REL-9"],
        &b,
        &[A, A],
        None,
    );
}

// covers: SPEC-REL-26, SPEC-REL-31
#[test]
#[ignore = "spec gate"]
fn the_one_mebibyte_limit_is_inclusive() {
    const LIMIT: usize = 1_048_576;
    // An off switch padded to exactly `len` stored bytes (signature length is fixed, so pad twice).
    fn padded(b: &LogBuilder, len: usize) -> Vec<u8> {
        let mut pad = 1_000_000;
        for _ in 0..3 {
            let e = b.sign(
                b.entry(
                    EntryBody::OffSwitch {
                        scope: scope_exchange(),
                        reason_code: "x".repeat(pad),
                    },
                    T0 + DAY,
                ),
                &["engineer-1"],
            );
            let bytes = canonical_bytes(&e).unwrap();
            if bytes.len() == len {
                return bytes;
            }
            pad = (pad as i64 + len as i64 - bytes.len() as i64) as usize;
        }
        panic!("could not pad to {len}");
    }
    let mut b = log("size");
    let over = padded(&b, LIMIT + 1);
    b.push_bytes(over, T0 + DAY);
    let exact = padded(&b, LIMIT);
    let e: LogEntry = serde_json::from_slice(&exact).unwrap();
    b.push_entry(&e, T0 + DAY, true);
    expect_log(
        "size_limit_inclusive",
        &["SPEC-REL-26"],
        &b,
        &[A, N, A],
        None,
    );
}

// covers: SPEC-REL-15
#[test]
#[ignore = "spec gate"]
fn an_activation_must_name_its_releases_pcr0() {
    let mut b = log("act-pcr");
    let r = released(&mut b);
    b.push_noop(
        activation(r, "a different build", false, None),
        &["manager-1", "manager-2"],
        T0 + DAY + FOURTEEN_DAYS,
    );
    b.push(
        activation(r, "r1", false, None),
        &["manager-1", "manager-2"],
        T0 + DAY + FOURTEEN_DAYS + MINUTE,
    );
    expect_log(
        "activation_pcr0_mismatch",
        &["SPEC-REL-15"],
        &b,
        &[A, A, A, A, N, A],
        None,
    );
}

// covers: SPEC-REL-15
#[test]
#[ignore = "spec gate"]
fn a_releases_fourteen_days_start_when_every_earlier_key_exists() {
    // F§34.4: the release at key 3 is stored early, but key 2 lands only at day 10 (until then the
    // listing ended at key 2). The release's time is the latest stored time up to it: day 10.
    let mut b = log("parked");
    b.push(off_switch(scope_exchange()), &["engineer-1"], T0 + 10 * DAY);
    let r = b.push(release("parked"), &["engineer-1", "engineer-2"], T0 + DAY);
    b.push(staging_passed(r), &["staging-runner"], T0 + 11 * DAY);
    b.push_noop(
        activation(r, "parked", false, None),
        &["manager-1", "manager-2"],
        T0 + DAY + FOURTEEN_DAYS + MINUTE,
    );
    b.push(
        activation(r, "parked", false, None),
        &["manager-1", "manager-2"],
        T0 + 10 * DAY + FOURTEEN_DAYS,
    );
    expect_log(
        "release_time_is_latest_earlier_key",
        &["SPEC-REL-15"],
        &b,
        &[A, A, A, A, N, A],
        None,
    );
}

// covers: SPEC-REL-8
#[test]
#[ignore = "spec gate"]
fn equivocation_is_judged_under_the_key_set_in_force_at_that_seq() {
    // A second entry for seq 2, validly signed by engineer-2's OLD key (rotated at seq 3), still
    // raises the equivocation alarm (F§34.2).
    let mut b = log("rotated");
    let old_e2 = Signer::ml_dsa("engineer-2", Role::Engineer, "rotated engineer-2");
    let at_seq2 = b.entry(release("other content"), T0 + DAY);
    b.push(release("r1"), &["engineer-1", "engineer-2"], T0 + DAY);
    let new_ring = KeyRing::standard("rotated").with_rekeyed("engineer-2", "rotated engineer-2 v2");
    b.push(
        EntryBody::KeySet {
            set_version: 2,
            members: new_ring.members(),
        },
        &["engineer-1", "engineer-3"],
        T0 + 2 * DAY,
    );
    b.ring = new_ring;
    let mut fork = at_seq2;
    fork.signatures
        .push(b.ring.get("engineer-1").signature(&fork));
    fork.signatures.push(old_e2.signature(&fork));
    b.push_entry(&fork, T0 + 3 * DAY, false);
    expect_log_equivocating(
        "equivocation_under_old_key_set",
        &["SPEC-REL-8"],
        &b,
        &[A, A, A, N],
        &[4],
    );
}

// ---------- further cases ----------

// covers: SPEC-REL-12
#[test]
#[ignore = "spec gate"]
fn engineers_cannot_add_remove_or_promote_non_engineer_members() {
    // If engineers could add a manager (e.g. one holding engineer-1's key), two engineers could
    // activate their own release. Each of these key sets is signed by two engineers: all no-ops.
    let mut b = log("promote");
    let ring = KeyRing::standard("promote");
    let e1_key = ring.get("engineer-1").member().public_key;
    let mut add_manager = ring.members();
    add_manager.push(KeySetMember {
        id: "manager-4".into(),
        role: Role::Manager,
        alg: SigAlg::MlDsa65,
        public_key: e1_key,
    });
    let mut remove_manager = ring.members();
    remove_manager.retain(|m| m.id != "manager-3");
    let mut remove_watcher = ring.members();
    remove_watcher.retain(|m| m.id != "watcher-off");
    let mut promoted = ring.members();
    promoted
        .iter_mut()
        .find(|m| m.id == "engineer-3")
        .unwrap()
        .role = Role::Manager;
    for members in [add_manager, remove_manager, remove_watcher, promoted] {
        b.push_noop(
            EntryBody::KeySet {
                set_version: 2,
                members,
            },
            &["engineer-1", "engineer-2"],
            T0 + DAY,
        );
    }
    expect_log(
        "engineers_cannot_change_non_engineers",
        &["SPEC-REL-12"],
        &b,
        &[A, N, N, N, N],
        None,
    );
}

// covers: SPEC-REL-15
#[test]
#[ignore = "spec gate"]
fn a_normal_activation_needs_a_staging_passed_for_that_release_before_it() {
    let mut b = log("staging-iso");
    let r = b.push(release("r1"), &["engineer-1", "engineer-2"], T0 + DAY);
    let other = b.push(release("r2"), &["engineer-1", "engineer-2"], T0 + DAY);
    b.push(staging_passed(other), &["staging-runner"], T0 + 2 * DAY);
    // 14+ days, two managers: refused only because r1 has no staging_passed (r2's does not count).
    b.push_noop(
        activation(r, "r1", false, None),
        &["manager-1", "manager-2"],
        T0 + DAY + FOURTEEN_DAYS + MINUTE,
    );
    // staging_passed for r1 lands AFTER that activation: it does not make the earlier one valid.
    b.push(
        staging_passed(r),
        &["staging-runner"],
        T0 + DAY + FOURTEEN_DAYS + 2 * MINUTE,
    );
    b.push(
        activation(r, "r1", false, None),
        &["manager-1", "manager-2"],
        T0 + DAY + FOURTEEN_DAYS + 3 * MINUTE,
    );
    expect_log(
        "activation_needs_its_own_staging",
        &["SPEC-REL-15"],
        &b,
        &[A, A, A, A, N, A, A],
        None,
    );
}

// covers: SPEC-REL-16
#[test]
#[ignore = "spec gate"]
fn a_fast_lane_needs_two_engineers_and_two_managers_exactly() {
    let mut b = log("fast-iso");
    let r = released(&mut b);
    let soon = T0 + 3 * DAY;
    b.push_noop(
        activation(r, "r1", true, Some("fix")),
        &["engineer-1", "engineer-2", "manager-1"],
        soon,
    );
    b.push_noop(
        activation(r, "r1", true, Some("fix")),
        &["engineer-1", "manager-1", "manager-2"],
        soon,
    );
    b.push_noop(
        activation(r, "r1", true, Some("fix")),
        &["engineer-1", "engineer-2", "engineer-3", "staging-runner"],
        soon,
    );
    b.push(
        activation(r, "r1", true, Some("fix")),
        &["engineer-2", "engineer-3", "manager-1", "manager-3"],
        soon + MINUTE,
    );
    expect_log(
        "fast_lane_signer_counts",
        &["SPEC-REL-16"],
        &b,
        &[A, A, A, A, N, N, N, A],
        None,
    );
}

// covers: SPEC-REL-8
#[test]
#[ignore = "spec gate"]
fn an_under_signed_fork_raises_no_equivocation_alarm() {
    // Otherwise any junk writer could raise high-severity alarms at will.
    let mut b = log("cheap-fork");
    released(&mut b);
    let mut e = b.entry(
        EntryBody::OnSwitch {
            scope: SwitchScope::All,
        },
        T0 + 3 * DAY,
    );
    e.prev_hash = Some(Hash32::of(b"another head"));
    let e = b.sign(e, &["engineer-1"]);
    b.push_entry(&e, T0 + 3 * DAY, false);
    expect_log_equivocating(
        "under_signed_fork_no_alarm",
        &["SPEC-REL-8"],
        &b,
        &[A, A, A, A, N],
        &[],
    );
}

// covers: SPEC-REL-48, SPEC-REL-19
#[test]
#[ignore = "spec gate"]
fn an_activated_box_version_is_switched_off() {
    // F§29.1, §34.3, §69.8 (box-transport, audit rank 6): a box version activated, then switched off by a
    // valid BoxVersion off_switch with a known visible time, so readers can probe "stored at the off time
    // → not counted, 1 ms before → counted" on real log data.
    let mut b = log("box-off");
    let r = released(&mut b);
    b.push(
        activation(r, "r1", false, None),
        &["manager-1", "manager-2"],
        T0 + DAY + FOURTEEN_DAYS,
    );
    b.push(
        off_switch(SwitchScope::BoxVersion {
            pcr0: pcrs("r1").pcr0,
        }),
        &["engineer-1"],
        T0 + DAY + FOURTEEN_DAYS + DAY,
    );
    expect_log(
        "box_version_switched_off",
        &["SPEC-REL-48", "SPEC-REL-19"],
        &b,
        &[A, A, A, A, A, A],
        None,
    );
}
