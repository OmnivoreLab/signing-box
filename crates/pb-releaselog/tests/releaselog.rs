//! Release-log validation tests. Each test names the rule it covers ("Release flow" and
//! "Watchers: Release log" in SPEC.md; FORMATS.md §3, §7, §13.9–§13.10, §18.2–§18.5, §19.2, §24).
//! Positives and negatives. Under §24 nothing anyone can write stops the log: every object is the
//! next valid entry or a no-op + alarm, and only a transient read failure (or a caller error)
//! pauses a reader, without latching.

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use pb_formats::canonical::canonical_bytes;
use pb_formats::common::{B64u, Exchange, Hash32, FORMAT_VERSION};
use pb_formats::releaselog::*;
use pb_releaselog::{
    check_release_box_image, entry_key, key_number, parse_entry, verify_log, Alarm, AlarmKind,
    DevGateRefusal, EnrolRefusal, Invalid, LogReport, LogVerifier, Outcome, Pause, Pushed,
    ReplayError, StoredEntry, FOURTEEN_DAYS_MS, MAX_ALARMS_KEPT, MAX_ALARM_TEXT,
    MAX_DEV_PASSED_KEPT, MAX_OBJECT_BYTES,
};

enum Kp {
    Ml(PqdsaKeyPair),
    Ed(Ed25519KeyPair),
}

struct Signer {
    id: String,
    role: Role,
    kp: Kp,
}

impl Signer {
    fn ml(id: &str, role: Role) -> Self {
        Signer {
            id: id.into(),
            role,
            kp: Kp::Ml(PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap()),
        }
    }
    fn ed(id: &str, role: Role) -> Self {
        Signer {
            id: id.into(),
            role,
            kp: Kp::Ed(Ed25519KeyPair::generate().unwrap()),
        }
    }
    fn alg(&self) -> SigAlg {
        match self.kp {
            Kp::Ml(_) => SigAlg::MlDsa65,
            Kp::Ed(_) => SigAlg::Ed25519,
        }
    }
    fn public(&self) -> Vec<u8> {
        match &self.kp {
            Kp::Ml(k) => k.public_key().as_ref().to_vec(),
            Kp::Ed(k) => k.public_key().as_ref().to_vec(),
        }
    }
    fn member(&self) -> KeySetMember {
        KeySetMember {
            id: self.id.clone(),
            role: self.role,
            alg: self.alg(),
            public_key: B64u::encode(&self.public()),
        }
    }
    /// The same key under another id and role (limited production: one founder, two ids).
    fn member_as(&self, id: &str, role: Role) -> KeySetMember {
        KeySetMember {
            id: id.into(),
            role,
            ..self.member()
        }
    }
    fn sign_as(&self, id: &str, msg: &[u8]) -> EntrySignature {
        let sig = match &self.kp {
            Kp::Ml(k) => {
                let mut buf = vec![0u8; 3309];
                let n = k.sign(msg, &mut buf).unwrap();
                buf.truncate(n);
                buf
            }
            Kp::Ed(k) => k.sign(msg).as_ref().to_vec(),
        };
        EntrySignature {
            signer: id.into(),
            alg: self.alg(),
            sig: B64u::encode(&sig),
        }
    }
    fn sign(&self, msg: &[u8]) -> EntrySignature {
        self.sign_as(&self.id, msg)
    }
}

const DAY: i64 = 24 * 60 * 60 * 1000;
const T0: i64 = 1_796_600_000_000;
const PCR_A: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

/// The log_id every test world uses (§24.2: chosen at genesis, carried by every entry).
fn log_id() -> Hash32 {
    Hash32::of(b"pb-releaselog tests: this log")
}

/// An unsigned entry of the test log.
fn entry(seq: u64, prev_hash: Option<Hash32>, body: EntryBody) -> LogEntry {
    LogEntry {
        v: FORMAT_VERSION,
        log_id: log_id(),
        seq,
        prev_hash,
        created_at: T0,
        body,
        signatures: vec![],
    }
}

/// One listed key with one version and these bytes.
fn stored(k: u64, bytes: Vec<u8>, stored_at: i64) -> StoredEntry {
    StoredEntry {
        full_object_checksum: true,
        key: entry_key(k),
        stored_at,
        versions: 1,
        delete_markers: 0,
        bytes: Ok(bytes),
    }
}

/// Key k listed with no versions: the end of the log (§24.1).
fn end_of_log(k: u64) -> StoredEntry {
    StoredEntry {
        full_object_checksum: true,
        key: entry_key(k),
        stored_at: 0,
        versions: 0,
        delete_markers: 0,
        bytes: Err("absent".into()),
    }
}

/// The no-op reason of an `Ignored` alarm.
fn reason(a: &Alarm) -> Invalid {
    match &a.kind {
        // A no-op: unsigned junk, or a signed entry refused on content (§71.20).
        AlarmKind::Ignored { reason } | AlarmKind::SignedRefused { reason, .. } => reason.clone(),
        other => panic!("key {}: expected an ignored object, got {other:?}", a.key),
    }
}

fn reasons(rep: &LogReport) -> Vec<Invalid> {
    rep.alarms.iter().map(reason).collect()
}

fn is_equivocation(a: &Alarm, want_seq: u64) -> bool {
    matches!(a.kind, AlarmKind::Equivocation { seq, .. } if seq == want_seq) && a.high_severity()
}

struct World {
    s: Vec<Signer>,
    log_id: Hash32,
    /// SHA-256 of entry 1's stored bytes, wherever entry 1 sits.
    root: Hash32,
    log: Vec<StoredEntry>,
}

impl World {
    /// e1..e3 (e3 Ed25519 for interim classic keys), m1..m3, staging runner, watcher off key.
    /// Entry 1 (key 1) is the key set signed by manager-1 and manager-2.
    fn new() -> Self {
        let s = vec![
            Signer::ml("engineer-1", Role::Engineer),
            Signer::ml("engineer-2", Role::Engineer),
            Signer::ed("engineer-3", Role::Engineer),
            Signer::ml("manager-1", Role::Manager),
            Signer::ml("manager-2", Role::Manager),
            Signer::ml("manager-3", Role::Manager),
            Signer::ml("staging-runner", Role::StagingRunner),
            Signer::ml("dev-runner", Role::DevRunner),
            Signer::ml("watcher-off", Role::WatcherOff),
        ];
        let mut w = World {
            s,
            log_id: log_id(),
            root: Hash32::of(b""),
            log: Vec::new(),
        };
        let mut g = entry(
            1,
            None,
            EntryBody::KeySet {
                set_version: 1,
                members: w.members(),
            },
        );
        w.resign(&mut g, &["manager-1", "manager-2"]);
        let b = canonical_bytes(&g).unwrap();
        w.root = Hash32::of(&b);
        w.push_bytes(b, T0);
        w
    }
    fn members(&self) -> Vec<KeySetMember> {
        self.s.iter().map(Signer::member).collect()
    }
    fn by(&self, id: &str) -> &Signer {
        self.s.iter().find(|s| s.id == id).unwrap()
    }
    fn trust_root(&self) -> Hash32 {
        self.root.clone()
    }
    /// Next free key number.
    fn next_k(&self) -> u64 {
        self.log.len() as u64 + 1
    }
    /// seq and stored-bytes hash of the last VALID entry (what a writer signs on top of, §24.6).
    fn head(&self) -> (u64, Option<Hash32>) {
        match verify_log(&self.log, &self.root) {
            Ok(rep) => (rep.head_seq, Some(rep.head_hash)),
            Err(ReplayError::NoGenesis { .. }) => (0, None),
            Err(e) => panic!("world log does not replay: {e}"),
        }
    }
    /// The next entry as an honest writer would sign it: last valid seq + 1, its hash, this log.
    fn make(&self, body: EntryBody, signers: &[&str]) -> LogEntry {
        let (seq, prev_hash) = self.head();
        let mut e = LogEntry {
            log_id: self.log_id.clone(),
            ..entry(seq + 1, prev_hash, body)
        };
        self.resign(&mut e, signers);
        e
    }
    fn resign(&self, e: &mut LogEntry, signers: &[&str]) {
        let msg = e.signing_bytes().unwrap();
        e.signatures = signers.iter().map(|id| self.by(id).sign(&msg)).collect();
    }
    fn push_entry(&mut self, e: &LogEntry, stored_at: i64) {
        self.push_bytes(canonical_bytes(e).unwrap(), stored_at);
    }
    /// Stores `bytes` at the first free key.
    fn push_bytes(&mut self, bytes: Vec<u8>, stored_at: i64) {
        let k = self.next_k();
        self.log.push(stored(k, bytes, stored_at));
    }
    /// Signs and stores the next entry; returns the seq it carries (its seq if it applies).
    fn push(&mut self, body: EntryBody, signers: &[&str], stored_at: i64) -> u64 {
        let e = self.make(body, signers);
        self.push_entry(&e, stored_at);
        e.seq
    }
    /// Puts an object at key 1 and moves every other object one key up.
    fn prepend(&mut self, bytes: Vec<u8>) {
        self.log.insert(0, stored(1, bytes, T0));
        for (i, se) in self.log.iter_mut().enumerate() {
            se.key = entry_key(i as u64 + 1);
        }
    }
    fn bytes(&self, i: usize) -> Vec<u8> {
        self.log[i].bytes.clone().unwrap()
    }
    fn verify(&self) -> Result<LogReport, ReplayError> {
        verify_log(&self.log, &self.root)
    }
    /// The log replays, every key was read, and the last alarm says the newest key (only) was a
    /// plain no-op; returns why.
    fn ignored_last(&self) -> Invalid {
        let rep = self.verify().unwrap_or_else(|e| panic!("no report: {e}"));
        let k = self.log.len() as u64;
        assert_eq!(rep.keys_read, k);
        let a = rep
            .alarms
            .last()
            .unwrap_or_else(|| panic!("no alarm: key {k} applied"));
        assert_eq!(a.key, k, "{:?}", rep.alarms);
        reason(a)
    }
    /// An incremental reader that has pushed every key (before the end of the log).
    fn replay(&self) -> LogVerifier {
        let mut v = LogVerifier::new(self.trust_root());
        for se in &self.log {
            v.push(se).unwrap();
        }
        v
    }
    /// The next free key, listed with no versions.
    fn end(&self) -> StoredEntry {
        end_of_log(self.next_k())
    }
    /// release (2 engineers) + staging_passed; returns release seq.
    fn release_staged(&mut self, at: i64) -> u64 {
        let r = self.push(
            release_body(Some(pcrs(PCR_A))),
            &["engineer-1", "engineer-2"],
            at,
        );
        self.push(
            EntryBody::StagingPassed {
                release_seq: r,
                report_sha256: Hash32::of(b"report"),
            },
            &["staging-runner"],
            at + DAY,
        );
        r
    }
}

fn pcrs(p: &str) -> Pcrs {
    Pcrs {
        pcr0: p.into(),
        pcr1: p.into(),
        pcr2: p.into(),
    }
}

fn release_body(pcrs: Option<Pcrs>) -> EntryBody {
    release_version("1.0.0", pcrs)
}

fn release_version(version: &str, pcrs: Option<Pcrs>) -> EntryBody {
    // §71.205: a box release (one with PCRs) carries its signed config hash and box-main past the
    // log's ceiling, which is 0 for a test log.
    let boxed = pcrs.is_some();
    EntryBody::Release {
        component: "box".into(),
        version: version.into(),
        commit: "c544f35".into(),
        source_sha256: Hash32::of(b"src"),
        images: vec![],
        pcrs,
        build_record: None,
        box_config_sha256: boxed.then(|| Hash32::of(b"box-config")),
        box_main: boxed.then(|| bm(b"box-main", "aarch64-unknown-linux-gnu", b"inputs")),
    }
}

fn activation(release_seq: u64, fast_lane: bool, reason: Option<&str>) -> EntryBody {
    EntryBody::Activation {
        release_seq,
        pcr0: PCR_A.into(),
        fast_lane,
        reason: reason.map(Into::into),
    }
}

fn off(scope: SwitchScope) -> EntryBody {
    EntryBody::OffSwitch {
        scope,
        reason_code: "x".into(),
    }
}

fn is_threshold(i: Invalid) -> bool {
    matches!(i, Invalid::Threshold { .. })
}

/// The reason entry 1 was refused, from a replay that found no valid entry 1.
fn bad_genesis(r: Result<LogReport, ReplayError>) -> String {
    match r {
        Err(ReplayError::NoGenesis { alarms }) => {
            assert_eq!(alarms.len(), 1, "{alarms:?}");
            assert_eq!(alarms[0].key, 1);
            match reason(&alarms[0]) {
                Invalid::BadGenesis { reason } => reason,
                other => panic!("expected BadGenesis, got {other:?}"),
            }
        }
        other => panic!("expected NoGenesis, got {other:?}"),
    }
}

// ---------- positives ----------

#[test]
fn spec_release_flow_full_normal_activation_after_14_days_is_accepted() {
    let mut w = World::new();
    let r = w.release_staged(T0 + DAY);
    w.push(
        activation(r, false, None),
        &["manager-1", "manager-3"],
        T0 + DAY + FOURTEEN_DAYS_MS,
    );
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 4);
    assert!(rep.alarms.is_empty());
    assert_eq!(rep.activations.len(), 1);
    assert_eq!(rep.activations[0].pcr0, PCR_A);
    assert_eq!(rep.head_hash, Hash32::of(&w.bytes(3)));
    assert_eq!(rep.log_id, log_id());
    assert!(rep.fresh);
}

#[test]
fn spec_formats_13_11_stored_bytes_hash_equals_canonical_hash() {
    let w = World::new();
    let e = parse_entry(&w.bytes(0)).unwrap();
    assert_eq!(e.hash().unwrap(), w.trust_root());
}

#[test]
fn spec_release_flow_interim_ed25519_engineer_signature_counts() {
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-3"], T0);
    assert!(w.verify().unwrap().alarms.is_empty());
}

#[test]
fn spec_release_flow_fast_lane_with_both_quorums_and_reason_is_accepted_early() {
    let mut w = World::new();
    let r = w.release_staged(T0);
    w.push(
        activation(r, true, Some("exchange API change")),
        &["engineer-1", "engineer-2", "manager-1", "manager-2"],
        T0 + 2 * DAY,
    );
    assert!(w.verify().unwrap().activations[0].fast_lane);
}

#[test]
fn spec_release_flow_off_by_one_signer_on_by_two_engineers() {
    let mut w = World::new();
    let scope = SwitchScope::Exchange {
        exchange: Exchange::Okx,
    };
    w.push(
        EntryBody::OffSwitch {
            scope: scope.clone(),
            reason_code: "advisory".into(),
        },
        &["manager-2"],
        T0,
    );
    assert_eq!(w.verify().unwrap().switched_off, vec![scope.clone()]);
    // An on switch for a different scope leaves this one off.
    w.push(
        EntryBody::OnSwitch {
            scope: SwitchScope::All,
        },
        &["engineer-1", "engineer-2"],
        T0,
    );
    assert_eq!(w.verify().unwrap().switched_off, vec![scope.clone()]);
    w.push(
        EntryBody::OnSwitch { scope },
        &["engineer-1", "engineer-2"],
        T0 + DAY,
    );
    assert!(w.verify().unwrap().switched_off.is_empty());
}

#[test]
fn spec_watchers_off_only_robot_key_may_switch_off() {
    let mut w = World::new();
    w.push(
        EntryBody::OffSwitch {
            scope: SwitchScope::Account {
                key_ref: Hash32::of(b"arn"),
            },
            reason_code: "unmatched_kms_use".into(),
        },
        &["watcher-off"],
        T0,
    );
    assert_eq!(w.verify().unwrap().switched_off.len(), 1);
}

#[test]
fn spec_release_flow_engineers_may_rotate_engineer_keys() {
    let mut w = World::new();
    let mut members = w.members();
    let new_e3 = Signer::ml("engineer-3", Role::Engineer);
    members[2] = new_e3.member();
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["engineer-1", "engineer-2"],
        T0,
    );
    w.s[2] = new_e3;
    w.push(release_body(None), &["engineer-1", "engineer-3"], T0); // new key now counts
    let rep = w.verify().unwrap();
    assert_eq!(rep.key_set_version, 2);
    assert!(rep.alarms.is_empty());
}

#[test]
fn spec_release_flow_managers_may_reset_the_key_set() {
    let mut w = World::new();
    let mut members = w.members();
    members.retain(|m| m.id != "manager-3");
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["manager-1", "manager-2"],
        T0,
    );
    assert_eq!(w.verify().unwrap().key_set_version, 2);
}

#[test]
fn spec_formats_13_10_limited_production_founder_counts_once_per_role() {
    // Two founders, each holding one engineer id and one manager id with the same key: 2 of 2.
    let a = Signer::ml("a", Role::Engineer);
    let b = Signer::ml("b", Role::Engineer);
    let members = vec![
        a.member_as("engineer-a", Role::Engineer),
        a.member_as("manager-a", Role::Manager),
        b.member_as("engineer-b", Role::Engineer),
        b.member_as("manager-b", Role::Manager),
    ];
    let mut g = entry(
        1,
        None,
        EntryBody::KeySet {
            set_version: 1,
            members,
        },
    );
    let m = g.signing_bytes().unwrap();
    g.signatures = vec![a.sign_as("manager-a", &m), b.sign_as("manager-b", &m)];
    let gb = canonical_bytes(&g).unwrap();
    let root = Hash32::of(&gb);

    let mut act = entry(2, Some(root.clone()), release_body(None));
    let m = act.signing_bytes().unwrap();
    // Founder a signs as engineer AND manager: still only 1 engineer key.
    act.signatures = vec![a.sign_as("engineer-a", &m), a.sign_as("manager-a", &m)];
    let one = vec![
        stored(1, gb.clone(), T0),
        stored(2, canonical_bytes(&act).unwrap(), T0),
    ];
    let rep = verify_log(&one, &root).unwrap();
    assert!(is_threshold(reason(&rep.alarms[0])));

    act.signatures = vec![a.sign_as("engineer-a", &m), b.sign_as("engineer-b", &m)];
    let two = vec![
        stored(1, gb, T0),
        stored(2, canonical_bytes(&act).unwrap(), T0),
    ];
    assert!(verify_log(&two, &root).unwrap().alarms.is_empty());
}

#[test]
fn spec_release_flow_extra_valid_signatures_from_other_roles_are_tolerated() {
    let mut w = World::new();
    w.push(
        release_body(None),
        &["engineer-1", "engineer-2", "manager-1", "staging-runner"],
        T0,
    );
    assert!(w.verify().unwrap().alarms.is_empty());
}

#[test]
fn spec_release_flow_reads_unordered_listing() {
    let mut w = World::new();
    w.release_staged(T0);
    let root = w.trust_root();
    w.log.reverse();
    let rep = verify_log(&w.log, &root).unwrap();
    assert!(rep.alarms.is_empty());
    assert_eq!(rep.head_seq, 3);
}

// ---------- invalid objects are no-ops; the next valid entry chains past them (§24.1–24.2) ----

#[test]
fn spec_formats_24_bad_signature_is_noop_and_next_valid_entry_chains_past_it() {
    let mut w = World::new();
    let mut e = w.make(release_body(None), &["engineer-1", "engineer-2"]);
    e.signatures[1].sig = w.by("engineer-2").sign(b"something else").sig;
    w.push_entry(&e, T0);
    assert!(matches!(w.ignored_last(), Invalid::BadSignature { .. }));
    // The next entry is seq 2 again and chains to entry 1, not to the ignored object.
    let seq = w.push(off(SwitchScope::All), &["engineer-1"], T0);
    assert_eq!(seq, 2);
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 2);
    assert_eq!(rep.keys_read, 3);
    assert_eq!(rep.alarms.len(), 1);
    assert_eq!(rep.alarms[0].key, 2);
    assert_eq!(rep.switched_off, vec![SwitchScope::All]);
    assert_eq!(rep.head_hash, Hash32::of(&w.bytes(2)));
}

#[test]
fn spec_formats_13_11_ignored_release_cannot_be_activated() {
    let mut w = World::new();
    let r = w.push(release_body(Some(pcrs(PCR_A))), &["engineer-1"], T0); // threshold fails
    w.push(
        EntryBody::StagingPassed {
            release_seq: r,
            report_sha256: Hash32::of(b"r"),
        },
        &["staging-runner"],
        T0,
    );
    w.push(
        activation(r, false, None),
        &["manager-1", "manager-2"],
        T0 + FOURTEEN_DAYS_MS,
    );
    let rep = w.verify().unwrap();
    assert_eq!(rep.alarms.len(), 3);
    assert!(is_threshold(reason(&rep.alarms[0])));
    assert!(rep
        .alarms
        .iter()
        .skip(1)
        .all(|a| matches!(reason(a), Invalid::NoSuchRelease { .. })));
    assert!(rep.activations.is_empty());
    assert_eq!(rep.head_seq, 1);
}

#[test]
fn spec_formats_24_unparseable_object_is_noop_and_costs_no_seq() {
    let mut w = World::new();
    w.push_bytes(b"not json at all".to_vec(), T0);
    assert!(matches!(w.ignored_last(), Invalid::Unparseable { .. }));
    let seq = w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    assert_eq!(seq, 2);
    let rep = w.verify().unwrap();
    assert_eq!(rep.alarms.len(), 1);
    assert_eq!(rep.head_seq, 2);
}

#[test]
fn spec_formats_13_11_non_canonical_object_is_noop() {
    let mut w = World::new();
    let e = w.make(release_body(None), &["engineer-1", "engineer-2"]);
    let pretty = serde_json::to_vec_pretty(&e).unwrap();
    w.push_bytes(pretty, T0);
    assert_eq!(w.ignored_last(), Invalid::NonCanonical);
}

#[test]
fn spec_formats_13_11_extra_fields_are_non_canonical() {
    let lid = log_id().0;
    let raw = format!(
        r#"{{"body":{{"kind":"server_revoke","server_id":"s"}},"created_at":1,"extra":"x","log_id":"{lid}","prev_hash":null,"seq":1,"signatures":[],"v":1}}"#
    );
    // deny_unknown_fields: refused at parse time; a no-op either way.
    assert!(matches!(
        parse_entry(raw.as_bytes()),
        Err(Invalid::Unparseable { .. })
    ));
    let ok = format!(
        r#"{{"body":{{"kind":"server_revoke","server_id":"s"}},"created_at":1,"log_id":"{lid}","prev_hash":null,"seq":1,"signatures":[],"v":1}}"#
    );
    assert!(parse_entry(ok.as_bytes()).is_ok());
    // contracts-v0.10: log_id is required.
    let no_log_id = br#"{"body":{"kind":"server_revoke","server_id":"s"},"created_at":1,"prev_hash":null,"seq":1,"signatures":[],"v":1}"#;
    assert!(matches!(
        parse_entry(no_log_id),
        Err(Invalid::Unparseable { .. })
    ));
}

#[test]
fn unknown_version_is_noop_unless_two_engineers_or_managers_signed_it() {
    let mut w = World::new();
    let mut e = w.make(release_body(None), &[]);
    e.v = 2;
    w.push_entry(&e, T0);
    assert_eq!(w.ignored_last(), Invalid::UnknownVersion { v: 2 });
    w.resign(&mut e, &["engineer-1", "engineer-2"]);
    w.push_entry(&e, T0);
    assert_eq!(too_old(&w), 2);
}

#[test]
fn spec_formats_24_2_seq_must_be_the_next_valid_seq() {
    let mut w = World::new();
    let mut e = w.make(release_body(None), &[]);
    e.seq = 7;
    w.resign(&mut e, &["engineer-1", "engineer-2"]);
    w.push_entry(&e, T0);
    // A validly signed entry that skips ahead is a plain no-op, not an equivocation.
    assert_eq!(
        w.ignored_last(),
        Invalid::SeqNotNext {
            found: 7,
            expected: 2
        }
    );
    assert_eq!(w.verify().unwrap().equivocations_total, 0);
    // The seq is the count of valid entries, not the key number: seq 2 at key 3 applies.
    assert_eq!(
        w.push(release_body(None), &["engineer-1", "engineer-2"], T0),
        2
    );
    assert_eq!(w.verify().unwrap().head_seq, 2);
}

#[test]
fn spec_release_flow_tampered_entry_fails_signature() {
    let mut w = World::new();
    let mut e = w.make(
        release_body(Some(pcrs(PCR_A))),
        &["engineer-1", "engineer-2"],
    );
    if let EntryBody::Release { version, .. } = &mut e.body {
        *version = "1.0.1".into();
    }
    w.push_entry(&e, T0);
    assert!(matches!(w.ignored_last(), Invalid::BadSignature { .. }));
}

#[test]
fn spec_release_flow_alg_label_mismatch_is_invalid() {
    let mut w = World::new();
    let mut e = w.make(release_body(None), &["engineer-1", "engineer-2"]);
    e.signatures[0].alg = SigAlg::Ed25519;
    w.push_entry(&e, T0);
    assert!(matches!(w.ignored_last(), Invalid::BadSignature { .. }));
}

#[test]
fn spec_release_flow_unknown_signer_is_invalid() {
    let mut w = World::new();
    let stranger = Signer::ml("engineer-9", Role::Engineer);
    let mut e = w.make(release_body(None), &["engineer-1", "engineer-2"]);
    e.signatures
        .push(stranger.sign(&e.signing_bytes().unwrap()));
    w.push_entry(&e, T0);
    assert!(matches!(w.ignored_last(), Invalid::UnknownSigner { .. }));
}

#[test]
fn spec_release_flow_same_signer_twice_does_not_make_two() {
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-1"], T0);
    assert!(matches!(w.ignored_last(), Invalid::RepeatedSigner { .. }));
}

#[test]
fn spec_formats_18_2_one_key_under_two_ids_in_one_role_makes_key_set_noop() {
    let mut w = World::new();
    let mut members = w.members();
    members[1].public_key = members[0].public_key.clone();
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["manager-1", "manager-2"],
        T0,
    );
    assert!(matches!(w.ignored_last(), Invalid::BadKeySet { .. }));
    assert_eq!(w.verify().unwrap().key_set_version, 1);
}

#[test]
fn spec_formats_13_10_der_encoded_member_key_refused() {
    let mut w = World::new();
    let mut members = w.members();
    let mut der_ish = members[0].public_key.decode().unwrap();
    der_ish.insert(0, 0x30);
    members[0].public_key = B64u::encode(&der_ish);
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["manager-1", "manager-2"],
        T0,
    );
    assert!(matches!(w.ignored_last(), Invalid::BadKeySet { .. }));
    assert_eq!(w.verify().unwrap().key_set_version, 1);
}

// ---------- thresholds (FORMATS §7 table): no-op below the threshold ----------

/// After a valid release at seq 2, the next entry is ignored for too few signers.
fn expect_threshold(body: EntryBody, signers: &[&str]) {
    let mut w = World::new();
    w.push(
        release_body(Some(pcrs(PCR_A))),
        &["engineer-1", "engineer-2"],
        T0,
    );
    w.push(body, signers, T0);
    let i = w.ignored_last();
    assert!(is_threshold(i.clone()), "{signers:?}: {i:?}");
}

#[test]
fn spec_release_flow_thresholds_refuse_too_few_signers() {
    expect_threshold(release_body(None), &["engineer-1"]);
    expect_threshold(release_body(None), &["manager-1", "manager-2"]);
    expect_threshold(EntryBody::RunStaging { release_seq: 2 }, &["engineer-1"]);
    expect_threshold(
        EntryBody::RunProduction { release_seq: 2 },
        &["engineer-2", "manager-1"],
    );
    expect_threshold(
        EntryBody::StagingPassed {
            release_seq: 2,
            report_sha256: Hash32::of(b"r"),
        },
        &["engineer-1", "engineer-2"],
    );
    expect_threshold(
        EntryBody::WatcherVersion { release_seq: 2 },
        &["manager-1", "engineer-1"],
    );
    expect_threshold(
        EntryBody::OnSwitch {
            scope: SwitchScope::All,
        },
        &["engineer-1", "manager-1"],
    );
    expect_threshold(off(SwitchScope::All), &["staging-runner"]);
    expect_threshold(off(SwitchScope::All), &[]);
    expect_threshold(
        EntryBody::BreakGlass {
            server_id: "srv-1".into(),
            minutes: 30,
            reason: "r".into(),
        },
        &["engineer-1"],
    );
    expect_threshold(
        EntryBody::ServerEnroll {
            server_id: "srv-1".into(),
            ip: "10.0.0.1".into(),
            public_key: B64u::encode(&p256_spki()),
        },
        &["engineer-1"],
    );
    expect_threshold(
        EntryBody::ServerRevoke {
            server_id: "srv-1".into(),
        },
        &["manager-1"],
    );
}

#[test]
fn spec_release_flow_thresholds_pass_at_exact_count() {
    let mut w = World::new();
    let r = w.push(
        release_body(Some(pcrs(PCR_A))),
        &["engineer-1", "engineer-2"],
        T0,
    );
    w.push(
        EntryBody::RunStaging { release_seq: r },
        &["engineer-2", "engineer-3"],
        T0,
    );
    w.push(
        EntryBody::StagingPassed {
            release_seq: r,
            report_sha256: Hash32::of(b"r"),
        },
        &["staging-runner"],
        T0,
    );
    w.push(
        EntryBody::RunProduction { release_seq: r },
        &["engineer-1", "engineer-3"],
        T0,
    );
    w.push(
        EntryBody::WatcherVersion { release_seq: r },
        &["manager-2", "manager-3"],
        T0,
    );
    w.push(off(SwitchScope::All), &["engineer-3"], T0);
    w.push(
        EntryBody::BreakGlass {
            server_id: "srv-1".into(),
            minutes: 30,
            reason: "r".into(),
        },
        &["engineer-1", "engineer-2"],
        T0,
    );
    w.push(
        EntryBody::ServerEnroll {
            server_id: "srv-1".into(),
            ip: "10.0.0.1".into(),
            public_key: B64u::encode(&p256_spki()),
        },
        &["engineer-1", "engineer-2"],
        T0,
    );
    w.push(
        EntryBody::ServerRevoke {
            server_id: "srv-1".into(),
        },
        &["engineer-2"],
        T0,
    );
    let rep = w.verify().unwrap();
    assert!(rep.alarms.is_empty(), "{:?}", rep.alarms);
    assert_eq!(rep.head_seq, 10);
}

#[test]
fn spec_release_flow_engineers_cannot_change_manager_keys() {
    let mut w = World::new();
    let mut members = w.members();
    members[3] = Signer::ml("manager-1", Role::Manager).member();
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["engineer-1", "engineer-2", "engineer-3"],
        T0,
    );
    assert!(is_threshold(w.ignored_last()));
    assert_eq!(w.verify().unwrap().key_set_version, 1);
}

#[test]
fn spec_release_flow_engineers_cannot_add_a_watcher_or_staging_key() {
    let mut w = World::new();
    let mut members = w.members();
    members.push(Signer::ml("watcher-off-2", Role::WatcherOff).member());
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["engineer-1", "engineer-2"],
        T0,
    );
    assert!(is_threshold(w.ignored_last()));
}

#[test]
fn spec_release_flow_key_set_version_must_follow() {
    let mut w = World::new();
    let members = w.members();
    w.push(
        EntryBody::KeySet {
            set_version: 3,
            members,
        },
        &["manager-1", "manager-2"],
        T0,
    );
    assert!(matches!(w.ignored_last(), Invalid::BadKeySet { .. }));
}

#[test]
fn spec_watchers_off_only_key_cannot_sign_anything_else() {
    let mut w = World::new();
    w.push(
        EntryBody::OnSwitch {
            scope: SwitchScope::All,
        },
        &["engineer-1", "engineer-2", "watcher-off"],
        T0,
    );
    assert_eq!(w.ignored_last(), Invalid::WatcherKeyMisuse);
}

// ---------- activation rules ----------

#[test]
fn spec_release_flow_activation_before_14_days_is_noop() {
    let mut w = World::new();
    let r = w.release_staged(T0);
    // created_at claims are ignored: only S3's stored time counts.
    w.push(
        activation(r, false, None),
        &["manager-1", "manager-2"],
        T0 + FOURTEEN_DAYS_MS - 1,
    );
    assert_eq!(
        w.ignored_last(),
        Invalid::TooEarly {
            elapsed_ms: FOURTEEN_DAYS_MS - 1
        }
    );
    assert!(w.verify().unwrap().activations.is_empty());
}

#[test]
fn spec_release_flow_activation_stored_time_before_release_is_noop() {
    let mut w = World::new();
    let r = w.release_staged(T0);
    w.push(
        activation(r, false, None),
        &["manager-1", "manager-2"],
        i64::MIN,
    );
    assert!(matches!(w.ignored_last(), Invalid::TooEarly { .. }));
}

#[test]
fn spec_release_flow_activation_without_staging_passed_is_noop() {
    let mut w = World::new();
    let r = w.push(
        release_body(Some(pcrs(PCR_A))),
        &["engineer-1", "engineer-2"],
        T0,
    );
    w.push(
        activation(r, false, None),
        &["manager-1", "manager-2"],
        T0 + FOURTEEN_DAYS_MS,
    );
    assert!(matches!(w.ignored_last(), Invalid::StagingMissing { .. }));
}

#[test]
fn spec_release_flow_activation_needs_two_managers() {
    let mut w = World::new();
    let r = w.release_staged(T0);
    w.push(
        activation(r, false, None),
        &["manager-1", "engineer-1", "engineer-2"],
        T0 + FOURTEEN_DAYS_MS + DAY,
    );
    assert!(is_threshold(w.ignored_last()));
}

#[test]
fn spec_release_flow_fast_lane_needs_both_quorums_and_reason() {
    let mut w = World::new();
    let r = w.release_staged(T0);
    w.push(
        activation(r, true, Some("x")),
        &["manager-1", "manager-2", "engineer-1"],
        T0 + DAY,
    );
    assert!(is_threshold(w.ignored_last()));

    let mut w = World::new();
    let r = w.release_staged(T0);
    w.push(
        activation(r, true, Some("  ")),
        &["manager-1", "manager-2", "engineer-1", "engineer-2"],
        T0 + DAY,
    );
    assert_eq!(w.ignored_last(), Invalid::FastLaneNoReason);
}

#[test]
fn spec_box_all_zero_pcrs_never_activate() {
    let mut w = World::new();
    let zero = "0".repeat(96);
    let r = w.push(
        release_body(Some(pcrs(&zero))),
        &["engineer-1", "engineer-2"],
        T0,
    );
    w.push(
        EntryBody::StagingPassed {
            release_seq: r,
            report_sha256: Hash32::of(b"r"),
        },
        &["staging-runner"],
        T0,
    );
    w.push(
        EntryBody::Activation {
            release_seq: r,
            pcr0: zero,
            fast_lane: false,
            reason: None,
        },
        &["manager-1", "manager-2"],
        T0 + FOURTEEN_DAYS_MS,
    );
    assert_eq!(w.ignored_last(), Invalid::BadPcrs);
}

#[test]
fn spec_box_release_without_pcrs_never_activates() {
    let mut w = World::new();
    let r = w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    w.push(
        EntryBody::StagingPassed {
            release_seq: r,
            report_sha256: Hash32::of(b"r"),
        },
        &["staging-runner"],
        T0,
    );
    w.push(
        activation(r, false, None),
        &["manager-1", "manager-2"],
        T0 + FOURTEEN_DAYS_MS,
    );
    assert_eq!(w.ignored_last(), Invalid::BadPcrs);
}

#[test]
fn spec_release_flow_activation_pcr0_must_match_release() {
    let mut w = World::new();
    let r = w.release_staged(T0);
    w.push(
        EntryBody::Activation {
            release_seq: r,
            pcr0: "b".repeat(96),
            fast_lane: false,
            reason: None,
        },
        &["manager-1", "manager-2"],
        T0 + FOURTEEN_DAYS_MS,
    );
    assert_eq!(w.ignored_last(), Invalid::Pcr0Mismatch);
}

#[test]
fn spec_release_flow_references_must_point_at_earlier_release() {
    let mut w = World::new();
    w.push(
        EntryBody::RunStaging { release_seq: 1 },
        &["engineer-1", "engineer-2"],
        T0,
    ); // 1 is a key_set
    assert!(matches!(w.ignored_last(), Invalid::NoSuchRelease { .. }));
    let mut w = World::new();
    w.push(
        EntryBody::RunStaging { release_seq: 2 },
        &["engineer-1", "engineer-2"],
        T0,
    ); // itself
    assert!(matches!(w.ignored_last(), Invalid::NoSuchRelease { .. }));
}

#[test]
fn spec_formats_24_1_release_seq_counts_valid_entries_not_keys() {
    // Junk at key 2 means the release (seq 2) sits at key 3; its seq, not its key, is the reference.
    let mut w = World::new();
    w.push_bytes(b"junk".to_vec(), T0);
    let r = w.push(
        release_body(Some(pcrs(PCR_A))),
        &["engineer-1", "engineer-2"],
        T0,
    );
    assert_eq!(r, 2);
    w.push(
        EntryBody::StagingPassed {
            release_seq: 3, // the key number: not a release
            report_sha256: Hash32::of(b"r"),
        },
        &["staging-runner"],
        T0,
    );
    assert_eq!(w.ignored_last(), Invalid::NoSuchRelease { release_seq: 3 });
    w.push(
        EntryBody::StagingPassed {
            release_seq: r,
            report_sha256: Hash32::of(b"r"),
        },
        &["staging-runner"],
        T0,
    );
    w.push(
        activation(r, false, None),
        &["manager-1", "manager-2"],
        T0 + FOURTEEN_DAYS_MS,
    );
    let rep = w.verify().unwrap();
    assert_eq!(rep.activations.len(), 1);
    assert_eq!(rep.activations[0].release_seq, 2);
    assert_eq!(rep.activations[0].seq, 4);
}

// ---------- §24.1 end of log; §24.4 versions and delete markers: alarms, never stops ----------

#[test]
fn spec_formats_24_1_missing_key_is_end_of_log_and_later_keys_are_beyond_end() {
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    w.log.remove(1); // key 2 is not listed; key 3 is
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 1);
    assert_eq!(rep.keys_read, 1);
    assert_eq!(rep.beyond_end, vec![entry_key(3)]);
    assert!(rep.alarms.is_empty());
    assert!(!rep.fresh); // keys beyond the end: not a settled view
}

#[test]
fn spec_formats_24_4_extra_versions_alarm_and_the_oldest_counts() {
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    // The caller lists three versions and passes the oldest's bytes: it applies, with an alarm.
    w.log[1].versions = 3;
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 2);
    assert_eq!(rep.head_hash, Hash32::of(&w.bytes(1)));
    assert_eq!(
        rep.alarms,
        vec![Alarm {
            key: 2,
            stored_hash: None,
            kind: AlarmKind::ExtraVersions { count: 3 }
        }]
    );
    assert!(!rep.alarms[0].high_severity());
    assert_eq!(rep.equivocations_total, 0);
    // An invalid oldest version stays a no-op whatever newer versions hold: two alarms.
    w.push_bytes(b"junk".to_vec(), T0);
    w.log[2].versions = 2;
    w.push(off(SwitchScope::All), &["engineer-1"], T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 3);
    assert_eq!(rep.alarms.len(), 3, "{:?}", rep.alarms);
    assert_eq!(rep.alarms[1].key, 3);
    assert_eq!(rep.alarms[1].kind, AlarmKind::ExtraVersions { count: 2 });
    assert_eq!(rep.alarms[2].key, 3);
    assert!(matches!(
        reason(&rep.alarms[2]),
        Invalid::Unparseable { .. }
    ));
    assert_eq!(rep.switched_off, vec![SwitchScope::All]);
}

#[test]
fn spec_formats_24_caller_listing_a_key_twice_is_a_duplicate_listing_pause() {
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    let dup = w.log[1].clone();
    w.log.push(dup);
    assert_eq!(
        w.verify(),
        Err(ReplayError::Paused(Pause::DuplicateListing {
            key: entry_key(2)
        }))
    );
    // Fixing the listing replays normally: nothing latched.
    w.log.pop();
    assert_eq!(w.verify().unwrap().head_seq, 2);
}

#[test]
fn spec_formats_24_4_delete_markers_only_alarm() {
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    w.log[1].delete_markers = 2;
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 2);
    assert_eq!(
        rep.alarms,
        vec![Alarm {
            key: 2,
            stored_hash: None,
            kind: AlarmKind::DeleteMarkers { count: 2 }
        }]
    );
    assert!(rep.fresh);
}

#[test]
fn spec_formats_24_4_key_with_only_a_delete_marker_is_end_of_log_with_alarm() {
    let w = World::new();
    let mut v = LogVerifier::new(w.trust_root());
    v.push(&w.log[0]).unwrap();
    assert_eq!(v.next_key(), entry_key(2));
    let marker = StoredEntry {
        full_object_checksum: true,
        delete_markers: 1,
        ..end_of_log(2)
    };
    assert_eq!(
        v.push(&marker),
        Ok(Pushed {
            outcome: Outcome::EndOfLog,
            alarms: vec![Alarm {
                key: 2,
                stored_hash: None,
                kind: AlarmKind::DeleteMarkers { count: 1 }
            }]
        })
    );
    assert!(v.is_fresh());
    assert!(v.paused().is_none());
    assert_eq!(v.next_key(), entry_key(2));
    // An entry written there later still applies.
    let mut w = w;
    w.push(off(SwitchScope::All), &["engineer-1"], T0);
    assert_eq!(v.push(&w.log[1]).unwrap().outcome, Outcome::Applied);
    assert_eq!(v.head().unwrap().0, 2);

    // verify_log: the marker-only key ends the log; later keys are beyond the end.
    let mut w = World::new();
    w.log.push(marker);
    w.log.push(stored(3, b"later".to_vec(), T0));
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 1);
    assert_eq!(rep.beyond_end, vec![entry_key(3)]);
    assert_eq!(rep.alarms[0].kind, AlarmKind::DeleteMarkers { count: 1 });
}

// ---------- §24.2 forks: equivocation alarms, still no-ops ----------

#[test]
fn spec_formats_24_2_signed_next_seq_with_wrong_prev_hash_is_equivocation_noop() {
    for prev in [Some(Hash32::of(b"other")), None] {
        let mut w = World::new();
        let mut e = w.make(release_body(None), &[]);
        e.prev_hash = prev.clone();
        w.resign(&mut e, &["engineer-1", "engineer-2"]);
        w.push_entry(&e, T0);
        let rep = w.verify().unwrap();
        assert_eq!(rep.head_seq, 1, "{prev:?}");
        assert_eq!(rep.alarms.len(), 1);
        let a = &rep.alarms[0];
        assert_eq!(a.key, 2);
        assert!(is_equivocation(a, 2), "{a:?}");
        assert_eq!(a.stored_hash, Some(Hash32::of(&w.bytes(1))));
        assert_eq!(rep.equivocations_total, 1);
        // Watchers key on the serialized kind.
        assert_eq!(serde_json::to_value(a).unwrap()["kind"], "equivocation");
        // The chain continues: the honest seq 2 at the next key applies.
        w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
        let rep = w.verify().unwrap();
        assert_eq!(rep.head_seq, 2);
        assert_eq!(rep.head_hash, Hash32::of(&w.bytes(2)));
        assert_eq!(rep.alarms_total, 1);
    }
}

#[test]
fn spec_formats_24_2_signed_entry_for_a_used_seq_with_other_content_is_equivocation() {
    let mut w = World::new();
    // Signed for seq 2 on top of entry 1, but another seq 2 lands first.
    let fork = w.make(
        release_version("6.6.6", None),
        &["engineer-1", "engineer-2"],
    );
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    w.push_entry(&fork, T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 2);
    assert_eq!(rep.head_hash, Hash32::of(&w.bytes(1)), "first written wins");
    assert!(is_equivocation(&rep.alarms[0], 2), "{:?}", rep.alarms);
    assert_eq!(rep.alarms[0].key, 3);

    // A second entry 1 (another key set, validly signed by 2 managers).
    let mut g2 = w.make(
        EntryBody::KeySet {
            set_version: 1,
            members: w.members(),
        },
        &[],
    );
    g2.seq = 1;
    g2.prev_hash = None;
    g2.created_at = T0 + 1;
    w.resign(&mut g2, &["manager-1", "manager-2"]);
    w.push_entry(&g2, T0);
    let rep = w.verify().unwrap();
    assert!(is_equivocation(&rep.alarms[1], 1), "{:?}", rep.alarms);

    // An exact copy of a used entry is a replay, not an equivocation.
    w.push_bytes(w.bytes(1), T0);
    assert_eq!(
        w.ignored_last(),
        Invalid::SeqNotNext {
            found: 2,
            expected: 3
        }
    );

    // The chain continues.
    w.push(off(SwitchScope::All), &["engineer-1"], T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 3);
    assert_eq!(rep.equivocations_total, 2);
    assert_eq!(rep.alarms_total, 3);
    assert_eq!(rep.switched_off, vec![SwitchScope::All]);
}

#[test]
fn spec_formats_24_2_unsigned_or_under_threshold_forks_are_plain_noops() {
    let wrong = Some(Hash32::of(b"wrong"));
    // Next seq, wrong prev_hash: unsigned, under threshold, or with one bad signature.
    for signers in [&[][..], &["engineer-1"][..]] {
        let mut w = World::new();
        let mut e = w.make(release_body(None), &[]);
        e.prev_hash = wrong.clone();
        w.resign(&mut e, signers);
        w.push_entry(&e, T0);
        assert_eq!(w.ignored_last(), Invalid::PrevHashMismatch, "{signers:?}");
        assert_eq!(w.verify().unwrap().equivocations_total, 0);
    }
    let mut w = World::new();
    let mut e = w.make(release_body(None), &[]);
    e.prev_hash = wrong.clone();
    w.resign(&mut e, &["engineer-1", "engineer-2"]);
    e.signatures[1].sig = w.by("engineer-2").sign(b"other").sig;
    w.push_entry(&e, T0);
    assert_eq!(w.ignored_last(), Invalid::PrevHashMismatch);

    // A used seq with other content, signed by one engineer (a release needs two).
    let mut w = World::new();
    let fork = w.make(release_version("6.6.6", None), &["engineer-1"]);
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    w.push_entry(&fork, T0);
    assert_eq!(
        w.ignored_last(),
        Invalid::SeqNotNext {
            found: 2,
            expected: 3
        }
    );
    let rep = w.verify().unwrap();
    assert_eq!(rep.equivocations_total, 0);
    assert!(!rep.alarms.iter().any(Alarm::high_severity));
}

#[test]
fn spec_formats_24_one_signer_off_switch_fork_cannot_stop_anything() {
    // Anyone holding one engineer key (or the watcher's off key) can validly sign an off_switch.
    // Forked onto the wrong position it changes nothing; signed by one key it is a normal alarm
    // grouped per signer, not a high-severity equivocation (§69.6).
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0); // seq 2
                                                                   // (a) next seq with a wrong prev_hash
    let mut f = w.make(off(SwitchScope::All), &[]);
    f.prev_hash = Some(Hash32::of(b"elsewhere"));
    w.resign(&mut f, &["engineer-3"]);
    w.push_entry(&f, T0);
    // (b) the used seq 2, on top of entry 1
    let mut g = w.make(off(SwitchScope::All), &[]);
    g.seq = 2;
    g.prev_hash = Some(w.trust_root());
    w.resign(&mut g, &["watcher-off"]);
    w.push_entry(&g, T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 2);
    assert!(rep.switched_off.is_empty());
    assert_eq!(rep.equivocations_total, 0, "{:?}", rep.alarms);
    assert!(rep.first_equivocation.is_none());
    assert!(rep.alarms.iter().all(|a| !a.high_severity()));
    assert!(
        matches!(&rep.alarms[0].kind, AlarmKind::SingleSignerFork { seq: 3, signer, .. } if signer == "engineer-3")
    );
    assert!(
        matches!(&rep.alarms[1].kind, AlarmKind::SingleSignerFork { seq: 2, signer, .. } if signer == "watcher-off")
    );
    assert_eq!(
        rep.single_signer_forks.get(&key_of(&w, "engineer-3")),
        Some(&1)
    );
    assert_eq!(
        rep.single_signer_forks.get(&key_of(&w, "watcher-off")),
        Some(&1)
    );
    // The log goes on: the next honest entries apply and the reader is fresh.
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    let mut v = w.replay();
    v.push(&w.end()).unwrap();
    assert!(v.is_fresh());
    assert_eq!(v.head().unwrap().0, 3);
    assert_eq!(v.switched_off(), Some(&[][..]));
}

#[test]
fn spec_formats_24_2_replayed_old_signed_entry_is_seq_not_next_noop() {
    // An old, validly signed entry copied to the next key: its signed seq and prev_hash are stale.
    let mut w = World::new();
    w.push(off(SwitchScope::All), &["engineer-1"], T0);
    w.push(
        EntryBody::OnSwitch {
            scope: SwitchScope::All,
        },
        &["engineer-1", "engineer-2"],
        T0,
    );
    let old = w.bytes(1);
    w.push_bytes(old, T0);
    assert_eq!(
        w.ignored_last(),
        Invalid::SeqNotNext {
            found: 2,
            expected: 4
        }
    );
    let rep = w.verify().unwrap();
    assert!(rep.switched_off.is_empty());
    assert_eq!(rep.equivocations_total, 0);
    assert_eq!(rep.head_seq, 3);
}

#[test]
fn spec_formats_24_2_entry_from_another_log_is_foreign_noop() {
    let mut w = World::new();
    // Same signers, right seq and prev_hash, but another log's id (another genesis).
    let mut e = w.make(off(SwitchScope::All), &[]);
    e.log_id = Hash32::of(b"another log");
    w.resign(&mut e, &["engineer-1"]);
    w.push_entry(&e, T0);
    assert_eq!(w.ignored_last(), Invalid::ForeignLog);
    // A foreign entry is never an equivocation either, even at a used seq with other content.
    let mut e = w.make(off(SwitchScope::All), &[]);
    e.log_id = Hash32::of(b"another log");
    e.seq = 1;
    e.prev_hash = None;
    w.resign(&mut e, &["engineer-1"]);
    w.push_entry(&e, T0);
    assert_eq!(w.ignored_last(), Invalid::ForeignLog);
    let rep = w.verify().unwrap();
    assert!(rep.switched_off.is_empty());
    assert_eq!(rep.equivocations_total, 0);
    // The same entry with this log's id applies.
    w.push(off(SwitchScope::All), &["engineer-1"], T0);
    assert_eq!(w.verify().unwrap().switched_off, vec![SwitchScope::All]);
}

#[test]
fn spec_formats_24_2_checks_run_in_the_listed_order() {
    // Each object fails several checks; the first failing check in §24.2's order is reported.
    let mut w = World::new();
    let mut e = w.make(release_body(None), &[]);
    e.v = 2;
    e.log_id = Hash32::of(b"another log");
    e.seq = 9;
    w.push_entry(&e, T0);
    assert_eq!(w.ignored_last(), Invalid::UnknownVersion { v: 2 });
    e.v = 1;
    w.push_entry(&e, T0);
    assert_eq!(w.ignored_last(), Invalid::ForeignLog);
    e.log_id = log_id();
    e.prev_hash = None;
    w.push_entry(&e, T0);
    assert_eq!(
        w.ignored_last(),
        Invalid::SeqNotNext {
            found: 9,
            expected: 2
        }
    );
    e.seq = 2;
    w.push_entry(&e, T0);
    assert_eq!(w.ignored_last(), Invalid::PrevHashMismatch);
    e.prev_hash = Some(w.trust_root());
    w.push_entry(&e, T0);
    assert!(is_threshold(w.ignored_last()));
    // Signed, but kind rules fail last.
    let e = w.make(
        EntryBody::RunStaging { release_seq: 1 },
        &["engineer-1", "engineer-2"],
    );
    w.push_entry(&e, T0);
    assert_eq!(w.ignored_last(), Invalid::NoSuchRelease { release_seq: 1 });
}

// ---------- §24.1 junk anywhere costs nothing ----------

#[test]
fn spec_formats_24_1_junk_between_valid_entries_is_skipped() {
    let mut w = World::new();
    w.push_bytes(b"junk".to_vec(), T0); // key 2
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0); // key 3, seq 2
    w.push_bytes(vec![b'{'; 10], T0); // key 4
    w.push_bytes(Vec::new(), T0); // key 5: empty object
    w.push(off(SwitchScope::All), &["engineer-1"], T0); // key 6, seq 3
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 3);
    assert_eq!(rep.keys_read, 6);
    assert_eq!(
        rep.alarms.iter().map(|a| a.key).collect::<Vec<_>>(),
        vec![2, 4, 5]
    );
    assert!(reasons(&rep)
        .iter()
        .all(|r| matches!(r, Invalid::Unparseable { .. })));
    assert_eq!(rep.switched_off, vec![SwitchScope::All]);
    assert_eq!(rep.head_hash, Hash32::of(&w.bytes(5)));
}

#[test]
fn spec_formats_24_1_junk_at_every_next_key_cannot_stop_a_valid_entry() {
    // The N5 race: an attacker with upload rights writes junk at every next free key before the
    // tool's PUT lands. The tool keeps the same signed bytes and tries the next free key (§24.6);
    // the entry applies wherever it lands, and the reader reads each junk key once (§24.7).
    let mut w = World::new();
    let e = w.make(off(SwitchScope::All), &["engineer-1"]);
    let bytes = canonical_bytes(&e).unwrap();
    let mut v = w.replay();
    let rounds = 40;
    for i in 0..rounds {
        w.push_bytes(format!("junk {i}").into_bytes(), T0);
        let p = v.push(w.log.last().unwrap()).unwrap();
        assert_eq!(p.outcome, Outcome::Ignored);
        assert_eq!(v.next_key(), w.end().key);
    }
    w.push_bytes(bytes.clone(), T0);
    assert_eq!(
        v.push(w.log.last().unwrap()).unwrap(),
        Pushed {
            outcome: Outcome::Applied,
            alarms: vec![]
        }
    );
    assert_eq!(v.push(&w.end()).unwrap().outcome, Outcome::EndOfLog);
    assert!(v.is_fresh());
    assert_eq!(v.head(), Some((2, &Hash32::of(&bytes))));
    assert_eq!(v.switched_off(), Some(&[SwitchScope::All][..]));
    let rep = v.report().unwrap();
    assert_eq!(rep.keys_read, rounds + 2);
    assert_eq!(rep.alarms_total, rounds);
    assert_eq!(rep.equivocations_total, 0);
    assert_eq!(Ok(rep), w.verify());
}

// ---------- §24.3 entry 1 is the first object whose hash is the trust root ----------

#[test]
fn spec_formats_24_3_objects_before_entry_1_are_before_genesis_noops() {
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0); // seq 2
    let release = w.bytes(1);
    let other = World::new(); // another log's valid genesis (other keys)
    w.prepend(other.bytes(0));
    w.prepend(release); // a validly signed entry of this log, copied ahead of entry 1
    w.prepend(b"junk".to_vec());
    // keys: 1 junk, 2 release copy, 3 other genesis, 4 entry 1, 5 release
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 2);
    assert_eq!(rep.keys_read, 5);
    assert_eq!(rep.alarms.len(), 3, "{:?}", rep.alarms);
    for (a, k) in rep.alarms.iter().zip(1..) {
        assert_eq!(a.key, k);
        assert_eq!(reason(a), Invalid::BeforeGenesis);
    }
    // Writers carry on from the last valid entry.
    w.push(off(SwitchScope::All), &["engineer-1"], T0);
    assert_eq!(w.verify().unwrap().head_seq, 3);

    // Incremental: nothing is known (or fresh) until entry 1 is found.
    let mut v = LogVerifier::new(w.trust_root());
    for se in &w.log[..3] {
        assert_eq!(v.push(se).unwrap().outcome, Outcome::Ignored);
        assert_eq!(v.head(), None);
        assert!(v.report().is_none());
    }
    assert_eq!(v.push(&w.log[3]).unwrap().outcome, Outcome::Applied);
    assert_eq!(v.head(), Some((1, &w.trust_root())));
}

#[test]
fn spec_formats_24_3_no_object_matching_the_trust_root_is_no_genesis() {
    let w = World::new();
    match verify_log(&w.log, &Hash32::of(b"not it")) {
        Err(ReplayError::NoGenesis { alarms }) => {
            assert_eq!(alarms.len(), 1);
            assert_eq!(reason(&alarms[0]), Invalid::BeforeGenesis);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        verify_log(&[], &w.trust_root()),
        Err(ReplayError::NoGenesis { alarms: vec![] })
    );
    // Incremental: reaching the end of the log without entry 1 is never fresh.
    let mut v = LogVerifier::new(Hash32::of(b"not it"));
    assert_eq!(v.push(&w.log[0]).unwrap().outcome, Outcome::Ignored);
    assert_eq!(v.push(&end_of_log(2)).unwrap().outcome, Outcome::EndOfLog);
    assert!(!v.is_fresh());
    assert!(v.report().is_none());
    assert_eq!(v.switched_off(), None);
}

#[test]
fn spec_formats_13_9_genesis_needs_two_of_its_own_managers() {
    let s = [
        Signer::ml("engineer-1", Role::Engineer),
        Signer::ml("engineer-2", Role::Engineer),
        Signer::ml("manager-1", Role::Manager),
        Signer::ml("manager-2", Role::Manager),
    ];
    let members = s.iter().map(Signer::member).collect();
    let mut e = entry(
        1,
        None,
        EntryBody::KeySet {
            set_version: 1,
            members,
        },
    );
    let msg = e.signing_bytes().unwrap();
    e.signatures = vec![s[0].sign(&msg), s[1].sign(&msg), s[2].sign(&msg)];
    let b = canonical_bytes(&e).unwrap();
    let root = Hash32::of(&b);
    let r = bad_genesis(verify_log(&[stored(1, b.clone(), T0)], &root));
    assert!(r.contains("2 of its own managers"), "{r}");
    // With the second manager it is a valid entry 1.
    e.signatures.push(s[3].sign(&msg));
    let b = canonical_bytes(&e).unwrap();
    let rep = verify_log(&[stored(1, b.clone(), T0)], &Hash32::of(&b)).unwrap();
    assert_eq!(rep.head_seq, 1);
}

#[test]
fn spec_formats_13_9_genesis_must_be_a_key_set() {
    let s = Signer::ml("engineer-1", Role::Engineer);
    let mut e = entry(1, None, release_body(None));
    e.signatures = vec![s.sign(&e.signing_bytes().unwrap())];
    let b = canonical_bytes(&e).unwrap();
    let root = Hash32::of(&b);
    let r = bad_genesis(verify_log(&[stored(1, b, T0)], &root));
    assert!(r.contains("key_set"), "{r}");
}

#[test]
fn spec_formats_24_3_trust_root_object_invalid_as_entry_1_is_no_genesis() {
    let w = World::new();
    let g = parse_entry(&w.bytes(0)).unwrap();
    // A pinned hash that matches these bytes; the following valid-looking entries never apply.
    let run = |bytes: Vec<u8>| {
        let root = Hash32::of(&bytes);
        let next = w.make(release_body(None), &["engineer-1", "engineer-2"]);
        verify_log(
            &[
                stored(1, bytes, T0),
                stored(2, canonical_bytes(&next).unwrap(), T0),
            ],
            &root,
        )
    };
    let resigned = |f: &dyn Fn(&mut LogEntry), signers: &[&str]| {
        let mut e = g.clone();
        f(&mut e);
        w.resign(&mut e, signers);
        canonical_bytes(&e).unwrap()
    };
    let expect = |bytes: Vec<u8>, needle: &str| {
        let root = Hash32::of(&bytes);
        let r = run(bytes);
        if let Err(ReplayError::NoGenesis { alarms }) = &r {
            assert_eq!(alarms[0].stored_hash, Some(root), "{needle}");
            // key 2 is BeforeGenesis: there is no entry 1 to chain to.
            assert_eq!(reason(&alarms[1]), Invalid::BeforeGenesis, "{needle}");
        }
        let Err(ReplayError::NoGenesis { alarms }) = r else {
            panic!("{needle}: {r:?}")
        };
        let Invalid::BadGenesis { reason } = reason(&alarms[0]) else {
            panic!("{needle}: {alarms:?}")
        };
        assert!(reason.contains(needle), "{needle}: {reason}");
    };
    expect(
        serde_json::to_vec_pretty(&g).unwrap(),
        "not in canonical form",
    );
    expect(b"{}".to_vec(), "not parseable");
    expect(
        resigned(
            &|e| e.prev_hash = Some(Hash32::of(b"p")),
            &["manager-1", "manager-2"],
        ),
        "seq 1 and no prev_hash",
    );
    expect(
        resigned(&|e| e.seq = 2, &["manager-1", "manager-2"]),
        "seq 1 and no prev_hash",
    );
    expect(
        resigned(&|e| e.v = 2, &["manager-1", "manager-2"]),
        "format version 2",
    );
    expect(
        resigned(
            &|e| e.log_id = Hash32("AB".repeat(32)),
            &["manager-1", "manager-2"],
        ),
        "log_id",
    );
    expect(
        resigned(&|_| {}, &["manager-1", "manager-2", "watcher-off"]),
        "off-only key",
    );
    expect(
        resigned(&|_| {}, &["manager-1", "engineer-1", "engineer-2"]),
        "2 of its own managers",
    );

    // Three managers sign but one signature is bad: the entry carries an invalid signature.
    let mut e = g.clone();
    w.resign(&mut e, &["manager-1", "manager-2", "manager-3"]);
    e.signatures[2].sig = w.by("manager-3").sign(b"x").sig;
    expect(canonical_bytes(&e).unwrap(), "bad signature by manager-3");

    // Two manager ids with one key: the key set itself is malformed (§18.2).
    let mut e = g.clone();
    let EntryBody::KeySet { members, .. } = &mut e.body else {
        unreachable!()
    };
    members[4].public_key = members[3].public_key.clone();
    let msg = e.signing_bytes().unwrap();
    e.signatures = vec![
        w.by("manager-1").sign(&msg),
        w.by("manager-1").sign_as("manager-2", &msg),
    ];
    expect(canonical_bytes(&e).unwrap(), "key set is malformed");

    // A malformed member key in entry 1.
    let mut e = g.clone();
    let EntryBody::KeySet { members, .. } = &mut e.body else {
        unreachable!()
    };
    members[0].public_key = B64u::encode(b"short");
    w.resign(&mut e, &["manager-1", "manager-2"]);
    expect(canonical_bytes(&e).unwrap(), "key set is malformed");

    // Incremental: a bad entry 1 leaves the reader without a head, never fresh.
    let bad = serde_json::to_vec_pretty(&g).unwrap();
    let mut v = LogVerifier::new(Hash32::of(&bad));
    let p = v.push(&stored(1, bad, T0)).unwrap();
    assert_eq!(p.outcome, Outcome::Ignored);
    assert!(matches!(reason(&p.alarms[0]), Invalid::BadGenesis { .. }));
    v.push(&end_of_log(2)).unwrap();
    assert!(v.head().is_none() && v.report().is_none() && !v.is_fresh());
}

// ---------- incremental use by the box: pauses never latch (§24, §24.5, §24.8) ----------

#[test]
fn spec_formats_24_incremental_extra_versions_and_markers_apply_and_never_latch() {
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    let mut v = LogVerifier::new(w.trust_root());
    v.push(&w.log[0]).unwrap();
    let mut dup = w.log[1].clone();
    dup.versions = 2;
    dup.delete_markers = 1;
    let p = v.push(&dup).unwrap();
    assert_eq!(p.outcome, Outcome::Applied);
    assert_eq!(
        p.alarms.iter().map(|a| a.kind.clone()).collect::<Vec<_>>(),
        vec![
            AlarmKind::DeleteMarkers { count: 1 },
            AlarmKind::ExtraVersions { count: 2 }
        ]
    );
    assert!(v.paused().is_none());
    assert_eq!(v.head().unwrap().0, 2);
    assert_eq!(v.push(&w.end()).unwrap().outcome, Outcome::EndOfLog);
    assert!(v.is_fresh());
    assert_eq!(v.report().unwrap().alarms_total, 2);
}

#[test]
fn spec_release_flow_incremental_matches_full_replay() {
    let mut w = World::new();
    let r = w.release_staged(T0);
    w.push(release_body(None), &["engineer-1"], T0); // ignored
    w.push(
        activation(r, false, None),
        &["manager-1", "manager-2"],
        T0 + FOURTEEN_DAYS_MS + DAY,
    );
    let mut v = LogVerifier::new(w.trust_root());
    let outcomes: Vec<_> = w.log.iter().map(|se| v.push(se).unwrap().outcome).collect();
    assert_eq!(outcomes[3], Outcome::Ignored);
    assert_eq!(
        outcomes.iter().filter(|o| **o == Outcome::Applied).count(),
        4
    );
    assert_eq!(v.next_key(), entry_key(6));
    v.push(&w.end()).unwrap();
    assert_eq!(v.report(), w.verify().ok());
    assert_eq!(v.next_key(), entry_key(6));
}

#[test]
fn spec_formats_24_repush_of_a_read_key_is_a_wrong_key_pause() {
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    let mut v = LogVerifier::new(w.trust_root());
    v.push(&w.log[0]).unwrap();
    v.push(&w.log[1]).unwrap();
    let head = v.head().map(|(s, h)| (s, h.clone()));
    // A key already read (same or other bytes): caller error, transient, nothing changes.
    for se in [&w.log[1], &w.log[0]] {
        let k = key_number(&se.key).unwrap();
        assert_eq!(
            v.push(se),
            Err(Pause::WrongKey {
                key: entry_key(k),
                expected: entry_key(3)
            })
        );
    }
    let mut other = w.log[1].clone();
    other.bytes = Ok(b"other".to_vec());
    assert!(matches!(v.push(&other), Err(Pause::WrongKey { .. })));
    assert_eq!(v.head().map(|(s, h)| (s, h.clone())), head);
    assert!(!v.is_fresh());
    // The right key resumes.
    assert_eq!(v.push(&w.end()).unwrap().outcome, Outcome::EndOfLog);
    assert!(v.paused().is_none() && v.is_fresh());
}

#[test]
fn spec_formats_24_1_key_without_versions_is_end_of_log_and_fresh() {
    let w = World::new();
    let mut v = LogVerifier::new(w.trust_root());
    v.push(&w.log[0]).unwrap();
    // The box lists exactly next_key() and finds nothing: up to date, and fresh.
    assert_eq!(
        v.push(&end_of_log(2)),
        Ok(Pushed {
            outcome: Outcome::EndOfLog,
            alarms: vec![]
        })
    );
    assert!(v.is_fresh());
    assert_eq!(v.next_key(), entry_key(2));
    // Polling again is idempotent.
    assert_eq!(v.push(&end_of_log(2)).unwrap().outcome, Outcome::EndOfLog);
    assert!(v.is_fresh());
    assert_eq!(v.report().unwrap().keys_read, 1);
}

#[test]
fn spec_release_flow_vector_off_switch_hash_matches_contract() {
    // Cross-check with pb-formats' published vectors: the stored canonical bytes hash to the
    // contract's sha256, parse as canonical, carry the log_id, and sign over the signing input.
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/releaselog.off_switch.json")).unwrap();
    let canonical = v["canonical"].as_str().unwrap().as_bytes();
    assert_eq!(Hash32::of(canonical).0, v["sha256"].as_str().unwrap());
    let e = parse_entry(canonical).unwrap();
    assert_eq!(e.log_id.0, v["object"]["log_id"].as_str().unwrap());
    assert!(e.log_id.is_valid());
    let si: serde_json::Value = serde_json::from_str(include_str!(
        "vectors/releaselog.off_switch.signing_input.json"
    ))
    .unwrap();
    let signing = si["canonical"].as_str().unwrap().as_bytes();
    assert_eq!(e.signing_bytes().unwrap(), signing);
    assert_eq!(Hash32::of(signing).0, si["sha256"].as_str().unwrap());
}

// ======================================================================================
// Audit additions: gaps in thresholds, ignored-entry isolation, alarm contents, chaining,
// reader pauses, genesis faults, key shapes and Ed25519.
// ======================================================================================

/// After a valid release at seq 2, push `body` and return why it was ignored.
fn ignored_after_release(body: EntryBody, signers: &[&str]) -> Invalid {
    let mut w = World::new();
    w.push(
        release_body(Some(pcrs(PCR_A))),
        &["engineer-1", "engineer-2"],
        T0,
    );
    w.push(body, signers, T0);
    w.ignored_last()
}

/// Members with engineer-3 replaced by a fresh ML-DSA key (an engineer-only change).
fn rotated_engineer_members(w: &World) -> Vec<KeySetMember> {
    let mut members = w.members();
    members[2] = Signer::ml("engineer-3", Role::Engineer).member();
    members
}

/// Re-sign `e` with `signers` after setting `created_at` (a signer's claim only).
fn with_created_at(w: &World, mut e: LogEntry, created_at: i64, signers: &[&str]) -> LogEntry {
    e.created_at = created_at;
    w.resign(&mut e, signers);
    e
}

// ---------- §7 thresholds: exact boundaries and roles that never count ----------

#[test]
fn spec_formats_7_key_set_engineer_only_change_needs_two_of_one_role() {
    // Below: one engineer; one engineer + one manager (roles never sum).
    let w = World::new();
    for signers in [
        &["engineer-1"][..],
        &["engineer-1", "manager-1"][..],
        &["manager-1"][..],
    ] {
        let i = ignored_after_release(
            EntryBody::KeySet {
                set_version: 2,
                members: rotated_engineer_members(&w),
            },
            signers,
        );
        assert!(is_threshold(i.clone()), "{signers:?}: {i:?}");
    }
    // At: two managers may also make an engineer-only change (§13.10).
    let mut w = World::new();
    let members = rotated_engineer_members(&w);
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["manager-1", "manager-3"],
        T0,
    );
    let rep = w.verify().unwrap();
    assert!(rep.alarms.is_empty(), "{:?}", rep.alarms);
    assert_eq!(rep.key_set_version, 2);
}

#[test]
fn spec_formats_7_key_set_reset_needs_two_managers() {
    // Promote engineer-3 to manager: a non-engineer change.
    let w = World::new();
    let mut promoted = w.members();
    promoted[2].role = Role::Manager;
    for signers in [
        &["manager-1"][..],
        &["manager-1", "engineer-1", "engineer-2"][..],
        &["engineer-1", "engineer-2", "engineer-3"][..],
    ] {
        let i = ignored_after_release(
            EntryBody::KeySet {
                set_version: 2,
                members: promoted.clone(),
            },
            signers,
        );
        assert!(is_threshold(i.clone()), "{signers:?}: {i:?}");
    }
    // Removing a manager is also a reset.
    let mut fewer = w.members();
    fewer.retain(|m| m.id != "manager-3");
    assert!(is_threshold(ignored_after_release(
        EntryBody::KeySet {
            set_version: 2,
            members: fewer
        },
        &["engineer-1", "engineer-2"]
    )));
    // At: exactly two managers.
    let mut w = World::new();
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members: promoted,
        },
        &["manager-2", "manager-3"],
        T0,
    );
    assert!(w.verify().unwrap().alarms.is_empty());
}

#[test]
fn spec_formats_7_signatures_from_the_wrong_role_never_satisfy_a_row() {
    let cases: Vec<(EntryBody, &[&str])> = vec![
        (
            EntryBody::RunStaging { release_seq: 2 },
            &["manager-1", "manager-2", "manager-3"],
        ),
        (
            EntryBody::RunProduction { release_seq: 2 },
            &["manager-1", "manager-2"],
        ),
        (
            EntryBody::StagingPassed {
                release_seq: 2,
                report_sha256: Hash32::of(b"r"),
            },
            &["manager-1", "manager-2", "engineer-1", "engineer-2"],
        ),
        (
            activation(2, false, None),
            &["engineer-1", "engineer-2", "engineer-3"],
        ),
        (
            activation(2, true, Some("fix")),
            &["engineer-1", "engineer-2", "manager-1"],
        ),
        (
            activation(2, true, Some("fix")),
            &["manager-1", "manager-2", "manager-3"],
        ),
        (
            EntryBody::WatcherVersion { release_seq: 2 },
            &["engineer-1", "engineer-2", "engineer-3"],
        ),
        (
            EntryBody::OnSwitch {
                scope: SwitchScope::All,
            },
            &["manager-1", "manager-2", "manager-3"],
        ),
        (
            EntryBody::BreakGlass {
                server_id: "s".into(),
                minutes: 60,
                reason: "r".into(),
            },
            &["manager-1", "manager-2"],
        ),
        (
            EntryBody::ServerEnroll {
                server_id: "s".into(),
                ip: "10.0.0.1".into(),
                public_key: B64u::encode(b"k"),
            },
            &["manager-1", "manager-2"],
        ),
        (
            EntryBody::ServerRevoke {
                server_id: "s".into(),
            },
            &["staging-runner"],
        ),
        (
            release_body(None),
            &["staging-runner", "manager-1", "manager-2"],
        ),
    ];
    for (body, signers) in cases {
        let i = ignored_after_release(body.clone(), signers);
        assert!(is_threshold(i.clone()), "{body:?} by {signers:?}: {i:?}");
    }
}

#[test]
fn spec_formats_13_10_watcher_off_key_makes_any_other_entry_invalid() {
    // Each has a valid quorum; the extra watcher_off signature alone makes it a no-op.
    let cases: Vec<(EntryBody, &[&str])> = vec![
        (
            release_body(None),
            &["engineer-1", "engineer-2", "watcher-off"],
        ),
        (
            EntryBody::StagingPassed {
                release_seq: 2,
                report_sha256: Hash32::of(b"r"),
            },
            &["staging-runner", "watcher-off"],
        ),
        (
            EntryBody::ServerRevoke {
                server_id: "s".into(),
            },
            &["engineer-1", "watcher-off"],
        ),
        (
            EntryBody::WatcherVersion { release_seq: 2 },
            &["manager-1", "manager-2", "watcher-off"],
        ),
    ];
    for (body, signers) in cases {
        assert_eq!(
            ignored_after_release(body.clone(), signers),
            Invalid::WatcherKeyMisuse,
            "{body:?}"
        );
    }
    let w = World::new();
    let members = w.members();
    assert_eq!(
        ignored_after_release(
            EntryBody::KeySet {
                set_version: 2,
                members
            },
            &["manager-1", "manager-2", "watcher-off"]
        ),
        Invalid::WatcherKeyMisuse
    );
}

// ---------- 14 days: S3 stored time of the release, nothing else ----------

#[test]
fn spec_release_flow_14_days_count_from_release_stored_time_only() {
    // created_at claims are wildly off and staging passed late: neither matters.
    let build = |activation_stored_at: i64| {
        let mut w = World::new();
        let e = w.make(release_body(Some(pcrs(PCR_A))), &[]);
        let e = with_created_at(&w, e, T0 - 60 * DAY, &["engineer-1", "engineer-2"]);
        w.push_entry(&e, T0);
        w.push(
            EntryBody::StagingPassed {
                release_seq: 2,
                report_sha256: Hash32::of(b"r"),
            },
            &["staging-runner"],
            T0 + 13 * DAY,
        );
        let a = w.make(activation(2, false, None), &[]);
        let a = with_created_at(&w, a, T0 + 100 * DAY, &["manager-1", "manager-2"]);
        w.push_entry(&a, activation_stored_at);
        w
    };
    let w = build(T0 + FOURTEEN_DAYS_MS - 1);
    assert_eq!(
        w.ignored_last(),
        Invalid::TooEarly {
            elapsed_ms: FOURTEEN_DAYS_MS - 1
        }
    );
    assert!(w.verify().unwrap().activations.is_empty());

    let w = build(T0 + FOURTEEN_DAYS_MS);
    let rep = w.verify().unwrap();
    assert!(rep.alarms.is_empty(), "{:?}", rep.alarms);
    assert_eq!(
        rep.activations,
        vec![pb_releaselog::Activation {
            seq: 4,
            release_seq: 2,
            pcr0: PCR_A.into(),
            pcrs: pcrs(PCR_A),
            fast_lane: false,
            stored_at: T0 + FOURTEEN_DAYS_MS
        }]
    );
}

#[test]
fn spec_release_flow_fast_lane_still_needs_staging_passed() {
    let mut w = World::new();
    let r = w.push(
        release_body(Some(pcrs(PCR_A))),
        &["engineer-1", "engineer-2"],
        T0,
    );
    w.push(
        activation(r, true, Some("exchange API change")),
        &["engineer-1", "engineer-2", "manager-1", "manager-2"],
        T0 + DAY,
    );
    assert_eq!(w.ignored_last(), Invalid::StagingMissing { release_seq: r });
}

#[test]
fn spec_release_flow_fast_lane_without_any_reason_is_noop() {
    let mut w = World::new();
    let r = w.release_staged(T0);
    w.push(
        activation(r, true, None),
        &["engineer-1", "engineer-2", "manager-1", "manager-2"],
        T0 + DAY,
    );
    assert_eq!(w.ignored_last(), Invalid::FastLaneNoReason);
}

#[test]
fn spec_release_flow_staging_passed_for_another_release_does_not_count() {
    let mut w = World::new();
    let a = w.release_staged(T0); // release 2, staged at 3
    let b = w.push(
        release_body(Some(pcrs(PCR_A))),
        &["engineer-1", "engineer-2"],
        T0,
    ); // 4, not staged
    assert_ne!(a, b);
    w.push(
        activation(b, false, None),
        &["manager-1", "manager-2"],
        T0 + FOURTEEN_DAYS_MS + DAY,
    );
    assert_eq!(w.ignored_last(), Invalid::StagingMissing { release_seq: b });
}

#[test]
fn spec_box_release_with_malformed_pcrs_is_noop() {
    // Uppercase hex and a short value are not well-formed SHA-384 hex.
    for bad in ["A1".repeat(48), "a1".repeat(47)] {
        let mut w = World::new();
        w.push(
            release_body(Some(Pcrs {
                pcr0: PCR_A.into(),
                pcr1: bad.clone(),
                pcr2: PCR_A.into(),
            })),
            &["engineer-1", "engineer-2"],
            T0,
        );
        assert_eq!(w.ignored_last(), Invalid::BadPcrs, "{bad}");
    }
    // One all-zero PCR (not only pcr0) blocks activation.
    let mut w = World::new();
    let r = w.push(
        release_body(Some(Pcrs {
            pcr0: PCR_A.into(),
            pcr1: PCR_A.into(),
            pcr2: "0".repeat(96),
        })),
        &["engineer-1", "engineer-2"],
        T0,
    );
    w.push(
        EntryBody::StagingPassed {
            release_seq: r,
            report_sha256: Hash32::of(b"r"),
        },
        &["staging-runner"],
        T0,
    );
    w.push(
        activation(r, false, None),
        &["manager-1", "manager-2"],
        T0 + FOURTEEN_DAYS_MS,
    );
    assert_eq!(w.ignored_last(), Invalid::BadPcrs);
}

// ---------- an ignored object never changes state ----------

#[test]
fn spec_formats_13_11_ignored_key_set_does_not_change_who_can_sign() {
    let mut w = World::new();
    w.s.push(Signer::ml("engineer-9", Role::Engineer));
    let mut members = w.members();
    members.retain(|m| m.id != "engineer-1");
    // Engineer-only change (adds engineer-9, drops engineer-1) by one manager: below threshold.
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["manager-1"],
        T0,
    );
    // engineer-1 still counts; engineer-9 is still unknown.
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    w.push(release_body(None), &["engineer-9", "engineer-2"], T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.key_set_version, 1);
    assert_eq!(rep.alarms.len(), 2, "{:?}", rep.alarms);
    assert_eq!(
        (rep.alarms[0].key, is_threshold(reason(&rep.alarms[0]))),
        (2, true)
    );
    assert_eq!(rep.alarms[1].key, 4);
    assert_eq!(
        reason(&rep.alarms[1]),
        Invalid::UnknownSigner {
            signer: "engineer-9".into()
        }
    );
    // The ignored entry did not consume set_version 2.
    let members = w.members();
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["manager-1", "manager-2"],
        T0,
    );
    w.push(release_body(None), &["engineer-9", "engineer-2"], T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.key_set_version, 2);
    assert_eq!(rep.alarms.len(), 2);
    assert_eq!(rep.head_seq, 4);
}

#[test]
fn spec_formats_13_11_non_canonical_key_set_with_valid_signatures_takes_no_effect() {
    let mut w = World::new();
    w.s.push(Signer::ml("engineer-9", Role::Engineer));
    let members = w.members();
    let e = w.make(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["manager-1", "manager-2"],
    );
    w.push_bytes(serde_json::to_vec_pretty(&e).unwrap(), T0);
    assert_eq!(w.ignored_last(), Invalid::NonCanonical);
    w.push(release_body(None), &["engineer-9", "engineer-1"], T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.key_set_version, 1);
    assert_eq!(
        reason(&rep.alarms[1]),
        Invalid::UnknownSigner {
            signer: "engineer-9".into()
        }
    );
}

#[test]
fn spec_formats_13_11_ignored_off_switch_does_not_switch_off() {
    let mut w = World::new();
    // Valid engineer signature plus an invalid manager signature: whole entry is a no-op.
    let mut e = w.make(off(SwitchScope::All), &["engineer-1", "manager-1"]);
    e.signatures[1].sig = w.by("manager-1").sign(b"other").sig;
    w.push_entry(&e, T0);
    // Valid engineer signature plus an unknown signer.
    let mut e = w.make(off(SwitchScope::All), &["engineer-1"]);
    e.signatures
        .push(Signer::ml("manager-9", Role::Manager).sign(&e.signing_bytes().unwrap()));
    w.push_entry(&e, T0);
    // Properly signed but stored non-canonically.
    let e = w.make(off(SwitchScope::All), &["engineer-1"]);
    let mut b = canonical_bytes(&e).unwrap();
    b.push(b'\n');
    w.push_bytes(b, T0);
    // Signed only by the staging runner.
    w.push(off(SwitchScope::All), &["staging-runner"], T0);

    let rep = w.verify().unwrap();
    let reasons = reasons(&rep);
    assert!(
        matches!(reasons[0], Invalid::BadSignature { ref signer } if signer == "manager-1"),
        "{reasons:?}"
    );
    assert!(matches!(reasons[1], Invalid::UnknownSigner { ref signer } if signer == "manager-9"));
    assert_eq!(reasons[2], Invalid::NonCanonical);
    assert!(is_threshold(reasons[3].clone()));
    assert!(rep.switched_off.is_empty());
    let mut v = w.replay();
    v.push(&w.end()).unwrap();
    assert!(v.switched_off().unwrap().is_empty());
}

#[test]
fn spec_formats_13_11_ignored_on_switch_does_not_switch_on() {
    let mut w = World::new();
    let scope = SwitchScope::Tenant {
        tenant: Hash32::of(b"tenant"),
    };
    w.push(
        EntryBody::OffSwitch {
            scope: scope.clone(),
            reason_code: "advisory".into(),
        },
        &["manager-1"],
        T0,
    );
    w.push(
        EntryBody::OnSwitch {
            scope: scope.clone(),
        },
        &["engineer-1"],
        T0,
    );
    let e = w.make(
        EntryBody::OnSwitch {
            scope: scope.clone(),
        },
        &["engineer-1", "engineer-2"],
    );
    w.push_bytes(serde_json::to_vec_pretty(&e).unwrap(), T0);
    let mut e = w.make(
        EntryBody::OnSwitch {
            scope: scope.clone(),
        },
        &["engineer-1", "engineer-2"],
    );
    e.signatures[0].sig = e.signatures[1].sig.clone();
    w.push_entry(&e, T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.alarms.len(), 3, "{:?}", rep.alarms);
    assert_eq!(rep.switched_off, vec![scope.clone()]);
    // A valid on switch still works afterwards.
    w.push(
        EntryBody::OnSwitch { scope },
        &["engineer-2", "engineer-3"],
        T0,
    );
    assert!(w.verify().unwrap().switched_off.is_empty());
}

#[test]
fn spec_formats_13_11_ignored_staging_passed_does_not_count() {
    let mut w = World::new();
    let r = w.push(
        release_body(Some(pcrs(PCR_A))),
        &["engineer-1", "engineer-2"],
        T0,
    );
    w.push(
        EntryBody::StagingPassed {
            release_seq: r,
            report_sha256: Hash32::of(b"r"),
        },
        &["engineer-1", "engineer-2"],
        T0,
    );
    w.push(
        activation(r, false, None),
        &["manager-1", "manager-2"],
        T0 + FOURTEEN_DAYS_MS,
    );
    let rep = w.verify().unwrap();
    assert_eq!(rep.alarms.len(), 2);
    assert_eq!(
        reason(&rep.alarms[1]),
        Invalid::StagingMissing { release_seq: r }
    );
    assert!(rep.activations.is_empty());
}

#[test]
fn spec_release_flow_repeated_off_switch_listed_once_and_one_on_clears_it() {
    let mut w = World::new();
    w.push(
        EntryBody::OffSwitch {
            scope: SwitchScope::All,
            reason_code: "a".into(),
        },
        &["engineer-1"],
        T0,
    );
    w.push(
        EntryBody::OffSwitch {
            scope: SwitchScope::All,
            reason_code: "b".into(),
        },
        &["watcher-off"],
        T0,
    );
    assert_eq!(w.verify().unwrap().switched_off, vec![SwitchScope::All]);
    w.push(
        EntryBody::OnSwitch {
            scope: SwitchScope::All,
        },
        &["engineer-1", "engineer-3"],
        T0,
    );
    assert!(w.verify().unwrap().switched_off.is_empty());
}

// ---------- alarm contents and chaining by the last valid entry's stored bytes ----------

#[test]
fn spec_formats_24_alarm_carries_key_and_stored_bytes_hash_and_head_stays() {
    let mut w = World::new();
    w.push_bytes(b"\x00\xffnot json".to_vec(), T0); // key 2: unparseable
    let mut e = w.make(release_body(None), &[]);
    e.seq = 99; // the body's own seq is wrong, and the bytes are pretty-printed
    w.resign(&mut e, &["engineer-1", "engineer-2"]);
    w.push_bytes(serde_json::to_vec_pretty(&e).unwrap(), T0); // key 3: non-canonical
    w.push(release_body(None), &["engineer-1"], T0); // key 4: threshold

    let mut v = LogVerifier::new(w.trust_root());
    v.push(&w.log[0]).unwrap();
    for (i, se) in w.log.iter().enumerate().skip(1) {
        let want_hash = Hash32::of(se.bytes.as_ref().unwrap());
        let p = v.push(se).unwrap();
        assert_eq!(p.outcome, Outcome::Ignored, "key {}", i + 1);
        let [a] = &p.alarms[..] else {
            panic!("{:?}", p.alarms)
        };
        assert_eq!(a.key, i as u64 + 1, "alarm key is the key's number");
        assert_eq!(a.stored_hash, Some(want_hash));
        // Ignored objects never move the head.
        assert_eq!(v.head(), Some((1, &w.trust_root())));
        assert_eq!(v.report().unwrap().alarms.last(), Some(a));
    }
    let rep = v.report().unwrap();
    assert!(matches!(
        reason(&rep.alarms[0]),
        Invalid::Unparseable { .. }
    ));
    assert_eq!(reason(&rep.alarms[1]), Invalid::NonCanonical);
    assert!(is_threshold(reason(&rep.alarms[2])));
    assert_eq!(rep.head_hash, w.trust_root());
    assert_eq!(rep.keys_read, 4);
    v.push(&w.end()).unwrap();
    assert_eq!(v.report(), w.verify().ok());
}

#[test]
fn spec_formats_24_non_canonical_entry_with_wrong_prev_hash_is_plain_noop() {
    let mut w = World::new();
    let mut e = w.make(release_body(None), &[]);
    e.prev_hash = Some(Hash32::of(b"wrong"));
    w.resign(&mut e, &["engineer-1", "engineer-2"]);
    w.push_bytes(serde_json::to_vec_pretty(&e).unwrap(), T0);
    // Threshold-signed, but not canonical: never an equivocation.
    assert_eq!(w.ignored_last(), Invalid::NonCanonical);
    // Same for parseable-as-JSON-but-not-a-LogEntry with a wrong prev_hash.
    w.push_bytes(br#"{"prev_hash":"00","seq":3}"#.to_vec(), T0);
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 2);
    assert_eq!(rep.alarms.len(), 2);
    assert_eq!(rep.equivocations_total, 0);
}

#[test]
fn spec_formats_24_next_entry_chains_to_last_valid_entry_not_to_ignored_object() {
    // A writer appended a trailing newline: the object is non-canonical, a no-op, and the next
    // entry must chain to the last VALID entry (entry 1), not to the ignored object.
    let mut w = World::new();
    let e = w.make(release_body(None), &["engineer-1", "engineer-2"]);
    let mut b = canonical_bytes(&e).unwrap();
    b.push(b'\n');
    w.push_bytes(b.clone(), T0);

    for chained_to in [Hash32::of(&b), e.hash().unwrap()] {
        let mut wrong = w.make(release_body(None), &[]);
        wrong.prev_hash = Some(chained_to);
        w.resign(&mut wrong, &["engineer-1", "engineer-2"]);
        let mut bad_log = w.log.clone();
        bad_log.push(stored(3, canonical_bytes(&wrong).unwrap(), T0));
        let rep = verify_log(&bad_log, &w.trust_root()).unwrap();
        assert_eq!(rep.head_seq, 1);
        assert!(is_equivocation(&rep.alarms[1], 2), "{:?}", rep.alarms);
    }

    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 2);
    assert_eq!(rep.alarms.len(), 1);
    assert_eq!(reason(&rep.alarms[0]), Invalid::NonCanonical);
}

#[test]
fn spec_formats_24_2_version_is_checked_before_prev_hash_and_junk_is_not_chained() {
    let wrong = Some(Hash32::of(b"wrong"));
    // Threshold-signed with v=2: refused for the version first, never an equivocation.
    let mut w = World::new();
    let mut e = w.make(release_body(None), &[]);
    e.v = 2;
    e.prev_hash = wrong.clone();
    w.resign(&mut e, &["engineer-1", "engineer-2"]);
    w.push_entry(&e, T0);
    assert_eq!(w.ignored_last(), Invalid::UnknownVersion { v: 2 });
    assert_eq!(w.verify().unwrap().equivocations_total, 0);
    // After junk, prev_hash = entry 1 is right (junk is not chained): it applies.
    let mut w = World::new();
    w.push_bytes(b"junk".to_vec(), T0);
    let mut e = w.make(release_body(None), &[]);
    e.prev_hash = Some(w.trust_root());
    w.resign(&mut e, &["engineer-1", "engineer-2"]);
    w.push_entry(&e, T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 2);
    assert_eq!(rep.alarms.len(), 1);
}

// ---------- LogVerifier: pauses, next_key, freshness ----------

#[test]
fn spec_release_flow_incremental_starts_empty_at_entry_1() {
    let w = World::new();
    let v = LogVerifier::new(w.trust_root());
    assert_eq!(v.next_key(), "entries/000000000001.json");
    assert_eq!(v.head(), None);
    assert_eq!(v.report(), None);
    assert_eq!(v.paused(), None);
    assert!(!v.is_fresh());
    assert_eq!(v.switched_off(), None); // nothing known before entry 1: not fresh
}

#[test]
fn spec_formats_24_incremental_wrong_key_pauses_and_does_not_latch() {
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    let mut v = LogVerifier::new(w.trust_root());
    // Out of order before entry 1.
    let p = Pause::WrongKey {
        key: entry_key(2),
        expected: entry_key(1),
    };
    assert_eq!(v.push(&w.log[1]), Err(p.clone()));
    assert_eq!(v.paused(), Some(&p));
    assert_eq!(v.next_key(), entry_key(1));
    v.push(&w.log[0]).unwrap();
    assert_eq!(v.paused(), None);
    // Skipping a key.
    assert_eq!(
        v.push(&w.log[2]),
        Err(Pause::WrongKey {
            key: entry_key(3),
            expected: entry_key(2)
        })
    );
    assert_eq!(v.head().unwrap().0, 1);
    assert_eq!(v.next_key(), entry_key(2));
    assert_eq!(v.push(&w.log[1]).unwrap().outcome, Outcome::Applied);
    assert_eq!(v.push(&w.log[2]).unwrap().outcome, Outcome::Applied);
    assert_eq!(v.next_key(), entry_key(4));
    // A key that is not an entry key at all, or a hostile one: paused, bounded, clean.
    for key in [
        "entries/000000000004.JSON".to_string(),
        format!("\u{1b}[2J{}", "x".repeat(10_000)),
    ] {
        let se = StoredEntry {
            full_object_checksum: true,
            key,
            ..w.end()
        };
        let Err(Pause::WrongKey { key, expected }) = v.push(&se) else {
            panic!()
        };
        assert_eq!(expected, entry_key(4));
        assert!(key.chars().count() <= MAX_ALARM_TEXT);
        assert!(!key.chars().any(char::is_control));
    }
    assert_eq!(v.push(&w.end()).unwrap().outcome, Outcome::EndOfLog);
    assert!(v.is_fresh());
    assert_eq!(v.report().unwrap().alarms_total, 0, "pauses never alarm");
}

#[test]
fn spec_formats_24_5_unfetchable_pauses_keeps_position_and_never_latches() {
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    let good = w.log[1].clone();
    let mut v = LogVerifier::new(w.trust_root());
    v.push(&w.log[0]).unwrap();
    v.push(&end_of_log(2)).unwrap();
    assert!(v.is_fresh());
    // A checksum mismatch (with versions and markers that would otherwise alarm): a pause only.
    let mut bad = good.clone();
    bad.bytes = Err("checksum mismatch".into());
    bad.versions = 2;
    bad.delete_markers = 1;
    let p = Pause::Unfetchable {
        key: entry_key(2),
        reason: "checksum mismatch".into(),
    };
    for _ in 0..3 {
        assert_eq!(v.push(&bad), Err(p.clone()));
        assert_eq!(v.paused(), Some(&p));
        assert_eq!(v.next_key(), entry_key(2));
        assert_eq!(v.head(), Some((1, &w.trust_root())));
        assert!(!v.is_fresh());
        let rep = v.report().unwrap();
        assert!(!rep.fresh);
        assert_eq!(rep.keys_read, 1);
        assert_eq!(rep.alarms_total, 0, "a corrupted read changes no view");
    }
    // The good bytes later apply.
    assert_eq!(
        v.push(&good),
        Ok(Pushed {
            outcome: Outcome::Applied,
            alarms: vec![]
        })
    );
    assert_eq!(v.paused(), None);
    assert_eq!(v.head().unwrap().0, 2);
    // verify_log surfaces the same pause.
    let mut log = w.log.clone();
    log[1].bytes = Err("timeout".into());
    assert!(matches!(
        verify_log(&log, &w.trust_root()),
        Err(ReplayError::Paused(Pause::Unfetchable { .. }))
    ));
}

#[test]
fn spec_formats_24_5_unfetchable_entry_1_is_transient() {
    let w = World::new();
    let mut v = LogVerifier::new(w.trust_root());
    let mut bad = w.log[0].clone();
    bad.bytes = Err("503".into());
    assert!(matches!(v.push(&bad), Err(Pause::Unfetchable { .. })));
    assert!(v.paused().is_some());
    assert_eq!(v.report(), None);
    assert_eq!(v.push(&w.log[0]).unwrap().outcome, Outcome::Applied);
    assert!(v.paused().is_none());
}

#[test]
fn spec_formats_24_incremental_nothing_latches() {
    // A signed fork, then the honest entry at the next key.
    let mut w = World::new();
    let good = w.make(release_body(None), &["engineer-1", "engineer-2"]);
    let mut bad = good.clone();
    bad.prev_hash = Some(Hash32::of(b"x"));
    w.resign(&mut bad, &["engineer-1", "engineer-2"]);
    let mut v = LogVerifier::new(w.trust_root());
    v.push(&w.log[0]).unwrap();
    let p = v
        .push(&stored(2, canonical_bytes(&bad).unwrap(), T0))
        .unwrap();
    assert_eq!(p.outcome, Outcome::Ignored);
    assert!(is_equivocation(&p.alarms[0], 2));
    assert_eq!(v.paused(), None);
    assert_eq!(
        v.push(&stored(3, canonical_bytes(&good).unwrap(), T0))
            .unwrap()
            .outcome,
        Outcome::Applied
    );
    assert_eq!(v.head().unwrap().0, 2);

    // A delete marker on the key: the entry applies.
    let mut v = LogVerifier::new(w.trust_root());
    v.push(&w.log[0]).unwrap();
    let mut marked = stored(2, canonical_bytes(&good).unwrap(), T0);
    marked.delete_markers = 1;
    assert_eq!(v.push(&marked).unwrap().outcome, Outcome::Applied);

    // A wrong trust root: a no-op, and the reader keeps walking.
    let mut v = LogVerifier::new(Hash32::of(b"other root"));
    assert_eq!(v.push(&w.log[0]).unwrap().outcome, Outcome::Ignored);
    assert_eq!(v.next_key(), entry_key(2));
    assert!(v.paused().is_none());
    w.push_entry(&good, T0);
    w.prepend(b"junk".to_vec());
    let mut v = LogVerifier::new(w.trust_root());
    for se in &w.log {
        assert!(v.push(se).is_ok());
    }
    assert_eq!(v.head().unwrap().0, 2);
}

#[test]
fn spec_formats_24_8_fresh_only_at_end_of_log_and_gates_switch_queries() {
    let id = SwitchScope::Identity {
        identity: Hash32::of(b"passkey"),
    };
    let mut w = World::new();
    w.push(
        EntryBody::OnSwitch { scope: id.clone() },
        &["engineer-1", "engineer-2"],
        T0 + 10,
    );
    w.push(off(SwitchScope::All), &["engineer-1"], T0 + 20);
    let mut v = LogVerifier::new(w.trust_root());
    for se in &w.log {
        assert_eq!(v.push(se).unwrap().outcome, Outcome::Applied);
        // Entries applied, but a newer one may be unread: not fresh.
        assert!(!v.is_fresh());
        assert_eq!(v.switched_off(), None);
        assert!(!v.on_switch_after(&id, 1));
        assert!(!v.report().unwrap().fresh);
    }
    assert_eq!(v.push(&w.end()).unwrap().outcome, Outcome::EndOfLog);
    assert!(v.is_fresh() && v.report().unwrap().fresh);
    assert_eq!(v.switched_off(), Some(&[SwitchScope::All][..]));
    assert!(v.on_switch_after(&id, 1));
    // A new object at that key clears freshness until the next end of the log.
    w.push(
        EntryBody::OnSwitch {
            scope: SwitchScope::All,
        },
        &["engineer-1", "engineer-2"],
        T0 + 30,
    );
    assert_eq!(
        v.push(w.log.last().unwrap()).unwrap().outcome,
        Outcome::Applied
    );
    assert!(!v.is_fresh());
    assert_eq!(v.switched_off(), None);
    assert!(!v.on_switch_after(&id, 1));
    v.push(&w.end()).unwrap();
    assert_eq!(v.switched_off(), Some(&[][..]));
    assert!(v.on_switch_after(&SwitchScope::All, 3));
    // An ignored object also clears it.
    w.push_bytes(b"junk".to_vec(), T0);
    assert_eq!(
        v.push(w.log.last().unwrap()).unwrap().outcome,
        Outcome::Ignored
    );
    assert!(!v.is_fresh());
    v.push(&w.end()).unwrap();
    assert!(v.is_fresh());
}

#[test]
fn spec_formats_24_1_verify_log_reports_beyond_end_and_stray_keys() {
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    // Key 3 is listed with no versions: the end. Keys 4 and 9 are beyond it.
    w.log[2].versions = 0;
    w.log.push(stored(9, b"far".to_vec(), T0));
    let mut stray = w.log[1].clone();
    stray.key = "entries/000000000002.json.bak".into();
    w.log.push(stray);
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 2);
    assert_eq!(rep.keys_read, 2);
    assert_eq!(rep.beyond_end, vec![entry_key(4), entry_key(9)]);
    assert_eq!(
        rep.stray_keys,
        vec!["entries/000000000002.json.bak".to_string()]
    );
    assert!(!rep.fresh); // entries parked beyond the end: not a settled view
                         // The incremental reader never sees either list.
    let mut v = LogVerifier::new(w.trust_root());
    v.push(&w.log[0]).unwrap();
    v.push(&w.log[1]).unwrap();
    v.push(&w.log[2]).unwrap();
    let r = v.report().unwrap();
    assert!(r.beyond_end.is_empty() && r.stray_keys.is_empty());
}

#[test]
fn spec_formats_24_1_key_numbers_are_exact_and_start_at_1() {
    assert_eq!(entry_key(1), "entries/000000000001.json");
    assert_eq!(key_number("entries/000000000001.json"), Some(1));
    assert_eq!(
        key_number(&entry_key(999_999_999_999)),
        Some(999_999_999_999)
    );
    for bad in [
        "entries/000000000000.json",
        "entries/1.json",
        "entries/0000000000001.json",
        "entries/00000000000a.json",
        "entries/000000000001.JSON",
        "entries/+00000000001.json",
        "other/000000000001.json",
        "entries/000000000001.json.bak",
    ] {
        assert_eq!(key_number(bad), None, "{bad}");
    }
}

// ---------- §13.10: key shapes and who signs a key set ----------

#[test]
fn spec_formats_13_10_member_key_shape_edge_cases_are_refused() {
    let mut w = World::new();
    let base = w.members();
    let ed_b64 = base[2].public_key.0.clone(); // engineer-3, Ed25519
    let ml = base[0].public_key.decode().unwrap();
    let ed = base[2].public_key.decode().unwrap();
    type Mutation = Box<dyn Fn(&mut Vec<KeySetMember>)>;
    let mutate: Vec<(&str, Mutation)> = vec![
        (
            "ml-dsa key labelled ed25519",
            Box::new(|m| m[0].alg = SigAlg::Ed25519),
        ),
        (
            "ed25519 key labelled ml-dsa",
            Box::new(|m| m[2].alg = SigAlg::MlDsa65),
        ),
        (
            "empty key",
            Box::new(|m| m[0].public_key = B64u::encode(&[])),
        ),
        (
            "ml-dsa key one byte short",
            Box::new(move |m| m[0].public_key = B64u::encode(&ml[..ml.len() - 1])),
        ),
        (
            "ed25519 key one byte long",
            Box::new(move |m| m[2].public_key = B64u::encode(&[&ed[..], &[0]].concat())),
        ),
        (
            "padded base64",
            Box::new(move |m| m[2].public_key = B64u(format!("{ed_b64}="))),
        ),
        (
            "standard-alphabet / non-base64 chars",
            Box::new(|m| m[2].public_key = B64u("+/+/".repeat(11))),
        ),
        ("empty id", Box::new(|m| m[1].id = String::new())),
        ("repeated id", Box::new(|m| m[1].id = "engineer-1".into())),
    ];
    let n = mutate.len();
    for (_, f) in &mutate {
        let mut members = base.clone();
        f(&mut members);
        w.push(
            EntryBody::KeySet {
                set_version: 2,
                members,
            },
            &["manager-1", "manager-2"],
            T0,
        );
    }
    let rep = w.verify().unwrap();
    assert_eq!(rep.alarms.len(), n);
    for (a, (name, _)) in rep.alarms.iter().zip(&mutate) {
        assert!(
            matches!(reason(a), Invalid::BadKeySet { .. }),
            "{name}: {a:?}"
        );
    }
    // None of them consumed set_version 2.
    assert_eq!(rep.key_set_version, 1);
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members: base,
        },
        &["manager-1", "manager-2"],
        T0,
    );
    assert_eq!(w.verify().unwrap().key_set_version, 2);
}

#[test]
fn spec_formats_13_10_key_set_is_signed_by_the_set_in_force_not_the_new_one() {
    let mut w = World::new();
    w.s.push(Signer::ml("manager-4", Role::Manager));
    let members = w.members(); // includes manager-4
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["manager-1", "manager-4"],
        T0,
    );
    assert_eq!(
        w.ignored_last(),
        Invalid::UnknownSigner {
            signer: "manager-4".into()
        }
    );
}

#[test]
fn spec_formats_13_10_rotated_out_key_no_longer_counts() {
    let mut w = World::new();
    let mut members = w.members();
    let new_e1 = Signer::ml("engineer-1", Role::Engineer);
    members[0] = new_e1.member();
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["engineer-1", "engineer-2"],
        T0,
    );
    let old_e1 = std::mem::replace(&mut w.s[0], new_e1);
    let mut e = w.make(release_body(None), &[]);
    let msg = e.signing_bytes().unwrap();
    e.signatures = vec![old_e1.sign(&msg), w.by("engineer-2").sign(&msg)];
    w.push_entry(&e, T0);
    assert_eq!(
        w.ignored_last(),
        Invalid::BadSignature {
            signer: "engineer-1".into()
        }
    );
}

#[test]
fn spec_formats_13_10_manager_key_reused_as_engineer_id_counts_once_as_engineer() {
    // Engineers may add an engineer id holding a manager's key (allowed: one key, one id per
    // role). It must not let one person supply two engineer signatures.
    let mut w = World::new();
    let mut members = w.members();
    members.push(w.by("manager-1").member_as("engineer-m1", Role::Engineer));
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["engineer-1", "engineer-2"],
        T0,
    );
    let mut e = w.make(release_body(None), &[]);
    let msg = e.signing_bytes().unwrap();
    e.signatures = vec![
        w.by("manager-1").sign_as("engineer-m1", &msg),
        w.by("manager-1").sign(&msg),
    ];
    w.push_entry(&e, T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.key_set_version, 2);
    assert!(is_threshold(reason(&rep.alarms[0])), "{:?}", rep.alarms);
}

// ---------- Ed25519 (interim classic keys) and signature encoding ----------

/// Adds the Ed25519 group order L to the little-endian scalar S (a malleated, non-canonical S).
fn add_ed25519_order(s: &mut [u8]) {
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut carry = 0u16;
    for (b, l) in s.iter_mut().zip(L) {
        let v = *b as u16 + l as u16 + carry;
        *b = v as u8;
        carry = v >> 8;
    }
    assert_eq!(carry, 0);
}

#[test]
fn spec_formats_7_bad_signature_encodings_are_refused() {
    let mut w = World::new();
    type Tweak = Box<dyn Fn(&mut Vec<u8>)>;
    // (signer index in the pair, tweak). Index 1 = engineer-3 (Ed25519), 0 = engineer-1 (ML-DSA).
    let tweaks: Vec<(&str, usize, Tweak)> = vec![
        ("ed25519 bit flip", 1, Box::new(|s| s[10] ^= 1)),
        ("ed25519 truncated", 1, Box::new(|s| s.truncate(63))),
        ("ed25519 trailing byte", 1, Box::new(|s| s.push(0))),
        (
            "ed25519 S + L (malleated)",
            1,
            Box::new(|s| add_ed25519_order(&mut s[32..])),
        ),
        ("ml-dsa trailing byte", 0, Box::new(|s| s.push(0))),
        ("ml-dsa truncated", 0, Box::new(|s| s.truncate(s.len() - 1))),
        ("empty", 0, Box::new(|s| s.clear())),
    ];
    for (_, idx, t) in &tweaks {
        let mut e = w.make(release_body(None), &["engineer-1", "engineer-3"]);
        let mut raw = e.signatures[*idx].sig.decode().unwrap();
        t(&mut raw);
        e.signatures[*idx].sig = B64u::encode(&raw);
        w.push_entry(&e, T0);
    }
    // Undecodable base64 in the signature.
    let mut e = w.make(release_body(None), &["engineer-1", "engineer-3"]);
    e.signatures[1].sig = B64u("!!!".into());
    w.push_entry(&e, T0);
    // An Ed25519 signature labelled ml-dsa65.
    let mut e = w.make(release_body(None), &["engineer-1", "engineer-3"]);
    e.signatures[1].alg = SigAlg::MlDsa65;
    w.push_entry(&e, T0);

    let rep = w.verify().unwrap();
    assert_eq!(rep.alarms.len(), tweaks.len() + 2);
    let names: Vec<&str> = tweaks
        .iter()
        .map(|t| t.0)
        .chain(["undecodable", "alg label"])
        .collect();
    for (a, name) in rep.alarms.iter().zip(names) {
        assert!(
            matches!(reason(a), Invalid::BadSignature { .. }),
            "{name}: {a:?}"
        );
    }
    // The unmodified pair still verifies.
    w.push(release_body(None), &["engineer-1", "engineer-3"], T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.alarms.len(), tweaks.len() + 2);
    assert_eq!(rep.head_seq, 2);
}

#[test]
fn spec_formats_7_all_ed25519_key_set_works_end_to_end() {
    let s = [
        Signer::ed("engineer-1", Role::Engineer),
        Signer::ed("engineer-2", Role::Engineer),
        Signer::ed("manager-1", Role::Manager),
        Signer::ed("manager-2", Role::Manager),
    ];
    let members: Vec<_> = s.iter().map(Signer::member).collect();
    let mut g = entry(
        1,
        None,
        EntryBody::KeySet {
            set_version: 1,
            members,
        },
    );
    let m = g.signing_bytes().unwrap();
    g.signatures = vec![s[2].sign(&m), s[3].sign(&m)];
    let gb = canonical_bytes(&g).unwrap();
    let root = Hash32::of(&gb);
    let mut r = entry(2, Some(root.clone()), release_body(None));
    let m = r.signing_bytes().unwrap();
    r.signatures = vec![s[0].sign(&m), s[1].sign(&m)];
    let rep = verify_log(
        &[
            stored(1, gb, T0),
            stored(2, canonical_bytes(&r).unwrap(), T0),
        ],
        &root,
    )
    .unwrap();
    assert_eq!(rep.head_seq, 2);
    assert!(rep.alarms.is_empty(), "{:?}", rep.alarms);
}

#[test]
fn spec_formats_7_signature_is_over_signing_bytes_not_stored_bytes() {
    // A signature over the full canonical bytes (signatures included) is not a signature over
    // this entry's signing bytes.
    let mut w = World::new();
    let mut e = w.make(release_body(None), &["engineer-1"]);
    let full = canonical_bytes(&e).unwrap();
    e.signatures.push(w.by("engineer-2").sign(&full));
    w.push_entry(&e, T0);
    assert_eq!(
        w.ignored_last(),
        Invalid::BadSignature {
            signer: "engineer-2".into()
        }
    );
}

// ---------- §18.2 key-set composition, §18.3 scopes, §18.5 size, bounded alarms ----------

fn reset_with(w: &mut World, members: Vec<KeySetMember>) -> Invalid {
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["manager-1", "manager-2"],
        T0,
    );
    w.ignored_last()
}

#[test]
fn spec_formats_18_2_small_order_or_non_canonical_ed25519_keys_are_refused() {
    let identity = {
        let mut k = [0u8; 32];
        k[0] = 1;
        k
    };
    let order2 = {
        let mut k = [0xffu8; 32];
        k[0] = 0xec;
        k[31] = 0x7f;
        k
    };
    // y = p (non-canonical encoding of y = 0... reduced), and y = p+1 (non-canonical identity).
    let non_canonical = {
        let mut k = [0xffu8; 32];
        k[0] = 0xee;
        k[31] = 0x7f;
        k
    };
    for bad in [identity, order2, non_canonical] {
        let mut w = World::new();
        let mut members = w.members();
        members[2].public_key = B64u::encode(&bad); // engineer-3 is Ed25519
        assert!(
            matches!(reset_with(&mut w, members), Invalid::BadKeySet { .. }),
            "{bad:02x?}"
        );
    }
}

#[test]
fn spec_formats_18_2_key_set_needs_two_engineers_and_two_managers() {
    let mut w = World::new();
    let members: Vec<_> = w
        .members()
        .into_iter()
        .filter(|m| m.id != "manager-2" && m.id != "manager-3")
        .collect();
    assert!(matches!(
        reset_with(&mut w, members),
        Invalid::BadKeySet { .. }
    ));
    let mut w = World::new();
    let members: Vec<_> = w
        .members()
        .into_iter()
        .filter(|m| m.role != Role::Engineer || m.id == "engineer-1")
        .collect();
    assert!(matches!(
        reset_with(&mut w, members),
        Invalid::BadKeySet { .. }
    ));
}

#[test]
fn spec_formats_18_2_keys_never_reused_for_staging_or_watcher() {
    for (from, to) in [
        ("engineer-1", "staging-runner"),
        ("manager-1", "watcher-off"),
        ("staging-runner", "watcher-off"),
    ] {
        let mut w = World::new();
        let mut members = w.members();
        let k = members
            .iter()
            .find(|m| m.id == from)
            .unwrap()
            .public_key
            .clone();
        members.iter_mut().find(|m| m.id == to).unwrap().public_key = k;
        assert!(
            matches!(reset_with(&mut w, members), Invalid::BadKeySet { .. }),
            "{from} -> {to}"
        );
    }
}

#[test]
fn spec_formats_18_2_engineer_and_manager_may_share_one_key() {
    let mut w = World::new();
    let mut members = w.members();
    let k = members[0].public_key.clone(); // engineer-1 (ML-DSA)
    members[3].public_key = k; // manager-1
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["manager-1", "manager-2"],
        T0,
    );
    assert!(w.verify().unwrap().alarms.is_empty());
}

#[test]
fn spec_formats_18_3_malformed_switch_scopes_are_noop() {
    for scope in [
        SwitchScope::BoxVersion {
            pcr0: PCR_A.to_uppercase(),
        },
        SwitchScope::BoxVersion { pcr0: "a1".into() },
        SwitchScope::Tenant {
            tenant: Hash32("AB".repeat(32)),
        },
        SwitchScope::Account {
            key_ref: Hash32("ab".into()),
        },
    ] {
        let mut w = World::new();
        w.push(off(scope.clone()), &["engineer-1"], T0);
        assert_eq!(w.ignored_last(), Invalid::BadScope, "{scope:?}");
        let mut w = World::new();
        w.push(
            EntryBody::OnSwitch { scope },
            &["engineer-1", "engineer-2"],
            T0,
        );
        assert_eq!(w.ignored_last(), Invalid::BadScope);
    }
}

#[test]
fn spec_formats_18_5_oversized_object_is_unparseable_noop() {
    let mut w = World::new();
    w.push_bytes(vec![b' '; MAX_OBJECT_BYTES + 1], T0);
    assert_eq!(w.ignored_last(), Invalid::TooLarge);
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 2);
    assert_eq!(rep.keys_read, 3);
}

#[test]
fn spec_release_flow_alarm_list_is_bounded_but_counted() {
    let mut w = World::new();
    let n = MAX_ALARMS_KEPT + 10;
    for i in 0..n {
        w.push_bytes(format!("junk {i}").into_bytes(), T0);
    }
    let rep = w.verify().unwrap();
    assert_eq!(rep.alarms_total, n as u64);
    assert_eq!(rep.alarms.len(), MAX_ALARMS_KEPT);
    assert_eq!(rep.alarms.last().unwrap().key, n as u64 + 1);
    assert_eq!(rep.alarms[0].key, (n - MAX_ALARMS_KEPT) as u64 + 2);
}

#[test]
fn spec_formats_24_alarm_cap_still_counts_evicted_equivocations() {
    let mut w = World::new();
    let mut e = w.make(off(SwitchScope::All), &[]);
    e.prev_hash = Some(Hash32::of(b"x"));
    // Two distinct keys: a high-severity equivocation (§69.6).
    w.resign(&mut e, &["engineer-1", "manager-1"]);
    w.push_entry(&e, T0); // key 2: equivocation
    for i in 0..MAX_ALARMS_KEPT {
        w.push_bytes(format!("junk {i}").into_bytes(), T0);
    }
    let rep = w.verify().unwrap();
    assert_eq!(rep.alarms.len(), MAX_ALARMS_KEPT);
    assert_eq!(rep.alarms_total, MAX_ALARMS_KEPT as u64 + 1);
    assert_eq!(rep.equivocations_total, 1);
    // The equivocation itself was evicted from the kept list; the total still reports it.
    assert!(!rep.alarms.iter().any(Alarm::high_severity));
    // ... and the first one stays pinned in the report (§69.6).
    assert!(rep
        .first_equivocation
        .as_ref()
        .is_some_and(|a| a.key == 2 && a.high_severity()));
    assert_eq!(rep.alarms[0].key, 3);
    assert!(rep.switched_off.is_empty());
}

// ---------- §19.2: clearing a stop needs an on_switch stored after the stop ----------

#[test]
fn spec_formats_27_2_on_switch_after_uses_log_seq_and_exact_scope() {
    let id = SwitchScope::Identity {
        identity: Hash32::of(b"passkey"),
    };
    let other = SwitchScope::Identity {
        identity: Hash32::of(b"other"),
    };
    let mut w = World::new();
    w.push(
        EntryBody::OnSwitch { scope: id.clone() },
        &["engineer-1", "engineer-2"],
        T0 + 10,
    );
    // An ignored on_switch (one engineer) never clears anything.
    w.push(
        EntryBody::OnSwitch {
            scope: other.clone(),
        },
        &["engineer-1"],
        T0 + 20,
    );
    let mut v = w.replay();
    v.push(&w.end()).unwrap();
    assert!(v.on_switch_after(&id, 1));
    assert!(!v.on_switch_after(&id, 2)); // strictly later in the log
    assert!(!v.on_switch_after(&other, 0));
    assert!(!v.on_switch_after(&SwitchScope::All, 0));
}

#[test]
fn spec_formats_19_identity_scope_must_be_a_valid_hash() {
    let mut w = World::new();
    w.push(
        off(SwitchScope::Identity {
            identity: Hash32("x".into()),
        }),
        &["engineer-1"],
        T0,
    );
    assert_eq!(w.ignored_last(), Invalid::BadScope);
}

// ---------- delta review: key 0, alarm text bound, freshness after pauses ----------

#[test]
fn spec_release_flow_key_zero_is_stray_not_a_panic() {
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    let mut zero = w.log[1].clone();
    zero.key = "entries/000000000000.json".into();
    w.log.push(zero.clone());
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 2);
    assert_eq!(
        rep.stray_keys,
        vec!["entries/000000000000.json".to_string()]
    );
    // Pushed directly before entry 1: a pause, no panic, entry 1 still accepted.
    let mut v = LogVerifier::new(w.trust_root());
    assert!(matches!(v.push(&zero), Err(Pause::WrongKey { .. })));
    assert!(v.push(&w.log[0]).is_ok());
}

#[test]
fn spec_release_flow_alarm_text_is_bounded_and_clean() {
    let mut w = World::new();
    let hostile = format!(
        r#"{{"body":{{"kind":"{}\u001b[2J"}},"v":1}}"#,
        "x".repeat(100_000)
    );
    w.push_bytes(hostile.into_bytes(), T0);
    let Invalid::Unparseable { msg } = w.ignored_last() else {
        panic!()
    };
    assert!(msg.chars().count() <= MAX_ALARM_TEXT);
    assert!(!msg.chars().any(char::is_control));
}

#[test]
fn spec_formats_19_2_not_fresh_after_pause_hides_on_switches_and_off_state() {
    let id = SwitchScope::Identity {
        identity: Hash32::of(b"passkey"),
    };
    let mut w = World::new();
    w.push(
        EntryBody::OnSwitch { scope: id.clone() },
        &["engineer-1", "engineer-2"],
        T0 + 10,
    );
    let mut v = w.replay();
    v.push(&w.end()).unwrap();
    assert!(v.on_switch_after(&id, 1));
    // A newer off switch lands at key 3 and the host withholds it: unfetchable.
    w.push(
        EntryBody::OffSwitch {
            scope: id.clone(),
            reason_code: "x".into(),
        },
        &["engineer-1"],
        T0 + 20,
    );
    let mut withheld = w.log[2].clone();
    withheld.bytes = Err("timeout".into());
    assert!(matches!(v.push(&withheld), Err(Pause::Unfetchable { .. })));
    assert!(!v.is_fresh());
    assert!(!v.on_switch_after(&id, 1));
    assert_eq!(v.switched_off(), None);
    // Once fetched and the end is reached, fresh again and the off switch is in force.
    v.push(&w.log[2]).unwrap();
    assert!(!v.is_fresh());
    v.push(&w.end()).unwrap();
    assert!(v.is_fresh());
    assert_eq!(v.switched_off().unwrap(), std::slice::from_ref(&id));
}

#[test]
fn spec_formats_19_2_report_marks_stale_state_after_pause() {
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    let mut v = LogVerifier::new(w.trust_root());
    v.push(&w.log[0]).unwrap();
    v.push(&end_of_log(2)).unwrap(); // listed before entry 2 was written
    assert!(v.report().unwrap().fresh);
    let mut bad = w.log[1].clone();
    bad.bytes = Err("timeout".into());
    let _ = v.push(&bad);
    assert!(!v.report().unwrap().fresh);
    assert!(w.verify().unwrap().fresh);
}

#[test]
fn spec_formats_24_4_polled_marker_only_end_key_alarms_once() {
    let w = World::new();
    let mut v = LogVerifier::new(w.trust_root());
    v.push(&w.log[0]).unwrap();
    let marker = StoredEntry {
        full_object_checksum: true,
        key: entry_key(2),
        stored_at: T0,
        versions: 0,
        delete_markers: 1,
        bytes: Err("none".into()),
    };
    for _ in 0..5 {
        assert_eq!(v.push(&marker).unwrap().outcome, Outcome::EndOfLog);
    }
    assert_eq!(v.report().unwrap().alarms_total, 1);
    // A second marker on the same key is new information: one more alarm.
    let two = StoredEntry {
        full_object_checksum: true,
        delete_markers: 2,
        ..marker
    };
    v.push(&two).unwrap();
    assert_eq!(v.report().unwrap().alarms_total, 2);
}

#[test]
fn spec_formats_27_2_stop_clearing_ignores_clocks() {
    // The on_switch's S3 time is far in the past; only its seq relative to the stop's log_seq counts.
    let id = SwitchScope::Identity {
        identity: Hash32::of(b"passkey"),
    };
    let mut w = World::new();
    w.push(
        EntryBody::OffSwitch {
            scope: SwitchScope::All,
            reason_code: "x".into(),
        },
        &["engineer-1"],
        T0,
    ); // seq 2
    w.push(
        EntryBody::OnSwitch { scope: id.clone() },
        &["engineer-1", "engineer-2"],
        0,
    ); // seq 3, stored "at 0"
    let mut v = w.replay();
    v.push(&w.end()).unwrap();
    assert!(v.on_switch_after(&id, 2)); // stop recorded at log seq 2
    assert!(!v.on_switch_after(&id, 3)); // stop recorded at log seq 3 or later: not cleared
}

// ---------- §24: equivocation, hostile ids, parked release ----------

#[test]
fn spec_formats_24_2_reordered_signatures_replay_is_not_equivocation() {
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    let mut e = parse_entry(w.log[1].bytes.as_ref().unwrap()).unwrap();
    e.signatures.reverse(); // different stored bytes, same signed content
    w.push_bytes(canonical_bytes(&e).unwrap(), T0);
    assert!(matches!(w.ignored_last(), Invalid::SeqNotNext { .. }));
    assert_eq!(w.verify().unwrap().equivocations_total, 0);
}

#[test]
fn spec_formats_24_2_hostile_signer_id_is_bounded_and_clean_in_alarms() {
    let mut w = World::new();
    let mut e = w.make(release_body(None), &["engineer-1", "engineer-2"]);
    e.signatures[0].signer = format!("{}\u{1b}]0;pwned\u{7}", "x".repeat(500_000));
    w.push_entry(&e, T0);
    let Invalid::UnknownSigner { signer } = w.ignored_last() else {
        panic!()
    };
    assert!(signer.chars().count() <= pb_releaselog::MAX_ALARM_TEXT);
    assert!(!signer.chars().any(char::is_control));
}

#[test]
fn spec_release_flow_release_parked_beyond_the_end_counts_from_when_it_became_visible() {
    // Engineers write a release at key 3 while key 2 is empty (invisible), wait 14 days, then fill
    // key 2 with junk. The release's 14 days start when key 2 was written, not at its own time.
    let mut w = World::new();
    let gap = stored(2, b"placeholder".to_vec(), T0);
    w.log.push(gap);
    let r = w.push(
        release_body(Some(pcrs(PCR_A))),
        &["engineer-1", "engineer-2"],
        T0,
    ); // key 3, seq 2
    let mut v = LogVerifier::new(w.trust_root());
    v.push(&w.log[0]).unwrap();
    let empty = StoredEntry {
        full_object_checksum: true,
        key: entry_key(2),
        stored_at: 0,
        versions: 0,
        delete_markers: 0,
        bytes: Err("none".into()),
    };
    assert_eq!(v.push(&empty).unwrap().outcome, Outcome::EndOfLog); // the box sees the end
                                                                    // 14 days later the gap is filled with junk; the release becomes visible now.
    w.log[1].stored_at = T0 + FOURTEEN_DAYS_MS;
    w.push(
        EntryBody::StagingPassed {
            release_seq: r,
            report_sha256: Hash32::of(b"r"),
        },
        &["staging-runner"],
        T0 + FOURTEEN_DAYS_MS,
    );
    w.push(
        activation(r, false, None),
        &["manager-1", "manager-2"],
        T0 + FOURTEEN_DAYS_MS + 1,
    );
    assert!(matches!(w.ignored_last(), Invalid::TooEarly { .. }));
    assert!(w.verify().unwrap().activations.is_empty());
}

#[test]
fn spec_formats_24_4_marker_alarm_survives_a_pause_on_the_same_key() {
    let w = World::new();
    let mut v = LogVerifier::new(w.trust_root());
    v.push(&w.log[0]).unwrap();
    let mut obj = stored(2, b"junk".to_vec(), T0);
    obj.delete_markers = 1;
    let mut paused = obj.clone();
    paused.bytes = Err("timeout".into());
    assert!(v.push(&paused).is_err());
    let p = v.push(&obj).unwrap();
    assert!(p
        .alarms
        .iter()
        .any(|a| matches!(a.kind, pb_releaselog::AlarmKind::DeleteMarkers { .. })));
}

// ---------- §34 (contracts-v0.17) and §31 (v0.15) ----------

#[test]
fn spec_formats_34_1_missing_checksum_is_deterministic_noop_and_reupload_applies() {
    let mut w = World::new();
    let e = w.make(release_body(None), &["engineer-1", "engineer-2"]);
    w.push_entry(&e, T0);
    w.log[1].full_object_checksum = false; // e.g. uploaded as multipart with a composite checksum
    assert_eq!(w.ignored_last(), Invalid::MissingChecksum);
    // The same signed bytes go up again at the next key and apply (seq was not consumed).
    w.push_entry(&e, T0);
    let rep = w.verify().unwrap();
    assert_eq!((rep.head_seq, rep.keys_read), (2, 3));
}

#[test]
fn spec_formats_34_2_equivocation_judged_under_the_key_set_at_that_seq() {
    // Seq 2 is a release signed by engineers 1+2. Then engineer-1 is rotated out (seq 3).
    // A conflicting seq-2 entry signed by the old engineer-1 + engineer-2 is still equivocation.
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0);
    let mut members = w.members();
    let new_e1 = Signer::ml("engineer-1", Role::Engineer);
    members[0] = new_e1.member();
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["manager-1", "manager-2"],
        T0,
    );
    let old_e1 = std::mem::replace(&mut w.s[0], new_e1);
    // Forge a different seq-2 release with the OLD engineer-1 key.
    let mut fork = parse_entry(w.log[1].bytes.as_ref().unwrap()).unwrap();
    if let EntryBody::Release { version, .. } = &mut fork.body {
        *version = "9.9.9".into();
    }
    let msg = fork.signing_bytes().unwrap();
    fork.signatures = vec![old_e1.sign(&msg), w.by("engineer-2").sign(&msg)];
    w.push_entry(&fork, T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.equivocations_total, 1, "{:?}", rep.alarms);
    assert_eq!(rep.head_seq, 3);
}

fn box_off(w: &mut World, pcr0: &str, at: i64) {
    w.push(
        EntryBody::OffSwitch {
            scope: SwitchScope::BoxVersion { pcr0: pcr0.into() },
            reason_code: "x".into(),
        },
        &["engineer-1"],
        at,
    );
}
fn box_on(w: &mut World, pcr0: &str, at: i64) {
    w.push(
        EntryBody::OnSwitch {
            scope: SwitchScope::BoxVersion { pcr0: pcr0.into() },
        },
        &["engineer-1", "engineer-2"],
        at,
    );
}

#[test]
fn spec_formats_69_8_box_files_count_only_inside_activated_and_on_periods() {
    let mut w = World::new();
    let r = w.release_staged(T0 + DAY);
    let a = T0 + DAY + FOURTEEN_DAYS_MS;
    w.push(activation(r, false, None), &["manager-1", "manager-3"], a);
    box_off(&mut w, PCR_A, a + 100); // reversed below
    box_on(&mut w, PCR_A, a + 200);
    box_off(&mut w, PCR_A, a + 300); // the effective one
    box_off(&mut w, PCR_A, a + 400); // a later duplicate does not move it
    let rep = w.verify().unwrap();
    assert_eq!(rep.box_versions_off.get(PCR_A), Some(&(a + 300)));
    assert!(!rep.box_file_counts(PCR_A, a - 1)); // before the activation
    assert!(rep.box_file_counts(PCR_A, a));
    assert!(rep.box_file_counts(PCR_A, a + 99));
    assert!(!rep.box_file_counts(PCR_A, a + 150)); // in the off period, though later reversed
    assert!(rep.box_file_counts(PCR_A, a + 200));
    assert!(rep.box_file_counts(PCR_A, a + 299));
    assert!(!rep.box_file_counts(PCR_A, a + 300));
    assert!(!rep.box_file_counts(PCR_A, a + 10_000));
    assert!(!rep.box_file_counts(&"b".repeat(96), a + 10_000)); // never activated: never counts
                                                                // Switching it back on counts files stored from then on, never those of the off period.
    box_on(&mut w, PCR_A, a + 500);
    let rep = w.verify().unwrap();
    assert!(rep.box_versions_off.is_empty());
    assert!(rep.box_file_counts(PCR_A, a + 10_000));
    assert!(!rep.box_file_counts(PCR_A, a + 450));
}

#[test]
fn spec_formats_34_3_ignored_off_switch_does_not_count() {
    let mut w = World::new();
    w.push(
        EntryBody::OffSwitch {
            scope: SwitchScope::BoxVersion { pcr0: PCR_A.into() },
            reason_code: "x".into(),
        },
        &["staging-runner"],
        T0,
    );
    assert!(is_threshold(w.ignored_last()));
    assert!(w.verify().unwrap().box_versions_off.is_empty());
}

#[test]
fn spec_formats_31_pcr0_allow_list_from_activations_minus_off_versions() {
    let mut w = World::new();
    let r = w.release_staged(T0);
    w.push(
        activation(r, false, None),
        &["manager-1", "manager-2"],
        T0 + FOURTEEN_DAYS_MS + DAY,
    );
    let rep = w.verify().unwrap();
    let list = rep.pcr0_allow_list();
    assert_eq!(list.log_seq, rep.head_seq);
    assert_eq!(list.log_head_hash, rep.head_hash);
    assert_eq!(list.log_id, rep.log_id);
    assert_eq!(list.entries.len(), 1);
    assert_eq!(list.entries[0].pcr0, PCR_A);
    assert_eq!(list.entries[0].activation_seq, 4);
    // A BoxVersion off removes it; an on brings it back.
    box_off(&mut w, PCR_A, T0 + FOURTEEN_DAYS_MS + 2 * DAY);
    assert!(w.verify().unwrap().pcr0_allow_list().entries.is_empty());
    box_on(&mut w, PCR_A, T0 + FOURTEEN_DAYS_MS + 3 * DAY);
    assert_eq!(w.verify().unwrap().pcr0_allow_list().entries.len(), 1);
    // An unrelated global off does not remove a box version.
    w.push(
        EntryBody::OffSwitch {
            scope: SwitchScope::All,
            reason_code: "x".into(),
        },
        &["manager-1"],
        T0 + FOURTEEN_DAYS_MS + 4 * DAY,
    );
    assert_eq!(w.verify().unwrap().pcr0_allow_list().entries.len(), 1);
}

#[test]
fn spec_formats_31_pcr0_allow_list_is_sorted_canonical_json() {
    let mut w = World::new();
    let r = w.release_staged(T0);
    w.push(
        activation(r, false, None),
        &["manager-1", "manager-2"],
        T0 + FOURTEEN_DAYS_MS + DAY,
    );
    let list = w.verify().unwrap().pcr0_allow_list();
    let b = canonical_bytes(&list).unwrap();
    let back: pb_formats::releaselog::Pcr0AllowList = serde_json::from_slice(&b).unwrap();
    assert_eq!(back, list);
}

#[test]
fn spec_formats_34_2_forked_entry_one_signed_by_rotated_genesis_keys_is_equivocation() {
    // Genesis managers 1+2 are replaced at seq 2; a different seq-1 key_set signed by the OLD
    // managers must still raise the high-severity alarm (judged under the genesis key set).
    let mut w = World::new();
    let mut members = w.members();
    let new_m1 = Signer::ml("manager-1", Role::Manager);
    let new_m2 = Signer::ml("manager-2", Role::Manager);
    members[3] = new_m1.member();
    members[4] = new_m2.member();
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["manager-1", "manager-2"],
        T0,
    );
    let old_m1 = std::mem::replace(&mut w.s[3], new_m1);
    let old_m2 = std::mem::replace(&mut w.s[4], new_m2);
    let mut fork = parse_entry(w.log[0].bytes.as_ref().unwrap()).unwrap();
    if let EntryBody::KeySet { members, .. } = &mut fork.body {
        members.pop(); // different content: drop the watcher key
    }
    let msg = fork.signing_bytes().unwrap();
    fork.signatures = vec![old_m1.sign(&msg), old_m2.sign(&msg)];
    w.push_entry(&fork, T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.equivocations_total, 1, "{:?}", rep.alarms);
    assert_eq!(rep.head_seq, 2);
}

#[test]
fn spec_formats_36_parked_off_switch_takes_effect_when_visible_not_when_written() {
    // One engineer writes off_switch{BoxVersion A} at T0 but parks it beyond the end (key 3 while
    // key 2 is empty). Key 2 is filled at T1; the off time is T1, so files from [T0, T1) count.
    // (A is activated first, at `a`: §69.8 counts files only while activated and on.)
    let mut w = World::new();
    let r = w.release_staged(T0 + DAY);
    let a = T0 + DAY + FOURTEEN_DAYS_MS;
    w.push(activation(r, false, None), &["manager-1", "manager-3"], a);
    let t1 = a + 10 * DAY;
    let gap = w.log.len();
    w.log
        .push(stored(gap as u64 + 1, b"placeholder".to_vec(), a));
    box_off(&mut w, PCR_A, a); // parked one key beyond the gap, stored at a
    w.log[gap].stored_at = t1; // the gap was filled at T1
    let rep = w.verify().unwrap();
    assert_eq!(rep.box_versions_off.get(PCR_A), Some(&t1));
    assert!(rep.box_file_counts(PCR_A, a + DAY)); // written while every reader saw A as on
    assert!(!rep.box_file_counts(PCR_A, t1));
}

/// Splices `to` for the first `from` in an honest, signed entry's canonical bytes.
fn spliced(w: &World, body: EntryBody, from: &str, to: &str) -> Vec<u8> {
    let e = w.make(body, &["engineer-1", "engineer-2"]);
    let s = String::from_utf8(canonical_bytes(&e).unwrap()).unwrap();
    assert!(s.contains(from), "{from} not in {s}");
    s.replacen(from, to, 1).into_bytes()
}

#[test]
fn spec_formats_62_5_out_of_range_integers_are_unparseable_noops_with_alarm() {
    // contracts-v0.27, FORMATS §1 / §62.5: every log object is parsed with from_slice_checked, so
    // an integer beyond ±(2^53−1) anywhere is refused at parse time (a no-op with an alarm that
    // costs no seq), and values read from the verified log need no later range check.
    for (from, to) in [
        ("\"seq\":2", "\"seq\":9007199254740992"),
        ("\"seq\":2", "\"seq\":18446744073709551615"),
        (
            &format!("\"created_at\":{T0}") as &str,
            "\"created_at\":9007199254740992",
        ),
        (
            &format!("\"created_at\":{T0}"),
            "\"created_at\":-9007199254740992",
        ),
    ] {
        let mut w = World::new();
        let bytes = spliced(&w, release_body(None), from, to);
        w.push_bytes(bytes, T0);
        assert!(
            matches!(w.ignored_last(), Invalid::Unparseable { .. }),
            "{to}"
        );
        // The next honest entry takes seq 2: the refused object cost no seq.
        assert_eq!(
            w.push(release_body(None), &["engineer-1", "engineer-2"], T0),
            2
        );
        let rep = w.verify().unwrap();
        assert_eq!((rep.head_seq, rep.alarms.len()), (2, 1), "{to}");
    }
    // The boundary itself parses (and is then judged on its merits: here a wrong seq).
    let mut w = World::new();
    let bytes = spliced(
        &w,
        release_body(None),
        "\"seq\":2",
        "\"seq\":9007199254740991",
    );
    w.push_bytes(bytes, T0);
    assert!(!matches!(w.ignored_last(), Invalid::Unparseable { .. }));
}

#[test]
fn spec_formats_62_5_floats_and_nested_duplicate_keys_are_unparseable() {
    let w = World::new();
    let float = spliced(&w, release_body(None), "\"seq\":2", "\"seq\":2.0");
    assert!(matches!(
        parse_entry(&float),
        Err(Invalid::Unparseable { .. })
    ));
    // A duplicate key inside the body (serde would otherwise keep the last one silently).
    let dup = spliced(
        &w,
        release_body(None),
        "\"component\":",
        "\"component\":\"x\",\"component\":",
    );
    assert!(matches!(
        parse_entry(&dup),
        Err(Invalid::Unparseable { .. })
    ));
}

#[test]
fn spec_formats_62_5_genesis_with_out_of_range_integer_is_no_genesis() {
    // Even when the pinned trust root is the hash of exactly these bytes, an entry 1 carrying an
    // integer beyond ±(2^53−1) is refused at parse time: nothing is trusted.
    let w = World::new();
    let s = String::from_utf8(w.bytes(0)).unwrap();
    let from = format!("\"created_at\":{T0}");
    assert!(s.contains(&from), "{s}");
    let b = s
        .replacen(&from, "\"created_at\":9007199254740992", 1)
        .into_bytes();
    let r = bad_genesis(verify_log(&[stored(1, b.clone(), T0)], &Hash32::of(&b)));
    assert!(r.contains("not parseable") && r.contains("2^53"), "{r}");
}

#[test]
fn spec_formats_24_alarm_text_drops_display_reordering_characters() {
    // A parser error quotes the object; bidi overrides and zero-width characters from it must not
    // reach an operator's terminal (they can make text display as something else).
    let lid = log_id().0;
    let raw = format!(
        "{{\"body\":{{\"kind\":\"no_such\\u202Ekind\\u200B\\u2028\\uDB40\\uDC41\"}},\"created_at\":1,\"log_id\":\"{lid}\",\"prev_hash\":null,\"seq\":1,\"signatures\":[],\"v\":1}}"
    );
    let Err(Invalid::Unparseable { msg }) = parse_entry(raw.as_bytes()) else {
        panic!("expected Unparseable");
    };
    assert!(msg.contains("no_suchkind"), "{msg}");
    assert!(
        !msg.contains(['\u{202E}', '\u{200B}', '\u{2028}', '\u{E0041}']),
        "{msg:?}"
    );
}

// ---------- contracts-v0.28 §69.6, §69.8 ----------

#[test]
fn spec_formats_69_6_single_signer_forks_are_grouped_per_signer_not_high_severity() {
    let mut w = World::new();
    w.push(release_body(None), &["engineer-1", "engineer-2"], T0); // seq 2
                                                                   // Three one-key off_switch forks by engineer-3 and one by the watcher's off key.
    for i in 0..3 {
        let mut f = w.make(off(SwitchScope::All), &[]);
        f.prev_hash = Some(Hash32::of(format!("elsewhere {i}").as_bytes()));
        w.resign(&mut f, &["engineer-3"]);
        w.push_entry(&f, T0);
    }
    let mut g = w.make(off(SwitchScope::All), &[]);
    g.prev_hash = Some(Hash32::of(b"elsewhere w"));
    w.resign(&mut g, &["watcher-off"]);
    w.push_entry(&g, T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 2);
    assert_eq!(rep.equivocations_total, 0);
    assert!(rep.first_equivocation.is_none());
    // Counted per signer; only the first fork of each signer is kept as an alarm.
    assert_eq!(
        rep.single_signer_forks.get(&key_of(&w, "engineer-3")),
        Some(&3)
    );
    assert_eq!(
        rep.single_signer_forks.get(&key_of(&w, "watcher-off")),
        Some(&1)
    );
    assert_eq!(rep.alarms.len(), 2, "{:?}", rep.alarms);
    assert_eq!(rep.alarms_total, 4);
    // The same fork with a second key is the high-severity equivocation, pinned in the report.
    let mut h = w.make(off(SwitchScope::All), &[]);
    h.prev_hash = Some(Hash32::of(b"elsewhere 2 keys"));
    w.resign(&mut h, &["engineer-3", "manager-1"]);
    w.push_entry(&h, T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.equivocations_total, 1);
    let first = rep.first_equivocation.clone().unwrap();
    assert!(first.high_severity() && first.key == w.log.len() as u64);
    // Later high-severity forks never replace the pinned first one.
    let mut x = w.make(off(SwitchScope::All), &[]);
    x.prev_hash = Some(Hash32::of(b"elsewhere later"));
    w.resign(&mut x, &["engineer-1", "engineer-2"]);
    w.push_entry(&x, T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.equivocations_total, 2);
    assert_eq!(rep.first_equivocation, Some(first));
}

#[test]
fn spec_formats_69_8_box_version_periods_follow_activation_off_and_on() {
    let mut w = World::new();
    let r = w.release_staged(T0 + DAY);
    let t_act = T0 + DAY + FOURTEEN_DAYS_MS;
    w.push(
        activation(r, false, None),
        &["manager-1", "manager-3"],
        t_act,
    );
    let rep = w.verify().unwrap();
    assert_eq!(rep.box_version_periods[PCR_A], vec![(t_act, None)]);
    let scope = SwitchScope::BoxVersion { pcr0: PCR_A.into() };
    let (t_off, t_on) = (t_act + DAY, t_act + 2 * DAY);
    w.push(off(scope.clone()), &["engineer-1"], t_off);
    let rep = w.verify().unwrap();
    assert_eq!(rep.box_version_periods[PCR_A], vec![(t_act, Some(t_off))]);
    // A second off switch while off changes nothing.
    w.push(off(scope.clone()), &["engineer-2"], t_off + 1);
    w.push(
        EntryBody::OnSwitch { scope },
        &["engineer-1", "engineer-2"],
        t_on,
    );
    let rep = w.verify().unwrap();
    assert_eq!(
        rep.box_version_periods[PCR_A],
        vec![(t_act, Some(t_off)), (t_on, None)]
    );
    // A version that was never activated has no periods, even after on_switch.
    let other = "b2".repeat(48);
    w.push(
        EntryBody::OnSwitch {
            scope: SwitchScope::BoxVersion {
                pcr0: other.clone(),
            },
        },
        &["engineer-1", "engineer-2"],
        t_on + 1,
    );
    assert!(!w.verify().unwrap().box_version_periods.contains_key(&other));
}

/// The §69.6 grouping key of a test signer: SHA-256 of its public key, hex.
fn key_of(w: &World, id: &str) -> String {
    Hash32::of(&w.by(id).public()).0
}

#[test]
fn spec_formats_69_6_forks_are_grouped_by_signing_key_not_member_id() {
    // One founder key listed as engineer-a and manager-a: its forks are one group (§69.6 "per
    // signing key"), whichever id signs, and signing under both ids is still one key.
    let a = Signer::ml("a", Role::Engineer);
    let b = Signer::ml("b", Role::Engineer);
    let members = vec![
        a.member_as("engineer-a", Role::Engineer),
        a.member_as("manager-a", Role::Manager),
        b.member_as("engineer-b", Role::Engineer),
        b.member_as("manager-b", Role::Manager),
    ];
    let mut g = entry(
        1,
        None,
        EntryBody::KeySet {
            set_version: 1,
            members,
        },
    );
    let m = g.signing_bytes().unwrap();
    g.signatures = vec![a.sign_as("manager-a", &m), b.sign_as("manager-b", &m)];
    let gb = canonical_bytes(&g).unwrap();
    let root = Hash32::of(&gb);
    let mut log = vec![stored(1, gb, T0)];
    let fork = |n: u8, ids: &[&str]| {
        let mut e = entry(2, Some(Hash32::of(&[n])), off(SwitchScope::All));
        let m = e.signing_bytes().unwrap();
        e.signatures = ids.iter().map(|id| a.sign_as(id, &m)).collect();
        canonical_bytes(&e).unwrap()
    };
    log.push(stored(2, fork(1, &["engineer-a"]), T0));
    log.push(stored(3, fork(2, &["manager-a"]), T0));
    log.push(stored(4, fork(3, &["engineer-a", "manager-a"]), T0));
    let rep = verify_log(&log, &root).unwrap();
    assert_eq!(rep.equivocations_total, 0, "{:?}", rep.alarms);
    let key = Hash32::of(&a.public()).0;
    assert_eq!(
        rep.single_signer_forks.len(),
        1,
        "{:?}",
        rep.single_signer_forks
    );
    assert_eq!(rep.single_signer_forks.get(&key), Some(&3));
    assert_eq!(rep.alarms.len(), 1, "{:?}", rep.alarms);
    assert!(
        matches!(&rep.alarms[0].kind, AlarmKind::SingleSignerFork { key_id, .. } if key_id.0 == key)
    );
}

#[test]
fn spec_formats_69_8_off_before_activation_and_activation_while_off() {
    let scope = SwitchScope::BoxVersion { pcr0: PCR_A.into() };
    // Switched off before it was ever activated: activation opens no period; on_switch does.
    let mut w = World::new();
    let r = w.release_staged(T0 + DAY);
    let t0 = T0 + 3 * DAY;
    w.push(off(scope.clone()), &["engineer-1"], t0);
    let t_act = T0 + DAY + FOURTEEN_DAYS_MS;
    w.push(
        activation(r, false, None),
        &["manager-1", "manager-3"],
        t_act,
    );
    assert!(!w.verify().unwrap().box_version_periods.contains_key(PCR_A));
    let t_on = t_act + DAY;
    w.push(
        EntryBody::OnSwitch { scope },
        &["engineer-1", "engineer-2"],
        t_on,
    );
    assert_eq!(
        w.verify().unwrap().box_version_periods[PCR_A],
        vec![(t_on, None)]
    );
}

#[test]
fn spec_formats_71_20_signed_but_refused_first_vs_replays() {
    // An activation signed by 2 managers but too early: the signers' own act the first time its
    // signing input is seen (§71.20). Later copies of the same signing input, byte-identical,
    // with signatures reordered, or with a surplus signature added, are replays (§71.22). An
    // under-threshold copy stays plain unsigned junk.
    let mut w = World::new();
    let r = w.release_staged(T0 + DAY);
    let early = w.make(activation(r, false, None), &["manager-1", "manager-3"]);
    w.push_entry(&early, T0 + 3 * DAY);
    w.push_entry(&early, T0 + 3 * DAY);
    let mut reordered = early.clone();
    reordered.signatures.reverse();
    w.push_entry(&reordered, T0 + 3 * DAY);
    let mut surplus = early.clone();
    w.resign(&mut surplus, &["manager-1", "manager-3", "manager-2"]);
    w.push_entry(&surplus, T0 + 3 * DAY);
    let mut weak = early.clone();
    w.resign(&mut weak, &["manager-1"]);
    w.push_entry(&weak, T0 + 3 * DAY);
    let rep = w.verify().unwrap();
    assert!(rep.activations.is_empty());
    assert_eq!(rep.signed_refused_first, 1);
    let kinds: Vec<_> = rep.alarms.iter().map(|a| &a.kind).collect();
    let n = kinds.len();
    assert!(
        matches!(
            kinds[n - 5],
            AlarmKind::SignedRefused {
                first: true,
                reason: Invalid::TooEarly { .. },
                ..
            }
        ),
        "{kinds:?}"
    );
    for k in &kinds[n - 4..n - 1] {
        assert!(
            matches!(k, AlarmKind::SignedRefused { first: false, .. }),
            "{kinds:?}"
        );
    }
    assert!(
        matches!(kinds[n - 1], AlarmKind::Ignored { .. }),
        "{kinds:?}"
    );
    // The flag is not high severity, and a refused entry still costs no seq.
    assert!(rep.alarms.iter().all(|a| !a.high_severity()));
    assert_eq!(rep.head_seq, 3);
}

#[test]
fn spec_formats_71_22_replay_after_the_seq_is_taken_is_not_an_equivocation() {
    // A signed activation refused as too early (seq N); the next valid entry then takes seq N; a
    // later copy of the refused bytes is a replay any uploader can make: SignedRefused, first
    // false, never a high-severity equivocation.
    let mut w = World::new();
    let r = w.release_staged(T0 + DAY);
    let early = w.make(activation(r, false, None), &["manager-1", "manager-3"]);
    w.push_entry(&early, T0 + 3 * DAY);
    w.push(off(SwitchScope::All), &["engineer-1"], T0 + 3 * DAY);
    w.push_entry(&early, T0 + 4 * DAY);
    let rep = w.verify().unwrap();
    assert_eq!(rep.equivocations_total, 0, "{:?}", rep.alarms);
    assert!(rep.first_equivocation.is_none());
    assert_eq!(rep.signed_refused_first, 1);
    let last = &rep.alarms.last().unwrap().kind;
    assert!(
        matches!(
            last,
            AlarmKind::SignedRefused {
                first: false,
                reason: Invalid::TooEarly { .. },
                ..
            }
        ),
        "{last:?}"
    );
}

#[test]
fn spec_formats_71_20_verified_watcher_key_misuse_is_flagged_forged_one_is_junk() {
    let mut w = World::new();
    let r = w.release_staged(T0 + DAY);
    let t = T0 + DAY + FOURTEEN_DAYS_MS;
    // Signed enough by 2 managers AND validly by the watcher's off-only key: the signers' act.
    let mut misuse = w.make(activation(r, false, None), &[]);
    w.resign(&mut misuse, &["manager-1", "manager-3", "watcher-off"]);
    w.push_entry(&misuse, t);
    let rep = w.verify().unwrap();
    assert!(rep.activations.is_empty());
    assert_eq!(rep.signed_refused_first, 1);
    assert!(matches!(
        &rep.alarms.last().unwrap().kind,
        AlarmKind::SignedRefused {
            first: true,
            reason: Invalid::WatcherKeyMisuse,
            ..
        }
    ));
    // A "watcher-off" signature that does not verify: anyone can write that, so plain junk.
    let mut forged = w.make(activation(r, false, None), &["manager-1", "manager-3"]);
    let mut sig = w.by("watcher-off").sign(&forged.signing_bytes().unwrap());
    sig.sig = B64u::encode(&[7u8; 3309]);
    forged.signatures.push(sig);
    w.push_entry(&forged, t);
    let rep = w.verify().unwrap();
    assert_eq!(rep.signed_refused_first, 1);
    assert!(matches!(
        &rep.alarms.last().unwrap().kind,
        AlarmKind::Ignored {
            reason: Invalid::BadSignature { .. }
        }
    ));
}

#[test]
fn spec_formats_71_22_qa_edges() {
    // (1) A copy of a refused entry on the used-seq path whose signatures do not verify is junk,
    // exactly as at the head; never a replay of the signers' act.
    let mut w = World::new();
    let r = w.release_staged(T0 + DAY);
    let early = w.make(activation(r, false, None), &["manager-1", "manager-3"]);
    w.push_entry(&early, T0 + 3 * DAY);
    w.push(off(SwitchScope::All), &["engineer-1"], T0 + 3 * DAY);
    let mut junk = early.clone();
    for s in &mut junk.signatures {
        s.sig = B64u::encode(&[1u8; 3309]);
    }
    w.push_entry(&junk, T0 + 4 * DAY);
    let rep = w.verify().unwrap();
    assert!(
        matches!(&rep.alarms.last().unwrap().kind, AlarmKind::Ignored { .. }),
        "{:?}",
        rep.alarms
    );
    assert_eq!(rep.equivocations_total, 0);

    // (2) A VERIFIED watcher-off signature with the others below threshold: junk, but the reason
    // names the misuse (only that key's holder can have made it).
    let mut w = World::new();
    let r = w.release_staged(T0 + DAY);
    let mut weak = w.make(activation(r, false, None), &[]);
    w.resign(&mut weak, &["manager-1", "watcher-off"]);
    w.push_entry(&weak, T0 + DAY + FOURTEEN_DAYS_MS);
    let rep = w.verify().unwrap();
    assert_eq!(rep.signed_refused_first, 0);
    assert!(matches!(
        &rep.alarms.last().unwrap().kind,
        AlarmKind::Ignored {
            reason: Invalid::WatcherKeyMisuse
        }
    ));

    // (3) A refused entry whose FIRST sighting is after its seq was taken (its upload never landed
    // in time) is a real double-sign at that seq: Equivocation (upload-order dependent, pinned).
    let mut w = World::new();
    let r = w.release_staged(T0 + DAY);
    let early = w.make(activation(r, false, None), &["manager-1", "manager-3"]);
    w.push(off(SwitchScope::All), &["engineer-1"], T0 + 3 * DAY);
    w.push_entry(&early, T0 + 4 * DAY);
    let rep = w.verify().unwrap();
    assert_eq!(rep.equivocations_total, 1, "{:?}", rep.alarms);
}

#[test]
fn spec_formats_71_20_bad_key_set_signed_by_managers_is_signed_but_refused() {
    // §71.20 (as amended): a key set signed by enough managers but malformed (here a set_version
    // that does not follow) is the signers' own act the first time, a replay afterwards.
    let mut w = World::new();
    let members = w.members();
    let bad = w.make(
        EntryBody::KeySet {
            set_version: 3,
            members,
        },
        &["manager-1", "manager-2"],
    );
    w.push_entry(&bad, T0);
    w.push_entry(&bad, T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.signed_refused_first, 1);
    let n = rep.alarms.len();
    assert!(matches!(
        &rep.alarms[n - 2].kind,
        AlarmKind::SignedRefused {
            first: true,
            reason: Invalid::BadKeySet { .. },
            ..
        }
    ));
    assert!(matches!(
        &rep.alarms[n - 1].kind,
        AlarmKind::SignedRefused { first: false, .. }
    ));
}

// ---- FORMATS §71.26: the enrolled set ----

/// A fresh P-256 SubjectPublicKeyInfo (DER, 91 bytes).
fn p256_spki() -> Vec<u8> {
    use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    let kp = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    let mut der = hex_bytes("3059301306072a8648ce3d020106082a8648ce3d030107034200");
    der.extend_from_slice(kp.public_key().as_ref());
    assert_eq!(der.len(), 91);
    der
}

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn enroll(id: &str, ip: &str, key: &[u8]) -> EntryBody {
    EntryBody::ServerEnroll {
        server_id: id.into(),
        ip: ip.into(),
        public_key: B64u::encode(key),
    }
}

fn revoke(id: &str) -> EntryBody {
    EntryBody::ServerRevoke {
        server_id: id.into(),
    }
}

const ENG: &[&str] = &["engineer-1", "engineer-2"];

fn enrol_refusals(rep: &LogReport) -> Vec<(u64, String, EnrolRefusal)> {
    rep.alarms
        .iter()
        .filter_map(|a| match &a.kind {
            AlarmKind::EnrolRefused {
                seq,
                server_id,
                reason,
            } => Some((*seq, server_id.clone(), reason.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn enrol_adds_and_revoke_removes() {
    let mut w = World::new();
    let (k1, k2) = (p256_spki(), p256_spki());
    let s1 = w.push(enroll("watcher", "192.0.2.10", &k1), ENG, T0);
    w.push(enroll("sender", "2001:db8::7", &k2), ENG, T0 + 5);
    let rep = w.verify().unwrap();
    assert!(enrol_refusals(&rep).is_empty(), "{:?}", rep.alarms);
    let got = &rep.enrolled_servers["watcher"];
    assert_eq!(
        (got.seq, got.spki_der.clone(), got.ip.to_string()),
        (s1, k1, "192.0.2.10".into())
    );
    assert_eq!(rep.enrolled_servers["sender"].ip.to_string(), "2001:db8::7");

    w.push(revoke("watcher"), &["engineer-3"], T0 + 9);
    let rep = w.verify().unwrap();
    assert_eq!(rep.enrolled_servers.keys().collect::<Vec<_>>(), ["sender"]);
}

#[test]
fn enrol_refusals_keep_the_log_valid_and_change_nothing() {
    let mut w = World::new();
    let k = p256_spki();
    let mut compressed = k.clone();
    compressed[26] = 0x02;
    let mut off_curve = k.clone();
    off_curve[90] ^= 1;
    let cases: Vec<(EntryBody, EnrolRefusal)> = vec![
        (
            enroll("Watcher", "192.0.2.1", &k),
            EnrolRefusal::BadServerId,
        ),
        (enroll("w-", "192.0.2.1", &k), EnrolRefusal::BadServerId),
        (
            enroll(&"a".repeat(64), "192.0.2.1", &k),
            EnrolRefusal::BadServerId,
        ),
        (enroll("w.x", "192.0.2.1", &k), EnrolRefusal::BadServerId),
        (enroll("w", "192.0.2.01", &k), EnrolRefusal::BadIp),
        (enroll("w", "2001:DB8::1", &k), EnrolRefusal::BadIp),
        (enroll("w", "192.0.2.0/24", &k), EnrolRefusal::BadIp),
        (
            enroll("w", "192.0.2.1", &[7u8; 32]),
            EnrolRefusal::BadPublicKey,
        ),
        (
            enroll("w", "192.0.2.1", &compressed),
            EnrolRefusal::BadPublicKey,
        ),
        (
            enroll("w", "192.0.2.1", &off_curve),
            EnrolRefusal::BadPublicKey,
        ),
        (revoke("nobody"), EnrolRefusal::NotEnrolled),
    ];
    let mut want = Vec::new();
    for (body, why) in cases {
        let id = match &body {
            EntryBody::ServerEnroll { server_id, .. } | EntryBody::ServerRevoke { server_id } => {
                server_id.clone()
            }
            _ => unreachable!(),
        };
        let seq = w.push(body, ENG, T0);
        want.push((seq, id, why));
    }
    let rep = w.verify().unwrap();
    assert!(rep.enrolled_servers.is_empty());
    assert_eq!(
        rep.head_seq,
        1 + want.len() as u64,
        "refused enrolments are still valid entries"
    );
    assert_eq!(enrol_refusals(&rep), want);
}

#[test]
fn enrol_refuses_a_live_id_and_a_key_in_use_rekey_is_revoke_then_enrol() {
    let mut w = World::new();
    let (k1, k2) = (p256_spki(), p256_spki());
    w.push(enroll("ledger", "192.0.2.5", &k1), ENG, T0);
    let s_dup = w.push(enroll("ledger", "192.0.2.6", &k2), ENG, T0);
    let s_reuse = w.push(enroll("other", "192.0.2.7", &k1), ENG, T0);
    let rep = w.verify().unwrap();
    assert_eq!(
        enrol_refusals(&rep),
        vec![
            (s_dup, "ledger".into(), EnrolRefusal::AlreadyEnrolled),
            (
                s_reuse,
                "other".into(),
                EnrolRefusal::KeyInUse {
                    by: "ledger".into()
                }
            ),
        ]
    );
    assert_eq!(rep.enrolled_servers["ledger"].spki_der, k1);
    assert_eq!(rep.enrolled_servers.len(), 1);

    // Re-key: revoke, then enrol the new key under the same id.
    w.push(revoke("ledger"), &["engineer-1"], T0 + 1);
    let s_new = w.push(enroll("ledger", "192.0.2.6", &k2), ENG, T0 + 2);
    let rep = w.verify().unwrap();
    assert_eq!(rep.enrolled_servers["ledger"].seq, s_new);
    assert_eq!(rep.enrolled_servers["ledger"].spki_der, k2);
}

#[test]
fn enrol_needs_two_engineers_and_an_under_signed_one_enrols_nothing() {
    let mut w = World::new();
    w.push(enroll("w", "192.0.2.1", &p256_spki()), &["engineer-1"], T0);
    w.push(
        enroll("x", "192.0.2.1", &p256_spki()),
        &["manager-1", "manager-2"],
        T0,
    );
    let rep = w.verify().unwrap();
    assert!(rep.enrolled_servers.is_empty());
    assert_eq!(rep.head_seq, 1);
}

#[test]
fn incremental_reader_reports_the_same_enrolled_set() {
    let mut w = World::new();
    w.push(enroll("a", "192.0.2.1", &p256_spki()), ENG, T0);
    w.push(enroll("b", "192.0.2.2", &p256_spki()), ENG, T0);
    w.push(revoke("a"), &["engineer-2"], T0);
    let full = w.verify().unwrap();
    let inc = w.replay().report().unwrap();
    assert_eq!(full.enrolled_servers, inc.enrolled_servers);
    assert_eq!(inc.enrolled_servers.keys().collect::<Vec<_>>(), ["b"]);
}

// ---- further cases ----

#[test]
fn te_revoke_of_refused_enrols_and_no_stale_refusal() {
    let mut w = World::new();
    let (k1, k2) = (p256_spki(), p256_spki());
    let s_bad = w.push(enroll("w", "192.0.2.01", &k1), ENG, T0);
    let s_rev_bad = w.push(revoke("w"), &["engineer-1"], T0);
    w.push(enroll("ledger", "192.0.2.5", &k1), ENG, T0);
    let s_dup = w.push(enroll("ledger", "192.0.2.6", &k2), ENG, T0);
    w.push(revoke("ledger"), &["engineer-1"], T0);
    let s_twice = w.push(revoke("ledger"), &["engineer-1"], T0);
    w.push(off(SwitchScope::All), &["engineer-3"], T0);
    let rep = w.verify().unwrap();
    assert!(
        rep.enrolled_servers.is_empty(),
        "{:?}",
        rep.enrolled_servers
    );
    assert_eq!(
        enrol_refusals(&rep),
        vec![
            (s_bad, "w".into(), EnrolRefusal::BadIp),
            (s_rev_bad, "w".into(), EnrolRefusal::NotEnrolled),
            (s_dup, "ledger".into(), EnrolRefusal::AlreadyEnrolled),
            (s_twice, "ledger".into(), EnrolRefusal::NotEnrolled),
        ]
    );
    assert_eq!(rep.alarms_total, 4, "{:?}", rep.alarms);
}

#[test]
fn te_incremental_push_alarms_on_the_refused_key_only() {
    let mut w = World::new();
    let k = p256_spki();
    w.push(enroll("a", "192.0.2.1", &k), ENG, T0);
    let s = w.push(enroll("b", "192.0.2.2", &k), ENG, T0);
    w.push(revoke("a"), &["engineer-2"], T0);
    let mut v = LogVerifier::new(w.trust_root());
    let pushed: Vec<Pushed> = w.log.iter().map(|se| v.push(se).unwrap()).collect();
    assert!(pushed.iter().all(|p| p.outcome == Outcome::Applied));
    let all: Vec<(usize, &Alarm)> = pushed
        .iter()
        .enumerate()
        .flat_map(|(i, p)| p.alarms.iter().map(move |a| (i, a)))
        .collect();
    assert_eq!(all.len(), 1, "{all:?}");
    assert_eq!((all[0].0, all[0].1.key), (2, 3));
    assert_eq!(
        all[0].1.kind,
        AlarmKind::EnrolRefused {
            seq: s,
            server_id: "b".into(),
            reason: EnrolRefusal::KeyInUse { by: "a".into() }
        }
    );
    assert!(!all[0].1.high_severity());
    v.push(&w.end()).unwrap();
    let inc = v.report().unwrap();
    assert!(inc.fresh);
    assert_eq!(inc, w.verify().unwrap());
}

#[test]
fn te_revoke_forks_are_grouped_and_revoke_nothing_enrol_fork_enrols_nothing() {
    let mut w = World::new();
    let k = p256_spki();
    w.push(enroll("ledger", "192.0.2.5", &k), ENG, T0);
    let s_bad = w.push(enroll("w", "192.0.2.01", &p256_spki()), ENG, T0);
    for i in 0..2 {
        let mut f = w.make(revoke("ledger"), &[]);
        f.prev_hash = Some(Hash32::of(format!("elsewhere {i}").as_bytes()));
        w.resign(&mut f, &["engineer-3"]);
        w.push_entry(&f, T0);
    }
    let mut g = w.make(enroll("evil", "192.0.2.9", &p256_spki()), &[]);
    g.prev_hash = Some(Hash32::of(b"elsewhere 2 keys"));
    w.resign(&mut g, ENG);
    w.push_entry(&g, T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.head_seq, 3);
    assert_eq!(rep.enrolled_servers.keys().collect::<Vec<_>>(), ["ledger"]);
    assert_eq!(
        rep.single_signer_forks.get(&key_of(&w, "engineer-3")),
        Some(&2)
    );
    assert_eq!(rep.equivocations_total, 1);
    assert_eq!(
        enrol_refusals(&rep),
        vec![(s_bad, "w".into(), EnrolRefusal::BadIp)]
    );
    // refusal + first revoke fork + equivocation; the second fork is counted, not kept.
    assert_eq!(rep.alarms.len(), 3, "{:?}", rep.alarms);
    assert_eq!(rep.alarms_total, 4);
}

#[test]
fn te_enrol_ip_and_id_edges() {
    let mut w = World::new();
    let long = "a".repeat(63);
    let s_long = w.push(enroll(&long, "192.0.2.1", &p256_spki()), ENG, T0);
    let mut want = Vec::new();
    for ip in [
        "::ffff:c000:201",
        "::FFFF:192.0.2.1",
        "::192.0.2.1",
        "fe80::1%eth0",
        " 192.0.2.1",
    ] {
        let s = w.push(enroll("w", ip, &p256_spki()), ENG, T0);
        want.push((s, "w".to_string(), EnrolRefusal::BadIp));
    }
    for id in ["1abc", "a_b", "-a"] {
        let s = w.push(enroll(id, "192.0.2.1", &p256_spki()), ENG, T0);
        want.push((s, id.to_string(), EnrolRefusal::BadServerId));
    }
    let mut trailing = p256_spki();
    trailing.push(0);
    let s = w.push(enroll("w", "192.0.2.1", &trailing), ENG, T0);
    want.push((s, "w".into(), EnrolRefusal::BadPublicKey));
    let rep = w.verify().unwrap();
    assert_eq!(enrol_refusals(&rep), want);
    assert_eq!(rep.enrolled_servers[&long].seq, s_long);
    assert_eq!(rep.enrolled_servers.len(), 1);
}

#[test]
fn te_ipv4_mapped_ipv6_is_refused() {
    // FORMATS §71.26: an IPv4 server is enrolled by its IPv4 address. "::ffff:a.b.c.d" round-trips
    // through IpAddr but would bind the login to a /128 an IPv4 client never matches: refused.
    let mut w = World::new();
    let s = w.push(enroll("m", "::ffff:192.0.2.1", &p256_spki()), ENG, T0);
    let rep = w.verify().unwrap();
    assert!(rep.enrolled_servers.is_empty());
    assert_eq!(
        enrol_refusals(&rep),
        vec![(s, "m".into(), EnrolRefusal::BadIp)]
    );
}

#[test]
fn enrol_after_revoke_reuses_the_id_and_a_freed_key() {
    // verifier review: a revoked id can be enrolled again, and a key freed by a revoke can be
    // enrolled under another id. Each refusal's alarm carries the entry's own seq.
    let mut w = World::new();
    let (k1, k2) = (p256_spki(), p256_spki());
    w.push(enroll("a", "192.0.2.1", &k1), ENG, T0);
    let s_in_use = w.push(enroll("b", "192.0.2.2", &k1), ENG, T0);
    w.push(revoke("a"), &["engineer-1"], T0);
    let s_b = w.push(enroll("b", "192.0.2.2", &k1), ENG, T0);
    let s_a = w.push(enroll("a", "192.0.2.1", &k2), ENG, T0);
    let rep = w.verify().unwrap();
    assert_eq!(
        enrol_refusals(&rep),
        vec![(
            s_in_use,
            "b".into(),
            EnrolRefusal::KeyInUse { by: "a".into() }
        )]
    );
    assert_eq!(
        (
            rep.enrolled_servers["b"].seq,
            &rep.enrolled_servers["b"].spki_der
        ),
        (s_b, &k1)
    );
    assert_eq!(
        (
            rep.enrolled_servers["a"].seq,
            &rep.enrolled_servers["a"].spki_der
        ),
        (s_a, &k2)
    );
}

#[test]
fn enrol_refuses_non_canonical_ips() {
    let mut w = World::new();
    let mut want = Vec::new();
    for ip in [
        "01.2.3.4",
        "::FFFF:1.2.3.4",
        "2001:DB8::1",
        "::ffff:1.2.3.4",
    ] {
        let s = w.push(enroll("w", ip, &p256_spki()), ENG, T0);
        want.push((s, "w".to_string(), EnrolRefusal::BadIp));
    }
    let rep = w.verify().unwrap();
    assert!(rep.enrolled_servers.is_empty());
    assert_eq!(enrol_refusals(&rep), want);
    assert_eq!(rep.alarms_total, 4);
}

// ---- Break-glass entries are reported, never acted on (report only; FORMATS §71.24) ----

fn break_glass(server_id: &str, minutes: u32) -> EntryBody {
    EntryBody::BreakGlass {
        server_id: server_id.into(),
        minutes,
        reason: "disk full".into(),
    }
}

#[test]
fn break_glass_valid_entry_is_reported_with_its_fields() {
    let mut w = World::new();
    let s = w.push(break_glass("door-dev-1", 60), ENG, T0 + 7);
    let rep = w.verify().unwrap();
    assert_eq!(rep.break_glass_total, 1);
    let b = &rep.break_glass[0];
    assert_eq!(
        (
            b.seq,
            b.server_id.as_str(),
            b.minutes,
            b.reason.as_str(),
            b.stored_at
        ),
        (s, "door-dev-1", 60, "disk full", T0 + 7)
    );
    // Report only: nothing else about the log changes.
    assert!(rep.switched_off.is_empty() && rep.activations.is_empty());
    assert_eq!(rep.head_seq, s);
}

#[test]
fn break_glass_unsigned_or_under_threshold_is_not_reported() {
    let mut w = World::new();
    // One engineer, managers only, and no signatures at all: below "2 engineers".
    w.push(break_glass("door-dev-1", 60), &["engineer-1"], T0);
    w.push(
        break_glass("door-dev-1", 60),
        &["manager-1", "manager-2"],
        T0,
    );
    w.push(break_glass("door-dev-1", 60), &[], T0);
    let rep = w.verify().unwrap();
    assert_eq!(rep.break_glass_total, 0);
    assert!(rep.break_glass.is_empty());
}

#[test]
fn break_glass_signed_refused_entry_of_another_kind_adds_nothing() {
    // A signed-but-refused entry (§71.20) next to a valid break-glass: only the valid one counts.
    let mut w = World::new();
    let r = w.release_staged(T0 + DAY);
    let early = w.make(activation(r, false, None), &["manager-1", "manager-3"]);
    w.push_entry(&early, T0 + 3 * DAY);
    w.push(break_glass("door-dev-1", 30), ENG, T0 + 3 * DAY);
    let rep = w.verify().unwrap();
    assert_eq!(rep.signed_refused_first, 1);
    assert_eq!(rep.break_glass_total, 1);
}

#[test]
fn break_glass_replayed_or_forked_copy_is_not_counted_twice() {
    let mut w = World::new();
    w.push(break_glass("door-dev-1", 60), ENG, T0);
    let applied = w.bytes(w.log.len() - 1);
    // The same bytes again (a replay at the next key), and a fork: same seq and prev_hash, new content.
    w.push_bytes(applied.clone(), T0 + 1);
    let first: LogEntry = parse_entry(&applied).unwrap();
    let mut fork = first.clone();
    fork.body = break_glass("door-dev-1", 90);
    w.resign(&mut fork, ENG);
    w.push_entry(&fork, T0 + 2);
    let rep = w.verify().unwrap();
    assert_eq!(rep.break_glass_total, 1);
    assert_eq!(rep.break_glass.len(), 1);
    assert_eq!(rep.break_glass[0].minutes, 60);
}

#[test]
fn break_glass_list_is_bounded_and_the_total_counts_every_one() {
    use pb_releaselog::MAX_BREAK_GLASS_KEPT;
    let mut w = World::new();
    // Chain entries directly (seq, prev_hash) instead of replaying the log for every push.
    let (mut seq, prev) = w.head();
    let mut prev = prev.unwrap();
    for i in 0..=MAX_BREAK_GLASS_KEPT as u32 {
        let mut e = LogEntry {
            log_id: w.log_id.clone(),
            ..entry(
                seq + 1,
                Some(prev.clone()),
                break_glass("door-dev-1", i + 1),
            )
        };
        w.resign(&mut e, ENG);
        let bytes = canonical_bytes(&e).unwrap();
        prev = Hash32::of(&bytes);
        seq += 1;
        w.push_bytes(bytes, T0 + i64::from(i));
    }
    let rep = w.verify().unwrap();
    assert_eq!(rep.break_glass_total, MAX_BREAK_GLASS_KEPT as u64 + 1);
    assert_eq!(rep.break_glass.len(), MAX_BREAK_GLASS_KEPT);
    // The oldest was dropped; the newest is last.
    assert_eq!(rep.break_glass[0].minutes, 2);
    assert_eq!(
        rep.break_glass.last().unwrap().minutes,
        MAX_BREAK_GLASS_KEPT as u32 + 1
    );
}

#[test]
fn break_glass_text_fields_are_bounded() {
    let mut w = World::new();
    let body = EntryBody::BreakGlass {
        server_id: "d".repeat(100_000),
        minutes: 60,
        reason: format!("{}\u{1b}[2J", "r".repeat(100_000)),
    };
    w.push(body, ENG, T0);
    let rep = w.verify().unwrap();
    let b = &rep.break_glass[0];
    assert_eq!(b.server_id.chars().count(), MAX_ALARM_TEXT);
    assert_eq!(b.reason.chars().count(), MAX_ALARM_TEXT);
    assert!(!b.reason.contains('\u{1b}'));
    assert_eq!(rep.break_glass_total, 1);
}

// ---- FORMATS §71.161 / §71.162 / §71.164: dev_passed, the gate into staging ----

fn img(name: &str, d: &str) -> ImageRef {
    ImageRef {
        name: name.into(),
        digest: format!("sha256:{}", Hash32::of(d.as_bytes()).0),
        inputs_sha256: Hash32::of(format!("in-{d}").as_bytes()),
    }
}

fn green() -> TestCounts {
    TestCounts {
        passed: 120,
        failed: 0,
        skipped: 0,
        not_run: 0,
    }
}

fn dev_passed(src: &[u8], images: Vec<ImageRef>, counts: TestCounts) -> EntryBody {
    EntryBody::DevPassed {
        source_sha256: Hash32::of(src),
        images,
        box_standin_fingerprint: Some("sha256:standin".into()),
        standin_images: Some(vec![StandinImage {
            name: "box".into(),
            digest: "sha256:standin".into(),
        }]),
        dev_log_id: Hash32::of(b"dev log"),
        suite_sha256: Hash32::of(b"suite"),
        counts,
        box_main: None,
    }
}

/// A PB-services release (no PCRs) of source `src` with `images`.
fn svc_release(src: &[u8], images: Vec<ImageRef>) -> EntryBody {
    EntryBody::Release {
        component: "pb".into(),
        version: "2.3.0".into(),
        commit: "c544f35".into(),
        source_sha256: Hash32::of(src),
        images,
        pcrs: None,
        build_record: None,
        box_config_sha256: None,
        box_main: None,
    }
}

fn box_release(src: &[u8], images: Vec<ImageRef>) -> EntryBody {
    EntryBody::Release {
        component: "box".into(),
        version: "1.4.1".into(),
        commit: "c544f35".into(),
        source_sha256: Hash32::of(src),
        images,
        pcrs: Some(pcrs(PCR_A)),
        build_record: None,
        box_config_sha256: None,
        box_main: None,
    }
}

fn pb_images() -> Vec<ImageRef> {
    vec![img("pb-api", "api"), img("pb-web", "web")]
}

const KD: &[&str] = &["dev-runner"];

#[test]
fn spec_71_161_matching_dev_passed_admits_the_release() {
    let mut w = World::new();
    let d = w.push(dev_passed(b"src", pb_images(), green()), KD, T0);
    let r = w.push(svc_release(b"src", pb_images()), ENG, T0 + 1);
    let rep = w.verify().unwrap();
    assert!(rep.alarms.is_empty(), "{:?}", rep.alarms);
    assert_eq!(rep.dev_gate(r), Ok(d));
    // Set comparison: order does not matter.
    let mut rev = pb_images();
    rev.reverse();
    let r2 = w.push(svc_release(b"src", rev), ENG, T0 + 2);
    assert_eq!(w.verify().unwrap().dev_gate(r2), Ok(d));
}

#[test]
fn spec_71_164_box_release_compares_all_but_the_standin_images() {
    // §71.205: past the ceiling (0 on a test log) a pre-`box_main` box release is refused by replay, so a
    // pre-`box_main` dev_passed (stand-ins left out) can no longer admit a box release; services still match.
    let mut w = World::new();
    let d = w.push(dev_passed(b"src", pb_images(), green()), KD, T0);
    let mut imgs = pb_images();
    imgs.push(img("box", "real-box"));
    imgs.push(img("pb-box-client", "release-sidecar"));
    w.push(box_release(b"src", imgs), ENG, T0 + 1);
    assert_eq!(
        w.ignored_last(),
        Invalid::BoxFieldsMissing { seq: 3, ceiling: 0 }
    );
    let r = w.push(
        box_release_v2(
            b"src",
            dev13_images("real-box"),
            b"cfg",
            bm(b"e", AARCH64, b"i"),
        ),
        ENG,
        T0 + 2,
    );
    assert_eq!(
        w.verify().unwrap().dev_gate(r),
        Err(DevGateRefusal::ImageMismatch)
    );
    // Positive anchor: a services release still matches the pre-`box_main` dev_passed.
    let s = w.push(svc_release(b"src", pb_images()), ENG, T0 + 3);
    assert_eq!(w.verify().unwrap().dev_gate(s), Ok(d));
}

#[test]
fn spec_71_161_reject_no_dev_passed() {
    let mut w = World::new();
    let r = w.push(svc_release(b"src", pb_images()), ENG, T0);
    assert_eq!(
        w.verify().unwrap().dev_gate(r),
        Err(DevGateRefusal::Missing)
    );
}

#[test]
fn spec_71_161_reject_dev_passed_signed_by_any_key_but_kd() {
    for signers in [
        &["staging-runner"][..],
        &["engineer-1", "engineer-2"],
        &["manager-1", "manager-2"],
        &["watcher-off"],
    ] {
        let mut w = World::new();
        w.push(dev_passed(b"src", pb_images(), green()), signers, T0);
        let why = w.ignored_last();
        assert!(
            is_threshold(why.clone()) || why == Invalid::WatcherKeyMisuse,
            "{signers:?}: {why:?}"
        );
        let r = w.push(svc_release(b"src", pb_images()), ENG, T0 + 1);
        assert_eq!(
            w.verify().unwrap().dev_gate(r),
            Err(DevGateRefusal::Missing),
            "{signers:?}"
        );
    }
}

#[test]
fn spec_71_161_kd_counts_for_nothing_but_dev_passed() {
    let mut w = World::new();
    w.push(
        svc_release(b"src", pb_images()),
        &["engineer-1", "dev-runner"],
        T0,
    );
    assert!(is_threshold(w.ignored_last()));
    w.push(
        EntryBody::StagingPassed {
            release_seq: 1,
            report_sha256: Hash32::of(b"report"),
        },
        KD,
        T0,
    );
    assert!(is_threshold(w.ignored_last()));
}

#[test]
fn spec_71_161_reject_source_mismatch() {
    let mut w = World::new();
    w.push(dev_passed(b"other src", pb_images(), green()), KD, T0);
    let r = w.push(svc_release(b"src", pb_images()), ENG, T0 + 1);
    assert_eq!(
        w.verify().unwrap().dev_gate(r),
        Err(DevGateRefusal::Missing)
    );
}

#[test]
fn spec_71_161_reject_image_mismatch() {
    let changed_digest = vec![img("pb-api", "api"), img("pb-web", "web-2")];
    let missing = vec![img("pb-api", "api")];
    let extra = vec![img("pb-api", "api"), img("pb-web", "web"), img("pb-x", "x")];
    let mut changed_inputs = pb_images();
    changed_inputs[0].inputs_sha256 = Hash32::of(b"other inputs");
    for tested in [changed_digest, missing, extra, changed_inputs] {
        let mut w = World::new();
        w.push(dev_passed(b"src", tested.clone(), green()), KD, T0);
        let r = w.push(svc_release(b"src", pb_images()), ENG, T0 + 1);
        assert_eq!(
            w.verify().unwrap().dev_gate(r),
            Err(DevGateRefusal::ImageMismatch),
            "{tested:?}"
        );
    }
}

#[test]
fn spec_71_161_reject_any_non_zero_failed_skipped_or_not_run_and_a_suite_that_did_not_run() {
    let cases = [
        TestCounts {
            failed: 1,
            ..green()
        },
        TestCounts {
            skipped: 1,
            ..green()
        },
        TestCounts {
            not_run: 1,
            ..green()
        },
        TestCounts {
            passed: 0,
            ..green()
        },
    ];
    for c in cases {
        let mut w = World::new();
        w.push(dev_passed(b"src", pb_images(), c.clone()), KD, T0);
        assert!(
            matches!(w.ignored_last(), Invalid::DevNotAllGreen { .. }),
            "{c:?}"
        );
        let r = w.push(svc_release(b"src", pb_images()), ENG, T0 + 1);
        assert_eq!(
            w.verify().unwrap().dev_gate(r),
            Err(DevGateRefusal::Missing),
            "{c:?}"
        );
    }
}

#[test]
fn spec_71_161_reject_off_switch_after_dev_passed() {
    let dev = || {
        dev_passed_v2(
            b"src",
            dev13_images("dev-box"),
            Some(bm(b"exe-x86", X86_64, b"inputs")),
        )
    };
    let rel = || {
        box_release_v2(
            b"src",
            dev13_images("staging-box"),
            b"staging config",
            bm(b"exe-aarch64", AARCH64, b"inputs"),
        )
    };
    for scope in [
        SwitchScope::All,
        SwitchScope::BoxVersion { pcr0: PCR_A.into() },
    ] {
        let mut w = World::new();
        let d = w.push(dev(), KD, T0);
        let r = w.push(rel(), ENG, T0 + 1);
        // Positive anchor: admitted before the off switch.
        assert_eq!(w.verify().unwrap().dev_gate(r), Ok(d), "{scope:?}");
        let o = w.push(off(scope.clone()), &["engineer-1"], T0 + 2);
        // A later on_switch does not undo it: dev must pass again.
        w.push(
            EntryBody::OnSwitch {
                scope: scope.clone(),
            },
            ENG,
            T0 + 3,
        );
        assert_eq!(
            w.verify().unwrap().dev_gate(r),
            Err(DevGateRefusal::OffSwitchAfter {
                dev_seq: d,
                off_seq: o
            }),
            "{scope:?}"
        );
        // A new dev_passed after the off switch admits it again.
        let d2 = w.push(dev(), KD, T0 + 4);
        assert_eq!(w.verify().unwrap().dev_gate(r), Ok(d2), "{scope:?}");
    }
}

#[test]
fn spec_71_162_other_off_switch_scopes_or_earlier_ones_do_not_block() {
    let mut w = World::new();
    w.push(off(SwitchScope::All), &["engineer-1"], T0);
    let d = w.push(dev_passed(b"src", pb_images(), green()), KD, T0 + 1);
    let r = w.push(svc_release(b"src", pb_images()), ENG, T0 + 2);
    w.push(
        off(SwitchScope::Exchange {
            exchange: Exchange::Binance,
        }),
        &["engineer-1"],
        T0 + 3,
    );
    w.push(
        off(SwitchScope::BoxVersion {
            pcr0: "b2".repeat(48),
        }),
        &["engineer-1"],
        T0 + 4,
    );
    assert_eq!(w.verify().unwrap().dev_gate(r), Ok(d));
}

#[test]
fn spec_71_162_box_release_needs_exactly_one_box_image() {
    for imgs in [
        pb_images(),
        vec![img("box", "a"), img("box", "b"), img("pb-api", "api")],
    ] {
        let mut w = World::new();
        w.push(
            dev_passed_v2(b"src", vec![img("pb-api", "api")], None),
            KD,
            T0,
        );
        let r = w.push(
            box_release_v2(b"src", imgs.clone(), b"cfg", bm(b"e", AARCH64, b"i")),
            ENG,
            T0 + 1,
        );
        assert_eq!(
            w.verify().unwrap().dev_gate(r),
            Err(DevGateRefusal::BoxImage),
            "{imgs:?}"
        );
    }
}

#[test]
fn spec_71_164_standin_images_never_in_dev_passed_images() {
    for name in ["box", "pb-box-client"] {
        let mut w = World::new();
        let mut imgs = pb_images();
        imgs.push(img(name, "standin"));
        w.push(dev_passed(b"src", imgs, green()), KD, T0);
        assert!(
            matches!(w.ignored_last(), Invalid::BadDevPassed { .. }),
            "{name}"
        );
    }
    // standin_images may name only stand-ins: it can never widen what the comparison skips.
    let mut w = World::new();
    let EntryBody::DevPassed {
        source_sha256,
        images,
        box_standin_fingerprint,
        dev_log_id,
        suite_sha256,
        counts,
        ..
    } = dev_passed(b"src", vec![img("pb-api", "api")], green())
    else {
        unreachable!()
    };
    w.push(
        EntryBody::DevPassed {
            source_sha256,
            images,
            box_standin_fingerprint,
            standin_images: Some(vec![StandinImage {
                name: "pb-web".into(),
                digest: "sha256:x".into(),
            }]),
            dev_log_id,
            suite_sha256,
            counts,
            box_main: None,
        },
        KD,
        T0,
    );
    assert!(matches!(w.ignored_last(), Invalid::BadDevPassed { .. }));
    let r = w.push(svc_release(b"src", pb_images()), ENG, T0 + 1);
    assert_eq!(
        w.verify().unwrap().dev_gate(r),
        Err(DevGateRefusal::Missing)
    );
}

#[test]
fn spec_71_161_malformed_dev_passed_is_refused() {
    // Repeated image name.
    let mut w = World::new();
    w.push(
        dev_passed(
            b"src",
            vec![img("pb-api", "a"), img("pb-api", "b")],
            green(),
        ),
        KD,
        T0,
    );
    assert!(matches!(w.ignored_last(), Invalid::BadDevPassed { .. }));
    // dev_log_id naming this (staging) log: Kd's evidence is always about dev's own log.
    let mut w = World::new();
    let EntryBody::DevPassed {
        source_sha256,
        images,
        box_standin_fingerprint,
        standin_images,
        suite_sha256,
        counts,
        ..
    } = dev_passed(b"src", pb_images(), green())
    else {
        unreachable!()
    };
    w.push(
        EntryBody::DevPassed {
            source_sha256,
            images,
            box_standin_fingerprint,
            standin_images,
            dev_log_id: log_id(),
            suite_sha256,
            counts,
            box_main: None,
        },
        KD,
        T0,
    );
    assert!(matches!(w.ignored_last(), Invalid::BadDevPassed { .. }));
}

#[test]
fn spec_71_161_unknown_release_seq_is_refused() {
    let w = World::new();
    assert_eq!(
        w.verify().unwrap().dev_gate(99),
        Err(DevGateRefusal::NoSuchRelease { release_seq: 99 })
    );
}

/// §71.162 rollout order: a reader whose pb-formats does not know an entry kind cannot parse it.
/// Shown with a kind no build knows; a pre-§71.161 reader meets `dev_passed` (and a key set with
/// the `dev_runner` role) exactly like this. Under §24 that object is a no-op + alarm, so an old
/// reader would skip a key_set that registers Kd and diverge on the key set in force: every
/// staging-log reader must run this pb-formats before Kd is registered.
#[test]
fn spec_71_162_a_reader_that_does_not_know_a_kind_cannot_apply_it() {
    let mut w = World::new();
    let e = w.make(dev_passed(b"src", pb_images(), green()), KD);
    let json = String::from_utf8(canonical_bytes(&e).unwrap()).unwrap();
    assert!(json.contains("\"kind\":\"dev_passed\""));
    let unknown = json.replace("\"kind\":\"dev_passed\"", "\"kind\":\"dev_passed_v9\"");
    w.push_bytes(unknown.into_bytes(), T0);
    assert!(matches!(w.ignored_last(), Invalid::Unparseable { .. }));
    // And this reader reads the real one.
    w.push_entry(&e, T0 + 1);
    let rep = w.verify().unwrap();
    assert_eq!(rep.dev_passed.len(), 1);
}

#[test]
fn spec_71_162_release_command_refuses_to_create_a_box_release_without_exactly_one_box_image() {
    for imgs in [vec![], pb_images(), vec![img("box", "a"), img("box", "b")]] {
        assert_eq!(
            check_release_box_image(&box_release(b"src", imgs.clone())),
            Err(DevGateRefusal::BoxImage),
            "{imgs:?}"
        );
    }
    let mut ok = pb_images();
    ok.push(img("box", "real-box"));
    // `box_main`: a new box release also carries box_config_sha256 + box_main (else BoxFields, see
    // spec_71_187_release_command_requires_the_box_fields_on_new_box_releases).
    assert_eq!(
        check_release_box_image(&box_release_v2(b"src", ok, b"cfg", bm(b"e", AARCH64, b"i"))),
        Ok(())
    );
    // No PCRs: not a box release, nothing to check.
    assert_eq!(
        check_release_box_image(&svc_release(b"src", pb_images())),
        Ok(())
    );
    assert_eq!(
        check_release_box_image(&dev_passed(b"src", pb_images(), green())),
        Ok(())
    );
}

/// §71.164 as ruled: standin_images is a CLOSED set {box, pb-box-client}; any other name (a
/// dev test tool such as verify's stand-in build included) is refused.
#[test]
fn spec_71_164_standin_images_is_a_closed_set() {
    for name in ["capdev-verify-standin", "pb-web", "Box", ""] {
        let mut w = World::new();
        let EntryBody::DevPassed {
            source_sha256,
            images,
            box_standin_fingerprint,
            dev_log_id,
            suite_sha256,
            counts,
            ..
        } = dev_passed(b"src", pb_images(), green())
        else {
            unreachable!()
        };
        w.push(
            EntryBody::DevPassed {
                source_sha256,
                images,
                box_standin_fingerprint,
                standin_images: Some(vec![StandinImage {
                    name: name.into(),
                    digest: "sha256:x".into(),
                }]),
                dev_log_id,
                suite_sha256,
                counts,
                box_main: None,
            },
            KD,
            T0,
        );
        assert!(
            matches!(w.ignored_last(), Invalid::BadDevPassed { .. }),
            "{name:?}"
        );
    }
    // Both members of the set are accepted.
    let mut w = World::new();
    let EntryBody::DevPassed {
        source_sha256,
        images,
        box_standin_fingerprint,
        dev_log_id,
        suite_sha256,
        counts,
        ..
    } = dev_passed(b"src", pb_images(), green())
    else {
        unreachable!()
    };
    let d = w.push(
        EntryBody::DevPassed {
            source_sha256,
            images,
            box_standin_fingerprint,
            standin_images: Some(vec![
                StandinImage {
                    name: "box".into(),
                    digest: "sha256:a".into(),
                },
                StandinImage {
                    name: "pb-box-client".into(),
                    digest: "sha256:b".into(),
                },
            ]),
            dev_log_id,
            suite_sha256,
            counts,
            box_main: None,
        },
        KD,
        T0,
    );
    let r = w.push(svc_release(b"src", pb_images()), ENG, T0 + 1);
    assert_eq!(w.verify().unwrap().dev_gate(r), Ok(d));
}

/// QA finding: the stand-in exception is for a measured box. A release without PCRs naming `box`,
/// or naming `pb-box-client` twice, would let an untested image skip the comparison.
#[test]
fn spec_71_164_unmeasured_box_or_repeated_sidecar_never_skips_the_comparison() {
    let mut no_pcr_box = pb_images();
    no_pcr_box.push(img("box", "untested"));
    let mut two_sidecars = pb_images();
    two_sidecars.push(img("box", "real-box"));
    two_sidecars.push(img("pb-box-client", "a"));
    two_sidecars.push(img("pb-box-client", "b"));
    let with_fields = |b: EntryBody| match b {
        EntryBody::Release {
            component,
            version,
            commit,
            source_sha256,
            images,
            pcrs,
            build_record,
            ..
        } => EntryBody::Release {
            component,
            version,
            commit,
            source_sha256,
            images,
            pcrs,
            build_record,
            box_config_sha256: Some(Hash32::of(b"cfg")),
            box_main: Some(bm(b"e", AARCH64, b"i")),
        },
        _ => unreachable!(),
    };
    for body in [
        with_fields(svc_release(b"src", no_pcr_box)),
        with_fields(box_release(b"src", two_sidecars)),
    ] {
        assert_eq!(
            check_release_box_image(&body),
            Err(DevGateRefusal::BoxImage)
        );
        let mut w = World::new();
        w.push(dev_passed_v2(b"src", pb_images(), None), KD, T0);
        let r = w.push(body, ENG, T0 + 1);
        assert_eq!(
            w.verify().unwrap().dev_gate(r),
            Err(DevGateRefusal::BoxImage)
        );
    }
}

#[test]
fn spec_71_161_kd_alone_cannot_switch_or_activate() {
    for body in [
        off(SwitchScope::All),
        EntryBody::OnSwitch {
            scope: SwitchScope::All,
        },
        activation(2, true, Some("kd")),
        EntryBody::RunStaging { release_seq: 2 },
    ] {
        let mut w = World::new();
        w.push(svc_release(b"src", pb_images()), ENG, T0);
        w.push(body.clone(), KD, T0 + 1);
        assert!(is_threshold(w.ignored_last()), "{body:?}");
    }
}

#[test]
fn spec_71_162_box_version_off_switch_before_dev_passed_does_not_block() {
    let dev = || {
        dev_passed_v2(
            b"src",
            dev13_images("dev-box"),
            Some(bm(b"exe-x86", X86_64, b"inputs")),
        )
    };
    let rel = || {
        box_release_v2(
            b"src",
            dev13_images("staging-box"),
            b"staging config",
            bm(b"exe-aarch64", AARCH64, b"inputs"),
        )
    };
    let mut w = World::new();
    w.push(
        off(SwitchScope::BoxVersion { pcr0: PCR_A.into() }),
        &["engineer-1"],
        T0,
    );
    let d = w.push(dev(), KD, T0 + 1);
    let r = w.push(rel(), ENG, T0 + 2);
    assert_eq!(w.verify().unwrap().dev_gate(r), Ok(d));
}

/// QA finding: Kd is one software key, so what the reader keeps of its entries is bounded. Equal
/// (source, images) entries keep only the newest; beyond the cap the oldest go, which can only
/// make the gate refuse.
#[test]
fn spec_71_161_dev_passed_state_is_bounded() {
    let mut w = World::new();
    for i in 0..3 {
        w.push(dev_passed(b"src", pb_images(), green()), KD, T0 + i);
    }
    let rep = w.verify().unwrap();
    assert_eq!(rep.dev_passed.len(), 1);
    assert_eq!(rep.dev_passed[0].seq, rep.head_seq);

    let mut w = World::new();
    let mut v = w.replay();
    let first = w.push(dev_passed(b"first", pb_images(), green()), KD, T0);
    v.push(&w.log[w.log.len() - 1].clone()).unwrap();
    let r = w.push(svc_release(b"first", pb_images()), ENG, T0 + 1);
    v.push(&w.log[w.log.len() - 1].clone()).unwrap();
    assert_eq!(v.report().unwrap().dev_gate(r), Ok(first));
    // Chain from the incremental reader's head: World::push replays the whole log each time.
    for i in 0..MAX_DEV_PASSED_KEPT as u64 {
        let head = v.report().unwrap();
        let mut e = LogEntry {
            log_id: w.log_id.clone(),
            ..entry(
                head.head_seq + 1,
                Some(head.head_hash),
                dev_passed(format!("src-{i}").as_bytes(), pb_images(), green()),
            )
        };
        w.resign(&mut e, KD);
        w.push_entry(&e, T0 + 2);
        let p = v.push(&w.log[w.log.len() - 1].clone()).unwrap();
        assert_eq!(p.outcome, Outcome::Applied);
    }
    let rep = v.report().unwrap();
    assert_eq!(rep.dev_passed.len(), MAX_DEV_PASSED_KEPT);
    assert_eq!(rep.dev_gate(r), Err(DevGateRefusal::Missing));
}

/// §71.161 (gap 1): Kd's key may not be reused in any other role, and no other role's key
/// may be reused as Kd. A key set doing either is refused (check_key_set), even by 2 managers.
#[test]
fn spec_71_161_kd_key_reused_in_another_role_is_refused() {
    for other in ["engineer-1", "manager-1", "staging-runner", "watcher-off"] {
        // Kd's key under another role's id.
        let mut w = World::new();
        let mut members = w.members();
        let kd = members
            .iter()
            .find(|m| m.role == Role::DevRunner)
            .unwrap()
            .clone();
        let i = members.iter().position(|m| m.id == other).unwrap();
        members[i].public_key = kd.public_key.clone();
        members[i].alg = kd.alg;
        w.push(
            EntryBody::KeySet {
                set_version: 2,
                members,
            },
            &["manager-1", "manager-2"],
            T0,
        );
        assert!(
            matches!(w.ignored_last(), Invalid::BadKeySet { .. }),
            "Kd's key as {other}"
        );
        // Another role's key as Kd.
        let mut w = World::new();
        let mut members = w.members();
        let src = members.iter().find(|m| m.id == other).unwrap().clone();
        let d = members
            .iter()
            .position(|m| m.role == Role::DevRunner)
            .unwrap();
        members[d].public_key = src.public_key.clone();
        members[d].alg = src.alg;
        w.push(
            EntryBody::KeySet {
                set_version: 2,
                members,
            },
            &["manager-1", "manager-2"],
            T0,
        );
        assert!(
            matches!(w.ignored_last(), Invalid::BadKeySet { .. }),
            "{other}'s key as Kd"
        );
    }
}

/// §71.161 installer gate: dev_runner_since is the first key set naming Kd and is never cleared, so removing Kd
/// later cannot switch the gate off (everything after it is then refused for want of dev_passed).
#[test]
fn spec_71_161_dev_runner_since_is_set_once_and_never_cleared() {
    let mut w = World::new();
    assert_eq!(w.verify().unwrap().dev_runner_since, Some(1));
    let members: Vec<KeySetMember> = w
        .members()
        .into_iter()
        .filter(|m| m.role != Role::DevRunner)
        .collect();
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["manager-1", "manager-2"],
        T0,
    );
    let rep = w.verify().unwrap();
    assert_eq!(rep.key_set_version, 2);
    assert_eq!(rep.dev_runner_since, Some(1));
}

#[test]
fn spec_71_161_dev_runner_since_is_the_key_set_that_registers_kd() {
    // A log whose genesis has no Kd (as staging's today), Kd registered later by 2 managers.
    let mut g = World::new();
    let kd = g.by("dev-runner").member();
    g.s.retain(|s| s.role != Role::DevRunner);
    let mut e1 = entry(
        1,
        None,
        EntryBody::KeySet {
            set_version: 1,
            members: g.members(),
        },
    );
    g.resign(&mut e1, &["manager-1", "manager-2"]);
    let b = canonical_bytes(&e1).unwrap();
    g.root = Hash32::of(&b);
    g.log = vec![stored(1, b, T0)];
    assert_eq!(g.verify().unwrap().dev_runner_since, None);
    let mut with = g.members();
    with.push(kd);
    let s = g.push(
        EntryBody::KeySet {
            set_version: 2,
            members: with,
        },
        &["manager-1", "manager-2"],
        T0,
    );
    assert_eq!(g.verify().unwrap().dev_runner_since, Some(s));
}

/// §71.169: only an APPLIED key_set counts. A key set naming Kd that is junk (1 manager) or refused (wrong
/// set_version) leaves dev_runner_since unset.
#[test]
fn spec_71_169_refused_key_set_naming_kd_does_not_set_dev_runner_since() {
    let mut g = World::new();
    let kd = g.by("dev-runner").member();
    g.s.retain(|s| s.role != Role::DevRunner);
    let mut e1 = entry(
        1,
        None,
        EntryBody::KeySet {
            set_version: 1,
            members: g.members(),
        },
    );
    g.resign(&mut e1, &["manager-1", "manager-2"]);
    let b = canonical_bytes(&e1).unwrap();
    g.root = Hash32::of(&b);
    g.log = vec![stored(1, b, T0)];
    let mut with = g.members();
    with.push(kd);
    for (set_version, signers) in [(2, &["manager-1"][..]), (7, &["manager-1", "manager-2"])] {
        g.push(
            EntryBody::KeySet {
                set_version,
                members: with.clone(),
            },
            signers,
            T0,
        );
        let why = g.ignored_last();
        assert!(
            is_threshold(why.clone()) || matches!(why, Invalid::BadKeySet { .. }),
            "{why:?}"
        );
        assert_eq!(g.verify().unwrap().dev_runner_since, None);
    }
}

// ---------------------------------------------------------------------------------------------
// One image per component (FORMATS §71.185, §71.186, §71.187)

fn bm(sha: &[u8], arch: &str, inputs: &[u8]) -> BoxMain {
    BoxMain {
        sha256: Hash32::of(sha),
        arch: arch.into(),
        inputs_sha256: Hash32::of(inputs),
        features: vec!["nitro".into()],
    }
}

const AARCH64: &str = "aarch64-unknown-linux-gnu";
const X86_64: &str = "x86_64-unknown-linux-gnu";

/// A `box_main` dev_passed: ALL images, no stand-in fields, box_main for the box image.
fn dev_passed_v2(src: &[u8], images: Vec<ImageRef>, box_main: Option<BoxMain>) -> EntryBody {
    EntryBody::DevPassed {
        source_sha256: Hash32::of(src),
        images,
        box_standin_fingerprint: None,
        standin_images: None,
        dev_log_id: Hash32::of(b"dev log"),
        suite_sha256: Hash32::of(b"suite"),
        counts: green(),
        box_main,
    }
}

/// A `box_main` box release: signed box_config_sha256 and box_main.
fn box_release_v2(
    src: &[u8],
    images: Vec<ImageRef>,
    config: &[u8],
    box_main: BoxMain,
) -> EntryBody {
    let EntryBody::Release {
        component,
        version,
        commit,
        source_sha256,
        pcrs,
        build_record,
        ..
    } = box_release(src, vec![])
    else {
        unreachable!()
    };
    EntryBody::Release {
        component,
        version,
        commit,
        source_sha256,
        images,
        pcrs,
        build_record,
        box_config_sha256: Some(Hash32::of(config)),
        box_main: Some(box_main),
    }
}

/// dev's images: every service + dev's box image (stand-in config baked) + the one pb-box-client.
fn dev13_images(box_digest: &str) -> Vec<ImageRef> {
    let mut v = pb_images();
    v.push(img("box", box_digest));
    v.push(img("pb-box-client", "sidecar-one-build"));
    v
}

#[test]
fn spec_71_187_old_entries_keep_their_exact_bytes() {
    // An entry without the `box_main` fields serializes without them (no null keys), so every signature
    // over a pre-`box_main` entry still verifies.
    let rel = serde_json::to_value(box_release(b"src", vec![img("box", "b")])).unwrap();
    assert!(rel.get("box_config_sha256").is_none() && rel.get("box_main").is_none());
    let dp = serde_json::to_value(dev_passed(b"src", pb_images(), green())).unwrap();
    assert!(dp.get("box_main").is_none());
    assert_eq!(dp["box_standin_fingerprint"], "sha256:standin");
    assert!(dp["standin_images"].is_array());
    // ...and parses back to the same value.
    let back: EntryBody = serde_json::from_value(rel.clone()).unwrap();
    assert_eq!(serde_json::to_value(back).unwrap(), rel);
    // An old dev_passed with an EMPTY standin_images list keeps it (Some(vec![]), not dropped).
    let mut empty = dp.clone();
    empty["standin_images"] = serde_json::json!([]);
    let back: EntryBody = serde_json::from_value(empty.clone()).unwrap();
    assert_eq!(serde_json::to_value(back).unwrap(), empty);
}

#[test]
fn spec_71_187_unknown_fields_are_still_refused() {
    let mut rel = serde_json::to_value(box_release(b"src", vec![img("box", "b")])).unwrap();
    rel["box_config"] = serde_json::json!("x");
    assert!(serde_json::from_value::<EntryBody>(rel).is_err());
}

#[test]
fn spec_71_186_box_main_rule_two_arch_vs_same_binary() {
    use pb_releaselog::{box_main_matches, BoxMainRule, BOX_MAIN_RULE};
    // The ruling (arch option 1): one source + one build definition, two arch targets.
    assert_eq!(BOX_MAIN_RULE, BoxMainRule::SameSourceTwoArch);
    let eif = bm(b"exe-aarch64", AARCH64, b"inputs");
    let dev = bm(b"exe-x86", X86_64, b"inputs");
    assert!(box_main_matches(BoxMainRule::SameSourceTwoArch, &eif, &dev));
    assert!(!box_main_matches(BoxMainRule::SameBinary, &eif, &dev));
    assert!(box_main_matches(
        BoxMainRule::SameBinary,
        &eif,
        &eif.clone()
    ));
    let other = bm(b"exe-x86", X86_64, b"other inputs");
    assert!(!box_main_matches(
        BoxMainRule::SameSourceTwoArch,
        &eif,
        &other
    ));
}

#[test]
fn spec_71_186_dev_gate_admits_same_build_definition_on_another_arch() {
    let mut w = World::new();
    let d = w.push(
        dev_passed_v2(
            b"src",
            dev13_images("dev-box"),
            Some(bm(b"exe-x86", X86_64, b"inputs")),
        ),
        KD,
        T0,
    );
    // Staging's box image differs (its config is baked in); every other image is the same digest.
    let mut imgs = dev13_images("staging-box");
    imgs.retain(|i| i.name != "box");
    imgs.push(img("box", "staging-box"));
    let r = w.push(
        box_release_v2(
            b"src",
            imgs,
            b"staging config",
            bm(b"exe-aarch64", AARCH64, b"inputs"),
        ),
        ENG,
        T0 + 1,
    );
    assert_eq!(w.verify().unwrap().dev_gate(r), Ok(d));
}

#[test]
fn spec_71_186_dev_gate_refuses_another_box_build() {
    let mut w = World::new();
    w.push(
        dev_passed_v2(
            b"src",
            dev13_images("dev-box"),
            Some(bm(b"exe-x86", X86_64, b"inputs")),
        ),
        KD,
        T0,
    );
    let r = w.push(
        box_release_v2(
            b"src",
            dev13_images("staging-box"),
            b"staging config",
            bm(b"exe-aarch64", AARCH64, b"OTHER inputs"),
        ),
        ENG,
        T0 + 1,
    );
    assert_eq!(
        w.verify().unwrap().dev_gate(r),
        Err(DevGateRefusal::BoxMainMismatch)
    );
}

#[test]
fn spec_71_187_dev_gate_compares_every_non_box_digest_exactly() {
    // pb-box-client is no longer skipped: one build, digest-exact.
    for (name, digest) in [("pb-box-client", "a-standin-sidecar"), ("pb-api", "api-v2")] {
        let mut w = World::new();
        w.push(
            dev_passed_v2(
                b"src",
                dev13_images("dev-box"),
                Some(bm(b"e", X86_64, b"inputs")),
            ),
            KD,
            T0,
        );
        let mut imgs = dev13_images("staging-box");
        for i in imgs.iter_mut().filter(|i| i.name == name) {
            *i = img(name, digest);
        }
        let r = w.push(
            box_release_v2(b"src", imgs, b"cfg", bm(b"e2", AARCH64, b"inputs")),
            ENG,
            T0 + 1,
        );
        assert_eq!(
            w.verify().unwrap().dev_gate(r),
            Err(DevGateRefusal::ImageMismatch),
            "{name} differs"
        );
    }
}

#[test]
fn spec_71_187_dev_gate_never_falls_back_to_the_standin_comparison() {
    // A box release WITHOUT the `box_main` fields never reaches dev_gate: past the ceiling (0 here) replay
    // refuses it (§71.205), even though an older pre-`box_main` dev_passed would have admitted it.
    let mut w = World::new();
    w.push(dev_passed(b"src", pb_images(), green()), KD, T0);
    w.push(
        dev_passed_v2(
            b"src",
            dev13_images("dev-box"),
            Some(bm(b"e", X86_64, b"inputs")),
        ),
        KD,
        T0 + 1,
    );
    let mut imgs = pb_images();
    imgs.push(img("box", "real-box"));
    imgs.push(img("pb-box-client", "release-sidecar"));
    let r = w.push(box_release(b"src", imgs), ENG, T0 + 2);
    assert_eq!(
        w.ignored_last(),
        Invalid::BoxFieldsMissing { seq: r, ceiling: 0 }
    );
    assert_eq!(
        w.verify().unwrap().dev_gate(r),
        Err(DevGateRefusal::NoSuchRelease { release_seq: r })
    );
}

#[test]
fn spec_71_187_services_release_matches_a_dev13_dev_passed_exactly() {
    let mut w = World::new();
    let d = w.push(dev_passed_v2(b"src", pb_images(), None), KD, T0);
    let r = w.push(svc_release(b"src", pb_images()), ENG, T0 + 1);
    assert_eq!(w.verify().unwrap().dev_gate(r), Ok(d));
    let mut other = pb_images();
    other[0] = img("pb-api", "api-v2");
    let r2 = w.push(svc_release(b"src", other), ENG, T0 + 2);
    assert_eq!(
        w.verify().unwrap().dev_gate(r2),
        Err(DevGateRefusal::ImageMismatch)
    );
}

#[test]
fn spec_71_187_dev13_dev_passed_shape_is_enforced() {
    let bad: Vec<(&str, EntryBody)> = vec![
        (
            "stand-in fields on a box_main entry",
            match dev_passed_v2(b"src", dev13_images("b"), Some(bm(b"e", X86_64, b"i"))) {
                EntryBody::DevPassed {
                    source_sha256,
                    images,
                    dev_log_id,
                    suite_sha256,
                    counts,
                    box_main,
                    ..
                } => EntryBody::DevPassed {
                    source_sha256,
                    images,
                    box_standin_fingerprint: Some("sha256:x".into()),
                    standin_images: Some(vec![]),
                    dev_log_id,
                    suite_sha256,
                    counts,
                    box_main,
                },
                _ => unreachable!(),
            },
        ),
        (
            "box image without box_main",
            dev_passed_v2(b"src", dev13_images("b"), None),
        ),
        (
            "box_main without a box image",
            dev_passed_v2(b"src", pb_images(), Some(bm(b"e", X86_64, b"i"))),
        ),
        (
            "malformed arch",
            dev_passed_v2(b"src", dev13_images("b"), Some(bm(b"e", "x86 64", b"i"))),
        ),
    ];
    for (why, body) in bad {
        let mut w = World::new();
        w.push(body, KD, T0);
        assert!(
            matches!(w.ignored_last(), Invalid::BadDevPassed { .. }),
            "{why}: {:?}",
            w.ignored_last()
        );
    }
}

#[test]
fn spec_71_187_no_pre_dev13_dev_passed_after_a_dev13_one() {
    let mut w = World::new();
    w.push(dev_passed_v2(b"src", pb_images(), None), KD, T0);
    w.push(dev_passed(b"src2", pb_images(), green()), KD, T0 + 1);
    assert!(matches!(w.ignored_last(), Invalid::BadDevPassed { .. }));
}

#[test]
fn spec_71_187_release_box_fields_shape_is_enforced_in_replay() {
    let ok = box_release_v2(
        b"src",
        vec![img("box", "b")],
        b"cfg",
        bm(b"e", AARCH64, b"i"),
    );
    let strip = |b: EntryBody, cfg: bool, main: bool| match b {
        EntryBody::Release {
            component,
            version,
            commit,
            source_sha256,
            images,
            pcrs,
            build_record,
            box_config_sha256,
            box_main,
        } => EntryBody::Release {
            component,
            version,
            commit,
            source_sha256,
            images,
            pcrs,
            build_record,
            box_config_sha256: if cfg { box_config_sha256 } else { None },
            box_main: if main { box_main } else { None },
        },
        _ => unreachable!(),
    };
    for (why, body) in [
        ("config without box_main", strip(ok.clone(), true, false)),
        ("box_main without config", strip(ok.clone(), false, true)),
    ] {
        let mut w = World::new();
        w.push(body, ENG, T0);
        assert_eq!(w.ignored_last(), Invalid::BadReleaseBoxFields, "{why}");
    }
    // On a non-box release they are refused.
    let EntryBody::Release {
        box_config_sha256,
        box_main,
        ..
    } = ok.clone()
    else {
        unreachable!()
    };
    let EntryBody::Release {
        component,
        version,
        commit,
        source_sha256,
        images,
        pcrs,
        build_record,
        ..
    } = svc_release(b"src", pb_images())
    else {
        unreachable!()
    };
    let mut w = World::new();
    w.push(
        EntryBody::Release {
            component,
            version,
            commit,
            source_sha256,
            images,
            pcrs,
            build_record,
            box_config_sha256,
            box_main,
        },
        ENG,
        T0,
    );
    assert_eq!(w.ignored_last(), Invalid::BadReleaseBoxFields);
    // The well-formed one is applied (no alarm) and dev_gate sees its fields.
    let mut w = World::new();
    let r = w.push(ok, ENG, T0);
    let rep = w.verify().unwrap();
    assert!(rep.alarms.is_empty(), "{:?}", rep.alarms);
    assert!(rep.releases[&r].box_main.is_some() && rep.releases[&r].box_config_sha256.is_some());
}

#[test]
fn spec_71_187_release_command_requires_the_box_fields_on_new_box_releases() {
    let imgs = vec![img("box", "b")];
    assert_eq!(
        check_release_box_image(&box_release(b"src", imgs.clone())),
        Err(DevGateRefusal::BoxFields)
    );
    assert_eq!(
        check_release_box_image(&box_release_v2(
            b"src",
            imgs,
            b"cfg",
            bm(b"e", AARCH64, b"i")
        )),
        Ok(())
    );
    assert_eq!(
        check_release_box_image(&svc_release(b"src", pb_images())),
        Ok(())
    );
}

fn nitro_pem() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/aws-nitro-root-g1.pem"
    ))
    .unwrap()
}

fn other_pem() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/capdev-standin-root.pem"
    ))
    .unwrap()
}

#[test]
fn spec_71_185_release_tool_refuses_a_standin_config_off_the_capdev_root() {
    use pb_releaselog::{box_config_refusal, BoxConfigRefusal as R};
    use serde_json::json;
    let fx = |n: &str| {
        std::fs::read_to_string(format!("{}/tests/fixtures/{n}", env!("CARGO_MANIFEST_DIR")))
            .unwrap()
    };
    let amazon = fx("amazon-root-ca-1-4.pem");
    let gate_ca = other_pem(); // stands in for the gate's CA on capdev
    let capdev = capdev_root();
    // The committed release/trust-root.dev.sha256 is STAGING's log: a "dev" NAME never allows it.
    let staging = Hash32(
        std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../release/trust-root.dev.sha256"
        ))
        .unwrap()
        .trim()
        .to_string(),
    );
    assert_ne!(staging, capdev);
    // One shape for every env (FINAL box design); capdev differs only by values.
    let cfg = |root: &Hash32, att_pem: &str, roots_pem: &str| {
        json!({
            "release_log_trust_root_sha256": root.0,
            "attestation": {"root_pem": att_pem},
            "aws": {
                "region": "eu-central-1",
                "kms_host": "kms.eu-central-1.amazonaws.com",
                "iam_host": "iam.amazonaws.com",
                "sealed_bucket_host": "example-sealed.s3.eu-central-1.amazonaws.com",
                "roots_pem": roots_pem
            },
            "listeners": {"orders": {"kind": "vsock", "port": 5001}},
            "outbound": [{"host": "kms.eu-central-1.amazonaws.com", "port": 443, "via": {"kind": "vsock", "port": 8002}}],
            "exchange_proxy": {"kind": "vsock", "port": 8001},
            "ledger": {}
        })
    };
    let refuse = |root: &Hash32, v: &serde_json::Value| {
        box_config_refusal(root, &serde_json::to_vec(v).unwrap())
    };
    let set = |v: &serde_json::Value, ptr: &str, val: serde_json::Value| {
        let mut v = v.clone();
        *v.pointer_mut(ptr).unwrap() = val;
        v
    };
    let del = |v: &serde_json::Value, obj: &str, key: &str| {
        let mut v = v.clone();
        v.pointer_mut(obj)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(key);
        v
    };
    let add = |v: &serde_json::Value, obj: &str, key: &str, val: serde_json::Value| {
        let mut v = v.clone();
        v.pointer_mut(obj)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(key.into(), val);
        v
    };

    let stg = cfg(&staging, &nitro_pem(), &amazon);
    let dev = cfg(&capdev, &other_pem(), &gate_ca);
    assert_eq!(refuse(&staging, &stg), Ok(()));
    assert_eq!(
        refuse(
            &Hash32::of(b"prod"),
            &cfg(&Hash32::of(b"prod"), &nitro_pem(), &amazon)
        ),
        Ok(())
    );
    // FORMATS §71.197: capdev values are allowed only in a dev-log build; without the feature the
    // capdev log is just another log, and its own root is a capdev-only root (refused).
    if cfg!(feature = "dev-log") {
        assert_eq!(refuse(&capdev, &dev), Ok(()));
    } else {
        assert!(matches!(
            refuse(&capdev, &dev),
            Err(R::CapdevRootOffCapdev { .. })
        ));
    }
    // Amazon roots in another order / spacing are the same set.
    let mut parts: Vec<&str> = amazon
        .split_inclusive("-----END CERTIFICATE-----")
        .collect();
    parts.reverse();
    assert_eq!(
        refuse(
            &staging,
            &set(&stg, "/aws/roots_pem", json!(parts.join("\n\n")))
        ),
        Ok(())
    );

    // EVERY log (capdev and staging), each a permanent negative.
    let logs: Vec<(&Hash32, &serde_json::Value)> = if cfg!(feature = "dev-log") {
        vec![(&capdev, &dev), (&staging, &stg)]
    } else {
        vec![(&staging, &stg)]
    };
    for (root, good) in logs {
        let r = |v: serde_json::Value| refuse(root, &v);
        // standin key anywhere
        assert!(matches!(
            r(add(good, "", "standin", json!({}))),
            Err(R::StandinKey { .. })
        ));
        assert!(matches!(
            r(add(good, "/ledger", "Standin", json!(null))),
            Err(R::StandinKey { .. })
        ));
        // log root binding
        assert!(matches!(
            r(del(good, "", "release_log_trust_root_sha256")),
            Err(R::WrongLogRoot { got: None, .. })
        ));
        assert!(matches!(
            r(set(
                good,
                "/release_log_trust_root_sha256",
                json!(Hash32::of(b"x").0)
            )),
            Err(R::WrongLogRoot { .. })
        ));
        // attestation = {root_pem} only
        for (why, v) in [
            ("missing", del(good, "", "attestation")),
            (
                "source",
                add(good, "/attestation", "source", json!("device")),
            ),
            (
                "endpoint",
                add(
                    good,
                    "/attestation",
                    "endpoint",
                    json!("unix:/run/nsm-standin/nsm.sock"),
                ),
            ),
            (
                "null endpoint",
                add(good, "/attestation", "endpoint", json!(null)),
            ),
            ("no root_pem", del(good, "/attestation", "root_pem")),
            (
                "two certs",
                set(
                    good,
                    "/attestation/root_pem",
                    json!(format!("{}{}", nitro_pem(), nitro_pem())),
                ),
            ),
            (
                "garbage",
                set(
                    good,
                    "/attestation/root_pem",
                    json!("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----"),
                ),
            ),
            ("not a string", set(good, "/attestation/root_pem", json!(1))),
            ("not an object", set(good, "/attestation", json!("x"))),
        ] {
            assert!(
                matches!(r(v.clone()), Err(R::AttestationShape { .. })),
                "{why}: {:?}",
                r(v)
            );
        }
        // vsock only, never the TCP form
        for (why, v) in [
            (
                "tcp listener",
                set(
                    good,
                    "/listeners/orders",
                    json!({"kind": "tcp", "addr": "0.0.0.0:5001"}),
                ),
            ),
            (
                "vsock + addr",
                add(good, "/listeners/orders", "addr", json!("0.0.0.0:5001")),
            ),
            (
                "tcp route",
                set(
                    good,
                    "/outbound/0/via",
                    json!({"kind": "tcp", "addr": "aws:4443"}),
                ),
            ),
            (
                "route + addr",
                add(good, "/outbound/0/via", "addr", json!("x:1")),
            ),
            ("no via", del(good, "/outbound/0", "via")),
            (
                "tcp exchange port",
                set(
                    good,
                    "/exchange_proxy",
                    json!({"kind": "tcp", "addr": "x:443"}),
                ),
            ),
            (
                "exchange port + addr",
                add(good, "/exchange_proxy", "addr", json!("x:443")),
            ),
            ("no kind", del(good, "/listeners/orders", "kind")),
        ] {
            assert!(
                matches!(r(v.clone()), Err(R::NotVsock { .. })),
                "{why}: {:?}",
                r(v)
            );
        }
        // aws
        assert_eq!(
            r(add(good, "/aws", "extra_ca_pem", json!(gate_ca))),
            Err(R::ExtraCa)
        );
        for h in [
            "aws",
            "aws:4443",
            "kms.eu-central-1.amazonaws.com.evil.example",
            ".amazonaws.com",
            "x..amazonaws.com",
            "KMS.amazonaws.com",
            "x.amazonaws.com/",
            "",
        ] {
            assert!(
                matches!(
                    r(set(good, "/aws/kms_host", json!(h))),
                    Err(R::NonAmazonEndpoint { .. })
                ),
                "{h:?}"
            );
        }
        assert!(matches!(
            r(add(good, "/aws", "new_host", json!(1))),
            Err(R::NonAmazonEndpoint { .. })
        ));
        for v in [
            del(good, "/aws", "roots_pem"),
            set(good, "/aws/roots_pem", json!("")),
            set(good, "/aws/roots_pem", json!("junk")),
            del(good, "", "aws"),
        ] {
            assert!(
                matches!(r(v.clone()), Err(R::AwsRootsShape { .. })),
                "{:?}",
                r(v)
            );
        }
    }

    // Off capdev only: capdev roots, attestation root, TLS root set.
    for root in [
        staging.clone(),
        Hash32::of(b"prod"),
        Hash32::of(b"anything"),
    ] {
        let good = cfg(&root, &nitro_pem(), &amazon);
        let r = |v: serde_json::Value| refuse(&root, &v);
        assert_eq!(
            r(set(&good, "/attestation/root_pem", json!(other_pem()))),
            Err(R::AttestationRootOffCapdev)
        );
        let three: String = amazon
            .split_inclusive("-----END CERTIFICATE-----")
            .take(3)
            .collect();
        for bad in [
            gate_ca.clone(),
            three,
            format!("{amazon}\n{}", other_pem()),
            format!("{amazon}\n{}", nitro_pem()),
        ] {
            assert_eq!(
                r(set(&good, "/aws/roots_pem", json!(bad))),
                Err(R::AwsRootsOffCapdev)
            );
        }
        let first: String = amazon
            .split_inclusive("-----END CERTIFICATE-----")
            .next()
            .unwrap()
            .into();
        assert_eq!(
            r(set(
                &good,
                "/aws/roots_pem",
                json!(format!("{amazon}\n{first}"))
            )),
            Err(R::AwsRootsOffCapdev),
            "duplicate"
        );
        for c in [
            capdev.0.to_uppercase(),
            "7606E40948475B72B289C17532D0037F180BE95B6F3691E492354EC771EDBD48".into(),
        ] {
            for ledger in [
                json!({"roots": [format!("sha256:{c}")]}),
                json!({ c.clone(): true }),
            ] {
                assert!(matches!(
                    r(set(&good, "/ledger", ledger)),
                    Err(R::CapdevRootOffCapdev { .. })
                ));
            }
        }
        // dev's values under this root: refused
        assert!(refuse(&root, &cfg(&root, &other_pem(), &gate_ca)).is_err());
    }
    assert_eq!(box_config_refusal(&capdev, b"[1]"), Err(R::NotAnObject));
    assert_eq!(
        box_config_refusal(&staging, b"not json"),
        Err(R::NotAnObject)
    );
}

/// User rule 2026-12-12: no stand-in code in any build; dev and AWS run identical code.
#[test]
fn user_rule_box_main_features_identical_and_never_standin() {
    use pb_releaselog::{box_main_matches, has_standin_feature, BoxMainRule};
    let aws = bm(b"exe-a", AARCH64, b"inputs");
    let dev = bm(b"exe-x", X86_64, b"inputs");
    assert!(box_main_matches(BoxMainRule::SameSourceTwoArch, &aws, &dev));
    let mut dev_more = dev.clone();
    dev_more.features = vec!["local-standin".into(), "nitro".into()];
    assert!(has_standin_feature(&dev_more));
    assert!(!box_main_matches(
        BoxMainRule::SameSourceTwoArch,
        &aws,
        &dev_more
    ));
    let mut dev_other = dev.clone();
    dev_other.features = vec!["debug".into(), "nitro".into()];
    assert!(!box_main_matches(
        BoxMainRule::SameSourceTwoArch,
        &aws,
        &dev_other
    ));
    let mut both = aws.clone();
    both.features = vec!["StandIn-x".into()];
    let mut both_dev = dev.clone();
    both_dev.features = both.features.clone();
    assert!(!box_main_matches(
        BoxMainRule::SameSourceTwoArch,
        &both,
        &both_dev
    ));
    assert!(!box_main_matches(
        BoxMainRule::SameBinary,
        &both,
        &both.clone()
    ));
}

#[test]
fn user_rule_standin_feature_refused_at_create_replay_and_gate() {
    let mut sf = bm(b"e", AARCH64, b"inputs");
    sf.features = vec!["local-standin".into(), "nitro".into()];
    // create time
    assert_eq!(
        check_release_box_image(&box_release_v2(
            b"src",
            vec![img("box", "b")],
            b"cfg",
            sf.clone()
        )),
        Err(DevGateRefusal::StandinFeature)
    );
    // replay: release and dev_passed
    let mut w = World::new();
    w.push(
        box_release_v2(b"src", vec![img("box", "b")], b"cfg", sf.clone()),
        ENG,
        T0,
    );
    assert_eq!(w.ignored_last(), Invalid::BadReleaseBoxFields);
    let mut w = World::new();
    w.push(
        dev_passed_v2(b"src", dev13_images("b"), Some(sf.clone())),
        KD,
        T0,
    );
    assert!(matches!(w.ignored_last(), Invalid::BadDevPassed { .. }));
    // features must be sorted + unique
    let mut unsorted = bm(b"e", AARCH64, b"inputs");
    unsorted.features = vec!["nitro".into(), "aaa".into()];
    let mut w = World::new();
    w.push(
        box_release_v2(b"src", vec![img("box", "b")], b"cfg", unsorted),
        ENG,
        T0,
    );
    assert_eq!(w.ignored_last(), Invalid::BadReleaseBoxFields);
    // gate: dev tested identical features → admitted; different features → BoxMainMismatch
    let mut w = World::new();
    let d = w.push(
        dev_passed_v2(
            b"src",
            dev13_images("dev-box"),
            Some(bm(b"x", X86_64, b"inputs")),
        ),
        KD,
        T0,
    );
    let r = w.push(
        box_release_v2(
            b"src",
            dev13_images("stg-box"),
            b"cfg",
            bm(b"a", AARCH64, b"inputs"),
        ),
        ENG,
        T0 + 1,
    );
    assert_eq!(w.verify().unwrap().dev_gate(r), Ok(d));
    let mut extra = bm(b"a", AARCH64, b"inputs");
    extra.features = vec!["debug".into(), "nitro".into()];
    let r2 = w.push(
        box_release_v2(b"src", dev13_images("stg-box"), b"cfg", extra),
        ENG,
        T0 + 2,
    );
    assert_eq!(
        w.verify().unwrap().dev_gate(r2),
        Err(DevGateRefusal::BoxMainMismatch)
    );
}

// ---------------------------------------------------------------------------------------------
// FORMATS §71.205: box_config_sha256 / box_main REQUIRED on every box release past the log's pinned
// ceiling (staging 44, capdev 24, every other log 0). Each negative with a positive anchor.

#[test]
fn spec_71_205_ceilings_are_pinned_per_trust_root() {
    use pb_releaselog::{box_fields_ceiling, STAGING_TRUST_ROOT};
    assert_eq!(box_fields_ceiling(&Hash32(STAGING_TRUST_ROOT.into())), 44);
    // The capdev ceiling exists only in a dev-log build (FORMATS §71.197).
    let want = if cfg!(feature = "dev-log") { 24 } else { 0 };
    assert_eq!(box_fields_ceiling(&capdev_root()), want);
    // Prod, a test log, any other log: always required.
    for other in [
        "00".repeat(32),
        "ab".repeat(32),
        STAGING_TRUST_ROOT.to_uppercase(),
    ] {
        assert_eq!(box_fields_ceiling(&Hash32(other.clone())), 0, "{other}");
    }
    // The staging root is the committed trust-root file's.
    assert_eq!(
        include_str!("../../../release/trust-root.dev.sha256").trim_end(),
        STAGING_TRUST_ROOT
    );
}

#[test]
fn spec_71_205_box_release_without_the_fields_past_the_ceiling_is_refused() {
    // Positive anchor: the same release WITH the fields applies.
    let mut w = World::new();
    let r = w.push(release_body(Some(pcrs(PCR_A))), ENG, T0);
    assert!(w.verify().unwrap().releases.contains_key(&r));
    // A release with PCRs (no `box` image named) or with a `box` image (no PCRs) is a box release.
    let mut box_img_only = svc_release(b"src", vec![img("box", "b")]);
    if let EntryBody::Release { pcrs, .. } = &mut box_img_only {
        assert!(pcrs.is_none());
    }
    let mut pcrs_only = release_version("2.0.0", None);
    if let EntryBody::Release { pcrs: p, .. } = &mut pcrs_only {
        *p = Some(pcrs(PCR_A));
    }
    for (why, body) in [
        ("pcrs, no fields", pcrs_only),
        ("box image, no fields", box_img_only),
    ] {
        let mut w = World::new();
        let seq = w.push(body, ENG, T0);
        assert_eq!(
            w.ignored_last(),
            Invalid::BoxFieldsMissing { seq, ceiling: 0 },
            "{why}"
        );
        assert!(!w.verify().unwrap().releases.contains_key(&seq), "{why}");
    }
    // A services release (no PCRs, no box image) needs neither.
    let mut w = World::new();
    let s = w.push(svc_release(b"src", pb_images()), ENG, T0);
    assert!(w.verify().unwrap().releases.contains_key(&s));
}

#[test]
fn spec_71_205_wrong_length_config_hash_is_refused() {
    let good = box_release_v2(
        b"src",
        vec![img("box", "b")],
        b"cfg",
        bm(b"e", AARCH64, b"i"),
    );
    let mut w = World::new();
    let r = w.push(good.clone(), ENG, T0);
    assert!(w.verify().unwrap().releases.contains_key(&r));
    for bad in [
        "ab".repeat(31),
        "ab".repeat(33),
        "AB".repeat(32),
        String::new(),
    ] {
        let mut body = good.clone();
        if let EntryBody::Release {
            box_config_sha256, ..
        } = &mut body
        {
            *box_config_sha256 = Some(Hash32(bad.clone()));
        }
        let mut w = World::new();
        w.push(body, ENG, T0);
        assert_eq!(w.ignored_last(), Invalid::BadReleaseBoxFields, "{bad:?}");
    }
}

#[test]
fn spec_71_205_unknown_extra_release_field_is_refused() {
    let good = box_release_v2(
        b"src",
        vec![img("box", "b")],
        b"cfg",
        bm(b"e", AARCH64, b"i"),
    );
    let mut w0 = World::new();
    let e = w0.make(good, ENG);
    for (path, field) in [("body", "box_config_sha512"), ("body.box_main", "debug")] {
        let mut v = serde_json::to_value(&e).unwrap();
        let obj = if path == "body" {
            v["body"].as_object_mut().unwrap()
        } else {
            v["body"]["box_main"].as_object_mut().unwrap()
        };
        obj.insert(field.into(), serde_json::json!("x"));
        let mut w = World::new();
        w.push_bytes(serde_json::to_vec(&v).unwrap(), T0);
        assert!(
            matches!(w.ignored_last(), Invalid::Unparseable { .. }),
            "{path}.{field}"
        );
    }
    // Positive anchor: the unmodified entry applies (in the log it was signed for).
    w0.push_entry(&e, T0);
    assert_eq!(w0.verify().unwrap().head_seq, 2);
}

/// The capdev release-log root (test code only; no shipped crate holds it, FORMATS §71.197).
fn capdev_root() -> Hash32 {
    Hash32(
        std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../release/trust-root.capdev.sha256"
        ))
        .unwrap()
        .trim()
        .to_string(),
    )
}

#[test]
fn spec_71_197_capdev_roots_are_known_only_by_fingerprint() {
    use pb_releaselog::{is_capdev_root, is_dev_log, CAPDEV_ROOT_FINGERPRINTS};
    let c = capdev_root();
    assert_eq!(Hash32::of(c.0.as_bytes()).0, CAPDEV_ROOT_FINGERPRINTS[0]);
    assert!(is_capdev_root(&c.0) && is_capdev_root(&c.0.to_uppercase()));
    assert!(is_capdev_root(
        "7606e40948475b72b289c17532d0037f180be95b6f3691e492354ec771edbd48"
    ));
    assert!(!is_capdev_root(pb_releaselog::STAGING_TRUST_ROOT));
    assert!(!is_capdev_root(&c.0[..63]));
    assert_eq!(is_dev_log(&c), cfg!(feature = "dev-log"));
    assert!(!is_dev_log(&Hash32(
        pb_releaselog::STAGING_TRUST_ROOT.into()
    )));
}

#[test]
fn spec_71_197_a_build_without_dev_log_refuses_the_capdev_log() {
    // The capdev log's real entry 1 (its hash IS the capdev root): no dev-log, nothing is read.
    let e1 = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/capdev-entry-1.json"
    ))
    .unwrap();
    let root = capdev_root();
    assert_eq!(
        Hash32::of(&e1),
        root,
        "the fixture is the capdev log's entry 1"
    );
    let log = vec![stored(1, e1, T0)];
    let rep = pb_releaselog::verify_log(&log, &root);
    if cfg!(feature = "dev-log") {
        // Positive anchor (dev-log build): the capdev log reads.
        assert_eq!(rep.unwrap().head_seq, 1);
    } else {
        assert!(
            rep.is_err(),
            "a build without dev-log must not read the capdev log"
        );
    }
}

#[test]
fn spec_71_197_a_box_release_listing_dev_log_is_refused_off_the_capdev_log() {
    // Positive anchor: the nitro build applies.
    let mut w = World::new();
    let ok = w.push(
        box_release_v2(
            b"src",
            vec![img("box", "b")],
            b"cfg",
            bm(b"e", AARCH64, b"i"),
        ),
        ENG,
        T0,
    );
    assert!(w.verify().unwrap().releases.contains_key(&ok));
    for feats in [vec!["dev-log"], vec!["dev-log", "nitro"]] {
        let mut b = bm(b"e", AARCH64, b"i");
        b.features = feats.iter().map(|f| f.to_string()).collect();
        let mut w = World::new();
        w.push(
            box_release_v2(b"src", vec![img("box", "b")], b"cfg", b),
            ENG,
            T0,
        );
        assert_eq!(w.ignored_last(), Invalid::DevLogOffCapdev, "{feats:?}");
    }
}

// FORMATS §71.205 + §71.160 l.2135: SWITCH needs a field-bearing rollback target, or none (retired by a signed
// BoxVersion off_switch).
fn activate_version(w: &mut World, pcr0: &str, at: i64) -> (u64, u64) {
    let r = w.push(release_body(Some(pcrs(pcr0))), ENG, at);
    w.push(
        EntryBody::StagingPassed {
            release_seq: r,
            report_sha256: Hash32::of(b"r"),
        },
        &["staging-runner"],
        at,
    );
    let a = w.push(
        EntryBody::Activation {
            release_seq: r,
            pcr0: pcr0.into(),
            fast_lane: false,
            reason: None,
        },
        &["manager-1", "manager-2"],
        at + FOURTEEN_DAYS_MS,
    );
    (r, a)
}

#[test]
fn spec_71_205_switch_needs_a_signed_config_rollback_target() {
    use pb_releaselog::RollbackRefusal;
    let old = "b2".repeat(48);
    // The old version, then the new one (PCR_A), both activated.
    let base = || {
        let mut w = World::new();
        let (old_rel, old_act) = activate_version(&mut w, &old, T0);
        activate_version(&mut w, PCR_A, T0 + 2 * FOURTEEN_DAYS_MS);
        (w, old_rel, old_act)
    };
    let (w, old_rel, old_act) = base();
    let rep = w.verify().unwrap();
    // Positive: the previous version's release signs its config.
    assert_eq!(
        rep.rollback_target(PCR_A),
        Ok(Some(old_act)),
        "{:?}",
        rep.alarms
    );
    // Negative: a pre-ceiling previous release (no signed config) is no rollback target.
    let mut pre = rep.clone();
    pre.releases.get_mut(&old_rel).unwrap().box_config_sha256 = None;
    assert_eq!(
        pre.rollback_target(PCR_A),
        Err(RollbackRefusal::UnsignedConfig {
            pcr0: old.clone(),
            activation_seq: old_act,
            release_seq: old_rel,
        })
    );
    // The re-signed rollback Release for the old box (same PCRs, signs its config), activated: works,
    // even when signed after the new version's activation.
    let (mut w2, _, _) = base();
    let (_, resigned_act) = activate_version(&mut w2, &old, T0 + 4 * FOURTEEN_DAYS_MS);
    let mut rep2 = w2.verify().unwrap();
    rep2.releases.get_mut(&old_rel).unwrap().box_config_sha256 = None;
    assert_eq!(rep2.rollback_target(PCR_A), Ok(Some(resigned_act)));
    // Retired by a signed BoxVersion off_switch: explicitly no rollback target.
    let (mut w3, _, _) = base();
    box_off(&mut w3, &old, T0 + 4 * FOURTEEN_DAYS_MS);
    let mut rep3 = w3.verify().unwrap();
    rep3.releases.get_mut(&old_rel).unwrap().box_config_sha256 = None;
    assert_eq!(rep3.rollback_target(PCR_A), Ok(None));
    // The version switched to must itself be activated and on.
    assert_eq!(
        rep.rollback_target(&"c3".repeat(48)),
        Err(RollbackRefusal::NotActivated {
            pcr0: "c3".repeat(48)
        })
    );
}

// ---------- an entry this build cannot read: genuine (stop), one key (alarm), or junk (no-op) ----------

/// The canonical bytes of the next entry after `change` made it something this build does not parse,
/// signed over those exact bytes as a newer writer would sign it.
fn future(
    w: &World,
    body: EntryBody,
    change: impl Fn(&mut serde_json::Value),
    signers: &[&str],
) -> Vec<u8> {
    let mut raw = serde_json::to_value(w.make(body, &[])).unwrap();
    change(&mut raw);
    sign_raw(w, raw, signers)
}

fn sign_raw(w: &World, mut raw: serde_json::Value, signers: &[&str]) -> Vec<u8> {
    raw["signatures"] = serde_json::json!([]);
    let msg = canonical_bytes(&raw).unwrap();
    let sigs: Vec<EntrySignature> = signers.iter().map(|id| w.by(id).sign(&msg)).collect();
    raw["signatures"] = serde_json::to_value(sigs).unwrap();
    let bytes = canonical_bytes(&raw).unwrap();
    assert!(
        !matches!(parse_entry(&bytes), Ok(e) if e.v == FORMAT_VERSION),
        "the test entry must not be readable"
    );
    bytes
}

fn new_field(raw: &mut serde_json::Value) {
    raw["body"]["a_later_field"] = serde_json::json!("x");
}

fn new_kind(raw: &mut serde_json::Value) {
    raw["body"] = serde_json::json!({"kind": "a_later_kind", "n": 1});
}

/// The replay stops as "reader too old"; returns the seq it stopped at.
fn too_old(w: &World) -> u64 {
    match w.verify() {
        Err(ReplayError::Paused(Pause::ReaderTooOld { seq, .. })) => seq,
        other => panic!("expected reader too old, got {other:?}"),
    }
}

#[test]
fn a_genuine_entry_this_build_cannot_read_stops_the_reader() {
    type Change = fn(&mut serde_json::Value);
    let cases: [(&str, Change, [&str; 2]); 6] = [
        (
            "new field, 2 engineers",
            new_field,
            ["engineer-1", "engineer-2"],
        ),
        (
            "new field, ML-DSA + Ed25519",
            new_field,
            ["engineer-1", "engineer-3"],
        ),
        (
            "new field, 2 managers",
            new_field,
            ["manager-1", "manager-2"],
        ),
        (
            "new kind, 2 engineers",
            new_kind,
            ["engineer-1", "engineer-2"],
        ),
        ("new kind, 2 managers", new_kind, ["manager-2", "manager-3"]),
        (
            "new top-level field",
            |r| r["later"] = serde_json::json!(1),
            ["engineer-1", "engineer-2"],
        ),
    ];
    for (name, change, signers) in cases {
        let mut w = World::new();
        let mut v = w.replay();
        let bytes = future(&w, release_body(None), change, &signers);
        w.push_bytes(bytes, T0);
        assert_eq!(too_old(&w), 2, "{name}");
        // An incremental reader (the box): not fresh, nothing to act on, the position unchanged, and the
        // same answer every time it looks.
        assert_eq!(v.push(&end_of_log(2)).unwrap().outcome, Outcome::EndOfLog);
        assert!(v.is_fresh() && v.switched_off().is_some(), "{name}");
        for _ in 0..3 {
            let p = v.push(&w.log[1]).unwrap_err();
            assert!(
                matches!(&p, Pause::ReaderTooOld { seq: 2, .. }),
                "{name}: {p:?}"
            );
            assert!(p.to_string().starts_with("reader too old: "), "{name}: {p}");
            assert!(!v.is_fresh(), "{name}");
            assert!(v.switched_off().is_none(), "{name}");
            assert_eq!(v.head().unwrap().0, 1, "{name}");
            assert_eq!(v.next_key(), entry_key(2), "{name}");
        }
    }
}

#[test]
fn an_off_switch_after_an_unreadable_genuine_entry_is_never_silently_missed() {
    let mut w = World::new();
    let later = future(
        &w,
        release_body(None),
        new_field,
        &["engineer-1", "engineer-2"],
    );
    let later_hash = Hash32::of(&later);
    w.push_bytes(later, T0);
    // A newer writer chains the off switch onto it: this build can parse it, but it is not next here.
    let mut off_switch = LogEntry {
        log_id: w.log_id.clone(),
        ..entry(3, Some(later_hash), off(SwitchScope::All))
    };
    w.resign(&mut off_switch, &["watcher-off"]);
    w.push_entry(&off_switch, T0);
    // Not a report that says nothing is switched off: no report at all.
    assert_eq!(too_old(&w), 2);
    let mut v = LogVerifier::new(w.trust_root());
    v.push(&w.log[0]).unwrap();
    assert!(v.push(&w.log[1]).is_err());
    assert!(matches!(v.push(&w.log[2]), Err(Pause::WrongKey { .. })));
    assert!(v.switched_off().is_none() && !v.is_fresh());
}

#[test]
fn an_unreadable_entry_signed_by_too_few_keys_alarms_but_never_stops_the_log() {
    // One key, whatever its role, or two keys that are neither 2 engineers nor 2 managers.
    let one_off = || off(SwitchScope::All);
    for (body, signers) in [
        (release_body(None), &["engineer-1"][..]),
        (release_body(None), &["manager-1"]),
        (release_body(None), &["engineer-1", "manager-1"]),
        (release_body(None), &["staging-runner"]),
        (release_body(None), &["dev-runner"]),
        (release_body(None), &["staging-runner", "dev-runner"]),
        (release_body(None), &["watcher-off"]),
        (one_off(), &["watcher-off"]),
        (one_off(), &["engineer-1"]),
    ] {
        let mut w = World::new();
        let bytes = future(&w, body, new_field, signers);
        w.push_bytes(bytes, T0);
        let rep = w.verify().unwrap();
        assert_eq!(rep.head_seq, 1, "{signers:?}");
        assert!(
            matches!(
                rep.alarms.as_slice(),
                [Alarm {
                    key: 2,
                    kind: AlarmKind::UnreadableSigned {
                        seq: 2,
                        reason: Invalid::Unparseable { .. }
                    },
                    ..
                }]
            ),
            "{signers:?}: {:?}",
            rep.alarms
        );
        assert!(rep.alarms[0]
            .to_string()
            .contains("signed by a key in force"));
        // Still a no-op: the next valid entry lands on the same head.
        assert_eq!(
            w.push(release_body(None), &["engineer-1", "engineer-2"], T0),
            2
        );
        assert_eq!(w.verify().unwrap().head_seq, 2, "{signers:?}");
    }
}

#[test]
fn an_unreadable_entry_without_valid_signatures_is_junk() {
    let junk = |w: &World, name: &str| {
        assert!(
            matches!(
                w.ignored_last(),
                Invalid::Unparseable { .. } | Invalid::NonCanonical
            ),
            "{name}"
        );
        let rep = w.verify().unwrap();
        assert!(
            matches!(rep.alarms.last().unwrap().kind, AlarmKind::Ignored { .. }),
            "{name}"
        );
    };
    let two = ["engineer-1", "engineer-2"];
    let mut w = World::new();
    let unsigned = future(&w, release_body(None), new_field, &[]);
    w.push_bytes(unsigned, T0);
    junk(&w, "unsigned");
    let twice = future(
        &w,
        release_body(None),
        new_field,
        &["engineer-1", "engineer-1"],
    );
    w.push_bytes(twice, T0);
    junk(&w, "the same key twice");
    // Changed after signing: the signatures cover the part this build does not understand.
    let good = future(&w, release_body(None), new_field, &two);
    let text = String::from_utf8(good.clone()).unwrap();
    let changed = text.replace(r#""a_later_field":"x""#, r#""a_later_field":"y""#);
    assert_ne!(changed, text);
    w.push_bytes(changed.into_bytes(), T0);
    junk(&w, "changed after signing");
    // Not the canonical bytes: anyone can re-encode a genuine entry.
    w.push_bytes([good.as_slice(), b" "].concat(), T0);
    junk(&w, "re-encoded");
    // Signed by two strangers who use members' names.
    let other = World::new();
    let mut raw: serde_json::Value = serde_json::from_slice(&good).unwrap();
    raw["signatures"] = serde_json::json!([]);
    w.push_bytes(sign_raw(&other, raw, &two), T0);
    junk(&w, "unknown keys");
    // Without a full-object checksum every reader skips it, newer ones too.
    let mut se = stored(w.next_k(), good, T0);
    se.full_object_checksum = false;
    w.log.push(se);
    assert_eq!(w.ignored_last(), Invalid::MissingChecksum);
    assert_eq!(w.push(release_body(None), &two, T0), 2);
    assert_eq!(w.verify().unwrap().head_seq, 2);
}

#[test]
fn an_unreadable_entry_signed_by_a_removed_key_is_junk() {
    let mut w = World::new();
    let old_e2 = Signer {
        id: "engineer-2".into(),
        role: Role::Engineer,
        kp: match &w.s[1].kp {
            Kp::Ml(_) => Kp::Ml(PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap()),
            Kp::Ed(_) => unreachable!(),
        },
    };
    let mut members = w.members();
    members[1] = old_e2.member();
    w.push(
        EntryBody::KeySet {
            set_version: 2,
            members,
        },
        &["manager-1", "manager-2"],
        T0,
    );
    // engineer-2's first key still signs here, but the key set in force has the new one.
    let bytes = future(
        &w,
        release_body(None),
        new_field,
        &["engineer-1", "engineer-2"],
    );
    w.push_bytes(bytes, T0);
    assert!(matches!(w.ignored_last(), Invalid::Unparseable { .. }));
    // With the new key it is genuine.
    w.s[1] = old_e2;
    let bytes = future(
        &w,
        release_body(None),
        new_field,
        &["engineer-1", "engineer-2"],
    );
    w.push_bytes(bytes, T0);
    assert_eq!(too_old(&w), 3);
}

#[test]
fn an_unreadable_entry_that_is_not_next_in_the_chain_never_stops_the_log() {
    let two = ["engineer-1", "engineer-2"];
    let mut w = World::new();
    let replay = future(&w, release_body(None), new_field, &two); // for seq 2, published late
    w.push(release_body(None), &two, T0);
    w.push_bytes(replay, T0);
    assert!(
        matches!(w.ignored_last(), Invalid::Unparseable { .. }),
        "a used seq"
    );
    for (name, change) in [
        (
            "ahead",
            (|r: &mut serde_json::Value| {
                new_field(r);
                r["seq"] = serde_json::json!(9);
            }) as fn(&mut serde_json::Value),
        ),
        ("wrong prev_hash", |r| {
            new_field(r);
            r["prev_hash"] = serde_json::json!("0".repeat(64));
        }),
        ("no prev_hash", |r| {
            new_field(r);
            r["prev_hash"] = serde_json::Value::Null;
        }),
        ("another log", |r| {
            new_field(r);
            r["log_id"] = serde_json::json!("1".repeat(64));
        }),
    ] {
        let bytes = future(&w, release_body(None), change, &two);
        w.push_bytes(bytes, T0);
        assert!(
            matches!(w.ignored_last(), Invalid::Unparseable { .. }),
            "{name}"
        );
    }
    assert_eq!(w.push(release_body(None), &two, T0), 3);
    assert_eq!(w.verify().unwrap().head_seq, 3);
}

// ---------- not fresh after an unreadable entry too few keys signed ----------

/// An incremental reader at the end of the log.
fn at_end(w: &World) -> LogVerifier {
    let mut v = w.replay();
    v.push(&w.end()).unwrap();
    v
}

#[test]
fn an_unreadable_entry_of_one_key_leaves_the_view_unsettled_until_two_keys_void_it() {
    let two = ["engineer-1", "engineer-2"];
    for signers in [
        &["engineer-1"][..],
        &["watcher-off"],
        &["engineer-1", "manager-1"],
    ] {
        let mut w = World::new();
        w.push_bytes(future(&w, off(SwitchScope::All), new_field, &[]), T0);
        assert!(at_end(&w).is_fresh(), "junk unsettles nothing");
        let bad = future(&w, off(SwitchScope::All), new_field, signers);
        w.push_bytes(bad.clone(), T0);
        let v = at_end(&w);
        assert_eq!(v.unsettled(), Some(2), "{signers:?}");
        assert!(!v.is_fresh() && v.switched_off().is_none());
        assert!(!v.on_switch_after(&SwitchScope::All, 0));
        assert!(!w.verify().unwrap().fresh);
        // Still no stop: entries after it are read. One that applies with one key clears nothing...
        let revoke = |id: &str| EntryBody::ServerRevoke {
            server_id: id.into(),
        };
        w.push(revoke("a"), &["engineer-1"], T0);
        assert_eq!(at_end(&w).head().unwrap().0, 2);
        assert_eq!(at_end(&w).unsettled(), Some(2), "{signers:?}");
        // ...nor does one two keys signed that does not apply...
        w.push_bytes(b"{}".to_vec(), T0);
        let mut ahead = w.make(revoke("b"), &[]);
        ahead.seq += 1;
        w.resign(&mut ahead, &two);
        w.push_entry(&ahead, T0);
        assert_eq!(at_end(&w).unsettled(), Some(2), "{signers:?}");
        // ...nor one that applies but does not name it: its signers may never have seen it...
        w.push(revoke("b"), &two, T0);
        assert_eq!(at_end(&w).unsettled(), Some(2), "{signers:?}");
        // ...a void_entry does, on a later head too: one key cannot stop the readers for good.
        w.push(void(Hash32::of(&bad)), &two, T0);
        let v = at_end(&w);
        assert_eq!(v.unsettled(), None, "{signers:?}");
        assert!(v.is_fresh() && w.verify().unwrap().fresh);
        // The alarm stays.
        let rep = w.verify().unwrap();
        assert!(rep
            .alarms
            .iter()
            .any(|a| matches!(a.kind, AlarmKind::UnreadableSigned { seq: 2, .. })));
    }
}

fn void(stored_sha256: Hash32) -> EntryBody {
    EntryBody::VoidEntry {
        stored_sha256,
        reason: "a stolen key".into(),
    }
}

#[test]
fn a_void_entry_settles_what_its_signers_could_see_and_no_more() {
    let two = ["manager-1", "manager-2"];
    let mut w = World::new();
    let bad: Vec<Vec<u8>> = ["engineer-1", "engineer-2", "engineer-3"]
        .iter()
        .map(|id| future(&w, off(SwitchScope::All), new_field, &[id]))
        .collect();
    for b in &bad {
        w.push_bytes(b.clone(), T0);
    }
    // Signed when only the first two were there.
    w.push(void(Hash32::of(&bad[1])), &two, T0);
    assert_eq!(
        at_end(&w).unsettled(),
        Some(2),
        "the third was not known to them"
    );
    w.push(void(Hash32::of(&bad[2])), &two, T0);
    assert!(at_end(&w).is_fresh());
    // Copies of one unreadable entry are one: anyone can store them.
    let again = future(&w, off(SwitchScope::All), new_field, &["engineer-1"]);
    for _ in 0..3 {
        w.push_bytes(again.clone(), T0);
    }
    w.push(void(Hash32::of(&again)), &two, T0);
    assert!(at_end(&w).is_fresh());
    // A copy of a valid entry did not apply, but it cannot be voided.
    let valid = w.log[0].bytes.clone().unwrap();
    w.push_bytes(valid.clone(), T0);
    w.push(void(Hash32::of(&valid)), &two, T0);
    assert!(
        matches!(w.ignored_last(), Invalid::BadVoidEntry { reason } if reason.contains("valid entry"))
    );
}

#[test]
fn an_entry_chained_onto_the_unreadable_one_does_not_settle_the_view() {
    // The unreadable entry was genuine, and the signers went on from it: this reader must stay stopped.
    let mut w = World::new();
    let later = future(&w, off(SwitchScope::All), new_field, &["watcher-off"]);
    let later_hash = Hash32::of(&later);
    w.push_bytes(later, T0);
    let mut next = LogEntry {
        log_id: w.log_id.clone(),
        ..entry(3, Some(later_hash), release_body(None))
    };
    w.resign(&mut next, &["engineer-1", "engineer-2"]);
    w.push_entry(&next, T0);
    let v = at_end(&w);
    assert_eq!((v.unsettled(), v.head().unwrap().0), (Some(2), 1));
    assert!(!v.is_fresh());
}

// ---------- integration entries ----------

fn integration(exchange: Exchange, api: &str) -> EntryBody {
    use pb_formats::integration::*;
    EntryBody::Integration {
        integration: Box::new(Integration {
            exchange,
            hosts: vec![IntegrationHost {
                api: api.into(),
                private_stream: None,
                tls_roots: vec![B64u::encode(&[0x30, 1, 1])],
            }],
            settle_window_ms: 15_000,
            recv_window_ms: Some(5_000),
            not_definite: vec!["10001".into()],
            refuse_permissions: vec!["withdraw".into()],
        }),
    }
}

fn integrate(integration_seq: u64, fast_lane: bool, reason: Option<&str>) -> EntryBody {
    EntryBody::IntegrationActivation {
        integration_seq,
        fast_lane,
        reason: reason.map(Into::into),
    }
}

impl World {
    /// An integration entry that staging passed; returns its seq.
    fn integration_staged(&mut self, exchange: Exchange, api: &str, at: i64) -> u64 {
        let i = self.push(
            integration(exchange, api),
            &["engineer-1", "engineer-2"],
            at,
        );
        self.push(
            EntryBody::StagingPassed {
                release_seq: i,
                report_sha256: Hash32::of(b"report"),
            },
            &["staging-runner"],
            at + DAY,
        );
        i
    }
    /// For a fund that accepts the fast lane: the newest activation.
    fn in_force(&self, exchange: Exchange) -> Option<String> {
        let v = at_end(self);
        let i = v.integration(exchange, true, None)?;
        assert_eq!(
            self.verify().unwrap().integrations[&exchange].last(),
            Some(&i)
        );
        Some(i.integration.hosts[0].api.clone())
    }
}

#[test]
fn an_integration_takes_effect_only_once_activated_like_a_release() {
    let managers = ["manager-1", "manager-2"];
    let all = ["engineer-1", "engineer-2", "manager-1", "manager-2"];
    let mut w = World::new();
    let i = w.integration_staged(Exchange::Bybit, "api.one.example", T0);
    assert_eq!(
        w.in_force(Exchange::Bybit),
        None,
        "published, not activated"
    );
    w.push(
        integrate(i, false, None),
        &managers,
        T0 + FOURTEEN_DAYS_MS - 1,
    );
    assert!(matches!(w.ignored_last(), Invalid::TooEarly { .. }));
    w.push(integrate(i, true, None), &all, T0 + 2 * DAY);
    assert_eq!(w.ignored_last(), Invalid::FastLaneNoReason);
    w.push(integrate(i, true, Some("why")), &managers, T0 + 2 * DAY);
    assert!(is_threshold(w.ignored_last()));
    w.push(
        integrate(i, false, None),
        &["engineer-1", "engineer-2"],
        T0 + FOURTEEN_DAYS_MS,
    );
    assert!(is_threshold(w.ignored_last()));
    w.push(integrate(i, false, None), &managers, T0 + FOURTEEN_DAYS_MS);
    assert_eq!(
        w.in_force(Exchange::Bybit).as_deref(),
        Some("api.one.example")
    );
    assert_eq!(w.in_force(Exchange::Okx), None, "another exchange");

    // The fast lane, for a newer one; the newest activation wins, and only for its exchange.
    let o = w.integration_staged(Exchange::Okx, "www.okx.example", T0 + 20 * DAY);
    w.push(integrate(o, true, Some("why")), &all, T0 + 21 * DAY);
    let b = w.integration_staged(Exchange::Bybit, "api.two.example", T0 + 22 * DAY);
    w.push(integrate(b, true, Some("why")), &all, T0 + 23 * DAY);
    assert_eq!(
        w.in_force(Exchange::Bybit).as_deref(),
        Some("api.two.example")
    );
    assert_eq!(
        w.in_force(Exchange::Okx).as_deref(),
        Some("www.okx.example")
    );
    // It activates no box version and changes no allow-list entry.
    let rep = w.verify().unwrap();
    assert!(rep.activations.is_empty() && rep.pcr0_allow_list().entries.is_empty());
}

/// `integration` with these hosts, each with these roots (one byte each).
fn with_hosts(hosts: &[(&str, &[u8])]) -> EntryBody {
    let EntryBody::Integration { mut integration } = integration(Exchange::Bybit, "x.example")
    else {
        unreachable!()
    };
    integration.hosts = hosts
        .iter()
        .map(|(api, roots)| {
            let mut d: Vec<Vec<u8>> = roots.iter().map(|r| vec![0x30, 1, *r]).collect();
            d.sort_by_key(|x| Hash32::of(x).0);
            pb_formats::integration::IntegrationHost {
                api: (*api).into(),
                private_stream: None,
                tls_roots: d.iter().map(|x| B64u::encode(x)).collect(),
            }
        })
        .collect();
    EntryBody::Integration { integration }
}

#[test]
fn for_a_fund_without_the_fast_lane_tightening_is_immediate_and_loosening_waits_14_days() {
    let managers = ["manager-1", "manager-2"];
    let all = ["engineer-1", "engineer-2", "manager-1", "manager-2"];
    let e = Exchange::Bybit;
    let mut w = World::new();
    let fast = |w: &mut World, body: EntryBody, at: i64| {
        let i = w.push(body, &["engineer-1", "engineer-2"], at);
        let passed = EntryBody::StagingPassed {
            release_seq: i,
            report_sha256: Hash32::of(b"report"),
        };
        w.push(passed, &["staging-runner"], at);
        w.push(integrate(i, true, Some("why")), &all, at);
        i
    };
    // (host, number of roots) for such a fund.
    let slow = |w: &World, now: Option<i64>| -> Option<Vec<(String, usize)>> {
        let i = at_end(w).integration(e, false, now)?;
        Some(
            i.integration
                .hosts
                .iter()
                .map(|h| (h.api.clone(), h.tls_roots.len()))
                .collect(),
        )
    };
    let h = |v: &[(&str, usize)]| {
        Some(
            v.iter()
                .map(|(a, n)| (a.to_string(), *n))
                .collect::<Vec<_>>(),
        )
    };

    // The first one ever, by the fast lane: nothing until day 14.
    let t1 = T0;
    fast(
        &mut w,
        with_hosts(&[("a.example", &[1, 2]), ("b.example", &[1])]),
        t1,
    );
    assert_eq!(w.in_force(e).as_deref(), Some("a.example"));
    assert_eq!(slow(&w, Some(t1 + FOURTEEN_DAYS_MS - 1)), None);
    assert_eq!(slow(&w, None), None, "no store time");
    assert_eq!(
        slow(&w, Some(t1 + FOURTEEN_DAYS_MS)),
        h(&[("a.example", 2), ("b.example", 1)])
    );

    // It adds a host, and takes a root and a host away.
    let t2 = T0 + 20 * DAY;
    let two = with_hosts(&[("a.example", &[1]), ("c.example", &[1])]);
    fast(&mut w, two, t2);
    assert_eq!(slow(&w, Some(t2)), h(&[("a.example", 1)]));
    assert_eq!(
        slow(&w, Some(t2 + FOURTEEN_DAYS_MS - 1)),
        h(&[("a.example", 1)])
    );
    assert_eq!(
        slow(&w, Some(t2 + FOURTEEN_DAYS_MS)),
        h(&[("a.example", 1), ("c.example", 1)])
    );
    assert_eq!(
        at_end(&w)
            .integration(e, true, None)
            .unwrap()
            .integration
            .hosts
            .len(),
        2
    );

    // A third gives back what the second took: that is loosening too, so it waits.
    let t3 = T0 + 22 * DAY;
    let three = fast(
        &mut w,
        with_hosts(&[("a.example", &[1, 2]), ("b.example", &[1])]),
        t3,
    );
    assert_eq!(slow(&w, Some(t3)), h(&[("a.example", 1)]));
    assert_eq!(
        slow(&w, Some(t2 + FOURTEEN_DAYS_MS)),
        h(&[("a.example", 1)])
    );
    assert_eq!(
        slow(&w, Some(t3 + FOURTEEN_DAYS_MS)),
        h(&[("a.example", 2), ("b.example", 1)])
    );

    // Nothing in common: none.
    fast(&mut w, with_hosts(&[("z.example", &[1])]), T0 + 23 * DAY);
    assert_eq!(slow(&w, Some(T0 + 23 * DAY)), None);

    // A normal activation counts for everybody at once, so it cannot go back behind the newest.
    w.push(integrate(three, false, None), &managers, T0 + 40 * DAY);
    assert!(matches!(w.ignored_last(), Invalid::OlderIntegration { .. }));
    assert_eq!(
        at_end(&w)
            .integration(e, true, None)
            .unwrap()
            .integration
            .hosts[0]
            .api,
        "z.example"
    );
    // By the fast lane it can, for the funds that accept it; the others wait.
    w.push(integrate(three, true, Some("back")), &all, T0 + 40 * DAY);
    assert_eq!(w.in_force(e).as_deref(), Some("a.example"));
    assert_eq!(slow(&w, Some(T0 + 40 * DAY)), None);
    // The same one, normally: nothing older is kept.
    let four = w.push(
        with_hosts(&[("a.example", &[1, 2]), ("b.example", &[1])]),
        &["engineer-1", "engineer-2"],
        T0 + 41 * DAY,
    );
    let passed = EntryBody::StagingPassed {
        release_seq: four,
        report_sha256: Hash32::of(b"report"),
    };
    w.push(passed, &["staging-runner"], T0 + 41 * DAY);
    w.push(integrate(four, false, None), &managers, T0 + 60 * DAY);
    assert_eq!(slow(&w, None), h(&[("a.example", 2), ("b.example", 1)]));
    assert_eq!(w.verify().unwrap().integrations[&e].len(), 1);
}

#[test]
fn an_integration_needs_its_own_staging_and_a_valid_entry() {
    let two = ["engineer-1", "engineer-2"];
    let managers = ["manager-1", "manager-2"];
    let mut w = World::new();
    let late = T0 + 30 * DAY;
    let i = w.push(integration(Exchange::Bybit, "api.one.example"), &two, T0);
    w.push(integrate(i, false, None), &managers, late);
    assert_eq!(w.ignored_last(), Invalid::StagingMissing { release_seq: i });
    let r = w.release_staged(T0);
    w.push(integrate(r, false, None), &managers, late);
    assert_eq!(
        w.ignored_last(),
        Invalid::NoSuchIntegration { integration_seq: r },
        "a release"
    );
    w.push(activation(i, false, None), &managers, late);
    assert!(
        matches!(w.ignored_last(), Invalid::NoSuchRelease { .. }),
        "not a release"
    );
    w.push(
        integration(Exchange::Bybit, "api.one.example"),
        &["engineer-1"],
        T0,
    );
    assert!(is_threshold(w.ignored_last()));
    // Refused by every reader, whoever signed it.
    let mut bad = integration(Exchange::Okx, "www.okx.example");
    if let EntryBody::Integration { integration } = &mut bad {
        integration.settle_window_ms = 4_999;
    }
    let n = w.push(bad, &two, T0);
    match w.ignored_last() {
        Invalid::BadIntegration { reason } => {
            assert!(reason.contains("settle_window_ms"), "{reason}")
        }
        other => panic!("{other:?}"),
    }
    w.push(integrate(n, false, None), &managers, late);
    assert_eq!(
        w.ignored_last(),
        Invalid::NoSuchIntegration { integration_seq: n }
    );
}

#[test]
fn no_integration_is_in_force_while_the_view_is_not_fresh() {
    let mut w = World::new();
    let i = w.integration_staged(Exchange::Bybit, "api.one.example", T0);
    w.push(
        integrate(i, false, None),
        &["manager-1", "manager-2"],
        T0 + FOURTEEN_DAYS_MS,
    );
    assert!(w.in_force(Exchange::Bybit).is_some());
    assert!(
        w.replay()
            .integration(Exchange::Bybit, true, None)
            .is_none(),
        "the end not read"
    );
    w.push_bytes(
        future(&w, off(SwitchScope::All), new_field, &["engineer-1"]),
        T0,
    );
    assert!(
        at_end(&w)
            .integration(Exchange::Bybit, true, None)
            .is_none(),
        "unsettled"
    );
}

#[test]
fn a_void_entry_names_the_bad_object_and_settles_the_view() {
    let two = ["engineer-1", "engineer-2"];
    let void = |h: Hash32, reason: &str| EntryBody::VoidEntry {
        stored_sha256: h,
        reason: reason.into(),
    };
    let mut w = World::new();
    let bad = future(&w, off(SwitchScope::All), new_field, &["engineer-1"]);
    let bad_hash = Hash32::of(&bad);
    w.push_bytes(bad, T0);
    w.push(void(bad_hash.clone(), "a stolen key"), &["engineer-1"], T0);
    assert!(is_threshold(w.ignored_last()), "one key cannot void");
    for (h, reason) in [
        (bad_hash.clone(), " "),
        (Hash32("xyz".into()), "why"),
        (w.trust_root(), "why"),           // an entry that applies
        (Hash32::of(b"elsewhere"), "why"), // nothing in this log
    ] {
        w.push(void(h, reason), &two, T0);
        assert!(
            matches!(w.ignored_last(), Invalid::BadVoidEntry { .. }),
            "{reason}"
        );
    }
    assert!(!at_end(&w).is_fresh());
    w.push(void(bad_hash, "a stolen key"), &two, T0);
    let v = at_end(&w);
    assert!(v.is_fresh());
    assert_eq!(
        v.head().unwrap().0,
        2,
        "it counts as one entry and changes nothing else"
    );
    assert!(v.switched_off().unwrap().is_empty());
}

#[test]
fn a_void_entry_is_judged_the_same_by_readers_of_every_age() {
    // A reader that can parse the bad object (here: plain JSON it refuses for its one signature) and one that
    // cannot must agree on the void entry, or their chains part for good.
    let mut w = World::new();
    let e = w.make(release_body(None), &["engineer-1"]);
    let readable = canonical_bytes(&e).unwrap();
    w.push_bytes(readable.clone(), T0);
    assert!(is_threshold(w.ignored_last()));
    w.push(
        EntryBody::VoidEntry {
            stored_sha256: Hash32::of(&readable),
            reason: "one signature".into(),
        },
        &["manager-1", "manager-2"],
        T0,
    );
    assert_eq!(w.verify().unwrap().head_seq, 2);
}

#[test]
fn unsigned_junk_of_any_shape_changes_nothing_and_never_stops_a_reader() {
    let mut w = World::new();
    let head = w.verify().unwrap();
    let place = |sigs: serde_json::Value| {
        serde_json::json!([head.log_id, head.head_seq + 1, head.head_hash, sigs])
    };
    let sig = serde_json::json!({"signer": "engineer-1", "alg": "ml-dsa65", "sig": "AA"});
    for v in [
        place(serde_json::json!([])),
        place(serde_json::json!([sig])),
        serde_json::json!([]),
        serde_json::json!("x"),
    ] {
        w.push_bytes(pb_formats::canonical::canonical_bytes(&v).unwrap(), T0);
        assert!(
            matches!(w.ignored_last(), Invalid::Unparseable { .. }),
            "{v}"
        );
    }
    // A cut-off object, and bytes that are no text at all.
    let whole =
        pb_formats::canonical::canonical_bytes(&w.make(off(SwitchScope::All), &[])).unwrap();
    for bytes in [
        whole[..whole.len() - 1].to_vec(),
        vec![0, 159, 146, 150, 255],
        Vec::new(),
    ] {
        w.push_bytes(bytes, T0);
        assert!(matches!(w.ignored_last(), Invalid::Unparseable { .. }));
    }
    let rep = w.verify().unwrap();
    assert_eq!(
        (rep.head_seq, &rep.head_hash),
        (head.head_seq, &head.head_hash)
    );
    // The reader goes on: the next real entry applies.
    w.push(off(SwitchScope::All), &["engineer-1"], T0);
    assert_eq!(w.verify().unwrap().switched_off, [SwitchScope::All]);
}

#[test]
fn a_copy_of_a_refused_entry_with_its_signatures_written_otherwise_is_junk() {
    let managers = ["manager-1", "manager-2"];
    // Refused 14 days too early, and refused for want of a second key.
    for (body, signers) in [
        (activation(2, false, None), &managers[..]),
        (release_body(None), &["engineer-1"]),
    ] {
        let mut w = World::new();
        w.release_staged(T0);
        let head = w.verify().unwrap().head_seq;
        let e = w.make(body, signers);
        w.push_entry(&e, T0);
        assert_eq!(w.verify().unwrap().head_seq, head, "refused");
        let raw = serde_json::to_value(&e).unwrap();
        type Rewrite = fn(&serde_json::Value) -> serde_json::Value;
        let rewrites: [Rewrite; 2] = [
            |s| serde_json::json!([s["signer"], s["alg"], s["sig"]]),
            |s| {
                let alg = s["alg"].as_str().unwrap();
                serde_json::json!({"signer": s["signer"], "alg": {alg: null}, "sig": s["sig"]})
            },
        ];
        for rewrite in rewrites {
            let mut copy = raw.clone();
            let sigs = copy["signatures"]
                .as_array()
                .unwrap()
                .iter()
                .map(rewrite)
                .collect();
            copy["signatures"] = serde_json::Value::Array(sigs);
            w.push_bytes(canonical_bytes(&copy).unwrap(), T0);
            assert!(w.verify().is_ok(), "the reader goes on");
            assert!(at_end(&w).is_fresh(), "nothing is unsettled");
            assert!(!matches!(
                w.verify().unwrap().alarms.last().unwrap().kind,
                AlarmKind::UnreadableSigned { .. }
            ));
        }
        w.push(off(SwitchScope::All), &["engineer-1"], T0);
        assert_eq!(w.verify().unwrap().switched_off, [SwitchScope::All]);
    }
}
