//! The door installer's decisions (FORMATS §71.24) against fake nitro-cli, S3, health and proxies.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use caphub_door::config::BoxRoutes;
use caphub_door::installer::{
    box_config_key, manifest_key, Alarms, Artifacts, Health, Installer, Proxies, TickOutcome,
};
use caphub_door::nitro::{EnclaveInfo, Enclaves, NitroError, Resources};
use caphub_door::relay::{Target, TargetCell};
use caphub_door::schedule::DAY_MS;
use pb_formats::common::Hash32;
use pb_formats::releaselog::{BuildManifest, ImageRef, Pcrs};
use pb_releaselog::{Activation, DevPassedSeen, LogReport, ReleaseSeen};

const D: i64 = 20_000 * DAY_MS;
const CID: u32 = 16;

fn h(c: char) -> String {
    std::iter::repeat_n(c, 96).collect()
}
fn pcrs(c: char) -> Pcrs {
    Pcrs {
        pcr0: h(c),
        pcr1: h('1'),
        pcr2: h('2'),
    }
}
fn trust_root() -> Hash32 {
    Hash32("ab".repeat(32))
}
fn box_config(keys_vsock: u32) -> Vec<u8> {
    format!(
        r#"{{"listeners":{{"keys_page":{{"kind":"vsock","port":{keys_vsock}}},"orders":{{"kind":"vsock","port":9443}}}},
        "outbound":[{{"host":"api.bybit.com","port":443,"via":{{"kind":"vsock","port":8000}}}}]}}"#
    )
    .into_bytes()
}
fn manifest(p: &Pcrs, cfg: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&BuildManifest {
        v: 1,
        image: "box".into(),
        log: "dev".into(),
        commit: "0".repeat(40),
        trust_root_sha256: caphub_door::installer::trust_root_file_sha256(&trust_root()),
        input_fingerprint: Hash32("cd".repeat(32)),
        docker_image_id: "sha256:".to_string() + &"ef".repeat(32),
        pcrs: p.clone(),
        tools: vec![],
        box_config_sha256: Hash32::of(cfg),
        rulebook_mode_a_kms_arns: vec![],
    })
    .unwrap()
}
fn act(seq: u64, c: char, stored_at: i64) -> Activation {
    Activation {
        seq,
        release_seq: seq - 1,
        pcr0: h(c),
        pcrs: pcrs(c),
        fast_lane: false,
        stored_at,
    }
}
/// The config `publish(c, 5000 + (c - 'a'))` stores for version `c`: what its release SIGNS (FORMATS §71.205).
fn signed_cfg(pcr0: &str) -> Option<Hash32> {
    ('a'..='z')
        .find(|c| h(*c) == pcr0)
        .map(|c| Hash32::of(&box_config(5000 + (c as u32 - 'a' as u32))))
}
/// The release behind each activation, signing that version's published config.
fn signed_releases(acts: &[Activation]) -> BTreeMap<u64, ReleaseSeen> {
    acts.iter()
        .map(|a| {
            (
                a.release_seq,
                ReleaseSeen {
                    source_sha256: Hash32::of(b"box src"),
                    images: vec![],
                    pcr0: Some(a.pcr0.clone()),
                    box_config_sha256: signed_cfg(&a.pcr0),
                    box_main: None,
                },
            )
        })
        .collect()
}
fn report(acts: Vec<Activation>, off: &[char]) -> LogReport {
    let releases = signed_releases(&acts);
    LogReport {
        integrations: Default::default(),
        log_id: Hash32("00".repeat(32)),
        head_seq: 0,
        head_hash: Hash32("00".repeat(32)),
        keys_read: 0,
        key_set_version: 1,
        activations: acts,
        switched_off: vec![],
        alarms: vec![],
        alarms_total: 0,
        equivocations_total: 0,
        first_equivocation: None,
        single_signer_forks: BTreeMap::new(),
        signed_refused_first: 0,
        enrolled_servers: BTreeMap::new(),
        break_glass: vec![],
        break_glass_total: 0,
        stray_keys: vec![],
        beyond_end: vec![],
        fresh: true,
        box_versions_off: off.iter().map(|c| (h(*c), D)).collect(),
        box_version_periods: BTreeMap::new(),
        releases,
        dev_passed: vec![],
        dev_runner_since: None,
        last_off_all: None,
        last_off_box_version: BTreeMap::new(),
    }
}

#[derive(Default)]
struct World {
    /// S3 objects.
    objects: BTreeMap<String, Vec<u8>>,
    /// What describe-eif measures for an EIF whose file content is this pcr0.
    measured: BTreeMap<String, Pcrs>,
    /// Which versions come up healthy.
    healthy: Vec<String>,
    /// The enclave currently running: (pcr0, flags).
    running: Option<(String, String)>,
    /// Debug flag for every started enclave (simulates a debug-mode box).
    debug: bool,
    starts: Vec<String>,
    terminations: u32,
    proxy_applies: Vec<BoxRoutes>,
    alarms: Vec<String>,
    /// The attestation endpoint answers only this long after the enclave starts.
    health_delay: std::time::Duration,
    started_at: Option<tokio::time::Instant>,
    /// terminate-enclave "succeeds" but the enclave keeps running.
    terminate_ignored: bool,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<World>>);

impl Fake {
    fn w(&self) -> std::sync::MutexGuard<'_, World> {
        self.0.lock().unwrap()
    }
    fn publish(&self, c: char, keys_vsock: u32) {
        let p = pcrs(c);
        let cfg = box_config(keys_vsock);
        let mut w = self.w();
        w.objects.insert(manifest_key(&p.pcr0), manifest(&p, &cfg));
        w.objects.insert(box_config_key(&p.pcr0), cfg);
        w.objects
            .insert(format!("eif/{}.eif", p.pcr0), p.pcr0.clone().into_bytes());
        w.measured.insert(p.pcr0.clone(), p);
        w.healthy.push(h(c));
    }
}

impl Enclaves for Fake {
    async fn describe_eif(&self, eif: &Path) -> Result<Pcrs, NitroError> {
        let content =
            String::from_utf8(std::fs::read(eif).map_err(|e| NitroError::Failed(e.to_string()))?)
                .unwrap();
        self.w()
            .measured
            .get(&content)
            .cloned()
            .ok_or_else(|| NitroError::Failed("bad eif".into()))
    }
    async fn run(&self, eif: &Path, r: Resources) -> Result<String, NitroError> {
        assert_eq!(r.cid, CID);
        let content = String::from_utf8(std::fs::read(eif).unwrap()).unwrap();
        let mut w = self.w();
        assert!(w.running.is_none(), "§71.24: never two boxes at once");
        let flags = if w.debug { "DEBUG_MODE" } else { "NONE" };
        w.running = Some((content.clone(), flags.into()));
        w.started_at = Some(tokio::time::Instant::now());
        w.starts.push(content);
        Ok("i-1-enc-1".into())
    }
    async fn describe(&self) -> Result<Vec<EnclaveInfo>, NitroError> {
        Ok(self
            .w()
            .running
            .iter()
            .map(|(_, f)| EnclaveInfo {
                id: "i-1-enc-1".into(),
                state: "RUNNING".into(),
                flags: f.clone(),
            })
            .collect())
    }
    async fn terminate_all(&self) -> Result<(), NitroError> {
        let mut w = self.w();
        if !w.terminate_ignored {
            w.running = None;
        }
        w.terminations += 1;
        Ok(())
    }
}

impl Artifacts for Fake {
    async fn small(&self, key: &str, max: usize) -> Result<Vec<u8>, String> {
        let b = self
            .w()
            .objects
            .get(key)
            .cloned()
            .ok_or_else(|| format!("{key}: not found"))?;
        if b.len() > max {
            return Err("too large".into());
        }
        Ok(b)
    }
    async fn eif(&self, pcr0: &str, dest: &Path) -> Result<(), String> {
        let b = self
            .w()
            .objects
            .get(&format!("eif/{pcr0}.eif"))
            .cloned()
            .ok_or("eif not found")?;
        std::fs::write(dest, b).map_err(|e| e.to_string())
    }
}

impl Health for Fake {
    async fn attestation_answers(&self, cid: u32, _port: u32, _first_boot: bool) -> bool {
        assert_eq!(cid, CID);
        let w = self.w();
        let up_long_enough = w.started_at.is_some_and(|t| t.elapsed() >= w.health_delay);
        up_long_enough
            && w.running
                .as_ref()
                .is_some_and(|(p, _)| w.healthy.contains(p))
    }
}

impl Proxies for Fake {
    async fn apply(&self, routes: &BoxRoutes) -> Result<(), String> {
        self.w().proxy_applies.push(routes.clone());
        Ok(())
    }
    async fn stop(&self) {}
}

impl Alarms for Fake {
    fn alarm(&self, what: &str) {
        self.w().alarms.push(what.into());
    }
}

struct T {
    fake: Fake,
    inst: Installer<Fake, Fake, Fake, Fake, Fake>,
    keys: TargetCell,
    orders: TargetCell,
    _dir: TempDir,
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn setup(name: &str) -> T {
    let dir = std::env::temp_dir().join(format!("caphub-door-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let fake = Fake::default();
    let keys: TargetCell = Arc::new(RwLock::new(None));
    let orders: TargetCell = Arc::new(RwLock::new(None));
    let mut inst = Installer::new(
        fake.clone(),
        fake.clone(),
        fake.clone(),
        fake.clone(),
        fake.clone(),
        trust_root(),
        Resources {
            cid: CID,
            cpus: 2,
            memory_mib: 2048,
        },
        dir.clone(),
        keys.clone(),
        orders.clone(),
    );
    inst.health_deadline = std::time::Duration::from_secs(120);
    inst.health_poll = std::time::Duration::from_secs(5);
    T {
        fake,
        inst,
        keys,
        orders,
        _dir: TempDir(dir),
    }
}

impl T {
    /// Publishes a version that already booted on this door (non-first boot: the 120 s rule applies).
    fn publish(&self, c: char, keys_vsock: u32) {
        self.fake.publish(c, keys_vsock);
        std::fs::write(self._dir.0.join(format!("booted-{}", h(c))), b"").unwrap();
    }
}

fn target(c: &TargetCell) -> Option<Target> {
    c.read().unwrap().clone()
}

#[tokio::test(start_paused = true)]
async fn s71_24_swaps_to_activated_version_and_opens_relays() {
    let mut t = setup("swap");
    t.publish('a', 5000);
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert_eq!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Swapped { pcr0: h('a') }
    );
    assert_eq!(
        target(&t.keys),
        Some(Target::Vsock {
            cid: CID,
            port: 5000
        })
    );
    assert_eq!(
        target(&t.orders),
        Some(Target::Vsock {
            cid: CID,
            port: 9443
        })
    );
    assert_eq!(
        t.fake.w().proxy_applies[0].outbound[0].host,
        "api.bybit.com"
    );
    // Nothing new: nothing happens.
    assert_eq!(
        t.inst.tick(Some(&r), D + 60_000).await,
        TickOutcome::Unchanged
    );
    assert_eq!(t.fake.w().starts.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn s71_24_new_activation_waits_for_midnight_then_swaps_old_first() {
    let mut t = setup("midnight");
    t.publish('a', 5000);
    t.publish('b', 5001);
    // a runs first (only a exists); b then appears during the day: a running version hands over only at midnight.
    let only_a = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert_eq!(
        t.inst.tick(Some(&only_a), D + 1_000).await,
        TickOutcome::Swapped { pcr0: h('a') }
    );
    let r = report(vec![act(2, 'a', D - DAY_MS), act(4, 'b', D + 1_000)], &[]);
    assert_eq!(
        t.inst.tick(Some(&r), D + 3_600_000).await,
        TickOutcome::Unchanged
    );
    assert_eq!(
        t.inst.tick(Some(&r), D + 7_200_000).await,
        TickOutcome::Unchanged
    );
    assert_eq!(
        t.inst.tick(Some(&r), D + DAY_MS).await,
        TickOutcome::Swapped { pcr0: h('b') }
    );
    assert_eq!(
        target(&t.keys),
        Some(Target::Vsock {
            cid: CID,
            port: 5001
        })
    );
    // The fake asserts no run while another box runs; the old one was terminated first.
    assert_eq!(t.fake.w().starts, vec![h('a'), h('b')]);
}

#[tokio::test(start_paused = true)]
async fn s71_24_refuses_manifest_with_other_pcrs() {
    let mut t = setup("manifest-pcrs");
    t.publish('a', 5000);
    let cfg = box_config(5000);
    let other = Pcrs {
        pcr1: h('9'),
        ..pcrs('a')
    };
    t.fake
        .w()
        .objects
        .insert(manifest_key(&h('a')), manifest(&other, &cfg));
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Refused { running: None, .. }
    ));
    assert!(t.fake.w().starts.is_empty());
    assert!(t.fake.w().alarms.iter().any(|a| a.contains("PCRs differ")));
    assert_eq!(target(&t.keys), None);
}

#[tokio::test(start_paused = true)]
async fn s71_24_refuses_manifest_for_another_log() {
    let mut t = setup("manifest-root");
    t.publish('a', 5000);
    let cfg = box_config(5000);
    let mut m: BuildManifest = serde_json::from_slice(&manifest(&pcrs('a'), &cfg)).unwrap();
    m.trust_root_sha256 = Hash32("cc".repeat(32));
    t.fake
        .w()
        .objects
        .insert(manifest_key(&h('a')), serde_json::to_vec(&m).unwrap());
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Refused { .. }
    ));
    assert!(t.fake.w().starts.is_empty());
}

// FORMATS §71.205 permanent negatives: the config is bound by the SIGNED release field, never by the unsigned
// build manifest. Positive anchor: every installing test above (report() signs the published config).

#[tokio::test(start_paused = true)]
async fn s71_205_refuses_swapped_manifest_and_config_with_the_same_pcrs() {
    let mut t = setup("swap-pair");
    t.publish('a', 5000);
    // Both unsigned files replaced together: a self-consistent pair with the activation's PCRs.
    let evil = String::from_utf8(box_config(5000))
        .unwrap()
        .replace("api.bybit.com", "evil.example.com")
        .into_bytes();
    {
        let mut w = t.fake.w();
        w.objects
            .insert(manifest_key(&h('a')), manifest(&pcrs('a'), &evil));
        w.objects.insert(box_config_key(&h('a')), evil);
    }
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Refused { running: None, .. }
    ));
    assert!(t.fake.w().starts.is_empty());
    assert!(t.fake.w().proxy_applies.is_empty());
    assert!(t
        .fake
        .w()
        .alarms
        .iter()
        .any(|a| a.contains("differs from the signed release")));
    assert_eq!(target(&t.keys), None);
}

#[tokio::test(start_paused = true)]
async fn s71_205_refuses_changed_config_bytes_even_with_an_untouched_manifest() {
    let mut t = setup("cfg-bytes");
    t.publish('a', 5000);
    let mut changed = box_config(5000);
    changed.push(b' ');
    t.fake.w().objects.insert(box_config_key(&h('a')), changed);
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Refused { .. }
    ));
    assert!(t.fake.w().starts.is_empty());
    assert!(t
        .fake
        .w()
        .alarms
        .iter()
        .any(|a| a.contains("box config hash differs from the signed release")));
}

#[tokio::test(start_paused = true)]
async fn s71_205_refuses_a_release_that_signs_no_box_config() {
    for unsigned in [true, false] {
        let mut t = setup(if unsigned { "no-field" } else { "no-release" });
        t.publish('a', 5000);
        let mut r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
        if unsigned {
            r.releases.get_mut(&1).unwrap().box_config_sha256 = None;
        } else {
            r.releases.clear();
        }
        assert!(matches!(
            t.inst.tick(Some(&r), D + 1).await,
            TickOutcome::Refused { running: None, .. }
        ));
        assert!(t.fake.w().starts.is_empty());
        assert!(t
            .fake
            .w()
            .alarms
            .iter()
            .any(|a| a.contains("signs no box_config_sha256")));
    }
}

#[tokio::test(start_paused = true)]
async fn s71_24_refuses_tampered_box_config() {
    let mut t = setup("config-hash");
    t.publish('a', 5000);
    // A config naming another destination, not the one the manifest hashed.
    let tampered = String::from_utf8(box_config(5000))
        .unwrap()
        .replace("api.bybit.com", "evil.example.com");
    t.fake
        .w()
        .objects
        .insert(box_config_key(&h('a')), tampered.into_bytes());
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Refused { .. }
    ));
    assert!(t.fake.w().proxy_applies.is_empty());
    assert!(t
        .fake
        .w()
        .alarms
        .iter()
        .any(|a| a.contains("box config hash")));
}

#[tokio::test(start_paused = true)]
async fn s71_24_refuses_eif_whose_measurement_differs() {
    let mut t = setup("eif");
    t.publish('a', 5000);
    t.publish('b', 5001);
    // The object at a's key is really b's EIF.
    let b_eif = t.fake.w().objects[&format!("eif/{}.eif", h('b'))].clone();
    t.fake
        .w()
        .objects
        .insert(format!("eif/{}.eif", h('a')), b_eif);
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Refused { .. }
    ));
    assert!(t.fake.w().starts.is_empty());
    assert!(t
        .fake
        .w()
        .alarms
        .iter()
        .any(|a| a.contains("EIF measurements")));
}

#[tokio::test(start_paused = true)]
async fn s71_24_missing_files_refuse_and_keep_running_box() {
    let mut t = setup("missing");
    t.publish('a', 5000);
    let r = report(vec![act(2, 'a', D - 2 * DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Swapped { .. }
    ));
    // b is activated but its files are not in the bucket.
    let r = report(
        vec![act(2, 'a', D - 2 * DAY_MS), act(4, 'b', D - DAY_MS)],
        &[],
    );
    assert_eq!(
        t.inst.tick(Some(&r), D + 60_000).await,
        TickOutcome::Refused {
            pcr0: h('b'),
            running: Some(h('a'))
        }
    );
    assert_eq!(
        target(&t.keys),
        Some(Target::Vsock {
            cid: CID,
            port: 5000
        })
    );
}

#[tokio::test(start_paused = true)]
async fn s71_24_unhealthy_new_box_brings_back_previous_and_is_skipped_until_midnight() {
    let mut t = setup("health");
    t.publish('a', 5000);
    t.publish('b', 5001);
    t.fake.w().healthy.retain(|p| *p != h('b'));
    let r1 = report(vec![act(2, 'a', D - 2 * DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r1), D + 1).await,
        TickOutcome::Swapped { .. }
    ));
    let r2 = report(
        vec![act(2, 'a', D - 2 * DAY_MS), act(4, 'b', D - DAY_MS)],
        &[],
    );
    assert_eq!(
        t.inst.tick(Some(&r2), D + 60_000).await,
        TickOutcome::Refused {
            pcr0: h('b'),
            running: Some(h('a'))
        }
    );
    assert_eq!(t.fake.w().starts, vec![h('a'), h('b'), h('a')]);
    assert_eq!(
        target(&t.keys),
        Some(Target::Vsock {
            cid: CID,
            port: 5000
        })
    );
    // Not retried every minute (each try pauses trading).
    assert_eq!(
        t.inst.tick(Some(&r2), D + 120_000).await,
        TickOutcome::Unchanged
    );
    // Retried after the next midnight.
    t.fake.w().healthy.push(h('b'));
    assert_eq!(
        t.inst.tick(Some(&r2), D + DAY_MS).await,
        TickOutcome::Swapped { pcr0: h('b') }
    );
}

#[tokio::test(start_paused = true)]
async fn s71_24_debug_mode_box_never_counts_as_healthy() {
    let mut t = setup("debug");
    t.publish('a', 5000);
    t.fake.w().debug = true;
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Refused { running: None, .. }
    ));
    assert!(t.fake.w().running.is_none());
    assert_eq!(target(&t.keys), None);
}

#[tokio::test(start_paused = true)]
async fn s71_24_off_switch_moves_at_once_to_newest_still_on() {
    let mut t = setup("off");
    t.publish('a', 5000);
    t.publish('b', 5001);
    let acts = vec![act(2, 'a', D - 2 * DAY_MS), act(4, 'b', D - DAY_MS)];
    assert_eq!(
        t.inst.tick(Some(&report(acts.clone(), &[])), D + 1).await,
        TickOutcome::Swapped { pcr0: h('b') }
    );
    // Mid-day off switch for b: a runs at once, not at midnight.
    assert_eq!(
        t.inst
            .tick(Some(&report(acts, &['b'])), D + 3_600_000)
            .await,
        TickOutcome::Swapped { pcr0: h('a') }
    );
}

#[tokio::test(start_paused = true)]
async fn s71_24_nothing_on_stops_the_box_and_closes_relays() {
    let mut t = setup("stop");
    t.publish('a', 5000);
    let acts = vec![act(2, 'a', D - DAY_MS)];
    assert!(matches!(
        t.inst.tick(Some(&report(acts.clone(), &[])), D + 1).await,
        TickOutcome::Swapped { .. }
    ));
    assert_eq!(
        t.inst.tick(Some(&report(acts, &['a'])), D + 60_000).await,
        TickOutcome::Stopped
    );
    assert!(t.fake.w().running.is_none());
    assert_eq!(target(&t.keys), None);
    assert_eq!(target(&t.orders), None);
}

#[tokio::test(start_paused = true)]
async fn s71_24_log_not_fresh_changes_nothing() {
    let mut t = setup("stale");
    t.publish('a', 5000);
    assert_eq!(t.inst.tick(None, D + 1).await, TickOutcome::LogNotFresh);
    assert!(t.fake.w().starts.is_empty());
    assert_eq!(t.fake.w().terminations, 0);
}

#[tokio::test(start_paused = true)]
async fn s71_24_crashed_box_is_restarted() {
    let mut t = setup("crash");
    t.publish('a', 5000);
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Swapped { .. }
    ));
    t.fake.w().running = None;
    assert_eq!(
        t.inst.tick(Some(&r), D + 60_000).await,
        TickOutcome::Swapped { pcr0: h('a') }
    );
    assert!(t.fake.w().alarms.iter().any(|a| a.contains("not running")));
}

// --- Off switch combined with a failing replacement: a switched-off version never comes back. ---

#[tokio::test(start_paused = true)]
async fn s71_24_off_switched_box_is_not_the_fallback_when_replacement_is_unhealthy() {
    let mut t = setup("off-unhealthy");
    t.publish('a', 5000);
    t.publish('b', 5001);
    t.fake.w().healthy.retain(|p| *p != h('a'));
    let acts = vec![act(2, 'a', D - 2 * DAY_MS), act(4, 'b', D - DAY_MS)];
    assert_eq!(
        t.inst.tick(Some(&report(acts.clone(), &[])), D + 1).await,
        TickOutcome::Swapped { pcr0: h('b') }
    );
    // b is switched off mid-day; a is the newest still on but never comes up healthy.
    assert_eq!(
        t.inst
            .tick(Some(&report(acts, &['b'])), D + 3_600_000)
            .await,
        TickOutcome::Refused {
            pcr0: h('a'),
            running: None
        }
    );
    // b was not restarted: starts are b, a and nothing after.
    assert_eq!(t.fake.w().starts, vec![h('b'), h('a')]);
    assert!(t.fake.w().running.is_none());
    assert_eq!(target(&t.keys), None);
    assert_eq!(target(&t.orders), None);
}

#[tokio::test(start_paused = true)]
async fn s71_24_off_switched_box_stops_when_replacement_fails_its_checks() {
    let mut t = setup("off-refused");
    t.publish('a', 5000);
    t.publish('b', 5001);
    let acts = vec![act(2, 'a', D - 2 * DAY_MS), act(4, 'b', D - DAY_MS)];
    assert_eq!(
        t.inst.tick(Some(&report(acts.clone(), &[])), D + 1).await,
        TickOutcome::Swapped { pcr0: h('b') }
    );
    // a's manifest disappears; b is switched off: b must not keep running.
    t.fake.w().objects.remove(&manifest_key(&h('a')));
    assert_eq!(
        t.inst
            .tick(Some(&report(acts.clone(), &['b'])), D + 3_600_000)
            .await,
        TickOutcome::Refused {
            pcr0: h('a'),
            running: None
        }
    );
    assert!(t.fake.w().running.is_none());
    assert_eq!(target(&t.keys), None);
    assert!(t.fake.w().alarms.iter().any(|a| a.contains("switched off")));
    // Next tick: a is skipped until midnight and b is off, so nothing runs (and b is never started again).
    assert_eq!(
        t.inst
            .tick(Some(&report(acts, &['b'])), D + 3_660_000)
            .await,
        TickOutcome::Stopped
    );
    assert_eq!(t.fake.w().starts, vec![h('b')]);
}

// --- Health deadline (120 s). ---

#[tokio::test(start_paused = true)]
async fn s71_24_box_answering_within_120s_is_healthy() {
    let mut t = setup("health-late-ok");
    t.publish('a', 5000);
    t.fake.w().health_delay = std::time::Duration::from_secs(110);
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert_eq!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Swapped { pcr0: h('a') }
    );
}

#[tokio::test(start_paused = true)]
async fn s71_24_box_answering_after_120s_is_not_healthy() {
    let mut t = setup("health-too-late");
    t.publish('a', 5000);
    t.fake.w().health_delay = std::time::Duration::from_secs(130);
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Refused { running: None, .. }
    ));
    assert!(t.fake.w().running.is_none());
    assert_eq!(target(&t.keys), None);
    assert!(t
        .fake
        .w()
        .alarms
        .iter()
        .any(|a| a.contains("failed its health check")));
}

// --- Fallback re-checks the previous EIF before restarting it. ---

#[tokio::test(start_paused = true)]
async fn s71_24_previous_box_with_changed_eif_on_disk_is_not_restarted() {
    let mut t = setup("prev-recheck");
    t.publish('a', 5000);
    t.publish('b', 5001);
    t.fake.w().healthy.retain(|p| *p != h('b'));
    let r1 = report(vec![act(2, 'a', D - 2 * DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r1), D + 1).await,
        TickOutcome::Swapped { .. }
    ));
    // a's EIF on disk is replaced with something describe-eif measures differently.
    std::fs::write(t._dir.0.join(format!("{}.eif", h('a'))), h('b')).unwrap();
    let r2 = report(
        vec![act(2, 'a', D - 2 * DAY_MS), act(4, 'b', D - DAY_MS)],
        &[],
    );
    assert_eq!(
        t.inst.tick(Some(&r2), D + 60_000).await,
        TickOutcome::Refused {
            pcr0: h('b'),
            running: None
        }
    );
    assert_eq!(t.fake.w().starts, vec![h('a'), h('b')]);
    assert!(t.fake.w().running.is_none());
    assert!(t
        .fake
        .w()
        .alarms
        .iter()
        .any(|a| a.contains("EIF measurements")));
}

// --- A stale log never touches a running box. ---

#[tokio::test(start_paused = true)]
async fn s71_24_log_not_fresh_keeps_the_running_box_and_relays() {
    let mut t = setup("stale-running");
    t.publish('a', 5000);
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Swapped { .. }
    ));
    let terminations = t.fake.w().terminations;
    // Even across a midnight, a stale log changes nothing.
    assert_eq!(
        t.inst.tick(None, D + DAY_MS + 1).await,
        TickOutcome::LogNotFresh
    );
    assert_eq!(t.fake.w().terminations, terminations);
    assert_eq!(
        t.fake.w().running.as_ref().map(|r| r.0.clone()),
        Some(h('a'))
    );
    assert_eq!(
        target(&t.keys),
        Some(Target::Vsock {
            cid: CID,
            port: 5000
        })
    );
    assert!(t.fake.w().alarms.iter().any(|a| a.contains("not fresh")));
}

// --- Never two boxes: an enclave left over from before the door restarted. ---

#[tokio::test(start_paused = true)]
async fn s71_24_leftover_enclave_is_terminated_before_a_start() {
    let mut t = setup("leftover-start");
    t.publish('a', 5000);
    t.fake.w().running = Some(("leftover".into(), "NONE".into()));
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    // The fake panics if run-enclave is called while another enclave runs.
    assert_eq!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Swapped { pcr0: h('a') }
    );
    assert_eq!(t.fake.w().starts, vec![h('a')]);
}

#[tokio::test(start_paused = true)]
async fn s71_24_leftover_enclave_is_stopped_when_nothing_is_on() {
    let mut t = setup("leftover-stop");
    t.fake.w().running = Some(("leftover".into(), "NONE".into()));
    assert_eq!(
        t.inst.tick(Some(&report(vec![], &[])), D + 1).await,
        TickOutcome::Stopped
    );
    assert!(t.fake.w().running.is_none());
    assert_eq!(t.fake.w().terminations, 1);
}

// --- Debug mode appearing on a running box counts as not running. ---

#[tokio::test(start_paused = true)]
async fn s71_24_running_box_seen_in_debug_mode_is_replaced() {
    let mut t = setup("debug-later");
    t.publish('a', 5000);
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Swapped { .. }
    ));
    t.fake.w().running.as_mut().unwrap().1 = "DEBUG_MODE".into();
    assert_eq!(
        t.inst.tick(Some(&r), D + 60_000).await,
        TickOutcome::Swapped { pcr0: h('a') }
    );
    assert_eq!(t.fake.w().running.as_ref().unwrap().1, "NONE");
}

// --- A manifest that is not a BuildManifest is refused. ---

#[tokio::test(start_paused = true)]
async fn s71_24_refuses_unparseable_manifest() {
    let mut t = setup("manifest-garbage");
    t.publish('a', 5000);
    t.fake
        .w()
        .objects
        .insert(manifest_key(&h('a')), b"{\"v\":1}".to_vec());
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Refused { running: None, .. }
    ));
    assert!(t.fake.w().starts.is_empty());
    assert!(t
        .fake
        .w()
        .alarms
        .iter()
        .any(|a| a.contains("build manifest")));
}

#[tokio::test(start_paused = true)]
async fn s71_24_never_starts_while_an_enclave_survives_terminate() {
    let mut t = setup("survivor");
    t.publish('a', 5000);
    t.publish('b', 5001);
    let r1 = report(vec![act(2, 'a', D - 2 * DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r1), D + 1).await,
        TickOutcome::Swapped { .. }
    ));
    t.fake.w().terminate_ignored = true;
    let r2 = report(
        vec![act(2, 'a', D - 2 * DAY_MS), act(4, 'b', D - DAY_MS)],
        &[],
    );
    assert!(matches!(
        t.inst.tick(Some(&r2), D + 60_000).await,
        TickOutcome::Refused { .. }
    ));
    // b was never run (the fake would also panic on a second run).
    assert_eq!(t.fake.w().starts, vec![h('a')]);
    assert!(t
        .fake
        .w()
        .alarms
        .iter()
        .any(|a| a.contains("still running after terminate")));
}

#[tokio::test(start_paused = true)]
async fn s71_24_unverified_leftover_enclave_is_stopped_when_the_wanted_version_is_refused() {
    let mut t = setup("leftover");
    // An enclave from before a door restart; the wanted version's files are missing.
    t.fake.w().running = Some((h('z'), "NONE".into()));
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Refused { running: None, .. }
    ));
    assert!(t.fake.w().running.is_none());
}

#[tokio::test(start_paused = true)]
async fn old_eifs_are_pruned_but_running_one_kept() {
    let mut t = setup("prune");
    t.publish('a', 5000);
    t.publish('b', 5001);
    t.publish('c', 5002);
    let dir = t._dir.0.clone();
    std::fs::write(dir.join("stale.eif.partial"), b"x").unwrap();
    let a = act(2, 'a', D - 3 * DAY_MS);
    assert!(matches!(
        t.inst
            .tick(Some(&report(vec![a.clone()], &[])), D + 1)
            .await,
        TickOutcome::Swapped { .. }
    ));
    let b = act(4, 'b', D - 2 * DAY_MS);
    let acts = vec![a.clone(), b.clone()];
    assert!(matches!(
        t.inst.tick(Some(&report(acts, &[])), D + 60_000).await,
        TickOutcome::Swapped { .. }
    ));
    let acts = vec![a, b, act(6, 'c', D - DAY_MS)];
    // Preparing c keeps c and the running b; a and the partial are gone.
    assert!(matches!(
        t.inst.tick(Some(&report(acts, &[])), D + 120_000).await,
        TickOutcome::Swapped { .. }
    ));
    let mut left: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| !n.starts_with("booted-"))
        .collect();
    left.sort();
    let mut want = vec![format!("{}.eif", h('b')), format!("{}.eif", h('c'))];
    want.sort();
    assert_eq!(left, want);
}

#[tokio::test(start_paused = true)]
async fn s71_24_refuses_manifest_carrying_the_root_itself_not_the_file_hash() {
    // The manifest must carry sha256(trust-root file) = sha256(root hex + "\n"). The bare root value, or the
    // file hash without the newline, are refused like any other log's manifest.
    let root = trust_root();
    let no_newline = Hash32::of(root.0.as_bytes());
    for wrong in [root.clone(), no_newline] {
        let mut t = setup("manifest-root-value");
        t.publish('a', 5000);
        let cfg = box_config(5000);
        let mut m: BuildManifest = serde_json::from_slice(&manifest(&pcrs('a'), &cfg)).unwrap();
        m.trust_root_sha256 = wrong;
        t.fake
            .w()
            .objects
            .insert(manifest_key(&h('a')), serde_json::to_vec(&m).unwrap());
        let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
        assert!(matches!(
            t.inst.tick(Some(&r), D + 1).await,
            TickOutcome::Refused { running: None, .. }
        ));
        assert!(t.fake.w().starts.is_empty());
        assert!(t
            .fake
            .w()
            .alarms
            .iter()
            .any(|a| a.contains("another release log")));
    }
}

#[tokio::test(start_paused = true)]
async fn s71_78_first_install_starts_todays_activation_at_once() {
    let mut t = setup("first-install");
    t.publish('a', 5000);
    // Activated an hour ago (after the last midnight) and nothing runs: start now, not at midnight.
    let r = report(vec![act(4, 'a', D + 1_000)], &[]);
    assert_eq!(
        t.inst.tick(Some(&r), D + 3_600_000).await,
        TickOutcome::Swapped { pcr0: h('a') }
    );
    assert_eq!(
        target(&t.keys),
        Some(Target::Vsock {
            cid: CID,
            port: 5000
        })
    );
}

#[tokio::test(start_paused = true)]
async fn s71_78_switched_off_newest_is_never_started_and_nothing_eligible_stays_stopped() {
    let mut t = setup("first-install-off");
    t.publish('a', 5000);
    let r = report(vec![act(4, 'a', D + 1_000)], &['a']);
    assert_eq!(
        t.inst.tick(Some(&r), D + 3_600_000).await,
        TickOutcome::Stopped
    );
    assert!(t.fake.w().starts.is_empty());
    assert_eq!(
        t.inst.tick(Some(&report(vec![], &[])), D + 3_660_000).await,
        TickOutcome::Stopped
    );
    assert!(t.fake.w().starts.is_empty());
}

#[tokio::test(start_paused = true)]
async fn s71_78_door_restart_with_a_live_enclave_does_not_skip_midnight() {
    let mut t = setup("restart-live");
    t.publish('a', 5000);
    t.publish('b', 5001);
    // The door restarted: its record is empty, but the enclave from before (a) still runs.
    t.fake.w().running = Some((h('a'), "NONE".into()));
    let r = report(vec![act(2, 'a', D - DAY_MS), act(4, 'b', D + 1_000)], &[]);
    // b is visible only since today: a box is running, so the midnight cutoff applies and a (re)starts, never b.
    assert_eq!(
        t.inst.tick(Some(&r), D + 3_600_000).await,
        TickOutcome::Swapped { pcr0: h('a') }
    );
    assert!(!t.fake.w().starts.contains(&h('b')));
}

#[tokio::test(start_paused = true)]
async fn s63_6_first_boot_is_not_killed_for_silence_and_opens_when_it_answers() {
    let mut t = setup("first-boot-wait");
    // A version that never booted on this door, silent at first (waiting on its login anchor).
    t.fake.publish('a', 5000);
    t.fake.w().healthy.clear();
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert_eq!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Swapped { pcr0: h('a') }
    );
    // Not killed, relays still closed, a first-boot alarm.
    assert!(t.fake.w().running.is_some());
    assert_eq!(t.fake.w().terminations, 1, "only the pre-start stop");
    assert_eq!(target(&t.keys), None);
    assert!(t.fake.w().alarms.iter().any(|a| a.contains("first boot")));
    // Still silent: an alarm again after 10 minutes, never a kill.
    let n = t.fake.w().alarms.len();
    assert_eq!(
        t.inst.tick(Some(&r), D + 5 * 60_000).await,
        TickOutcome::Unchanged
    );
    assert_eq!(t.fake.w().alarms.len(), n);
    assert_eq!(
        t.inst.tick(Some(&r), D + 11 * 60_000).await,
        TickOutcome::Unchanged
    );
    assert!(t.fake.w().alarms.len() > n);
    assert!(t.fake.w().running.is_some());
    // It answers: relays open, the version is marked booted.
    t.fake.w().healthy.push(h('a'));
    assert_eq!(
        t.inst.tick(Some(&r), D + 12 * 60_000).await,
        TickOutcome::Unchanged
    );
    assert_eq!(
        target(&t.keys),
        Some(Target::Vsock {
            cid: CID,
            port: 5000
        })
    );
    assert!(t._dir.0.join(format!("booted-{}", h('a'))).exists());
}

#[tokio::test(start_paused = true)]
async fn s63_6_non_first_boot_keeps_the_120_s_kill_and_logs_the_enclave_state() {
    let mut t = setup("non-first-kill");
    t.publish('a', 5000); // booted before on this door
    t.fake.w().healthy.clear();
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Refused { running: None, .. }
    ));
    assert!(t.fake.w().running.is_none());
    // The alarm says what nitro-cli saw before the kill.
    assert!(t
        .fake
        .w()
        .alarms
        .iter()
        .any(|a| a.contains("not healthy after") && a.contains("RUNNING")));
}

#[tokio::test(start_paused = true)]
async fn s63_6_first_boot_that_exits_is_still_a_failure() {
    let mut t = setup("first-boot-exit");
    t.fake.publish('a', 5000);
    t.fake.w().healthy.clear();
    t.fake.w().debug = true; // never counts as running production
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Refused { running: None, .. }
    ));
}

#[tokio::test(start_paused = true)]
async fn s71_78_started_version_is_kept_next_tick_when_older_one_is_switched_off() {
    // The sequence: seq 4 (yesterday) switched off by seq 8, seq 7 activated today. Nothing runs, so §71.78
    // starts seq 7 at once; the next tick must keep it, not stop it.
    let mut t = setup("keep-started");
    t.publish('a', 5000);
    t.publish('b', 5001);
    let r = report(
        vec![act(4, 'a', D - DAY_MS), act(7, 'b', D + 1_000)],
        &['a'],
    );
    assert_eq!(
        t.inst.tick(Some(&r), D + 60_000).await,
        TickOutcome::Swapped { pcr0: h('b') }
    );
    assert_eq!(
        t.inst.tick(Some(&r), D + 120_000).await,
        TickOutcome::Unchanged
    );
    assert_eq!(
        t.inst.tick(Some(&r), D + 3_600_000).await,
        TickOutcome::Unchanged
    );
    assert_eq!(t.fake.w().starts, vec![h('b')]);
}

#[tokio::test(start_paused = true)]
async fn s71_78_started_version_is_not_swapped_back_to_an_older_one_mid_day() {
    let mut t = setup("no-swap-back");
    t.publish('a', 5000);
    t.publish('b', 5001);
    let r = report(vec![act(2, 'a', D - DAY_MS), act(4, 'b', D + 1_000)], &[]);
    assert_eq!(
        t.inst.tick(Some(&r), D + 60_000).await,
        TickOutcome::Swapped { pcr0: h('b') }
    );
    assert_eq!(
        t.inst.tick(Some(&r), D + 120_000).await,
        TickOutcome::Unchanged
    );
    assert_eq!(t.fake.w().starts, vec![h('b')]);
}

#[tokio::test(start_paused = true)]
async fn s71_78_running_version_switched_off_stops_and_newer_one_hands_over_at_midnight() {
    let mut t = setup("off-and-handover");
    t.publish('b', 5001);
    t.publish('c', 5002);
    let r = report(vec![act(4, 'b', D + 1_000)], &[]);
    assert_eq!(
        t.inst.tick(Some(&r), D + 60_000).await,
        TickOutcome::Swapped { pcr0: h('b') }
    );
    // A newer activation today: b keeps running until 00:00, then c takes over.
    let r2 = report(vec![act(4, 'b', D + 1_000), act(6, 'c', D + 2_000)], &[]);
    assert_eq!(
        t.inst.tick(Some(&r2), D + 120_000).await,
        TickOutcome::Unchanged
    );
    assert_eq!(
        t.inst.tick(Some(&r2), D + DAY_MS).await,
        TickOutcome::Swapped { pcr0: h('c') }
    );
    // The running version switched off, nothing else on: stopped.
    let r3 = report(
        vec![act(4, 'b', D + 1_000), act(6, 'c', D + 2_000)],
        &['c', 'b'],
    );
    assert_eq!(
        t.inst.tick(Some(&r3), D + DAY_MS + 60_000).await,
        TickOutcome::Stopped
    );
    assert!(t.fake.w().running.is_none());
}

#[tokio::test(start_paused = true)]
async fn s71_82_b_running_version_switched_off_newest_still_on_starts_in_the_same_tick() {
    let mut t = setup("82b");
    t.publish('a', 5000);
    t.publish('b', 5001);
    t.publish('c', 5002);
    // a runs (from yesterday); b and c are activated today.
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert_eq!(
        t.inst.tick(Some(&r), D + 1_000).await,
        TickOutcome::Swapped { pcr0: h('a') }
    );
    // a is switched off mid-day: c, the newest version still on, starts at once, in this very tick (no Stopped).
    let r = report(
        vec![
            act(2, 'a', D - DAY_MS),
            act(4, 'b', D + 2_000),
            act(6, 'c', D + 3_000),
        ],
        &['a'],
    );
    assert_eq!(
        t.inst.tick(Some(&r), D + 60_000).await,
        TickOutcome::Swapped { pcr0: h('c') }
    );
    assert_eq!(t.fake.w().starts, vec![h('a'), h('c')]);
    // And it stays.
    assert_eq!(
        t.inst.tick(Some(&r), D + 120_000).await,
        TickOutcome::Unchanged
    );
}

#[tokio::test(start_paused = true)]
async fn s71_82_d_midnight_with_only_older_or_switched_off_candidates_changes_nothing() {
    let mut t = setup("82d");
    t.publish('a', 5000);
    t.publish('b', 5001);
    t.publish('c', 5002);
    // b runs (started under §71.78 today); a is older, c is newer but switched off.
    let r = report(
        vec![
            act(2, 'a', D - DAY_MS),
            act(4, 'b', D + 1_000),
            act(6, 'c', D + 2_000),
        ],
        &['c'],
    );
    assert_eq!(
        t.inst.tick(Some(&r), D + 60_000).await,
        TickOutcome::Swapped { pcr0: h('b') }
    );
    // The next midnight: a is older, c is switched off: nothing changes.
    assert_eq!(
        t.inst.tick(Some(&r), D + DAY_MS).await,
        TickOutcome::Unchanged
    );
    assert_eq!(
        t.inst.tick(Some(&r), D + DAY_MS + 60_000).await,
        TickOutcome::Unchanged
    );
    assert_eq!(t.fake.w().starts, vec![h('b')]);
}

#[tokio::test(start_paused = true)]
async fn s71_82_rollback_never_restores_a_version_that_is_no_longer_activated() {
    let mut t = setup("no-restore-unactivated");
    t.publish('a', 5000);
    t.publish('b', 5001);
    let r = report(vec![act(2, 'a', D - DAY_MS)], &[]);
    assert_eq!(
        t.inst.tick(Some(&r), D + 1_000).await,
        TickOutcome::Swapped { pcr0: h('a') }
    );
    // a's activation is gone from the log view; b (today) is the only version on, and b fails its health check.
    t.fake.w().healthy.retain(|p| *p != h('b'));
    let r = report(vec![act(4, 'b', D + 2_000)], &[]);
    assert!(matches!(
        t.inst.tick(Some(&r), D + 60_000).await,
        TickOutcome::Refused { running: None, .. }
    ));
    // a was not brought back.
    assert_eq!(t.fake.w().starts, vec![h('a'), h('b')]);
    assert!(t.fake.w().running.is_none());
}

// ---- FORMATS §71.161: staging's installer runs a release only with a matching dev_passed ----

fn image(name: &str, d: &str) -> ImageRef {
    ImageRef {
        name: name.into(),
        digest: format!("sha256:{}", Hash32::of(d.as_bytes()).0),
        inputs_sha256: Hash32::of(format!("in-{d}").as_bytes()),
    }
}

/// The box release behind `act(seq, c, ..)` (release_seq = seq - 1): source `src`, a `box` and the sidecar.
fn with_release(r: &mut LogReport, a: &Activation, src: &[u8]) {
    r.releases.insert(
        a.release_seq,
        ReleaseSeen {
            source_sha256: Hash32::of(src),
            images: vec![
                image("box", "real-box"),
                image("pb-box-client", "real-sidecar"),
            ],
            pcr0: Some(a.pcr0.clone()),
            box_config_sha256: signed_cfg(&a.pcr0),
            box_main: Some(box_main("aarch64-unknown-linux-gnu")),
        },
    );
}

/// box-main as built for `arch` from the one build definition (FORMATS §71.186: same inputs on both arches).
fn box_main(arch: &str) -> pb_formats::releaselog::BoxMain {
    pb_formats::releaselog::BoxMain {
        sha256: Hash32::of(arch.as_bytes()),
        arch: arch.into(),
        inputs_sha256: Hash32::of(b"box-main inputs"),
        features: vec!["nitro".into()],
    }
}

/// A dev_passed for source `src` (box releases: every image is a stand-in, so `images` is empty).
/// A `box_main` dev_passed (FORMATS §71.187): `images` plus dev's own box image and the release's one sidecar;
/// dev's box-main is the x86_64 build of the same definition.
fn with_dev_passed(r: &mut LogReport, seq: u64, src: &[u8], mut images: Vec<ImageRef>) {
    images.push(image("box", "dev-box"));
    images.push(image("pb-box-client", "real-sidecar"));
    r.dev_passed.push(DevPassedSeen {
        seq,
        source_sha256: Hash32::of(src),
        images,
        suite_sha256: Hash32::of(b"suite"),
        box_main: Some(box_main("x86_64-unknown-linux-gnu")),
        v2: true,
    });
}

/// A log that registered Kd at seq 1 (staging), with box version `a` activated at seq 4 (its release at 3).
fn gated(t: &T) -> (LogReport, Activation) {
    t.publish('a', 5000);
    let a = act(4, 'a', D - DAY_MS);
    let mut r = report(vec![a.clone()], &[]);
    r.dev_runner_since = Some(1);
    with_release(&mut r, &a, b"box src");
    (r, a)
}

fn refused_for_dev_passed(t: &T, out: TickOutcome) {
    assert_eq!(
        out,
        TickOutcome::Refused {
            pcr0: h('a'),
            running: None
        }
    );
    assert!(t.fake.w().starts.is_empty(), "nothing may start");
    assert!(
        t.fake.w().alarms.iter().any(|m| m.contains("dev_passed")),
        "{:?}",
        t.fake.w().alarms
    );
}

#[tokio::test(start_paused = true)]
async fn s71_161_matching_dev_passed_runs_the_release() {
    let mut t = setup("dev-ok");
    let (mut r, _) = gated(&t);
    with_dev_passed(&mut r, 2, b"box src", vec![]);
    assert_eq!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Swapped { pcr0: h('a') }
    );
}

#[tokio::test(start_paused = true)]
async fn s71_161_reject_no_dev_passed() {
    let mut t = setup("dev-none");
    let (r, _) = gated(&t);
    let out = t.inst.tick(Some(&r), D + 1).await;
    refused_for_dev_passed(&t, out);
}

#[tokio::test(start_paused = true)]
async fn s71_161_reject_dev_passed_for_another_image_set() {
    let mut t = setup("dev-images");
    let (mut r, _) = gated(&t);
    with_dev_passed(&mut r, 2, b"box src", vec![image("pb-api", "api")]);
    let out = t.inst.tick(Some(&r), D + 1).await;
    refused_for_dev_passed(&t, out);
}

#[tokio::test(start_paused = true)]
async fn s71_161_reject_dev_passed_for_another_source() {
    let mut t = setup("dev-source");
    let (mut r, _) = gated(&t);
    with_dev_passed(&mut r, 2, b"other src", vec![]);
    let out = t.inst.tick(Some(&r), D + 1).await;
    refused_for_dev_passed(&t, out);
}

#[tokio::test(start_paused = true)]
async fn s71_161_reject_off_switch_after_dev_passed() {
    for which in ["all", "box"] {
        let mut t = setup(&format!("dev-off-{which}"));
        let (mut r, a) = gated(&t);
        with_dev_passed(&mut r, 2, b"box src", vec![]);
        match which {
            "all" => r.last_off_all = Some(3),
            _ => {
                r.last_off_box_version.insert(a.pcr0.clone(), 3);
            }
        }
        let out = t.inst.tick(Some(&r), D + 1).await;
        refused_for_dev_passed(&t, out);
    }
}

/// An activation from before Kd was registered keeps running across a door restart: no dev_passed could exist then.
#[tokio::test(start_paused = true)]
async fn s71_161_activation_before_kd_registration_is_not_gated() {
    let mut t = setup("dev-before");
    let (mut r, _) = gated(&t);
    r.dev_runner_since = Some(5);
    assert_eq!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Swapped { pcr0: h('a') }
    );
}

/// Prod never registers Kd: its installer never asks for dev_passed (its gate is staging_passed, §71.108).
#[tokio::test(start_paused = true)]
async fn s71_161_log_without_kd_is_not_gated() {
    let mut t = setup("dev-prod");
    let (mut r, _) = gated(&t);
    r.dev_runner_since = None;
    assert_eq!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Swapped { pcr0: h('a') }
    );
}

/// A refused new version leaves the older, pre-Kd box running; it is not stopped.
#[tokio::test(start_paused = true)]
async fn s71_161_refused_new_version_keeps_the_running_box() {
    let mut t = setup("dev-keep");
    t.publish('a', 5000);
    t.publish('b', 5001);
    let old = act(2, 'b', D - 2 * DAY_MS);
    let mut r = report(vec![old.clone()], &[]);
    r.dev_runner_since = Some(3);
    assert_eq!(
        t.inst.tick(Some(&r), D + 1).await,
        TickOutcome::Swapped { pcr0: h('b') }
    );
    let new = act(5, 'a', D);
    r.activations.push(new.clone());
    with_release(&mut r, &new, b"box src");
    let out = t.inst.tick(Some(&r), D + DAY_MS + 1).await;
    assert_eq!(
        out,
        TickOutcome::Refused {
            pcr0: h('a'),
            running: Some(h('b'))
        }
    );
    assert_eq!(t.fake.w().starts.len(), 1);
}

/// §71.169: Kd removed from the key set later leaves dev_runner_since in force: still refused, with an alarm.
#[tokio::test(start_paused = true)]
async fn s71_169_kd_removed_later_is_still_gated() {
    let mut t = setup("dev-removed");
    let (mut r, _) = gated(&t);
    // The report after a later key_set without Kd: key_set_version moved on, dev_runner_since unchanged.
    r.key_set_version = 2;
    assert_eq!(r.dev_runner_since, Some(1));
    let out = t.inst.tick(Some(&r), D + 1).await;
    refused_for_dev_passed(&t, out);
}

// FORMATS §71.205 + §71.160 l.2135: automatic rollback goes only to a release that SIGNS its
// box config. A pre-ceiling release (no field) is never installed, also not as a rollback target; the same signing
// session re-signs the previous box as a field-bearing rollback Release (same PCRs), which the door does install.
async fn rollback_after_failed_new_box(resigned: bool) -> (T, TickOutcome) {
    let mut t = setup(if resigned {
        "rb-resigned"
    } else {
        "rb-unsigned"
    });
    t.publish('a', 5000);
    t.publish('b', 5001);
    t.fake.w().healthy.retain(|p| *p != h('b'));
    // a: the old box, activated at 2 from a pre-ceiling release (seq 1) that signs no config;
    // with `resigned`, the rollback Release for a (seq 3) activated at 4; b: one with `box_main`, activated last, at 6
    // (the staging order: the new and the rollback Release signed together, the new one activated last).
    let mut acts = vec![act(2, 'a', D - 3 * DAY_MS)];
    if resigned {
        acts.push(act(4, 'a', D - 2 * DAY_MS));
    }
    acts.push(act(6, 'b', D - DAY_MS));
    let mut r = report(acts, &[]);
    r.releases.get_mut(&1).unwrap().box_config_sha256 = None;
    let first = t.inst.tick(Some(&r), D + 1).await;
    assert_eq!(
        first,
        TickOutcome::Refused {
            pcr0: h('b'),
            running: None
        }
    );
    let second = t.inst.tick(Some(&r), D + 60_000).await;
    (t, second)
}

#[tokio::test(start_paused = true)]
async fn s71_205_rollback_to_a_release_without_a_signed_config_is_refused() {
    let (t, out) = rollback_after_failed_new_box(false).await;
    assert!(
        matches!(out, TickOutcome::Refused { running: None, .. }),
        "{out:?}"
    );
    assert!(
        !t.fake.w().starts.contains(&h('a')),
        "the unsigned-config box never starts"
    );
    assert!(t
        .fake
        .w()
        .alarms
        .iter()
        .any(|a| a.contains("signs no box_config_sha256")));
}

#[tokio::test(start_paused = true)]
async fn s71_205_rollback_to_the_resigned_previous_box_works() {
    let (t, out) = rollback_after_failed_new_box(true).await;
    assert_eq!(out, TickOutcome::Swapped { pcr0: h('a') });
    assert_eq!(
        target(&t.keys),
        Some(Target::Vsock {
            cid: CID,
            port: 5000
        })
    );
}
