//! The door installer (FORMATS §71.24): runs only activated box versions, one at a time.
//!
//! Every tick: read the release log to its end (box-freshness follower → pb-releaselog), pick the version for this moment
//! ([`schedule::desired`]), and if it differs from what runs, verify and swap:
//!
//! 1. `eif/<pcr0>.build.json`: a `BuildManifest` whose PCR0–2 equal the activation's, whose trust root is the door's
//!    own, and whose `box_config_sha256` equals the SIGNED one (it is unsigned, so it never decides anything alone).
//! 2. `eif/<pcr0>.box-config.json`: SHA-256 equal to the `box_config_sha256` the activated release SIGNS (FORMATS
//!    §71.205); it gives the inbound map and the vsock-proxy allow-list. A release that signs none is refused.
//! 3. `eif/<pcr0>.eif`: `nitro-cli describe-eif` PCR0–2 equal the activation's.
//! 4. Terminate the old box, close the relays, set the proxies, run the new box (never two at once).
//! 5. Healthy = RUNNING (not debug) and the attestation endpoint answers within 120 s; then the relays open.
//!    Otherwise the previous version is restarted and the failed one is skipped until the next 00:00 UTC.
//!
//! 0. Once the log registered Kd (staging, FORMATS §71.161), an activation after that needs `dev_gate` to admit its
//!    release: a matching all-green `dev_passed` and no All/BoxVersion off switch after it.
//!
//! Any failed check refuses with an alarm and leaves the running box alone. A log that is not fresh changes nothing.
//! Alarms go to the journal (stderr). KMS remains the real gate: a wrong box gets no keys.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pb_formats::common::{Hash32, UnixMillis};
use pb_formats::releaselog::{BuildManifest, Pcrs};
use pb_releaselog::{Activation, LogReport};

use crate::config::{box_routes, BoxRoutes};
use crate::nitro::{Enclaves, Resources};
use crate::relay::{inbound_map, Target, TargetCell};
use crate::schedule::{desired, last_midnight};

pub const HEALTH_DEADLINE: Duration = Duration::from_secs(120);
/// While a first boot has not answered, an alarm this often instead of a kill (§63.6: it may wait on the anchor).
pub const FIRST_BOOT_ALARM_MS: i64 = 10 * 60 * 1000;
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
pub const MAX_BOX_CONFIG_BYTES: usize = 256 * 1024;

pub fn manifest_key(pcr0: &str) -> String {
    format!("eif/{pcr0}.build.json")
}
pub fn box_config_key(pcr0: &str) -> String {
    format!("eif/{pcr0}.box-config.json")
}
pub fn eif_key(pcr0: &str) -> String {
    format!("eif/{pcr0}.eif")
}

/// Reads of the `eif/` files.
pub trait Artifacts: Send + Sync {
    fn small(
        &self,
        key: &str,
        max_bytes: usize,
    ) -> impl Future<Output = Result<Vec<u8>, String>> + Send;
    /// Downloads `eif/<pcr0>.eif` to `dest` (replacing it).
    fn eif(&self, pcr0: &str, dest: &Path) -> impl Future<Output = Result<(), String>> + Send;
}

/// Does the box's attestation endpoint answer?
pub trait Health: Send + Sync {
    fn attestation_answers(
        &self,
        cid: u32,
        keys_page_vsock: u32,
        first_boot: bool,
    ) -> impl Future<Output = bool> + Send;
}

/// The vsock-proxy processes.
pub trait Proxies: Send + Sync {
    fn apply(&self, routes: &BoxRoutes) -> impl Future<Output = Result<(), String>> + Send;
    fn stop(&self) -> impl Future<Output = ()> + Send;
}

/// Where alarms go (the journal).
pub trait Alarms: Send + Sync {
    fn alarm(&self, what: &str);
}

pub struct Journal;
impl Alarms for Journal {
    fn alarm(&self, what: &str) {
        eprintln!("ALARM caphub-door: {what}");
    }
}

/// A version that passed every check and can be started.
#[derive(Clone, Debug, PartialEq)]
pub struct Prepared {
    pub activation: Activation,
    pub routes: BoxRoutes,
    pub eif: PathBuf,
}

#[derive(Debug, PartialEq)]
pub enum TickOutcome {
    /// The log is not fresh: nothing changed.
    LogNotFresh,
    Unchanged,
    Swapped {
        pcr0: String,
    },
    /// No version is on: the box was stopped.
    Stopped,
    /// The wanted version failed a check or its health check; `running` is what runs now.
    Refused {
        pcr0: String,
        running: Option<String>,
    },
}

pub struct Installer<E, A, H, P, L> {
    pub enclaves: E,
    pub artifacts: A,
    pub health: H,
    pub proxies: P,
    pub alarms: L,
    pub trust_root: Hash32,
    pub resources: Resources,
    pub eif_dir: PathBuf,
    pub keys_page: TargetCell,
    pub orders: TargetCell,
    pub health_deadline: Duration,
    pub health_poll: Duration,
    running: Option<Prepared>,
    /// PCR0s that failed since `failed_day` (a midnight), skipped until the next one.
    failed: Vec<String>,
    failed_day: UnixMillis,
    /// The running box is on its first boot and has not answered yet: relays closed, no kill; the time of the last
    /// waiting alarm.
    pending_alarm_at: Option<UnixMillis>,
}

/// How a start ended.
#[derive(Debug, PartialEq, Eq)]
enum Started {
    /// Healthy; relays open.
    Up,
    /// First boot, enclave RUNNING but not answering yet: left running, relays closed.
    Pending,
    Failed,
}

impl<E: Enclaves, A: Artifacts, H: Health, P: Proxies, L: Alarms> Installer<E, A, H, P, L> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        enclaves: E,
        artifacts: A,
        health: H,
        proxies: P,
        alarms: L,
        trust_root: Hash32,
        resources: Resources,
        eif_dir: PathBuf,
        keys_page: TargetCell,
        orders: TargetCell,
    ) -> Self {
        Installer {
            enclaves,
            artifacts,
            health,
            proxies,
            alarms,
            trust_root,
            resources,
            eif_dir,
            keys_page,
            orders,
            health_deadline: HEALTH_DEADLINE,
            health_poll: Duration::from_secs(2),
            running: None,
            failed: Vec::new(),
            failed_day: i64::MIN,
            pending_alarm_at: None,
        }
    }

    pub fn running(&self) -> Option<&Activation> {
        self.running.as_ref().map(|p| &p.activation)
    }

    /// One step. `report` is None when the follower is not fresh.
    pub async fn tick(&mut self, report: Option<&LogReport>, now: UnixMillis) -> TickOutcome {
        let Some(report) = report else {
            self.alarms
                .alarm("release log not fresh; keeping the running box");
            return TickOutcome::LogNotFresh;
        };
        let day = last_midnight(now);
        if day != self.failed_day {
            self.failed.clear();
            self.failed_day = day;
        }
        // "No box running" (§71.78) means nitro-cli shows no enclave either: after a door restart the record is empty
        // while the old enclave still serves, and it must not be replaced mid-day. A describe error counts as running.
        let box_running = self.running.is_some() || self.any_enclave().await;
        let running_pcr0 = self.running.as_ref().map(|p| p.activation.pcr0.clone());
        let want = desired(
            report,
            now,
            &self.failed,
            box_running,
            running_pcr0.as_deref(),
        )
        .cloned();
        // §71.82(b): the running version was switched off (or failed) and nothing is eligible under the midnight rule:
        // the newest version still on starts at once (§71.78), in this tick, rather than a stop now and a start later.
        let want = match want {
            None if self.running.is_some() => {
                desired(report, now, &self.failed, false, None).cloned()
            }
            w => w,
        };
        let Some(want) = want else {
            if self.running.is_some() || self.any_enclave().await {
                self.alarms
                    .alarm("no activated box version is on; stopping the box");
                self.stop_box().await;
                self.running = None;
                self.pending_alarm_at = None;
            }
            return TickOutcome::Stopped;
        };
        if let Some(cur) = &self.running {
            if cur.activation.pcr0 == want.pcr0 {
                if self.still_running().await {
                    // A newer activation naming the same code needs no restart.
                    self.running.as_mut().expect("checked").activation = want;
                    if let Some(at) = self.pending_alarm_at {
                        let p = self.running.clone().expect("checked");
                        if self.box_answers(&p, true).await {
                            self.mark_up(&p);
                            self.pending_alarm_at = None;
                        } else if now - at >= FIRST_BOOT_ALARM_MS {
                            self.alarms.alarm(&format!(
                                "box {} first boot: still not answering after {} min (§63.6: login anchor registered?)",
                                short(&p.activation.pcr0),
                                FIRST_BOOT_ALARM_MS / 60_000
                            ));
                            self.pending_alarm_at = Some(now);
                        }
                    }
                    return TickOutcome::Unchanged;
                }
                self.alarms.alarm(&format!(
                    "box {} is not running; restarting it",
                    short(&want.pcr0)
                ));
            }
        }
        // FORMATS §71.161: once the log has registered Kd, no activation after that runs without a matching
        // dev_passed (staging). Prod never registers Kd, so it never applies there; no setting can turn it off.
        let gated = match report.dev_runner_since {
            Some(k) if want.seq > k => report
                .dev_gate(want.release_seq)
                .map(|_| ())
                .map_err(|e| format!("dev_passed (§71.161): {e}")),
            _ => Ok(()),
        };
        let prepared = match gated {
            Ok(()) => {
                // FORMATS §71.205: the config is bound by the activated release's SIGNED field, never by the
                // unsigned build manifest.
                let signed = report
                    .releases
                    .get(&want.release_seq)
                    .and_then(|r| r.box_config_sha256.clone());
                self.prepare(&want, signed.as_ref()).await
            }
            Err(e) => Err(e),
        };
        let prepared = match prepared {
            Ok(p) => p,
            Err(e) => {
                self.alarms
                    .alarm(&format!("refusing box {}: {e}", short(&want.pcr0)));
                self.failed.push(want.pcr0.clone());
                // The running box stays only while it is itself still on; the next tick tries the next version.
                // An enclave this installer did not start (left from before a door restart) is unverified: stopped.
                let switched_off = self
                    .running
                    .as_ref()
                    .is_some_and(|r| report.box_versions_off.contains_key(&r.activation.pcr0));
                let unverified = self.running.is_none() && self.any_enclave().await;
                if switched_off || unverified {
                    self.alarms
                        .alarm("running box is switched off or unverified; stopping it");
                    self.stop_box().await;
                    self.running = None;
                }
                return TickOutcome::Refused {
                    pcr0: want.pcr0,
                    running: self.running.as_ref().map(|p| p.activation.pcr0.clone()),
                };
            }
        };
        let previous = self.running.take();
        self.pending_alarm_at = None;
        match self.start(&prepared).await {
            Started::Up => {
                self.running = Some(prepared);
                return TickOutcome::Swapped { pcr0: want.pcr0 };
            }
            Started::Pending => {
                // First boot (§63.6): RUNNING but silent. Kept, relays closed; an alarm every 10 min, never a kill.
                self.alarms.alarm(&format!(
                    "box {} first boot: running but not answering yet; waiting (no kill, §63.6)",
                    short(&want.pcr0)
                ));
                self.pending_alarm_at = Some(now);
                self.running = Some(prepared);
                return TickOutcome::Swapped { pcr0: want.pcr0 };
            }
            Started::Failed => {}
        }
        self.alarms.alarm(&format!(
            "box {} failed its health check",
            short(&want.pcr0)
        ));
        self.failed.push(want.pcr0.clone());
        if let Some(prev) = previous.filter(|p| {
            // Only a version that is still activated, not switched off and not failed may come back.
            p.activation.pcr0 != want.pcr0
                && !report.box_versions_off.contains_key(&p.activation.pcr0)
                && !self.failed.contains(&p.activation.pcr0)
                && report
                    .activations
                    .iter()
                    .any(|a| a.pcr0 == p.activation.pcr0)
        }) {
            // §71.24: the previous version comes back. Its files are re-checked before it starts.
            match self.recheck(&prev).await {
                Ok(()) if self.start(&prev).await != Started::Failed => self.running = Some(prev),
                Ok(()) => self.alarms.alarm(&format!(
                    "previous box {} failed too",
                    short(&prev.activation.pcr0)
                )),
                Err(e) => self.alarms.alarm(&format!(
                    "previous box {}: {e}",
                    short(&prev.activation.pcr0)
                )),
            }
        }
        if self.running.is_none() {
            self.stop_box().await;
        }
        TickOutcome::Refused {
            pcr0: want.pcr0,
            running: self.running.as_ref().map(|p| p.activation.pcr0.clone()),
        }
    }

    async fn any_enclave(&self) -> bool {
        !matches!(self.enclaves.describe().await, Ok(v) if v.is_empty())
    }

    async fn still_running(&self) -> bool {
        matches!(self.enclaves.describe().await, Ok(v) if v.len() == 1 && v[0].running_production())
    }

    /// Checks 1–3. The EIF is downloaded only if the small files pass. `signed_box_config` is the activated
    /// release's signed `box_config_sha256` (FORMATS §71.205); without one nothing is installed.
    pub async fn prepare(
        &self,
        a: &Activation,
        signed_box_config: Option<&Hash32>,
    ) -> Result<Prepared, String> {
        let signed = signed_box_config
            .ok_or("the activated release signs no box_config_sha256 (FORMATS §71.205)")?;
        let manifest = self
            .artifacts
            .small(&manifest_key(&a.pcr0), MAX_MANIFEST_BYTES)
            .await?;
        let manifest: BuildManifest =
            serde_json::from_slice(&manifest).map_err(|e| format!("build manifest: {e}"))?;
        if manifest.pcrs != a.pcrs {
            return Err("build manifest PCRs differ from the activation".into());
        }
        // The manifest carries the sha256 of the trust-root FILE (`release/trust-root*.sha256`: the 64 hex + "\n",
        // ci/images/box-eif/build.sh), not the root itself.
        if manifest.trust_root_sha256 != trust_root_file_sha256(&self.trust_root) {
            return Err("build manifest is for another release log".into());
        }
        if manifest.box_config_sha256 != *signed {
            return Err(
                "build manifest box_config_sha256 differs from the signed release (§71.205)".into(),
            );
        }
        let cfg = self
            .artifacts
            .small(&box_config_key(&a.pcr0), MAX_BOX_CONFIG_BYTES)
            .await?;
        if Hash32::of(&cfg) != *signed {
            return Err("box config hash differs from the signed release (§71.205)".into());
        }
        let routes = box_routes(&cfg).map_err(|e| e.to_string())?;
        let eif = self.eif_dir.join(format!("{}.eif", a.pcr0));
        self.prune_eifs(&eif);
        self.artifacts.eif(&a.pcr0, &eif).await?;
        let p = Prepared {
            activation: a.clone(),
            routes,
            eif,
        };
        self.recheck(&p).await?;
        Ok(p)
    }

    /// Check 3 (again in `start`, immediately before run-enclave: the file on disk could have changed).
    async fn recheck(&self, p: &Prepared) -> Result<(), String> {
        let measured = self
            .enclaves
            .describe_eif(&p.eif)
            .await
            .map_err(|e| e.to_string())?;
        if !same_pcrs(&measured, &p.activation.pcrs) {
            return Err("EIF measurements differ from the activation".into());
        }
        Ok(())
    }

    /// Deletes every `*.eif` (and leftover `*.partial`) in the EIF directory except the running box's and `keep`,
    /// so old versions never fill the disk.
    fn prune_eifs(&self, keep: &Path) {
        let running = self.running.as_ref().map(|p| p.eif.as_path());
        let Ok(dir) = std::fs::read_dir(&self.eif_dir) else {
            return;
        };
        for e in dir.flatten() {
            let path = e.path();
            let ext = path.extension().and_then(|x| x.to_str());
            if !matches!(ext, Some("eif") | Some("partial"))
                || path == keep
                || Some(path.as_path()) == running
            {
                continue;
            }
            if let Err(err) = std::fs::remove_file(&path) {
                self.alarms
                    .alarm(&format!("removing old EIF {}: {err}", path.display()));
            }
        }
    }

    async fn stop_box(&self) {
        self.set_targets(None);
        if let Err(e) = self.enclaves.terminate_all().await {
            self.alarms.alarm(&format!("terminate: {e}"));
        }
        self.proxies.stop().await;
    }

    fn set_targets(&self, routes: Option<&BoxRoutes>) {
        let (k, o) = match routes {
            Some(r) => {
                let m = inbound_map(self.resources.cid, r.listeners);
                (Some(m[0].target.clone()), Some(m[1].target.clone()))
            }
            None => (None, None),
        };
        *self.keys_page.write().unwrap_or_else(|p| p.into_inner()) = k;
        *self.orders.write().unwrap_or_else(|p| p.into_inner()) = o;
    }

    /// Steps 4–5. Returns true when the box is up and the relays point at it.
    async fn box_answers(&self, p: &Prepared, first_boot: bool) -> bool {
        self.health
            .attestation_answers(
                self.resources.cid,
                p.routes.listeners.keys_page_vsock,
                first_boot,
            )
            .await
    }

    /// Healthy: relays open, and the version is recorded as booted on this door.
    fn mark_up(&self, p: &Prepared) {
        self.set_targets(Some(&p.routes));
        if let Err(e) = std::fs::write(self.booted_flag(&p.activation.pcr0), b"") {
            self.alarms.alarm(&format!("writing booted flag: {e}"));
        }
    }

    /// Marker that this version once passed its health check on this door (`booted-<pcr0>` in the state dir).
    fn booted_flag(&self, pcr0: &str) -> PathBuf {
        self.eif_dir.join(format!("booted-{pcr0}"))
    }

    /// What nitro-cli says about the enclave, for the alarm before a kill (the enclave has no console).
    async fn enclave_state(&self) -> String {
        match self.enclaves.describe().await {
            Ok(v) if v.is_empty() => "no enclave (it exited)".into(),
            Ok(v) => v
                .iter()
                .map(|e| format!("{} {} flags {}", e.id, e.state, e.flags))
                .collect::<Vec<_>>()
                .join("; "),
            Err(e) => format!("describe-enclaves failed: {e}"),
        }
    }

    async fn start(&self, p: &Prepared) -> Started {
        self.stop_box().await;
        // Never two boxes: proven by nitro-cli, not assumed from a terminate that may have failed.
        match self.enclaves.describe().await {
            Ok(v) if v.is_empty() => {}
            Ok(_) => {
                self.alarms
                    .alarm("an enclave is still running after terminate; not starting another");
                return Started::Failed;
            }
            Err(e) => {
                self.alarms.alarm(&format!("describe-enclaves: {e}"));
                return Started::Failed;
            }
        }
        if let Err(e) = self.proxies.apply(&p.routes).await {
            self.alarms.alarm(&format!("vsock-proxy: {e}"));
            return Started::Failed;
        }
        // Check 3 once more, immediately before the run.
        if let Err(e) = self.recheck(p).await {
            self.alarms
                .alarm(&format!("box {}: {e}", short(&p.activation.pcr0)));
            self.stop_box().await;
            return Started::Failed;
        }
        if let Err(e) = self.enclaves.run(&p.eif, self.resources).await {
            self.alarms.alarm(&format!("run-enclave: {e}"));
            self.stop_box().await;
            return Started::Failed;
        }
        // §63.6: a version that never booted here may wait on its login anchor; it is not killed for silence.
        let first_boot = !self.booted_flag(&p.activation.pcr0).exists();
        let started = tokio::time::Instant::now();
        let deadline = started + self.health_deadline;
        loop {
            let running = self.still_running().await;
            if running && self.box_answers(p, first_boot).await {
                self.mark_up(p);
                return Started::Up;
            }
            if tokio::time::Instant::now() >= deadline {
                if first_boot && running {
                    return Started::Pending;
                }
                self.alarms.alarm(&format!(
                    "box {} not healthy after {} s: {}",
                    short(&p.activation.pcr0),
                    started.elapsed().as_secs(),
                    self.enclave_state().await
                ));
                self.stop_box().await;
                return Started::Failed;
            }
            tokio::time::sleep(self.health_poll).await;
        }
    }
}

/// sha256 of the committed trust-root file for this root: its 64 hex characters and a newline (FORMATS §16).
pub fn trust_root_file_sha256(root: &Hash32) -> Hash32 {
    Hash32::of(format!("{}\n", root.0).as_bytes())
}

fn same_pcrs(a: &Pcrs, b: &Pcrs) -> bool {
    a.pcr0 == b.pcr0 && a.pcr1 == b.pcr1 && a.pcr2 == b.pcr2
}

fn short(pcr0: &str) -> &str {
    &pcr0[..pcr0.len().min(16)]
}

/// A relay target for tests and the local build.
pub fn vsock_target(cid: u32, port: u32) -> Target {
    Target::Vsock { cid, port }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_trust_root_is_the_sha256_of_the_committed_file() {
        // The trust root at 1324f2a and the trust_root_sha256 ci-repro's box-eif build wrote for it.
        let root =
            Hash32("f1402fc97f2adecbdf446f69bb8ccf0ec60003acd2c45a2d70732ae51b0f59b9".into());
        let file = trust_root_file_sha256(&root);
        assert!(
            file.0.starts_with("2e2c65f3") && file.0.ends_with("c367"),
            "{}",
            file.0
        );
    }
}
