//! Adapters: each crate's ports implemented over the box's shared handles ([`BoxDeps`]).
//!
//! Slice 3b-2 is built in parallel. Each crate's owner writes the adapter for their crate's ports in their own file
//! here, with its unit tests in that file. box-transport (box-main's owner) wires them into the boot and order paths.
//!
//! Rules for adapter authors:
//! - Edit only your own `adapters/<file>.rs`, and put its tests in it. Ask box-transport for any change to this file
//!   or any other box-main file.
//! - Time is `TrustedNow`, only from [`BoxDeps::trusted_now`] (§67.15). Never construct one, and never read the host
//!   clock.
//! - AWS goes through [`BoxDeps::aws`] (the one client that feeds trusted time). The ledger goes through
//!   [`BoxDeps::ledger`]. Records go through [`BoxDeps::recorder`].
//! - Drive KMS and signer futures to completion: no timeout or `select!` around them, because a dropped future loses
//!   its receipt.
//!
//! | file          | owner (session)                    | implements                                              |
//! |---------------|------------------------------------|---------------------------------------------------------|
//! | `limits.rs`   | caphub-box-rulebook-3b             | box-limits `PageVerifier`, `Switches` (§71.7), the index |
//! | `rulebook.rs` | caphub-box-rulebook-3b             | box-rulebook ports: StatementVerifier (ReplayClaimed),   |
//! |               |                                    | TenantKms/TenantCipher (`mode_a_arns`), ObjectStore, …   |
//! | `intake.rs`   | caphub-keys-passkeys-d3            | keys-intake `KmsPort`, `ReplayClaims`, guard seeding     |
//! | `passkeys.rs` | caphub-keys-passkeys-d3            | keys-passkeys stores and preflight (`TrustedNow`)        |
//! | `exchange.rs` | caphub-local-stack-5c (box-ex)     | box-ex `ExchangeHttp` and adapters per exchange          |
//! | `kms_s3.rs`   | caphub-box-attestation-seal-9a     | box-aws KMS/S3 for box-attest-seal and the signer        |
//! | `version_status.rs` | box-transport                | box-records `VersionStatus` over the release log         |

use std::sync::Arc;

use box_freshness::follower::ReleaseLogFollower;
use box_records::{HttpLedgerWriter, Recorder};
use pb_formats::time::TrustedNow;

use crate::aws_http::BoxAwsHttp;
use crate::config::BoxConfig;
use crate::ledger::MtlsLedger;
use crate::trusted_time::{RecorderClock, TrustedClock};

pub mod exchange;
pub mod intake;
pub mod kms_s3;
pub mod limits;
pub mod my_events;
pub mod old_keys;
pub mod order_ports;
pub mod passkeys;
pub mod rulebook;
pub mod rulebook_api;
pub mod version_status;

/// The box's recorder: ML-DSA-signed records to the ledger over mTLS, dated by trusted time.
pub type BoxRecorder = Recorder<HttpLedgerWriter<MtlsLedger>, RecorderClock>;

/// The handles every adapter is built from. One of each per boot, made by the boot driver.
#[derive(Clone)]
pub struct BoxDeps {
    /// The measured image config.
    pub config: Arc<BoxConfig>,
    /// §47 trusted time, fed only by AWS replies through [`Self::aws`].
    pub clock: Arc<TrustedClock>,
    /// The AWS client: per-host TLS profile, KMS post-quantum, Amazon roots only (§71.29). Feeds the clock.
    pub aws: Arc<BoxAwsHttp>,
    /// The ledger's box listener (mTLS; one connection per request). Queries go here; records go through
    /// [`Self::recorder`].
    pub ledger: Arc<MtlsLedger>,
    /// The started recorder. Its flush driver is running.
    pub recorder: Arc<BoxRecorder>,
    /// The release log (box-freshness): activations, switches, freshness and alarms. Switched-off status as box-records
    /// takes it: [`version_status::ReleaseLogVersions`].
    pub release_log: Arc<ReleaseLogFollower>,
    /// The enclave's attester (NSM under nitro, the stand-in in `local-standin` builds): Recipient-mode KMS calls attest with it.
    pub attester: Arc<dyn box_attest_seal::Attester + Send + Sync>,
    /// Where adapters raise alarms (operators must see these; the operation's own result is returned as usual).
    pub alarms: Arc<dyn AlarmSink>,
    /// The box's keys from the sealed-keys step (box-attest-seal): the login authority, TLS key and the file-signing
    /// key behind box-rulebook's BoxKeys port.
    pub box_keys: Arc<box_attest_seal::boxkeys::BoxKeys>,
    /// The fixed outbound routes (door vsock-proxy ports, `config.outbound`), shared by every client that dials out:
    /// exchanges build their TLS links on it.
    pub connector: Arc<box_transport::connect::Connector>,
    /// The box's own AWS session (IAM Roles Anywhere, §37), for every signed S3 and KMS call after the sealed-keys
    /// step. S3 calls also pass `expected_bucket_owner` = `config.aws.account_id` (§71.16).
    pub session: Arc<crate::session::BoxSession>,
}

/// An alarm for operators. `source` names the adapter and rule (e.g. `"rulebook §51(c)"`); `detail` may hold
/// attacker-chosen text, so sinks print it escaped.
pub trait AlarmSink: Send + Sync {
    fn alarm(&self, source: &'static str, detail: &str);
}

/// The box's alarm sink: one line on stderr per alarm, detail escaped (`{:?}`), which the door ships to its logs.
pub struct LogAlarms;

impl AlarmSink for LogAlarms {
    fn alarm(&self, source: &'static str, detail: &str) {
        eprintln!("caphub-box ALARM {source}: {detail:?}");
    }
}

/// How often [`ThrottledAlarms`] lets one source through.
pub const ALARM_THROTTLE: std::time::Duration = std::time::Duration::from_secs(60);

/// At most one alarm per source per `every`; the ones held back are counted and reported with the next one let
/// through. For alarms any caller can trigger (a statement check that can't be judged now), so they can't bury real
/// ones. The monotonic clock here only paces log lines; it decides nothing.
pub struct ThrottledAlarms {
    inner: Arc<dyn AlarmSink>,
    every: std::time::Duration,
    last: std::sync::Mutex<std::collections::HashMap<&'static str, (std::time::Instant, u64)>>,
}

impl ThrottledAlarms {
    pub fn new(inner: Arc<dyn AlarmSink>, every: std::time::Duration) -> Self {
        ThrottledAlarms {
            inner,
            every,
            last: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }
}

impl AlarmSink for ThrottledAlarms {
    fn alarm(&self, source: &'static str, detail: &str) {
        let now = std::time::Instant::now();
        let held = {
            let mut last = self.last.lock().unwrap_or_else(|p| p.into_inner());
            match last.get_mut(source) {
                Some((at, held)) if now.duration_since(*at) < self.every => {
                    *held += 1;
                    return;
                }
                Some(entry) => {
                    let held = entry.1;
                    *entry = (now, 0);
                    held
                }
                None => {
                    last.insert(source, (now, 0));
                    0
                }
            }
        };
        if held == 0 {
            self.inner.alarm(source, detail);
        } else {
            self.inner
                .alarm(source, &format!("{detail} (+{held} more held back)"));
        }
    }
}

impl BoxDeps {
    /// Trusted now (§67.15), or `None` before the first AWS reply. Adapters refuse (fail closed) on `None`.
    pub fn trusted_now(&self) -> Option<TrustedNow> {
        self.clock.trusted_now()
    }
}

#[cfg(test)]
mod throttle_tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Seen(Mutex<Vec<(&'static str, String)>>);
    impl AlarmSink for Seen {
        fn alarm(&self, source: &'static str, detail: &str) {
            self.0.lock().unwrap().push((source, detail.to_string()));
        }
    }

    // Security follow-up (alarm flood): one alarm per source per window; the held-back ones are counted into the
    // next one let through; sources are throttled independently.
    #[test]
    fn alarms_any_caller_can_trigger_are_throttled_per_source() {
        let seen = Arc::new(Seen::default());
        let t = ThrottledAlarms::new(seen.clone(), std::time::Duration::from_millis(50));
        for _ in 0..100 {
            t.alarm("a", "x");
        }
        t.alarm("b", "y");
        std::thread::sleep(std::time::Duration::from_millis(60));
        t.alarm("a", "x");
        let got = seen.0.lock().unwrap().clone();
        assert_eq!(
            got,
            [
                ("a", "x".to_string()),
                ("b", "y".to_string()),
                ("a", "x (+99 more held back)".to_string()),
            ]
        );
    }
}
