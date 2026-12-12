//! The box's boot sequence (slice 3b-2a): from a fresh enclave to a started recorder. The order and stop rules live
//! here, over [`BootPorts`]; the real ports (built in `main.rs` from the adapters) do the work.
//!
//! 1. Heartbeat: trusted time starts moving with the first AWS reply and keeps moving.
//! 2. The door's bootstrap session from IMDS (§63). IMDS never feeds trusted time (§67.5).
//!    Then (FORMATS §71.207) the release log, read anonymously and verified against the trust root, must activate
//!    this box's own PCR0. Otherwise, and when the log can't be read or verified, the boot stops here: nothing is
//!    generated, sealed, unsealed or emitted for an unactivated PCR0 (no KMS call, no S3 PUT, no Roles Anywhere).
//! 3. The sealing key's ARN from `find_sealing_key` (§71.32), checked through the door's reads. That ARN, never the
//!    alias, is used from here on.
//! 4. The sealed-keys step (`sealed::obtain_box_keys`), driven to completion. The door session is finished afterwards
//!    on every path, and its alarms go to the sink.
//! 5. Install the box's keys: TLS certificates and the box's own AWS session (Roles Anywhere, §37).
//! 6. §71.27 F2: the retention of the sealed version opened or written must be COMPLIANCE ≥ write + 10 years. If it
//!    isn't, or can't be read, an alarm is raised; the step itself already passed, so it never stops the boot.
//! 7. The release log is fresh (box-freshness): a re-check of step 2's read.
//! 8. The box's AWS settings pass box-awsrules' check (§53), with the sealing key from step 3.
//! 9. The recorder starts: box-attest (§64.11), box-boots/latest (§64.3), then the Startup record with the unseal's
//!    KMS calls (§61 rule 13).
//!
//! Any stop before step 9 means never serve. The box raises an alarm and restarts, and a later boot retries. Nothing
//! is sealed anew by a retry (§67.7).

use std::future::Future;

use box_attest_seal::boxkeys::BoxKeys;
use box_attest_seal::seal::KmsCallMade;

use crate::sealed::{Obtained, SealedAlarm, SealedStop, Stopped};
use crate::startup::StartDecision;

/// The boot steps' work. Each is called at most once per boot, in the module's order.
pub trait BootPorts: Send + Sync {
    /// The door's bootstrap session (box-aws `BootstrapSession`).
    type Door: Send + Sync;

    /// Step 1: spawn the heartbeat. It runs for the life of the box.
    fn start_heartbeat(&self);
    /// Step 2.
    fn door(&self) -> impl Future<Output = Result<Self::Door, String>> + Send;
    /// Step 2, second half (FORMATS §71.207): refresh the release log (anonymous read, verified against the trust
    /// root) and require an activation of this box's own PCR0. Called before anything is sealed or unsealed.
    fn own_activation(&self) -> impl Future<Output = Result<(), String>> + Send;
    /// Step 3: the sealing key's ARN for this box's PCR0.
    fn sealing_key(&self, door: &Self::Door)
        -> impl Future<Output = Result<String, String>> + Send;
    /// Step 4: `obtain_box_keys` over the door's session and that key. Must not be cancelled.
    fn unseal(
        &self,
        door: &Self::Door,
        sealing_key_arn: &str,
    ) -> impl Future<Output = Result<Obtained, Stopped>> + Send;
    /// The door session is never used again (`BootstrapSession::finish`).
    fn finish_door(&self, door: Self::Door);
    /// Step 5.
    fn install(&self, keys: &BoxKeys) -> impl Future<Output = Result<(), String>> + Send;
    /// Step 6: `Ok(true)` when the sealed version opened or written is COMPLIANCE-locked until at least its write time
    /// + 10 years.
    fn sealed_retention_ok(
        &self,
        sealed: &Obtained,
    ) -> impl Future<Output = Result<bool, String>> + Send;
    /// Step 7.
    fn release_log_fresh(&self) -> impl Future<Output = Result<(), String>> + Send;
    /// Step 8.
    fn check_settings(
        &self,
        sealing_key_arn: &str,
    ) -> impl Future<Output = Result<(), String>> + Send;
    /// Step 9: build the recorder from the keys' seed, start its flush driver, and run `startup::start_recorder` with
    /// the unseal's KMS calls.
    fn start(
        &self,
        keys: &BoxKeys,
        unseal_calls: &[KmsCallMade],
    ) -> impl Future<Output = StartDecision> + Send;
    /// Something operators must see; the boot goes on.
    fn alarm(&self, alarm: BootAlarm);
}

#[derive(Debug, PartialEq, Eq)]
pub enum BootAlarm {
    Sealed(SealedAlarm),
    /// §71.27 F2: the sealed version is not locked as it must be (or its retention couldn't be read).
    SealedRetention(String),
    /// §64.3: box-boots/latest gave no usable answer; started as "no previous boot, unverified".
    LatestUnavailable,
}

/// Why the box never serves this boot.
#[derive(Debug)]
pub enum BootStop {
    Door(String),
    /// §71.207: the release log does not activate this box's PCR0, or could not be read or verified.
    NotActivated(String),
    SealingKey(String),
    /// The sealed-keys step stopped. Its KMS calls are kept for the operators: no recorder exists to record them.
    Sealed {
        why: SealedStop,
        kms_calls: Vec<KmsCallMade>,
    },
    Install(String),
    ReleaseLog(String),
    Settings(String),
    Start(String),
}

/// Steps 1–9. `Ok` is the started recorder's decision to serve.
pub async fn boot<P: BootPorts>(ports: &P) -> Result<StartDecision, BootStop> {
    ports.start_heartbeat();
    let door = ports.door().await.map_err(BootStop::Door)?;
    if let Err(e) = ports.own_activation().await {
        ports.finish_door(door);
        return Err(BootStop::NotActivated(e));
    }
    let sealing_key_arn = match ports.sealing_key(&door).await {
        Ok(arn) => arn,
        Err(e) => {
            ports.finish_door(door);
            return Err(BootStop::SealingKey(e));
        }
    };
    let unsealed = ports.unseal(&door, &sealing_key_arn).await;
    ports.finish_door(door);
    let obtained = match unsealed {
        Ok(o) => o,
        Err(s) => {
            for a in s.alarms {
                ports.alarm(BootAlarm::Sealed(a));
            }
            return Err(BootStop::Sealed {
                why: s.why,
                kms_calls: s.kms_calls,
            });
        }
    };
    for a in obtained.alarms.iter().cloned() {
        ports.alarm(BootAlarm::Sealed(a));
    }
    ports
        .install(&obtained.keys)
        .await
        .map_err(BootStop::Install)?;
    match ports.sealed_retention_ok(&obtained).await {
        Ok(true) => {}
        Ok(false) => ports.alarm(BootAlarm::SealedRetention(format!(
            "sealed file {} is not COMPLIANCE-locked for 10 years",
            obtained.n
        ))),
        Err(e) => ports.alarm(BootAlarm::SealedRetention(e)),
    }
    ports
        .release_log_fresh()
        .await
        .map_err(BootStop::ReleaseLog)?;
    ports
        .check_settings(&sealing_key_arn)
        .await
        .map_err(BootStop::Settings)?;
    match ports.start(&obtained.keys, &obtained.kms_calls).await {
        d @ StartDecision::Serve {
            latest_unavailable, ..
        } => {
            if latest_unavailable {
                ports.alarm(BootAlarm::LatestUnavailable);
            }
            Ok(d)
        }
        StartDecision::NeverServe { reason } => Err(BootStop::Start(reason)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use box_attest_seal::boxkeys::SealedNumber;
    use pb_formats::B64u;
    use std::sync::Mutex;

    /// Records the order of calls; each step's answer is scripted.
    #[derive(Default)]
    struct Fake {
        calls: Mutex<Vec<String>>,
        alarms: Mutex<Vec<BootAlarm>>,
        door_fails: bool,
        not_activated: bool,
        log_unreadable: bool,
        key_fails: bool,
        unseal_stops: bool,
        retention: Option<Result<bool, String>>,
        settings_fail: bool,
        never_serve: bool,
        latest_unavailable: bool,
    }

    impl Fake {
        fn log(&self, s: impl Into<String>) {
            self.calls.lock().unwrap().push(s.into());
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    fn keys() -> BoxKeys {
        BoxKeys::generate(&hex::encode([1u8; 48]), 1_796_671_172_000).unwrap()
    }

    const N: SealedNumber = 1;

    impl BootPorts for Fake {
        type Door = &'static str;
        fn start_heartbeat(&self) {
            self.log("heartbeat");
        }
        async fn door(&self) -> Result<&'static str, String> {
            self.log("door");
            if self.door_fails {
                Err("IMDS refused".into())
            } else {
                Ok("door")
            }
        }
        async fn own_activation(&self) -> Result<(), String> {
            self.log("activation");
            if self.log_unreadable {
                Err("release log paused: entry 1 is not the trust root".into())
            } else if self.not_activated {
                Err("this box version is not activated in the release log".into())
            } else {
                Ok(())
            }
        }
        async fn sealing_key(&self, door: &&'static str) -> Result<String, String> {
            assert_eq!(*door, "door");
            self.log("sealing_key");
            if self.key_fails {
                Err("no sealing key for this PCR0".into())
            } else {
                Ok("arn:aws:kms:eu-central-1:111122223333:key/k".into())
            }
        }
        async fn unseal(&self, _: &&'static str, arn: &str) -> Result<Obtained, Stopped> {
            assert!(arn.contains(":key/"), "the ARN, never the alias");
            self.log("unseal");
            let alarms = vec![SealedAlarm::NoVersion(9)];
            if self.unseal_stops {
                return Err(Stopped {
                    why: SealedStop::NoFreeNumber,
                    kms_calls: vec![],
                    alarms,
                });
            }
            Ok(Obtained {
                n: N,
                keys: keys(),
                version_id: Some("v1".into()),
                created: false,
                kms_calls: vec![],
                alarms,
            })
        }
        fn finish_door(&self, _: &'static str) {
            self.log("finish_door");
        }
        async fn install(&self, _: &BoxKeys) -> Result<(), String> {
            self.log("install");
            Ok(())
        }
        async fn sealed_retention_ok(&self, sealed: &Obtained) -> Result<bool, String> {
            assert_eq!(sealed.version_id.as_deref(), Some("v1"));
            self.log("retention");
            self.retention.clone().unwrap_or(Ok(true))
        }
        async fn release_log_fresh(&self) -> Result<(), String> {
            self.log("release_log");
            Ok(())
        }
        async fn check_settings(&self, arn: &str) -> Result<(), String> {
            assert!(arn.contains(":key/"), "the checked key is the used key");
            self.log("settings");
            if self.settings_fail {
                Err("a policy differs from its template".into())
            } else {
                Ok(())
            }
        }
        async fn start(&self, _: &BoxKeys, _: &[KmsCallMade]) -> StartDecision {
            self.log("start");
            if self.never_serve {
                StartDecision::NeverServe {
                    reason: "box-attest refused".into(),
                }
            } else {
                StartDecision::Serve {
                    boot_id: B64u::encode(&[3; 16]),
                    prev_verified: Some(true),
                    latest_unavailable: self.latest_unavailable,
                }
            }
        }
        fn alarm(&self, a: BootAlarm) {
            self.alarms.lock().unwrap().push(a);
        }
    }

    const ALL: [&str; 11] = [
        "heartbeat",
        "door",
        "activation",
        "sealing_key",
        "unseal",
        "finish_door",
        "install",
        "retention",
        "release_log",
        "settings",
        "start",
    ];

    // The boot order (module docs, §63, §71.32, §71.27, §53, §64.11): every step once, in order, and the sealed step's
    // alarms reach the sink.
    #[tokio::test]
    async fn boots_in_order() {
        let f = Fake::default();
        assert!(matches!(boot(&f).await, Ok(StartDecision::Serve { .. })));
        assert_eq!(f.calls(), ALL);
        assert_eq!(
            *f.alarms.lock().unwrap(),
            [BootAlarm::Sealed(SealedAlarm::NoVersion(9))]
        );
    }

    // FORMATS §71.207 permanent negative: an unactivated PCR0 (even with a KMS policy that wrongly allows it) or a
    // release log that can't be read or verified stops the boot right after the door: no sealing-key lookup, no
    // unseal (no GenerateDataKey/Decrypt, no sealed PUT), no install (no login-CA line, no Roles Anywhere), no start.
    // Anchor: boots_in_order (activated → the full chain to Serve).
    #[tokio::test]
    async fn an_unactivated_pcr0_stops_before_anything_is_sealed() {
        for (not_activated, log_unreadable) in [(true, false), (false, true), (true, true)] {
            let f = Fake {
                not_activated,
                log_unreadable,
                ..Fake::default()
            };
            assert!(matches!(boot(&f).await, Err(BootStop::NotActivated(_))));
            assert_eq!(
                f.calls(),
                ["heartbeat", "door", "activation", "finish_door"]
            );
            assert!(f.alarms.lock().unwrap().is_empty());
        }
    }

    // §63 + §71.32: the door session is finished on every path once it exists, including a failed sealing-key
    // lookup and a stopped sealed step; no later step runs after a stop.
    #[tokio::test]
    async fn the_door_is_always_finished_and_stops_end_the_boot() {
        let f = Fake {
            door_fails: true,
            ..Fake::default()
        };
        assert!(matches!(boot(&f).await, Err(BootStop::Door(_))));
        assert_eq!(f.calls(), ALL[..2]);

        let f = Fake {
            key_fails: true,
            ..Fake::default()
        };
        assert!(matches!(boot(&f).await, Err(BootStop::SealingKey(_))));
        assert_eq!(
            f.calls(),
            [
                "heartbeat",
                "door",
                "activation",
                "sealing_key",
                "finish_door"
            ]
        );

        let f = Fake {
            unseal_stops: true,
            ..Fake::default()
        };
        assert!(matches!(boot(&f).await, Err(BootStop::Sealed { .. })));
        assert_eq!(f.calls(), ALL[..6]);
        assert_eq!(
            f.alarms.lock().unwrap().len(),
            1,
            "a stopped step's alarms too"
        );
    }

    // §71.27 F2: a sealed file not locked as it must be, or whose retention can't be read, raises an alarm; the boot
    // goes on (the sealed-keys step itself already passed).
    #[tokio::test]
    async fn weak_sealed_retention_alarms_but_boots() {
        for r in [
            Ok(false),
            Err("GetObjectRetention: AccessDenied".to_string()),
        ] {
            let f = Fake {
                retention: Some(r.clone()),
                ..Fake::default()
            };
            assert!(
                matches!(boot(&f).await, Ok(StartDecision::Serve { .. })),
                "{r:?}"
            );
            assert_eq!(f.calls(), ALL);
            assert!(
                f.alarms
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|a| matches!(a, BootAlarm::SealedRetention(_))),
                "{r:?}"
            );
        }
    }

    // §53: failed AWS settings never reach the ledger; §64.11/§27.3: a start that never serves stops the boot; §64.3:
    // an unusable box-boots/latest serves with an alarm.
    #[tokio::test]
    async fn settings_and_start_decide() {
        let f = Fake {
            settings_fail: true,
            ..Fake::default()
        };
        assert!(matches!(boot(&f).await, Err(BootStop::Settings(_))));
        assert_eq!(f.calls(), ALL[..10]);

        let f = Fake {
            never_serve: true,
            ..Fake::default()
        };
        assert!(matches!(boot(&f).await, Err(BootStop::Start(_))));

        let f = Fake {
            latest_unavailable: true,
            ..Fake::default()
        };
        assert!(matches!(boot(&f).await, Ok(StartDecision::Serve { .. })));
        assert!(f
            .alarms
            .lock()
            .unwrap()
            .contains(&BootAlarm::LatestUnavailable));
    }
}
