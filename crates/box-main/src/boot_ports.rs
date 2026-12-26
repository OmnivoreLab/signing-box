//! The real [`BootPorts`]: each boot step over the box's clients and the adapters (slice 3b-2a). The order and stop
//! rules are in [`crate::boot`]; this file only does the work.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use box_attest_seal::boxkeys::{sealed_object_key, BoxKeys};
use box_attest_seal::seal::KmsCallMade;
use box_attest_seal::Attester;
use box_aws::imds::BootstrapSession;
use box_freshness::follower::{RefreshState, ReleaseLogFollower};
use box_records::{HttpLedgerWriter, RecordKey, Recorder};
use box_transport::connect::Connector;
use box_transport::identity::{self_issued_cert, CertSlot, TlsIdentity};
use pb_formats::attestation::AttestationResponse;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::adapters::kms_s3::{Endpoints, KmsS3};
use crate::adapters::{AlarmSink, BoxRecorder};
use crate::aws_http::{BoxAwsHttp, KeptConnection};
use crate::boot::{BootAlarm, BootPorts};
use crate::bootstrap::{door_session, ImdsHttp, StepClock};
use crate::config::BoxConfig;
use crate::ledger::{connect_ledger, LedgerClientConfig, MtlsLedger};
use crate::sealed::{obtain_box_keys, unseal_calls, AttestSeal, Obtained, S3SealedStore, Stopped};
use crate::session::BoxSession;
use crate::startup::{start_recorder, StartDecision};
use crate::trusted_time::{RecorderClock, TrustedClock};

/// Ten years, for the sealed file's retention.
const TEN_YEARS_MS: i64 = 3653 * 24 * 3600 * 1000;
/// How long the box's self-issued TLS certificates are valid: the box version's life is far shorter.
const CERT_LIFETIME: Duration = Duration::from_secs(400 * 24 * 3600);
/// Pause between ledger retries at start.
const START_RETRY: Duration = Duration::from_secs(2);
/// Ingest attempts per record write (idempotent on record_hash).
const LEDGER_ATTEMPTS: u32 = 3;

/// What later steps and `main.rs` need from the boot.
pub struct Started {
    pub recorder: Arc<BoxRecorder>,
    pub ledger: Arc<MtlsLedger>,
    pub keys: Arc<BoxKeys>,
    pub attestation: AttestationResponse,
    /// What `/.well-known/attestation` binds for any caller's nonce: the TLS key's SPKI DER and the
    /// record public key.
    pub tls_spki_der: Vec<u8>,
    pub record_public_key: Vec<u8>,
}

/// Set by `install`, read by `check_settings` and `start`.
struct Installed {
    attestation: AttestationResponse,
    record_key: RecordKey,
    tls_spki_der: Vec<u8>,
}

pub struct RealBoot {
    pub cfg: Arc<BoxConfig>,
    pub pcr0: String,
    pub clock: Arc<TrustedClock>,
    pub aws: Arc<BoxAwsHttp>,
    pub imds: ImdsHttp,
    pub connector: Arc<Connector>,
    pub attester: Arc<dyn Attester + Send + Sync>,
    pub pins: crate::pin::AttestPinVerifierSource,
    pub keys_page_cert: Arc<CertSlot>,
    pub mtls_cert: Arc<CertSlot>,
    pub session: Arc<BoxSession>,
    pub release_log: Arc<ReleaseLogFollower>,
    pub alarms: Arc<dyn AlarmSink>,
    /// The release-log events already alarmed, shared by the boot's drain of `release_log` and the settings loop's
    /// drain of its own follower.
    pub log_alarms: Arc<LogAlarmRecord>,
    /// Set when the settings check passes (orders are refused until then).
    pub settings: Arc<crate::live::CheckedSettings>,
    installed: Mutex<Option<Installed>>,
    login_ca_der: Mutex<Option<Vec<u8>>>,
    /// Called with the sealed login CA once the keys page has its certificate, so the keys host can serve
    /// LoginAuthorityAttestation while the boot waits for the trust anchor.
    on_login_ca: Option<Arc<dyn Fn(Vec<u8>) + Send + Sync>>,
    /// SPEC-TLS-11 1-lite: the keys host's key, attested SPKI and slot, set by the install step.
    keys_cert: std::sync::OnceLock<Arc<crate::keys_cert::KeysCert>>,
    sealing_key_arn: Mutex<Option<String>>,
    pub started: Mutex<Option<Started>>,
}

/// How long the boot waits between Roles Anywhere attempts while the trust anchor isn't registered yet.
pub const ANCHOR_WAIT_FIRST: std::time::Duration = std::time::Duration::from_secs(5);
pub const ANCHOR_WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(60);
/// Failed attempts after which the wait raises an alarm (5+10+20+40+60·5 s ≈ 6 min).
pub const ANCHOR_WAIT_ALARM_AFTER: u64 = 10;

impl RealBoot {
    /// Serve the login authority's attestation from install on.
    pub fn with_login_ca_sink(mut self, f: Arc<dyn Fn(Vec<u8>) + Send + Sync>) -> Self {
        self.on_login_ca = Some(f);
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cfg: Arc<BoxConfig>,
        pcr0: String,
        clock: Arc<TrustedClock>,
        aws: Arc<BoxAwsHttp>,
        imds: ImdsHttp,
        connector: Arc<Connector>,
        attester: Arc<dyn Attester + Send + Sync>,
        pins: crate::pin::AttestPinVerifierSource,
        keys_page_cert: Arc<CertSlot>,
        mtls_cert: Arc<CertSlot>,
        release_log: Arc<ReleaseLogFollower>,
        alarms: Arc<dyn AlarmSink>,
        settings: Arc<crate::live::CheckedSettings>,
    ) -> Self {
        RealBoot {
            settings,
            session: Arc::new(BoxSession::new(clock.clone())),
            cfg,
            pcr0,
            clock,
            aws,
            imds,
            connector,
            attester,
            pins,
            keys_page_cert,
            mtls_cert,
            release_log,
            alarms,
            log_alarms: Arc::new(LogAlarmRecord::default()),
            installed: Mutex::new(None),
            login_ca_der: Mutex::new(None),
            on_login_ca: None,
            keys_cert: std::sync::OnceLock::new(),
            sealing_key_arn: Mutex::new(None),
            started: Mutex::new(None),
        }
    }

    /// The sealing key's ARN that `find_sealing_key` returned this boot.
    /// SPEC-TLS-11 1-lite: the keys host's certificate (CSR over the attested TLS key, checked install), after the
    /// install step.
    pub fn keys_cert(&self) -> Option<Arc<crate::keys_cert::KeysCert>> {
        self.keys_cert.get().cloned()
    }

    pub fn sealing_key_arn(&self) -> Option<String> {
        self.sealing_key_arn.lock().unwrap().clone()
    }

    /// The background settings check: the boot's own judge (same expectations, PCR0, sealed login CA, session and
    /// trusted clock), sent over `http`, the loop's OWN AWS client, never the order path's (`BoxDeps::aws`); and the
    /// loop's OWN release-log follower (`log`) read through `http` too, never the boot's and order path's
    /// `release_log`. `None` before the boot found its sealing key and installed the keys.
    pub fn settings_check<H: box_aws::http::AwsHttp>(
        &self,
        http: Arc<H>,
        log: crate::settings_watch::LoopFollower,
    ) -> Option<crate::settings_watch::BoxSettingsCheck<H>> {
        use crate::settings_watch::{AwsJudge, LogBucket, LoopCheck, LoopLog};
        Some(LoopCheck {
            log: LoopLog::new(log, LogBucket::from_config(&self.cfg, http.clone()))
                .with_alarms(self.alarms.clone(), self.log_alarms.clone()),
            pcr0: self.pcr0.clone(),
            judge: AwsJudge {
                cfg: self.cfg.clone(),
                sealing_key_arn: self.sealing_key_arn()?,
                login_ca_der: self.login_ca_der.lock().unwrap().clone()?,
                http,
                session: self.session.clone(),
                clock: self.clock.clone(),
            },
        })
    }

    /// What `/.well-known/attestation` needs, once the boot has started.
    pub fn attest_source(&self) -> Option<crate::live::AttestSource> {
        let s = self.started.lock().unwrap();
        let s = s.as_ref()?;
        Some(crate::live::AttestSource {
            attester: self.attester.clone(),
            tls_spki_der: s.tls_spki_der.clone(),
            record_public_key: s.record_public_key.clone(),
            attestation_root_sha256: self.attestation_root_sha256(),
        })
    }

    /// SHA-256 of the attestation root the box pins. The config validated it at load.
    fn attestation_root_sha256(&self) -> pb_formats::Hash32 {
        self.cfg
            .attestation_trust_anchor()
            .map(|a| a.root_sha256())
            .unwrap_or_else(|_| pb_formats::Hash32(String::new()))
    }

    /// The adapters' handles, once the recorder has started.
    pub fn deps(&self) -> Option<crate::adapters::BoxDeps> {
        let s = self.started.lock().unwrap();
        let s = s.as_ref()?;
        Some(crate::adapters::BoxDeps {
            config: self.cfg.clone(),
            clock: self.clock.clone(),
            aws: self.aws.clone(),
            ledger: s.ledger.clone(),
            recorder: s.recorder.clone(),
            release_log: self.release_log.clone(),
            attester: self.attester.clone(),
            alarms: self.alarms.clone(),
            box_keys: s.keys.clone(),
            connector: self.connector.clone(),
            session: self.session.clone(),
        })
    }

    fn endpoints(&self) -> Result<Endpoints, String> {
        Endpoints::from_config(&self.cfg.aws).map_err(|e| e.0)
    }
}

/// The SPKI DER of a certificate (the box's self-issued certificate carries the attested TLS key).
fn spki_der(cert: &[u8]) -> Result<Vec<u8>, String> {
    let (_, c) = x509_parser::parse_x509_certificate(cert).map_err(|e| format!("tls cert: {e}"))?;
    Ok(c.tbs_certificate.subject_pki.raw.to_vec())
}

/// A certificate's first DNS SAN, for error messages.
fn slot_name(cert: &[u8]) -> String {
    x509_parser::parse_x509_certificate(cert)
        .ok()
        .and_then(|(_, c)| {
            c.subject_alternative_name()
                .ok()
                .flatten()
                .map(|s| format!("{:?}", s.value.general_names))
        })
        .unwrap_or_default()
}

/// The one boot log line that carries the box's public login CA: `caphub-box login-ca: ` then the certificate's
/// DER as unpadded base64url. Nothing else: no key, no other field. The local stack's `stack.sh box-anchor` and
/// operators parse exactly this form.
pub fn login_ca_line(login_ca_der: &[u8]) -> String {
    format!(
        "caphub-box login-ca: {}",
        pb_formats::B64u::encode(login_ca_der).0
    )
}

/// The login CA's notBefore, in ms: it is dated at sealing, just before the create-only PUT.
fn sealed_at_ms(login_ca_der: &[u8]) -> Result<i64, String> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(login_ca_der).map_err(|e| format!("login CA: {e}"))?;
    Ok(cert.validity().not_before.timestamp().saturating_mul(1000))
}

/// Every kind of release-log alarm reaches operators: high and ordinary ones, each single-signer fork, any
/// non-zero per-key fork count, and the total beyond the items given. (One drain on its own, nothing deduplicated
/// against other drains: [`release_log_alarms_once`] with a fresh record.)
pub fn release_log_alarms(sink: &dyn AlarmSink, d: box_freshness::follower::DrainedAlarms) {
    release_log_alarms_once(sink, &LogAlarmRecord::default(), d);
}

/// How many release-log events [`LogAlarmRecord`] remembers; past it, the oldest is forgotten.
pub const LOG_ALARM_RECORD_CAP: usize = 4096;

/// The release-log events already handed to the alarm sink, shared by every drain of a release-log follower (the
/// boot's drain of the order path's follower, and the AWS settings loop's drain of its own), so the same event seen
/// by both followers is alarmed once, by whichever drains it first. In memory only, at most
/// [`LOG_ALARM_RECORD_CAP`] events; when full the oldest is evicted and the new one is STILL alarmed (once too often
/// is harmless, once too few is not). An event is marked only after the sink has it, and its identity is its whole
/// content (kind, S3 key and every field), so the same key with different content is a new alarm.
#[derive(Default)]
pub struct LogAlarmRecord(Mutex<LogAlarmSeen>);

#[derive(Default)]
struct LogAlarmSeen {
    set: std::collections::HashSet<String>,
    order: std::collections::VecDeque<String>,
}

impl LogAlarmRecord {
    pub fn raised(&self, event: &str) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .set
            .contains(event)
    }

    /// Call only after the event was handed to the sink.
    pub fn mark(&self, event: String) {
        let mut s = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if s.set.contains(&event) {
            return;
        }
        while s.order.len() >= LOG_ALARM_RECORD_CAP {
            match s.order.pop_front() {
                Some(old) => {
                    s.set.remove(&old);
                }
                None => break,
            }
        }
        s.set.insert(event.clone());
        s.order.push_back(event);
    }

    pub fn len(&self) -> usize {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// [`release_log_alarms`], deduplicated against every earlier drain through `record`: an event already alarmed is
/// not alarmed again. A per-key fork count is held back only when this drain's own fork item for that key was such a
/// repeat (a later fork by a key already reported shows only as a count, and is alarmed); the "more alarms" count
/// only when every item this drain gave was a repeat.
pub fn release_log_alarms_once(
    sink: &dyn AlarmSink,
    record: &LogAlarmRecord,
    d: box_freshness::follower::DrainedAlarms,
) {
    use box_freshness::follower::FollowerAlarm;
    let mut any_new = false;
    let once = |source: &'static str, a: &FollowerAlarm| -> bool {
        let event = format!("{source}: {a:?}");
        if record.raised(&event) {
            return false;
        }
        sink.alarm(source, &format!("{a:?}"));
        record.mark(event);
        true
    };
    for a in &d.high {
        any_new |= once("release log (high)", a);
    }
    for a in &d.ordinary {
        any_new |= once("release log", a);
    }
    let mut repeated_fork_keys = std::collections::BTreeSet::new();
    for a in &d.forks {
        if !once("release log", a) {
            if let FollowerAlarm::Log(pb_releaselog::Alarm {
                kind: pb_releaselog::AlarmKind::SingleSignerFork { key_id, .. },
                ..
            }) = a
            {
                repeated_fork_keys.insert(key_id.0.clone());
            }
        }
    }
    for (key, n) in &d.single_signer_forks {
        if *n > 0 && !repeated_fork_keys.contains(key) {
            sink.alarm(
                "release log fork",
                &format!("{n} single-signer fork(s) by key {key}"),
            );
        }
    }
    let listed = (d.high.len() + d.ordinary.len()) as u64;
    if d.total > listed && (any_new || listed == 0) {
        sink.alarm(
            "release log",
            &format!("{} more alarm(s), counted only", d.total - listed),
        );
    }
}

impl BootPorts for RealBoot {
    type Door = BootstrapSession<StepClock>;

    fn start_heartbeat(&self) {
        let (aws, host) = (self.aws.clone(), self.cfg.aws.kms_host.clone());
        tokio::spawn(
            async move { crate::heartbeat::run(&*aws, &host, crate::heartbeat::EVERY).await },
        );
    }

    async fn door(&self) -> Result<Self::Door, String> {
        door_session(&self.imds, &self.cfg.aws.door_role_name, self.clock.clone())
            .await
            .map_err(|e| e.to_string())
    }

    async fn sealing_key(&self, door: &Self::Door) -> Result<String, String> {
        let k = KmsS3::from_parts(&*self.aws, door, self.endpoints()?);
        let exp = crate::awsrules::expectations(&self.cfg, "");
        let arn = k
            .find_sealing_key(&exp, &self.pcr0)
            .await
            .map_err(|r| format!("{r:?}"))?;
        *self.sealing_key_arn.lock().unwrap() = Some(arn.clone());
        Ok(arn)
    }

    async fn unseal(&self, door: &Self::Door, sealing_key_arn: &str) -> Result<Obtained, Stopped> {
        let endpoints = match self.endpoints() {
            Ok(e) => e,
            Err(e) => {
                return Err(Stopped {
                    why: crate::sealed::SealedStop::Store(e),
                    kms_calls: vec![],
                    alarms: vec![],
                })
            }
        };
        let k = KmsS3::from_parts(&*self.aws, door, endpoints);
        let kms = k.kms();
        let store = S3SealedStore { s3: k.sealed_s3() };
        let engine = AttestSeal {
            port: &kms,
            attester: &*self.attester,
            sealing_key_arn,
        };
        obtain_box_keys(&store, &engine, &self.pcr0).await
    }

    fn finish_door(&self, door: Self::Door) {
        door.finish();
    }

    async fn install(&self, keys: &BoxKeys) -> Result<(), String> {
        let record_key =
            RecordKey::from_seed(&keys.record_seed).map_err(|e| format!("record key: {e:?}"))?;
        let key = PrivatePkcs8KeyDer::from(keys.tls_key_pkcs8.to_vec());
        let now = SystemTime::now();
        let mut certs = vec![];
        for name in [
            self.cfg.box_mtls_name.as_str(),
            self.cfg.served_keys_host.as_str(),
        ] {
            certs.push(
                self_issued_cert(&key, name, now, now + CERT_LIFETIME)
                    .map_err(|e| format!("certificate for {name}: {e}"))?,
            );
        }
        let tls_spki = spki_der(&certs[0])?;
        let nonce = pb_formats::B64u::encode(&{
            let mut n = [0u8; 32];
            aws_lc_rs::rand::fill(&mut n).map_err(|_| "rng")?;
            n
        });
        let attestation = box_attest_seal::attest::attestation_response(
            &*self.attester,
            &nonce.0,
            &tls_spki,
            record_key.public_key(),
            &self.attestation_root_sha256(),
        )
        .map_err(|e| format!("attestation: {e:?}"))?;
        let _ = self.keys_cert.set(Arc::new(crate::keys_cert::KeysCert::new(
            &self.cfg.served_keys_host,
            &keys.tls_key_pkcs8,
            attestation.tls_spki_sha256.clone(),
            self.keys_page_cert.clone(),
        )));
        for (slot, cert) in [&self.mtls_cert, &self.keys_page_cert]
            .into_iter()
            .zip(certs)
        {
            let name = slot_name(&cert);
            slot.install_attested(
                TlsIdentity {
                    cert_chain: vec![cert],
                    key: PrivateKeyDer::Pkcs8(key.clone_key()),
                },
                &attestation.tls_spki_sha256,
            )
            .map_err(|e| format!("install {name}: {e}"))?;
        }
        // On first boot, the managers register this (public) login CA as the Roles Anywhere anchor. The keys host
        // serves LoginAuthorityAttestation from now on, and the CA line stays for operators and the local stack
        // (`stack.sh box-anchor`). Base64url DER, unpadded.
        if let Some(f) = &self.on_login_ca {
            f(keys.login_ca_cert_der.clone());
        }
        eprintln!("{}", login_ca_line(&keys.login_ca_cert_der));
        let authority = keys
            .login_authority()
            .map_err(|e| format!("login authority: {e:?}"))?;
        // Wait (never give up) until Roles Anywhere accepts the authority, i.e. the anchor is registered. The
        // heartbeat keeps trusted time moving meanwhile; nothing else runs before this succeeds.
        let mut wait = ANCHOR_WAIT_FIRST;
        let mut tries: u64 = 0;
        loop {
            match self
                .session
                .refresh(
                    &*self.aws,
                    &self.cfg.aws.roles_anywhere(),
                    &authority,
                    &self.pcr0,
                )
                .await
            {
                Ok(_) => break,
                Err(e) => {
                    tries += 1;
                    if tries == 1 || tries.is_multiple_of(10) {
                        eprintln!(
                            "caphub-box: waiting for the trust anchor to be registered, Roles Anywhere try {tries}: {:?}",
                            format!("{e:?}")
                        );
                    }
                    // A misconfiguration (profile, role, region, PCR0 policy) looks the same as "not registered yet":
                    // alarm once the wait runs long (~6 min), then about hourly, so operators see it.
                    if tries == ANCHOR_WAIT_ALARM_AFTER
                        || (tries > ANCHOR_WAIT_ALARM_AFTER && tries.is_multiple_of(60))
                    {
                        self.alarms.alarm(
                            "boot trust anchor",
                            &format!("trust anchor still not accepted after {tries} tries: {e:?}"),
                        );
                    }
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(ANCHOR_WAIT_MAX);
                }
            }
        }
        *self.login_ca_der.lock().unwrap() = Some(keys.login_ca_cert_der.clone());
        *self.installed.lock().unwrap() = Some(Installed {
            attestation,
            record_key,
            tls_spki_der: tls_spki,
        });
        Ok(())
    }

    async fn sealed_retention_ok(&self, sealed: &Obtained) -> Result<bool, String> {
        let version = sealed
            .version_id
            .as_deref()
            .ok_or("S3 named no version for the sealed file")?;
        let written_ms = sealed_at_ms(&sealed.keys.login_ca_cert_der)?;
        let k = KmsS3::from_parts(&*self.aws, &*self.session, self.endpoints()?);
        let r = k
            .sealed_s3()
            .get_retention(&sealed_object_key(&self.pcr0, sealed.n), version)
            .await
            .map_err(|e| format!("GetObjectRetention: {e}"))?;
        Ok(r.mode == "COMPLIANCE" && r.retain_until_ms >= written_ms.saturating_add(TEN_YEARS_MS))
    }

    async fn own_activation(&self) -> Result<(), String> {
        // This is the same anonymous, trust-root-verified read as step 7, done before anything is sealed.
        self.release_log_fresh().await?;
        match self.release_log.activation_of(&self.pcr0) {
            Some(_) => Ok(()),
            None => Err("this box version is not activated in the release log".into()),
        }
    }

    async fn release_log_fresh(&self) -> Result<(), String> {
        let b = self.cfg.aws.release_log_bucket();
        let http = KeptConnection::new(&self.aws);
        let store = crate::release_store::ReleaseLogStore {
            s3: box_aws::s3::PublicS3 {
                http: &http,
                endpoint: &b.endpoint,
                path_style_bucket: b.path_style_bucket.as_deref(),
                expected_bucket_owner: &self.cfg.aws.operations_account_id,
            },
        };
        let state = crate::release_store::read_to_end(
            &self.release_log,
            &store,
            crate::release_store::BOOT_WALK,
            tokio::time::sleep,
        )
        .await;
        release_log_alarms_once(
            &*self.alarms,
            &self.log_alarms,
            self.release_log.drain_alarms(),
        );
        match state {
            RefreshState::Fresh { .. } => Ok(()),
            RefreshState::Paused(e) => Err(e),
        }
    }

    /// The boot's one check, which decides whether the box starts. The same function then runs in the background
    /// (crate::settings_watch, over its own AWS client, see [`RealBoot::settings_check`]).
    async fn check_settings(&self, sealing_key_arn: &str) -> Result<(), String> {
        let ca = self.login_ca_der.lock().unwrap().clone();
        // read_at: the trusted time once the check has finished; no trusted time → treated as a failure.
        let r = crate::settings_watch::check_once(
            &self.cfg,
            sealing_key_arn,
            &self.release_log,
            &self.pcr0,
            ca.as_deref(),
            &*self.aws,
            &*self.session,
            &self.clock,
        )
        .await;
        match r {
            Ok(passed) => {
                // The check's own alarms, as every round raises them (same record: each event once).
                crate::settings_watch::report_alarms_once(
                    &*self.alarms,
                    &self.log_alarms,
                    &passed.0,
                );
                self.settings.record(Some(passed));
                Ok(())
            }
            Err(e) => {
                self.settings.record(None);
                Err(e.to_string())
            }
        }
    }

    async fn start(&self, keys: &BoxKeys, calls: &[KmsCallMade]) -> StartDecision {
        let never = |reason: String| StartDecision::NeverServe { reason };
        let Some(Installed {
            attestation,
            record_key,
            tls_spki_der,
        }) = self.installed.lock().unwrap().take()
        else {
            return never("keys not installed".into());
        };
        let ledger = |cfg: &BoxConfig| -> Result<MtlsLedger, String> {
            let cas = cfg.ledger.cas().map_err(|e| e.0)?;
            connect_ledger(
                self.connector.clone(),
                &cas,
                self.mtls_cert.clone(),
                self.clock.clone(),
                LedgerClientConfig::new(cfg.ledger.host.clone(), cfg.ledger.port),
            )
            .map_err(|e| e.to_string())
        };
        let (writer_ledger, query_ledger) = match (ledger(&self.cfg), ledger(&self.cfg)) {
            (Ok(a), Ok(b)) => (a, Arc::new(b)),
            (Err(e), _) | (_, Err(e)) => return never(format!("ledger client: {e}")),
        };
        let Some(clock) = RecorderClock::new(self.clock.clone()) else {
            return never("no trusted time for the recorder".into());
        };
        let record_public_key = record_key.public_key().to_vec();
        let recorder = match Recorder::with_clock(
            record_key,
            self.pcr0.clone(),
            HttpLedgerWriter::new(writer_ledger, LEDGER_ATTEMPTS),
            clock,
        ) {
            Ok(r) => Arc::new(r),
            Err(e) => return never(format!("recorder: {e:?}")),
        };
        // Statements answer 503 until the replay set is open; open it for statements issued after this boot
        // (replay_open's docs). No trusted time here can't happen after the boot's AWS calls; if it did, it stays
        // closed (fail closed) and every statement answers 503.
        match self.clock.trusted_now() {
            Some(now) if crate::replay_open::open_after_boot(&recorder, now.ms() as i64) => {}
            // The same line format as adapters::LogAlarms.
            _ => eprintln!(
                "caphub-box ALARM replay: {:?}",
                "statement replay set not opened: statements will answer 503"
            ),
        }
        // box-records' flush driver for the life of the box.
        let r = recorder.clone();
        tokio::spawn(async move {
            let stop = box_records::StopSignal::new();
            let _ = box_records::run_flush_driver(
                &*r,
                &crate::flush::TokioTimer::new(),
                box_records::FlushPolicy::default(),
                &stop,
            )
            .await;
        });
        let Some(activation) = self.release_log.activation_of(&self.pcr0) else {
            return never("this box version is not activated in the release log".into());
        };
        let pins = match self.pins.verifier(&self.release_log) {
            Some(p) => p,
            None => return never("release log not fresh for pins".into()),
        };
        let d = start_recorder(
            &*recorder,
            &*query_ledger,
            &attestation,
            activation.seq,
            &unseal_calls(calls),
            &pins,
            START_RETRY,
        )
        .await;
        if matches!(d, StartDecision::Serve { .. }) {
            *self.started.lock().unwrap() = Some(Started {
                recorder,
                ledger: query_ledger,
                keys: Arc::new(BoxKeys {
                    login_authority_pkcs8: keys.login_authority_pkcs8.clone(),
                    tls_key_pkcs8: keys.tls_key_pkcs8.clone(),
                    record_seed: keys.record_seed.clone(),
                    login_ca_cert_der: keys.login_ca_cert_der.clone(),
                }),
                attestation,
                tls_spki_der,
                record_public_key,
            });
        }
        d
    }

    fn alarm(&self, alarm: BootAlarm) {
        self.alarms.alarm("boot", &format!("{alarm:?}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use box_freshness::follower::{DrainedAlarms, FollowerAlarm};

    #[derive(Default)]
    struct Sink(Mutex<Vec<(&'static str, String)>>);

    impl AlarmSink for Sink {
        fn alarm(&self, source: &'static str, detail: &str) {
            self.0.lock().unwrap().push((source, detail.to_string()));
        }
    }

    // The login-CA line has exactly the agreed form, with the DER as unpadded base64url that decodes back to it.
    #[test]
    fn login_ca_line_form() {
        let der = [0x30u8, 0x82, 0x01, 0xff, 0xfe];
        let line = login_ca_line(&der);
        let b64 = line.strip_prefix("caphub-box login-ca: ").unwrap();
        assert!(!b64.contains('=') && !b64.contains('+') && !b64.contains('/'));
        assert_eq!(pb_formats::B64u(b64.to_string()).decode().unwrap(), der);
    }

    // Every kind of release-log alarm reaches operators: high, ordinary, each listed fork, a non-zero per-key
    // fork count (a later fork by an already reported key shows only there), and the total beyond what was listed.
    #[test]
    fn every_release_log_alarm_kind_is_raised() {
        let a = |k: &str| FollowerAlarm::JunkUnderPrefix { key: k.into() };
        let d = DrainedAlarms {
            high: vec![a("h")],
            ordinary: vec![a("o")],
            forks: vec![a("f")],
            single_signer_forks: [("k1".to_string(), 2), ("k2".to_string(), 0)].into(),
            total: 5,
            ..DrainedAlarms::default()
        };
        let s = Sink::default();
        release_log_alarms(&s, d);
        let got = s.0.into_inner().unwrap();
        let sources: Vec<&str> = got.iter().map(|(s, _)| *s).collect();
        assert_eq!(
            sources,
            [
                "release log (high)",
                "release log",
                "release log",
                "release log fork",
                "release log"
            ]
        );
        assert!(got[3].1.contains("k1") && !got.iter().any(|(_, d)| d.contains("k2")));
        assert!(got[4].1.starts_with("3 more"), "{:?}", got[4]);
    }
}
