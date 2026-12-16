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

/// Ten years, for the sealed file's retention (§71.27 F2).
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
    /// What `/.well-known/attestation` binds for any caller's nonce (§10, §43.6): the TLS key's SPKI DER and the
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
    /// Set when the settings check passes (orders are refused until then).
    pub settings: Arc<crate::live::CheckedSettings>,
    installed: Mutex<Option<Installed>>,
    login_ca_der: Mutex<Option<Vec<u8>>>,
    /// §63.6: called with the sealed login CA once the keys page has its certificate, so the keys host can serve
    /// LoginAuthorityAttestation while the boot waits for the trust anchor.
    on_login_ca: Option<Arc<dyn Fn(Vec<u8>) + Send + Sync>>,
    /// SPEC-TLS-11 1-lite: the keys host's key, attested SPKI and slot, set by the install step.
    keys_cert: std::sync::OnceLock<Arc<crate::keys_cert::KeysCert>>,
    sealing_key_arn: Mutex<Option<String>>,
    pub started: Mutex<Option<Started>>,
}

/// §63.6: how long the boot waits between Roles Anywhere attempts while the trust anchor isn't registered yet.
pub const ANCHOR_WAIT_FIRST: std::time::Duration = std::time::Duration::from_secs(5);
pub const ANCHOR_WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(60);
/// Failed attempts after which the wait raises an alarm (5+10+20+40+60·5 s ≈ 6 min).
pub const ANCHOR_WAIT_ALARM_AFTER: u64 = 10;

impl RealBoot {
    /// Serve the login authority's attestation from install on (§63.6).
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
            installed: Mutex::new(None),
            login_ca_der: Mutex::new(None),
            on_login_ca: None,
            keys_cert: std::sync::OnceLock::new(),
            sealing_key_arn: Mutex::new(None),
            started: Mutex::new(None),
        }
    }

    /// The sealing key's ARN that `find_sealing_key` returned this boot (§71.32).
    /// SPEC-TLS-11 1-lite: the keys host's certificate (CSR over the attested TLS key, checked install), after the
    /// install step.
    pub fn keys_cert(&self) -> Option<Arc<crate::keys_cert::KeysCert>> {
        self.keys_cert.get().cloned()
    }

    pub fn sealing_key_arn(&self) -> Option<String> {
        self.sealing_key_arn.lock().unwrap().clone()
    }

    /// What `/.well-known/attestation` needs, once the boot has started (§10, §43.6).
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

    /// SHA-256 of the attestation root the box pins (FORMATS §71.192, §71.197). The config validated it at load.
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

/// The one boot log line that carries the box's public login CA (§63): `caphub-box login-ca: ` then the certificate's
/// DER as unpadded base64url. Nothing else: no key, no other field. The local stack's `stack.sh box-anchor` and
/// operators parse exactly this form.
pub fn login_ca_line(login_ca_der: &[u8]) -> String {
    format!(
        "caphub-box login-ca: {}",
        pb_formats::B64u::encode(login_ca_der).0
    )
}

/// The login CA's notBefore, in ms: it is dated at sealing, just before the create-only PUT (§64.5).
fn sealed_at_ms(login_ca_der: &[u8]) -> Result<i64, String> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(login_ca_der).map_err(|e| format!("login CA: {e}"))?;
    Ok(cert.validity().not_before.timestamp().saturating_mul(1000))
}

/// §69.6: every kind of release-log alarm reaches operators: high and ordinary ones, each single-signer fork, any
/// non-zero per-key fork count, and the total beyond what was listed.
pub fn release_log_alarms(sink: &dyn AlarmSink, d: box_freshness::follower::DrainedAlarms) {
    for a in &d.high {
        sink.alarm("release log (high)", &format!("{a:?}"));
    }
    for a in d.ordinary.iter().chain(&d.forks) {
        sink.alarm("release log", &format!("{a:?}"));
    }
    for (key, n) in &d.single_signer_forks {
        if *n > 0 {
            sink.alarm(
                "release log fork",
                &format!("{n} single-signer fork(s) by key {key}"),
            );
        }
    }
    let listed = (d.high.len() + d.ordinary.len()) as u64;
    if d.total > listed {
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
        // §63.6 first boot: the managers register this (public) login CA as the Roles Anywhere anchor. The keys host
        // serves LoginAuthorityAttestation from now on, and the CA line stays for operators and the local stack
        // (`stack.sh box-anchor`). Base64url DER, unpadded.
        if let Some(f) = &self.on_login_ca {
            f(keys.login_ca_cert_der.clone());
        }
        eprintln!("{}", login_ca_line(&keys.login_ca_cert_der));
        let authority = keys
            .login_authority()
            .map_err(|e| format!("login authority: {e:?}"))?;
        // §63.6: wait (never give up) until Roles Anywhere accepts the authority, i.e. the anchor is registered. The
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
                            "caphub-box: waiting for the trust anchor (§63.6), Roles Anywhere try {tries}: {:?}",
                            format!("{e:?}")
                        );
                    }
                    // A misconfiguration (profile, role, region, PCR0 policy) looks the same as "not registered yet":
                    // alarm once the wait runs long (~6 min), then about hourly, so operators see it.
                    if tries == ANCHOR_WAIT_ALARM_AFTER
                        || (tries > ANCHOR_WAIT_ALARM_AFTER && tries.is_multiple_of(60))
                    {
                        self.alarms.alarm(
                            "boot §63.6",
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
        // FORMATS §71.207: the same anonymous, trust-root-verified read as step 7, before anything is sealed.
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
        release_log_alarms(&*self.alarms, self.release_log.drain_alarms());
        match state {
            RefreshState::Fresh { .. } => Ok(()),
            RefreshState::Paused(e) => Err(e),
        }
    }

    async fn check_settings(&self, sealing_key_arn: &str) -> Result<(), String> {
        let exp = crate::awsrules::expectations(&self.cfg, sealing_key_arn);
        let view = crate::awsrules::release_view(&self.release_log, &self.pcr0)
            .ok_or("release log not fresh")?;
        let ca = self
            .login_ca_der
            .lock()
            .unwrap()
            .clone()
            .ok_or("keys not installed")?;
        let k = KmsS3::from_parts(&*self.aws, &*self.session, self.endpoints()?);
        let r =
            box_awsrules::check::check_box_settings(&k.reads(), &k.sealed_s3(), &exp, &view, &ca)
                .await;
        // read_at: the trusted time once the check has finished (§43.6); no trusted time → treated as a failure.
        let read_at = self.clock.trusted_now().map(|t| t.ms() as i64);
        match (r, read_at) {
            (Ok(report), Some(at)) => {
                self.settings.record(Some((report, at)));
                Ok(())
            }
            (Ok(_), None) => {
                self.settings.record(None);
                Err("no trusted time after the settings check".into())
            }
            (Err(e), _) => {
                self.settings.record(None);
                Err(format!("{e:?}"))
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
        // §21.4: statements answer 503 until the replay set is open; open it for statements issued after this boot
        // (replay_open's docs). No trusted time here can't happen after the boot's AWS calls; if it did, it stays
        // closed (fail closed) and every statement answers 503.
        match self.clock.trusted_now() {
            Some(now) if crate::replay_open::open_after_boot(&recorder, now.ms() as i64) => {}
            // The same line format as adapters::LogAlarms.
            _ => eprintln!(
                "caphub-box ALARM replay §21.4: {:?}",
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

    // §63: the login-CA line has exactly the agreed form, with the DER as unpadded base64url that decodes back to it.
    #[test]
    fn login_ca_line_form() {
        let der = [0x30u8, 0x82, 0x01, 0xff, 0xfe];
        let line = login_ca_line(&der);
        let b64 = line.strip_prefix("caphub-box login-ca: ").unwrap();
        assert!(!b64.contains('=') && !b64.contains('+') && !b64.contains('/'));
        assert_eq!(pb_formats::B64u(b64.to_string()).decode().unwrap(), der);
    }

    // §69.6: every kind of release-log alarm reaches operators: high, ordinary, each listed fork, a non-zero per-key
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
