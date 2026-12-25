//! `caphub-box`: start order of the box's checks. Read the config baked into the image; bring up both
//! listeners (TLS handshakes fail closed until the boot installs the box's keys); run the boot (`boot::boot`: heartbeat,
//! door session, own activation, sealing key, sealed keys, install, retention, release log, AWS settings, recorder start); then serve.
//! Any boot stop exits non-zero, so the door restarts the box and a later boot retries. Order routes stay NotWired
//! until the order ports are wired.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use box_main::adapters::LogAlarms;
use box_main::aws_http::BoxAwsHttp;
use box_main::boot::boot;
use box_main::boot_ports::RealBoot;
use box_main::bootstrap::ImdsHttp;
use box_main::config::BoxConfig;
use box_main::http::{serve, App};
use box_main::pin::AttestPinVerifierSource;
use box_main::routes::Surface;
use box_main::trusted_time::{TrustedClock, TrustedTlsTime};
use box_transport::connect::Connector;
use box_transport::identity::CertSlot;
use box_transport::listen::{Handshaker, Listener};
use box_transport::peer::CallerPolicy;
use box_transport::tls;

/// Path of the config inside the box image (covered by PCR0).
const CONFIG_PATH: &str = "/etc/caphub-box/config.json";
/// Deadline for one AWS call (connect + TLS + answer).
const AWS_CALL_TIMEOUT: Duration = Duration::from_secs(15);
/// Deadline for one exchange call.
const EXCHANGE_CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// Deadline for one IMDS call.
const IMDS_TIMEOUT: Duration = Duration::from_secs(5);

fn main() -> ExitCode {
    // At least two workers, even on a 1-vCPU enclave (with a single worker, a slow NSM call stalls every
    // handshake); the attester also runs off the workers (box_main::blocking_attester).
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(box_main::blocking_attester::worker_threads())
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("caphub-box: runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("caphub-box: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The enclave's attester: the Nitro Secure Module device, always. box-attest-seal's `nitro` feature is
/// always on for box-main (see Cargo.toml). Called right after the config loads, before any unseal or network call.
fn attester() -> Result<Arc<dyn box_attest_seal::Attester + Send + Sync>, Box<dyn std::error::Error>>
{
    Ok(Arc::new(box_attest_seal::nitro::NsmAttester::open()?))
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    // One fixed path: no override, so the config is always the measured one.
    let config_bytes = std::fs::read(CONFIG_PATH)?;
    let cfg = Arc::new(BoxConfig::from_json(&config_bytes)?);
    // A `dev-log` build says so first (and its binary carries the marker the release scan refuses).
    #[cfg(feature = "dev-log")]
    eprintln!("{}", box_main::roots::DEV_LOG_BUILD_MARKER);
    // The pinned attestation root and the /dev/nsm attester first, before anything is unsealed or dialled.
    let anchor = cfg.attestation_trust_anchor()?;
    let attester = attester()?;
    let openbao = cfg.openbao_cas()?;
    let trust_root = box_main::trust_root::trust_root(&cfg)?;
    // Every NSM call off the async workers (see box_main::blocking_attester).
    let attester: Arc<dyn box_attest_seal::Attester + Send + Sync> =
        Arc::new(box_main::blocking_attester::BlockingAttester(attester));
    let attester_for_login = attester.clone();
    let pcr0 = box_attest_seal::attest::startup_check(&*attester)?
        .hex(0)
        .ok_or("the attester reports no PCR0")?;

    // Empty until the boot installs the box's keys.
    let keys_page_cert = CertSlot::new();
    let mtls_cert = CertSlot::new();

    // The box's one trusted clock: fed only by AWS replies (BoxAwsHttp), read by every TLS check that
    // needs trusted time and by the recorder.
    let clock = TrustedClock::new();
    let connector =
        Arc::new(Connector::new(cfg.routes()?)?.with_exchange_proxy(cfg.exchange_via()?)?);
    let aws = Arc::new(BoxAwsHttp::new(
        connector.clone(),
        clock.clone(),
        box_main::roots::aws_roots_for_config(&cfg)?,
        cfg.aws.hosts(),
        AWS_CALL_TIMEOUT,
    )?);
    // The background AWS settings rounds' own client (box_main::settings_watch): never the order path's handle.
    let settings_aws = Arc::new(BoxAwsHttp::new(
        connector.clone(),
        clock.clone(),
        box_main::roots::aws_roots_for_config(&cfg)?,
        cfg.aws.hosts(),
        AWS_CALL_TIMEOUT,
    )?);

    let pb_policy =
        CallerPolicy::new(openbao, cfg.pb_callers.clone()).with_canary(cfg.canary_caller.clone());
    let pb_hs = Handshaker::mutual(&tls::mtls_server_config(
        mtls_cert.clone(),
        &pb_policy,
        Arc::new(TrustedTlsTime(clock.clone())),
    )?);
    // SPEC-TLS-11: the keys host also answers ACME tls-alpn-01 validations (ALPN exactly acme-tls/1, SNI
    // = the served keys host, a challenge posted for the pinned ACME account); every other handshake is the PQ-only
    // browser one.
    let acme_challenges = box_main::acme_challenge::AcmeChallenges::new(
        &cfg.served_keys_host,
        cfg.acme_account_thumbprint.clone(),
    );
    let browser_hs = Handshaker::browser_with_acme(
        tls::browser_server_config(keys_page_cert.clone())?,
        tls::acme_challenge_server_config(acme_challenges.clone())?,
    );

    // Orders are wired after the boot; until then every route answers 503 Starting.
    let api = box_main::live::LiveApi::default();
    let settings = Arc::new(box_main::live::CheckedSettings::default());
    let app = App::new(
        api.clone(),
        &cfg.served_keys_host,
        &cfg.related_origins,
        &cfg.keys_hosts,
        &cfg.limits,
    );
    app.wire_canary_identities(cfg.canary_ids());
    app.wire_keys_page(
        &cfg.link_callbacks,
        &cfg.door_egress_ips,
        cfg.ledger.root_key_pin.as_ref(),
        [
            cfg.ledger.explorer_base.as_deref(),
            cfg.ledger.anchor_tx_base.as_deref(),
        ],
    );
    let keys_listener = Listener::bind(&cfg.listeners.keys_page.to_bind()?).await?;
    let pb_listener = Listener::bind(&cfg.listeners.orders.to_bind()?).await?;
    let l = cfg.limits.clone();
    let keys = tokio::spawn(serve(
        app.clone(),
        keys_listener,
        browser_hs,
        Surface::KeysHost,
        l.max_handshakes_keys_page,
        l.max_connections_keys_page,
        l.clone(),
    ));
    let orders_listener = tokio::spawn(serve(
        Arc::clone(&app),
        pb_listener,
        pb_hs,
        Surface::Pb,
        l.max_handshakes_orders,
        l.max_connections_orders,
        l,
    ));

    let ports = RealBoot::new(
        cfg.clone(),
        pcr0,
        clock.clone(),
        aws,
        ImdsHttp {
            connector: connector.clone(),
            timeout: IMDS_TIMEOUT,
        },
        connector,
        attester,
        AttestPinVerifierSource {
            anchor: anchor.clone(),
        },
        keys_page_cert,
        mtls_cert,
        // The boot's and the order path's follower; the settings loop builds its own with the same constructor.
        Arc::new(box_main::release_store::new_follower(trust_root.clone())),
        // Every alarm source is throttled (one line per source per minute, with a held-back count): many alarms can
        // be triggered by any caller during an outage (S3, ledger), and must not bury the rest.
        Arc::new(box_main::adapters::ThrottledAlarms::new(
            Arc::new(LogAlarms),
            box_main::adapters::ALARM_THROTTLE,
        )),
        settings.clone(),
    )
    // The keys host serves LoginAuthorityAttestation as soon as the boot has the login CA.
    .with_login_ca_sink({
        let api = api.clone();
        let attester = attester_for_login.clone();
        Arc::new(move |der| api.wire_login_authority(attester.clone(), der))
    });
    match boot(&ports).await {
        Ok(decision) => eprintln!("caphub-box: started: {decision:?}"),
        Err(stop) => return Err(format!("boot stopped, never serving: {stop:?}").into()),
    }
    // The order path: one production composition per boot, then the order API goes live.
    let deps = ports.deps().ok_or("the boot started no recorder")?;
    // Keep the AWS session alive (the boot logged in once; credentials last duration_seconds).
    {
        let authority = ports
            .started
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .ok_or("the boot left no box keys")?
            .keys
            .login_authority()
            .map_err(|e| format!("login authority: {e:?}"))?;
        drop(box_main::session_refresh::spawn(
            ports.session.clone(),
            ports.aws.clone(),
            cfg.aws.roles_anywhere(),
            authority,
            ports.pcr0.clone(),
            deps.alarms.clone(),
        ));
    }
    let arn = ports
        .sealing_key_arn()
        .ok_or("the boot found no sealing key")?;
    // The boot's settings check passed (else it stopped above): the same full check now repeats every 3–5 minutes in
    // the background, never in the order path; a failed round or a stale pass refuses orders AwsRulesMismatch. Its
    // own AWS client and its own release-log follower (each try reads the log to its end itself).
    drop(
        Arc::new(
            box_main::settings_watch::SettingsWatch::new(
                ports
                    .settings_check(
                        settings_aws,
                        box_main::settings_watch::LoopFollower::new(trust_root),
                    )
                    .ok_or("the boot left no settings check")?,
                settings.clone(),
                deps.alarms.clone(),
            )
            .with_alarm_record(ports.log_alarms.clone()),
        )
        .spawn(),
    );
    let intake_anchor = anchor.clone();
    let production = box_main::adapters::order_ports::production(
        &deps,
        settings.clone(),
        anchor,
        &arn,
        EXCHANGE_CALL_TIMEOUT,
    )?;
    let store = production.store.clone();
    // Registration and link: one challenge store, shared with the statement verifier.
    let passkeys = Arc::new(box_main::adapters::passkeys::production(
        &deps,
        &production,
    )?);
    // My events run over the same passkey flows, rule-book chains, record key and ledger link.
    let my_events = Arc::new(box_main::adapters::my_events::production(
        &deps,
        &production,
        passkeys.clone(),
    ));
    let rulebook_api = box_main::adapters::rulebook_api::RuleBookApi::new(&production, &deps);
    // The boot carry-over walk re-attests every tenant's enforcing record under this box's
    // key while the previous release is still in the release log; repeated with backoff until done. Never blocks
    // serving.
    {
        let rulebooks = production.rulebooks.clone();
        let d = deps.clone();
        tokio::spawn(async move {
            box_main::carry_over::walk(
                || {
                    let (r, now) = (rulebooks.clone(), d.trusted_now());
                    async move {
                        let now = now.ok_or("no trusted time yet")?;
                        r.carry_over(now).await.map_err(|e| format!("{e:?}"))
                    }
                },
                tokio::time::sleep,
                &|line| eprintln!("{line}"),
            )
            .await;
            // Retention runs here, in the walk's own task (each carry-over pass ran one), then on
            // this per-boot timer; never on a reader's refresh.
            box_main::carry_over::retention_timer(
                || {
                    let (r, now) = (rulebooks.clone(), d.trusted_now());
                    async move {
                        let now = now.ok_or("no trusted time yet")?;
                        r.retention_pass(now).await;
                        Ok(())
                    }
                },
                tokio::time::sleep,
                &|line| eprintln!("{line}"),
            )
            .await;
        });
    }
    // POST /v1/statements (keys-intake): the order path's one exchange adapter, shared (its never-resend guard).
    let intake = Arc::new(box_main::adapters::intake::production(
        &deps,
        &production,
        box_main::shared_exchange::SharedExchange(production.ports.exchange.clone()),
        intake_anchor,
        &arn,
    )?);
    // The exchange's fills against the approvals on record, for the life of the box.
    let known = intake.clone();
    drop(
        production
            .ports
            .spawn_fill_checks(box_main::adapters::intake::KEY_CHECK_INTERVAL, move || {
                known.known_key_refs()
            }),
    );
    let orders = box_main::orders::Orders::new(
        production.ports,
        box_main::orders::OrderConfig {
            max_held_orders: box_main::orders::max_held_orders(cfg.limits.max_body_bytes),
            ..Default::default()
        },
        clock,
    )?;
    api.wire_orders(Arc::new(orders));
    // GET /v1/keys/{key_ref}: the newest verified key record (PB's identity-link checks owner, tenant, exchange).
    api.wire_keys(store);
    api.wire_passkeys(passkeys);
    api.wire_my_events(my_events);
    // POST /v1/rulebooks, GET /v1/tenants/{t}/enforced (PB listener only) (box-rulebook). Identity records are read
    // inside the box only; no route serves them.
    api.wire_rulebooks(Arc::new(rulebook_api));
    api.wire_intake(intake.clone());
    // Seed the one-key-per-statement guard from the box's own intake records (retried with backoff
    // until it loads; ConnectKey answers Busy meanwhile), then re-drive every deletion it knows of. Never blocks
    // serving.
    let alarms = deps.alarms.clone();
    tokio::spawn(async move {
        box_main::intake_start::seed_then_redrive(
            || intake.load_seed(),
            || async { intake.spawn_redrive().await.map_err(|e| e.to_string()) },
            alarms,
            tokio::time::sleep,
        )
        .await;
        // Once the seed has queued every key it knows, check pending keys every KEY_CHECK_INTERVAL for the
        // life of the box (a key connected before a restart becomes Active here).
        drop(intake.spawn_key_checks(box_main::adapters::intake::KEY_CHECK_INTERVAL));
    });
    // /.well-known/attestation: fresh documents over each caller's nonce.
    api.wire_attestation(Arc::new(
        ports
            .attest_source()
            .ok_or("the boot left nothing to attest")?,
    ));
    // SPEC-TLS-11 1-lite: GET /.well-known/keys-csr and POST /.well-known/keys-cert (a CA-issued chain over the
    // attested key, checked against the pinned roots at trusted time), plus the daily < 20-days-left alarm.
    let keys_cert = Arc::new(
        box_main::keys_cert::KeysCertApi::new(
            ports.keys_cert().ok_or("the boot left no keys-host key")?,
            box_main::keys_cert::pinned_root_store()?,
            {
                let d = deps.clone();
                Arc::new(move || d.trusted_now())
            },
            deps.alarms.clone(),
        )
        .with_challenges(acme_challenges.clone()),
    );
    drop(keys_cert.spawn_expiry_alarm(
        Duration::from_secs(30 * 60),
        Duration::from_secs(24 * 60 * 60),
    ));
    app.wire_keys_cert(keys_cert);
    // /.well-known/aws-settings: the last passing check, attested over each caller's nonce.
    api.wire_settings(settings.clone());
    app.set_ready();

    let _ = tokio::try_join!(keys, orders_listener)?;
    Ok(())
}
