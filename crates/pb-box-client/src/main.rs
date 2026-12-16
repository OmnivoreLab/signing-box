//! `pb-box-client`: the sidecar binary. Configuration comes from the environment only:
//!
//! | Variable | Meaning |
//! | --- | --- |
//! | `PBBC_SOCKET` | Unix socket path PB's backend connects to (created mode 0660; the directory is the boundary). |
//! | `PBBC_ORDERS_ADDR` / `PBBC_ORDERS_NAME` | Box order listener `host:port`, and its DNS name (SNI, `Host`). |
//! | `PBBC_KEYS_ADDR` / `PBBC_KEYS_HOST` | Keys host `host:port` and name, for `/.well-known/attestation`. |
//! | `PBBC_CLIENT_CERT` / `PBBC_CLIENT_KEY` | PB's OpenBao client certificate chain and key (PEM). Re-read when they change. |
//! | `PBBC_PCR0_ALLOW` | The PCR0 allow-list file, v 2 only and bound to this build's attestation root. Re-read when it changes. |
//! | `PBBC_ATTESTATION_ROOT_PEM` | `dev-log` (capdev) builds only, and required there: path to ONE PEM certificate: the capdev attestation root, whose DER SHA-256 the build bakes in (`CAPHUB_PBBC_CAPDEV_ATTESTATION_ROOT`); any other root is refused. A default (staging/prod) build trusts the compiled AWS Nitro root only and refuses to start if this is set (FORMATS §71.197). The release-log trust root is baked in at build time (`CAPHUB_PBBC_TRUST_ROOT`). `PBBC_BOX_CONFIG` is refused if set. |
//!
//! The sidecar never logs order bodies, keys or certificates.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use box_transport::identity::{CertSlot, TlsIdentity};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use pb_box_client::allow::AllowFile;
use pb_box_client::attempts::Attempts;
use pb_box_client::challenge::{self, ChallengeRoute, MAX_CHALLENGE_BODY};
use pb_box_client::client::{now_ms, BoxClient, Endpoint, Timeouts};
use pb_box_client::gateway::handle_order;
use pb_box_client::order::{OrderRoute, MAX_ORDER_BYTES};
use pb_box_client::pin::PinStore;
use pb_box_client::root::{self, AttestationRoot};
use pb_box_client::{enforced, integrations, keys, keys_hosts, log_class};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::UnixListener;

fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

fn load_identity(cert: &Path, key: &Path) -> Result<TlsIdentity, String> {
    let cert_chain = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("client cert: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("client cert: {e}"))?;
    if cert_chain.is_empty() {
        return Err("client cert: no certificate".into());
    }
    let key =
        PrivateKeyDer::from_pem_file(key).map_err(|_| "client key: unreadable".to_string())?;
    Ok(TlsIdentity { cert_chain, key })
}

fn mtimes(paths: &[&Path]) -> Option<Vec<SystemTime>> {
    paths
        .iter()
        .map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok())
        .collect()
}

/// FORMATS §71.197: the release-log trust root baked into this build (ci/pb-box-client/build.sh <prod|dev|capdev>).
/// `option_env!` so that `cargo test` builds without it; a binary built without it refuses to start
/// ([`pb_box_client::root::baked_trust_root`]).
const BAKED_TRUST_ROOT: Option<&str> = option_env!("CAPHUB_PBBC_TRUST_ROOT");

/// FORMATS §71.197, `dev-log` (capdev) builds only: DER SHA-256 of the one attestation root this build accepts
/// (release/standin-attestation-root.capdev.sha256, ci/pb-box-client/build.sh capdev). A `dev-log` binary built without
/// it refuses to start ([`pb_box_client::root::baked_capdev_attestation_root`]); a staging/prod build has no such constant.
#[cfg(feature = "dev-log")]
const BAKED_CAPDEV_ATTESTATION_ROOT: Option<&str> =
    option_env!("CAPHUB_PBBC_CAPDEV_ATTESTATION_ROOT");

/// The class of the release log this build follows (`prod`, `staging`, or the `dev-log` build's own), compiled in next to
/// the trust root and reported by `/v1/health` ([`log_class::baked_log_class`]). Never read at run time.
const BAKED_LOG_CLASS: Option<&str> = option_env!("CAPHUB_PBBC_LOG_CLASS");

/// The attestation root, decided by the build ([`pb_box_client::root::select`]): a default (staging/prod) build trusts
/// the compiled AWS Nitro root only, and `PBBC_ATTESTATION_ROOT_PEM` set is a boot error; a `dev-log` (capdev) build
/// requires that file, and it must hold the root whose DER SHA-256 the build baked in.
/// Runs first in `main`, so a bad setup stops the sidecar before it binds, reads PB's
/// credentials or makes any network call.
fn attestation_root() -> Result<AttestationRoot, String> {
    // The earlier run-time choice read the root from a box config. Refused rather than ignored.
    if std::env::var_os("PBBC_BOX_CONFIG").is_some() {
        return Err("PBBC_BOX_CONFIG is no longer read (FORMATS §71.197)".into());
    }
    // FORMATS §71.197: a `dev-log` build says so first (its binary carries the marker the release scan refuses).
    #[cfg(feature = "dev-log")]
    eprintln!("{}", root::DEV_LOG_BUILD_MARKER);
    let trust_root = root::baked_trust_root(BAKED_TRUST_ROOT)?;
    #[cfg(feature = "dev-log")]
    let pinned = root::baked_capdev_attestation_root(BAKED_CAPDEV_ATTESTATION_ROOT)?;
    let env_root = std::env::var_os(root::ENV_ROOT_PEM).map(PathBuf::from);
    let read_pem = || -> Result<String, String> {
        let p = env_root
            .clone()
            .ok_or_else(|| format!("{} is not set", root::ENV_ROOT_PEM))?;
        let meta = std::fs::metadata(&p).map_err(|e| format!("{}: {e}", root::ENV_ROOT_PEM))?;
        if meta.len() > root::MAX_ROOT_PEM_BYTES as u64 {
            return Err(format!("{}: file too large", root::ENV_ROOT_PEM));
        }
        std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", root::ENV_ROOT_PEM))
    };
    #[cfg(feature = "dev-log")]
    let att = root::select(env_root.is_some(), &pinned, read_pem)?;
    #[cfg(not(feature = "dev-log"))]
    let att = root::select(env_root.is_some(), read_pem)?;
    eprintln!(
        "pb-box-client: release-log trust root {}, attestation root sha256 {}",
        trust_root.0, att.sha256.0
    );
    Ok(att)
}

async fn serve(
    log_class: &'static str,
    client: Arc<BoxClient>,
    limiter: Arc<tokio::sync::Semaphore>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let reply = |s: StatusCode, b: Vec<u8>| {
        let mut r = Response::new(Full::new(Bytes::from(b)));
        *r.status_mut() = s;
        r.headers_mut().insert(
            hyper::header::CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("application/json"),
        );
        r
    };
    // FORMATS §5 item 5: GET only, no body; any other method 405 and nothing is sent.
    match keys_hosts::route(req.method().as_str(), req.uri().path()) {
        Some(keys_hosts::Routed::Serve) => {
            let answer = keys_hosts::handle(&client).await;
            let out = serde_json::to_vec(&answer).unwrap_or_else(|_| b"{}".to_vec());
            return Ok(reply(StatusCode::OK, out));
        }
        Some(keys_hosts::Routed::MethodNotAllowed) => {
            return Ok(reply(StatusCode::METHOD_NOT_ALLOWED, b"{}".to_vec()));
        }
        None => {}
    }
    match integrations::route(req.method().as_str(), req.uri().path()) {
        Some(keys_hosts::Routed::Serve) => {
            let answer = integrations::handle(&client, req.uri().query()).await;
            let out = serde_json::to_vec(&answer).unwrap_or_else(|_| b"{}".to_vec());
            return Ok(reply(StatusCode::OK, out));
        }
        Some(keys_hosts::Routed::MethodNotAllowed) => {
            return Ok(reply(StatusCode::METHOD_NOT_ALLOWED, b"{}".to_vec()));
        }
        None => {}
    }
    match (req.method(), req.uri().path()) {
        (&Method::POST, p) if OrderRoute::from_path(p).is_some() => {
            let route = OrderRoute::from_path(p).expect("checked");
            let body = match Limited::new(req.into_body(), MAX_ORDER_BYTES)
                .collect()
                .await
            {
                Ok(b) => b.to_bytes(),
                Err(_) => return Ok(reply(StatusCode::PAYLOAD_TOO_LARGE, b"{}".to_vec())),
            };
            let answer = handle_order(&client, route, body).await;
            let out = serde_json::to_vec(&answer).unwrap_or_else(|_| b"{}".to_vec());
            Ok(reply(StatusCode::OK, out))
        }
        (&Method::POST, p) if ChallengeRoute::from_path(p).is_some() => {
            let route = ChallengeRoute::from_path(p).expect("checked");
            let body = match Limited::new(req.into_body(), MAX_CHALLENGE_BODY)
                .collect()
                .await
            {
                Ok(b) => b.to_bytes(),
                Err(_) => return Ok(reply(StatusCode::PAYLOAD_TOO_LARGE, b"{}".to_vec())),
            };
            let answer = challenge::handle(&client, &limiter, route, body).await;
            let out = serde_json::to_vec(&answer).unwrap_or_else(|_| b"{}".to_vec());
            Ok(reply(StatusCode::OK, out))
        }
        (&Method::GET, p) if enforced::tenant_of(p).is_some() => {
            let answer =
                enforced::handle(&client, enforced::tenant_of(p).unwrap_or_default()).await;
            let out = serde_json::to_vec(&answer).unwrap_or_else(|_| b"{}".to_vec());
            Ok(reply(StatusCode::OK, out))
        }
        (&Method::GET, p) if keys::key_ref_of(p).is_some() => {
            let answer = keys::handle(&client, keys::key_ref_of(p).unwrap_or_default()).await;
            let out = serde_json::to_vec(&answer).unwrap_or_else(|_| b"{}".to_vec());
            Ok(reply(StatusCode::OK, out))
        }
        (&Method::GET, "/v1/health") => {
            client.allow.refresh_or_alarm();
            let h = serde_json::json!({
                "pinned": client.pins.any_live(&client.allow),
                "client_cert": client.client_cert.spki_sha256().is_some(),
                "allow_log_seq": client.allow.log_seq(),
                "allow_age_secs": client.allow.age_secs(),
                "attestation_root_sha256": client.root.sha256.0,
                "log_class": log_class,
            });
            Ok(reply(StatusCode::OK, h.to_string().into_bytes()))
        }
        (_, p)
            if OrderRoute::from_path(p).is_some()
                || p == "/v1/health"
                || ChallengeRoute::from_path(p).is_some() =>
        {
            Ok(reply(StatusCode::METHOD_NOT_ALLOWED, b"{}".to_vec()))
        }
        _ => Ok(reply(StatusCode::NOT_FOUND, b"{}".to_vec())),
    }
}

#[tokio::main]
async fn main() -> Result<(), String> {
    // The attestation root first, so a bad root stops here, before any network call.
    let root = attestation_root()?;
    let log_class = log_class::baked_log_class(BAKED_LOG_CLASS)?;
    let socket = PathBuf::from(env("PBBC_SOCKET")?);
    let cert_path = PathBuf::from(env("PBBC_CLIENT_CERT")?);
    let key_path = PathBuf::from(env("PBBC_CLIENT_KEY")?);
    let allow = Arc::new(
        AllowFile::open(Path::new(&env("PBBC_PCR0_ALLOW")?), &root.sha256)
            .map_err(|e| format!("PCR0 allow-list: {e}"))?,
    );

    let slot = CertSlot::new();
    slot.install_unattested(load_identity(&cert_path, &key_path)?)
        .map_err(|e| format!("client identity: {e}"))?;

    let client = Arc::new(BoxClient {
        pins: Arc::new(PinStore::new()),
        allow,
        root,
        client_cert: slot.clone(),
        orders: Endpoint {
            addr: env("PBBC_ORDERS_ADDR")?,
            name: env("PBBC_ORDERS_NAME")?,
        },
        keys: Endpoint {
            addr: env("PBBC_KEYS_ADDR")?,
            name: env("PBBC_KEYS_HOST")?,
        },
        timeouts: Timeouts::default(),
        attempts: Attempts::new(now_ms()),
    });

    // OpenBao rewrites the 1-hour certificate in place; pick it up when either file changes.
    {
        let (slot, cert_path, key_path) = (slot.clone(), cert_path.clone(), key_path.clone());
        tokio::spawn(async move {
            let mut last = mtimes(&[&cert_path, &key_path]);
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                let now = mtimes(&[&cert_path, &key_path]);
                if now.is_some() && now != last {
                    match load_identity(&cert_path, &key_path)
                        .and_then(|id| slot.install_unattested(id).map_err(|e| e.to_string()))
                    {
                        Ok(_) => last = now,
                        Err(e) => {
                            eprintln!("pb-box-client: ALARM client certificate reload failed: {e}")
                        }
                    }
                }
            }
        });
    }

    // Best effort at start; every order re-pins if needed.
    if let Err(e) = client.fetch_pin().await {
        eprintln!("pb-box-client: box not pinned yet: {e:?}");
    }

    let _ = std::fs::remove_file(&socket);
    let listener =
        UnixListener::bind(&socket).map_err(|e| format!("bind {}: {e}", socket.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660))
            .map_err(|e| format!("socket mode: {e}"))?;
    }
    eprintln!("pb-box-client: listening on {}", socket.display());

    let limiter = Arc::new(challenge::new_limiter());
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(()),
            accepted = listener.accept() => {
                let (stream, _) = match accepted { Ok(s) => s, Err(_) => continue };
                let (client, limiter) = (client.clone(), limiter.clone());
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |r| serve(log_class, client.clone(), limiter.clone(), r));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        }
    }
}
