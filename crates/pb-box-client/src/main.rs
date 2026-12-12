//! `pb-box-client`: the sidecar binary. Configuration comes from the environment only:
//!
//! | Variable | Meaning |
//! | --- | --- |
//! | `PBBC_SOCKET` | Unix socket path PB's backend connects to (created mode 0660; the directory is the boundary). |
//! | `PBBC_ORDERS_ADDR` / `PBBC_ORDERS_NAME` | Box order listener `host:port`, and its DNS name (SNI, `Host`). |
//! | `PBBC_KEYS_ADDR` / `PBBC_KEYS_HOST` | Keys host `host:port` and name, for `/.well-known/attestation`. |
//! | `PBBC_CLIENT_CERT` / `PBBC_CLIENT_KEY` | PB's OpenBao client certificate chain and key (PEM). Re-read when they change. |
//! | `PBBC_PCR0_ALLOW` | The PCR0 allow-list file (FORMATS §31). Re-read when it changes. |
//! | `PB_STANDIN_ROOT` | Local builds only (`local-standin`): directory holding the stand-in `root.pem`. |
//!
//! The sidecar never logs order bodies, keys or certificates.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use box_attest_seal::verify::TrustAnchor;
use box_transport::identity::{CertSlot, TlsIdentity};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use pb_box_client::allow::AllowFile;
use pb_box_client::challenge::{self, ChallengeRoute, MAX_CHALLENGE_BODY};
use pb_box_client::client::{BoxClient, Endpoint, Timeouts};
use pb_box_client::gateway::handle_order;
use pb_box_client::order::MAX_ORDER_BYTES;
use pb_box_client::pin::PinStore;
use pb_box_client::{enforced, keys};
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

#[cfg(feature = "local-standin")]
fn anchor() -> Result<TrustAnchor, String> {
    let dir = env("PB_STANDIN_ROOT")?;
    let pem = std::fs::read(Path::new(&dir).join("root.pem"))
        .map_err(|e| format!("stand-in root: {e}"))?;
    let der = CertificateDer::from_pem_slice(&pem).map_err(|e| format!("stand-in root: {e}"))?;
    eprintln!("pb-box-client: LOCAL STAND-IN BUILD: accepting stand-in attestations only");
    Ok(TrustAnchor::Standin(der.to_vec()))
}

#[cfg(not(feature = "local-standin"))]
fn anchor() -> Result<TrustAnchor, String> {
    Ok(TrustAnchor::Aws)
}

async fn serve(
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
    match (req.method(), req.uri().path()) {
        (&Method::POST, "/v1/orders") => {
            let body = match Limited::new(req.into_body(), MAX_ORDER_BYTES)
                .collect()
                .await
            {
                Ok(b) => b.to_bytes(),
                Err(_) => return Ok(reply(StatusCode::PAYLOAD_TOO_LARGE, b"{}".to_vec())),
            };
            let answer = handle_order(&client, body).await;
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
                "local_standin": pb_box_client::LOCAL_STANDIN_BUILD,
            });
            Ok(reply(StatusCode::OK, h.to_string().into_bytes()))
        }
        (_, p)
            if p == "/v1/orders" || p == "/v1/health" || ChallengeRoute::from_path(p).is_some() =>
        {
            Ok(reply(StatusCode::METHOD_NOT_ALLOWED, b"{}".to_vec()))
        }
        _ => Ok(reply(StatusCode::NOT_FOUND, b"{}".to_vec())),
    }
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let socket = PathBuf::from(env("PBBC_SOCKET")?);
    let cert_path = PathBuf::from(env("PBBC_CLIENT_CERT")?);
    let key_path = PathBuf::from(env("PBBC_CLIENT_KEY")?);
    let allow = Arc::new(
        AllowFile::open(Path::new(&env("PBBC_PCR0_ALLOW")?))
            .map_err(|e| format!("PCR0 allow-list: {e:?}"))?,
    );

    let slot = CertSlot::new();
    slot.install_unattested(load_identity(&cert_path, &key_path)?)
        .map_err(|e| format!("client identity: {e}"))?;

    let client = Arc::new(BoxClient {
        pins: Arc::new(PinStore::new()),
        allow,
        anchor: anchor()?,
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
                    let svc = hyper::service::service_fn(move |r| serve(client.clone(), limiter.clone(), r));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        }
    }
}
