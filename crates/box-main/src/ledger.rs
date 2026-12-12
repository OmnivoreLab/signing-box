//! box → pb-ledger over mutual TLS (box-transport `connect_mtls`: TLS 1.3, X25519MLKEM768, pinned OpenBao CA, the
//! box's attested key as client certificate; the ledger pins its SPKI, FORMATS §27.3).
//!
//! box-records' `HttpLedgerWriter` retries 503 and transport errors without a pause, so this transport owns the
//! pacing (box-records obligation 5): every call has its own deadline, and after a failed call
//! the next one waits an exponential, jittered backoff. One connection per request (each a full PQ handshake).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use box_records::LedgerTransport;
use box_transport::connect::Connector;
use box_transport::tls::MtlsClient;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request};
use tokio::time::Instant;

#[derive(Clone, Debug)]
pub struct LedgerClientConfig {
    pub host: String,
    pub port: u16,
    /// Deadline for one complete request (connect + handshake + response).
    pub call_timeout: Duration,
    pub backoff_start: Duration,
    pub backoff_max: Duration,
    /// Largest response body accepted.
    pub max_response_bytes: usize,
}

impl LedgerClientConfig {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        LedgerClientConfig {
            host: host.into(),
            port,
            call_timeout: Duration::from_secs(10),
            backoff_start: Duration::from_millis(100),
            backoff_max: Duration::from_secs(10),
            max_response_bytes: 1024 * 1024,
        }
    }
}

struct Pace {
    failures: u32,
    not_before: Instant,
}

/// The ledger client. Cheap to share behind an `Arc`.
pub struct MtlsLedger {
    connector: Arc<Connector>,
    tls: MtlsClient,
    cfg: LedgerClientConfig,
    pace: Mutex<Pace>,
}

impl MtlsLedger {
    /// `tls` comes from `box_transport::tls::mtls_client_config` (pinned OpenBao CA, the box's attested key); its type
    /// admits nothing else.
    pub fn new(connector: Arc<Connector>, tls: MtlsClient, cfg: LedgerClientConfig) -> Self {
        MtlsLedger {
            connector,
            tls,
            cfg,
            pace: Mutex::new(Pace {
                failures: 0,
                not_before: Instant::now(),
            }),
        }
    }

    fn jitter(d: Duration) -> Duration {
        let mut b = [0u8; 2];
        let _ = rustls::crypto::aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut b);
        // 50 %..100 % of the nominal delay.
        let frac = 0.5 + f64::from(u16::from_le_bytes(b)) / f64::from(u16::MAX) / 2.0;
        d.mul_f64(frac)
    }

    fn after(&self, ok: bool) {
        let mut p = self.pace.lock().unwrap_or_else(|e| e.into_inner());
        if ok {
            p.failures = 0;
            p.not_before = Instant::now();
        } else {
            p.failures = p.failures.saturating_add(1);
            let exp = self
                .cfg
                .backoff_start
                .saturating_mul(1u32 << (p.failures - 1).min(16));
            p.not_before = Instant::now() + Self::jitter(exp.min(self.cfg.backoff_max));
        }
    }

    async fn paced(&self) {
        let t = self
            .pace
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .not_before;
        tokio::time::sleep_until(t).await;
    }

    /// One request; `Err` when no complete HTTP response arrived in time.
    pub async fn request(
        &self,
        method: Method,
        path: &str,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), String> {
        self.paced().await;
        let r = match tokio::time::timeout(self.cfg.call_timeout, self.once(method, path, body))
            .await
        {
            Ok(r) => r,
            Err(_) => Err("ledger call timed out".to_string()),
        };
        self.after(matches!(&r, Ok((s, _)) if *s != 503));
        r
    }

    pub async fn get(&self, path: &str) -> Result<(u16, Vec<u8>), String> {
        self.request(Method::GET, path, &[]).await
    }

    async fn once(
        &self,
        method: Method,
        path: &str,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), String> {
        let stream = self
            .connector
            // §71.39: TCP to the configured host, but SNI and verification always name the enrolled identity.
            .connect_mtls_as(
                &self.cfg.host,
                self.cfg.port,
                LEDGER_IDENTITY,
                self.tls.clone(),
            )
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .map_err(|e| format!("http: {e}"))?;
        let driver = tokio::spawn(conn);
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(hyper::header::HOST, &self.cfg.host)
            .header(hyper::header::CONNECTION, "close");
        if !body.is_empty() {
            req = req.header(hyper::header::CONTENT_TYPE, "application/json");
        }
        let req = req
            .body(Full::new(Bytes::copy_from_slice(body)))
            .map_err(|e| format!("request: {e}"))?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| format!("send: {e}"))?;
        let status = resp.status().as_u16();
        let body = Limited::new(resp.into_body(), self.cfg.max_response_bytes)
            .collect()
            .await
            .map_err(|e| format!("response body: {e}"))?
            .to_bytes()
            .to_vec();
        driver.abort();
        Ok((status, body))
    }
}

impl LedgerTransport for MtlsLedger {
    async fn post(&self, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
        self.request(Method::POST, path, body).await
    }
}

/// The ledger's enrolled identity (FORMATS §71.39): its certificate's one DNS SAN, whatever host the box dials.
pub const LEDGER_IDENTITY: &str = "ledger.pb.internal";

/// The box's ledger client: the one place box-main builds the ledger's mutual-TLS config, so it
/// is always the pinned CA (`ledger.ca_pem`), the box's attested key, the ledger's enrolled identity
/// ([`LEDGER_IDENTITY`], §71.39) and trusted time ([`TrustedTlsTime`], §64.2): never the enclave clock, never
/// `PublicTlsTime`. A test keeps every other mTLS client constructor out of box-main.
pub fn connect_ledger(
    connector: Arc<Connector>,
    openbao_cas: &[rustls::pki_types::CertificateDer<'static>],
    client_cert: Arc<box_transport::identity::CertSlot>,
    clock: Arc<crate::trusted_time::TrustedClock>,
    cfg: LedgerClientConfig,
) -> Result<MtlsLedger, box_transport::Error> {
    let tls = box_transport::tls::mtls_client_config_for_peer(
        openbao_cas,
        client_cert,
        Arc::new(crate::trusted_time::TrustedTlsTime(clock)),
        LEDGER_IDENTITY,
    )?;
    Ok(MtlsLedger::new(connector, tls, cfg))
}

#[cfg(test)]
mod one_constructor {
    // Security review A-6: box-main builds the ledger's mTLS client config only in `connect_ledger`.
    #[test]
    fn mtls_client_config_is_called_only_by_connect_ledger() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = vec![src];
        let mut calls = vec![];
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(&dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    let text = std::fs::read_to_string(&p).unwrap();
                    let n = text.matches("mtls_client_config(").count()
                        + text.matches("mtls_client_config_for_peer(").count();
                    if n > 0 {
                        calls.push((p.file_name().unwrap().to_string_lossy().into_owned(), n));
                    }
                }
            }
        }
        // ledger.rs: the call in connect_ledger, plus this test's own two pattern strings.
        assert_eq!(calls, [("ledger.rs".to_string(), 3)], "{calls:?}");
    }
}
