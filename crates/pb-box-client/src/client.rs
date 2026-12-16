//! One HTTP/1.1 exchange per TLS connection with the box, and the order flow on top of it.
//!
//! A connection per order keeps every order behind a full handshake, so the pin and the allow-list are checked
//! for each one (§33.2) and an expired PB client certificate is never reused from a pooled connection.

use std::sync::Arc;
use std::time::Duration;

use box_transport::identity::CertSlot;
use box_transport::tls::require_pq_tls13;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::Request;
use hyper_util::rt::TokioIo;
use pb_formats::attestation::AttestationResponse;
use pb_formats::canonical::from_slice_checked;
use pb_formats::B64u;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::allow::AllowFile;
use crate::attempts::Attempts;
use crate::order::{classify, AnswerError, BoxAnswer, CheckedRequest, MAX_ANSWER_BYTES};
use crate::pin::{verify_response, PinError, PinStore};
use crate::root::AttestationRoot;
use crate::tls::{attestation_config, keys_pinned_config, order_config};

pub const ATTESTATION_PATH: &str = "/.well-known/attestation";
/// An AttestationResponse carries a ~5 KiB document plus a 1952-byte record key, base64url.
pub const MAX_ATTESTATION_BYTES: usize = 32 * 1024;

/// Where to dial and which name to present (SNI and `Host`).
#[derive(Clone, Debug)]
pub struct Endpoint {
    /// `host:port` to connect to.
    pub addr: String,
    /// DNS name for SNI and the `Host` header.
    pub name: String,
}

#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    pub connect: Duration,
    pub tls: Duration,
    /// From sending the request to the whole answer. Longer than the box's own outcome-unknown deadline.
    pub exchange: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            connect: Duration::from_secs(5),
            tls: Duration::from_secs(5),
            exchange: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExchangeError {
    /// Failed before any request byte was written: connect, TLS, or the post-handshake checks.
    /// `cert_rejected` is set when our verifier refused the box's certificate (no live pin for its key).
    NotSent { detail: String, cert_rejected: bool },
    /// Failed after the request may have left: the box may have acted on it.
    Unknown(String),
}

/// POST or GET over a fresh TLS connection; returns status and body (at most `max` bytes).
pub async fn exchange(
    cfg: Arc<ClientConfig>,
    ep: &Endpoint,
    t: &Timeouts,
    method: &str,
    path_and_query: &str,
    body: Option<Bytes>,
    max: usize,
) -> Result<(u16, Vec<u8>), ExchangeError> {
    let not_sent = |d: String| ExchangeError::NotSent {
        detail: d,
        cert_rejected: false,
    };
    let tcp = tokio::time::timeout(t.connect, TcpStream::connect(&ep.addr))
        .await
        .map_err(|_| not_sent("connect timeout".into()))?
        .map_err(|e| not_sent(format!("connect: {e}")))?;
    let name =
        ServerName::try_from(ep.name.clone()).map_err(|_| not_sent("bad server name".into()))?;
    let tls = tokio::time::timeout(t.tls, TlsConnector::from(cfg).connect(name, tcp))
        .await
        .map_err(|_| not_sent("TLS timeout".into()))?
        .map_err(|e| {
            let cert_rejected = e
                .get_ref()
                .and_then(|i| i.downcast_ref::<rustls::Error>())
                .is_some_and(|r| matches!(r, rustls::Error::InvalidCertificate(_)));
            ExchangeError::NotSent {
                detail: format!("TLS: {e}"),
                cert_rejected,
            }
        })?;
    require_pq_tls13(tls.get_ref().1).map_err(|e| not_sent(format!("TLS profile: {e}")))?;

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .max_headers(box_transport::MAX_RESPONSE_HEADERS)
        .handshake(TokioIo::new(tls))
        .await
        .map_err(|e| not_sent(format!("HTTP handshake: {e}")))?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });

    let is_post = body.is_some();
    let mut req = Request::builder()
        .method(method)
        .uri(path_and_query)
        .header(hyper::header::HOST, &ep.name);
    if is_post {
        req = req.header(hyper::header::CONTENT_TYPE, "application/json");
    }
    let req = req
        .body(Full::new(body.unwrap_or_default()))
        .map_err(|e| not_sent(format!("request: {e}")))?;

    // From here on the box may have received the request.
    let unknown = ExchangeError::Unknown;
    let result = tokio::time::timeout(t.exchange, async {
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| unknown(format!("send: {e}")))?;
        let status = resp.status().as_u16();
        let bytes = Limited::new(resp.into_body(), max)
            .collect()
            .await
            .map_err(|e| unknown(format!("body: {e}")))?
            .to_bytes();
        Ok::<_, ExchangeError>((status, bytes.to_vec()))
    })
    .await
    .map_err(|_| unknown("no complete answer before the deadline".into()))
    .and_then(|r| r);
    driver.abort();
    result
}

/// What the order flow produced for PB.
#[derive(Debug, Clone, PartialEq)]
pub enum OrderResult {
    /// The box answered within the contract.
    Answered(BoxAnswer),
    /// No usable answer. The box may or may not have acted: PB retries the SAME bytes (FORMATS §23.4).
    /// `sent` is false only when certainly nothing left this sidecar in this attempt. It says nothing about earlier
    /// ones.
    NoAnswer { detail: String, sent: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinFetchError {
    Exchange(ExchangeError),
    Status(u16),
    Parse(String),
    /// The handshake finished but no SPKI was recorded (should not happen).
    NoSpki,
    Pin(PinError),
}

/// Configuration of the order flow.
pub struct BoxClient {
    pub pins: Arc<PinStore>,
    pub allow: Arc<AllowFile>,
    /// The attestation root every box document must chain to (generic pinning, [`crate::root`]).
    pub root: AttestationRoot,
    pub client_cert: Arc<CertSlot>,
    /// The order listener (mutual TLS).
    pub orders: Endpoint,
    /// The keys host, for `/.well-known/attestation`.
    pub keys: Endpoint,
    pub timeouts: Timeouts,
    /// The requests handed over so far.
    pub attempts: Attempts,
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl BoxClient {
    /// Fetch and verify the box's attestation and add its pin.
    pub async fn fetch_pin(&self) -> Result<(), PinFetchError> {
        let mut nonce = [0u8; 32];
        aws_lc_rs::rand::fill(&mut nonce)
            .map_err(|_| PinFetchError::Parse("no randomness".into()))?;
        let (cfg, rec) =
            attestation_config().map_err(|e| PinFetchError::Parse(format!("TLS config: {e}")))?;
        let path = format!("{ATTESTATION_PATH}?nonce={}", B64u::encode(&nonce).0);
        let (status, body) = exchange(
            cfg,
            &self.keys,
            &self.timeouts,
            "GET",
            &path,
            None,
            MAX_ATTESTATION_BYTES,
        )
        .await
        .map_err(PinFetchError::Exchange)?;
        if status != 200 {
            return Err(PinFetchError::Status(status));
        }
        let resp: AttestationResponse =
            from_slice_checked(&body).map_err(|e| PinFetchError::Parse(format!("{e:?}")))?;
        let spki = rec.seen().ok_or(PinFetchError::NoSpki)?;
        self.allow.refresh_or_alarm();
        let pin = verify_response(&resp, &nonce, &spki, &self.root, &self.allow, now_ms())
            .map_err(PinFetchError::Pin)?;
        self.pins.insert(pin).map_err(PinFetchError::Pin)
    }

    async fn once(
        &self,
        link: Link,
        method: &str,
        path: &str,
        body: Option<&Bytes>,
        max: usize,
    ) -> Result<(u16, Vec<u8>), ExchangeError> {
        let (cfg, ep) = match link {
            Link::Pb => (
                order_config(
                    self.pins.clone(),
                    self.allow.clone(),
                    self.client_cert.clone(),
                ),
                &self.orders,
            ),
            Link::KeysHost => (
                keys_pinned_config(self.pins.clone(), self.allow.clone()),
                &self.keys,
            ),
        };
        let cfg = cfg.map_err(|e| ExchangeError::NotSent {
            detail: format!("TLS config: {e}"),
            cert_rejected: false,
        })?;
        exchange(cfg, ep, &self.timeouts, method, path, body.cloned(), max).await
    }

    /// POST `bytes` to `path` on the box's PB (mutual-TLS) listener. Fetches a pin first if none is live; if the box
    /// presents a key with no live pin (a new box version, or the old one switched off), one fresh attestation is
    /// fetched and the POST tried once more. Nothing had been sent in that case.
    pub async fn post_pb(
        &self,
        path: &str,
        bytes: &Bytes,
        max: usize,
    ) -> Result<(u16, Vec<u8>), ExchangeError> {
        self.pinned(Link::Pb, "POST", path, Some(bytes), max).await
    }

    /// GET `path` on the keys host over TLS pinned to the attested box key (no client certificate).
    /// GET `path` on the box's PB (mutual-TLS) listener, pinned like orders.
    pub async fn get_pb(&self, path: &str, max: usize) -> Result<(u16, Vec<u8>), ExchangeError> {
        self.pinned(Link::Pb, "GET", path, None, max).await
    }

    pub async fn get_keys_host(
        &self,
        path: &str,
        max: usize,
    ) -> Result<(u16, Vec<u8>), ExchangeError> {
        self.pinned(Link::KeysHost, "GET", path, None, max).await
    }

    async fn pinned(
        &self,
        link: Link,
        method: &str,
        path: &str,
        body: Option<&Bytes>,
        max: usize,
    ) -> Result<(u16, Vec<u8>), ExchangeError> {
        self.allow.refresh_or_alarm();
        if !self.pins.any_live(&self.allow) {
            if let Err(e) = self.fetch_pin().await {
                return Err(ExchangeError::NotSent {
                    detail: format!("box not pinned: {e:?}"),
                    cert_rejected: false,
                });
            }
        }
        let first = self.once(link, method, path, body, max).await;
        if let Err(ExchangeError::NotSent {
            cert_rejected: true,
            ..
        }) = &first
        {
            if let Err(e) = self.fetch_pin().await {
                return Err(ExchangeError::NotSent {
                    detail: format!("box key not pinned: {e:?}"),
                    cert_rejected: false,
                });
            }
            return self.once(link, method, path, body, max).await;
        }
        first
    }

    /// Send one checked order, cancel or amend: PB's exact bytes, on the route they were checked for.
    /// If the box presents a key with no live pin (a new box version, or the old one switched off), one fresh
    /// attestation is fetched and the send tried once more; nothing had been sent in that case.
    pub async fn send_order(&self, req: &CheckedRequest) -> OrderResult {
        match self
            .post_pb(req.route().path(), req.bytes(), MAX_ANSWER_BYTES)
            .await
        {
            Ok((status, body)) => match classify(req.request_id(), status, &body) {
                Ok(a) => OrderResult::Answered(a),
                Err(AnswerError(d)) => OrderResult::NoAnswer {
                    detail: d,
                    sent: true,
                },
            },
            Err(ExchangeError::NotSent { detail, .. }) => OrderResult::NoAnswer {
                detail,
                sent: false,
            },
            Err(ExchangeError::Unknown(d)) => OrderResult::NoAnswer {
                detail: d,
                sent: true,
            },
        }
    }
}

/// Which box listener a pinned call goes to.
#[derive(Clone, Copy, Debug)]
enum Link {
    /// The PB mutual-TLS listener (orders, challenges).
    Pb,
    /// The keys host (browser listener), for reads that must come from the attested box.
    KeysHost,
}
