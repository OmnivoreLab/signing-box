//! box → AWS (KMS, S3, STS, Roles Anywhere) for box-aws, which builds, signs and parses; this module only sends
//! (box-aws `AwsHttp` port).
//!
//! - **TLS profile per destination**, fixed in config and never chosen per call: KMS → X25519MLKEM768 required
//!   (`connect_public_pq`); S3, STS, Roles Anywhere → hybrid preferred, classic allowed (`connect_public`). TLS 1.3
//!   only, no resumption, through the door's vsock-proxy routes, with roots from the image config. A host that is not
//!   configured is never dialled.
//! - **Trusted time**: every response's `Date` feeds the trusted clock. This is the only place that does,
//!   so trusted time only ever moves on AWS time received over TLS from a configured AWS endpoint.
//! - One connection per request ([`KeptConnection`] is the one exception), one deadline per call, and the body capped
//!   at the request's `max_response_bytes` before it is buffered.
//! - **Failures**: before any byte of the request could be written (unknown host, connect, TLS, HTTP setup) →
//!   `NotSent`; after → `MaybeSent` (a KMS call that may have reached AWS is recorded with an empty request id);
//!   body over the cap → `TooLarge`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use box_aws::http::{AwsHttp, AwsResponse, TransportError};
use box_aws::sigv4::SignedRequest;
use box_transport::connect::Connector;
use box_transport::tls;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::Request;
use rustls::{ClientConfig, RootCertStore};
use tokio::time::{timeout_at, Instant};

use crate::trusted_time::{PublicTlsTime, TrustedClock};

/// The TLS profile of one AWS destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AwsTls {
    /// KMS: X25519MLKEM768 required.
    PqRequired,
    /// S3, STS, Roles Anywhere: X25519MLKEM768 preferred, classic allowed (their post-quantum support is not yet settled).
    PqPreferred,
}

pub const AWS_PORT: u16 = 443;

pub struct BoxAwsHttp {
    connector: Arc<Connector>,
    clock: Arc<TrustedClock>,
    hosts: HashMap<String, AwsTls>,
    pq: Arc<ClientConfig>,
    public: Arc<ClientConfig>,
    call_timeout: Duration,
}

impl BoxAwsHttp {
    /// `hosts`: every AWS endpoint the box may call, each with its profile (the connector must route each on port 443).
    pub fn new(
        connector: Arc<Connector>,
        clock: Arc<TrustedClock>,
        roots: RootCertStore,
        hosts: impl IntoIterator<Item = (String, AwsTls)>,
        call_timeout: Duration,
    ) -> Result<Self, String> {
        let mut map = HashMap::new();
        for (host, profile) in hosts {
            let host = host.trim().to_ascii_lowercase();
            if host.is_empty() || map.insert(host.clone(), profile).is_some() {
                return Err(format!("AWS host {host:?} is empty or listed twice"));
            }
        }
        if map.is_empty() || call_timeout.is_zero() {
            return Err("AWS client needs hosts and a positive call timeout".into());
        }
        Ok(BoxAwsHttp {
            connector,
            clock: clock.clone(),
            hosts: map,
            pq: tls::pq_public_client_config(roots.clone(), Arc::new(PublicTlsTime(clock.clone())))
                .map_err(|e| e.to_string())?,
            public: tls::public_client_config(roots, Arc::new(PublicTlsTime(clock.clone())))
                .map_err(|e| e.to_string())?,
            call_timeout,
        })
    }

    /// Connect and set up HTTP/1.1. Nothing of the request has been written yet.
    async fn open(&self, host: &str, profile: AwsTls) -> Result<(Sender, Driver), String> {
        let stream = match profile {
            AwsTls::PqRequired => {
                self.connector
                    .connect_public_pq(host, AWS_PORT, self.pq.clone())
                    .await
            }
            AwsTls::PqPreferred => {
                self.connector
                    .connect_public(host, AWS_PORT, self.public.clone())
                    .await
            }
        }
        .map_err(|e| format!("connect: {e}"))?;
        let (sender, conn) = crate::http_client::http1()
            .handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .map_err(|e| format!("http: {e}"))?;
        Ok((sender, Driver(tokio::spawn(conn))))
    }
}

type Sender = hyper::client::conn::http1::SendRequest<Full<Bytes>>;

/// The connection task; aborted when the call ends, so a peer that never closes cannot keep it (or the socket) alive.
pub(crate) struct Driver(pub(crate) tokio::task::JoinHandle<Result<(), hyper::Error>>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn not_sent(e: impl std::fmt::Display) -> TransportError {
    TransportError::NotSent(e.to_string())
}

fn maybe_sent(e: impl std::fmt::Display) -> TransportError {
    TransportError::MaybeSent(e.to_string())
}

impl AwsHttp for BoxAwsHttp {
    async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
        let deadline = Instant::now() + self.call_timeout;
        let (mut sender, _driver) = self.connect(&req.host, deadline).await?;
        self.ask(&mut sender, req, deadline, false)
            .await
            .map(|(answer, _)| answer)
    }
}

impl BoxAwsHttp {
    async fn connect(
        &self,
        host: &str,
        deadline: Instant,
    ) -> Result<(Sender, Driver), TransportError> {
        let host = host.to_ascii_lowercase();
        let Some(&profile) = self.hosts.get(&host) else {
            return Err(not_sent("AWS host is not configured"));
        };
        timeout_at(deadline, self.open(&host, profile))
            .await
            .map_err(|_| not_sent("connect timed out"))?
            .map_err(not_sent)
    }

    /// One request on an open connection, and its whole answer. `keep`: ask the server to leave the connection open.
    /// The second value: whether it did.
    async fn ask(
        &self,
        sender: &mut Sender,
        req: SignedRequest,
        deadline: Instant,
        keep: bool,
    ) -> Result<(AwsResponse, bool), TransportError> {
        let mut builder = Request::builder()
            .method(req.method)
            .uri(&req.path_and_query);
        for (name, value) in &req.headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        if !keep {
            builder = builder.header(hyper::header::CONNECTION, "close");
        }
        let request = builder
            .body(Full::new(Bytes::from(req.body)))
            .map_err(|e| not_sent(format!("request: {e}")))?;

        // From here bytes of the request may reach AWS.
        let resp = timeout_at(deadline, sender.send_request(request))
            .await
            .map_err(|_| maybe_sent("no answer before the deadline"))?
            .map_err(|e| maybe_sent(format!("send: {e}")))?;
        let status = resp.status().as_u16();
        let kept = keep
            && !resp
                .headers()
                .get_all(hyper::header::CONNECTION)
                .iter()
                .any(|v| v.as_bytes().eq_ignore_ascii_case(b"close"));
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        // Trusted time takes AWS time received over TLS from a configured endpoint, whatever the status. Unparseable or repeated
        // values never move it.
        let mut dates = resp.headers().get_all(hyper::header::DATE).iter();
        if let (Some(date), None) = (dates.next(), dates.next()) {
            if let Ok(date) = date.to_str() {
                self.clock.observe_header(date);
            }
        }
        // A declared length over the cap is refused before any of the body is read (box-freshness: "decided from
        // Content-Length, not downloaded").
        let declared = resp
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if declared.is_some_and(|n| n > req.max_response_bytes as u64) {
            return Err(TransportError::TooLarge { declared });
        }
        let body = timeout_at(
            deadline,
            Limited::new(resp.into_body(), req.max_response_bytes).collect(),
        )
        .await
        .map_err(|_| maybe_sent("response body not received before the deadline"))?
        .map_err(|e| {
            if e.downcast_ref::<LengthLimitError>().is_some() {
                // Over the cap while streaming (chunked, or more than declared): no declared size, so a pause for
                // box-freshness, never `Fetched::TooLarge`.
                TransportError::TooLarge { declared: None }
            } else {
                maybe_sent(format!("response body: {e}"))
            }
        })?
        .to_bytes()
        .to_vec();
        let answer = AwsResponse {
            status,
            headers,
            body,
        };
        Ok((answer, kept))
    }
}

/// [`BoxAwsHttp`] with one connection kept between requests, for a long run of small reads, one after the other (the
/// boot's walk through the release log). TLS profile, roots, time and limits are the same. Each request is still sent
/// at most once: if a kept connection turns out to be closed, its request fails and the next one connects anew.
pub struct KeptConnection<'a> {
    http: &'a BoxAwsHttp,
    /// The host it leads to, with the connection; none after any failure.
    idle: tokio::sync::Mutex<Option<(String, Sender, Driver)>>,
}

impl<'a> KeptConnection<'a> {
    pub fn new(http: &'a BoxAwsHttp) -> Self {
        KeptConnection {
            http,
            idle: tokio::sync::Mutex::new(None),
        }
    }
}

impl AwsHttp for KeptConnection<'_> {
    async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
        let mut idle = self.idle.lock().await;
        let deadline = Instant::now() + self.http.call_timeout;
        let mut open = None;
        if let Some((host, mut sender, driver)) = idle.take() {
            let usable = host == req.host
                && matches!(timeout_at(deadline, sender.ready()).await, Ok(Ok(())));
            if usable {
                open = Some((sender, driver));
            }
        }
        let (mut sender, driver) = match open {
            Some(c) => c,
            None => self.http.connect(&req.host, deadline).await?,
        };
        let host = req.host.clone();
        let (answer, kept) = self.http.ask(&mut sender, req, deadline, true).await?;
        if kept {
            *idle = Some((host, sender, driver));
        }
        Ok(answer)
    }
}
