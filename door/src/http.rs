//! The door's HTTPS client for the operations bucket: box-aws's [`AwsHttp`] port, plus a streaming download for the
//! EIF (too large to buffer). TLS 1.3 only, aws-lc-rs, roots pinned from a PEM file (Amazon's roots).
//!
//! Nothing read here is trusted because of TLS: release-log entries are signature-checked (pb-releaselog), the build
//! manifest is compared with the activation, the box config with the manifest's hash, and the EIF's PCRs are measured
//! by nitro-cli and compared with the activation (FORMATS §71.24). TLS only keeps the reads private and current.

use std::sync::Arc;
use std::time::Duration;

use box_aws::http::{AwsHttp, AwsResponse, TransportError};
use box_aws::imds::ImdsHttp;
use box_aws::sigv4::SignedRequest;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// No body bytes for this long ends a read (a silently dropped connection never hangs the installer).
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Whole EIF download.
const DOWNLOAD_DEADLINE: Duration = Duration::from_secs(30 * 60);

#[derive(Clone)]
enum Mode {
    Tls {
        config: Arc<rustls::ClientConfig>,
        port: u16,
    },
    /// Plain HTTP to a fixed address; the request's host is kept as the Host header. Reachable only through
    /// [`ImdsClient`] (IMDS) and unit tests; S3 is always TLS ([`DoorHttp::tls`]).
    Plain { addr: String },
}

#[derive(Clone)]
pub struct DoorHttp {
    mode: Mode,
}

#[derive(Debug, thiserror::Error)]
pub enum HttpSetupError {
    #[error("roots: {0}")]
    Roots(String),
    #[error("tls: {0}")]
    Tls(String),
}

impl DoorHttp {
    /// HTTPS on 443, TLS 1.3 only, trusting exactly the PEM roots given.
    pub fn tls(roots_pem: &[u8]) -> Result<Self, HttpSetupError> {
        let mut roots = rustls::RootCertStore::empty();
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(roots_pem)
            .collect::<Result<_, _>>()
            .map_err(|e| HttpSetupError::Roots(e.to_string()))?;
        if certs.is_empty() {
            return Err(HttpSetupError::Roots("no certificates".into()));
        }
        for c in certs {
            roots
                .add(c)
                .map_err(|e| HttpSetupError::Roots(e.to_string()))?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| HttpSetupError::Tls(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(DoorHttp {
            mode: Mode::Tls {
                config: Arc::new(config),
                port: 443,
            },
        })
    }

    /// Unit tests only build requests; nothing is sent.
    #[cfg(test)]
    pub(crate) fn unconnected_for_tests() -> Self {
        DoorHttp {
            mode: Mode::Plain {
                addr: "127.0.0.1:9".into(),
            },
        }
    }

    /// Unit tests only: plain HTTP to a local fake server.
    #[cfg(test)]
    pub(crate) fn plain_for_tests(addr: impl Into<String>) -> Self {
        DoorHttp {
            mode: Mode::Plain { addr: addr.into() },
        }
    }

    async fn connect(&self, host: &str) -> Result<Box<dyn Io>, TransportError> {
        let not_sent = |e: String| TransportError::NotSent(e);
        match &self.mode {
            Mode::Tls { config, port } => {
                let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host, *port)))
                    .await
                    .map_err(|_| not_sent("connect timeout".into()))?
                    .map_err(|e| not_sent(e.to_string()))?;
                let name =
                    ServerName::try_from(host.to_string()).map_err(|e| not_sent(e.to_string()))?;
                let tls = tokio::time::timeout(
                    CONNECT_TIMEOUT,
                    tokio_rustls::TlsConnector::from(config.clone()).connect(name, tcp),
                )
                .await
                .map_err(|_| not_sent("tls timeout".into()))?
                .map_err(|e| not_sent(e.to_string()))?;
                Ok(Box::new(tls))
            }
            Mode::Plain { addr } => {
                let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr.as_str()))
                    .await
                    .map_err(|_| not_sent("connect timeout".into()))?
                    .map_err(|e| not_sent(e.to_string()))?;
                Ok(Box::new(tcp))
            }
        }
    }

    async fn request(
        &self,
        method: &str,
        host: &str,
        path_and_query: &str,
        headers: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<hyper::Response<Incoming>, TransportError> {
        let io = self.connect(host).await?;
        let (mut sender, conn) = box_main::http_client::http1()
            .handshake(hyper_util::rt::TokioIo::new(io))
            .await
            .map_err(|e| TransportError::NotSent(e.to_string()))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut b = hyper::Request::builder()
            .method(method)
            .uri(path_and_query)
            .header("host", host);
        for (k, v) in headers {
            if !k.eq_ignore_ascii_case("host") {
                b = b.header(k.as_str(), v.as_str());
            }
        }
        let req = b
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| TransportError::NotSent(e.to_string()))?;
        tokio::time::timeout(REQUEST_TIMEOUT, sender.send_request(req))
            .await
            .map_err(|_| TransportError::MaybeSent("response timeout".into()))?
            .map_err(|e| TransportError::MaybeSent(e.to_string()))
    }

    /// Send a (signed) GET and stream the body into `out`, refusing more than `max_bytes`. Used for the EIF.
    pub async fn download(
        &self,
        req: SignedRequest,
        max_bytes: u64,
        out: &mut (impl AsyncWrite + Unpin),
    ) -> Result<u64, DownloadError> {
        if req.method != "GET" {
            return Err(DownloadError::Transport(TransportError::NotSent(
                "download is GET only".into(),
            )));
        }
        let resp = self
            .request(
                "GET",
                &req.host,
                &req.path_and_query,
                &req.headers,
                Vec::new(),
            )
            .await
            .map_err(DownloadError::Transport)?;
        if resp.status() != 200 {
            return Err(DownloadError::Status(resp.status().as_u16()));
        }
        if let Some(n) = content_length(resp.headers()) {
            if n > max_bytes {
                return Err(DownloadError::TooLarge);
            }
        }
        let mut body = resp.into_body();
        let mut total = 0u64;
        let deadline = tokio::time::Instant::now() + DOWNLOAD_DEADLINE;
        while let Some(frame) = next_frame(&mut body, deadline)
            .await
            .map_err(DownloadError::Transport)?
        {
            if let Ok(data) = frame.into_data() {
                total += data.len() as u64;
                if total > max_bytes {
                    return Err(DownloadError::TooLarge);
                }
                out.write_all(&data)
                    .await
                    .map_err(|e| DownloadError::Io(e.to_string()))?;
            }
        }
        out.flush()
            .await
            .map_err(|e| DownloadError::Io(e.to_string()))?;
        Ok(total)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DownloadError {
    #[error("transport: {0}")]
    Transport(TransportError),
    #[error("http status {0}")]
    Status(u16),
    #[error("larger than allowed")]
    TooLarge,
    #[error("io: {0}")]
    Io(String),
}

/// The next body frame, bounded by the idle timeout and the overall deadline.
async fn next_frame(
    body: &mut Incoming,
    deadline: tokio::time::Instant,
) -> Result<Option<hyper::body::Frame<Bytes>>, TransportError> {
    let idle = tokio::time::Instant::now() + IDLE_TIMEOUT;
    match tokio::time::timeout_at(idle.min(deadline), body.frame()).await {
        Err(_) => Err(TransportError::MaybeSent("body read timeout".into())),
        Ok(None) => Ok(None),
        Ok(Some(f)) => f
            .map(Some)
            .map_err(|e| TransportError::MaybeSent(e.to_string())),
    }
}

fn content_length(h: &hyper::HeaderMap) -> Option<u64> {
    h.get(hyper::header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

impl AwsHttp for DoorHttp {
    async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
        self.send_buffered(req).await
    }
}

/// IMDSv2 over plain HTTP to one fixed address (box-aws `ImdsHttp`, a port separate from `AwsHttp`).
#[derive(Clone)]
pub struct ImdsClient(DoorHttp);

impl ImdsClient {
    /// `addr` is `169.254.169.254:80` on the door.
    pub fn new(addr: impl Into<String>) -> Self {
        ImdsClient(DoorHttp {
            mode: Mode::Plain { addr: addr.into() },
        })
    }
}

impl ImdsHttp for ImdsClient {
    async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
        self.0.send_buffered(req).await
    }
}

impl DoorHttp {
    async fn send_buffered(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
        let resp = self
            .request(
                req.method,
                &req.host,
                &req.path_and_query,
                &req.headers,
                req.body,
            )
            .await?;
        let max = req.max_response_bytes;
        if let Some(n) = content_length(resp.headers()) {
            if n > max as u64 {
                return Err(TransportError::TooLarge { declared: Some(n) });
            }
        }
        let status = resp.status().as_u16();
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                Some((
                    k.as_str().to_ascii_lowercase(),
                    v.to_str().ok()?.to_string(),
                ))
            })
            .collect();
        let mut body = resp.into_body();
        let mut buf = Vec::new();
        let deadline = tokio::time::Instant::now() + REQUEST_TIMEOUT;
        while let Some(frame) = next_frame(&mut body, deadline).await? {
            if let Ok(data) = frame.into_data() {
                if buf.len() + data.len() > max {
                    return Err(TransportError::TooLarge { declared: None });
                }
                buf.extend_from_slice(&data);
            }
        }
        Ok(AwsResponse {
            status,
            headers,
            body: buf,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use box_main::http_client::MAX_RESPONSE_HEADERS as MAX;
    use tokio::io::AsyncReadExt;

    /// A local server that answers one request with this many headers and stays open.
    async fn server(headers: usize) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut seen = Vec::new();
            while !seen.ends_with(b"\r\n\r\n") {
                let mut b = [0u8; 1024];
                let n = s.read(&mut b).await.unwrap();
                assert!(n > 0, "the request ended early");
                seen.extend_from_slice(&b[..n]);
            }
            let mut out = String::from("HTTP/1.1 200 OK\r\n");
            for i in 1..headers {
                out.push_str(&format!("x-amz-meta-{i}: v\r\n"));
            }
            out.push_str("content-length: 2\r\n\r\nok");
            let _ = s.write_all(out.as_bytes()).await;
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        addr
    }

    #[tokio::test]
    async fn an_object_with_many_headers_is_read_and_one_over_the_limit_is_an_error() {
        for (n, ok) in [(110, true), (600, true), (MAX, true), (MAX + 1, false)] {
            let http = DoorHttp::plain_for_tests(server(n).await);
            let req = SignedRequest {
                method: "GET",
                host: "s3.example".into(),
                path_and_query: "/".into(),
                headers: vec![],
                body: vec![],
                max_response_bytes: 16,
            };
            let r = tokio::time::timeout(Duration::from_secs(20), http.send(req))
                .await
                .expect("the request hangs");
            match r {
                Ok(a) => {
                    assert!(ok, "{n}");
                    assert_eq!(
                        (a.status, a.headers.len(), &a.body[..]),
                        (200, n, &b"ok"[..])
                    );
                }
                Err(e) => assert!(
                    !ok && matches!(e, TransportError::MaybeSent(_)),
                    "{n}: {e:?}"
                ),
            }
        }
    }
}
