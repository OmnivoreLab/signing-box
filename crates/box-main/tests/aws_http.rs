//! box → AWS sender (box-main `aws_http.rs`, box-aws's `AwsHttp` port) against in-process TLS servers over real
//! box-transport. Rules: SPEC "Connections" (KMS X25519MLKEM768 required; S3/STS/Roles Anywhere hybrid preferred), FORMATS
//! §47 (trusted time from AWS `Date` over TLS), §57.2/§61 (NotSent vs MaybeSent), box-aws's port
//! contract (lowercase headers, body capped before buffering).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use box_aws::http::{AwsHttp, TransportError};
use box_aws::sigv4::SignedRequest;
use box_main::aws_http::{AwsTls, BoxAwsHttp, AWS_PORT};
use box_main::trusted_time::TrustedClock;
use box_transport::connect::{Connector, Route, Via};
use box_transport::tls;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const KMS: &str = "kms.eu-central-1.amazonaws.com";
const S3: &str = "s3.eu-central-1.amazonaws.com";
const DATE: &str = "Mon, 07 Dec 2026 19:19:32 GMT";
const DATE_MS: i64 = 1_796_671_172_000;

struct Ca {
    params: CertificateParams,
    key: KeyPair,
    cert: CertificateDer<'static>,
}

impl Ca {
    fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "test public root");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap().der().clone();
        Ca { params, key, cert }
    }
    fn leaf(&self, name: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = CertificateParams::new(vec![name.to_string()]).unwrap();
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = time::OffsetDateTime::now_utc();
        p.not_before = now - time::Duration::seconds(30);
        p.not_after = now + time::Duration::days(1);
        let cert = p
            .signed_by(&key, &Issuer::from_params(&self.params, &self.key))
            .unwrap()
            .der()
            .clone();
        (
            cert,
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }
    fn roots(&self) -> rustls::RootCertStore {
        let mut r = rustls::RootCertStore::empty();
        r.add(self.cert.clone()).unwrap();
        r
    }
}

#[derive(Clone)]
enum Reply {
    /// Status line, raw header lines, body.
    Answer(u16, Vec<&'static str>, &'static [u8]),
    /// 200 with a body of this many bytes.
    Big(usize),
    /// Reads the request, never answers.
    Hang,
    /// Reads the request, then closes without an answer.
    Close,
    /// Declares a body of this many bytes, then sends nothing.
    Declares(usize),
    /// 200 with a chunked body of this many bytes (no Content-Length).
    Chunked(usize),
    /// Declares this many bytes, sends the second number of them, then closes.
    Cut(usize, usize),
}

#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    requests: Mutex<Vec<String>>,
}

/// One TLS server for `name`; `pq` = X25519MLKEM768 only, else classic X25519 only.
async fn aws(ca: &Ca, name: &str, pq: bool, reply: Reply) -> (std::net::SocketAddr, Arc<Seen>) {
    let (cert, key) = ca.leaf(name);
    let provider = if pq {
        tls::pq_only_provider()
    } else {
        let mut p = rustls::crypto::aws_lc_rs::default_provider();
        p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        Arc::new(p)
    };
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            s2.connections.fetch_add(1, Ordering::SeqCst);
            let (acceptor, seen, reply) = (acceptor.clone(), s2.clone(), reply.clone());
            tokio::spawn(async move {
                let Ok(mut s) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // Head, then the body by content-length.
                let head_end = loop {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .map_or(0, |v| v.trim().parse().unwrap());
                while buf.len() < head_end + len {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                seen.requests
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).into_owned());
                let out = match reply {
                    Reply::Answer(status, headers, body) => {
                        let mut out = format!("HTTP/1.1 {status} X\r\n");
                        for h in headers {
                            out.push_str(h);
                            out.push_str("\r\n");
                        }
                        out.push_str(&format!("content-length: {}\r\n\r\n", body.len()));
                        let mut out = out.into_bytes();
                        out.extend_from_slice(body);
                        out
                    }
                    Reply::Big(n) => {
                        let mut out =
                            format!("HTTP/1.1 200 OK\r\ncontent-length: {n}\r\n\r\n").into_bytes();
                        out.resize(out.len() + n, b'x');
                        out
                    }
                    Reply::Hang => {
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                        return;
                    }
                    Reply::Close => return,
                    Reply::Chunked(n) => {
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n{n:x}\r\n"
                        )
                        .into_bytes();
                        out.resize(out.len() + n, b'x');
                        out.extend_from_slice(b"\r\n0\r\n\r\n");
                        out
                    }
                    Reply::Cut(n, sent) => {
                        let mut out =
                            format!("HTTP/1.1 200 OK\r\ncontent-length: {n}\r\n\r\n").into_bytes();
                        out.resize(out.len() + sent, b'x');
                        out
                    }
                    Reply::Declares(n) => {
                        let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {n}\r\n\r\n");
                        let _ = s.write_all(head.as_bytes()).await;
                        let _ = s.flush().await;
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                        return;
                    }
                };
                let _ = s.write_all(&out).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, seen)
}

fn client(
    ca: &Ca,
    routes: &[(&str, String, AwsTls)],
    timeout: Duration,
) -> (BoxAwsHttp, Arc<TrustedClock>) {
    let connector = Connector::new(routes.iter().map(|(host, addr, _)| Route {
        host: host.to_string(),
        port: AWS_PORT,
        via: Via::Tcp { addr: addr.clone() },
    }))
    .unwrap();
    let clock = TrustedClock::new();
    let http = BoxAwsHttp::new(
        Arc::new(connector),
        clock.clone(),
        ca.roots(),
        routes.iter().map(|(h, _, p)| (h.to_string(), *p)),
        timeout,
    )
    .unwrap();
    (http, clock)
}

fn request(host: &str, max: usize) -> SignedRequest {
    SignedRequest {
        method: "POST",
        host: host.into(),
        path_and_query: "/".into(),
        headers: vec![
            ("content-type".into(), "application/x-amz-json-1.1".into()),
            ("host".into(), host.into()),
            ("x-amz-target".into(), "TrentService.Sign".into()),
            (
                "authorization".into(),
                "AWS4-HMAC-SHA256 Credential=test".into(),
            ),
        ],
        body: br#"{"KeyId":"k"}"#.to_vec(),
        max_response_bytes: max,
    }
}

const T: Duration = Duration::from_secs(5);

// box-aws port + §47 (A2): the answer comes back with lowercase headers and the body; its Date sets trusted time. The
// request reached the server as signed, with Connection: close.
#[tokio::test]
async fn answer_is_returned_and_its_date_feeds_the_clock() {
    let ca = Ca::new();
    let reply = Reply::Answer(
        200,
        vec![
            "Date: Mon, 07 Dec 2026 19:19:32 GMT",
            "X-Amzn-RequestId: 0b1c2d3e-aaaa-bbbb-cccc-000000000001",
        ],
        br#"{"Signature":"c2ln"}"#,
    );
    let (addr, seen) = aws(&ca, KMS, true, reply).await;
    let (http, clock) = client(&ca, &[(KMS, addr.to_string(), AwsTls::PqRequired)], T);
    assert_eq!(clock.now_ms(), None);
    let r = http.send(request(KMS, 1024)).await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.header("date"), Some(DATE));
    assert_eq!(r.request_id(), Some("0b1c2d3e-aaaa-bbbb-cccc-000000000001"));
    assert_eq!(r.body, br#"{"Signature":"c2ln"}"#);
    assert!(r.headers.iter().all(|(k, _)| *k == k.to_lowercase()));
    assert_eq!(clock.now_ms(), Some(DATE_MS));
    let req = seen.requests.lock().unwrap()[0].clone();
    assert!(req.starts_with("POST / HTTP/1.1\r\n"), "{req}");
    let lower = req.to_lowercase();
    for h in [
        "authorization: aws4-hmac-sha256 credential=test",
        "x-amz-target: trentservice.sign",
        "connection: close",
        &format!("host: {KMS}"),
    ] {
        assert!(lower.contains(h), "{h} missing in {req}");
    }
    assert!(req.ends_with(r#"{"KeyId":"k"}"#));
}

// §47: an error answer is still AWS time over TLS; a missing, garbage or repeated Date never moves the clock.
#[tokio::test]
async fn date_rules() {
    let ca = Ca::new();
    let cases: [(Vec<&'static str>, Option<i64>); 4] = [
        (vec!["Date: Mon, 07 Dec 2026 19:19:32 GMT"], Some(DATE_MS)),
        (vec![], None),
        (vec!["Date: yesterday"], None),
        (
            vec![
                "Date: Mon, 07 Dec 2026 19:19:32 GMT",
                "Date: Mon, 07 Dec 2026 19:20:00 GMT",
            ],
            None,
        ),
    ];
    for (headers, want) in cases {
        let (addr, _) = aws(&ca, S3, false, Reply::Answer(400, headers, b"<Error/>")).await;
        let (http, clock) = client(&ca, &[(S3, addr.to_string(), AwsTls::PqPreferred)], T);
        let r = http.send(request(S3, 1024)).await.unwrap();
        assert_eq!(r.status, 400);
        assert_eq!(clock.now_ms(), want);
    }
}

// A2 + fixed outbound list: a host that is not configured is never dialled.
#[tokio::test]
async fn unknown_host_is_never_dialled() {
    let ca = Ca::new();
    let (addr, seen) = aws(&ca, KMS, true, Reply::Answer(200, vec![], b"")).await;
    let (http, _) = client(&ca, &[(KMS, addr.to_string(), AwsTls::PqRequired)], T);
    let r = http.send(request("sts.amazonaws.com", 1024)).await;
    assert!(matches!(r, Err(TransportError::NotSent(_))), "{r:?}");
    assert_eq!(seen.connections.load(Ordering::SeqCst), 0);
}

// SPEC "Connections": KMS needs X25519MLKEM768 (a classic-only peer is refused before anything is sent); S3 and the
// other public endpoints accept classic.
#[tokio::test]
async fn kms_requires_pq_and_s3_allows_classic() {
    let ca = Ca::new();
    let (kms, kms_seen) = aws(&ca, KMS, false, Reply::Answer(200, vec![], b"")).await;
    let (s3, _) = aws(&ca, S3, false, Reply::Answer(200, vec![], b"ok")).await;
    let (http, _) = client(
        &ca,
        &[
            (KMS, kms.to_string(), AwsTls::PqRequired),
            (S3, s3.to_string(), AwsTls::PqPreferred),
        ],
        T,
    );
    let r = http.send(request(KMS, 1024)).await;
    assert!(matches!(r, Err(TransportError::NotSent(_))), "{r:?}");
    assert!(kms_seen.requests.lock().unwrap().is_empty());
    assert_eq!(http.send(request(S3, 1024)).await.unwrap().body, b"ok");
}

// box-aws port: a body over the request's cap is refused (TooLarge), at the cap it is accepted.
#[tokio::test]
async fn body_is_capped() {
    let ca = Ca::new();
    let (addr, _) = aws(&ca, S3, true, Reply::Big(100)).await;
    let (http, _) = client(&ca, &[(S3, addr.to_string(), AwsTls::PqPreferred)], T);
    assert_eq!(http.send(request(S3, 100)).await.unwrap().body.len(), 100);
    let r = http.send(request(S3, 99)).await;
    assert_eq!(
        r.err(),
        Some(TransportError::TooLarge {
            declared: Some(100)
        })
    );
}

// §61: once the request may have reached AWS, a lost answer is MaybeSent: no answer before the deadline, or the
// connection closed after the request.
#[tokio::test]
async fn lost_answers_are_maybe_sent() {
    let ca = Ca::new();
    for reply in [Reply::Hang, Reply::Close] {
        let (addr, seen) = aws(&ca, KMS, true, reply).await;
        let (http, _) = client(
            &ca,
            &[(KMS, addr.to_string(), AwsTls::PqRequired)],
            Duration::from_secs(2),
        );
        let r = http.send(request(KMS, 1024)).await;
        assert!(matches!(r, Err(TransportError::MaybeSent(_))), "{r:?}");
        assert_eq!(
            seen.requests.lock().unwrap().len(),
            1,
            "the request did arrive"
        );
    }
}

// §61: nothing listening → the request certainly did not reach AWS (NotSent).
#[tokio::test]
async fn connect_failure_is_not_sent() {
    let ca = Ca::new();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    let (http, clock) = client(&ca, &[(KMS, addr.to_string(), AwsTls::PqRequired)], T);
    let r = http.send(request(KMS, 1024)).await;
    assert!(matches!(r, Err(TransportError::NotSent(_))), "{r:?}");
    assert_eq!(clock.now_ms(), None);
}

// Config: no hosts, a duplicate host or a zero timeout is refused.
#[test]
fn config_is_validated() {
    let ca = Ca::new();
    let connector = || Arc::new(Connector::new([]).unwrap());
    let make = |hosts: Vec<(String, AwsTls)>, t: Duration| {
        BoxAwsHttp::new(connector(), TrustedClock::new(), ca.roots(), hosts, t).is_ok()
    };
    assert!(make(vec![(KMS.into(), AwsTls::PqRequired)], T));
    assert!(!make(vec![], T));
    assert!(!make(
        vec![
            (KMS.into(), AwsTls::PqRequired),
            (KMS.to_uppercase(), AwsTls::PqPreferred)
        ],
        T
    ));
    assert!(!make(
        vec![(KMS.into(), AwsTls::PqRequired)],
        Duration::ZERO
    ));
}

// box-freshness ("decided from Content-Length, not downloaded"): a declared length over the cap is refused at once,
// without waiting for a body (the server here never sends one).
#[tokio::test]
async fn declared_length_over_the_cap_is_refused_unread() {
    let ca = Ca::new();
    let (addr, _) = aws(&ca, S3, true, Reply::Declares(1_000_000)).await;
    let (http, _) = client(&ca, &[(S3, addr.to_string(), AwsTls::PqPreferred)], T);
    // Without the early check this would be MaybeSent at the call deadline: the variant is the proof.
    let r = http.send(request(S3, 1024)).await;
    assert_eq!(
        r.err(),
        Some(TransportError::TooLarge {
            declared: Some(1_000_000)
        })
    );
}

// box-freshness duty (box-aws review): over the cap while streaming (a chunked reply, no Content-Length) is TooLarge
// with no declared size, which box-freshness treats as a pause, never as `Fetched::TooLarge`.
#[tokio::test]
async fn streamed_body_over_the_cap_has_no_declared_size() {
    let ca = Ca::new();
    let (addr, _) = aws(&ca, S3, true, Reply::Chunked(5000)).await;
    let (http, _) = client(&ca, &[(S3, addr.to_string(), AwsTls::PqPreferred)], T);
    assert_eq!(
        http.send(request(S3, 1024)).await.err(),
        Some(TransportError::TooLarge { declared: None })
    );
    assert_eq!(http.send(request(S3, 5000)).await.unwrap().body.len(), 5000);
}

// ---- proposed (audit 3b-1) ----

// A2: the AWS client's own host list decides, not only the connector's routes: a host the connector routes but the
// AWS client was not configured with is never dialled.
#[tokio::test]
async fn routed_but_unconfigured_host_is_never_dialled() {
    let ca = Ca::new();
    let (addr, seen) = aws(&ca, S3, false, Reply::Answer(200, vec![], b"")).await;
    let connector = Connector::new([KMS, S3].map(|h| Route {
        host: h.into(),
        port: AWS_PORT,
        via: Via::Tcp {
            addr: addr.to_string(),
        },
    }))
    .unwrap();
    let http = BoxAwsHttp::new(
        Arc::new(connector),
        TrustedClock::new(),
        ca.roots(),
        [(KMS.to_string(), AwsTls::PqRequired)],
        T,
    )
    .unwrap();
    let r = http.send(request(S3, 1024)).await;
    assert!(matches!(r, Err(TransportError::NotSent(_))), "{r:?}");
    assert_eq!(seen.connections.load(Ordering::SeqCst), 0);
}

// §61: once response headers arrived the request reached AWS. A body that stalls past the deadline or is cut short is
// MaybeSent (a KMS call is then listed with an empty request id), never NotSent and never TooLarge.
#[tokio::test]
async fn lost_bodies_are_maybe_sent() {
    let ca = Ca::new();
    for reply in [Reply::Declares(100), Reply::Cut(100, 10)] {
        let (addr, _) = aws(&ca, KMS, true, reply).await;
        let (http, _) = client(
            &ca,
            &[(KMS, addr.to_string(), AwsTls::PqRequired)],
            Duration::from_secs(1),
        );
        let r = http.send(request(KMS, 1024)).await;
        assert!(matches!(r, Err(TransportError::MaybeSent(_))), "{r:?}");
    }
}

/// Now as an HTTP `Date`. The fake server's certificate is issued at real now, so a beat's `Date` must not be older.
fn http_date_now() -> &'static str {
    let s = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc2822)
        .unwrap()
        .replace("+0000", "GMT");
    Box::leak(format!("Date: {s}").into_boxed_str())
}

// §47, §64.2: a heartbeat is an unsigned `GET /` to KMS over the KMS profile. KMS's refusal still
// carries AWS time over TLS and feeds the clock; `run` keeps beating.
#[tokio::test]
async fn heartbeat_refusals_feed_the_clock_and_repeat() {
    let ca = Ca::new();
    let reply = Reply::Answer(
        400,
        vec![http_date_now()],
        br#"{"__type":"MissingAuthenticationTokenException"}"#,
    );
    let (addr, seen) = aws(&ca, KMS, true, reply).await;
    let (http, clock) = client(&ca, &[(KMS, addr.to_string(), AwsTls::PqRequired)], T);
    assert_eq!(clock.now_ms(), None);
    box_main::heartbeat::beat(&http, KMS).await;
    assert!(
        clock.now_ms().is_some(),
        "the refusal's Date set trusted time"
    );
    let req = seen.requests.lock().unwrap()[0].to_lowercase();
    assert!(req.starts_with("get / http/1.1\r\n"), "{req}");
    assert!(!req.contains("authorization"), "unsigned: {req}");
    let http = Arc::new(http);
    let h = http.clone();
    let task =
        tokio::spawn(
            async move { box_main::heartbeat::run(&*h, KMS, Duration::from_millis(50)).await },
        );
    tokio::time::sleep(Duration::from_millis(400)).await;
    task.abort();
    let n = seen.requests.lock().unwrap().len();
    assert!(n >= 3, "keeps beating: {n} requests");
}

// An S3 object may carry many small metadata headers: its answer is read, and one over the limit is an error on the
// call, long before its deadline.
#[tokio::test]
async fn an_answer_with_many_headers_is_read() {
    let ca = Ca::new();
    let max = box_transport::MAX_RESPONSE_HEADERS;
    for (n, ok) in [(110, true), (600, true), (max, true), (max + 1, false)] {
        // The server adds content-length.
        let headers = (1..n)
            .map(|i| &*Box::leak(format!("x-amz-meta-{i}: v").into_boxed_str()))
            .collect();
        let (addr, _) = aws(&ca, S3, false, Reply::Answer(200, headers, b"entry")).await;
        let (http, _) = client(&ca, &[(S3, addr.to_string(), AwsTls::PqPreferred)], 4 * T);
        let r = tokio::time::timeout(2 * T, http.send(request(S3, 1024)))
            .await
            .expect("ends before the call's deadline");
        match r {
            Ok(a) => {
                assert!(ok, "{n}");
                assert_eq!((a.headers.len(), &a.body[..]), (n, &b"entry"[..]));
            }
            Err(e) => assert!(
                !ok && matches!(e, TransportError::MaybeSent(_)),
                "{n}: {e:?}"
            ),
        }
    }
}

/// A TLS server for S3 that answers `per_connection` requests on each connection, then closes it.
async fn keeps_open(ca: &Ca, per_connection: usize) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let (cert, key) = ca.leaf(S3);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = connections.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            let mut s = acceptor.accept(tcp).await.unwrap();
            for left in (0..per_connection).rev() {
                let mut seen = Vec::new();
                while !seen.ends_with(b"\r\n\r\n") {
                    let mut b = [0u8; 1024];
                    match s.read(&mut b).await {
                        Ok(n) if n > 0 => seen.extend_from_slice(&b[..n]),
                        _ => break,
                    }
                }
                let close = if left == 0 {
                    "connection: close\r\n"
                } else {
                    ""
                };
                let out = format!("HTTP/1.1 200 OK\r\n{close}content-length: 2\r\n\r\nok");
                let _ = s.write_all(out.as_bytes()).await;
                let _ = s.flush().await;
            }
            let _ = s.shutdown().await;
        }
    });
    (addr, connections)
}

// A run of reads shares a connection for as long as the server keeps it; after that the next read connects anew.
#[tokio::test]
async fn a_run_of_reads_keeps_its_connection() {
    let ca = Ca::new();
    let (addr, connections) = keeps_open(&ca, 4).await;
    let (http, _) = client(&ca, &[(S3, addr.to_string(), AwsTls::PqPreferred)], T);
    let read = || SignedRequest {
        method: "GET",
        host: S3.into(),
        path_and_query: "/".into(),
        headers: vec![("host".into(), S3.into())],
        body: vec![],
        max_response_bytes: 16,
    };
    let kept = box_main::aws_http::KeptConnection::new(&http);
    for _ in 0..10 {
        assert_eq!(kept.send(read()).await.unwrap().body, b"ok");
    }
    assert_eq!(connections.load(Ordering::SeqCst), 3);
    let other = SignedRequest {
        host: "sts.amazonaws.com".into(),
        ..read()
    };
    let r = kept.send(other).await;
    assert!(matches!(r, Err(TransportError::NotSent(_))), "{r:?}");
}
