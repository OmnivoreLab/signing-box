//! box → pb-ledger client (box-main `ledger.rs`) against an in-process ledger over real box-transport mTLS.
//! Rules: SPEC "Connections" (box → ledger mutual TLS 1.3, X25519MLKEM768), box-records obligation 5
//! (the transport owns per-call deadlines and backoff, because HttpLedgerWriter retries without pause).

use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use box_main::ledger::{LedgerClientConfig, MtlsLedger};
use box_records::LedgerTransport;
use box_transport::connect::{Connector, Route, Via};
use box_transport::identity::{CertSlot, TlsIdentity};
use box_transport::tls;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// The ledger's enrolled identity (§71.39); the tests dial it by this name unless they say otherwise.
const LEDGER: &str = "ledger.pb.internal";

struct Ca {
    params: CertificateParams,
    key: KeyPair,
    cert: CertificateDer<'static>,
}

impl Ca {
    fn new(cn: &str) -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap().der().clone();
        Ca { params, key, cert }
    }
    fn leaf(
        &self,
        name: &str,
        eku: ExtendedKeyUsagePurpose,
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = CertificateParams::new(vec![name.to_string()]).unwrap();
        p.extended_key_usages = vec![eku];
        let now = time::OffsetDateTime::now_utc();
        p.not_before = now - time::Duration::seconds(30);
        p.not_after = now + time::Duration::seconds(3600 - 30);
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
}

#[derive(Clone)]
enum Reply {
    Status(u16, &'static str),
    Big(usize),
    Hang,
}

/// (method, path, host, content-type, body) of one request the ledger saw.
type SeenRequest = (String, String, String, String, Vec<u8>);

#[derive(Default)]
struct Seen {
    requests: Mutex<Vec<SeenRequest>>,
    times: Mutex<Vec<Instant>>,
    connections: std::sync::atomic::AtomicUsize,
    /// The SNI each TLS connection presented.
    sni: Mutex<Vec<String>>,
}

/// A ledger over mTLS: OpenBao-style server cert; client certs must chain to `box_ca`. Replies are scripted.
async fn ledger(
    openbao: &Ca,
    box_ca: &Ca,
    replies: Vec<Reply>,
) -> (std::net::SocketAddr, Arc<Seen>) {
    ledger_named(openbao, box_ca, replies, LEDGER).await
}

/// As [`ledger`], with a server certificate for `cert_name`.
async fn ledger_named(
    openbao: &Ca,
    box_ca: &Ca,
    replies: Vec<Reply>,
    cert_name: &str,
) -> (std::net::SocketAddr, Arc<Seen>) {
    let (cert, key) = openbao.leaf(cert_name, ExtendedKeyUsagePurpose::ServerAuth);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(box_ca.cert.clone()).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        tls::pq_only_provider(),
    )
    .build()
    .unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(tls::pq_only_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let replies = Arc::new(Mutex::new(VecDeque::from(replies)));
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            s2.connections
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (acceptor, seen, replies) = (acceptor.clone(), s2.clone(), replies.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                if let Some(sni) = tls.get_ref().1.server_name() {
                    seen.sni.lock().unwrap().push(sni.to_string());
                }
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let (seen, replies) = (seen.clone(), replies.clone());
                    async move {
                        seen.times.lock().unwrap().push(Instant::now());
                        let (method, path) =
                            (req.method().to_string(), req.uri().path().to_string());
                        let host = req
                            .headers()
                            .get("host")
                            .map(|h| h.to_str().unwrap().to_string())
                            .unwrap_or_default();
                        let ct = req
                            .headers()
                            .get("content-type")
                            .map(|h| h.to_str().unwrap().to_string())
                            .unwrap_or_default();
                        let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
                        seen.requests
                            .lock()
                            .unwrap()
                            .push((method, path, host, ct, body));
                        let reply = replies
                            .lock()
                            .unwrap()
                            .pop_front()
                            .unwrap_or(Reply::Status(200, "{}"));
                        let resp = match reply {
                            Reply::Status(s, b) => Response::builder()
                                .status(s)
                                .body(Full::new(Bytes::from_static(b.as_bytes())))
                                .unwrap(),
                            Reply::Big(n) => Response::new(Full::new(Bytes::from(vec![b'x'; n]))),
                            Reply::Hang => {
                                tokio::time::sleep(Duration::from_secs(30)).await;
                                Response::new(Full::new(Bytes::new()))
                            }
                        };
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (addr, seen)
}

fn client(
    openbao: &Ca,
    box_ca: &Ca,
    addr: std::net::SocketAddr,
    tweak: impl FnOnce(&mut LedgerClientConfig),
) -> MtlsLedger {
    client_dialling(openbao, box_ca, addr, LEDGER, tweak)
}

/// As [`client`], dialling the ledger at `host`. The mTLS config verifies the server against the SNI the connection
/// presents, so these tests show which name box-main presents.
fn client_dialling(
    openbao: &Ca,
    box_ca: &Ca,
    addr: std::net::SocketAddr,
    host: &str,
    tweak: impl FnOnce(&mut LedgerClientConfig),
) -> MtlsLedger {
    let (cert, key) = box_ca.leaf("box.pb-tests", ExtendedKeyUsagePurpose::ClientAuth);
    let slot = CertSlot::new();
    slot.install_unattested(TlsIdentity {
        cert_chain: vec![cert],
        key,
    })
    .unwrap();
    let tls = tls::mtls_client_config(
        std::slice::from_ref(&openbao.cert),
        slot,
        Arc::new(rustls::time_provider::DefaultTimeProvider),
    )
    .unwrap();
    let route = Route {
        host: host.into(),
        port: 443,
        via: Via::Tcp {
            addr: addr.to_string(),
        },
    };
    let connector = Arc::new(Connector::new([route]).unwrap());
    let mut cfg = LedgerClientConfig::new(host, 443);
    tweak(&mut cfg);
    MtlsLedger::new(connector, tls, cfg)
}

// FORMATS §71.39: the box dials the ledger at its deployment's host (here `ledger-dev.example.org`) but presents SNI
// `ledger.pb.internal` and verifies the certificate against that name. A certificate for ledger.pb.internal is
// accepted; one for any other name (even the dialled host) is refused.
#[tokio::test]
async fn the_ledger_is_always_ledger_pb_internal_whatever_host_is_dialled() {
    let (openbao, box_ca) = (Ca::new("openbao"), Ca::new("box-test"));
    let dialled = "ledger-dev.example.org";
    let (addr, seen) = ledger_named(&openbao, &box_ca, vec![], LEDGER).await;
    let c = client_dialling(&openbao, &box_ca, addr, dialled, |_| {});
    let (status, _) = c.get("/v1/box-boots/latest").await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(seen.sni.lock().unwrap().as_slice(), [LEDGER.to_string()]);
    assert_eq!(
        seen.requests.lock().unwrap()[0].2,
        dialled,
        "Host header: the dialled host"
    );
    for other in [dialled, "ledger.example"] {
        let (addr, seen) = ledger_named(&openbao, &box_ca, vec![], other).await;
        let c = client_dialling(&openbao, &box_ca, addr, dialled, |cfg| {
            cfg.backoff_start = Duration::from_millis(1);
        });
        assert!(
            c.get("/v1/box-boots/latest").await.is_err(),
            "a certificate for {other} is refused"
        );
        assert!(seen.requests.lock().unwrap().is_empty());
    }
}

/// Uses the client only through box-records' trait, as HttpLedgerWriter does.
async fn post_via_trait<T: LedgerTransport>(
    t: &T,
    path: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    t.post(path, body).await
}

// CC (box → ledger over mutual TLS) + box-records ingest protocol: POST JSON to the path, status and body back.
#[tokio::test]
async fn posts_and_gets_over_mtls() {
    let (openbao, box_ca) = (Ca::new("openbao"), Ca::new("box-test"));
    let (addr, seen) = ledger(
        &openbao,
        &box_ca,
        vec![Reply::Status(200, r#"{"v":1}"#), Reply::Status(404, "")],
    )
    .await;
    let c = client(&openbao, &box_ca, addr, |_| {});
    let (status, body) = post_via_trait(&c, "/v1/box-records", br#"{"a":1}"#)
        .await
        .unwrap();
    assert_eq!((status, body.as_slice()), (200, br#"{"v":1}"#.as_slice()));
    let (status, _) = c.get("/v1/box-boots/latest").await.unwrap();
    assert_eq!(status, 404);
    let reqs = seen.requests.lock().unwrap();
    assert_eq!(
        reqs[0],
        (
            "POST".into(),
            "/v1/box-records".into(),
            LEDGER.into(),
            "application/json".into(),
            br#"{"a":1}"#.to_vec()
        )
    );
    assert_eq!(
        (reqs[1].0.as_str(), reqs[1].1.as_str()),
        ("GET", "/v1/box-boots/latest")
    );
}

// Obligation 5: every call has its own deadline; a ledger that never answers is an Err, not a hang.
#[tokio::test]
async fn call_deadline() {
    let (openbao, box_ca) = (Ca::new("openbao"), Ca::new("box-test"));
    let (addr, _) = ledger(&openbao, &box_ca, vec![Reply::Hang]).await;
    let c = client(&openbao, &box_ca, addr, |cfg| {
        cfg.call_timeout = Duration::from_millis(300)
    });
    let t = Instant::now();
    let r = c.post("/v1/box-records", b"{}").await;
    assert!(r.unwrap_err().contains("timed out"));
    assert!(t.elapsed() < Duration::from_secs(3));
}

// Obligation 5: after a failed call (503 or transport error) the next call waits a backoff; a success resets it.
#[tokio::test]
async fn backoff_after_failure_and_reset_after_success() {
    let (openbao, box_ca) = (Ca::new("openbao"), Ca::new("box-test"));
    let replies = vec![
        Reply::Status(503, ""),
        Reply::Status(503, ""),
        Reply::Status(200, "{}"),
        Reply::Status(200, "{}"),
    ];
    let (addr, seen) = ledger(&openbao, &box_ca, replies).await;
    let c = client(&openbao, &box_ca, addr, |cfg| {
        cfg.backoff_start = Duration::from_millis(400);
        cfg.backoff_max = Duration::from_secs(2);
    });
    for _ in 0..4 {
        c.post("/v1/box-records", b"{}").await.unwrap();
    }
    let times = seen.times.lock().unwrap().clone();
    let gaps: Vec<Duration> = times.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(
        gaps[0] >= Duration::from_millis(200),
        "first backoff (>= 50 % of 400 ms): {gaps:?}"
    );
    assert!(
        gaps[1] >= Duration::from_millis(400),
        "second backoff doubles (>= 50 % of 800 ms): {gaps:?}"
    );
    assert!(
        gaps[2] < Duration::from_millis(200),
        "no wait after a success: {gaps:?}"
    );
}

// Responses are capped; a ledger cannot push an unbounded body into the enclave.
#[tokio::test]
async fn response_size_is_capped() {
    let (openbao, box_ca) = (Ca::new("openbao"), Ca::new("box-test"));
    let (addr, _) = ledger(&openbao, &box_ca, vec![Reply::Big(64 * 1024)]).await;
    let c = client(&openbao, &box_ca, addr, |cfg| {
        cfg.max_response_bytes = 16 * 1024
    });
    assert!(c
        .post("/v1/box-records", b"{}")
        .await
        .unwrap_err()
        .contains("response body"));
}

// CC: only the ledger's OpenBao certificate is accepted (a server from another CA is refused before any request).
#[tokio::test]
async fn refuses_a_ledger_from_another_ca() {
    let (openbao, box_ca) = (Ca::new("openbao"), Ca::new("box-test"));
    let (addr, seen) = ledger(&Ca::new("openbao"), &box_ca, vec![]).await;
    let c = client(&openbao, &box_ca, addr, |_| {});
    assert!(c
        .post("/v1/box-records", b"{}")
        .await
        .unwrap_err()
        .starts_with("connect"));
    assert!(seen.requests.lock().unwrap().is_empty());
}

// pb-ledger (8b9d1b2): over its connection cap the ledger closes the TCP connection at accept (reset/EOF, no HTTP
// 503). The client treats that as a failed call: an error for HttpLedgerWriter to retry, and a backoff before the
// next attempt.
#[tokio::test]
async fn reset_at_accept_is_a_failure_with_backoff() {
    let (openbao, box_ca) = (Ca::new("openbao"), Ca::new("box-test"));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let accepts = Arc::new(Mutex::new(Vec::new()));
    let a2 = accepts.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            a2.lock().unwrap().push(Instant::now());
            drop(tcp);
        }
    });
    let c = client(&openbao, &box_ca, addr, |cfg| {
        cfg.backoff_start = Duration::from_millis(400)
    });
    assert!(c.post("/v1/box-records", b"{}").await.is_err());
    assert!(c.post("/v1/box-records", b"{}").await.is_err());
    let t = accepts.lock().unwrap().clone();
    assert_eq!(t.len(), 2);
    assert!(
        t[1] - t[0] >= Duration::from_millis(200),
        "backoff after a reset: {:?}",
        t[1] - t[0]
    );
}

// pb-ledger: 401/403 come with Connection: close. The client never reuses a connection: one per request.
#[tokio::test]
async fn one_connection_per_request() {
    let (openbao, box_ca) = (Ca::new("openbao"), Ca::new("box-test"));
    let replies = vec![
        Reply::Status(403, ""),
        Reply::Status(200, "{}"),
        Reply::Status(200, "{}"),
    ];
    let (addr, seen) = ledger(&openbao, &box_ca, replies).await;
    let c = client(&openbao, &box_ca, addr, |_| {});
    assert_eq!(c.post("/v1/box-records", b"{}").await.unwrap().0, 403);
    for _ in 0..2 {
        assert_eq!(c.post("/v1/box-records", b"{}").await.unwrap().0, 200);
    }
    assert_eq!(
        seen.connections.load(std::sync::atomic::Ordering::SeqCst),
        3
    );
}

// The failure count resets after a success, so one failure later backs off from the start again
// (200..400 ms with the reset; 800..1600 ms if the earlier failures still counted).
#[tokio::test]
async fn failure_count_resets_after_success() {
    let (openbao, box_ca) = (Ca::new("openbao"), Ca::new("box-test"));
    let replies = vec![
        Reply::Status(503, ""),
        Reply::Status(503, ""),
        Reply::Status(200, "{}"),
        Reply::Status(503, ""),
        Reply::Status(200, "{}"),
    ];
    let (addr, seen) = ledger(&openbao, &box_ca, replies).await;
    let c = client(&openbao, &box_ca, addr, |cfg| {
        cfg.backoff_start = Duration::from_millis(400);
        cfg.backoff_max = Duration::from_secs(10);
    });
    for _ in 0..5 {
        c.post("/v1/box-records", b"{}").await.unwrap();
    }
    let times = seen.times.lock().unwrap().clone();
    let gap = times[4] - times[3];
    assert!(
        gap >= Duration::from_millis(200) && gap < Duration::from_millis(700),
        "{gap:?}"
    );
}
