//! PB → box order flow against fake box listeners (a test-only software attestation signer, rustls servers).
//! Each test names the SPEC / FORMATS rule it covers.

use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use box_transport::identity::{CertSlot, TlsIdentity};
use box_transport::tls::pq_only_provider;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use pb_box_client::allow::AllowFile;
use pb_box_client::attempts::Attempts;
use pb_box_client::client::{BoxClient, Endpoint, Timeouts};
use pb_box_client::gateway::{self, GatewayAnswer};
use pb_box_client::order::OrderRoute;
use pb_box_client::pin::{BoxPin, PinStore};
use pb_box_client::root::AttestationRoot;
use pb_formats::api::{ApiError, ApiErrorCode};
use pb_formats::attestation::AttestationResponse;
use pb_formats::canonical::canonical_bytes;
use pb_formats::order::{OrderOutcome, OrderResponse, RefusalReason};
use pb_formats::releaselog::{Pcr0AllowListV2, Pcr0Allowed};
use pb_formats::{Hash32, FORMAT_VERSION};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const PCR: usize = 48;
const BOX_NAME: &str = "box.test";
const KEYS_NAME: &str = "keys.test";
/// The canonical OrderRequest from pb-formats/vectors/order.request.json.
const VECTOR: &str = include_str!("../../pb-formats/vectors/order.request.json");

fn vector_bytes() -> Bytes {
    let v: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
    Bytes::from(v["canonical"].as_str().unwrap().to_owned())
}

/// One body on `POST /v1/orders`.
async fn handle_order(client: &BoxClient, body: Bytes) -> GatewayAnswer {
    gateway::handle_order(client, OrderRoute::New, body).await
}

/// Canonical bodies for the routes that change an existing order.
fn change_bodies() -> [(OrderRoute, Bytes); 2] {
    let order: serde_json::Value = serde_json::from_slice(&vector_bytes()).unwrap();
    let cancel = serde_json::json!({
        "v": 1,
        "request_id": order["request_id"],
        "tenant": order["tenant"],
        "key_ref": order["key_ref"],
        "rulebook_version_seen": 14,
        "exchange": "bybit",
        "symbol": "linear:BTCUSDT",
        "exchange_order_id": "ex-1",
        "kind": "order",
    });
    let mut amend = cancel.clone();
    amend["qty"] = "0.02".into();
    amend["price"] = "64000".into();
    [(OrderRoute::Cancel, cancel), (OrderRoute::Amend, amend)]
        .map(|(r, v)| (r, Bytes::from(canonical_bytes(&v).unwrap())))
}

fn release_pcrs(b: u8) -> [[u8; PCR]; 3] {
    [[b; PCR], [b.wrapping_add(1); PCR], [b.wrapping_add(2); PCR]]
}

/// A throwaway attestation root for these tests: (PEM, key PEM).
fn test_root() -> (String, String) {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    let cn = "PB TEST ATTESTATION ROOT - NOT AWS";
    p.distinguished_name.push(rcgen::DnType::CommonName, cn);
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let c = p.self_signed(&kp).unwrap();
    (c.pem(), kp.serialize_pem())
}

fn cbor(v: &ciborium::value::Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).unwrap();
    out
}

/// Test-only signer of Nitro-shaped attestation documents (FORMATS §10, §13.8): untagged COSE_Sign1 (ES384,
/// protected `{1: -35}`), payload = the Nitro attestation map, leaf P-384 signed by the test root. The sidecar
/// verifies it like any other document: it only has to chain to the root the sidecar pins.
struct TestSigner {
    leaf_key: ::aws_lc_rs::signature::EcdsaKeyPair,
    leaf_der: Vec<u8>,
    root_der: Vec<u8>,
    pcrs: [[u8; PCR]; 3],
}

impl TestSigner {
    fn new(root_pem: &str, root_key_pem: &str, pcrs: [[u8; PCR]; 3]) -> Self {
        use ::aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P384_SHA384_FIXED_SIGNING};
        use rustls::pki_types::pem::PemObject;
        let root_der = CertificateDer::from_pem_slice(root_pem.as_bytes())
            .unwrap()
            .to_vec();
        let root_key = rcgen::KeyPair::from_pem(root_key_pem).unwrap();
        let issuer = rcgen::Issuer::from_ca_cert_pem(root_pem, root_key).unwrap();
        let leaf_key = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        let leaf_pkcs8 = leaf_key.to_pkcs8v1().unwrap();
        let leaf_rc = rcgen::KeyPair::try_from(leaf_pkcs8.as_ref()).unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        let cn = "PB test enclave - NOT AWS";
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        p.is_ca = rcgen::IsCa::ExplicitNoCa;
        p.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let leaf_der = p.signed_by(&leaf_rc, &issuer).unwrap().der().to_vec();
        TestSigner {
            leaf_key,
            leaf_der,
            root_der,
            pcrs,
        }
    }

    /// SHA-256 (hex) of the root certificate's DER: what a box reports as `attestation_root_sha256`.
    fn root_sha256(&self) -> String {
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&self.root_der))
    }

    fn document(&self, nonce: &[u8], user_data: &[u8]) -> Vec<u8> {
        use ciborium::value::Value;
        let ts = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let pcrs = (0..16u8)
            .map(|i| {
                let v = match self.pcrs.get(usize::from(i)) {
                    Some(p) => p.to_vec(),
                    None => vec![0u8; PCR],
                };
                (Value::Integer(i.into()), Value::Bytes(v))
            })
            .collect();
        let t = |s: &str| Value::Text(s.into());
        let payload = cbor(&Value::Map(vec![
            (t("module_id"), t("pb-test-enclave")),
            (t("digest"), t("SHA384")),
            (t("timestamp"), Value::Integer(ts.into())),
            (t("pcrs"), Value::Map(pcrs)),
            (t("certificate"), Value::Bytes(self.leaf_der.clone())),
            (
                t("cabundle"),
                Value::Array(vec![Value::Bytes(self.root_der.clone())]),
            ),
            (t("public_key"), Value::Null),
            (t("user_data"), Value::Bytes(user_data.to_vec())),
            (t("nonce"), Value::Bytes(nonce.to_vec())),
        ]));
        let protected = cbor(&Value::Map(vec![(
            Value::Integer(1.into()),
            Value::Integer((-35).into()),
        )]));
        let sig_structure = cbor(&Value::Array(vec![
            t("Signature1"),
            Value::Bytes(protected.clone()),
            Value::Bytes(vec![]),
            Value::Bytes(payload.clone()),
        ]));
        let sig = self
            .leaf_key
            .sign(&::aws_lc_rs::rand::SystemRandom::new(), &sig_structure)
            .unwrap();
        cbor(&Value::Array(vec![
            Value::Bytes(protected),
            Value::Map(vec![]),
            Value::Bytes(payload),
            Value::Bytes(sig.as_ref().to_vec()),
        ]))
    }

    /// The box's `/.well-known/attestation` answer for `nonce` (base64url, as the request carries it): user_data =
    /// SHA-256(TLS SPKI) || SHA-256(record public key) (FORMATS §10).
    fn response(&self, nonce: &str, spki_der: &[u8], record_pk: &[u8]) -> AttestationResponse {
        use sha2::{Digest, Sha256};
        let raw_nonce = pb_formats::B64u(nonce.to_string()).decode().unwrap();
        let spki_sha = Sha256::digest(spki_der);
        let pk_sha = Sha256::digest(record_pk);
        let user_data = [spki_sha.as_slice(), pk_sha.as_slice()].concat();
        AttestationResponse {
            v: FORMAT_VERSION,
            nonce: pb_formats::B64u(nonce.to_string()),
            document: pb_formats::B64u::encode(&self.document(&raw_nonce, &user_data)),
            tls_spki_sha256: Hash32(hex::encode(spki_sha)),
            record_key_id: Hash32(hex::encode(pk_sha)),
            record_public_key: pb_formats::B64u::encode(record_pk),
            attestation_root_sha256: Hash32(self.root_sha256()),
        }
    }
}

/// A P-256 key and a self-issued certificate over it (the box's mutual-TLS certificate, FORMATS §27.3).
struct BoxKey {
    cert: CertificateDer<'static>,
    key_der: Vec<u8>,
    spki_der: Vec<u8>,
}

fn box_key() -> BoxKey {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let p =
        rcgen::CertificateParams::new(vec![BOX_NAME.to_string(), KEYS_NAME.to_string()]).unwrap();
    let c = p.self_signed(&kp).unwrap();
    BoxKey {
        cert: c.der().clone(),
        key_der: kp.serialize_der(),
        spki_der: rcgen::PublicKeyData::subject_public_key_info(&kp),
    }
}

/// OpenBao stand-in: a CA and PB's client certificate.
struct Bao {
    ca_der: CertificateDer<'static>,
    client: (CertificateDer<'static>, Vec<u8>),
}

fn bao() -> Bao {
    let ca_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let ca = ca_p.self_signed(&ca_kp).unwrap();
    let issuer = rcgen::Issuer::new(ca_p, ca_kp);
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = rcgen::CertificateParams::new(vec!["pb-1.pb.test".to_string()]).unwrap();
    p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let c = p.signed_by(&kp, &issuer).unwrap();
    Bao {
        ca_der: ca.der().clone(),
        client: (c.der().clone(), kp.serialize_der()),
    }
}

fn pkcs8(der: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.to_vec()))
}

/// Presents `cert` but signs with `key` (they may differ: the possession test, FORMATS §33.1).
#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);
impl ResolvesServerCert for Fixed {
    fn resolve(&self, _h: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn certified(
    provider: &CryptoProvider,
    cert: &CertificateDer<'static>,
    key_der: &[u8],
) -> Arc<CertifiedKey> {
    let signer = provider
        .key_provider
        .load_private_key(pkcs8(key_der))
        .unwrap();
    Arc::new(CertifiedKey::new(vec![cert.clone()], signer))
}

fn server_config(
    provider: Arc<CryptoProvider>,
    ck: Arc<CertifiedKey>,
    client_ca: Option<&CertificateDer<'static>>,
) -> Arc<ServerConfig> {
    let b = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap();
    let b = match client_ca {
        Some(ca) => {
            let mut roots = RootCertStore::empty();
            roots.add(ca.clone()).unwrap();
            b.with_client_cert_verifier(
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                    .build()
                    .unwrap(),
            )
        }
        None => b.with_no_client_auth(),
    };
    Arc::new(b.with_cert_resolver(Arc::new(Fixed(ck))))
}

type Handler = Arc<dyn Fn(&str, &str, &[u8]) -> (u16, Vec<u8>) + Send + Sync>;

/// A TLS + HTTP/1.1 server on 127.0.0.1; returns its address and a counter of requests that reached the handler.
async fn spawn(cfg: Arc<ServerConfig>, h: Handler) -> (String, Arc<Mutex<u32>>) {
    spawn_with_delay(cfg, h, None).await
}

/// As [`spawn`], answering only after `delay` (a box that hangs after the request arrived).
async fn spawn_with_delay(
    cfg: Arc<ServerConfig>,
    h: Handler,
    delay: Option<Duration>,
) -> (String, Arc<Mutex<u32>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let hits = Arc::new(Mutex::new(0u32));
    let hits2 = hits.clone();
    tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(cfg);
        loop {
            let Ok((tcp, _)) = l.accept().await else {
                return;
            };
            let (acceptor, h, hits) = (acceptor.clone(), h.clone(), hits2.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = hyper::service::service_fn(move |r: Request<hyper::body::Incoming>| {
                    let (h, hits) = (h.clone(), hits.clone());
                    async move {
                        let m = r.method().to_string();
                        let pq = r
                            .uri()
                            .path_and_query()
                            .map(|p| p.to_string())
                            .unwrap_or_default();
                        let body = r.into_body().collect().await.unwrap().to_bytes();
                        *hits.lock().unwrap() += 1;
                        if let Some(d) = delay {
                            tokio::time::sleep(d).await;
                        }
                        let (s, b) = h(&m, &pq, &body);
                        let mut resp = Response::new(Full::new(Bytes::from(b)));
                        *resp.status_mut() = hyper::StatusCode::from_u16(s).unwrap();
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (addr, hits)
}

fn write_allow(path: &PathBuf, pcr0s: &[[u8; PCR]], root: &Hash32, bump: u64) {
    let mut entries: Vec<Pcr0Allowed> = pcr0s
        .iter()
        .enumerate()
        .map(|(i, p)| Pcr0Allowed {
            pcr0: hex::encode(p),
            activation_seq: i as u64 + 2,
        })
        .collect();
    entries.sort_by(|a, b| a.pcr0.cmp(&b.pcr0));
    let list = Pcr0AllowListV2 {
        v: 2,
        log_id: Hash32::of(b"log"),
        log_seq: 10 + bump,
        log_head_hash: Hash32::of(b"head"),
        attestation_root_sha256: root.clone(),
        entries,
    };
    std::fs::write(path, canonical_bytes(&list).unwrap()).unwrap();
    // Distinct mtimes, so the re-read is not lost to timestamp granularity.
    let f = std::fs::File::options().write(true).open(path).unwrap();
    f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000 + bump))
        .unwrap();
}

fn order_response(outcome: OrderOutcome) -> Vec<u8> {
    let r = OrderResponse {
        v: FORMAT_VERSION,
        request_id: "019afc3e-0000-7000-8000-000000000001".into(),
        outcome,
        record_hash: Hash32::of(b"record"),
    };
    canonical_bytes(&r).unwrap()
}

fn api_error(code: ApiErrorCode) -> Vec<u8> {
    canonical_bytes(&ApiError {
        v: FORMAT_VERSION,
        code,
        detail: "x".into(),
        never_sent: false,
    })
    .unwrap()
}

/// An `ApiError` with which the box says that nothing of the request id was ever signed or sent.
fn never_sent(code: ApiErrorCode) -> Vec<u8> {
    let mut e: ApiError = serde_json::from_slice(&api_error(code)).unwrap();
    e.never_sent = true;
    canonical_bytes(&e).unwrap()
}

/// The world for one test.
struct World {
    client: BoxClient,
    order_hits: Arc<Mutex<u32>>,
    allow_path: PathBuf,
    _dir: TempDir,
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir() -> TempDir {
    let mut n = [0u8; 8];
    ::aws_lc_rs::rand::fill(&mut n).unwrap();
    let p = std::env::temp_dir().join(format!("pbbc-{}", hex::encode(n)));
    std::fs::create_dir_all(&p).unwrap();
    TempDir(p)
}

struct Opts {
    /// The order listener presents this key instead of the attested one.
    order_key: Option<BoxKey>,
    /// The order listener signs with this key while presenting the attested certificate.
    order_signer: Option<Vec<u8>>,
    /// PCR0s on the allow-list (default: the attested one).
    allow_pcrs: Option<Vec<[u8; PCR]>>,
    /// Keys host attests this SPKI instead of the one it serves.
    attest_spki: Option<Vec<u8>>,
    /// Keys host echoes a different nonce.
    wrong_nonce: bool,
    /// PB presents no client certificate.
    no_client_cert: bool,
    /// Classic key exchange only on the order listener.
    classic_order: bool,
    order_handler: Handler,
    /// Changes the attestation response after it is built (tampering).
    tamper: Option<fn(&mut pb_formats::attestation::AttestationResponse)>,
    /// The order listener answers only after this long.
    order_delay: Option<Duration>,
    /// Pins already in the store before the first order.
    pre_pins: Vec<BoxPin>,
    /// Dial a closed port instead of the order listener / the keys host.
    orders_down: bool,
    keys_down: bool,
    /// Serves `/v1/keys/...` on the PB listener (the keys host serves it only to a visiting browser).
    keys_route: Option<Handler>,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            order_key: None,
            order_signer: None,
            allow_pcrs: None,
            attest_spki: None,
            wrong_nonce: false,
            no_client_cert: false,
            classic_order: false,
            tamper: None,
            order_delay: None,
            pre_pins: Vec::new(),
            orders_down: false,
            keys_down: false,
            keys_route: None,
            order_handler: Arc::new(|_, _, _| {
                (
                    200,
                    order_response(OrderOutcome::Sent {
                        exchange_order_id: "ex-1".into(),
                    }),
                )
            }),
        }
    }
}

async fn world(o: Opts) -> World {
    let provider = pq_only_provider();
    let (root_pem, root_key) = test_root();
    let pcrs = release_pcrs(7);
    let signer = Arc::new(TestSigner::new(&root_pem, &root_key, pcrs));
    let bk = box_key();
    let record_pk = test_record_key().public_key().as_ref().to_vec();
    let bao = bao();

    // Keys host: serves the attested certificate and /.well-known/attestation.
    let attest_spki = o.attest_spki.clone().unwrap_or(bk.spki_der.clone());
    let wrong_nonce = o.wrong_nonce;
    let tamper = o.tamper;
    let s2 = signer.clone();
    let keys_handler: Handler = Arc::new(move |_m, pq, _b| {
        assert!(
            !pq.starts_with("/v1/"),
            "the sidecar reads only the attestation from the keys host: {pq}"
        );
        let nonce = pq.split("nonce=").nth(1).unwrap_or("").to_string();
        let nonce = if wrong_nonce {
            pb_formats::B64u::encode(&[1u8; 32]).0
        } else {
            nonce
        };
        let mut r = s2.response(&nonce, &attest_spki, &record_pk);
        if let Some(t) = tamper {
            t(&mut r);
        }
        (200, canonical_bytes(&r).unwrap())
    });
    let (keys_addr, _) = spawn(
        server_config(
            provider.clone(),
            certified(&provider, &bk.cert, &bk.key_der),
            None,
        ),
        keys_handler,
    )
    .await;

    // Order listener: mutual TLS with the OpenBao CA.
    let order_provider = if o.classic_order {
        let base = aws_lc_rs::default_provider();
        Arc::new(CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519],
            ..base
        })
    } else {
        provider.clone()
    };
    let (ocert, okey) = match (&o.order_key, &o.order_signer) {
        (Some(k), _) => (k.cert.clone(), k.key_der.clone()),
        (None, Some(signer)) => (bk.cert.clone(), signer.clone()),
        (None, None) => (bk.cert.clone(), bk.key_der.clone()),
    };
    let (keys_route, order_handler) = (o.keys_route, o.order_handler);
    let pb_handler: Handler = Arc::new(move |m, pq, b| {
        if pq.starts_with("/v1/keys/") {
            return match &keys_route {
                Some(h) => h(m, pq, b),
                None => (404, api_error(ApiErrorCode::NotFound)),
            };
        }
        order_handler(m, pq, b)
    });
    let (orders_addr, order_hits) = spawn_with_delay(
        server_config(
            order_provider.clone(),
            certified(&order_provider, &ocert, &okey),
            Some(&bao.ca_der),
        ),
        pb_handler,
        o.order_delay,
    )
    .await;

    let dir = temp_dir();
    let allow_path = dir.0.join("pcr0-allow.json");
    // Generic root pinning: the sidecar trusts the root it is configured with, here the test root.
    let root = AttestationRoot::from_pem(&root_pem).unwrap();
    write_allow(
        &allow_path,
        &o.allow_pcrs.unwrap_or(vec![pcrs[0]]),
        &root.sha256,
        0,
    );

    let slot = CertSlot::new();
    if !o.no_client_cert {
        slot.install_unattested(TlsIdentity {
            cert_chain: vec![bao.client.0.clone()],
            key: pkcs8(&bao.client.1),
        })
        .unwrap();
    }
    let pins = Arc::new(PinStore::new());
    for p in o.pre_pins {
        pins.insert(p).unwrap();
    }
    let closed = closed_port().await;
    let orders_addr = if o.orders_down {
        closed.clone()
    } else {
        orders_addr
    };
    let keys_addr = if o.keys_down { closed } else { keys_addr };
    let client = BoxClient {
        pins,
        allow: Arc::new(AllowFile::open(&allow_path, &root.sha256).unwrap()),
        root,
        client_cert: slot,
        orders: Endpoint {
            addr: orders_addr,
            name: BOX_NAME.into(),
        },
        keys: Endpoint {
            addr: keys_addr,
            name: KEYS_NAME.into(),
        },
        timeouts: Timeouts {
            connect: Duration::from_secs(2),
            tls: Duration::from_secs(2),
            exchange: Duration::from_secs(3),
        },
        // Started long before the vector's request id was made.
        attempts: Attempts::new(0),
    };
    World {
        client,
        order_hits,
        allow_path,
        _dir: dir,
    }
}

fn hits(w: &World) -> u32 {
    *w.order_hits.lock().unwrap()
}

/// No answer from the box: whether the order is live is not known, though nothing may have left this time.
fn unknown(a: &GatewayAnswer) -> bool {
    matches!(
        a,
        GatewayAnswer::Retry {
            sent: true,
            code: None,
            ..
        }
    )
}

// SPEC "Connections" (PB → box mutual TLS 1.3, X25519MLKEM768) + FORMATS §9, §10, §27.3: pinned from a verified
// attestation, the order goes through and the box's decision comes back.
#[tokio::test]
async fn sent_order_round_trip() {
    let w = world(Opts::default()).await;
    let a = handle_order(&w.client, vector_bytes()).await;
    match a {
        GatewayAnswer::Decided { response, .. } => {
            assert_eq!(
                response.outcome,
                OrderOutcome::Sent {
                    exchange_order_id: "ex-1".into()
                }
            )
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(hits(&w), 1);
}

// FORMATS §9: a refusal is a decided outcome (HTTP 200) and is passed through unchanged.
#[tokio::test]
async fn refusal_passes_through() {
    let w = world(Opts {
        order_handler: Arc::new(|_, _, _| {
            (
                200,
                order_response(OrderOutcome::Refused {
                    refusal: RefusalReason::RuleBookStale,
                }),
            )
        }),
        ..Opts::default()
    })
    .await;
    match handle_order(&w.client, vector_bytes()).await {
        GatewayAnswer::Decided { response, .. } => {
            assert_eq!(
                response.outcome,
                OrderOutcome::Refused {
                    refusal: RefusalReason::RuleBookStale
                }
            )
        }
        other => panic!("{other:?}"),
    }
}

// FORMATS §23.4: 503 OutcomeUnknown → retry the same bytes; the order may be live.
#[tokio::test]
async fn outcome_unknown_is_retry_and_maybe_live() {
    let w = world(Opts {
        order_handler: Arc::new(|_, _, _| (503, api_error(ApiErrorCode::OutcomeUnknown))),
        ..Opts::default()
    })
    .await;
    let a = handle_order(&w.client, vector_bytes()).await;
    assert!(
        matches!(
            a,
            GatewayAnswer::Retry {
                sent: true,
                code: Some(ApiErrorCode::OutcomeUnknown),
                ..
            }
        ),
        "{a:?}"
    );
}

// A first attempt the box ended before anything was signed, and says so → retry, certainly not live.
#[tokio::test]
async fn a_first_attempt_that_ended_unsigned_is_not_live() {
    let w = world(Opts {
        order_handler: Arc::new(|_, _, _| (503, never_sent(ApiErrorCode::Starting))),
        ..Opts::default()
    })
    .await;
    let a = handle_order(&w.client, vector_bytes()).await;
    assert!(
        matches!(
            a,
            GatewayAnswer::Retry {
                sent: false,
                code: Some(ApiErrorCode::Starting),
                ..
            }
        ),
        "{a:?}"
    );
}

// FORMATS §40.1: 409 RequestIdConflict → conflict (final; PB alarms).
#[tokio::test]
async fn request_id_conflict() {
    let w = world(Opts {
        order_handler: Arc::new(|_, _, _| (409, api_error(ApiErrorCode::RequestIdConflict))),
        ..Opts::default()
    })
    .await;
    assert!(matches!(
        handle_order(&w.client, vector_bytes()).await,
        GatewayAnswer::Conflict { .. }
    ));
}

// FORMATS §9: 400 → malformed (final, not sent).
#[tokio::test]
async fn box_malformed() {
    let w = world(Opts {
        order_handler: Arc::new(|_, _, _| (400, api_error(ApiErrorCode::Malformed))),
        ..Opts::default()
    })
    .await;
    assert!(matches!(
        handle_order(&w.client, vector_bytes()).await,
        GatewayAnswer::Malformed { .. }
    ));
}

// FORMATS §23.4: an answer outside the contract may hide a live order → retry the same bytes, sent = true.
#[tokio::test]
async fn unexpected_answer_is_maybe_live() {
    for (s, b) in [
        (500u16, b"{}".to_vec()),
        (200, b"{\"v\":1}".to_vec()),
        (409, api_error(ApiErrorCode::Malformed)),
    ] {
        let w = world(Opts {
            order_handler: Arc::new(move |_, _, _| (s, b.clone())),
            ..Opts::default()
        })
        .await;
        let a = handle_order(&w.client, vector_bytes()).await;
        assert!(
            matches!(
                a,
                GatewayAnswer::Retry {
                    sent: true,
                    code: None,
                    ..
                }
            ),
            "{s}: {a:?}"
        );
    }
}

// FORMATS §9: a 200 whose request_id is not ours is not an answer to this order.
#[tokio::test]
async fn answer_for_another_request_is_refused() {
    let w = world(Opts {
        order_handler: Arc::new(|_, _, _| {
            let mut r: OrderResponse =
                serde_json::from_slice(&order_response(OrderOutcome::Sent {
                    exchange_order_id: "e".into(),
                }))
                .unwrap();
            r.request_id = "019afc3e-0000-7000-8000-000000000002".into();
            (200, canonical_bytes(&r).unwrap())
        }),
        ..Opts::default()
    })
    .await;
    assert!(matches!(
        handle_order(&w.client, vector_bytes()).await,
        GatewayAnswer::Retry { sent: true, .. }
    ));
}

// FORMATS §33.1: the attested certificate presented with a different private key is refused (possession, not
// comparison). Nothing reaches the order handler.
#[tokio::test]
async fn attested_cert_with_other_private_key_is_refused() {
    let other = box_key();
    let w = world(Opts {
        order_signer: Some(other.key_der),
        ..Opts::default()
    })
    .await;
    assert!(unknown(&handle_order(&w.client, vector_bytes()).await));
    assert_eq!(hits(&w), 0);
}

// FORMATS §27.3: an order listener with a key no attestation vouches for is refused, even after re-attesting.
#[tokio::test]
async fn unpinned_box_key_is_refused() {
    let w = world(Opts {
        order_key: Some(box_key()),
        ..Opts::default()
    })
    .await;
    assert!(unknown(&handle_order(&w.client, vector_bytes()).await));
    assert_eq!(hits(&w), 0);
}

// FORMATS §10, §31: a PCR0 the release log has not activated is never pinned.
#[tokio::test]
async fn pcr0_not_activated_is_refused() {
    let w = world(Opts {
        allow_pcrs: Some(vec![[0x55; PCR]]),
        ..Opts::default()
    })
    .await;
    assert!(unknown(&handle_order(&w.client, vector_bytes()).await));
    assert_eq!(hits(&w), 0);
}

// FORMATS §33.2: an off switch (PCR0 leaves the allow-list) cuts the box off on the next connection.
#[tokio::test]
async fn off_switch_takes_effect_on_next_order() {
    let w = world(Opts::default()).await;
    assert!(matches!(
        handle_order(&w.client, vector_bytes()).await,
        GatewayAnswer::Decided { .. }
    ));
    write_allow(&w.allow_path, &[[0x55; PCR]], &w.client.root.sha256, 1);
    assert!(unknown(&handle_order(&w.client, vector_bytes()).await));
    assert_eq!(hits(&w), 1);
}

// FORMATS §10: user_data[0..32] must be the SPKI of the certificate on the same connection.
#[tokio::test]
async fn attestation_for_another_tls_key_is_refused() {
    let w = world(Opts {
        attest_spki: Some(box_key().spki_der),
        ..Opts::default()
    })
    .await;
    assert!(unknown(&handle_order(&w.client, vector_bytes()).await));
    assert_eq!(hits(&w), 0);
}

// FORMATS §10: the nonce must be ours (response and signed document).
#[tokio::test]
async fn wrong_nonce_is_refused() {
    let w = world(Opts {
        wrong_nonce: true,
        ..Opts::default()
    })
    .await;
    assert!(unknown(&handle_order(&w.client, vector_bytes()).await));
    assert_eq!(hits(&w), 0);
}

// SPEC "Connections" (mutual TLS): without PB's OpenBao client certificate the box's listener refuses.
#[tokio::test]
async fn no_client_certificate_is_refused() {
    let w = world(Opts {
        no_client_cert: true,
        ..Opts::default()
    })
    .await;
    let a = handle_order(&w.client, vector_bytes()).await;
    assert!(matches!(a, GatewayAnswer::Retry { .. }), "{a:?}");
    assert_eq!(hits(&w), 0);
}

// SPEC "Connections": links where both ends are ours refuse classic key exchange.
#[tokio::test]
async fn classic_key_exchange_is_refused() {
    let w = world(Opts {
        classic_order: true,
        ..Opts::default()
    })
    .await;
    assert!(unknown(&handle_order(&w.client, vector_bytes()).await));
    assert_eq!(hits(&w), 0);
}

// FORMATS §40.1: PB's bytes are checked before anything is sent; a non-canonical body never leaves.
#[tokio::test]
async fn non_canonical_body_is_rejected_locally() {
    let w = world(Opts::default()).await;
    let pretty = serde_json::to_vec_pretty(
        &serde_json::from_slice::<serde_json::Value>(&vector_bytes()).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        handle_order(&w.client, Bytes::from(pretty)).await,
        GatewayAnswer::Rejected { .. }
    ));
    assert_eq!(hits(&w), 0);
}

// FORMATS §40.1: the box receives exactly PB's bytes, on every retry.
#[tokio::test]
async fn forwards_exact_bytes() {
    let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let s2 = seen.clone();
    let w = world(Opts {
        order_handler: Arc::new(move |m, p, b| {
            assert_eq!((m, p), ("POST", "/v1/orders"));
            s2.lock().unwrap().push(b.to_vec());
            (503, api_error(ApiErrorCode::OutcomeUnknown))
        }),
        ..Opts::default()
    })
    .await;
    handle_order(&w.client, vector_bytes()).await;
    handle_order(&w.client, vector_bytes()).await;
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|b| b.as_slice() == vector_bytes().as_ref()));
}

type SeenBodies = Arc<Mutex<Vec<(String, String, Vec<u8>)>>>;

// A cancel and an amend go out as PB's exact bytes on their own path, and a lost answer is retried the same way.
#[tokio::test]
async fn cancel_and_amend_keep_path_and_bytes_on_every_retry() {
    for (route, body) in change_bodies() {
        let seen = SeenBodies::default();
        let s2 = seen.clone();
        let w = world(Opts {
            order_handler: Arc::new(move |m, p, b| {
                let mut s = s2.lock().unwrap();
                s.push((m.into(), p.into(), b.to_vec()));
                match s.len() {
                    1 => (503, api_error(ApiErrorCode::OutcomeUnknown)),
                    _ => (
                        200,
                        order_response(OrderOutcome::Sent {
                            exchange_order_id: "ex-1".into(),
                        }),
                    ),
                }
            }),
            ..Opts::default()
        })
        .await;
        let first = gateway::handle_order(&w.client, route, body.clone()).await;
        assert!(
            matches!(
                first,
                GatewayAnswer::Retry {
                    sent: true,
                    code: Some(ApiErrorCode::OutcomeUnknown),
                    ..
                }
            ),
            "{first:?}"
        );
        match gateway::handle_order(&w.client, route, body.clone()).await {
            GatewayAnswer::Decided { response, .. } => assert_eq!(
                response.outcome,
                OrderOutcome::Sent {
                    exchange_order_id: "ex-1".into()
                }
            ),
            other => panic!("{other:?}"),
        }
        let want = (
            "POST".to_string(),
            match route {
                OrderRoute::Cancel => "/v1/orders/cancel",
                _ => "/v1/orders/amend",
            }
            .to_string(),
            body.to_vec(),
        );
        assert_eq!(*seen.lock().unwrap(), [want.clone(), want]);
    }
}

// The box's answers to a cancel and an amend are read as those to an order.
#[tokio::test]
async fn cancel_and_amend_answers_are_mapped_like_an_orders() {
    for (route, body) in change_bodies() {
        for (status, answer, want) in [
            (
                400u16,
                api_error(ApiErrorCode::Malformed),
                GatewayAnswer::Malformed {
                    v: FORMAT_VERSION,
                    detail: "x".into(),
                },
            ),
            (
                409,
                api_error(ApiErrorCode::RequestIdConflict),
                GatewayAnswer::Conflict {
                    v: FORMAT_VERSION,
                    detail: "x".into(),
                },
            ),
            (
                503,
                never_sent(ApiErrorCode::Starting),
                GatewayAnswer::Retry {
                    v: FORMAT_VERSION,
                    code: Some(ApiErrorCode::Starting),
                    sent: false,
                    detail: "x".into(),
                },
            ),
            (
                500,
                b"{}".to_vec(),
                GatewayAnswer::Retry {
                    v: FORMAT_VERSION,
                    code: None,
                    sent: true,
                    detail: "unexpected HTTP status 500".into(),
                },
            ),
        ] {
            let w = world(Opts {
                order_handler: Arc::new(move |_, _, _| (status, answer.clone())),
                ..Opts::default()
            })
            .await;
            assert_eq!(
                gateway::handle_order(&w.client, route, body.clone()).await,
                want,
                "{route:?} {status}"
            );
        }
    }
}

// Refused in the sidecar, so nothing reaches the box: a body on another route, `change` in a new order, an optional
// field sent as null.
#[tokio::test]
async fn bodies_for_another_route_change_and_nulls_never_leave() {
    let w = world(Opts::default()).await;
    let [(_, cancel), (_, amend)] = change_bodies();
    let order_with = |field: &str, value: serde_json::Value| {
        let mut v: serde_json::Value = serde_json::from_slice(&vector_bytes()).unwrap();
        v[field] = value;
        Bytes::from(canonical_bytes(&v).unwrap())
    };
    let change =
        serde_json::json!({"action": "cancel", "exchange_order_id": "ex-1", "kind": "order"});
    for (route, body) in [
        (OrderRoute::New, cancel.clone()),
        (OrderRoute::New, amend.clone()),
        (OrderRoute::Cancel, vector_bytes()),
        (OrderRoute::Cancel, amend),
        (OrderRoute::Amend, vector_bytes()),
        (OrderRoute::Amend, cancel),
        (OrderRoute::New, order_with("change", change)),
        (
            OrderRoute::New,
            order_with("stop_loss", serde_json::Value::Null),
        ),
    ] {
        let a = gateway::handle_order(&w.client, route, body).await;
        assert!(
            matches!(a, GatewayAnswer::Rejected { .. }),
            "{route:?}: {a:?}"
        );
    }
    assert_eq!(hits(&w), 0);
}

// A cancel and an amend need the same pinned box and client certificate as an order.
#[tokio::test]
async fn cancel_and_amend_need_the_pin_and_the_client_certificate() {
    for (route, body) in change_bodies() {
        let w = world(Opts {
            no_client_cert: true,
            ..Opts::default()
        })
        .await;
        let a = gateway::handle_order(&w.client, route, body.clone()).await;
        assert!(matches!(a, GatewayAnswer::Retry { .. }), "{a:?}");
        assert_eq!(hits(&w), 0);
        let w = world(Opts {
            order_key: Some(box_key()),
            ..Opts::default()
        })
        .await;
        let a = gateway::handle_order(&w.client, route, body).await;
        assert!(unknown(&a), "{a:?}");
        assert_eq!(hits(&w), 0);
    }
}

/// A box giving these answers in turn, then the last one again.
fn in_turn(answers: Vec<(u16, Vec<u8>)>) -> Handler {
    let n = Mutex::new(0);
    Arc::new(move |_, _, _| {
        let mut n = n.lock().unwrap();
        let a = answers[(*n).min(answers.len() - 1)].clone();
        *n += 1;
        a
    })
}

/// (code, sent) of a `retry`.
fn retry_of(a: GatewayAnswer) -> (Option<ApiErrorCode>, bool) {
    match a {
        GatewayAnswer::Retry { code, sent, .. } => (code, sent),
        other => panic!("{other:?}"),
    }
}

// The order was handed over and its answer lost. Whatever the box answers to the retries, even that it never saw the
// id, the first copy may still be on its way: never "not sent".
#[tokio::test]
async fn after_a_lost_answer_no_retry_is_ever_not_sent() {
    use ApiErrorCode::{LedgerUnavailable, Malformed, Starting};
    for body in [api_error, never_sent] {
        let w = world(Opts {
            order_handler: in_turn(vec![
                (200, b"{".to_vec()),
                (503, body(LedgerUnavailable)),
                (503, body(Starting)),
                (400, body(Malformed)),
            ]),
            ..Opts::default()
        })
        .await;
        for code in [
            None,
            Some(LedgerUnavailable),
            Some(Starting),
            Some(Malformed),
        ] {
            let a = handle_order(&w.client, vector_bytes()).await;
            assert_eq!(retry_of(a), (code, true));
        }
    }
}

// Without the box's word a first attempt is in doubt too, and OutcomeUnknown is in doubt whatever else it says.
#[tokio::test]
async fn only_the_boxs_word_makes_a_first_attempt_not_sent() {
    use ApiErrorCode::{Busy, LedgerUnavailable, OutcomeUnknown, Starting};
    for (code, body, sent) in [
        (Starting, api_error(Starting), true),
        (Busy, api_error(Busy), true),
        (LedgerUnavailable, api_error(LedgerUnavailable), true),
        (LedgerUnavailable, never_sent(LedgerUnavailable), false),
        (OutcomeUnknown, never_sent(OutcomeUnknown), true),
    ] {
        let w = world(Opts {
            order_handler: in_turn(vec![(503, body)]),
            ..Opts::default()
        })
        .await;
        let a = handle_order(&w.client, vector_bytes()).await;
        assert_eq!(retry_of(a), (Some(code), sent));
    }
}

// A restarted sidecar knows nothing about ids made before it started: no answer says "not sent", not even one that is
// refused without reaching the box.
#[tokio::test]
async fn after_a_sidecar_restart_nothing_is_not_sent() {
    use ApiErrorCode::{Malformed, Starting};
    let mut w = world(Opts {
        order_handler: in_turn(vec![
            (503, never_sent(Starting)),
            (400, api_error(Malformed)),
        ]),
        ..Opts::default()
    })
    .await;
    w.client.attempts = Attempts::new(pb_box_client::client::now_ms());
    for code in [Starting, Malformed] {
        let a = handle_order(&w.client, vector_bytes()).await;
        assert_eq!(retry_of(a), (Some(code), true));
    }
    let mut body: serde_json::Value = serde_json::from_slice(&vector_bytes()).unwrap();
    body["extra"] = 1.into();
    let body = Bytes::from(canonical_bytes(&body).unwrap());
    let a = handle_order(&w.client, body).await;
    assert_eq!(retry_of(a), (None, true));
    assert_eq!(hits(&w), 2);
}

/// An address nothing listens on.
async fn closed_port() -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap().to_string();
    drop(l);
    a
}

const ATTESTED_PCR0: u8 = 7;

fn pin_for(spki: &[u8], pcr: u8) -> BoxPin {
    BoxPin {
        spki_sha256: Hash32::of(spki),
        pcr0: hex::encode([pcr; PCR]),
        record_key_id: Hash32::of(b"rk"),
        record_public_key: pb_formats::B64u::encode(b"pk"),
        attestation_sha256: Hash32::of(b"doc"),
    }
}

// FORMATS §10, §25: a document whose COSE signature was tampered with is never pinned.
#[tokio::test]
async fn tampered_attestation_signature_is_refused() {
    let w = world(Opts {
        tamper: Some(|r| {
            let mut d = r.document.decode().unwrap();
            let n = d.len();
            d[n - 1] ^= 1;
            r.document = pb_formats::B64u::encode(&d);
        }),
        ..Opts::default()
    })
    .await;
    assert!(unknown(&handle_order(&w.client, vector_bytes()).await));
    assert_eq!(hits(&w), 0);
}

// FORMATS §10: record_key_id must be SHA-256(record_public_key) = user_data[32..64].
#[tokio::test]
async fn record_key_mismatch_is_refused() {
    let w = world(Opts {
        tamper: Some(|r| r.record_public_key = pb_formats::B64u::encode(&[8u8; 1952])),
        ..Opts::default()
    })
    .await;
    assert!(unknown(&handle_order(&w.client, vector_bytes()).await));
    assert_eq!(hits(&w), 0);
}

// FORMATS §10, §13.8: the root the box reports (`attestation_root_sha256`) must be the root the sidecar pins.
#[tokio::test]
async fn attestation_root_mismatch_is_refused() {
    let w = world(Opts {
        tamper: Some(|r| r.attestation_root_sha256 = Hash32("00".repeat(32))),
        ..Opts::default()
    })
    .await;
    assert!(unknown(&handle_order(&w.client, vector_bytes()).await));
    assert_eq!(hits(&w), 0);
}

// FORMATS §10: a document from another root is refused; a sidecar pinning the AWS Nitro root (the default)
// never accepts a document chained to a test or capdev root.
#[tokio::test]
async fn document_from_another_root_is_refused() {
    let mut w = world(Opts::default()).await;
    w.client.root = AttestationRoot::aws();
    assert!(unknown(&handle_order(&w.client, vector_bytes()).await));
    assert_eq!(hits(&w), 0);
    let (other, _) = test_root();
    w.client.root = AttestationRoot::from_pem(&other).unwrap();
    assert!(unknown(&handle_order(&w.client, vector_bytes()).await));
    assert_eq!(hits(&w), 0);
}

// FORMATS §71.197: a staging/prod sidecar build takes the compiled AWS Nitro root only (root::select), so a box
// document chained to any other root (here the test root, as a capdev or stand-in box would serve) is refused at pin.
#[cfg(not(feature = "dev-log"))]
#[tokio::test]
async fn formats_71_197_release_build_refuses_document_from_non_nitro_root() {
    let mut w = world(Opts::default()).await;
    w.client.root = pb_box_client::root::select(false, || unreachable!()).unwrap();
    assert_eq!(w.client.root, AttestationRoot::aws());
    assert!(unknown(&handle_order(&w.client, vector_bytes()).await));
    assert_eq!(hits(&w), 0);
}

// SPEC "Testing" (unreachable dependency → refuse): no order listener → not sent.
#[tokio::test]
async fn unreachable_order_listener_is_unknown() {
    let w = world(Opts {
        orders_down: true,
        ..Opts::default()
    })
    .await;
    assert!(unknown(&handle_order(&w.client, vector_bytes()).await));
}

// SPEC "Testing" (unreachable dependency → refuse): no keys host → cannot pin → not sent.
#[tokio::test]
async fn unreachable_keys_host_is_unknown() {
    let w = world(Opts {
        keys_down: true,
        ..Opts::default()
    })
    .await;
    assert!(unknown(&handle_order(&w.client, vector_bytes()).await));
    assert_eq!(hits(&w), 0);
}

// FORMATS §23.4: the box got the order and never answered → may be live (sent = true), retry the same bytes.
#[tokio::test]
async fn box_that_hangs_after_receiving_is_maybe_live() {
    let w = world(Opts {
        order_delay: Some(Duration::from_secs(30)),
        ..Opts::default()
    })
    .await;
    let a = handle_order(&w.client, vector_bytes()).await;
    assert!(
        matches!(
            a,
            GatewayAnswer::Retry {
                sent: true,
                code: None,
                ..
            }
        ),
        "{a:?}"
    );
    assert_eq!(hits(&w), 1);
}

// FORMATS §33.2: a new box version (new key, new activated PCR0) is pinned after one re-attestation, and the
// order is sent exactly once.
#[tokio::test]
async fn new_box_version_is_repinned_once() {
    let w = world(Opts {
        allow_pcrs: Some(vec![[ATTESTED_PCR0; PCR], [0x42; PCR]]),
        pre_pins: vec![pin_for(b"old box version", 0x42)],
        ..Opts::default()
    })
    .await;
    let a = handle_order(&w.client, vector_bytes()).await;
    assert!(matches!(a, GatewayAnswer::Decided { .. }), "{a:?}");
    assert_eq!(hits(&w), 1);
}

// FORMATS §33.2: a second TLS key for an already-pinned PCR0 is refused; the order never leaves.
#[tokio::test]
async fn second_key_for_pinned_pcr0_is_refused_end_to_end() {
    let w = world(Opts {
        pre_pins: vec![pin_for(b"the first key", ATTESTED_PCR0)],
        ..Opts::default()
    })
    .await;
    assert!(unknown(&handle_order(&w.client, vector_bytes()).await));
    assert_eq!(hits(&w), 0);
}

// FORMATS §31.3: a bad allow-list file is refused and the previous list stays in force.
#[tokio::test]
async fn corrupt_allow_list_keeps_previous() {
    let w = world(Opts::default()).await;
    std::fs::write(&w.allow_path, b"{not json").unwrap();
    let f = std::fs::File::options()
        .write(true)
        .open(&w.allow_path)
        .unwrap();
    f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000))
        .unwrap();
    assert!(w.client.allow.refresh().is_err());
    assert!(matches!(
        handle_order(&w.client, vector_bytes()).await,
        GatewayAnswer::Decided { .. }
    ));
}

// FORMATS §31: the sidecar does not start without a readable list.
#[test]
fn missing_allow_list_refuses_to_open() {
    assert!(AllowFile::open(
        std::path::Path::new("/nonexistent/pcr0-allow.json"),
        &Hash32::of(b"root")
    )
    .is_err());
}

// A re-read list bound to another attestation root is refused; the previous list stays in force.
#[tokio::test]
async fn allow_list_for_another_root_keeps_previous() {
    let w = world(Opts::default()).await;
    write_allow(&w.allow_path, &[[0x55; PCR]], &Hash32::of(b"other root"), 1);
    assert!(matches!(
        w.client.allow.refresh(),
        Err(pb_box_client::allow::AllowError::WrongAttestationRoot { .. })
    ));
    assert_eq!(w.client.allow.log_seq(), Some(10));
    assert!(matches!(
        handle_order(&w.client, vector_bytes()).await,
        GatewayAnswer::Decided { .. }
    ));
}

// The PB ↔ sidecar envelope. These exact strings are also asserted in PB's
// backend/src/services/boxOrder.client.spec.ts ("gateway envelope"); change both together.
#[test]
fn gateway_envelope_is_stable() {
    let decided = GatewayAnswer::Decided {
        v: 1,
        response: serde_json::from_slice(&order_response(OrderOutcome::Sent {
            exchange_order_id: "ex-1".into(),
        }))
        .unwrap(),
    };
    let cases = [
        (
            decided,
            r#"{"result":"decided","v":1,"response":{"v":1,"request_id":"019afc3e-0000-7000-8000-000000000001","outcome":{"outcome":"sent","exchange_order_id":"ex-1"},"record_hash":"70ce871f8a3d3fb449bc3c3ace6547cef02dfc74ffe48d912532a724bfdbe5b9"}}"#,
        ),
        (
            GatewayAnswer::Retry {
                v: 1,
                code: Some(ApiErrorCode::OutcomeUnknown),
                sent: true,
                detail: "d".into(),
            },
            r#"{"result":"retry","v":1,"code":"outcome_unknown","sent":true,"detail":"d"}"#,
        ),
        (
            GatewayAnswer::Retry {
                v: 1,
                code: None,
                sent: false,
                detail: "d".into(),
            },
            r#"{"result":"retry","v":1,"code":null,"sent":false,"detail":"d"}"#,
        ),
        (
            GatewayAnswer::Malformed {
                v: 1,
                detail: "d".into(),
            },
            r#"{"result":"malformed","v":1,"detail":"d"}"#,
        ),
        (
            GatewayAnswer::Conflict {
                v: 1,
                detail: "d".into(),
            },
            r#"{"result":"conflict","v":1,"detail":"d"}"#,
        ),
        (
            GatewayAnswer::Rejected {
                v: 1,
                detail: "d".into(),
            },
            r#"{"result":"rejected","v":1,"detail":"d"}"#,
        ),
    ];
    for (a, want) in cases {
        assert_eq!(serde_json::to_string(&a).unwrap(), want);
    }
}

// ---- PB-issued challenges (contracts-v0.40, FORMATS §71.43–71.48) ----

use pb_box_client::challenge::{self as ch, ChallengeAnswer, ChallengeRoute};
use pb_formats::api::{
    RegistrationChallenge, RegistrationChallengeRequest, RegistrationChallengeStatus,
    RegistrationChallengeStatusQuery,
};

fn reg_req() -> Bytes {
    Bytes::from(
        canonical_bytes(&RegistrationChallengeRequest {
            v: 1,
            keys_host: "keys.example.org".into(),
            pb_user: "pb-user-1".into(),
        })
        .unwrap(),
    )
}

fn status_req() -> Bytes {
    Bytes::from(
        canonical_bytes(&RegistrationChallengeStatusQuery {
            v: 1,
            challenge: pb_formats::B64u::encode(&[1u8; 32]),
            completion: pb_formats::B64u::encode(&[2u8; 32]),
        })
        .unwrap(),
    )
}

fn challenge_answer(len: usize) -> Vec<u8> {
    canonical_bytes(&RegistrationChallenge {
        v: 1,
        challenge: pb_formats::B64u::encode(&vec![5u8; len]),
        expires_at: 1_800_000_000_000,
    })
    .unwrap()
}

/// A box that serves the challenge routes on its PB listener and records what it received.
type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

fn challenge_box(seen: Seen) -> Handler {
    Arc::new(move |_m, p, b| {
        seen.lock().unwrap().push((p.to_string(), b.to_vec()));
        match p {
            "/v1/registration/challenge" | "/v1/link/challenge" | "/v1/recovery/challenge" => {
                (200, challenge_answer(32))
            }
            "/v1/registration/challenge/status" => (
                200,
                canonical_bytes(&RegistrationChallengeStatus {
                    v: 1,
                    consumed_by: Some(Hash32::of(b"identity")),
                    credential_id: Some(pb_formats::B64u::encode(b"cred")),
                    cose_public_key: Some(pb_formats::B64u::encode(b"cose")),
                })
                .unwrap(),
            ),
            _ => (404, api_error(ApiErrorCode::NotFound)),
        }
    })
}

// FORMATS §71.43, §71.45, §71.47: each challenge route reaches the same path on the PB listener with PB's exact
// bytes, and the box's typed answer comes back.
#[tokio::test]
async fn challenge_routes_round_trip() {
    let seen: Seen = Arc::default();
    let w = world(Opts {
        order_handler: challenge_box(seen.clone()),
        ..Opts::default()
    })
    .await;
    let lim = ch::new_limiter();
    for (route, body) in [
        (ChallengeRoute::Registration, reg_req()),
        (ChallengeRoute::Link, reg_req()),
        (ChallengeRoute::Status, status_req()),
    ] {
        let a = ch::handle(&w.client, &lim, route, body.clone()).await;
        assert!(matches!(a, ChallengeAnswer::Ok { .. }), "{route:?}: {a:?}");
        let (p, b) = seen.lock().unwrap().last().cloned().unwrap();
        assert_eq!(
            (p.as_str(), b.as_slice()),
            (route.box_path(), body.as_ref())
        );
    }
    let ChallengeAnswer::Ok { response, .. } =
        ch::handle(&w.client, &lim, ChallengeRoute::Status, status_req()).await
    else {
        panic!()
    };
    assert_eq!(
        response["consumed_by"],
        serde_json::json!(Hash32::of(b"identity").0)
    );
}

// FORMATS §1, §71.48: non-canonical bodies, a missing completion or a short one never leave the sidecar.
#[tokio::test]
async fn bad_challenge_bodies_are_rejected_locally() {
    let w = world(Opts::default()).await;
    let lim = ch::new_limiter();
    let pretty = Bytes::from(
        serde_json::to_vec_pretty(
            &serde_json::from_slice::<serde_json::Value>(&reg_req()).unwrap(),
        )
        .unwrap(),
    );
    let no_completion = Bytes::from(format!(
        r#"{{"challenge":"{}","v":1}}"#,
        pb_formats::B64u::encode(&[1u8; 32]).0
    ));
    let short = Bytes::from(
        canonical_bytes(&RegistrationChallengeStatusQuery {
            v: 1,
            challenge: pb_formats::B64u::encode(&[1u8; 32]),
            completion: pb_formats::B64u::encode(&[2u8; 8]),
        })
        .unwrap(),
    );
    for (r, b) in [
        (ChallengeRoute::Registration, pretty),
        (ChallengeRoute::Status, no_completion),
        (ChallengeRoute::Status, short),
        (
            ChallengeRoute::Link,
            Bytes::from_static(br#"{"keys_host":"","v":1}"#),
        ),
    ] {
        assert!(matches!(
            ch::handle(&w.client, &lim, r, b).await,
            ChallengeAnswer::Rejected { .. }
        ));
    }
    assert_eq!(hits(&w), 0);
}

// FORMATS §12: a box ApiError is passed through; an answer outside the contract is unavailable, not trusted.
#[tokio::test]
async fn challenge_box_errors_and_bad_answers() {
    for (s, b, want_err) in [
        (503u16, api_error(ApiErrorCode::Starting), true),
        (200, challenge_answer(16), false),
        (200, b"{\"v\":1}".to_vec(), false),
        (500, b"{}".to_vec(), false),
    ] {
        let w = world(Opts {
            order_handler: Arc::new(move |_, _, _| (s, b.clone())),
            ..Opts::default()
        })
        .await;
        let a = ch::handle(
            &w.client,
            &ch::new_limiter(),
            ChallengeRoute::Registration,
            reg_req(),
        )
        .await;
        if want_err {
            assert!(
                matches!(a, ChallengeAnswer::BoxError { status: 503, .. }),
                "{a:?}"
            );
        } else {
            assert!(
                matches!(a, ChallengeAnswer::Unavailable { .. }),
                "{s}: {a:?}"
            );
        }
    }
}

// FORMATS §71.43 (PB rate-limits per user; the sidecar caps globally): with every permit taken, nothing is sent.
#[tokio::test]
async fn challenge_cap_refuses_without_sending() {
    let w = world(Opts::default()).await;
    let lim = ch::new_limiter();
    let _all = lim
        .try_acquire_many(ch::MAX_CONCURRENT_CHALLENGES as u32)
        .unwrap();
    let a = ch::handle(&w.client, &lim, ChallengeRoute::Registration, reg_req()).await;
    assert!(matches!(a, ChallengeAnswer::Unavailable { .. }));
    assert_eq!(hits(&w), 0);
}

// FORMATS §27.3: challenge calls use the same pinned link as orders; an unattested key gets nothing.
#[tokio::test]
async fn challenge_to_unpinned_box_is_refused() {
    let w = world(Opts {
        order_key: Some(box_key()),
        ..Opts::default()
    })
    .await;
    let a = ch::handle(
        &w.client,
        &ch::new_limiter(),
        ChallengeRoute::Registration,
        reg_req(),
    )
    .await;
    assert!(matches!(a, ChallengeAnswer::Unavailable { .. }));
    assert_eq!(hits(&w), 0);
}

// ---- Key records from the attested box (FORMATS §27.3; §71.51 link check) ----

use pb_box_client::keys::{self as kr, KeyAnswer};
use pb_formats::keys::{KeyRecord, KeyStatus};

const KREF: &str = "da824329568320eb7302c062a808a05696cb80ddc5698150c339f74786963e06";

fn key_record(key_ref: &str, status: KeyStatus) -> Vec<u8> {
    canonical_bytes(&KeyRecord {
        canary_role: None,
        host_tenant: None,
        exchange_host: None,
        v: 1,
        key_ref: Hash32(key_ref.into()),
        kms_key_arn: "arn:aws:kms:eu-central-1:000000000000:key/test".into(),
        seq: 3,
        prev_hash: Some(Hash32::of(b"prev")),
        owner: Hash32::of(b"owner"),
        exchange: pb_formats::Exchange::Bybit,
        exchange_key_id: Some("ex-key-1".into()),
        key_spec: pb_formats::KeySpec::HmacSha256,
        intake: pb_formats::statement::KeyIntake::Pasted,
        tenant: Some(Hash32::of(b"tenant")),
        status,
        verification: None,
        cause: Hash32::of(b"cause"),
        at: 1,
        passphrase: None,
        public_key: None,
    })
    .unwrap()
}

fn serving(status: u16, body: Vec<u8>) -> Option<Handler> {
    Some(Arc::new(move |_m, _p, _b| (status, body.clone())))
}

// §71.51: the newest record comes back as PB's view; nothing beyond it (no KMS ARN, no passphrase).
#[tokio::test]
async fn key_record_round_trip() {
    let w = world(Opts {
        keys_route: serving(
            200,
            key_record(
                KREF,
                KeyStatus::Refused {
                    reason: "not trade-only".into(),
                },
            ),
        ),
        ..Opts::default()
    })
    .await;
    let a = kr::handle(&w.client, KREF).await;
    let KeyAnswer::Ok { record, .. } = &a else {
        panic!("{a:?}")
    };
    assert_eq!(
        (record.status, record.refused_reason.as_deref(), record.seq),
        ("refused", Some("not trade-only"), 3)
    );
    assert_eq!(record.owner, Hash32::of(b"owner"));
    let json = serde_json::to_string(&a).unwrap();
    assert!(
        !json.contains("arn:aws") && !json.contains("passphrase"),
        "{json}"
    );
}

// §71.51: an unknown key is not-found, not an error.
#[tokio::test]
async fn unknown_key_is_not_found() {
    let w = world(Opts::default()).await;
    assert!(matches!(
        kr::handle(&w.client, KREF).await,
        KeyAnswer::NotFound { .. }
    ));
}

// A record for another key, or one outside the contract, is never trusted.
#[tokio::test]
async fn wrong_or_malformed_key_record_is_unavailable() {
    let other = "aa".repeat(32);
    // Security review: unknown or extra fields are refused (KeyRecord is deny_unknown_fields).
    let mut extra: serde_json::Value =
        serde_json::from_slice(&key_record(KREF, KeyStatus::Active)).unwrap();
    extra["admin"] = serde_json::json!(true);
    let extra = serde_json::to_vec(&extra).unwrap();
    for body in [
        key_record(&other, KeyStatus::Active),
        b"{\"v\":1}".to_vec(),
        extra,
    ] {
        let w = world(Opts {
            keys_route: serving(200, body),
            ..Opts::default()
        })
        .await;
        assert!(matches!(
            kr::handle(&w.client, KREF).await,
            KeyAnswer::Unavailable { .. }
        ));
    }
}

// A malformed key_ref never leaves the sidecar.
#[tokio::test]
async fn bad_key_ref_is_rejected() {
    let w = world(Opts::default()).await;
    for k in ["DA82", "../orders", &"A".repeat(64)] {
        assert!(
            matches!(kr::handle(&w.client, k).await, KeyAnswer::Rejected { .. }),
            "{k}"
        );
    }
    assert_eq!(kr::key_ref_of("/v1/keys/a/b"), None);
}

// FORMATS §27.3, §33.2: the record must come from the attested box; once its PCR0 is switched off, nothing is read.
#[tokio::test]
async fn key_record_needs_a_live_pin() {
    let w = world(Opts {
        keys_route: serving(200, key_record(KREF, KeyStatus::Active)),
        ..Opts::default()
    })
    .await;
    assert!(matches!(
        kr::handle(&w.client, KREF).await,
        KeyAnswer::Ok { .. }
    ));
    write_allow(&w.allow_path, &[[0x55; PCR]], &w.client.root.sha256, 1);
    assert!(matches!(
        kr::handle(&w.client, KREF).await,
        KeyAnswer::Unavailable { .. }
    ));
}

// ---- Recovery challenges (contracts-v0.42, FORMATS §71.52–71.53) ----

use pb_formats::api::RecoveryChallengeRequest;

fn recovery_req(identity: &str) -> Bytes {
    Bytes::from(
        canonical_bytes(&RecoveryChallengeRequest {
            v: 1,
            keys_host: "keys.example.org".into(),
            identity: Hash32(identity.into()),
        })
        .unwrap(),
    )
}

// §71.52–71.53: the recovery challenge reaches the PB listener with PB's exact bytes (identity included).
#[tokio::test]
async fn recovery_challenge_round_trip() {
    let seen: Seen = Arc::default();
    let w = world(Opts {
        order_handler: challenge_box(seen.clone()),
        ..Opts::default()
    })
    .await;
    let body = recovery_req(&"e".repeat(64));
    let a = ch::handle(
        &w.client,
        &ch::new_limiter(),
        ChallengeRoute::Recovery,
        body.clone(),
    )
    .await;
    assert!(matches!(a, ChallengeAnswer::Ok { .. }), "{a:?}");
    let (p, b) = seen.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        (p.as_str(), b.as_slice()),
        ("/v1/recovery/challenge", body.as_ref())
    );
}

// §71.53: one recovery in flight per identity: the box's 409 RecoveryInFlight is passed through as a box error.
#[tokio::test]
async fn recovery_in_flight_is_a_box_error() {
    let w = world(Opts {
        order_handler: Arc::new(|_, _, _| (409, api_error(ApiErrorCode::RecoveryInFlight))),
        ..Opts::default()
    })
    .await;
    let a = ch::handle(
        &w.client,
        &ch::new_limiter(),
        ChallengeRoute::Recovery,
        recovery_req(&"e".repeat(64)),
    )
    .await;
    assert!(
        matches!(&a, ChallengeAnswer::BoxError { status: 409, error, .. } if error.code == ApiErrorCode::RecoveryInFlight),
        "{a:?}"
    );
}

// §71.53: a recovery request without a well-formed identity (or a registration body on the recovery route) never
// leaves the sidecar.
#[tokio::test]
async fn bad_recovery_bodies_are_rejected_locally() {
    let w = world(Opts::default()).await;
    let lim = ch::new_limiter();
    let upper = Bytes::from(
        String::from_utf8(recovery_req(&"e".repeat(64)).to_vec())
            .unwrap()
            .replace(&"e".repeat(64), &"E".repeat(64)),
    );
    for b in [upper, reg_req()] {
        assert!(matches!(
            ch::handle(&w.client, &lim, ChallengeRoute::Recovery, b).await,
            ChallengeAnswer::Rejected { .. }
        ));
    }
    assert_eq!(hits(&w), 0);
}

// ---- The enforced rule-book version, box-signed (FORMATS §71.62) ----

use ::aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, ML_DSA_65_SIGNING};
use pb_box_client::enforced::{self as en, EnforcedAnswer};
use pb_formats::record::{BoxRecord, RecordBody};

/// The fake box's ML-DSA-65 record key (fixed seed; its public key is bound into every test attestation).
fn test_record_key() -> PqdsaKeyPair {
    PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[7u8; 32]).unwrap()
}

const TENANT: &str = "f7d7cb21efa5de782d04163df2e574050adec2e331712280143cb06f08239933";

fn enforcing(tenant: &str, kp: &PqdsaKeyPair) -> BoxRecord {
    let pk = kp.public_key().as_ref().to_vec();
    let mut r = BoxRecord {
        v: 1,
        at: 1_800_000_000_000,
        box_pcr0: hex::encode([ATTESTED_PCR0; PCR]),
        boot_id: pb_formats::B64u::encode(&[3u8; 16]),
        seq: 4,
        record_key_id: Hash32::of(&pk),
        tenant: Some(Hash32(tenant.into())),
        identity: None,
        body: RecordBody::EnforcingVersion {
            tenant: Hash32(tenant.into()),
            version: 14,
            rulebook_hash: Hash32::of(b"rulebook v14"),
            rulebook_kms_key_arn: Some("arn:aws:kms:eu-central-1:000000000000:key/rb".into()),
        },
        sig: pb_formats::B64u(String::new()),
    };
    let msg = r.signing_bytes().unwrap();
    let mut sig = vec![0u8; 3309];
    let n = kp.sign(&msg, &mut sig).unwrap();
    sig.truncate(n);
    r.sig = pb_formats::B64u::encode(&sig);
    r
}

fn serving_record(r: BoxRecord) -> Handler {
    let body = canonical_bytes(&r).unwrap();
    Arc::new(move |m, p, _b| {
        assert_eq!(
            (m, p),
            ("GET", format!("/v1/tenants/{TENANT}/enforced").as_str())
        );
        (200, body.clone())
    })
}

// §71.62: the signed enforcing_version record is verified against the attested record key and reduced to PB's view.
#[tokio::test]
async fn enforced_round_trip() {
    let w = world(Opts {
        order_handler: serving_record(enforcing(TENANT, &test_record_key())),
        ..Opts::default()
    })
    .await;
    let a = en::handle(&w.client, TENANT).await;
    let EnforcedAnswer::Ok { enforced, .. } = &a else {
        panic!("{a:?}")
    };
    assert_eq!(
        (enforced.version, &enforced.rulebook_hash),
        (14, &Hash32::of(b"rulebook v14"))
    );
    assert!(!serde_json::to_string(&a).unwrap().contains("arn:aws"));
}

// FORMATS §10, §16: a record whose signature does not verify, or signed by a key no attestation bound, is refused.
#[tokio::test]
async fn enforced_bad_or_foreign_signature_is_refused() {
    let mut tampered = enforcing(TENANT, &test_record_key());
    if let RecordBody::EnforcingVersion { version, .. } = &mut tampered.body {
        *version = 15;
    }
    let foreign = enforcing(
        TENANT,
        &PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[8u8; 32]).unwrap(),
    );
    for r in [tampered, foreign] {
        let w = world(Opts {
            order_handler: serving_record(r),
            ..Opts::default()
        })
        .await;
        assert!(matches!(
            en::handle(&w.client, TENANT).await,
            EnforcedAnswer::Unavailable { .. }
        ));
    }
}

// §71.62: a validly signed record about another tenant is not an answer for this one.
#[tokio::test]
async fn enforced_for_another_tenant_is_refused() {
    let other = "ab".repeat(32);
    let body = canonical_bytes(&enforcing(&other, &test_record_key())).unwrap();
    let w = world(Opts {
        order_handler: Arc::new(move |_, _, _| (200, body.clone())),
        ..Opts::default()
    })
    .await;
    assert!(matches!(
        en::handle(&w.client, TENANT).await,
        EnforcedAnswer::Unavailable { .. }
    ));
}

// No rule book yet → not_found; a malformed tenant never leaves the sidecar.
#[tokio::test]
async fn enforced_not_found_and_bad_tenant() {
    let w = world(Opts {
        order_handler: Arc::new(|_, _, _| (404, api_error(ApiErrorCode::NotFound))),
        ..Opts::default()
    })
    .await;
    assert!(matches!(
        en::handle(&w.client, TENANT).await,
        EnforcedAnswer::NotFound { .. }
    ));
    assert!(matches!(
        en::handle(&w.client, "F7").await,
        EnforcedAnswer::Rejected { .. }
    ));
    assert_eq!(en::tenant_of("/v1/tenants/a/b/enforced"), None);
}

// ---- pb_user (contracts-v0.49, FORMATS §71.72–71.74) ----

fn reg_req_user(pb_user: &str) -> Bytes {
    Bytes::from(
        canonical_bytes(&RegistrationChallengeRequest {
            v: 1,
            keys_host: "keys.example.org".into(),
            pb_user: pb_user.into(),
        })
        .unwrap(),
    )
}

// §71.72: pb_user is 1..=64 of [A-Za-z0-9_-] (never an email); anything else never leaves the sidecar.
#[tokio::test]
async fn bad_pb_user_is_rejected_locally() {
    let w = world(Opts::default()).await;
    let lim = ch::new_limiter();
    for u in ["", "alice@example.com", &"a".repeat(65), "a b"] {
        for r in [ChallengeRoute::Registration, ChallengeRoute::Link] {
            assert!(
                matches!(
                    ch::handle(&w.client, &lim, r, reg_req_user(u)).await,
                    ChallengeAnswer::Rejected { .. }
                ),
                "{u:?}"
            );
        }
    }
    assert_eq!(hits(&w), 0);
}

// §71.72: one in-flight challenge per (pb_user, kind): the box's 409 RegistrationInFlight is passed through.
#[tokio::test]
async fn registration_in_flight_is_a_box_error() {
    let w = world(Opts {
        order_handler: Arc::new(|_, _, _| (409, api_error(ApiErrorCode::RegistrationInFlight))),
        ..Opts::default()
    })
    .await;
    let a = ch::handle(
        &w.client,
        &ch::new_limiter(),
        ChallengeRoute::Registration,
        reg_req_user(&"ab".repeat(32)),
    )
    .await;
    assert!(
        matches!(&a, ChallengeAnswer::BoxError { status: 409, error, .. } if error.code == ApiErrorCode::RegistrationInFlight),
        "{a:?}"
    );
}

// ---- The keys hosts the box serves (FORMATS §5 item 5) ----

use pb_box_client::keys_hosts::{self as kh, KeysHostsAnswer};

const HOSTS: [&str; 3] = [
    "keys.tenant-c.example",
    "keys.example.org",
    "keys.b.example",
];

/// A box PB listener answering `status` + `body` to GET /v1/keys-hosts, recording what it was asked.
fn keys_hosts_box(status: u16, body: Vec<u8>, seen: Arc<Mutex<Vec<String>>>) -> Handler {
    Arc::new(move |m, p, b| {
        seen.lock().unwrap().push(format!("{m} {p} {}", b.len()));
        (status, body.clone())
    })
}

fn hosts_body(hosts: &[&str]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "keys_hosts": hosts })).unwrap()
}

async fn keys_hosts_answer(status: u16, body: Vec<u8>) -> KeysHostsAnswer {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let w = world(Opts {
        order_handler: keys_hosts_box(status, body, seen.clone()),
        ..Opts::default()
    })
    .await;
    let a = kh::handle(&w.client).await;
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        ["GET /v1/keys-hosts 0".to_string()],
        "one GET, no body, on the PB listener"
    );
    a
}

fn unavailable_detail(a: &KeysHostsAnswer) -> &str {
    match a {
        KeysHostsAnswer::Unavailable { detail, .. } => detail,
        other => panic!("expected unavailable, got {other:?}"),
    }
}

// §5 item 5: the box's list comes back to PB unchanged, in the box's (config) order.
#[tokio::test]
async fn formats_5_5_keys_hosts_round_trip_keeps_order() {
    let a = keys_hosts_answer(200, hosts_body(&HOSTS)).await;
    assert_eq!(
        a,
        KeysHostsAnswer::Ok {
            v: 1,
            keys_hosts: HOSTS.map(String::from).to_vec(),
        }
    );
    assert_eq!(
        serde_json::to_string(&a).unwrap(),
        r#"{"result":"ok","v":1,"keys_hosts":["keys.tenant-c.example","keys.example.org","keys.b.example"]}"#
    );
    // One host, digits and inner hyphens, 63-byte labels and a 253-byte name are all valid.
    let l63 = "a".repeat(63);
    let long = format!("{l63}.{l63}.{l63}.{}", "b".repeat(61));
    assert_eq!(long.len(), 253);
    let l63_host = format!("{l63}.example");
    for hosts in [
        vec!["keys.example.org"],
        vec!["k-1.x9.example", "a.b"],
        vec![long.as_str(), l63_host.as_str()],
    ] {
        assert!(
            matches!(
                keys_hosts_answer(200, hosts_body(&hosts)).await,
                KeysHostsAnswer::Ok { .. }
            ),
            "{hosts:?}"
        );
    }
}

// §5 item 5 re-check: each broken rule is unavailable, and the detail names the rule.
#[tokio::test]
async fn formats_5_5_keys_hosts_rule_violations_are_unavailable() {
    let l64 = "a".repeat(64);
    let too_long = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "b".repeat(62));
    assert_eq!(too_long.len(), 254);
    let cases: Vec<(&str, Vec<&str>, &str)> = vec![
        ("empty list", vec![], "keys_hosts is empty"),
        ("uppercase", vec!["Keys.example.org"], "lowercase DNS name"),
        (
            "trailing dot",
            vec!["keys.example.org."],
            "lowercase DNS name",
        ),
        ("port", vec!["keys.example.org:443"], "lowercase DNS name"),
        (
            "scheme",
            vec!["https://keys.example.org"],
            "lowercase DNS name",
        ),
        ("path", vec!["keys.example.org/x"], "lowercase DNS name"),
        ("one label", vec!["localhost"], "lowercase DNS name"),
        (
            "empty label",
            vec!["keys..example.org"],
            "lowercase DNS name",
        ),
        (
            "leading hyphen",
            vec!["-keys.example.org"],
            "lowercase DNS name",
        ),
        (
            "trailing hyphen",
            vec!["keys-.example.org"],
            "lowercase DNS name",
        ),
        (
            "underscore",
            vec!["keys_1.example.org"],
            "lowercase DNS name",
        ),
        ("empty name", vec![""], "lowercase DNS name"),
        (
            "64-byte label",
            vec![l64.as_str(), "keys.example.org"],
            "lowercase DNS name",
        ),
        ("254 bytes", vec![too_long.as_str()], "lowercase DNS name"),
        (
            "duplicate",
            vec!["keys.example.org", "keys.b.example", "keys.example.org"],
            "duplicate",
        ),
    ];
    for (why, hosts, rule) in cases {
        let a = keys_hosts_answer(200, hosts_body(&hosts)).await;
        let d = unavailable_detail(&a);
        assert!(d.contains(rule), "{why}: {d}");
    }
}

// §5 item 5: "with no other field (unknown fields are refused, as everywhere)"; anything that is not the contract
// type, or is larger than 16 KiB, is unavailable.
#[tokio::test]
async fn formats_5_5_keys_hosts_bad_bodies_are_unavailable() {
    let mut extra: serde_json::Value = serde_json::from_slice(&hosts_body(&HOSTS)).unwrap();
    extra["v"] = serde_json::json!(1);
    let not_contract = "answer is not a KeysHostsResponse";
    for (why, body, want) in [
        (
            "unknown field",
            serde_json::to_vec(&extra).unwrap(),
            not_contract,
        ),
        ("non-JSON", b"keys.example.org".to_vec(), not_contract),
        ("empty body", Vec::new(), not_contract),
        ("missing field", b"{}".to_vec(), not_contract),
        (
            "duplicate key",
            br#"{"keys_hosts":["a.b"],"keys_hosts":["c.d"]}"#.to_vec(),
            not_contract,
        ),
    ] {
        let a = keys_hosts_answer(200, body).await;
        assert_eq!(unavailable_detail(&a), want, "{why}");
    }
    // Over 16 KiB: refused even though every entry is a valid, distinct name.
    let many: Vec<String> = (0..1200).map(|i| format!("k{i}.example.com")).collect();
    let big = serde_json::to_vec(&serde_json::json!({ "keys_hosts": many })).unwrap();
    assert!(big.len() > kh::MAX_KEYS_HOSTS_ANSWER);
    assert!(matches!(
        keys_hosts_answer(200, big.clone()).await,
        KeysHostsAnswer::Unavailable { .. }
    ));
    assert_eq!(
        kh::classify(200, &big),
        KeysHostsAnswer::Unavailable {
            v: 1,
            detail: "answer too large".into()
        }
    );
}

// §5 item 5: a non-2xx answer with an ApiError body is box_error; any other non-2xx answer is unavailable.
#[tokio::test]
async fn formats_5_5_keys_hosts_box_errors() {
    for (status, code) in [
        (503, ApiErrorCode::Starting),
        (404, ApiErrorCode::NotFound),
        (400, ApiErrorCode::Malformed),
    ] {
        let a = keys_hosts_answer(status, api_error(code)).await;
        assert!(
            matches!(&a, KeysHostsAnswer::BoxError { status: s, error, .. } if *s == status && error.code == code),
            "{a:?}"
        );
        let json = serde_json::to_string(&a).unwrap();
        assert!(
            json.starts_with(&format!(
                r#"{{"result":"box_error","v":1,"status":{status},"error":{{"#
            )),
            "{json}"
        );
    }
    // A non-2xx answer whose body is not an ApiError (empty, plain text, another type) is unavailable.
    for (status, body) in [
        (405, Vec::new()),
        (500, b"internal".to_vec()),
        (502, hosts_body(&HOSTS)),
    ] {
        let a = keys_hosts_answer(status, body).await;
        assert_eq!(
            unavailable_detail(&a),
            "error without an ApiError",
            "{status}"
        );
    }
}

// The answer comes only from the attested box: once its PCR0 is switched off, nothing is read; an unreachable listener
// is unavailable.
#[tokio::test]
async fn formats_5_5_keys_hosts_needs_a_live_pin() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let w = world(Opts {
        order_handler: keys_hosts_box(200, hosts_body(&HOSTS), seen.clone()),
        ..Opts::default()
    })
    .await;
    assert!(matches!(
        kh::handle(&w.client).await,
        KeysHostsAnswer::Ok { .. }
    ));
    write_allow(&w.allow_path, &[[0x55; PCR]], &w.client.root.sha256, 1);
    assert!(matches!(
        kh::handle(&w.client).await,
        KeysHostsAnswer::Unavailable { .. }
    ));
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "nothing sent without a live pin"
    );
    let w = world(Opts {
        orders_down: true,
        ..Opts::default()
    })
    .await;
    assert!(matches!(
        kh::handle(&w.client).await,
        KeysHostsAnswer::Unavailable { .. }
    ));
}

// Sidecar routing: GET /v1/keys-hosts is served; any other method is 405 (nothing sent); other paths are not this route.
#[test]
fn formats_5_5_keys_hosts_wrong_method_is_405() {
    assert_eq!(kh::route("GET", "/v1/keys-hosts"), Some(kh::Routed::Serve));
    for m in ["POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] {
        assert_eq!(
            kh::route(m, "/v1/keys-hosts"),
            Some(kh::Routed::MethodNotAllowed),
            "{m}"
        );
    }
    for p in [
        "/v1/keys-hosts/",
        "/v1/keys-hosts/x",
        "/v1/keys-host",
        "/v1/keys",
    ] {
        assert_eq!(kh::route("GET", p), None, "{p}");
    }
}

// The answer envelope PB parses: flat, tagged by "result".
#[test]
fn formats_5_5_keys_hosts_answer_envelope_is_stable() {
    let cases = [
        (
            KeysHostsAnswer::Ok {
                v: 1,
                keys_hosts: vec!["keys.example.org".into(), "keys.b.example".into()],
            },
            r#"{"result":"ok","v":1,"keys_hosts":["keys.example.org","keys.b.example"]}"#,
        ),
        (
            KeysHostsAnswer::BoxError {
                v: 1,
                status: 503,
                error: ApiError {
                    v: 1,
                    code: ApiErrorCode::Starting,
                    detail: "box is starting".into(),
                    never_sent: false,
                },
            },
            r#"{"result":"box_error","v":1,"status":503,"error":{"v":1,"code":"starting","detail":"box is starting"}}"#,
        ),
        (
            KeysHostsAnswer::Unavailable {
                v: 1,
                detail: "d".into(),
            },
            r#"{"result":"unavailable","v":1,"detail":"d"}"#,
        ),
    ];
    for (a, want) in cases {
        assert_eq!(serde_json::to_string(&a).unwrap(), want);
    }
}

// ---------------------------------------------------------------- GET /v1/integrations

use pb_box_client::integrations::{self as int, IntegrationsAnswer};

const INTEGRATIONS: &str = r#"{"v":1,"integrations":[{"exchange":"bybit","hosts":["api.bybit.com"]},{"exchange":"okx","hosts":["eea.okx.com","www.okx.com"]}]}"#;

/// The sidecar's answer to one read, and the one request the box got for it.
async fn integrations_answer(
    query: Option<&str>,
    status: u16,
    body: &[u8],
) -> (IntegrationsAnswer, String) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let w = world(Opts {
        order_handler: keys_hosts_box(status, body.to_vec(), seen.clone()),
        ..Opts::default()
    })
    .await;
    let a = int::handle(&w.client, query).await;
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    (a, seen[0].clone())
}

#[tokio::test]
async fn integrations_round_trip() {
    let tenant = format!("tenant={}", Hash32::of(b"fund").0);
    for (query, want) in [
        (
            Some(tenant.as_str()),
            format!("GET /v1/integrations?{tenant} 0"),
        ),
        (None, "GET /v1/integrations 0".to_string()),
    ] {
        let (a, asked) = integrations_answer(query, 200, INTEGRATIONS.as_bytes()).await;
        assert_eq!(asked, want);
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            r#"{"result":"ok","v":1,"integrations":[{"exchange":"bybit","hosts":["api.bybit.com"]},{"exchange":"okx","hosts":["eea.okx.com","www.okx.com"]}]}"#
        );
    }
    let (a, _) = integrations_answer(None, 200, br#"{"v":1,"integrations":[]}"#).await;
    assert_eq!(
        serde_json::to_string(&a).unwrap(),
        r#"{"result":"ok","v":1,"integrations":[]}"#
    );
}

// A query the box refuses and a log it can't read reach PB as the box's own error.
#[tokio::test]
async fn integrations_box_errors_pass_through() {
    for (status, code) in [
        (400, ApiErrorCode::Malformed),
        (503, ApiErrorCode::S3Unavailable),
    ] {
        let (a, asked) = integrations_answer(Some("x=1&x=2"), status, &api_error(code)).await;
        assert_eq!(asked, "GET /v1/integrations?x=1&x=2 0");
        let error = ApiError {
            v: 1,
            code,
            detail: "x".into(),
            never_sent: false,
        };
        assert_eq!(
            a,
            IntegrationsAnswer::BoxError {
                v: 1,
                status,
                error
            }
        );
    }
}

#[test]
fn integrations_outside_the_contract_are_unavailable() {
    let not = "answer is not an IntegrationsResponse";
    let order = "integrations repeated or out of order";
    let big = vec![b' '; int::MAX_INTEGRATIONS_ANSWER + 1];
    let cases: [(u16, &[u8], &str); 8] = [
        (200, b"", not),
        (200, br#"{"v":1,"integrations":[],"extra":1}"#, not),
        (200, br#"{"v":1,"v":1,"integrations":[]}"#, not),
        (200, br#"{"v":2,"integrations":[]}"#, "unsupported v"),
        (
            200,
            br#"{"v":1,"integrations":[{"exchange":"okx","hosts":["a.b"]},{"exchange":"bybit","hosts":["a.b"]}]}"#,
            order,
        ),
        (
            200,
            br#"{"v":1,"integrations":[{"exchange":"okx","hosts":[]}]}"#,
            "an integration has no hosts, or too many",
        ),
        (200, &big, "answer too large"),
        (500, b"{}", "error without an ApiError"),
    ];
    for (status, body, want) in cases {
        assert_eq!(
            int::classify(status, body),
            IntegrationsAnswer::Unavailable {
                v: 1,
                detail: want.into()
            }
        );
    }
}

// Every read asks the attested box again: nothing is kept, and without a live pin there is no answer.
#[tokio::test]
async fn integrations_are_never_cached() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let w = world(Opts {
        order_handler: keys_hosts_box(200, INTEGRATIONS.into(), seen.clone()),
        ..Opts::default()
    })
    .await;
    for n in 1..=2 {
        let a = int::handle(&w.client, None).await;
        assert!(matches!(a, IntegrationsAnswer::Ok { .. }), "{a:?}");
        assert_eq!(seen.lock().unwrap().len(), n);
    }
    write_allow(&w.allow_path, &[[0x55; PCR]], &w.client.root.sha256, 1);
    let a = int::handle(&w.client, None).await;
    assert!(matches!(a, IntegrationsAnswer::Unavailable { .. }), "{a:?}");
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[test]
fn integrations_route_is_get_only() {
    assert_eq!(
        int::route("GET", "/v1/integrations"),
        Some(kh::Routed::Serve)
    );
    for m in ["POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] {
        assert_eq!(
            int::route(m, "/v1/integrations"),
            Some(kh::Routed::MethodNotAllowed),
            "{m}"
        );
    }
    for p in ["/v1/integrations/", "/v1/integrations/bybit", "/v1/orders"] {
        assert_eq!(int::route("GET", p), None, "{p}");
    }
}

// ---- page entry

use pb_formats::api::{PageEntry, PageEntryRequest};

fn entry_req(browser: &[u8]) -> Bytes {
    Bytes::from(
        canonical_bytes(&PageEntryRequest {
            v: 1,
            keys_host: "keys.example.com".into(),
            browser: pb_formats::B64u::encode(browser),
        })
        .unwrap(),
    )
}

#[test]
fn page_entry_bodies_are_checked_before_anything_is_sent() {
    let r = ChallengeRoute::from_path("/v1/page-entry").unwrap();
    assert_eq!(r.box_path(), "/v1/page-entry");
    pb_box_client::challenge::check_request(r, &entry_req(&[1; 32])).unwrap();
    for bad in [
        entry_req(&[1; 31]),
        entry_req(&[]),
        Bytes::from_static(b"{}"),
        Bytes::from(format!(
            r#"{{"browser":"{}","keys_host":"keys.example.com","pb_user":"x","v":1}}"#,
            pb_formats::B64u::encode(&[1; 32]).0
        )),
    ] {
        assert!(
            pb_box_client::challenge::check_request(r, &bad).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn a_page_entry_answer_must_carry_a_32_byte_ticket() {
    use pb_box_client::challenge::{classify, ChallengeAnswer};
    let r = ChallengeRoute::PageEntry;
    let answer = |n: usize| {
        canonical_bytes(&PageEntry {
            v: 1,
            ticket: pb_formats::B64u::encode(&vec![3; n]),
            expires_in_s: 120,
        })
        .unwrap()
    };
    assert!(matches!(
        classify(r, 200, &answer(32)),
        ChallengeAnswer::Ok { .. }
    ));
    for (status, body) in [(200, answer(16)), (200, b"{}".to_vec()), (303, answer(32))] {
        assert!(matches!(
            classify(r, status, &body),
            ChallengeAnswer::Unavailable { .. }
        ));
    }
}
