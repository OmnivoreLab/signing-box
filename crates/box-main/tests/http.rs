//! box-main's HTTP layer over real box-transport TLS (loopback TCP, always compiled; FORMATS §71.186), with a fake API behind it.
//! Rules: pb-formats `api.rs` status codes (FORMATS §12), FORMATS §13.5 (related origins), §14 (an order is never
//! abandoned half-way), SPEC "The sealed box" (lean surface: order API only on mutual TLS).

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use box_main::config::Limits;
use box_main::http::{serve, App};
use box_main::ports::{api_error, ApiResult, BoxApi, NotWired, StaticAsset};
use box_main::routes::Surface;
use box_transport::identity::{CertSlot, TlsIdentity};
use box_transport::listen::{BindAddr, Handshaker, Listener};
use box_transport::peer::{CallerPolicy, PeerIdentity};
use box_transport::tls;
use pb_formats::api::*;
use pb_formats::attestation::{AttestationResponse, AwsSettingsBody, AwsSettingsReadout};
use pb_formats::identity::{IdentityRecord, IdentityRegistration, RecoveryRequest};
use pb_formats::keys::KeyRecord;
use pb_formats::order::{OrderOutcome, OrderRequest, OrderResponse};
use pb_formats::record::BoxRecord;
use pb_formats::rulebook::RuleBookFile;
use pb_formats::{B64u, Hash32, FORMAT_VERSION};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const KEYS_HOST: &str = "keys.capcore.dev";
/// The config's `keys_hosts`, deliberately not sorted (FORMATS §5 item 5: config order is kept).
const KEYS_HOSTS: [&str; 3] = [
    "keys.tenant-c.example",
    "keys.capcore.dev",
    "keys.b.example",
];
const PB: &str = "pb-api.pb-local";
const BOX: &str = "box.pb-local";
const ORDER_VECTOR: &str = include_str!("../../pb-formats/vectors/order.request.json");

/// The canonical OrderRequest from the pb-formats vector.
fn order_body() -> String {
    let v: serde_json::Value = serde_json::from_str(ORDER_VECTOR).unwrap();
    v["canonical"].as_str().unwrap().to_owned()
}

#[derive(Default)]
struct Fake {
    statements: AtomicUsize,
    order_done: AtomicBool,
    order_delay_ms: u64,
    order_panics: bool,
    order_error: Option<ApiErrorCode>,
    attestation_delay_ms: u64,
    /// The last check_box_settings run passed (the read-out is served only then).
    aws_settings_passing: bool,
    orders: AtomicUsize,
    callers: Mutex<Vec<String>>,
}

struct FakeApi(Arc<Fake>);

impl std::ops::Deref for FakeApi {
    type Target = Fake;
    fn deref(&self) -> &Fake {
        &self.0
    }
}

impl BoxApi for FakeApi {
    async fn login_authority(
        &self,
        nonce: [u8; 32],
    ) -> ApiResult<pb_formats::attestation::LoginAuthorityAttestation> {
        Ok(pb_formats::attestation::LoginAuthorityAttestation {
            v: FORMAT_VERSION,
            nonce: B64u::encode(&nonce),
            document: B64u::encode(b"doc"),
            ca_cert_der: B64u::encode(b"ca"),
        })
    }
    async fn attestation(&self, nonce: [u8; 32]) -> ApiResult<AttestationResponse> {
        tokio::time::sleep(Duration::from_millis(self.attestation_delay_ms)).await;
        Ok(AttestationResponse {
            v: FORMAT_VERSION,
            nonce: B64u::encode(&nonce),
            document: B64u::encode(b"doc"),
            tls_spki_sha256: Hash32::of(b"spki"),
            record_key_id: Hash32::of(b"rk"),
            record_public_key: B64u::encode(b"rk"),
            attestation_root_sha256: pb_formats::Hash32("ab".repeat(32)),
        })
    }
    async fn aws_settings(&self, nonce: [u8; 32]) -> ApiResult<AwsSettingsReadout> {
        if !self.aws_settings_passing {
            return Err(api_error(
                ApiErrorCode::Starting,
                "no passing AWS settings report",
            ));
        }
        Ok(AwsSettingsReadout {
            v: FORMAT_VERSION,
            nonce: B64u::encode(&nonce),
            body: AwsSettingsBody {
                read_at: 1,
                items: vec![],
            },
            document: B64u::encode(b"doc"),
        })
    }
    async fn registration_challenge(
        &self,
        _: PeerIdentity,
        r: RegistrationChallengeRequest,
    ) -> ApiResult<RegistrationChallenge> {
        Ok(RegistrationChallenge {
            v: r.v,
            challenge: B64u::encode(&[7; 32]),
            expires_at: 1,
        })
    }
    async fn challenge_status(
        &self,
        _: PeerIdentity,
        q: pb_formats::api::RegistrationChallengeStatusQuery,
    ) -> ApiResult<pb_formats::api::RegistrationChallengeStatus> {
        Ok(pb_formats::api::RegistrationChallengeStatus {
            v: q.v,
            consumed_by: None,
            credential_id: None,
            cose_public_key: None,
        })
    }
    async fn link_challenge(
        &self,
        c: PeerIdentity,
        r: RegistrationChallengeRequest,
    ) -> ApiResult<RegistrationChallenge> {
        self.registration_challenge(c, r).await
    }
    async fn recovery_challenge(
        &self,
        _: PeerIdentity,
        r: pb_formats::api::RecoveryChallengeRequest,
    ) -> ApiResult<RegistrationChallenge> {
        Ok(RegistrationChallenge {
            v: r.v,
            challenge: B64u::encode(&[8; 32]),
            expires_at: 1,
        })
    }
    async fn link(
        &self,
        _: pb_formats::api::LinkAssertion,
    ) -> ApiResult<pb_formats::api::LinkAccepted> {
        Err(api_error(ApiErrorCode::S3Unavailable, "s3 down"))
    }
    async fn register(&self, _: IdentityRegistration) -> ApiResult<RegistrationOutcome> {
        Err(api_error(ApiErrorCode::S3Unavailable, "s3 down"))
    }
    async fn submit_statement(&self, _: SubmitStatement) -> ApiResult<StatementOutcome> {
        self.statements.fetch_add(1, Ordering::SeqCst);
        Ok(StatementOutcome::Refused {
            refusal: StatementRefusal::BadSignature,
        })
    }
    async fn submit_rulebook(&self, _: RuleBookFile) -> ApiResult<RuleBookOutcome> {
        Err(api_error(ApiErrorCode::LedgerUnavailable, "ledger down"))
    }
    async fn recover(&self, _: RecoveryRequest) -> ApiResult<RegistrationOutcome> {
        Err(api_error(ApiErrorCode::KmsUnavailable, "kms down"))
    }
    async fn identity(&self, _: Hash32) -> ApiResult<IdentityRecord> {
        Err(api_error(ApiErrorCode::NotFound, "no such identity"))
    }
    async fn key(&self, _: Hash32) -> ApiResult<KeyRecord> {
        Err(api_error(ApiErrorCode::NotFound, "no such key"))
    }
    async fn enforced(&self, _: Hash32) -> ApiResult<BoxRecord> {
        Err(api_error(ApiErrorCode::NotFound, "none"))
    }
    async fn order(&self, caller: PeerIdentity, req: OrderRequest) -> ApiResult<OrderResponse> {
        self.callers.lock().unwrap().push(caller.matched_name);
        tokio::time::sleep(Duration::from_millis(self.order_delay_ms)).await;
        assert!(!self.order_panics, "order handler panicked (test)");
        if let Some(code) = self.order_error {
            return Err(api_error(code, "scripted"));
        }
        self.orders.fetch_add(1, Ordering::SeqCst);
        self.order_done.store(true, Ordering::SeqCst);
        Ok(OrderResponse {
            v: FORMAT_VERSION,
            request_id: req.request_id,
            outcome: OrderOutcome::Sent {
                exchange_order_id: "x-1".into(),
            },
            record_hash: Hash32::of(b"approved"),
        })
    }
    fn static_asset(&self, path: &str) -> Option<StaticAsset> {
        (path == "/").then_some(StaticAsset {
            content_type: "text/html; charset=utf-8",
            body: b"<!doctype html><title>keys</title>",
        })
    }
}

struct Ca {
    params: CertificateParams,
    key: KeyPair,
    cert: CertificateDer<'static>,
}

impl Ca {
    fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap().der().clone();
        Ca { params, key, cert }
    }
    fn leaf(&self, name: &str, eku: ExtendedKeyUsagePurpose) -> (CertificateDer<'static>, Vec<u8>) {
        let key = KeyPair::generate().unwrap();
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
        (cert, key.serialize_der())
    }
}

fn key(pkcs8: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec()))
}

/// Where a served box is reached, whatever its API.
struct Net {
    keys_addr: std::net::SocketAddr,
    pb_addr: std::net::SocketAddr,
    ca: Ca,
    pb_cert: (CertificateDer<'static>, Vec<u8>),
}

struct Harness {
    net: Net,
    app: Arc<App<FakeApi>>,
    fake: Arc<Fake>,
}

impl std::ops::Deref for Harness {
    type Target = Net;
    fn deref(&self) -> &Net {
        &self.net
    }
}

async fn tcp_listener() -> (Listener, std::net::SocketAddr) {
    let l = Listener::bind(&BindAddr::Tcp("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    match l.local_addr().unwrap() {
        BindAddr::Tcp(a) => (l, a),
        other => panic!("{other:?}"),
    }
}

async fn harness(fake: Fake, limits: Limits, ready: bool) -> Harness {
    let fake = Arc::new(fake);
    let (net, app) = serve_api(FakeApi(fake.clone()), limits, ready).await;
    Harness { net, app, fake }
}

/// Both listeners of a box serving `api`.
async fn serve_api<A: BoxApi>(api: A, limits: Limits, ready: bool) -> (Net, Arc<App<A>>) {
    serve_api_at(
        api,
        limits,
        ready,
        Arc::new(rustls::time_provider::DefaultTimeProvider),
    )
    .await
}

/// As [`serve_api`], with PB callers' certificates judged by `time` (production: `TrustedTlsTime`, FORMATS §64.2).
async fn serve_api_at<A: BoxApi>(
    api: A,
    limits: Limits,
    ready: bool,
    time: Arc<dyn rustls::time_provider::TimeProvider>,
) -> (Net, Arc<App<A>>) {
    let ca = Ca::new();
    let (kc, kk) = ca.leaf(KEYS_HOST, ExtendedKeyUsagePurpose::ServerAuth);
    let (bc, bk) = ca.leaf(BOX, ExtendedKeyUsagePurpose::ServerAuth);
    let keys_slot = CertSlot::new();
    keys_slot
        .install_unattested(TlsIdentity {
            cert_chain: vec![kc],
            key: key(&kk),
        })
        .unwrap();
    let box_slot = CertSlot::new();
    box_slot
        .install_unattested(TlsIdentity {
            cert_chain: vec![bc],
            key: key(&bk),
        })
        .unwrap();
    let app = App::new(
        api,
        KEYS_HOST,
        &["https://docs.capcore.dev".to_string()],
        &KEYS_HOSTS.map(String::from),
        &limits,
    );
    if ready {
        app.set_ready();
    }
    let (kl, keys_addr) = tcp_listener().await;
    let (pl, pb_addr) = tcp_listener().await;
    let browser = Handshaker::browser(tls::browser_server_config(keys_slot).unwrap());
    let policy = CallerPolicy::new(vec![ca.cert.clone()], vec![PB.into()]);
    let mutual = Handshaker::mutual(&tls::mtls_server_config(box_slot, &policy, time).unwrap());
    tokio::spawn(serve(
        app.clone(),
        kl,
        browser,
        Surface::KeysHost,
        limits.max_handshakes_keys_page,
        limits.max_connections_keys_page,
        limits.clone(),
    ));
    tokio::spawn(serve(
        app.clone(),
        pl,
        mutual,
        Surface::Pb,
        limits.max_handshakes_orders,
        limits.max_connections_orders,
        limits,
    ));
    let pb_cert = ca.leaf(PB, ExtendedKeyUsagePurpose::ClientAuth);
    (
        Net {
            keys_addr,
            pb_addr,
            ca,
            pb_cert,
        },
        app,
    )
}

type Tls = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

async fn connect(h: &Net, pb: bool) -> Result<Tls, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(h.ca.cert.clone()).unwrap();
    let b = rustls::ClientConfig::builder_with_provider(tls::pq_only_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
    let (cfg, addr, name) = if pb {
        (
            b.with_client_auth_cert(vec![h.pb_cert.0.clone()], key(&h.pb_cert.1))
                .unwrap(),
            h.pb_addr,
            BOX,
        )
    } else {
        (b.with_no_client_auth(), h.keys_addr, KEYS_HOST)
    };
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| e.to_string())?;
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from(name).unwrap(), tcp)
        .await
        .map_err(|e| e.to_string())
}

struct Resp {
    status: u16,
    head: String,
    body: String,
}

async fn request(
    h: &Net,
    pb: bool,
    method: &str,
    path: &str,
    host: Option<&str>,
    body: &str,
) -> Resp {
    let mut s = connect(h, pb).await.unwrap();
    let host_line = host.map(|h| format!("Host: {h}\r\n")).unwrap_or_default();
    let req = format!("{method} {path} HTTP/1.1\r\n{host_line}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    let text = String::from_utf8_lossy(&out).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Resp {
        status,
        head: head.to_ascii_lowercase(),
        body: body.to_owned(),
    }
}

async fn keys(h: &Net, method: &str, path: &str, body: &str) -> Resp {
    request(h, false, method, path, Some(KEYS_HOST), body).await
}

/// A request on the PB mTLS listener (§71.43: challenges live there).
async fn pb(h: &Net, method: &str, path: &str, body: &str) -> Resp {
    request(h, true, method, path, Some(BOX), body).await
}

fn code(r: &Resp) -> String {
    serde_json::from_str::<ApiError>(&r.body)
        .map(|e| format!("{:?}", e.code))
        .unwrap_or_else(|_| format!("<not ApiError: {}>", r.body))
}

// §12: while starting, every API route answers 503 Starting; the static well-known file is still served.
#[tokio::test]
async fn starting_box_answers_503_but_serves_well_known() {
    let h = harness(Fake::default(), Limits::default(), false).await;
    let r = pb(
        &h,
        "POST",
        "/v1/registration/challenge",
        r#"{"v":1,"keys_host":"keys.capcore.dev","pb_user":"pb-user-1"}"#,
    )
    .await;
    assert_eq!((r.status, code(&r)), (503, "Starting".into()));
    let r = keys(&h, "GET", "/.well-known/webauthn", "").await;
    assert_eq!(r.status, 200);
    let wk: WellKnownWebauthn = serde_json::from_str(&r.body).unwrap();
    assert_eq!(wk.origins, vec!["https://docs.capcore.dev".to_string()]);
    h.app.set_ready();
    let r = pb(
        &h,
        "POST",
        "/v1/registration/challenge",
        r#"{"v":1,"keys_host":"keys.capcore.dev","pb_user":"pb-user-1"}"#,
    )
    .await;
    assert_eq!(r.status, 200);
}

// §12 status mapping: decided outcomes 200; 404 NotFound; 503 for S3/ledger/KMS unavailable.
#[tokio::test]
async fn status_codes_follow_the_contract() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let id = "0".repeat(64);
    let r = keys(&h, "GET", &format!("/v1/identities/{id}"), "").await;
    assert_eq!((r.status, code(&r)), (404, "NotFound".into()));
    let r = keys(&h, "GET", "/v1/nope", "").await;
    assert_eq!((r.status, code(&r)), (404, "NotFound".into()));
    let r = keys(&h, "GET", "/v1/statements", "").await;
    assert_eq!(r.status, 405);
    let reg = serde_json::json!({ "v": 1 }).to_string();
    let r = keys(&h, "POST", "/v1/registration", &reg).await;
    assert_eq!(r.status, 400, "malformed registration: {}", r.body);
}

// Keys host only: the Host header must name the served keys host.
#[tokio::test]
async fn wrong_or_missing_host_is_refused() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    for host in [
        Some("docs.capcore.dev"),
        Some("keys.capcore.dev.evil"),
        None,
    ] {
        let r = request(&h, false, "GET", "/", host, "").await;
        assert_eq!((r.status, code(&r)), (400, "Malformed".into()), "{host:?}");
    }
    assert_eq!(
        request(&h, false, "GET", "/", Some("KEYS.capcore.dev:443"), "")
            .await
            .status,
        200
    );
}

// The keys page carries browser hardening headers; API answers are never cached.
#[tokio::test]
async fn keys_page_headers() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let r = keys(&h, "GET", "/", "").await;
    assert_eq!(r.status, 200);
    for want in [
        "content-security-policy: default-src 'none'; script-src 'self'",
        "referrer-policy: no-referrer",
        "strict-transport-security",
        "x-frame-options: deny",
        "cache-control: no-store",
        "x-content-type-options: nosniff",
    ] {
        assert!(r.head.contains(want), "missing {want}");
    }
    assert_eq!(keys(&h, "GET", "/missing.js", "").await.status, 404);
}

// FORMATS §63.6 + §37.3: the login authority's attestation is answered while the box is still starting (the first
// boot waits on it for the anchor's registration), with the same nonce rule; other API routes still answer 503.
#[tokio::test]
async fn login_authority_is_served_before_ready() {
    let h = harness(Fake::default(), Limits::default(), false).await;
    let good = B64u::encode(&[9; 32]).0;
    let r = keys(
        &h,
        "GET",
        &format!("/.well-known/attestation/login-authority?nonce={good}"),
        "",
    )
    .await;
    assert_eq!(r.status, 200);
    let a: pb_formats::attestation::LoginAuthorityAttestation =
        serde_json::from_str(&r.body).unwrap();
    assert_eq!(a.nonce.0, good);
    let r = keys(
        &h,
        "GET",
        "/.well-known/attestation/login-authority?nonce=***",
        "",
    )
    .await;
    assert_eq!(r.status, 400);
    let r = keys(
        &h,
        "GET",
        &format!("/.well-known/attestation?nonce={good}"),
        "",
    )
    .await;
    assert_eq!(r.status, 503);
}

// FORMATS §10: the attestation endpoint takes exactly one 32-byte base64url nonce.
#[tokio::test]
async fn attestation_nonce_is_checked() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let good = B64u::encode(&[9; 32]).0;
    let r = keys(
        &h,
        "GET",
        &format!("/.well-known/attestation?nonce={good}"),
        "",
    )
    .await;
    assert_eq!(r.status, 200);
    let a: AttestationResponse = serde_json::from_str(&r.body).unwrap();
    assert_eq!(a.nonce.0, good);
    let short = B64u::encode(&[9; 31]).0;
    for q in [
        "",
        "?nonce=",
        &format!("?nonce={short}"),
        "?nonce=***",
        &format!("?nonce={good}&nonce={good}"),
        &format!("?nonce={good}&x=1"),
    ] {
        let r = keys(&h, "GET", &format!("/.well-known/attestation{q}"), "").await;
        assert_eq!((r.status, code(&r)), (400, "Malformed".into()), "{q}");
    }
}

// FORMATS §1 (`v` = 1, unknown v → refuse) and contracts-v0.4 (unknown fields refused); duplicates, trailing data
// and oversize bodies are malformed.
#[tokio::test]
async fn bodies_are_strict() {
    let h = harness(
        Fake::default(),
        Limits {
            max_body_bytes: 256,
            ..Limits::default()
        },
        true,
    )
    .await;
    let p = "/v1/registration/challenge";
    let r = pb(&h, "POST", p, r#"{"v":2,"keys_host":"keys.capcore.dev"}"#).await;
    assert_eq!((r.status, code(&r)), (400, "UnsupportedVersion".into()));
    let rb = keys(
        &h,
        "POST",
        "/v1/rulebooks",
        r#"{"rulebook":{"v":2},"approvals":[]}"#,
    )
    .await;
    assert_eq!((rb.status, code(&rb)), (400, "UnsupportedVersion".into()));
    for body in [
        r#"{"keys_host":"keys.capcore.dev"}"#,
        r#"{"v":1,"keys_host":"keys.capcore.dev","extra":1}"#,
        r#"{"v":1,"keys_host":"a","keys_host":"b"}"#,
        r#"{"v":1,"keys_host":"keys.capcore.dev"} trailing"#,
        r#"{"v":"1","keys_host":"keys.capcore.dev"}"#,
        "not json",
        &format!(r#"{{"v":1,"keys_host":"{}"}}"#, "a".repeat(300)),
    ] {
        let r = pb(&h, "POST", p, body).await;
        assert_eq!((r.status, code(&r)), (400, "Malformed".into()), "{body}");
    }
}

// §12: a pasted secret must never travel back in an error (parse errors would otherwise echo input).
#[tokio::test]
async fn errors_never_echo_input() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    for body in [
        r#"{"v":1,"signed":"SECRET-VALUE-123","pasted":null}"#,
        r#"{"v":1,"keys_host":"keys.capcore.dev","SECRET-VALUE-123":1}"#,
        r#"{"v":1,"keys_host":["SECRET-VALUE-123"]}"#,
    ] {
        for p in ["/v1/statements", "/v1/registration/challenge"] {
            // §71.43: the challenge lives on the PB listener, statements on the keys host.
            let r = if p.contains("challenge") {
                pb(&h, "POST", p, body).await
            } else {
                keys(&h, "POST", p, body).await
            };
            assert_eq!(r.status, 400);
            assert!(!r.body.contains("SECRET-VALUE-123"), "{p}: {}", r.body);
        }
    }
}

// SPEC "The sealed box" (lean surface): the order API exists only on the mutual-TLS listener, and keys-host routes
// never on it. The verified caller reaches the handler.
#[tokio::test]
async fn order_api_only_on_mutual_tls() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let r = keys(&h, "POST", "/v1/orders", &order_body()).await;
    assert_eq!((r.status, code(&r)), (404, "NotFound".into()));
    let r = request(&h, true, "POST", "/v1/orders", Some(BOX), &order_body()).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let resp: OrderResponse = serde_json::from_str(&r.body).unwrap();
    assert!(matches!(resp.outcome, OrderOutcome::Sent { .. }));
    assert_eq!(h.fake.callers.lock().unwrap().as_slice(), [PB.to_string()]);
    for p in ["/", "/.well-known/webauthn", "/.well-known/attestation"] {
        assert_eq!(
            request(&h, true, "GET", p, Some(BOX), "").await.status,
            404,
            "{p}"
        );
    }
}

// FORMATS §14: an order is never abandoned half-way. PB hanging up mid-request does not cancel the order task.
#[tokio::test]
async fn client_disconnect_does_not_cancel_an_order() {
    let h = harness(
        Fake {
            order_delay_ms: 300,
            ..Fake::default()
        },
        Limits::default(),
        true,
    )
    .await;
    let mut s = connect(&h, true).await.unwrap();
    let order = order_body();
    let req = format!(
        "POST /v1/orders HTTP/1.1\r\nHost: {BOX}\r\nContent-Length: {}\r\n\r\n{order}",
        order.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    s.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(s);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        h.fake.order_done.load(Ordering::SeqCst),
        "order task was cancelled by the disconnect"
    );
    assert_eq!(h.fake.orders.load(Ordering::SeqCst), 1);
}

// DoS guard: connections beyond the per-listener cap are closed before the handshake.
#[tokio::test]
async fn connection_cap_is_enforced() {
    let limits = Limits {
        max_connections_keys_page: 1,
        ..Limits::default()
    };
    let h = harness(Fake::default(), limits, true).await;
    let _held = connect(&h, false).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    // §64.10: the slot is taken after the handshake, so the second connection is closed then, before any answer.
    let r = keys(&h, "GET", "/", "").await;
    assert_eq!(
        r.status, 0,
        "second connection should be refused: {}",
        r.head
    );
}

// §64.10: connections stalled in their TLS handshake hold only handshake permits, never connection slots: with one
// connection slot and three stalled raw TCP connections on the orders listener, enrolled PB is still served.
#[tokio::test]
async fn stalled_handshakes_never_take_pb_slots() {
    let limits = Limits {
        max_connections_orders: 1,
        max_handshakes_orders: 4,
        ..Limits::default()
    };
    let h = harness(Fake::default(), limits, true).await;
    let mut stalled = vec![];
    for _ in 0..3 {
        stalled.push(tokio::net::TcpStream::connect(h.pb_addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let r = request(&h, true, "POST", "/v1/orders", Some(BOX), &order_body()).await;
    assert_eq!(r.status, 200, "{}", r.body);
    drop(stalled);
}

// A browser that never sends its request is cut off by the header deadline.
#[tokio::test]
async fn idle_connection_hits_header_timeout() {
    let limits = Limits {
        header_timeout_ms: 200,
        ..Limits::default()
    };
    let h = harness(Fake::default(), limits, true).await;
    let mut s = connect(&h, false).await.unwrap();
    let mut buf = Vec::new();
    let r = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut buf)).await;
    assert!(r.is_ok(), "server kept an idle connection open");
}

/// Send several requests on ONE keep-alive TLS connection; returns their status codes.
async fn statuses_on_one_connection(
    h: &Net,
    pb: bool,
    n: usize,
    method: &str,
    path: &str,
    body: &str,
) -> Vec<u16> {
    let mut s = connect(h, pb).await.unwrap();
    let host = if pb { BOX } else { KEYS_HOST };
    let mut out = Vec::new();
    for _ in 0..n {
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        // Read one response: headers, then Content-Length bytes.
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut byte).await.unwrap();
            buf.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&buf).to_ascii_lowercase();
        let len: usize = head
            .lines()
            .find_map(|l| {
                l.strip_prefix("content-length:")
                    .map(|v| v.trim().parse().unwrap())
            })
            .unwrap_or(0);
        let mut b = vec![0u8; len];
        s.read_exact(&mut b).await.unwrap();
        out.push(head.split(' ').nth(1).unwrap().parse().unwrap());
    }
    out
}

const CHALLENGE: &str = r#"{"v":1,"keys_host":"keys.capcore.dev","pb_user":"pb-user-1"}"#;

// keys-passkeys agreement: at most `challenges_per_connection` challenge requests per TLS connection.
#[tokio::test]
async fn challenge_limit_per_connection() {
    let h = harness(
        Fake::default(),
        Limits {
            challenges_per_connection: 3,
            ..Limits::default()
        },
        true,
    )
    .await;
    let codes =
        statuses_on_one_connection(&h, true, 5, "POST", "/v1/registration/challenge", CHALLENGE)
            .await;
    assert_eq!(codes, vec![200, 200, 200, 503, 503]);
    // A new connection gets its own allowance.
    assert_eq!(
        pb(&h, "POST", "/v1/registration/challenge", CHALLENGE)
            .await
            .status,
        200
    );
}

// keys-passkeys agreement: a global token bucket in front of the challenge store.
#[tokio::test]
async fn challenge_limit_global_bucket() {
    let limits = Limits {
        challenge_rate_per_sec: 1,
        challenge_burst: 2,
        ..Limits::default()
    };
    let h = harness(Fake::default(), limits, true).await;
    let mut codes = Vec::new();
    for _ in 0..4 {
        codes.push(
            pb(&h, "POST", "/v1/registration/challenge", CHALLENGE)
                .await
                .status,
        );
    }
    assert_eq!(codes, vec![200, 200, 503, 503]);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(
        pb(&h, "POST", "/v1/registration/challenge", CHALLENGE)
            .await
            .status,
        200
    );
}

// Detached tasks are capped per surface and the slot is taken before any work; a client that
// hangs up does not free it while its task runs.
#[tokio::test]
async fn detached_tasks_are_capped() {
    let limits = Limits {
        max_detached_orders: 1,
        ..Limits::default()
    };
    let h = harness(
        Fake {
            order_delay_ms: 600,
            ..Fake::default()
        },
        limits,
        true,
    )
    .await;
    let order = order_body();
    let mut s = connect(&h, true).await.unwrap();
    let req = format!(
        "POST /v1/orders HTTP/1.1\r\nHost: {BOX}\r\nContent-Length: {}\r\n\r\n{order}",
        order.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(s); // hang up; the task keeps its slot
    let r = request(&h, true, "POST", "/v1/orders", Some(BOX), &order).await;
    assert_eq!((r.status, code(&r)), (503, "Starting".into()));
    assert_eq!(
        h.fake.orders.load(Ordering::SeqCst),
        0,
        "the refused request did no work"
    );
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(h.fake.orders.load(Ordering::SeqCst), 1);
    assert_eq!(
        request(&h, true, "POST", "/v1/orders", Some(BOX), &order)
            .await
            .status,
        200
    );
}

// FORMATS §23.4: an order task that panicked answers OutcomeUnknown (retry with the same
// request_id), never Starting; so does one still running at the request deadline.
#[tokio::test]
async fn lost_or_late_order_is_outcome_unknown() {
    let h = harness(
        Fake {
            order_panics: true,
            ..Fake::default()
        },
        Limits::default(),
        true,
    )
    .await;
    let r = request(&h, true, "POST", "/v1/orders", Some(BOX), &order_body()).await;
    assert_eq!((r.status, code(&r)), (503, "OutcomeUnknown".into()));

    let limits = Limits {
        request_timeout_ms: 200,
        ..Limits::default()
    };
    let h = harness(
        Fake {
            order_delay_ms: 600,
            ..Fake::default()
        },
        limits,
        true,
    )
    .await;
    let r = request(&h, true, "POST", "/v1/orders", Some(BOX), &order_body()).await;
    assert_eq!((r.status, code(&r)), (503, "OutcomeUnknown".into()));
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        h.fake.order_done.load(Ordering::SeqCst),
        "the order kept running past the caller's deadline"
    );
}

// A body that never fully arrives is cut off at request_timeout.
#[tokio::test]
async fn slow_body_hits_request_timeout() {
    let limits = Limits {
        request_timeout_ms: 200,
        ..Limits::default()
    };
    let h = harness(Fake::default(), limits, true).await;
    let mut s = connect(&h, false).await.unwrap();
    let head = format!(
        "POST /v1/statements HTTP/1.1\r\nHost: {KEYS_HOST}\r\nContent-Length: 100\r\n\r\n{{\"v\":1"
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 400"), "{text}");
    assert!(text.contains("body not received in time"));
}

// Concurrent attestations are capped (each one asks the NSM).
#[tokio::test]
async fn attestation_concurrency_is_capped() {
    let limits = Limits {
        attestation_concurrency: 1,
        ..Limits::default()
    };
    let h = harness(
        Fake {
            attestation_delay_ms: 400,
            ..Fake::default()
        },
        limits,
        true,
    )
    .await;
    let path = format!(
        "/.well-known/attestation?nonce={}",
        B64u::encode(&[1; 32]).0
    );
    let (a, b) = tokio::join!(keys(&h, "GET", &path, ""), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        keys(&h, "GET", &path, "").await
    });
    assert_eq!((a.status, b.status), (200, 503));
}

// CORP and Permissions-Policy on the keys host, except CORP on the related-origins file.
#[tokio::test]
async fn keys_host_isolation_headers() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let page = keys(&h, "GET", "/", "").await;
    assert!(page
        .head
        .contains("cross-origin-resource-policy: same-origin"));
    assert!(page
        .head
        .contains("permissions-policy: publickey-credentials-get=(self)"));
    let wk = keys(&h, "GET", "/.well-known/webauthn", "").await;
    assert!(!wk.head.contains("cross-origin-resource-policy"));
    let pb = request(&h, true, "GET", "/", Some(BOX), "").await;
    assert!(
        !pb.head.contains("permissions-policy"),
        "browser headers only on the keys host"
    );
}

// FORMATS §12: a dependency the order path cannot reach answers 503 with its code.
#[tokio::test]
async fn dependency_errors_are_503_with_their_code() {
    for c in [
        ApiErrorCode::S3Unavailable,
        ApiErrorCode::LedgerUnavailable,
        ApiErrorCode::KmsUnavailable,
    ] {
        let h = harness(
            Fake {
                order_error: Some(c),
                ..Fake::default()
            },
            Limits::default(),
            true,
        )
        .await;
        let r = request(&h, true, "POST", "/v1/orders", Some(BOX), &order_body()).await;
        assert_eq!((r.status, code(&r)), (503, format!("{c:?}")));
    }
}

// DOS + §64.10: a handshake permit held by a peer that never handshakes is released at the handshake deadline;
// listeners' pools are independent (the keys page full does not block PB).
#[tokio::test]
async fn connection_slots_are_released_and_independent() {
    let limits = Limits {
        max_handshakes_keys_page: 1,
        handshake_timeout_ms: 200,
        ..Limits::default()
    };
    let h = harness(Fake::default(), limits, true).await;
    let idle = tokio::net::TcpStream::connect(h.keys_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        connect(&h, false).await.is_err(),
        "slot taken by the idle peer"
    );
    assert_eq!(
        request(&h, true, "POST", "/v1/orders", Some(BOX), &order_body())
            .await
            .status,
        200
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    let held = connect(&h, false)
        .await
        .expect("slot released after the handshake deadline");
    drop(held);
    drop(idle);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(keys(&h, "GET", "/", "").await.status, 200);
}

// Keys host: only port 443 may follow the host name.
#[tokio::test]
async fn host_with_other_port_is_refused() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let r = request(&h, false, "GET", "/", Some("keys.capcore.dev:8443"), "").await;
    assert_eq!((r.status, code(&r)), (400, "Malformed".into()));
}

// DOS: request headers are capped at 16 KiB.
#[tokio::test]
async fn oversized_headers_are_refused() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let mut s = connect(&h, false).await.unwrap();
    let big = "a".repeat(20 * 1024);
    let req =
        format!("GET / HTTP/1.1\r\nHost: {KEYS_HOST}\r\nX-Big: {big}\r\nConnection: close\r\n\r\n");
    let _ = s.write_all(req.as_bytes()).await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out);
    assert!(!text.starts_with("HTTP/1.1 200"), "{:.80}", text);
}

// DOS: a keep-alive connection is closed at the connection lifetime even if it stays active.
#[tokio::test]
async fn connection_lifetime_is_enforced() {
    let limits = Limits {
        connection_lifetime_ms: 300,
        ..Limits::default()
    };
    let h = harness(Fake::default(), limits, true).await;
    let mut s = connect(&h, false).await.unwrap();
    let req = format!("GET / HTTP/1.1\r\nHost: {KEYS_HOST}\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = s.write_all(req.as_bytes()).await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out);
    assert_eq!(
        text.matches("HTTP/1.1 200").count(),
        1,
        "second request on an expired connection: {text:.200}"
    );
}

const STATEMENT_VECTOR: &str = include_str!("../../pb-formats/vectors/statement.connect_key.json");

/// A well-formed SubmitStatement (the signature is not checked at this layer) with the given body.
fn submit_statement_with(body: serde_json::Value) -> String {
    let v: serde_json::Value = serde_json::from_str(STATEMENT_VECTOR).unwrap();
    let mut statement: serde_json::Value =
        serde_json::from_str(v["canonical"].as_str().unwrap()).unwrap();
    statement["body"] = body;
    serde_json::json!({
        "v": 1,
        "signed": {
            "statement": statement,
            "assertion": {
                "credential_id": B64u::encode(b"cred").0,
                "authenticator_data": B64u::encode(b"ad").0,
                "client_data_json": B64u::encode(b"{}").0,
                "signature": B64u::encode(b"sig").0,
                "user_handle": null
            }
        },
        "pasted": null
    })
    .to_string()
}

// FORMATS §35.4: a rule_book_version statement POSTed to /v1/statements is 400 Malformed before any signature or
// origin check (the handler is never reached); other kinds are handed to the handler.
#[tokio::test]
async fn rulebook_statement_on_statements_route_is_malformed() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let rb = submit_statement_with(serde_json::json!({
        "kind": "rule_book_version",
        "tenant": null,
        "version": 1,
        "rulebook_hash": Hash32::of(b"rb").0
    }));
    let r = keys(&h, "POST", "/v1/statements", &rb).await;
    assert_eq!(
        (r.status, code(&r)),
        (400, "Malformed".into()),
        "{}",
        r.body
    );
    assert_eq!(h.fake.statements.load(Ordering::SeqCst), 0);

    let v: serde_json::Value = serde_json::from_str(STATEMENT_VECTOR).unwrap();
    let original: serde_json::Value =
        serde_json::from_str(v["canonical"].as_str().unwrap()).unwrap();
    let ok = submit_statement_with(original["body"].clone());
    assert_eq!(keys(&h, "POST", "/v1/statements", &ok).await.status, 200);
    assert_eq!(h.fake.statements.load(Ordering::SeqCst), 1);
}

// FORMATS §43.6:the AWS settings read-out takes one 32-byte nonce, shares the NSM cap with
// attestation, and is served only from a passing report (else 503).
#[tokio::test]
async fn aws_settings_readout() {
    let good = B64u::encode(&[3; 32]).0;
    let h = harness(
        Fake {
            aws_settings_passing: true,
            ..Fake::default()
        },
        Limits::default(),
        true,
    )
    .await;
    let r = keys(
        &h,
        "GET",
        &format!("/.well-known/aws-settings?nonce={good}"),
        "",
    )
    .await;
    assert_eq!(r.status, 200);
    let a: AwsSettingsReadout = serde_json::from_str(&r.body).unwrap();
    assert_eq!(a.nonce.0, good);
    let r = keys(&h, "GET", "/.well-known/aws-settings?nonce=short", "").await;
    assert_eq!((r.status, code(&r)), (400, "Malformed".into()));
    let r = request(
        &h,
        true,
        "GET",
        &format!("/.well-known/aws-settings?nonce={good}"),
        Some(BOX),
        "",
    )
    .await;
    assert_eq!(r.status, 404, "keys host only");

    let h = harness(Fake::default(), Limits::default(), true).await;
    let r = keys(
        &h,
        "GET",
        &format!("/.well-known/aws-settings?nonce={good}"),
        "",
    )
    .await;
    assert_eq!((r.status, code(&r)), (503, "Starting".into()));
}

// FORMATS §43.6: the AWS settings read-out shares the NSM cap with attestation.
#[tokio::test]
async fn aws_settings_shares_the_attestation_cap() {
    let limits = Limits {
        attestation_concurrency: 1,
        ..Limits::default()
    };
    let h = harness(
        Fake {
            attestation_delay_ms: 400,
            aws_settings_passing: true,
            ..Fake::default()
        },
        limits,
        true,
    )
    .await;
    let n = B64u::encode(&[1; 32]).0;
    let att = format!("/.well-known/attestation?nonce={n}");
    let aws = format!("/.well-known/aws-settings?nonce={n}");
    let (a, b) = tokio::join!(keys(&h, "GET", &att, ""), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        keys(&h, "GET", &aws, "").await
    });
    assert_eq!((a.status, b.status), (200, 503));
}

// FORMATS §1 / §62.1 (contracts-v0.27): an integer beyond ±(2^53 − 1) or a float anywhere in a request is 400 Malformed
// at parse time; nothing reaches the order port (nothing recorded). 2^53 − 1 itself is accepted.
#[tokio::test]
async fn integers_beyond_2_53_and_floats_are_malformed() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let with = |n: &str| {
        let mut v: serde_json::Value = serde_json::from_str(&order_body()).unwrap();
        v["rulebook_version_seen"] = serde_json::from_str(n).unwrap();
        v.to_string()
    };
    for n in ["18446744073709551615", "9007199254740992", "14.5"] {
        let r = request(&h, true, "POST", "/v1/orders", Some(BOX), &with(n)).await;
        assert_eq!((r.status, code(&r)), (400, "Malformed".into()), "{n}");
        assert!(!r.body.contains(n), "no echo of the input");
    }
    assert_eq!(h.fake.orders.load(Ordering::SeqCst), 0, "nothing recorded");
    let r = request(
        &h,
        true,
        "POST",
        "/v1/orders",
        Some(BOX),
        &with("9007199254740991"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(h.fake.orders.load(Ordering::SeqCst), 1);
}

// Condition 3b-1:the box as main.rs wires it (NotWired, never set ready) refuses every API route on both
// surfaces with 503 Starting: nothing is decided, recorded or sent. Second layer: even with readiness opened, NotWired
// answers 503 Starting for every request that reaches it (valid bodies); the others are refused before (400).
#[tokio::test]
async fn not_wired_box_refuses_every_api_route() {
    let h64 = Hash32::of(b"x").0;
    let nonce = B64u::encode(&[1; 32]).0;
    let v: serde_json::Value = serde_json::from_str(STATEMENT_VECTOR).unwrap();
    let original: serde_json::Value =
        serde_json::from_str(v["canonical"].as_str().unwrap()).unwrap();
    let statement = submit_statement_with(original["body"].clone());
    let recovery = format!(r#"{{"v":1,"keys_host":"keys.capcore.dev","identity":"{h64}"}}"#);
    let order = order_body();
    // (PB surface?, method, path, body, reaches the port when ready)
    let routes: Vec<(bool, &str, String, &str, bool)> = vec![
        (true, "POST", "/v1/orders".into(), order.as_str(), true),
        (
            false,
            "GET",
            format!("/.well-known/attestation?nonce={nonce}"),
            "",
            true,
        ),
        (
            false,
            "GET",
            format!("/.well-known/aws-settings?nonce={nonce}"),
            "",
            true,
        ),
        (
            true,
            "POST",
            "/v1/registration/challenge".into(),
            CHALLENGE,
            true,
        ),
        (true, "POST", "/v1/link/challenge".into(), CHALLENGE, true),
        (
            true,
            "POST",
            "/v1/recovery/challenge".into(),
            recovery.as_str(),
            true,
        ),
        (false, "POST", "/v1/link".into(), "{\"v\":1}", false),
        (
            false,
            "POST",
            "/v1/statements".into(),
            statement.as_str(),
            true,
        ),
        (false, "GET", format!("/v1/identities/{h64}"), "", true),
        (false, "GET", format!("/v1/keys/{h64}"), "", true),
        (
            false,
            "GET",
            format!("/v1/tenants/{h64}/enforced"),
            "",
            true,
        ),
        (false, "POST", "/v1/registration".into(), "{\"v\":1}", false),
        (false, "POST", "/v1/rulebooks".into(), "{\"v\":1}", false),
        (false, "POST", "/v1/recovery".into(), "{\"v\":1}", false),
    ];
    for ready in [false, true] {
        let (net, _app) = serve_api(NotWired, Limits::default(), ready).await;
        for (pb, method, path, body, reaches) in &routes {
            let host = if *pb { BOX } else { KEYS_HOST };
            let r = request(&net, *pb, method, path, Some(host), body).await;
            let want = if !ready || *reaches {
                (503, "Starting".to_string())
            } else {
                (400, "Malformed".to_string())
            };
            assert_eq!(
                (r.status, code(&r)),
                want,
                "ready={ready} {method} {path}: {}",
                r.body
            );
        }
    }
}

/// POST the vector order as PB; 0 when the box refuses the caller during or right after the handshake.
async fn pb_order_status(h: &Net) -> u16 {
    let Ok(mut s) = connect(h, true).await else {
        return 0;
    };
    let body = order_body();
    let req = format!("POST /v1/orders HTTP/1.1\r\nHost: {BOX}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    if s.write_all(req.as_bytes()).await.is_err() {
        return 0;
    }
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    String::from_utf8_lossy(&out)
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

// FORMATS §47/§64.2, through box-main's real TrustedTlsTime: trusted time is the last AWS Date, so
// it lags. An OpenBao PB certificate (notBefore backdated 30 s) issued after that reply is accepted while the lag is
// within MTLS_TIME_LEAD + 30 s; the lead is bounded (a lag of 100 s is not covered); and a host that winds the enclave
// clock back cannot revive a certificate that trusted time says has expired. Together these pin the lead to
// [30 s, 70 s) and its sign (ahead of trusted time, never behind); tls_clocks only checks `T + MTLS_TIME_LEAD`
// against itself.
#[tokio::test]
async fn pb_certificates_are_judged_by_trusted_time_plus_the_lead() {
    use box_main::trusted_time::{TrustedClock, TrustedTlsTime};
    let sys_ms = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    for (trusted_lag_s, accepted, why) in [
        (60, true, "issued after the last AWS reply, inside the lead"),
        (100, false, "lag beyond lead + 30 s: not yet valid"),
        (
            -7_200,
            false,
            "trusted time 2 h ahead of the enclave clock: expired",
        ),
    ] {
        let clock = TrustedClock::new();
        clock.observe_ms(sys_ms - trusted_lag_s * 1000);
        let (net, _) = serve_api_at(
            FakeApi(Arc::new(Fake::default())),
            Limits::default(),
            true,
            Arc::new(TrustedTlsTime(clock)),
        )
        .await;
        let status = pb_order_status(&net).await;
        assert_eq!(status == 200, accepted, "{why}: status {status}");
    }
    // No trusted time yet: every PB handshake fails (§64.2).
    let (net, _) = serve_api_at(
        FakeApi(Arc::new(Fake::default())),
        Limits::default(),
        true,
        Arc::new(TrustedTlsTime(TrustedClock::new())),
    )
    .await;
    assert_eq!(pb_order_status(&net).await, 0);
}

// §64.10: the handshake permit is returned when the handshake ends; an established connection holds only its
// connection slot. With ONE handshake permit and room for four connections, a held connection never blocks the next
// (stalled_handshakes_never_take_pb_slots cannot see a permit kept for the connection's lifetime).
#[tokio::test]
async fn established_connections_hold_no_handshake_permit() {
    let limits = Limits {
        max_handshakes_keys_page: 1,
        max_connections_keys_page: 4,
        ..Limits::default()
    };
    let h = harness(Fake::default(), limits, true).await;
    let _held = connect(&h, false).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(keys(&h, "GET", "/", "").await.status, 200);
}

// The keys page reads PB's link-handoff callback URLs from the image config, served before the box is ready.
//
#[tokio::test]
async fn keys_page_settings_serve_the_configured_link_callbacks() {
    let h = harness(Fake::default(), Limits::default(), false).await;
    let r = keys(&h, "GET", "/.well-known/keys-page", "").await;
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(v["link_callbacks"], serde_json::json!([]));
    assert_eq!(v["door_ips"], serde_json::json!([]));
    assert!(
        v.get("ledger_root_key_pin").is_none(),
        "no pin until configured"
    );
    let pin: pb_formats::ledger::LedgerRootKeyPin =
        serde_json::from_str(include_str!("../../../release/ledger-root-key.dev.json")).unwrap();
    h.app.wire_keys_page(
        &["https://pb.example.com/box-link/callback".to_string()],
        &["203.0.113.10".to_string()],
        Some(&pin),
        [
            Some("https://ledger.example.com/explorer/epoch/"),
            Some("https://amoy.polygonscan.com/tx/"),
        ],
    );
    let r = keys(&h, "GET", "/.well-known/keys-page", "").await;
    let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(
        v["link_callbacks"],
        serde_json::json!(["https://pb.example.com/box-link/callback"])
    );
    // The door's egress addresses from the measured config (§52.7), for the connect form's IP-lock line.
    assert_eq!(v["door_ips"], serde_json::json!(["203.0.113.10"]));
    // FORMATS 71.146: the configured ledger root-key pin, exactly as configured, for the My events checks.
    assert_eq!(
        v["ledger_root_key_pin"],
        serde_json::to_value(&pin).unwrap()
    );
    // 71.146 (f8a7362): the explorer and anchor-tx link prefixes, as configured.
    assert_eq!(
        v["ledger_explorer_base"],
        "https://ledger.example.com/explorer/epoch/"
    );
    assert_eq!(
        v["ledger_anchor_tx_base"],
        "https://amoy.polygonscan.com/tx/"
    );
    assert_eq!(
        keys(&h, "POST", "/.well-known/keys-page", "").await.status,
        405
    );
}

// FORMATS §71.146: a read_my_events statement POSTed to /v1/statements is 400 Malformed by structure, before any
// signature check (the handler is never reached). The other direction (a connect_key on /v1/my-events) is refused by
// keys-passkeys' verify_read_my_events and box-main's verify_read (same answer as any refusal).
#[tokio::test]
async fn read_statement_on_statements_route_is_malformed() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let read = submit_statement_with(serde_json::json!({
        "kind": "read_my_events",
        "challenge": pb_formats::B64u::encode(&[1u8; 32]).0,
        "reader_pub": pb_formats::B64u::encode(&[7u8; 32]).0
    }));
    let r = keys(&h, "POST", "/v1/statements", &read).await;
    assert_eq!(
        (r.status, code(&r)),
        (400, "Malformed".into()),
        "{}",
        r.body
    );
    assert_eq!(h.fake.statements.load(Ordering::SeqCst), 0);
}

// FORMATS §71.149: a page cursor naming a stream twice is refused by the strict body parse (400 Malformed), before
// any signature check: a map in the signed statement can't silently keep one of two values.
#[tokio::test]
async fn my_events_cursor_with_a_duplicate_stream_is_malformed() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let stream = format!("identity:{}", "c".repeat(64));
    let mut body: serde_json::Value =
        serde_json::from_str(&submit_statement_with(serde_json::json!({
            "kind": "read_my_events",
            "challenge": pb_formats::B64u::encode(&[1u8; 32]).0,
            "reader_pub": pb_formats::B64u::encode(&[7u8; 32]).0,
            "before": { stream.clone(): 3 }
        })))
        .unwrap();
    body.as_object_mut().unwrap().remove("pasted");
    let once = body.to_string();
    let twice = once.replacen(
        &format!("\"{stream}\":3"),
        &format!("\"{stream}\":3,\"{stream}\":9"),
        1,
    );
    assert_ne!(once, twice);
    let r = keys(&h, "POST", "/v1/my-events", &twice).await;
    assert_eq!(
        (r.status, code(&r)),
        (400, "Malformed".into()),
        "{}",
        r.body
    );
}

// ---- GET /v1/keys-hosts (FORMATS §5 item 5) ----

// "`GET /v1/keys-hosts` is served on the PB mTLS listener only. It answers `api::KeysHostsResponse { keys_hosts:
// [string] }`, exactly `BoxConfig.keys_hosts` in config order, with no other field": 200, the exact body, config order
// kept, and served while the box is still starting (the body comes from the measured config).
#[tokio::test]
async fn formats_5_5_pb_get_answers_the_config_keys_hosts_in_order() {
    for ready in [false, true] {
        let h = harness(Fake::default(), Limits::default(), ready).await;
        let r = pb(&h, "GET", "/v1/keys-hosts", "").await;
        assert_eq!(r.status, 200, "ready={ready}: {}", r.body);
        assert!(
            r.head.contains("content-type: application/json"),
            "{}",
            r.head
        );
        assert!(r.head.contains("cache-control: no-store"), "{}", r.head);
        assert_eq!(
            r.body,
            r#"{"keys_hosts":["keys.tenant-c.example","keys.capcore.dev","keys.b.example"]}"#
        );
        let back: KeysHostsResponse = serde_json::from_str(&r.body).unwrap();
        assert_eq!(back.keys_hosts, KEYS_HOSTS.map(String::from));
        let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 1, "no other field");
    }
}

// "any other method 405 ... There is no write route."
#[tokio::test]
async fn formats_5_5_pb_other_methods_are_405() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    for m in ["POST", "PUT", "DELETE", "PATCH"] {
        let r = pb(
            &h,
            m,
            "/v1/keys-hosts",
            r#"{"keys_hosts":["evil.example"]}"#,
        )
        .await;
        assert_eq!(r.status, 405, "{m}: {}", r.body);
    }
    // Nothing was written: the answer is unchanged.
    let r = pb(&h, "GET", "/v1/keys-hosts", "").await;
    let back: KeysHostsResponse = serde_json::from_str(&r.body).unwrap();
    assert_eq!(back.keys_hosts, KEYS_HOSTS.map(String::from));
}

// "The same path on the keys-host surface answers 404" (any method).
#[tokio::test]
async fn formats_5_5_keys_host_answers_404() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    for m in ["GET", "POST"] {
        let r = keys(&h, m, "/v1/keys-hosts", "").await;
        assert_eq!((r.status, code(&r)), (404, "NotFound".into()), "{m}");
        assert!(!r.body.contains("keys.tenant-c.example"), "{m}");
    }
}

/// GET /v1/keys-hosts on the PB listener presenting `client` (None: no certificate); 0 when the box refuses the
/// caller during or right after the handshake.
async fn pb_keys_hosts_with(
    h: &Net,
    client: Option<&(CertificateDer<'static>, Vec<u8>)>,
) -> (u16, String) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(h.ca.cert.clone()).unwrap();
    let b = rustls::ClientConfig::builder_with_provider(tls::pq_only_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
    let cfg = match client {
        Some((c, k)) => b.with_client_auth_cert(vec![c.clone()], key(k)).unwrap(),
        None => b.with_no_client_auth(),
    };
    let Ok(tcp) = tokio::net::TcpStream::connect(h.pb_addr).await else {
        return (0, String::new());
    };
    let Ok(mut s) = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from(BOX).unwrap(), tcp)
        .await
    else {
        return (0, String::new());
    };
    let req = format!("GET /v1/keys-hosts HTTP/1.1\r\nHost: {BOX}\r\nConnection: close\r\n\r\n");
    if s.write_all(req.as_bytes()).await.is_err() {
        return (0, String::new());
    }
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    let text = String::from_utf8_lossy(&out).into_owned();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, text)
}

// "a non-PB client certificate is refused by the listener": no certificate, a certificate from another CA, and a
// certificate from the right CA naming another caller never get the list.
#[tokio::test]
async fn formats_5_5_non_pb_client_certificate_is_refused() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    assert_eq!(pb_keys_hosts_with(&h, Some(&h.pb_cert)).await.0, 200);
    let other_ca = Ca::new().leaf(PB, ExtendedKeyUsagePurpose::ClientAuth);
    let other_name =
        h.ca.leaf("not-pb.pb-local", ExtendedKeyUsagePurpose::ClientAuth);
    for (why, client) in [
        ("no certificate", None),
        ("another CA", Some(&other_ca)),
        ("not an enrolled PB caller", Some(&other_name)),
    ] {
        let (status, text) = pb_keys_hosts_with(&h, client).await;
        assert_eq!(status, 0, "{why}: {text}");
        assert!(!text.contains("keys.tenant-c.example"), "{why}");
    }
}
