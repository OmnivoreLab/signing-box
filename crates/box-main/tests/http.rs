//! box-main's HTTP layer over real box-transport TLS (loopback TCP, always compiled), with a fake API behind it.
//! Rules: pb-formats `api.rs` status codes, related origins, orders (an order is never
//! abandoned half-way), and the sealed box's lean surface (order API only on mutual TLS).

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use box_main::config::Limits;
use box_main::entry::{BROWSER_COOKIE, THEME_COOKIE, VISIT_COOKIE};
use box_main::http::{serve, App};
use box_main::ports::{api_error, ApiResult, BoxApi, IntegrationsFor, NotWired, StaticAsset};
use box_main::routes::Surface;
use box_transport::identity::{CertSlot, TlsIdentity};
use box_transport::listen::{BindAddr, Handshaker, Listener};
use box_transport::peer::{CallerPolicy, PeerIdentity};
use box_transport::tls;
use pb_formats::api::*;
use pb_formats::attestation::{AttestationResponse, AwsSettingsBody, AwsSettingsReadout};
use pb_formats::identity::{IdentityRecord, IdentityRegistration, RecoveryRequest};
use pb_formats::keys::KeyRecord;
use pb_formats::order::{
    ChangeAction, OrderChange, OrderIdKind, OrderOutcome, OrderRequest, OrderResponse, OrderType,
    Side,
};
use pb_formats::record::BoxRecord;
use pb_formats::rulebook::RuleBookFile;
use pb_formats::{B64u, Decimal, Exchange, Hash32, FORMAT_VERSION};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const KEYS_HOST: &str = "keys.example.org";
/// The config's `keys_hosts`, deliberately not sorted (config order is kept).
const KEYS_HOSTS: [&str; 3] = [
    "keys.tenant-c.example",
    "keys.example.org",
    "keys.b.example",
];
const PB: &str = "pb-api.pb-tests";
const BOX: &str = "box.pb-tests";
/// The canary client's certificate name.
const CANARY: &str = "canary.pb-tests";
const ORDER_VECTOR: &str = include_str!("../../pb-formats/vectors/order.request.json");

/// The canonical OrderRequest from the pb-formats vector.
fn order_body() -> String {
    let v: serde_json::Value = serde_json::from_str(ORDER_VECTOR).unwrap();
    v["canonical"].as_str().unwrap().to_owned()
}

const CANCEL_ID: &str = "019afc3e-0000-7000-8000-000000000002";
const AMEND_ID: &str = "019afc3e-0000-7000-8000-000000000003";

/// A CancelRequest for an order of the vector's tenant and key.
fn cancel_body() -> String {
    let order: serde_json::Value = serde_json::from_str(&order_body()).unwrap();
    serde_json::json!({
        "v": 1,
        "request_id": CANCEL_ID,
        "tenant": order["tenant"],
        "key_ref": order["key_ref"],
        "rulebook_version_seen": 14,
        "exchange": "bybit",
        "symbol": "linear:BTCUSDT",
        "exchange_order_id": "ex-7",
        "kind": "trigger",
    })
    .to_string()
}

/// An AmendRequest for an order of the vector's tenant and key.
fn amend_body() -> String {
    let mut v: serde_json::Value = serde_json::from_str(&cancel_body()).unwrap();
    v["request_id"] = AMEND_ID.into();
    v["kind"] = "order".into();
    v["qty"] = "0.02".into();
    v["price"] = "63000".into();
    v.to_string()
}

/// Every order route with a body it accepts.
fn order_routes() -> [(&'static str, String); 3] {
    [
        ("/v1/orders", order_body()),
        ("/v1/orders/cancel", cancel_body()),
        ("/v1/orders/amend", amend_body()),
    ]
}

/// `body` with `field` set to `value`.
fn with_field(body: &str, field: &str, value: serde_json::Value) -> String {
    let mut v: serde_json::Value = serde_json::from_str(body).unwrap();
    v[field] = value;
    v.to_string()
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
    /// Every order the API was given.
    order_requests: Mutex<Vec<OrderRequest>>,
    /// The fund of every integrations read.
    integration_reads: Mutex<Vec<IntegrationsFor>>,
    integrations_error: Option<ApiErrorCode>,
    callers: Mutex<Vec<String>>,
    /// The key records the API has, by key_ref (none: every key is NotFound).
    keys: Mutex<std::collections::HashMap<String, KeyRecord>>,
    /// The approvers of each fund's CURRENT enforced rule book, by tenant (absent: no rule book in force here).
    approvers: Mutex<std::collections::HashMap<String, Vec<String>>>,
    /// Every key_ref the API was asked for.
    key_reads: Mutex<Vec<String>>,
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
    async fn key(&self, k: Hash32) -> ApiResult<KeyRecord> {
        self.key_reads.lock().unwrap().push(k.0.clone());
        let found = self.keys.lock().unwrap().get(&k.0).cloned();
        found.ok_or_else(|| api_error(ApiErrorCode::NotFound, "no such key"))
    }
    async fn approvers(&self, tenant: Hash32) -> Option<Vec<Hash32>> {
        let found = self.approvers.lock().unwrap().get(&tenant.0).cloned();
        found.map(|ids| ids.into_iter().map(Hash32).collect())
    }
    async fn enforced(&self, _: Hash32) -> ApiResult<BoxRecord> {
        Err(api_error(ApiErrorCode::NotFound, "none"))
    }
    async fn integrations(&self, r#for: IntegrationsFor) -> ApiResult<IntegrationsResponse> {
        self.integration_reads.lock().unwrap().push(r#for);
        if let Some(code) = self.integrations_error {
            return Err(api_error(code, "scripted"));
        }
        Ok(IntegrationsResponse::new(vec![IntegrationNow {
            exchange: Exchange::Bybit,
            hosts: vec!["api.bybit.com".into()],
        }]))
    }
    async fn order(&self, caller: PeerIdentity, req: OrderRequest) -> ApiResult<OrderResponse> {
        self.callers.lock().unwrap().push(caller.matched_name);
        self.order_requests.lock().unwrap().push(req.clone());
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
        self.leaf_valid(&[name], eku, -30, 3600 - 30)
    }
    /// A leaf for `names`, valid from `from_s` to `to_s` seconds from now.
    fn leaf_valid(
        &self,
        names: &[&str],
        eku: ExtendedKeyUsagePurpose,
        from_s: i64,
        to_s: i64,
    ) -> (CertificateDer<'static>, Vec<u8>) {
        let key = KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let mut p = CertificateParams::new(names).unwrap();
        p.extended_key_usages = vec![eku];
        let now = time::OffsetDateTime::now_utc();
        p.not_before = now + time::Duration::seconds(from_s);
        p.not_after = now + time::Duration::seconds(to_s);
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

/// As [`serve_api`], with PB callers' certificates judged by `time` (production: `TrustedTlsTime`).
async fn serve_api_at<A: BoxApi>(
    api: A,
    limits: Limits,
    ready: bool,
    time: Arc<dyn rustls::time_provider::TimeProvider>,
) -> (Net, Arc<App<A>>) {
    serve_api_for(api, limits, ready, time, Some(CANARY)).await
}

/// As [`serve_api_at`], admitting `canary` as the canary client (None: none configured).
async fn serve_api_for<A: BoxApi>(
    api: A,
    limits: Limits,
    ready: bool,
    time: Arc<dyn rustls::time_provider::TimeProvider>,
    canary: Option<&str>,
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
        &["https://docs.example.org".to_string()],
        &KEYS_HOSTS.map(String::from),
        &limits,
    );
    app.wire_canary_identities(vec![canary_identity()]);
    if ready {
        app.set_ready();
    }
    let (kl, keys_addr) = tcp_listener().await;
    let (pl, pb_addr) = tcp_listener().await;
    let browser = Handshaker::browser(tls::browser_server_config(keys_slot).unwrap());
    let policy = CallerPolicy::new(vec![ca.cert.clone()], vec![PB.into()])
        .with_canary(canary.map(String::from));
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
    raw_head: String,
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
    request_with(h, pb, method, path, host, "", body).await
}

async fn request_with(
    h: &Net,
    pb: bool,
    method: &str,
    path: &str,
    host: Option<&str>,
    extra: &str,
    body: &str,
) -> Resp {
    let mut s = connect(h, pb).await.unwrap();
    let host_line = host.map(|h| format!("Host: {h}\r\n")).unwrap_or_default();
    let req = format!("{method} {path} HTTP/1.1\r\n{host_line}{extra}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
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
        raw_head: head.to_owned(),
        head: head.to_ascii_lowercase(),
        body: body.to_owned(),
    }
}

/// A request from a browser on a visit, started the only way there is: through PB.
async fn keys(h: &Net, method: &str, path: &str, body: &str) -> Resp {
    let visit = enter(h).await;
    browser(h, method, path, &visit, body).await
}

/// A request from a browser with exactly these cookies (`""`: none, a stranger), sent by the keys page's own
/// script: same origin, JSON (`request_with`'s Content-Type).
async fn browser(h: &Net, method: &str, path: &str, cookies: &str, body: &str) -> Resp {
    let extra = if cookies.is_empty() {
        String::new()
    } else {
        format!("Cookie: {cookies}\r\n")
    };
    request_with(
        h,
        false,
        method,
        path,
        Some(KEYS_HOST),
        &format!("Sec-Fetch-Site: same-origin\r\n{extra}"),
        body,
    )
    .await
}

/// The `name=value` a response sets for cookie `name`.
fn set(r: &Resp, name: &str) -> String {
    r.raw_head
        .lines()
        .filter_map(|l| l.split_once(": "))
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, v)| v.split(';').next())
        .find(|v| v.starts_with(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no {name} in {}", r.raw_head))
        .to_owned()
}

fn location(r: &Resp) -> String {
    r.raw_head
        .lines()
        .find_map(|l| {
            l.split_once(": ")
                .filter(|(k, _)| k.eq_ignore_ascii_case("location"))
        })
        .map(|(_, v)| v.to_owned())
        .unwrap_or_default()
}

const FRESH: [u8; 32] = [0x42; 32];

/// The entry cookie of a browser, as it would send it.
fn entry_cookie(b: &[u8; 32]) -> String {
    format!("{BROWSER_COOKIE}={}", B64u::encode(b).0)
}

/// PB asks for a ticket for the browser whose cookie is `b`.
async fn ticket(h: &Net, b: &[u8; 32]) -> String {
    let body = format!(
        r#"{{"browser":"{}","keys_host":"{KEYS_HOST}","v":1}}"#,
        B64u::encode(&Sha256::digest(b)).0
    );
    let r = pb(h, "POST", "/v1/page-entry", &body).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let e: PageEntry = serde_json::from_str(&r.body).unwrap();
    assert_eq!(e.expires_in_s, 120);
    e.ticket.0
}

/// A new visit's cookie.
async fn enter(h: &Net) -> String {
    let t = ticket(h, &FRESH).await;
    let r = hand_over(h, &entry_cookie(&FRESH), &t, "null").await;
    assert_eq!((r.status, r.body.as_str()), (204, ""), "{}", r.head);
    set(&r, VISIT_COOKIE)
}

/// What the entry page's script sends.
async fn hand_over(h: &Net, cookies: &str, ticket: &str, theme: &str) -> Resp {
    let body = format!(r#"{{"ticket":"{ticket}","theme":{theme}}}"#);
    browser(h, "POST", "/enter", cookies, &body).await
}

/// A request on the PB mTLS listener (challenges live there).
async fn pb(h: &Net, method: &str, path: &str, body: &str) -> Resp {
    request(h, true, method, path, Some(BOX), body).await
}

fn code(r: &Resp) -> String {
    serde_json::from_str::<ApiError>(&r.body)
        .map(|e| format!("{:?}", e.code))
        .unwrap_or_else(|_| format!("<not ApiError: {}>", r.body))
}

// While starting, every API route answers 503 Starting; the static well-known file is still served.
#[tokio::test]
async fn starting_box_answers_503_but_serves_well_known() {
    let h = harness(Fake::default(), Limits::default(), false).await;
    let r = pb(
        &h,
        "POST",
        "/v1/registration/challenge",
        r#"{"v":1,"keys_host":"keys.example.org","pb_user":"pb-user-1"}"#,
    )
    .await;
    assert_eq!((r.status, code(&r)), (503, "Starting".into()));
    let r = keys(&h, "GET", "/.well-known/webauthn", "").await;
    assert_eq!(r.status, 200);
    let wk: WellKnownWebauthn = serde_json::from_str(&r.body).unwrap();
    assert_eq!(wk.origins, vec!["https://docs.example.org".to_string()]);
    h.app.set_ready();
    let r = pb(
        &h,
        "POST",
        "/v1/registration/challenge",
        r#"{"v":1,"keys_host":"keys.example.org","pb_user":"pb-user-1"}"#,
    )
    .await;
    assert_eq!(r.status, 200);
}

// Status mapping: decided outcomes 200; 404 NotFound; 503 for S3/ledger/KMS unavailable.
#[tokio::test]
async fn status_codes_follow_the_contract() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let id = "0".repeat(64);
    // A record the API doesn't have: 404 NotFound (a key read; identity records are not a keys-host route).
    let r = keys(&h, "GET", &format!("/v1/keys/{id}"), "").await;
    assert_eq!((r.status, code(&r)), (404, "NotFound".into()));
    let r = pb(&h, "GET", &format!("/v1/keys/{id}"), "").await;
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
        Some("docs.example.org"),
        Some("keys.example.org.evil"),
        None,
    ] {
        let r = request(&h, false, "GET", "/", host, "").await;
        assert_eq!((r.status, code(&r)), (400, "Malformed".into()), "{host:?}");
    }
    assert_eq!(
        request(&h, false, "GET", "/", Some("KEYS.example.org:443"), "")
            .await
            .status,
        403,
        "past the host check; refused only as a stranger"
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

// The login authority's attestation is answered while the box is still starting (the first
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

// The attestation endpoint takes exactly one 32-byte base64url nonce.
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

// Version `v` = 1 (unknown v → refuse) and contracts-v0.4 (unknown fields refused); duplicates, trailing data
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
    let r = pb(&h, "POST", p, r#"{"v":2,"keys_host":"keys.example.org"}"#).await;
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
        r#"{"keys_host":"keys.example.org"}"#,
        r#"{"v":1,"keys_host":"keys.example.org","extra":1}"#,
        r#"{"v":1,"keys_host":"a","keys_host":"b"}"#,
        r#"{"v":1,"keys_host":"keys.example.org"} trailing"#,
        r#"{"v":"1","keys_host":"keys.example.org"}"#,
        "not json",
        &format!(r#"{{"v":1,"keys_host":"{}"}}"#, "a".repeat(300)),
    ] {
        let r = pb(&h, "POST", p, body).await;
        assert_eq!((r.status, code(&r)), (400, "Malformed".into()), "{body}");
    }
}

// A pasted secret must never travel back in an error (parse errors would otherwise echo input).
#[tokio::test]
async fn errors_never_echo_input() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    for body in [
        r#"{"v":1,"signed":"SECRET-VALUE-123","pasted":null}"#,
        r#"{"v":1,"keys_host":"keys.example.org","SECRET-VALUE-123":1}"#,
        r#"{"v":1,"keys_host":["SECRET-VALUE-123"]}"#,
    ] {
        for p in ["/v1/statements", "/v1/registration/challenge"] {
            // The challenge lives on the PB listener, statements on the keys host.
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

// The sealed box has a lean surface: the order API exists only on the mutual-TLS listener, and keys-host routes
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

// Cancel and amend exist only where orders do: on the PB listener, and only as POST.
#[tokio::test]
async fn cancel_and_amend_only_as_post_on_the_pb_listener() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    for (path, body) in order_routes() {
        for m in ["POST", "GET"] {
            let r = keys(&h, m, path, &body).await;
            assert_eq!((r.status, code(&r)), (404, "NotFound".into()), "{m} {path}");
        }
        for m in ["GET", "PUT", "DELETE", "PATCH"] {
            let r = pb(&h, m, path, &body).await;
            assert_eq!(r.status, 405, "{m} {path}: {}", r.body);
        }
    }
    for path in ["/v1/orders/", "/v1/orders/cancel/", "/v1/orders/replace"] {
        let r = pb(&h, "POST", path, &cancel_body()).await;
        assert_eq!((r.status, code(&r)), (404, "NotFound".into()), "{path}");
    }
    assert!(h.fake.order_requests.lock().unwrap().is_empty());
}

// Each route takes its own type only, with no unknown field and no missing one.
#[tokio::test]
async fn order_routes_refuse_each_others_bodies_and_unknown_fields() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let routes = order_routes();
    for (i, (path, own)) in routes.iter().enumerate() {
        let mut bad = vec![
            with_field(own, "extra", 1.into()),
            with_field(own, "symbol", serde_json::Value::Null),
            with_field(own, "rulebook_version_seen", 14.5.into()),
        ];
        for (j, (_, other)) in routes.iter().enumerate() {
            if i != j {
                bad.push(other.clone());
            }
        }
        for body in bad {
            let r = pb(&h, "POST", path, &body).await;
            assert_eq!(
                (r.status, code(&r)),
                (400, "Malformed".into()),
                "{path}: {body}"
            );
        }
        let r = pb(&h, "POST", path, &with_field(own, "v", 2.into())).await;
        assert_eq!(
            (r.status, code(&r)),
            (400, "UnsupportedVersion".into()),
            "{path}"
        );
    }
    assert!(h.fake.order_requests.lock().unwrap().is_empty());
}

// `change` is the box's own field: a new order that carries it is refused before the order API. Null is no change.
#[tokio::test]
async fn a_new_order_with_change_is_malformed() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    for action in ["cancel", "amend"] {
        let change =
            serde_json::json!({"action": action, "exchange_order_id": "ex-7", "kind": "order"});
        let body = with_field(&order_body(), "change", change);
        let r = pb(&h, "POST", "/v1/orders", &body).await;
        assert_eq!((r.status, code(&r)), (400, "Malformed".into()), "{action}");
    }
    assert!(h.fake.order_requests.lock().unwrap().is_empty());
    let body = with_field(&order_body(), "change", serde_json::Value::Null);
    let r = pb(&h, "POST", "/v1/orders", &body).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let plain: OrderRequest = serde_json::from_str(&order_body()).unwrap();
    assert_eq!(*h.fake.order_requests.lock().unwrap(), [plain]);
}

// What the order API is given for a cancel and an amend, with the verified caller; the answer names the request.
#[tokio::test]
async fn cancel_and_amend_reach_the_order_api_as_orders() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    for (path, body, id) in [
        ("/v1/orders/cancel", cancel_body(), CANCEL_ID),
        ("/v1/orders/amend", amend_body(), AMEND_ID),
    ] {
        let r = pb(&h, "POST", path, &body).await;
        assert_eq!(r.status, 200, "{path}: {}", r.body);
        let resp: OrderResponse = serde_json::from_str(&r.body).unwrap();
        assert_eq!(resp.request_id, id);
    }
    let order: OrderRequest = serde_json::from_str(&order_body()).unwrap();
    let cancel = OrderRequest {
        v: FORMAT_VERSION,
        request_id: CANCEL_ID.into(),
        tenant: order.tenant,
        key_ref: order.key_ref,
        rulebook_version_seen: 14,
        exchange: Exchange::Bybit,
        symbol: "linear:BTCUSDT".into(),
        side: Side::Buy,
        order_type: OrderType::Market,
        qty: Decimal("0".into()),
        price: None,
        leverage: None,
        reduce_only: false,
        time_in_force: None,
        margin_mode: None,
        trigger: None,
        take_profit: None,
        stop_loss: None,
        change: Some(OrderChange {
            action: ChangeAction::Cancel,
            exchange_order_id: "ex-7".into(),
            kind: OrderIdKind::Trigger,
        }),
    };
    let amend = OrderRequest {
        request_id: AMEND_ID.into(),
        order_type: OrderType::Limit,
        qty: Decimal("0.02".into()),
        price: Some(Decimal("63000".into())),
        change: Some(OrderChange {
            action: ChangeAction::Amend,
            exchange_order_id: "ex-7".into(),
            kind: OrderIdKind::Order,
        }),
        ..cancel.clone()
    };
    assert_eq!(*h.fake.order_requests.lock().unwrap(), [cancel, amend]);
    assert_eq!(
        h.fake.callers.lock().unwrap().as_slice(),
        [PB.to_string(), PB.to_string()]
    );
}

// An order is never abandoned half-way. PB hanging up mid-request does not cancel the order task.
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
    // The slot is taken after the handshake, so the second connection is closed then, before any answer.
    let r = browser(&h, "GET", "/", "", "").await;
    assert_eq!(
        r.status, 0,
        "second connection should be refused: {}",
        r.head
    );
}

// Connections stalled in their TLS handshake hold only handshake permits, never connection slots: with one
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

const CHALLENGE: &str = r#"{"v":1,"keys_host":"keys.example.org","pb_user":"pb-user-1"}"#;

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

// An order task that panicked answers OutcomeUnknown (retry with the same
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
    let visit = enter(&h).await;
    let mut s = connect(&h, false).await.unwrap();
    let head = format!(
        "POST /v1/statements HTTP/1.1\r\nHost: {KEYS_HOST}\r\nCookie: {visit}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{{\"v\":1"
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

// A dependency the order path cannot reach answers 503 with its code.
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

// DOS: a handshake permit held by a peer that never handshakes is released at the handshake deadline;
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
    let r = request(&h, false, "GET", "/", Some("keys.example.org:8443"), "").await;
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
    let req = format!("GET /.well-known/webauthn HTTP/1.1\r\nHost: {KEYS_HOST}\r\n\r\n");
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

// A rule_book_version statement POSTed to /v1/statements is 400 Malformed before any signature or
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

// The AWS settings read-out takes one 32-byte nonce, shares the NSM cap with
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

// The AWS settings read-out shares the NSM cap with attestation.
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

// Strict numbers (contracts-v0.27): an integer beyond ±(2^53 − 1) or a float anywhere in a request is 400 Malformed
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
    let recovery = format!(r#"{{"v":1,"keys_host":"keys.example.org","identity":"{h64}"}}"#);
    let (order, cancel, amend) = (order_body(), cancel_body(), amend_body());
    // (PB surface?, method, path, body, reaches the port when ready)
    let routes: Vec<(bool, &str, String, &str, bool)> = vec![
        (true, "POST", "/v1/orders".into(), order.as_str(), true),
        (
            true,
            "POST",
            "/v1/orders/cancel".into(),
            cancel.as_str(),
            true,
        ),
        (
            true,
            "POST",
            "/v1/orders/amend".into(),
            amend.as_str(),
            true,
        ),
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
        (true, "GET", "/v1/integrations".into(), "", true),
        (false, "GET", format!("/v1/keys/{h64}"), "", true),
        (true, "GET", format!("/v1/keys/{h64}"), "", true),
        // The enforced rule book is read on the PB listener only (not a keys-host route any more).
        (true, "GET", format!("/v1/tenants/{h64}/enforced"), "", true),
        (false, "POST", "/v1/registration".into(), "{\"v\":1}", false),
        (false, "POST", "/v1/rulebooks".into(), "{\"v\":1}", false),
        (false, "POST", "/v1/recovery".into(), "{\"v\":1}", false),
    ];
    for ready in [false, true] {
        let (net, _app) = serve_api(NotWired, Limits::default(), ready).await;
        let visit = enter(&net).await;
        for (pb, method, path, body, reaches) in &routes {
            let r = if *pb {
                request(&net, true, method, path, Some(BOX), body).await
            } else {
                browser(&net, method, path, &visit, body).await
            };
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

// Checked through box-main's real TrustedTlsTime: trusted time is the last AWS Date, so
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
    // No trusted time yet: every PB handshake fails.
    let (net, _) = serve_api_at(
        FakeApi(Arc::new(Fake::default())),
        Limits::default(),
        true,
        Arc::new(TrustedTlsTime(TrustedClock::new())),
    )
    .await;
    assert_eq!(pb_order_status(&net).await, 0);
}

// The handshake permit is returned when the handshake ends; an established connection holds only its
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
    // The door's egress addresses from the measured config, for the connect form's IP-lock line.
    assert_eq!(v["door_ips"], serde_json::json!(["203.0.113.10"]));
    // The configured ledger root-key pin, exactly as configured, for the My events checks.
    assert_eq!(
        v["ledger_root_key_pin"],
        serde_json::to_value(&pin).unwrap()
    );
    // The explorer and anchor-tx link prefixes, as configured.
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

// A read_my_events statement POSTed to /v1/statements is 400 Malformed by structure, before any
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

// A page cursor naming a stream twice is refused by the strict body parse (400 Malformed), before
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

// ---- GET /v1/keys-hosts ----

// "`GET /v1/keys-hosts` is served on the PB mTLS listener only. It answers `api::KeysHostsResponse { keys_hosts:
// [string] }`, exactly `BoxConfig.keys_hosts` in config order, with no other field": 200, the exact body, config order
// kept, and served while the box is still starting (the body comes from the measured config).
#[tokio::test]
async fn pb_get_answers_the_config_keys_hosts_in_order() {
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
            r#"{"keys_hosts":["keys.tenant-c.example","keys.example.org","keys.b.example"]}"#
        );
        let back: KeysHostsResponse = serde_json::from_str(&r.body).unwrap();
        assert_eq!(back.keys_hosts, KEYS_HOSTS.map(String::from));
        let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 1, "no other field");
    }
}

// "any other method 405 ... There is no write route."
#[tokio::test]
async fn pb_other_methods_are_405() {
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
async fn keys_host_answers_404() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    for m in ["GET", "POST"] {
        let r = keys(&h, m, "/v1/keys-hosts", "").await;
        assert_eq!((r.status, code(&r)), (404, "NotFound".into()), "{m}");
        assert!(!r.body.contains("keys.tenant-c.example"), "{m}");
    }
}

/// GET /v1/keys-hosts on the PB listener presenting `client`, as [`pb_request_with`].
async fn pb_keys_hosts_with(
    h: &Net,
    client: Option<&(CertificateDer<'static>, Vec<u8>)>,
) -> (u16, String) {
    as_client(h, client, "GET", "/v1/keys-hosts", "").await
}

/// One request on the mutual-TLS listener presenting `client` (None: no certificate): the status and the whole answer;
/// 0 when the box refuses the caller during or right after the handshake.
async fn as_client(
    h: &Net,
    client: Option<&(CertificateDer<'static>, Vec<u8>)>,
    method: &str,
    path: &str,
    body: &str,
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
    let req = format!("{method} {path} HTTP/1.1\r\nHost: {BOX}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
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
async fn non_pb_client_certificate_is_refused() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    assert_eq!(pb_keys_hosts_with(&h, Some(&h.pb_cert)).await.0, 200);
    let other_ca = Ca::new().leaf(PB, ExtendedKeyUsagePurpose::ClientAuth);
    let other_name =
        h.ca.leaf("not-pb.pb-tests", ExtendedKeyUsagePurpose::ClientAuth);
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

// The order routes need an enrolled PB certificate: without one, or with another caller's, nothing reaches the API.
#[tokio::test]
async fn order_routes_need_the_pb_client_certificate() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let other_name =
        h.ca.leaf("not-pb.pb-tests", ExtendedKeyUsagePurpose::ClientAuth);
    for (path, body) in order_routes() {
        for client in [None, Some(&other_name)] {
            let (status, text) = as_client(&h, client, "POST", path, &body).await;
            assert_eq!(status, 0, "{path}: {text}");
        }
    }
    assert!(h.fake.order_requests.lock().unwrap().is_empty());
    for (path, body) in order_routes() {
        let (status, text) = as_client(&h, Some(&h.pb_cert), "POST", path, &body).await;
        assert_eq!(status, 200, "{path}: {text}");
    }
}

// ---------------------------------------------------------------- the canary client on the mutual-TLS listener

fn canary_identity() -> Hash32 {
    Hash32::of(b"canary identity")
}

fn canary_leaf(h: &Net) -> (CertificateDer<'static>, Vec<u8>) {
    h.ca.leaf(CANARY, ExtendedKeyUsagePurpose::ClientAuth)
}

/// A SubmitStatement of `identity` (the signature is not checked at this layer).
fn statement_of(identity: &Hash32, body: serde_json::Value) -> String {
    let mut v: serde_json::Value = serde_json::from_str(&submit_statement_with(body)).unwrap();
    v["signed"]["statement"]["identity"] = identity.0.clone().into();
    v.to_string()
}

fn pasted_connect() -> serde_json::Value {
    serde_json::json!({
        "kind": "connect_key",
        "exchange": "bybit",
        "intake": "pasted",
        "key_spec": "hmac_sha256",
        "exchange_key_id": "key-1",
        "label": null,
        "canary_role": "W",
        "tenant": Hash32::of(b"fund").0,
        "exchange_host": "api.bybit.com"
    })
}

fn removal() -> serde_json::Value {
    serde_json::json!({ "kind": "remove_key", "key_ref": Hash32::of(b"key").0 })
}

/// The refusal in a 200 answer.
fn refusal_in(answer: &str) -> Option<StatementRefusal> {
    let (_, body) = answer.split_once("\r\n\r\n")?;
    match serde_json::from_str(body).ok()? {
        StatementOutcome::Refused { refusal } => Some(refusal),
        StatementOutcome::Accepted { .. } => None,
    }
}

// The canary's two statements reach the handler (which answers BadSignature here), and nothing else of it does.
#[tokio::test]
async fn canary_client_connects_and_removes_keys() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let canary = canary_leaf(&h);
    for (n, body) in [pasted_connect(), removal()].into_iter().enumerate() {
        let body = statement_of(&canary_identity(), body);
        let (status, answer) = as_client(&h, Some(&canary), "POST", "/v1/statements", &body).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(refusal_in(&answer), Some(StatementRefusal::BadSignature));
        assert_eq!(h.fake.statements.load(Ordering::SeqCst), n + 1);
    }
}

// One request per class of route that is not the canary's, each with a body PB (or a browser) could send: 404, and no
// handler runs.
#[tokio::test]
async fn canary_client_is_refused_every_other_route() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let canary = canary_leaf(&h);
    let h64 = Hash32::of(b"x").0;
    let nonce = B64u::encode(&[1; 32]).0;
    let order = order_body();
    let recovery = format!(r#"{{"v":1,"keys_host":"keys.example.org","identity":"{h64}"}}"#);
    for (class, method, path, body) in [
        ("orders", "POST", "/v1/orders".to_string(), order.as_str()),
        ("cancel", "POST", "/v1/orders/cancel".into(), order.as_str()),
        ("amend", "POST", "/v1/orders/amend".into(), order.as_str()),
        ("rule books", "POST", "/v1/rulebooks".into(), "{}"),
        (
            "registration challenge",
            "POST",
            "/v1/registration/challenge".into(),
            CHALLENGE,
        ),
        (
            "challenge status",
            "POST",
            "/v1/registration/challenge/status".into(),
            "{}",
        ),
        (
            "link challenge",
            "POST",
            "/v1/link/challenge".into(),
            CHALLENGE,
        ),
        (
            "recovery challenge",
            "POST",
            "/v1/recovery/challenge".into(),
            recovery.as_str(),
        ),
        ("registration", "POST", "/v1/registration".into(), "{}"),
        ("link", "POST", "/v1/link".into(), "{}"),
        ("recovery", "POST", "/v1/recovery".into(), "{}"),
        ("events", "POST", "/v1/my-events".into(), "{}"),
        (
            "events challenge",
            "POST",
            "/v1/my-events/challenge".into(),
            "{}",
        ),
        ("a tenant", "GET", format!("/v1/tenants/{h64}/enforced"), ""),
        ("an identity", "GET", format!("/v1/identities/{h64}"), ""),
        ("a key", "GET", format!("/v1/keys/{h64}"), ""),
        ("keys hosts", "GET", "/v1/keys-hosts".into(), ""),
        ("a page entry", "POST", "/v1/page-entry".into(), "{}"),
        ("the entry page", "GET", "/enter".into(), ""),
        ("integrations", "GET", "/v1/integrations".into(), ""),
        (
            "a fund's integrations",
            "GET",
            format!("/v1/integrations?tenant={h64}"),
            "",
        ),
        (
            "attestation",
            "GET",
            format!("/.well-known/attestation?nonce={nonce}"),
            "",
        ),
        ("page", "GET", "/".into(), ""),
        ("unknown", "POST", "/v1/not-a-route-yet".into(), "{}"),
    ] {
        let (status, answer) = as_client(&h, Some(&canary), method, &path, body).await;
        assert_eq!(status, 404, "{class}: {answer}");
        assert!(answer.contains("no such route"), "{class}: {answer}");
    }
    assert_eq!(h.fake.orders.load(Ordering::SeqCst), 0);
    assert_eq!(h.fake.statements.load(Ordering::SeqCst), 0);
    assert!(h.fake.callers.lock().unwrap().is_empty());
    assert!(h.fake.integration_reads.lock().unwrap().is_empty());
}

// The canary's certificate never speaks for a user: any statement of another identity is refused before the handler.
#[tokio::test]
async fn canary_client_with_a_users_identity_is_refused() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let canary = canary_leaf(&h);
    for body in [pasted_connect(), removal()] {
        let body = statement_of(&Hash32::of(b"a user"), body);
        let (status, answer) = as_client(&h, Some(&canary), "POST", "/v1/statements", &body).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(
            refusal_in(&answer),
            Some(StatementRefusal::NotAllowedForIdentity)
        );
    }
    assert_eq!(h.fake.statements.load(Ordering::SeqCst), 0);
}

// Every other kind of statement is refused for the canary identity too.
#[tokio::test]
async fn canary_client_sends_no_other_statement() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let canary = canary_leaf(&h);
    let h64 = Hash32::of(b"x").0;
    let mut own_key = pasted_connect();
    own_key["intake"] = "bring_your_own".into();
    for body in [
        own_key,
        serde_json::json!({ "kind": "attach_to_tenant", "key_ref": h64, "tenant": h64 }),
        serde_json::json!({ "kind": "detach_from_tenant", "key_ref": h64, "tenant": h64 }),
        serde_json::json!({
            "kind": "replace_key", "key_ref": h64, "intake": "pasted",
            "key_spec": "hmac_sha256", "exchange_key_id": "key-2"
        }),
        serde_json::json!({
            "kind": "rule_book_version", "tenant": h64, "version": 2, "rulebook_hash": h64
        }),
        serde_json::json!({ "kind": "remove_passkey", "credential_id": B64u::encode(b"c").0 }),
        serde_json::json!({
            "kind": "read_my_events",
            "challenge": B64u::encode(&[1; 32]).0,
            "reader_pub": B64u::encode(&[2; 32]).0
        }),
    ] {
        let sent = statement_of(&canary_identity(), body.clone());
        let (status, answer) = as_client(&h, Some(&canary), "POST", "/v1/statements", &sent).await;
        assert_eq!(status, 200, "{body}: {answer}");
        assert_eq!(
            refusal_in(&answer),
            Some(StatementRefusal::NotAllowedForIdentity),
            "{body}"
        );
    }
    assert_eq!(h.fake.statements.load(Ordering::SeqCst), 0);
}

// PB's certificate gets nothing on the canary's route, not even with a well-formed canary statement.
#[tokio::test]
async fn pb_client_is_refused_the_canary_route() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let body = statement_of(&canary_identity(), pasted_connect());
    let (status, answer) = as_client(&h, Some(&h.pb_cert), "POST", "/v1/statements", &body).await;
    assert_eq!(status, 404, "{answer}");
    assert_eq!(h.fake.statements.load(Ordering::SeqCst), 0);
}

// The keys host serves no canary: its statements and reads are refused there, a user's still pass.
#[tokio::test]
async fn keys_host_refuses_the_canary_identity() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    for body in [pasted_connect(), removal()] {
        let sent = statement_of(&canary_identity(), body);
        let r = keys(&h, "POST", "/v1/statements", &sent).await;
        assert_eq!(r.status, 200, "{}", r.body);
        assert_eq!(
            serde_json::from_str::<StatementOutcome>(&r.body).unwrap(),
            StatementOutcome::Refused {
                refusal: StatementRefusal::NotAllowedForIdentity
            }
        );
    }
    assert_eq!(h.fake.statements.load(Ordering::SeqCst), 0);
    let mut read: serde_json::Value = serde_json::from_str(&statement_of(
        &canary_identity(),
        serde_json::json!({
            "kind": "read_my_events",
            "challenge": B64u::encode(&[1; 32]).0,
            "reader_pub": B64u::encode(&[2; 32]).0
        }),
    ))
    .unwrap();
    read.as_object_mut().unwrap().remove("pasted");
    let r = keys(&h, "POST", "/v1/my-events", &read.to_string()).await;
    assert_eq!((r.status, code(&r)), (400, "Malformed".into()));
    assert!(r.body.contains("read refused"), "{}", r.body);
    let user = statement_of(&Hash32::of(b"a user"), removal());
    assert_eq!(keys(&h, "POST", "/v1/statements", &user).await.status, 200);
    assert_eq!(h.fake.statements.load(Ordering::SeqCst), 1);
}

// Clients refused at the handshake: no certificate, an expired one, one not valid yet, one that lives too long, another
// CA, an unknown name, a server certificate, and one naming both the canary and PB (or anyone else).
#[tokio::test]
async fn expired_or_unknown_canary_clients_are_refused() {
    use ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};
    let h = harness(Fake::default(), Limits::default(), true).await;
    let body = statement_of(&canary_identity(), removal());
    for (why, client) in [
        ("no certificate", None),
        (
            "expired",
            Some(h.ca.leaf_valid(&[CANARY], ClientAuth, -3600, -60)),
        ),
        (
            "not valid yet",
            Some(h.ca.leaf_valid(&[CANARY], ClientAuth, 600, 1200)),
        ),
        (
            "lives too long",
            Some(h.ca.leaf_valid(&[CANARY], ClientAuth, -30, 7200)),
        ),
        ("another CA", Some(Ca::new().leaf(CANARY, ClientAuth))),
        (
            "unknown name",
            Some(h.ca.leaf("other-canary.pb-tests", ClientAuth)),
        ),
        ("server certificate", Some(h.ca.leaf(CANARY, ServerAuth))),
        (
            "the canary and PB",
            Some(h.ca.leaf_valid(&[PB, CANARY], ClientAuth, -30, 3570)),
        ),
        (
            "the canary and another name",
            Some(h.ca.leaf_valid(&[CANARY, "x.pb-tests"], ClientAuth, -30, 3570)),
        ),
    ] {
        for (method, path) in [("POST", "/v1/statements"), ("GET", "/v1/keys-hosts")] {
            let (status, answer) = as_client(&h, client.as_ref(), method, path, &body).await;
            assert_eq!(status, 0, "{why} {path}: {answer}");
        }
    }
    assert_eq!(h.fake.statements.load(Ordering::SeqCst), 0);
}

// No canary configured: its certificate is an unknown caller like any other; PB is served as before.
#[tokio::test]
async fn without_a_configured_canary_none_is_accepted() {
    let fake = Arc::new(Fake::default());
    let (net, _app) = serve_api_for(
        FakeApi(fake.clone()),
        Limits::default(),
        true,
        Arc::new(rustls::time_provider::DefaultTimeProvider),
        None,
    )
    .await;
    let canary = canary_leaf(&net);
    let body = statement_of(&canary_identity(), removal());
    let (status, answer) = as_client(&net, Some(&canary), "POST", "/v1/statements", &body).await;
    assert_eq!(status, 0, "{answer}");
    assert_eq!(fake.statements.load(Ordering::SeqCst), 0);
    assert_eq!(pb_keys_hosts_with(&net, Some(&net.pb_cert)).await.0, 200);
}

// The limits of the statement route hold for the canary: not before the box is ready, and no body above the cap.
#[tokio::test]
async fn canary_client_keeps_the_statement_limits() {
    let body = statement_of(&canary_identity(), removal());
    let h = harness(Fake::default(), Limits::default(), false).await;
    let canary = canary_leaf(&h);
    let (status, _) = as_client(&h, Some(&canary), "POST", "/v1/statements", &body).await;
    assert_eq!(status, 503);
    let limits = Limits {
        max_body_bytes: 64,
        ..Limits::default()
    };
    let h = harness(Fake::default(), limits, true).await;
    let canary = canary_leaf(&h);
    let (status, answer) = as_client(&h, Some(&canary), "POST", "/v1/statements", &body).await;
    assert_eq!(status, 400, "{answer}");
    assert!(answer.contains("body larger than 64 bytes"), "{answer}");
    assert_eq!(h.fake.statements.load(Ordering::SeqCst), 0);
}

// ---------------------------------------------------------------- GET /v1/integrations

#[tokio::test]
async fn integrations_are_read_for_the_named_fund_or_none() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let fund = Hash32::of(b"fund");
    for path in [
        format!("/v1/integrations?tenant={}", fund.0),
        "/v1/integrations".into(),
        "/v1/integrations?".into(),
        "/v1/integrations?fund=new".into(),
    ] {
        let r = pb(&h, "GET", &path, "").await;
        assert_eq!(r.status, 200, "{path}: {}", r.body);
        assert!(r.head.contains("cache-control: no-store"), "{}", r.head);
        assert_eq!(
            r.body,
            r#"{"v":1,"integrations":[{"exchange":"bybit","hosts":["api.bybit.com"]}]}"#
        );
    }
    assert_eq!(
        *h.fake.integration_reads.lock().unwrap(),
        [
            IntegrationsFor::Fund(fund),
            IntegrationsFor::Any,
            IntegrationsFor::Any,
            IntegrationsFor::NewFund
        ]
    );
}

// Every name in a request on the PB listener is checked where it is parsed: a wrong one is 400 and reaches no handler.
#[tokio::test]
async fn a_name_that_cannot_exist_is_malformed_on_every_pb_route() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let t = Hash32::of(b"fund").0;
    let bad_hashes = [
        String::new(),
        t[..63].to_string(),
        format!("{t}0"),
        t.to_uppercase(),
        format!("{}g", &t[..63]),
        "a".repeat(60_000),
    ];
    let long = |n: usize| "x".repeat(n);
    let mut bodies: Vec<(&str, String)> = vec![];
    for (path, body) in order_routes() {
        for bad in &bad_hashes {
            for field in ["tenant", "key_ref"] {
                bodies.push((path, with_field(&body, field, bad.clone().into())));
            }
        }
        for bad in [
            String::new(),
            long(65),
            long(60_000),
            "linear:BTC USDT".into(),
        ] {
            bodies.push((path, with_field(&body, "symbol", bad.into())));
        }
        for bad in ["x".to_string(), long(60_000)] {
            bodies.push((path, with_field(&body, "request_id", bad.into())));
        }
        if path != "/v1/orders" {
            for bad in [String::new(), long(65), long(60_000), "a&b=1".into()] {
                bodies.push((path, with_field(&body, "exchange_order_id", bad.into())));
            }
        }
    }
    for bad in &bad_hashes {
        let body = serde_json::json!({"v": 1, "keys_host": KEYS_HOST, "identity": bad});
        bodies.push(("/v1/recovery/challenge", body.to_string()));
    }
    for (path, body) in &bodies {
        let r = pb(&h, "POST", path, body).await;
        let got = (r.status, code(&r));
        assert_eq!(got, (400, "Malformed".into()), "{path} {body:.200}");
        assert!(r.body.len() < 200, "the answer repeats nothing");
    }
    assert_eq!(h.fake.orders.load(Ordering::SeqCst), 0);
    // The longest names that can exist are passed on.
    let symbol = format!("option:{}", long(57));
    let ok = with_field(&order_body(), "symbol", symbol.into());
    assert_eq!(pb(&h, "POST", "/v1/orders", &ok).await.status, 200);
    let ok = with_field(&cancel_body(), "exchange_order_id", long(64).into());
    assert_eq!(pb(&h, "POST", "/v1/orders/cancel", &ok).await.status, 200);
    assert_eq!(h.fake.orders.load(Ordering::SeqCst), 2);
}

// The request can't say whether the fund accepts the fast lane, and a tenant is one whole hash, once.
#[tokio::test]
async fn integrations_refuse_every_other_query() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let t = Hash32::of(b"fund").0;
    for query in [
        "tenant=".to_string(),
        "tenant".into(),
        format!("tenant={}", &t[..63]),
        format!("tenant={t}0"),
        format!("tenant={}", "AB".repeat(32)),
        format!("tenant=%66{}", &t[..63]),
        format!("tenant={t}&tenant={t}"),
        format!("tenant={t}&"),
        format!("&tenant={t}"),
        format!("Tenant={t}"),
        format!("tenant={t}&accept_fast_lane=true"),
        "accept_fast_lane=true".into(),
        "x=1".into(),
        // the new-fund form: exactly `fund=new`, alone
        "fund=".into(),
        "fund=New".into(),
        "fund=new&".into(),
        "fund=new&fund=new".into(),
        format!("fund=new&tenant={t}"),
        format!("tenant={t}&fund=new"),
        "fund=old".into(),
        "fund".into(),
    ] {
        let r = pb(&h, "GET", &format!("/v1/integrations?{query}"), "").await;
        assert_eq!((r.status, code(&r)), (400, "Malformed".into()), "{query}");
    }
    assert!(h.fake.integration_reads.lock().unwrap().is_empty());
}

#[tokio::test]
async fn integrations_unavailable_is_an_error_not_a_list() {
    for (error, name) in [
        (ApiErrorCode::S3Unavailable, "S3Unavailable"),
        (ApiErrorCode::Starting, "Starting"),
    ] {
        let fake = Fake {
            integrations_error: Some(error),
            ..Fake::default()
        };
        let h = harness(fake, Limits::default(), true).await;
        for path in ["/v1/integrations", "/v1/integrations?fund=new"] {
            let r = pb(&h, "GET", path, "").await;
            assert_eq!((r.status, code(&r)), (503, name.into()), "{path}");
        }
    }
}

// Only PB's certificate, only its listener, only GET.
#[tokio::test]
async fn integrations_only_for_pb() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let path = format!("/v1/integrations?tenant={}", Hash32::of(b"fund").0);
    for m in ["GET", "POST"] {
        let r = keys(&h, m, &path, "").await;
        assert_eq!((r.status, code(&r)), (404, "NotFound".into()), "{m}");
    }
    for m in ["POST", "PUT", "DELETE", "PATCH"] {
        assert_eq!(pb(&h, m, &path, "").await.status, 405, "{m}");
    }
    let other_name =
        h.ca.leaf("not-pb.pb-tests", ExtendedKeyUsagePurpose::ClientAuth);
    for client in [None, Some(&other_name)] {
        let (status, text) = as_client(&h, client, "GET", &path, "").await;
        assert_eq!(status, 0, "{text}");
    }
    assert!(h.fake.integration_reads.lock().unwrap().is_empty());
}

// ---- the keys page is only for browsers PB sent

const PB_ENTRY: &str = "https://pb.example.com/keys-entry";
const H64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

async fn wired(ready: bool) -> Harness {
    let h = harness(Fake::default(), Limits::default(), ready).await;
    h.app.wire_keys_page(
        &[
            "https://pb.example.com/box-link".to_string(),
            PB_ENTRY.to_string(),
        ],
        &[],
        None,
        [None, None],
    );
    h
}

/// Sent to PB, with nothing of the page: no body, and only the hash of the browser's cookie in the address.
fn assert_sent_to_pb(r: &Resp, again: bool, what: &str) {
    assert_eq!(r.status, 303, "{what}: {}", r.head);
    assert_eq!(r.body, "", "{what}");
    let to = location(r);
    let q = to
        .strip_prefix(&format!("{PB_ENTRY}?browser="))
        .expect(what);
    let (hash, rest) = q.split_at(43);
    assert_eq!(B64u(hash.into()).decode().unwrap().len(), 32, "{what}");
    assert_eq!(rest, if again { "&again=1" } else { "" }, "{what}");
    assert!(!r.head.contains("__host-visit"), "{what}: no visit");
}

fn assert_shows_nothing(r: &Resp, what: &str) {
    assert_eq!((r.status, r.body.as_str()), (403, ""), "{what}: {}", r.head);
}

const PAGE_FILES: [&str; 8] = [
    "/",
    "/index.html",
    "/app.js",
    "/core.js",
    "/style.css",
    "/brand.css",
    "/no-such-file",
    "/a/../index.html",
];
const PAGE_ROUTES: [(&str, &str); 8] = [
    ("POST", "/v1/registration"),
    ("POST", "/v1/link"),
    ("POST", "/v1/statements"),
    ("POST", "/v1/rulebooks"),
    ("POST", "/v1/recovery"),
    ("POST", "/v1/my-events"),
    ("GET", "/v1/visit/account"),
    ("GET", "/v1/keys/"),
];

#[tokio::test]
async fn a_stranger_is_sent_to_pb_and_sees_nothing() {
    for ready in [false, true] {
        let h = wired(ready).await;
        for p in PAGE_FILES {
            let r = browser(&h, "GET", p, "", "").await;
            assert_sent_to_pb(&r, false, p);
            // The cookie and the address belong together; the cookie is this host's, TLS only, out of scripts' reach.
            let c = set(&r, BROWSER_COOKIE);
            let raw = B64u(c[BROWSER_COOKIE.len() + 1..].into()).decode().unwrap();
            assert!(location(&r).contains(&B64u::encode(&Sha256::digest(&raw)).0));
            for a in ["path=/", "secure", "httponly", "samesite=lax"] {
                assert!(r.head.contains(a), "{a}");
            }
            assert!(!r.head.contains("domain="));
        }
    }
    let h = wired(true).await;
    for (m, p) in PAGE_ROUTES {
        let p = if p.ends_with('/') {
            format!("{p}{H64}")
        } else {
            p.to_owned()
        };
        for body in ["", "{}", "not json"] {
            assert_shows_nothing(&browser(&h, m, &p, "", body).await, &p);
        }
    }
    assert_eq!(h.fake.statements.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn without_one_pb_origin_a_stranger_gets_an_empty_refusal() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    assert_shows_nothing(&browser(&h, "GET", "/", "", "").await, "no PB configured");
    // Callbacks without the entry page are no way in either: no address is ever made up.
    let h = harness(Fake::default(), Limits::default(), true).await;
    h.app.wire_keys_page(
        &["https://pb.example.com/box-link".to_string()],
        &[],
        None,
        [None, None],
    );
    let r = browser(&h, "GET", "/", "", "").await;
    assert_shows_nothing(&r, "no entry page listed");
}

#[tokio::test]
async fn machine_paths_stay_open_and_show_nothing_of_the_page() {
    let h = wired(true).await;
    let nonce = B64u::encode(&[7; 32]).0;
    for (p, status) in [
        (format!("/.well-known/attestation?nonce={nonce}"), 200),
        (
            format!("/.well-known/attestation/login-authority?nonce={nonce}"),
            200,
        ),
        (format!("/.well-known/aws-settings?nonce={nonce}"), 503),
        ("/.well-known/webauthn".to_owned(), 200),
        ("/.well-known/keys-csr".to_owned(), 503),
        ("/.well-known/keys-page".to_owned(), 200),
        // Not a keys-host route any more (PB reads it on its listener): 404 like any unknown /v1 path, no visit needed.
        (format!("/v1/tenants/{H64}/enforced"), 404),
        // No route on any listener.
        (format!("/v1/identities/{H64}"), 404),
    ] {
        let r = browser(&h, "GET", &p, "", "").await;
        assert_eq!(r.status, status, "{p}: {}", r.body);
        assert!(
            r.head.contains("application/json") && !r.body.contains('<'),
            "{p}"
        );
        assert!(!r.head.contains("set-cookie"), "{p}");
    }
}

// Anyone can verify the box, and nobody sees the page: the same stranger, side by side.
#[tokio::test]
async fn a_stranger_gets_the_attestation_and_nothing_of_the_page() {
    let h = wired(true).await;
    let nonce = B64u::encode(&[7; 32]).0;
    let r = browser(
        &h,
        "GET",
        &format!("/.well-known/attestation?nonce={nonce}"),
        "",
        "",
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let a: AttestationResponse = serde_json::from_str(&r.body).unwrap();
    assert_eq!(a.nonce.0, nonce);
    for p in PAGE_FILES {
        assert_sent_to_pb(&browser(&h, "GET", p, "", "").await, false, p);
    }
    for (m, p) in PAGE_ROUTES {
        let p = if p.ends_with('/') {
            format!("{p}{H64}")
        } else {
            p.to_owned()
        };
        assert_shows_nothing(&browser(&h, m, &p, "", "{}").await, &p);
    }
}

#[tokio::test]
async fn a_visit_opens_the_page_and_its_routes() {
    let h = wired(true).await;
    let visit = enter(&h).await;
    let r = browser(&h, "GET", "/", &visit, "").await;
    assert_eq!(r.status, 200);
    assert!(r.head.contains("cache-control: no-store"));
    assert_eq!(
        browser(&h, "GET", "/.well-known/keys-page", &visit, "")
            .await
            .status,
        200
    );
    // Refused on its content, not by the gate.
    assert_eq!(
        browser(&h, "POST", "/v1/statements", &visit, "{}")
            .await
            .status,
        400
    );
    // Coming back while visiting goes to the page.
    let r = browser(&h, "GET", "/enter?again=1", &visit, "").await;
    assert_eq!((r.status, location(&r).as_str()), (303, "/"));
}

#[tokio::test]
async fn a_ticket_counts_once_for_its_browser_and_never_from_the_query() {
    let h = wired(true).await;
    let (me, other) = ([1u8; 32], [2u8; 32]);
    let t = ticket(&h, &me).await;
    let mine = entry_cookie(&me);
    for (what, tk, cookie) in [
        ("empty", "", mine.clone()),
        ("forged", B64u::encode(&[9; 32]).0.as_str(), mine.clone()),
        ("with more", &format!("{t}A"), mine.clone()),
        ("another browser", &t, entry_cookie(&other)),
        ("no cookie", &t, String::new()),
        ("cookie twice", &t, format!("{mine}; {mine}")),
    ] {
        assert_shows_nothing(&hand_over(&h, &cookie, tk, "null").await, what);
    }
    for body in [
        "",
        "{}",
        "not json",
        &format!(r#"{{"ticket":"{t}","theme":null,"x":1}}"#),
    ] {
        assert_shows_nothing(&browser(&h, "POST", "/enter", &mine, body).await, body);
    }
    let long = format!(r#"{{"ticket":"{t}","theme":"{}"}}"#, "x".repeat(2000));
    assert_shows_nothing(
        &browser(&h, "POST", "/enter", &mine, &long).await,
        "oversized",
    );
    // In the query it is not even looked at: back to PB, no visit, and not used up.
    for p in [
        format!("/enter?ticket={t}"),
        format!("/enter?ticket={t}&theme=dark"),
    ] {
        assert_sent_to_pb(&browser(&h, "GET", &p, &mine, "").await, true, &p);
        let r = browser(&h, "POST", &p, &mine, "").await;
        assert_shows_nothing(&r, "posted in the query");
    }
    // None of that spent it; its own browser uses it once.
    let r = hand_over(&h, &mine, &t, "null").await;
    assert_eq!(r.status, 204);
    set(&r, VISIT_COOKIE);
    assert_shows_nothing(&hand_over(&h, &mine, &t, "null").await, "replay");
}

// PB's sign-out: the visit is over at once, and the browser goes back only to an address from the config.
#[tokio::test]
async fn leaving_ends_the_visit_and_returns_only_to_pb() {
    let h = wired(true).await;
    let encoded = PB_ENTRY.replace(':', "%3A").replace('/', "%2F");
    for to in [
        PB_ENTRY,
        encoded.as_str(),
        "https://pb.example.com/box-link",
    ] {
        let (visit, other) = (enter(&h).await, enter(&h).await);
        assert_eq!(browser(&h, "GET", "/", &visit, "").await.status, 200);
        let r = browser(&h, "GET", &format!("/leave?return_to={to}"), &visit, "").await;
        assert_eq!((r.status, r.body.as_str()), (303, ""), "{to}");
        assert_eq!(location(&r), to.replace("%3A", ":").replace("%2F", "/"));
        for c in [VISIT_COOKIE, BROWSER_COOKIE, THEME_COOKIE] {
            assert_eq!(set(&r, c), format!("{c}="), "cleared");
        }
        // The old cookie is worth nothing any more; another browser's visit goes on.
        assert_sent_to_pb(
            &browser(&h, "GET", "/", &visit, "").await,
            false,
            "after leaving",
        );
        assert_shows_nothing(
            &browser(&h, "POST", "/v1/statements", &visit, "{}").await,
            "after leaving",
        );
        assert_eq!(browser(&h, "GET", "/", &other, "").await.status, 200);
    }
    // Without a visit: harmless, back to PB.
    let r = browser(&h, "GET", &format!("/leave?return_to={PB_ENTRY}"), "", "").await;
    assert_eq!((r.status, location(&r).as_str()), (303, PB_ENTRY));
    // Any other address is refused, and the visit ends all the same.
    for bad in [
        "/leave".to_owned(),
        "/leave?return_to=https://evil.example/keys-entry".into(),
        format!("/leave?return_to={PB_ENTRY}&x=1"),
        format!("/leave?return_to={PB_ENTRY}/"),
    ] {
        let visit = enter(&h).await;
        let r = browser(&h, "GET", &bad, &visit, "").await;
        assert_shows_nothing(&r, &bad);
        assert_eq!(location(&r), "", "{bad}");
        assert_sent_to_pb(&browser(&h, "GET", "/", &visit, "").await, false, &bad);
    }
}

// The entry page is empty, and only for a browser PB was asked about.
#[tokio::test]
async fn the_entry_page_shows_nothing() {
    let h = wired(true).await;
    let r = browser(&h, "GET", "/enter", &entry_cookie(&FRESH), "").await;
    assert_eq!(r.status, 200);
    assert!(r.body.contains("<body></body>"), "{}", r.body);
    for d in [
        "style-src 'self'",
        "frame-ancestors 'none'",
        "script-src 'self'",
    ] {
        assert!(r.head.contains(d), "{d}");
    }
    assert!(r.head.contains("referrer-policy: no-referrer") && !r.head.contains("set-cookie"));
    assert_sent_to_pb(
        &browser(&h, "GET", "/enter", "", "").await,
        true,
        "a stranger",
    );
    assert_eq!(browser(&h, "GET", "/enter.js", "", "").await.status, 200);
}

// The app's link may still carry a theme: accepted and ignored. The page is the same bytes whatever it says (the page
// shows the app's own cookie, theme.js), an earlier version's theme cookie is cleared, and a theme alone opens nothing.
#[tokio::test]
async fn a_theme_from_the_app_is_accepted_and_ignored() {
    let h = wired(true).await;
    let me = entry_cookie(&FRESH);
    let mut plain: Option<String> = None;
    for theme in ["\"light\"", "\"dark\"", "\"purple\"", "null"] {
        let t = ticket(&h, &FRESH).await;
        let r = hand_over(&h, &me, &t, theme).await;
        assert_eq!(r.status, 204, "{theme}");
        let visit = set(&r, VISIT_COOKIE);
        assert_eq!(
            set(&r, THEME_COOKIE),
            format!("{THEME_COOKIE}="),
            "cleared: {theme}"
        );
        // An old theme cookie changes nothing either.
        for extra in ["", "; __Host-theme=light", "; __Host-theme=dark"] {
            let page = browser(&h, "GET", "/", &format!("{visit}{extra}"), "").await;
            assert_eq!(page.status, 200);
            // The same page every time: nothing of a theme reaches it.
            let first = plain.get_or_insert_with(|| page.body.clone());
            assert_eq!(&page.body, first, "{theme}{extra}");
        }
        assert_sent_to_pb(
            &browser(&h, "GET", "/", &format!("{THEME_COOKIE}=light"), "").await,
            false,
            theme,
        );
    }
}

#[tokio::test]
async fn made_up_visits_do_not_count() {
    let h = wired(true).await;
    let visit = enter(&h).await;
    let v = &visit[VISIT_COOKIE.len() + 1..];
    for c in [
        format!("{VISIT_COOKIE}={}", B64u::encode(&[0; 32]).0),
        format!("{VISIT_COOKIE}="),
        format!("{visit}; {visit}"),
        format!("{BROWSER_COOKIE}={v}"),
        format!("visit={v}"),
    ] {
        let r = browser(&h, "GET", "/app.js", &c, "").await;
        assert_eq!((r.status, r.body.as_str()), (303, ""), "{c}");
        assert_shows_nothing(&browser(&h, "POST", "/v1/statements", &c, "{}").await, &c);
    }
}

#[tokio::test]
async fn only_pb_gets_tickets_and_only_for_this_host() {
    let h = wired(true).await;
    let ok = format!(
        r#"{{"browser":"{}","keys_host":"{KEYS_HOST}","v":1}}"#,
        B64u::encode(&[1; 32]).0
    );
    let visit = enter(&h).await;
    for c in ["", visit.as_str()] {
        assert_eq!(
            browser(&h, "POST", "/v1/page-entry", c, &ok).await.status,
            404
        );
    }
    for bad in [
        ok.replace(KEYS_HOST, "keys.b.example"),
        ok.replace(&B64u::encode(&[1; 32]).0, "AA"),
        ok.replace("\"v\":1", "\"v\":2"),
        ok.replace("\"v\":1", "\"user\":\"x\",\"v\":1"),
        "{}".to_owned(),
    ] {
        assert_eq!(
            pb(&h, "POST", "/v1/page-entry", &bad).await.status,
            400,
            "{bad}"
        );
    }
}

// A visit is not an approval: the same statement gets the same answer from the handler whoever's visit carries it.
// Without one it never reaches the handler, whichever identity it names: a configured canary is no exception.
#[tokio::test]
async fn a_statement_is_judged_the_same_with_any_visit_and_never_without_one() {
    let h = wired(true).await;
    let body = submit_statement_with(serde_json::json!({ "kind": "remove_key", "key_ref": H64 }));
    let mut named: serde_json::Value = serde_json::from_str(&body).unwrap();
    named["signed"]["statement"]["identity"] = canary_identity().0.into();
    for (what, b) in [
        ("a stranger", body.clone()),
        ("a canary", named.to_string()),
    ] {
        let r = browser(&h, "POST", "/v1/statements", "", &b).await;
        assert_shows_nothing(&r, what);
    }
    assert_eq!(h.fake.statements.load(Ordering::SeqCst), 0);
    let (a, b) = (enter(&h).await, enter(&h).await);
    let (ra, rb) = (
        browser(&h, "POST", "/v1/statements", &a, &body).await,
        browser(&h, "POST", "/v1/statements", &b, &body).await,
    );
    assert_eq!((ra.status, &ra.body), (rb.status, &rb.body));
    assert_eq!(h.fake.statements.load(Ordering::SeqCst), 2);
}

/// PB's ticket call with an `account` value as raw JSON (or none).
async fn ticket_with(h: &Net, b: &[u8; 32], account: Option<&str>) -> Resp {
    let acct = account
        .map(|a| format!(r#""account":{a},"#))
        .unwrap_or_default();
    let body = format!(
        r#"{{{acct}"browser":"{}","keys_host":"{KEYS_HOST}","v":1}}"#,
        B64u::encode(&Sha256::digest(b)).0
    );
    pb(h, "POST", "/v1/page-entry", &body).await
}

/// A visit opened with a ticket that carried `account`; its visit cookie.
async fn visit_with(h: &Net, account: Option<&str>) -> String {
    let r = ticket_with(h, &FRESH, account).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let t: PageEntry = serde_json::from_str(&r.body).unwrap();
    let r = hand_over(h, &entry_cookie(&FRESH), &t.ticket.0, "null").await;
    assert_eq!((r.status, r.body.as_str()), (204, ""), "{}", r.head);
    set(&r, VISIT_COOKIE)
}

// The email (PB's optional `account`): without it the entry works and the page gets no name; with it, that visit's page
// gets exactly it; a wrong type, a too long or not plain name is refused; and nothing but the visit sees it.
#[tokio::test]
async fn the_account_is_optional_checked_and_only_for_its_visit() {
    let h = wired(true).await;
    // (1) No account: the entry works, the page gets none.
    let v = visit_with(&h, None).await;
    let r = browser(&h, "GET", "/v1/visit/account", &v, "").await;
    assert_eq!(
        (r.status, r.body.as_str()),
        (200, r#"{"account":null,"v":1}"#),
        "{}",
        r.head
    );
    // With one: exactly that one, for that visit.
    let v = visit_with(&h, Some(r#""ann@example.com""#)).await;
    let r = browser(&h, "GET", "/v1/visit/account", &v, "").await;
    assert_eq!(
        (r.status, r.body.as_str()),
        (200, r#"{"account":"ann@example.com","v":1}"#)
    );
    // Without a visit: the visit gate shows nothing (no name).
    assert_shows_nothing(
        &browser(&h, "GET", "/v1/visit/account", "", "").await,
        "no visit",
    );
    // (2) A wrong type, too long, not plain: refused, and no ticket is issued.
    let long = format!(r#""{}@example.com""#, "a".repeat(250));
    for bad in [
        "7",
        "[]",
        "{}",
        "true",
        r#""a b@c.d""#,
        r#""no-at""#,
        r#""a@b@c""#,
        r#""\u202e@x.y""#,
        long.as_str(),
    ] {
        let r = ticket_with(&h, &FRESH, Some(bad)).await;
        assert_eq!(r.status, 400, "{bad}: {}", r.body);
        assert!(
            !r.body.contains("example.com") && !r.body.contains("a b@c.d"),
            "{bad}: the refusal never echoes it"
        );
    }
}

/// PB's ticket call with `extra` raw JSON members (e.g. `"fragment_sha256":"…",`) before the required ones.
async fn ticket_raw(h: &Net, b: &[u8; 32], extra: &str) -> Resp {
    let body = format!(
        r#"{{{extra}"browser":"{}","keys_host":"{KEYS_HOST}","v":1}}"#,
        B64u::encode(&Sha256::digest(b)).0
    );
    pb(h, "POST", "/v1/page-entry", &body).await
}

/// A visit opened with a ticket that carried `extra`; its visit cookie.
async fn visit_raw(h: &Net, extra: &str) -> String {
    let r = ticket_raw(h, &FRESH, extra).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let t: PageEntry = serde_json::from_str(&r.body).unwrap();
    let r = hand_over(h, &entry_cookie(&FRESH), &t.ticket.0, "null").await;
    assert_eq!((r.status, r.body.as_str()), (204, ""), "{}", r.head);
    set(&r, VISIT_COOKIE)
}

// A hand-over fragment counts only if PB announced its hash with exactly this entry, and only once. Every miss (no
// announcement, another value, a second ask) is the same {"ok":false}; a malformed announcement or ask is refused; no
// visit gets nothing.
#[tokio::test]
async fn a_fragment_counts_only_if_announced_for_this_entry_once() {
    let h = wired(true).await;
    let d = "ab".repeat(32);
    let other = "cd".repeat(32);
    let ask = |s: &str| format!(r#"{{"sha256":"{s}","v":1}}"#);
    // Announced: the first ask with the same hash is ok, the second is not.
    let v = visit_raw(&h, &format!(r#""fragment_sha256":"{d}","#)).await;
    let r = browser(&h, "POST", "/v1/visit/fragment", &v, &ask(&d)).await;
    assert_eq!(
        (r.status, r.body.as_str()),
        (200, r#"{"ok":true}"#),
        "{}",
        r.head
    );
    let r = browser(&h, "POST", "/v1/visit/fragment", &v, &ask(&d)).await;
    assert_eq!(
        (r.status, r.body.as_str()),
        (200, r#"{"ok":false}"#),
        "second use"
    );
    // Another value first: false, and the announcement is spent (the right one afterwards is false too).
    let v = visit_raw(&h, &format!(r#""fragment_sha256":"{d}","#)).await;
    let r = browser(&h, "POST", "/v1/visit/fragment", &v, &ask(&other)).await;
    assert_eq!(
        (r.status, r.body.as_str()),
        (200, r#"{"ok":false}"#),
        "another value"
    );
    let r = browser(&h, "POST", "/v1/visit/fragment", &v, &ask(&d)).await;
    assert_eq!(
        (r.status, r.body.as_str()),
        (200, r#"{"ok":false}"#),
        "spent by the wrong ask"
    );
    // A visit opened without an announcement: false.
    let v = visit_raw(&h, "").await;
    let r = browser(&h, "POST", "/v1/visit/fragment", &v, &ask(&d)).await;
    assert_eq!(
        (r.status, r.body.as_str()),
        (200, r#"{"ok":false}"#),
        "nothing announced"
    );
    // A malformed ask: 400, never an answer.
    let v = visit_raw(&h, &format!(r#""fragment_sha256":"{d}","#)).await;
    let upper = d.to_uppercase();
    for bad in [
        ask(&upper),
        ask(&d[..63]),
        format!(r#"{{"sha256":"{d}","v":2}}"#),
        format!(r#"{{"extra":1,"sha256":"{d}","v":1}}"#),
        r#"{"v":1}"#.to_owned(),
        "not json".to_owned(),
    ] {
        let r = browser(&h, "POST", "/v1/visit/fragment", &v, &bad).await;
        assert_eq!(r.status, 400, "{bad}: {}", r.body);
    }
    // Still unspent after malformed asks: the well-formed one is ok.
    let r = browser(&h, "POST", "/v1/visit/fragment", &v, &ask(&d)).await;
    assert_eq!(
        (r.status, r.body.as_str()),
        (200, r#"{"ok":true}"#),
        "malformed asks don't spend it"
    );
    // No visit: the visit gate shows nothing.
    assert_shows_nothing(
        &browser(&h, "POST", "/v1/visit/fragment", "", &ask(&d)).await,
        "no visit",
    );
    // A malformed announcement: refused, and no ticket is issued.
    for bad in [
        upper.clone(),
        d[..63].to_owned(),
        format!("{d}0"),
        "x".repeat(64),
    ] {
        let r = ticket_raw(&h, &FRESH, &format!(r#""fragment_sha256":"{bad}","#)).await;
        assert_eq!(r.status, 400, "{bad}: {}", r.body);
        assert!(!r.body.contains(&bad), "the refusal never echoes it");
    }
    for bad in ["7", "[]", "{}", "true"] {
        let r = ticket_raw(&h, &FRESH, &format!(r#""fragment_sha256":{bad},"#)).await;
        assert_eq!(r.status, 400, "{bad}: {}", r.body);
    }
}

// A further action inside a live visit: GET /enter?fresh=1 (exactly) goes back to PB's entry page for a NEW ticket, also
// while visiting, reusing the browser cookie; it issues no ticket and ends no visit. Every other query is as before.
#[tokio::test]
async fn enter_fresh_sends_a_live_visit_to_pb_for_a_new_ticket_and_changes_nothing() {
    let h = wired(true).await;
    let visit = enter(&h).await;
    let both = format!("{}; {visit}", entry_cookie(&FRESH));
    // (1) With a live visit: to PB with this browser's hash, no again=1, the cookie reused (none set), the visit valid.
    let r = browser(&h, "GET", "/enter?fresh=1", &both, "").await;
    assert_sent_to_pb(&r, false, "fresh=1 while visiting");
    let want = format!(
        "{PB_ENTRY}?browser={}",
        B64u::encode(&Sha256::digest(FRESH)).0
    );
    assert_eq!(
        location(&r),
        want,
        "the same browser hash: the cookie is reused"
    );
    assert!(
        !r.raw_head.to_ascii_lowercase().contains("set-cookie"),
        "no new cookie: {}",
        r.raw_head
    );
    let r = browser(&h, "GET", "/v1/visit/account", &both, "").await;
    assert_eq!(r.status, 200, "the visit still counts");
    // Without an entry cookie: one is made (as for any visit-less request).
    let r = browser(&h, "GET", "/enter?fresh=1", "", "").await;
    assert_eq!(r.status, 303);
    assert!(set(&r, BROWSER_COOKIE).starts_with(&format!("{BROWSER_COOKIE}=")));
    // (2) Anything but exactly fresh=1: as today (a live visit goes to the page; a query never carries a ticket).
    for q in [
        "fresh=1&x=1",
        "fresh=2",
        "x=1&fresh=1",
        "ticket=AAAA",
        "fresh=",
        "Fresh=1",
    ] {
        let r = browser(&h, "GET", &format!("/enter?{q}"), &both, "").await;
        assert_eq!((r.status, location(&r).as_str()), (303, "/"), "{q}");
    }
    // (3) Two tabs one after the other: both tickets count (the browser cookie is the same).
    for _ in 0..2 {
        let _ = browser(&h, "GET", "/enter?fresh=1", &both, "").await;
    }
    let (ta, tb) = (ticket(&h, &FRESH).await, ticket(&h, &FRESH).await);
    for t in [ta, tb] {
        let r = hand_over(&h, &entry_cookie(&FRESH), &t, "null").await;
        assert_eq!(
            (r.status, r.body.as_str()),
            (204, ""),
            "each tab's ticket counts: {}",
            r.head
        );
    }
    // (4) Many fresh=1 make no ticket: a ticket issued before them still counts afterwards, a made-up one never.
    let kept = ticket(&h, &FRESH).await;
    for _ in 0..200 {
        let _ = browser(&h, "GET", "/enter?fresh=1", &both, "").await;
    }
    let r = hand_over(
        &h,
        &entry_cookie(&FRESH),
        &B64u::encode(&[7u8; 32]).0,
        "null",
    )
    .await;
    assert_ne!(r.status, 204, "no ticket was made by fresh=1");
    let r = hand_over(&h, &entry_cookie(&FRESH), &kept, "null").await;
    assert_eq!(r.status, 204, "the earlier ticket still counts");
}

// The second action's path end to end: fresh=1 → PB announces F with the new ticket → /enter#ticket=…&then=F →
// the page at "/"#F asks once: true, a second ask false.
#[tokio::test]
async fn after_fresh_the_new_entrys_fragment_counts_once() {
    let h = wired(true).await;
    let old = enter(&h).await;
    let both = format!("{}; {old}", entry_cookie(&FRESH));
    let r = browser(&h, "GET", "/enter?fresh=1", &both, "").await;
    assert_sent_to_pb(&r, false, "fresh=1");
    let d = "ef".repeat(32);
    let t = ticket_raw(&h, &FRESH, &format!(r#""fragment_sha256":"{d}","#)).await;
    assert_eq!(t.status, 200, "{}", t.body);
    let t: PageEntry = serde_json::from_str(&t.body).unwrap();
    let r = hand_over(&h, &entry_cookie(&FRESH), &t.ticket.0, "null").await;
    assert_eq!((r.status, r.body.as_str()), (204, ""), "{}", r.head);
    let new = set(&r, VISIT_COOKIE);
    let ask = format!(r#"{{"sha256":"{d}","v":1}}"#);
    let r = browser(&h, "POST", "/v1/visit/fragment", &new, &ask).await;
    assert_eq!(
        (r.status, r.body.as_str()),
        (200, r#"{"ok":true}"#),
        "{}",
        r.head
    );
    let r = browser(&h, "POST", "/v1/visit/fragment", &new, &ask).await;
    assert_eq!(
        (r.status, r.body.as_str()),
        (200, r#"{"ok":false}"#),
        "once"
    );
    // The old visit never had it.
    let r = browser(&h, "POST", "/v1/visit/fragment", &old, &ask).await;
    assert_eq!(
        (r.status, r.body.as_str()),
        (200, r#"{"ok":false}"#),
        "not the old visit's"
    );
}

// (3) The email is never written anywhere: no box record schema has an account field, and the two files that carry it
// (the entry gate and the ticket call) never pass it to a log, an alarm or a record.
#[test]
fn the_account_is_never_logged_or_recorded() {
    for (name, schema) in [
        (
            "record.BoxRecord",
            include_str!("../../pb-formats/schemas/record.BoxRecord.schema.json"),
        ),
        (
            "record.LedgerReadGrant",
            include_str!("../../pb-formats/schemas/record.LedgerReadGrant.schema.json"),
        ),
    ] {
        assert!(
            !schema.contains(r#""account":"#),
            "{name} has an account field"
        );
    }
    for (name, src) in [
        ("entry.rs", include_str!("../src/entry.rs")),
        ("http.rs", include_str!("../src/http.rs")),
    ] {
        for (i, line) in src.lines().enumerate() {
            // The account name, the fragment's hash and the visit's identities alike: never a log, alarm or record.
            if line.contains("account") || line.contains("fragment") || line.contains("identities")
            {
                for sink in [
                    "eprintln!",
                    "println!",
                    "alarm(",
                    "tracing::",
                    "log::",
                    "record(",
                    "dbg!",
                ] {
                    assert!(!line.contains(sink), "{name}:{}: {line}", i + 1);
                }
            }
        }
    }
}

// ---- the owner check: on the keys host a visit reads only its own users' key records

const ID_A: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const ID_B: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
/// An approver of fund 1's current rule book.
const ID_P: &str = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";
/// Not an approver of any current rule book (e.g. only in an old version of fund 1's).
const ID_Q: &str = "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4";
const FUND_1: &str = "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1";
const FUND_2: &str = "f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2";
/// A's key in fund 1, B's key in fund 1, B's key in fund 2, A's refused key, and a key nobody has.
const KEY_A1: &str = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
const KEY_B1: &str = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
const KEY_B2: &str = "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c";
const KEY_AR: &str = "0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d";
const KEY_NONE: &str = "0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e";
/// The fixture's KMS key (never shown on the keys host).
const KMS_ARN: &str =
    "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-4000-8000-0000000000e1";

/// A full key record (every field set, verification included) of `owner` in `tenant`.
fn key_rec(
    key_ref: &str,
    owner: &str,
    tenant: &str,
    status: pb_formats::keys::KeyStatus,
) -> KeyRecord {
    let mut r: KeyRecord =
        serde_json::from_str(include_str!("fixtures/key-record.without-host.json")).unwrap();
    r.key_ref = Hash32(key_ref.into());
    r.owner = Hash32(owner.into());
    r.tenant = Some(Hash32(tenant.into()));
    r.status = status;
    r.exchange_key_id = Some("XKEYID-1".into());
    r.verification = Some(pb_formats::keys::KeyVerification {
        trade_only: true,
        withdrawals_disabled: true,
        ip_restricted: Some(true),
        ip_locked_to: vec!["203.0.113.7".into()],
        checked_at: 1_796_671_000_000,
        source_ip_refused: false,
    });
    r.exchange_host = Some("api.bybit.com".into());
    r
}

/// A wired box whose API has the four keys and fund 1's current approvers [P] (fund 2: none in force).
async fn owners_box() -> Harness {
    use pb_formats::keys::KeyStatus;
    let h = wired(true).await;
    {
        let mut k = h.fake.keys.lock().unwrap();
        for (r, o, t, s) in [
            (KEY_A1, ID_A, FUND_1, KeyStatus::Active),
            (KEY_B1, ID_B, FUND_1, KeyStatus::Active),
            (KEY_B2, ID_B, FUND_2, KeyStatus::Active),
            (
                KEY_AR,
                ID_A,
                FUND_1,
                KeyStatus::Refused {
                    reason: "withdrawals enabled at the exchange".into(),
                },
            ),
        ] {
            k.insert(r.to_owned(), key_rec(r, o, t, s));
        }
    }
    h.fake
        .approvers
        .lock()
        .unwrap()
        .insert(FUND_1.to_owned(), vec![ID_P.to_owned()]);
    h
}

/// A visit opened with a ticket announcing exactly `ids`.
async fn visit_as(h: &Net, ids: &[&str]) -> String {
    let list = serde_json::to_string(ids).unwrap();
    visit_raw(h, &format!(r#""identities":{list},"#)).await
}

/// GET /v1/keys/{k} on the keys host with `visit`'s cookie.
async fn key_of(h: &Net, visit: &str, k: &str) -> Resp {
    browser(h, "GET", &format!("/v1/keys/{k}"), visit, "").await
}

/// The answer must be exactly the one for a key that doesn't exist, asked by the same visit.
async fn assert_like_no_key(h: &Net, visit: &str, k: &str, what: &str) {
    let none = key_of(h, visit, KEY_NONE).await;
    assert_eq!(
        (none.status, code(&none)),
        (404, "NotFound".into()),
        "{what}: made-up key"
    );
    let r = key_of(h, visit, k).await;
    assert_eq!((r.status, &r.body), (none.status, &none.body), "{what}");
    for leak in [ID_A, ID_B, FUND_1, FUND_2, "XKEY", KMS_ARN, "bybit"] {
        assert!(!r.body.contains(leak), "{what}: {leak}");
    }
}

fn object_keys(body: &str) -> Vec<String> {
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    let mut k: Vec<String> = v.as_object().expect(body).keys().cloned().collect();
    k.sort();
    k
}

// Owner check: a visit of user A asking for B's key gets exactly the answer of a key that doesn't exist.
#[tokio::test]
async fn another_users_key_reads_like_one_that_does_not_exist() {
    let h = owners_box().await;
    let v = visit_as(&h, &[ID_A]).await;
    assert_like_no_key(&h, &v, KEY_B1, "B's key, same fund").await;
    assert_like_no_key(&h, &v, KEY_B2, "B's key, other fund").await;
    // The record is read in every case (the same work as for one's own).
    let reads = h.fake.key_reads.lock().unwrap().clone();
    for k in [KEY_B1, KEY_B2, KEY_NONE] {
        assert!(reads.iter().any(|r| r == k), "{k} read");
    }
}

// The owner gets exactly the six fields the page uses: no KMS key, verification, cause, seq, key spec or intake.
#[tokio::test]
async fn the_owner_gets_only_the_six_fields_of_their_key() {
    let h = owners_box().await;
    let v = visit_as(&h, &[ID_B, ID_A]).await;
    let r = key_of(&h, &v, KEY_A1).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        object_keys(&r.body),
        [
            "exchange",
            "exchange_key_id",
            "key_ref",
            "owner",
            "status",
            "tenant"
        ]
    );
    let got: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(
        got,
        serde_json::json!({
            "key_ref": KEY_A1,
            "owner": ID_A,
            "tenant": FUND_1,
            "exchange": "bybit",
            "exchange_key_id": "XKEYID-1",
            "status": { "state": "active" },
        })
    );
    for hidden in [
        "kms_key_arn",
        KMS_ARN,
        "verification",
        "203.0.113.7",
        "cause",
        "seq",
        "key_spec",
        "intake",
        "prev_hash",
        "passphrase",
        "exchange_host",
    ] {
        assert!(!r.body.contains(hidden), "{hidden}: {}", r.body);
    }
    // A refused key: its state only, never the reason.
    let r = key_of(&h, &v, KEY_AR).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let got: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(got["status"], serde_json::json!({ "state": "refused" }));
    assert!(!r.body.contains("withdrawals enabled"), "{}", r.body);
}

// An approver of the key's fund in the CURRENT rule book gets only key_ref, exchange and the API key's first 4
// characters; an approver of another fund, or someone not among the current approvers, gets "no such key".
#[tokio::test]
async fn approvers_get_only_the_small_view_of_their_funds_keys() {
    let h = owners_box().await;
    let v = visit_as(&h, &[ID_P]).await;
    let r = key_of(&h, &v, KEY_B1).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        object_keys(&r.body),
        ["exchange", "exchange_key_id_start", "key_ref"]
    );
    let got: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(
        got,
        serde_json::json!({ "key_ref": KEY_B1, "exchange": "bybit", "exchange_key_id_start": "XKEY" })
    );
    assert_eq!(
        got["exchange_key_id_start"]
            .as_str()
            .unwrap()
            .chars()
            .count(),
        4
    );
    for hidden in [
        ID_B,
        FUND_1,
        "XKEYID",
        KMS_ARN,
        "owner",
        "tenant",
        "status",
        "verification",
    ] {
        assert!(!r.body.contains(hidden), "{hidden}: {}", r.body);
    }
    // Fund 1's approver asking for a fund-2 key (fund 2 has no rule book in force here): no such key.
    assert_like_no_key(&h, &v, KEY_B2, "approver of fund 1, fund-2 key").await;
    // Not among fund 1's current approvers (e.g. only in an old version): no such key.
    let v = visit_as(&h, &[ID_Q]).await;
    assert_like_no_key(&h, &v, KEY_B1, "not a current approver").await;
    // Once Q is a current approver of fund 2 (and P no longer of fund 1), the views follow the current map.
    {
        let mut a = h.fake.approvers.lock().unwrap();
        a.insert(FUND_1.to_owned(), vec![ID_A.to_owned()]);
        a.insert(FUND_2.to_owned(), vec![ID_Q.to_owned()]);
    }
    assert_eq!(
        key_of(&h, &v, KEY_B2).await.status,
        200,
        "Q approves fund 2 now"
    );
    assert_like_no_key(&h, &v, KEY_B1, "Q still not of fund 1").await;
    let v = visit_as(&h, &[ID_P]).await;
    assert_like_no_key(&h, &v, KEY_B1, "P left fund 1's current rule book").await;
}

// A visit without identities reads no key record; a stranger is refused by the visit gate as before.
#[tokio::test]
async fn without_identities_or_a_visit_no_key_is_shown() {
    let h = owners_box().await;
    let v = visit_raw(&h, "").await;
    assert_like_no_key(&h, &v, KEY_A1, "no identities announced").await;
    let v = visit_raw(&h, r#""identities":null,"#).await;
    assert_like_no_key(&h, &v, KEY_A1, "identities null").await;
    let v = visit_raw(&h, r#""identities":[],"#).await;
    assert_like_no_key(&h, &v, KEY_A1, "identities empty").await;
    for k in [KEY_A1, KEY_B1, KEY_NONE] {
        assert_shows_nothing(&key_of(&h, "", k).await, "signed out");
    }
    // The PB listener is unchanged: PB reads the whole record.
    let r = pb(&h, "GET", &format!("/v1/keys/{KEY_B1}"), "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    let full: KeyRecord = serde_json::from_str(&r.body).unwrap();
    assert_eq!(full, h.fake.keys.lock().unwrap()[KEY_B1]);
}

// Identity records and the enforced rule book are not keys-host routes: the answer of any unknown /v1 path, signed in
// or out, GET or POST. The PB listener serves the enforced read as before; `/v1/identities/{id}` is gone from the box
// entirely, so the PB listener answers it, GET or POST, as no route (never the API's "no such identity").
#[tokio::test]
async fn identities_and_enforced_are_not_on_the_keys_host() {
    let h = owners_box().await;
    let v = visit_as(&h, &[ID_A]).await;
    let (id, enforced) = (
        format!("/v1/identities/{ID_A}"),
        format!("/v1/tenants/{FUND_1}/enforced"),
    );
    for cookies in [v.as_str(), ""] {
        for m in ["GET", "POST"] {
            let unknown = browser(&h, m, "/v1/not-a-route-yet", cookies, "").await;
            assert_eq!(
                (unknown.status, code(&unknown)),
                (404, "NotFound".into()),
                "{m}"
            );
            for p in [&id, &enforced] {
                let r = browser(&h, m, p, cookies, "").await;
                assert_eq!(
                    (r.status, &r.body),
                    (unknown.status, &unknown.body),
                    "{m} {p}, signed in: {}",
                    !cookies.is_empty()
                );
            }
        }
    }
    // PB listener: enforced reaches the API (the fake has none: its NotFound), identities is no route there.
    let r = pb(&h, "GET", &enforced, "").await;
    assert_eq!((r.status, code(&r)), (404, "NotFound".into()));
    assert!(r.body.contains("none"), "{}", r.body);
    let unknown = pb(&h, "GET", "/v1/not-a-route-yet", "").await;
    assert_eq!((unknown.status, code(&unknown)), (404, "NotFound".into()));
    for m in ["GET", "POST"] {
        let r = pb(&h, m, &id, "").await;
        assert_eq!(
            (r.status, code(&r)),
            (404, "NotFound".into()),
            "PB {m} {id}"
        );
        assert!(r.body.contains("no such route"), "PB {m}: {}", r.body);
        assert!(
            !r.body.contains("no such identity"),
            "PB {m} reached the API: {}",
            r.body
        );
        assert_eq!(
            r.body, unknown.body,
            "PB {m} {id}: not the unknown-path answer"
        );
    }
}

// PB's identities: at most 8, distinct, each 64 lowercase hex, in an array (or null/absent); anything else refuses the
// ticket call (no ticket) without echoing it.
#[tokio::test]
async fn page_entry_identities_are_checked() {
    let h = wired(true).await;
    let id = |n: u8| format!("{n:02x}").repeat(32);
    let eight: Vec<String> = (1..=8).map(id).collect();
    let r = ticket_raw(
        &h,
        &FRESH,
        &format!(
            r#""identities":{},"#,
            serde_json::to_string(&eight).unwrap()
        ),
    )
    .await;
    assert_eq!(r.status, 200, "eight distinct: {}", r.body);
    serde_json::from_str::<PageEntry>(&r.body).unwrap();
    for ok in ["null", "[]"] {
        let r = ticket_raw(&h, &FRESH, &format!(r#""identities":{ok},"#)).await;
        assert_eq!(r.status, 200, "{ok}: {}", r.body);
    }
    let nine: Vec<String> = (1..=9).map(id).collect();
    let upper = id(0xab).to_uppercase();
    let short = id(0xab)[..63].to_owned();
    let long = format!("{}0", id(0xab));
    let not_hex = "g".repeat(64);
    let lists = [
        serde_json::to_string(&nine).unwrap(),
        serde_json::to_string(&[id(1), id(2), id(1)]).unwrap(),
        serde_json::to_string(&[id(1), upper.clone()]).unwrap(),
        serde_json::to_string(std::slice::from_ref(&short)).unwrap(),
        serde_json::to_string(std::slice::from_ref(&long)).unwrap(),
        serde_json::to_string(std::slice::from_ref(&not_hex)).unwrap(),
        serde_json::to_string(&[String::new()]).unwrap(),
        format!(r#""{}""#, id(1)),
        "7".to_owned(),
        "true".to_owned(),
        "{}".to_owned(),
        format!(r#"{{"a":"{}"}}"#, id(1)),
        "[1]".to_owned(),
        "[null]".to_owned(),
    ];
    for bad in &lists {
        let r = ticket_raw(&h, &FRESH, &format!(r#""identities":{bad},"#)).await;
        assert_eq!(r.status, 400, "{bad}: {}", r.body);
        assert_eq!(code(&r), "Malformed", "{bad}: {}", r.body);
        assert!(
            serde_json::from_str::<PageEntry>(&r.body).is_err(),
            "{bad}: no ticket"
        );
        for echoed in [&upper, &short, &not_hex] {
            assert!(
                !r.body.contains(echoed.as_str()),
                "{bad}: the refusal never echoes it"
            );
        }
    }
}

/// A keys-host request with exactly these header lines (no Content-Type of its own), on a live visit.
async fn keys_with(
    h: &Net,
    method: &str,
    path: &str,
    cookies: &str,
    headers: &str,
    body: &str,
) -> Resp {
    let mut s = connect(h, false).await.unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {KEYS_HOST}\r\nCookie: {cookies}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    let text = String::from_utf8_lossy(&out).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    Resp {
        status: head
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        raw_head: head.to_owned(),
        head: head.to_ascii_lowercase(),
        body: body.to_owned(),
    }
}

/// Header sets a page write is refused with: another site's form (`text/plain` included), a sibling host on the
/// same site, a request with no word on where it comes from, a doubled header.
fn not_from_the_page() -> Vec<String> {
    let json = "Content-Type: application/json\r\n";
    let o = format!("https://{KEYS_HOST}");
    vec![
        format!("Sec-Fetch-Site: same-site\r\n{json}"),
        format!("Sec-Fetch-Site: cross-site\r\n{json}"),
        format!("Sec-Fetch-Site: none\r\n{json}"),
        format!("Sec-Fetch-Site: same-site\r\nOrigin: {o}\r\n{json}"),
        json.to_owned(),
        format!("Origin: https://pb.example.org\r\n{json}"),
        format!("Origin: {o}:8443\r\n{json}"),
        format!("Origin: null\r\n{json}"),
        format!("Sec-Fetch-Site: same-origin\r\nSec-Fetch-Site: same-origin\r\n{json}"),
        format!("Origin: {o}\r\nOrigin: {o}\r\n{json}"),
        "Sec-Fetch-Site: same-origin\r\nContent-Type: text/plain\r\n".to_owned(),
        "Sec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\n"
            .to_owned(),
        "Sec-Fetch-Site: same-origin\r\nContent-Type: multipart/form-data; boundary=x\r\n"
            .to_owned(),
        "Sec-Fetch-Site: same-origin\r\n".to_owned(),
        format!("Sec-Fetch-Site: same-origin\r\n{json}{json}"),
    ]
}

// Every write the keys page makes is refused, before the visit and before its body is read, unless the browser
// says it is from the page itself and the body is JSON; the page's own requests still go through.
#[tokio::test]
async fn keys_host_writes_come_only_from_the_page() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let visit = enter(&h).await;
    let v: serde_json::Value = serde_json::from_str(STATEMENT_VECTOR).unwrap();
    let original: serde_json::Value =
        serde_json::from_str(v["canonical"].as_str().unwrap()).unwrap();
    let ok = submit_statement_with(original["body"].clone());
    let pages = [
        "/enter",
        "/v1/registration",
        "/v1/link",
        "/v1/statements",
        "/v1/my-events/challenge",
        "/v1/my-events",
        "/v1/rulebooks",
        "/v1/recovery",
    ];
    for path in pages {
        for headers in not_from_the_page() {
            let r = keys_with(&h, "POST", path, &visit, &headers, &ok).await;
            assert_eq!((r.status, r.body.as_str()), (403, ""), "{path} {headers:?}");
        }
    }
    assert_eq!(h.fake.statements.load(Ordering::SeqCst), 0);
    // Refused before the body: a declared body that never arrives doesn't hold the answer.
    let mut s = connect(&h, false).await.unwrap();
    let req = format!("POST /v1/statements HTTP/1.1\r\nHost: {KEYS_HOST}\r\nCookie: {visit}\r\nContent-Type: text/plain\r\nContent-Length: 1000000\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut b = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut b))
        .await
        .expect("no answer before the body")
        .unwrap();
    assert_eq!(&b, b"HTTP/1.1 403");
    // The page: Sec-Fetch-Site, or Origin where the browser sends no Sec-Fetch-Site; JSON with a charset too.
    let o = format!("https://{KEYS_HOST}");
    for headers in [
        "Sec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\n".to_owned(),
        format!("Origin: {o}\r\nContent-Type: application/json\r\n"),
        "Sec-Fetch-Site: same-origin\r\nContent-Type: application/json; charset=utf-8\r\n"
            .to_owned(),
        "Sec-Fetch-Site: same-origin\r\nContent-Type: Application/JSON\r\n".to_owned(),
    ] {
        let r = keys_with(&h, "POST", "/v1/statements", &visit, &headers, &ok).await;
        assert_eq!(r.status, 200, "{headers:?}: {}", r.body);
    }
    assert_eq!(h.fake.statements.load(Ordering::SeqCst), 4);
    assert_eq!(keys(&h, "POST", "/v1/statements", &ok).await.status, 200);
}

// The entry: a hand-over that isn't the entry page's own is refused and spends nothing; the page's own still works.
#[tokio::test]
async fn the_entry_takes_its_ticket_only_from_the_entry_page() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let t = ticket(&h, &FRESH).await;
    let body = format!(r#"{{"ticket":"{t}","theme":null}}"#);
    for headers in not_from_the_page() {
        let r = keys_with(&h, "POST", "/enter", &entry_cookie(&FRESH), &headers, &body).await;
        assert_eq!((r.status, r.body.as_str()), (403, ""), "{headers:?}");
    }
    // enter.js's own fetch (enter.js: POST /enter, same origin, application/json): the visit opens and counts.
    let r = hand_over(&h, &entry_cookie(&FRESH), &t, "null").await;
    assert_eq!(r.status, 204, "{}", r.head);
    let v = set(&r, VISIT_COOKIE);
    assert_ne!(
        browser(&h, "GET", "/v1/visit/account", &v, "").await.status,
        403
    );
    // The same fetch from a browser that sends Origin but no Sec-Fetch-Site.
    let other = [0x43; 32];
    let t2 = ticket(&h, &other).await;
    let o = format!("https://{KEYS_HOST}");
    let r = keys_with(
        &h,
        "POST",
        "/enter",
        &entry_cookie(&other),
        &format!("Origin: {o}\r\nContent-Type: application/json\r\n"),
        &format!(r#"{{"ticket":"{t2}","theme":null}}"#),
    )
    .await;
    assert_eq!(r.status, 204, "{}", r.head);
}

// The certificate helper is a server, not the page: its two routes take what it sends (no Origin, no
// Sec-Fetch-Site, a PEM chain), and the check of the page's writes never turns them into 403.
#[tokio::test]
async fn the_certificate_helpers_routes_are_not_the_pages() {
    let h = harness(Fake::default(), Limits::default(), true).await;
    let visit = enter(&h).await;
    for (path, headers) in [
        (
            "/.well-known/keys-cert",
            "Content-Type: application/pem-certificate-chain\r\n",
        ),
        (
            "/.well-known/acme-challenge",
            "Content-Type: application/json\r\n",
        ),
        ("/.well-known/acme-challenge", ""),
    ] {
        let helper = keys_with(&h, "POST", path, "", headers, "x").await;
        assert_ne!(helper.status, 403, "{path} {headers:?}: {}", helper.head);
        assert_ne!(helper.status, 0, "{path}");
        // A browser-shaped request (a visit, another site's form, the page's own headers) gains nothing over the
        // helper's: the same answer, word for word.
        for b in [
            "Sec-Fetch-Site: cross-site\r\nContent-Type: text/plain\r\n".to_owned(),
            "Sec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\n".to_owned(),
            format!("Origin: https://pb.example.org\r\n{headers}"),
        ] {
            let r = keys_with(&h, "POST", path, &visit, &b, "x").await;
            assert_eq!(
                (r.status, &r.body),
                (helper.status, &helper.body),
                "{path} {b:?}"
            );
        }
    }
    // Only those two paths and only POST: the same exemption is no way around the rule for a page route, and the
    // helper's paths take no other method.
    for m in ["PUT", "DELETE", "PATCH"] {
        assert_eq!(
            keys_with(&h, m, "/.well-known/keys-cert", "", "", "x")
                .await
                .status,
            405,
            "{m}"
        );
    }
    let r = keys_with(
        &h,
        "POST",
        "/.well-known/keys-cert/../../v1/statements",
        &visit,
        "",
        "x",
    )
    .await;
    assert_ne!(r.status, 200, "{}", r.head);
}
