//! box-ex adapters (box-ex-core WIRING.md; FORMATS §23, §47, §57, §61, §71.29).
//!
//! Owner: caphub-local-stack-5c (box-ex). See [`super`] for the rules.
//!
//! - [`BoxExchangeHttp`]: box-ex-core's `ExchangeHttp` over box-transport's public streams. One request per call, one
//!   connection per request; no redirect is followed (a 3xx goes back to the adapter as an answer, which maps it to
//!   `Unknown`); nothing is retried; only the server the key's signed connect statement names, while the integration
//!   entry in force lists it ([`KeyServer`]), is dialled, through the door's exchange port, with that entry's roots. On the
//!   development log, until its first entry for the exchange is activated, the roots are the config's. Error text is fixed wording: never the URL, query string, header values or an inner error's
//!   text. Exchange responses never feed the trusted clock (only AWS does, §47).
//! - [`TrustedNowClock`]: the adapters' `.with_trusted_clock`, read only through [`BoxDeps::trusted_now`]. Request
//!   time is the trusted now itself, never the enclave clock: it can only lag real time, so an exchange's acceptance
//!   window can only get shorter (a lagging time is refused by the exchange as a definite refusal, e.g. Bybit `10002`,
//!   Binance `-1021`).
//! - [`ExchangeOrders`]: the order-path steps box-main's `OrderPorts` takes from box-ex:
//!   - `plan_order`: reference price and plan in one call.
//!   - `sign`: every KMS receipt (answered, refused or lost) goes back in `Sign`, for `record_kms_call` before
//!     `send` (rank 13).
//!   - `send` takes the [`ExchangePrepared`] by value, and a client order id is sent at most once per boot (never
//!     resend a prepared order).
//!   - `order_status`: every `Err` is `Status::Unreachable` ("keep asking", never `NotFound`), and its own KMS calls
//!     are recorded before their signature is used.
//!   - `settle_window`: the adapter's own window, clamped to box-main's bounds. box-main's `resolve` times it on
//!     trusted now from when `send` returns.
//! - KMS calls made while an order is resolved (signed status queries) are recorded by [`RecordingKms`] as soon as
//!   the call ends, before the adapter gets the signature: answered calls with AWS's request id, refused ones with
//!   theirs, lost ones (`MaybeReached`) with an empty id and the call's nonce (§61.1). If that record is not written,
//!   the signature is withheld, so nothing is sent with it.

use std::collections::HashSet;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use box_ex_binance::Binance;
use box_ex_bybit::Bybit;
use box_ex_coinbase::Coinbase;
use box_ex_core::host::KeyServer;
use box_ex_core::{
    Account, AdapterError, Clock, ExchangeAdapter, ExchangeHttp, HttpError, HttpRequest,
    HttpResponse, KmsError, KmsReceipt, KmsSigner, MacAlg, OrderPlan, OrderState, OrderStatus,
    Prepared, Sent as ExSent, SignAlg,
};
use box_ex_deribit::Deribit;
use box_ex_okx::Okx;
use box_transport::connect::Connector;
use box_transport::tls;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::Request;
use pb_formats::order::OrderRequest;
use pb_formats::time::TrustedNow;
use pb_formats::{Exchange, IdentityId, KeyRef, TenantId};
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use tokio::time::{timeout_at, Instant};

use super::{BoxDeps, BoxRecorder};
use crate::aws_http::Driver;
use crate::orders::{Sent, Sign, Status, MAX_SETTLE_WINDOW, MIN_SETTLE_WINDOW};
use crate::trusted_time::PublicTlsTime;

/// The largest exchange answer read (Coinbase's order list pages are the biggest; a few KiB each).
pub const MAX_EXCHANGE_RESPONSE_BYTES: usize = 4 << 20;

// ---------------------------------------------------------------------------------------------------------------------
// Clock
// ---------------------------------------------------------------------------------------------------------------------

/// The adapters' clock (`.with_trusted_clock`), read only through [`BoxDeps::trusted_now`] (§67.15).
pub struct TrustedNowClock(Box<dyn Fn() -> Option<TrustedNow> + Send + Sync>);

impl TrustedNowClock {
    pub fn from_deps(deps: &BoxDeps) -> Self {
        let deps = deps.clone();
        TrustedNowClock(Box::new(move || deps.trusted_now()))
    }

    /// Over any source of `TrustedNow` (tests only: production reads [`BoxDeps::trusted_now`]).
    #[cfg(test)]
    pub fn from_fn(f: impl Fn() -> Option<TrustedNow> + Send + Sync + 'static) -> Self {
        TrustedNowClock(Box::new(f))
    }
}

impl Clock for TrustedNowClock {
    fn trusted_now_ms(&self) -> Option<i64> {
        (self.0)().and_then(|t| i64::try_from(t.ms()).ok())
    }

    /// Never the enclave clock (adapter rule 2): request time is the trusted now. `request_time_ms` asks for the
    /// trusted now first and refuses without one, so the fallback below is never used for a request.
    fn local_now_ms(&self) -> i64 {
        self.trusted_now_ms().unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------------------------------------------------

/// Whether `der` is a certificate a TLS connection can be anchored in: one whole X.509 certificate, marked as a CA, that
/// may sign certificates. Its validity dates are not judged: an anchor's dates are not used in a TLS check either.
pub fn usable_root(der: &[u8]) -> Result<(), String> {
    let (rest, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| "not an X.509 certificate".to_string())?;
    if !rest.is_empty() {
        return Err("bytes after the certificate".into());
    }
    let ca = cert
        .basic_constraints()
        .map_err(|_| "unreadable basic constraints".to_string())?
        .is_some_and(|b| b.value.ca);
    if !ca {
        return Err("not a CA certificate".into());
    }
    let signs = cert
        .key_usage()
        .map_err(|_| "unreadable key usage".to_string())?
        .is_none_or(|k| k.value.key_cert_sign());
    if !signs {
        return Err("a CA certificate that may not sign certificates".into());
    }
    RootCertStore::empty()
        .add(CertificateDer::from(der.to_vec()))
        .map_err(|_| "not usable as a TLS root".to_string())
}

/// One exchange from the image config: the roots its servers' certificates must chain to. It names no server.
#[derive(Clone, Debug)]
pub struct ExchangeEndpoint {
    pub exchange: Exchange,
    pub roots: Vec<CertificateDer<'static>>,
}

impl ExchangeEndpoint {
    /// The endpoints in the image config (`BoxConfig::exchanges`, validated at load).
    pub fn from_config(config: &crate::config::BoxConfig) -> Result<Vec<Self>, String> {
        config
            .exchanges
            .iter()
            .map(|e| {
                Ok(ExchangeEndpoint {
                    exchange: e.exchange,
                    roots: e.roots().map_err(|e| e.to_string())?,
                })
            })
            .collect()
    }
}

/// One HTTPS request to an approved exchange server. Every request of an adapter goes through it.
pub trait ApprovedHttp: Send + Sync + 'static {
    fn send_to(
        &self,
        to: &KeyServer,
        req: &HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, HttpError>> + Send;
}

/// [`ApprovedHttp`] over box-transport.
pub struct BoxExchangeHttp {
    connector: Arc<Connector>,
    clock: Arc<crate::trusted_time::TrustedClock>,
    /// The image config's roots, for a [`KeyServer`] without its own. Empty except on the development log.
    tls: std::collections::HashMap<Exchange, Arc<ClientConfig>>,
    /// One client per (exchange, host) of an entry, trusting only that entry's roots.
    listed: Mutex<std::collections::HashMap<KeyServer, Arc<ClientConfig>>>,
    call_timeout: Duration,
}

impl BoxExchangeHttp {
    /// One TLS client per exchange from the config's roots, trusting only that exchange's. Certificate validity is
    /// judged on trusted time ([`PublicTlsTime`]).
    pub fn new(
        connector: Arc<Connector>,
        deps_clock: Arc<crate::trusted_time::TrustedClock>,
        endpoints: &[ExchangeEndpoint],
        call_timeout: Duration,
    ) -> Result<Self, String> {
        if endpoints.is_empty() || call_timeout.is_zero() {
            return Err("exchange client needs endpoints and a positive call timeout".into());
        }
        let mut clients = std::collections::HashMap::new();
        for ep in endpoints {
            let mut roots = RootCertStore::empty();
            let (added, ignored) = roots.add_parsable_certificates(ep.roots.iter().cloned());
            if added == 0 || ignored != 0 {
                return Err(format!(
                    "{:?} roots: {added} usable, {ignored} unparsable (all must parse, at least one)",
                    ep.exchange
                ));
            }
            let cfg = tls::public_client_config(roots, Arc::new(PublicTlsTime(deps_clock.clone())))
                .map_err(|e| format!("{:?} TLS config: {e}", ep.exchange))?;
            if clients.insert(ep.exchange, cfg).is_some() {
                return Err(format!("{:?} is listed twice", ep.exchange));
            }
        }
        Ok(BoxExchangeHttp {
            connector,
            clock: deps_clock,
            tls: clients,
            listed: Mutex::default(),
            call_timeout,
        })
    }

    /// The TLS client for `to`: its entry's roots and no others. Without an entry, the config's, where they are kept.
    fn client(&self, to: &KeyServer) -> Option<Arc<ClientConfig>> {
        let Some(ders) = to.roots() else {
            return self.tls.get(&to.exchange()).cloned();
        };
        let mut listed = self.listed.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(c) = listed.get(to) {
            return Some(c.clone());
        }
        let mut roots = RootCertStore::empty();
        for der in ders {
            roots.add(CertificateDer::from(der.clone())).ok()?;
        }
        let time = Arc::new(PublicTlsTime(self.clock.clone()));
        let cfg = tls::public_client_config(roots, time).ok()?;
        if listed.len() >= MAX_KEPT_SERVERS {
            listed.clear();
        }
        listed.insert(to.clone(), cfg.clone());
        Some(cfg)
    }

    /// From the box's handles: the connector and trusted clock in `deps`. The config's roots are checked on every log
    /// and kept only on the development log: elsewhere a server without an entry's roots is never dialled.
    pub fn from_deps(
        deps: &BoxDeps,
        endpoints: &[ExchangeEndpoint],
        call_timeout: Duration,
    ) -> Result<Self, String> {
        let mut http = Self::new(
            deps.connector.clone(),
            deps.clock.clone(),
            endpoints,
            call_timeout,
        )?;
        if !crate::roots::is_dev_log(&deps.config) {
            http.tls.clear();
        }
        Ok(http)
    }

    async fn send_once(
        &self,
        to: &KeyServer,
        req: &HttpRequest,
    ) -> Result<HttpResponse, HttpError> {
        let not_sent = |m: &str| HttpError::NotSent(m.to_string());
        let maybe_sent = |m: &str| HttpError::MaybeSent(m.to_string());

        // Everything that can be refused is refused before a connection exists.
        let rest = req
            .url
            .strip_prefix("https://")
            .ok_or_else(|| not_sent("the request URL is not https"))?;
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let (host, target) = rest.split_at(split);
        if host != to.host() {
            return Err(not_sent("the request host is not the approved one"));
        }
        let Some(cfg) = self.client(to) else {
            return Err(not_sent("the exchange is not configured"));
        };
        let target = match target {
            "" => "/".to_string(),
            t if t.starts_with('?') => format!("/{t}"),
            t => t.to_string(),
        };
        let method = hyper::Method::from_bytes(req.method.as_bytes())
            .map_err(|_| not_sent("the request method is invalid"))?;
        let mut builder = Request::builder().method(method).uri(target);
        for (name, value) in &req.headers {
            let lower = name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "host" | "connection" | "content-length" | "transfer-encoding" | "te" | "upgrade"
            ) {
                return Err(not_sent("the request sets a header the transport owns"));
            }
            builder = builder.header(name.as_str(), value.as_str());
        }
        let request = builder
            .header(hyper::header::HOST, host)
            .header(hyper::header::CONNECTION, "close")
            .body(Full::new(Bytes::copy_from_slice(&req.body)))
            .map_err(|_| not_sent("the request could not be built"))?;

        let deadline = Instant::now() + self.call_timeout;
        let stream = timeout_at(deadline, self.connector.connect_exchange(host, cfg))
            .await
            .unwrap_or(Err(box_transport::Error::ConnectTimeout))
            .map_err(|e| {
                eprintln!("caphub-box: exchange {host}: {}", connect_failure(&e));
                not_sent("connect or TLS failed")
            })?;
        let (mut sender, conn) = timeout_at(
            deadline,
            crate::http_client::http1().handshake(hyper_util::rt::TokioIo::new(stream)),
        )
        .await
        .map_err(|_| not_sent("HTTP setup timed out"))?
        .map_err(|_| not_sent("HTTP setup failed"))?;
        let _driver = Driver(tokio::spawn(conn));

        // From here bytes of the request may reach the exchange.
        let resp = timeout_at(deadline, sender.send_request(request))
            .await
            .map_err(|_| maybe_sent("no answer before the deadline"))?
            .map_err(|_| maybe_sent("the exchange connection failed during the request"))?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let declared = resp
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if declared.is_some_and(|n| n > MAX_EXCHANGE_RESPONSE_BYTES as u64) {
            return Err(maybe_sent("the answer is over the size limit"));
        }
        let body = timeout_at(
            deadline,
            Limited::new(resp.into_body(), MAX_EXCHANGE_RESPONSE_BYTES).collect(),
        )
        .await
        .map_err(|_| maybe_sent("the answer did not arrive before the deadline"))?
        .map_err(|_| maybe_sent("the answer was cut off or over the size limit"))?
        .to_bytes()
        .to_vec();
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

/// Why an exchange server was not reached, for the box's log: fixed words, so a refusal by the door and an untrusted
/// certificate can be told apart (callers see the same answer for both).
fn connect_failure(e: &box_transport::Error) -> String {
    use box_transport::Error as E;
    match e {
        E::DoorRefused(status) => format!("door_refused {status}"),
        E::Tls(rustls::Error::InvalidCertificate(_)) => "tls_untrusted".into(),
        E::Tls(_) | E::HandshakeTimeout | E::NotTls13 => "tls_failed".into(),
        _ => "unreachable".into(),
    }
}

impl ApprovedHttp for BoxExchangeHttp {
    async fn send_to(&self, to: &KeyServer, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
        self.send_once(to, req).await
    }
}

/// One adapter's HTTP: the shared client, bound to the server its key's connect statement names. Unbound, it sends nothing.
pub struct BoundHttp<H> {
    http: Arc<H>,
    to: Option<KeyServer>,
}

impl<H: ApprovedHttp> ExchangeHttp for BoundHttp<H> {
    async fn send(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
        match &self.to {
            Some(to) => self.http.send_to(to, req).await,
            None => Err(HttpError::NotSent("no approved exchange server".into())),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// KMS receipts
// ---------------------------------------------------------------------------------------------------------------------

/// The order a KMS call serves: who its `KmsCall` record belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderCtx {
    pub tenant: TenantId,
    pub key_ref: KeyRef,
    pub request_id: String,
}

impl OrderCtx {
    pub fn of(req: &OrderRequest) -> Self {
        OrderCtx {
            tenant: req.tenant.clone(),
            key_ref: req.key_ref.clone(),
            request_id: req.request_id.clone(),
        }
    }
}

/// Whose stream a KMS call's `KmsCall` record goes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordTarget {
    /// A query an order needs (its status, the account's fills): the tenant's stream, with the order's request id.
    Order(OrderCtx),
    /// A key check (keys-intake `check_key`) or a regular read of the key's fills: the key owner's identity stream (FORMATS 8, 52).
    Key { owner: IdentityId, key_ref: KeyRef },
}

/// Where `KmsCall` records go. Production: the box's recorder.
pub trait KmsCallSink: Send + Sync + 'static {
    /// An order's KMS call. `Ok` only once the ledger confirmed the record.
    fn kms_call(
        &self,
        ctx: &OrderCtx,
        receipt: &KmsReceipt,
    ) -> impl Future<Output = Result<(), ()>> + Send;
    /// A key check's KMS call, in the owner's identity stream. `Ok` only once the ledger confirmed the record; a sink
    /// that can't record it refuses (the signature is then never used).
    fn kms_call_key(
        &self,
        _owner: &IdentityId,
        _key_ref: &KeyRef,
        _receipt: &KmsReceipt,
    ) -> impl Future<Output = Result<(), ()>> + Send {
        async { Err(()) }
    }
}

impl KmsCallSink for BoxRecorder {
    async fn kms_call(&self, ctx: &OrderCtx, r: &KmsReceipt) -> Result<(), ()> {
        BoxRecorder::kms_call(
            self,
            r.op,
            Some(ctx.key_ref.clone()),
            &r.aws_request_id,
            &r.client_nonce,
            Some(&ctx.request_id),
            Some(ctx.tenant.clone()),
            None,
        )
        .await
        .map(|_| ())
        .map_err(|_| ())
    }

    async fn kms_call_key(
        &self,
        owner: &IdentityId,
        key_ref: &KeyRef,
        r: &KmsReceipt,
    ) -> Result<(), ()> {
        BoxRecorder::kms_call(
            self,
            r.op,
            Some(key_ref.clone()),
            &r.aws_request_id,
            &r.client_nonce,
            None,
            None,
            Some(owner.clone()),
        )
        .await
        .map(|_| ())
        .map_err(|_| ())
    }
}

impl<S: KmsCallSink> KmsCallSink for Arc<S> {
    async fn kms_call(&self, ctx: &OrderCtx, r: &KmsReceipt) -> Result<(), ()> {
        (**self).kms_call(ctx, r).await
    }
    async fn kms_call_key(
        &self,
        owner: &IdentityId,
        key_ref: &KeyRef,
        r: &KmsReceipt,
    ) -> Result<(), ()> {
        (**self).kms_call_key(owner, key_ref, r).await
    }
}

/// What a KMS call made inside an adapter call does with its receipt.
#[derive(Clone, Debug)]
enum KmsScope {
    /// The caller gets the receipts back and records them before sending (`sign` → box-main `record_kms_call`).
    Collect,
    /// Recorded here before the signature is returned to the adapter (`order_status`, `check_key`).
    Record(RecordTarget),
}

tokio::task_local! {
    static KMS_SCOPE: KmsScope;
    static KEY_CHECK_HOST: KeyServer;
}

/// Runs a key check (or a connect, which checks a pasted secret) against the server `to`. Outside this scope a key
/// check dials nothing.
pub async fn with_key_check_host<F: Future>(to: KeyServer, check: F) -> F::Output {
    KEY_CHECK_HOST.scope(to, check).await
}

fn key_check_host(exchange: Exchange) -> Result<KeyServer, keys_intake::ports::ExchangeError> {
    KEY_CHECK_HOST
        .try_with(|h| h.clone())
        .ok()
        .filter(|h| h.exchange() == exchange)
        .ok_or_else(|| {
            keys_intake::ports::ExchangeError::Rejected("exchange_host_not_approved".into())
        })
}

/// The KMS port the adapters hold. Outside an [`ExchangeOrders`] call there is no scope, and no KMS call is made.
pub struct RecordingKms<K, S> {
    inner: Arc<K>,
    sink: Arc<S>,
}

impl<K, S> Clone for RecordingKms<K, S> {
    fn clone(&self) -> Self {
        RecordingKms {
            inner: self.inner.clone(),
            sink: self.sink.clone(),
        }
    }
}

fn kms_scope() -> Result<KmsScope, KmsError> {
    KMS_SCOPE
        .try_with(|s| s.clone())
        .map_err(|_| KmsError::NotReached("KMS used outside an exchange call scope".into()))
}

impl<K: KmsSigner, S: KmsCallSink> RecordingKms<K, S> {
    async fn after(
        &self,
        scope: KmsScope,
        r: Result<(Vec<u8>, KmsReceipt), KmsError>,
    ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        let KmsScope::Record(target) = scope else {
            return r;
        };
        let receipt = match &r {
            Ok((_, receipt))
            | Err(KmsError::Failed { receipt, .. })
            | Err(KmsError::MaybeReached { receipt, .. }) => receipt.clone(),
            Err(KmsError::NotReached(_)) | Err(KmsError::Local(_)) => return r,
        };
        let recorded = match &target {
            RecordTarget::Order(ctx) => self.sink.kms_call(ctx, &receipt).await,
            RecordTarget::Key { owner, key_ref } => {
                self.sink.kms_call_key(owner, key_ref, &receipt).await
            }
        };
        match recorded {
            Ok(()) => r,
            // Not recorded: the signature is never used (the record stays queued if it was signed).
            Err(()) => match r {
                Ok(_) => Err(KmsError::Local(
                    "the KmsCall record was not written; the signature is not used".into(),
                )),
                e => e,
            },
        }
    }
}

impl<K: KmsSigner, S: KmsCallSink> KmsSigner for RecordingKms<K, S> {
    async fn generate_mac(
        &self,
        key_arn: &str,
        alg: MacAlg,
        message: &[u8],
    ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        let scope = kms_scope()?;
        let r = self.inner.generate_mac(key_arn, alg, message).await;
        self.after(scope, r).await
    }

    async fn sign(
        &self,
        key_arn: &str,
        alg: SignAlg,
        message: &[u8],
    ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        let scope = kms_scope()?;
        let r = self.inner.sign(key_arn, alg, message).await;
        self.after(scope, r).await
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Order steps
// ---------------------------------------------------------------------------------------------------------------------

enum Adapter<K, H> {
    Bybit(Bybit<K, H>),
    Binance(Binance<K, H>),
    Okx(Okx<K, H>),
    Deribit(Deribit<K, H>),
    Coinbase(Coinbase<K, H>),
}

macro_rules! each {
    ($adapter:expr, $a:ident => $body:expr) => {
        match $adapter {
            Adapter::Bybit($a) => $body,
            Adapter::Binance($a) => $body,
            Adapter::Okx($a) => $body,
            Adapter::Deribit($a) => $body,
            Adapter::Coinbase($a) => $body,
        }
    };
}

/// A cancel changes no size or price: it needs no reference price, no plan on the instrument's rules and no limits.
pub fn is_cancel(order: &OrderRequest) -> bool {
    order
        .change
        .as_ref()
        .is_some_and(|c| c.action == pb_formats::order::ChangeAction::Cancel)
}

/// A signed order, ready for exactly one [`ExchangeOrders::send`]. Not `Clone`: sending consumes it.
pub struct ExchangePrepared {
    to: KeyServer,
    prepared: Prepared,
}

impl ExchangePrepared {
    pub fn exchange(&self) -> Exchange {
        self.to.exchange()
    }
    pub fn client_order_id(&self) -> &str {
        &self.prepared.client_order_id
    }
}

impl std::fmt::Debug for ExchangePrepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ExchangePrepared({:?}, {}, {} requests)",
            self.to.exchange(),
            self.prepared.client_order_id,
            self.prepared.requests.len()
        )
    }
}

/// The adapter type held per approved server.
type Bound<K, H, S> = Adapter<RecordingKms<K, S>, BoundHttp<H>>;

type Servers<K, H, S> = std::collections::HashMap<KeyServer, Arc<Bound<K, H, S>>>;

/// Most approved servers with a kept adapter (instrument rules are cached per server); past it the cache starts over.
const MAX_KEPT_SERVERS: usize = 256;

/// box-ex's order steps for box-main's `OrderPorts`, one adapter per approved exchange server. Build exactly one per
/// boot and share it: the never-resend guard lives in it.
pub struct ExchangeOrders<K, H, S> {
    kms: Arc<K>,
    http: Arc<H>,
    sink: Arc<S>,
    /// The configured exchanges' adapters with no server: what needs no request (ids).
    unbound: Vec<Bound<K, H, S>>,
    servers: Mutex<Servers<K, H, S>>,
    /// Every client order id sent in this boot. One goes only days after its request can no longer come again
    /// ([`Self::forget_old_ids`]); one whose age can't be told stays.
    sent: Mutex<HashSet<(Exchange, String)>>,
    /// Ids from before this time are gone from `sent`.
    sent_since: std::sync::atomic::AtomicI64,
    /// The adapters' clock: key checks are dated by it (`checked_at`).
    clock: Arc<dyn Clock>,
}

impl<K: KmsSigner, H: ApprovedHttp, S: KmsCallSink> ExchangeOrders<K, H, S> {
    /// `exchanges`: the configured ones, each once.
    pub fn new(
        kms: Arc<K>,
        http: Arc<H>,
        sink: Arc<S>,
        clock: Arc<dyn Clock>,
        exchanges: &[Exchange],
    ) -> Result<Self, String> {
        let mut seen = HashSet::new();
        if let Some(e) = exchanges.iter().find(|e| !seen.insert(**e)) {
            return Err(format!("{e:?} is listed twice"));
        }
        let mut orders = ExchangeOrders {
            kms,
            http,
            sink,
            unbound: Vec::new(),
            servers: Mutex::default(),
            sent: Mutex::new(HashSet::new()),
            sent_since: std::sync::atomic::AtomicI64::new(0),
            clock,
        };
        orders.unbound = exchanges.iter().map(|e| orders.build(*e, None)).collect();
        Ok(orders)
    }

    fn build(&self, exchange: Exchange, to: Option<KeyServer>) -> Bound<K, H, S> {
        let url = match &to {
            Some(h) => format!("https://{}", h.host()),
            None => "https://exchange.invalid".to_string(),
        };
        let t = to.as_ref().map(KeyServer::tighten).unwrap_or_default();
        let k = RecordingKms {
            inner: self.kms.clone(),
            sink: self.sink.clone(),
        };
        let h = BoundHttp {
            http: self.http.clone(),
            to,
        };
        let c = self.clock.clone();
        match exchange {
            Exchange::Bybit => {
                Adapter::Bybit(Bybit::new(k, h, &url).with_trusted_clock(c).with_tighten(t))
            }
            Exchange::Binance => Adapter::Binance(
                Binance::new(k, h, &url)
                    .with_trusted_clock(c)
                    .with_tighten(t),
            ),
            Exchange::Okx => {
                Adapter::Okx(Okx::new(k, h, &url).with_trusted_clock(c).with_tighten(t))
            }
            Exchange::Deribit => Adapter::Deribit(
                Deribit::new(k, h, &url)
                    .with_trusted_clock(c)
                    .with_tighten(t),
            ),
            Exchange::Coinbase => Adapter::Coinbase(
                Coinbase::new(k, h, &url)
                    .with_trusted_clock(c)
                    .with_tighten(t),
            ),
        }
    }

    /// The configured exchange's adapter with no server: it can send nothing.
    fn unbound(&self, exchange: Exchange) -> Result<&Bound<K, H, S>, AdapterError> {
        self.unbound
            .iter()
            .find(|a| each!(a, x => x.exchange()) == exchange)
            .ok_or_else(|| AdapterError::Malformed(format!("{exchange:?} is not configured")))
    }

    /// The adapter that talks to `to`, and only to it.
    fn adapter(&self, to: &KeyServer) -> Result<Arc<Bound<K, H, S>>, AdapterError> {
        self.unbound(to.exchange())?;
        let mut servers = self.servers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(a) = servers.get(to) {
            return Ok(a.clone());
        }
        if servers.len() >= MAX_KEPT_SERVERS {
            servers.clear();
        }
        let a = Arc::new(self.build(to.exchange(), Some(to.clone())));
        servers.insert(to.clone(), a.clone());
        Ok(a)
    }

    /// The band reference (WIRING "band reference", §56.6): the mark price where the instrument has one, else the last
    /// trade, exactly as the adapter read it. One exchange call; pass the value to [`Self::plan_at`] and to box-limits
    /// (one reference per order). `Err` → `ExchangeUnavailable` (`Malformed` for an unknown symbol).
    pub async fn reference_price(
        &self,
        to: &KeyServer,
        symbol: &str,
    ) -> Result<pb_formats::Decimal, AdapterError> {
        let a = self.adapter(to)?;
        let reference = each!(&*a, x => x.reference_price(symbol).await)?;
        Ok(box_ex_core::decimal::to_pb(reference))
    }

    /// The plan at a reference from [`Self::reference_price`] (WIRING "plan"): no second reference call, so the plan is
    /// priced on exactly the reference box-limits checks. `ExchangeUnavailable` / `Protocol` → `ExchangeUnavailable`,
    /// `Malformed` → refused `Malformed`, `Exchange{code}` → refused `ExchangeRejected`.
    pub async fn plan_at(
        &self,
        to: &KeyServer,
        order: &OrderRequest,
        reference: &pb_formats::Decimal,
        band_bps: Option<u32>,
    ) -> Result<OrderPlan, AdapterError> {
        let reference = box_ex_core::decimal::positive(reference, "reference price")?;
        if order.exchange != to.exchange() {
            return Err(AdapterError::Malformed(
                "the approved server is another exchange's".into(),
            ));
        }
        let a = self.adapter(to)?;
        each!(&*a, x => x.plan(order, reference, band_bps).await)
    }

    /// Both in one, for a band that does not depend on the reference: `(reference, plan)`, the plan priced on that
    /// reference.
    pub async fn plan_order(
        &self,
        to: &KeyServer,
        order: &OrderRequest,
        band_bps: Option<u32>,
    ) -> Result<(pb_formats::Decimal, OrderPlan), AdapterError> {
        if is_cancel(order) {
            return Ok((
                pb_formats::Decimal("0".into()),
                self.plan_cancel(to, order)?,
            ));
        }
        let reference = self.reference_price(to, &order.symbol).await?;
        let plan = self.plan_at(to, order, &reference, band_bps).await?;
        Ok((reference, plan))
    }

    /// The plan of a cancel: nothing is asked for it.
    fn plan_cancel(&self, to: &KeyServer, order: &OrderRequest) -> Result<OrderPlan, AdapterError> {
        if order.exchange != to.exchange() {
            return Err(AdapterError::Malformed(
                "the approved server is another exchange's".into(),
            ));
        }
        let a = self.unbound(order.exchange)?;
        let instrument =
            each!(a, x => box_ex_core::Instrument::parse(&order.symbol, x.categories()))?;
        let cid = each!(a, x => x.client_order_id(&order.request_id))?;
        box_ex_core::plan_cancel(order, instrument, cid)
    }

    /// Signs the plan. Every KMS call's receipt comes back, whatever the outcome, for `record_kms_call` before
    /// [`Self::send`] (§23 step 2, §61.1; rank 13). A signed order with no receipt is never possible with a KMS key.
    pub async fn sign(
        &self,
        to: &KeyServer,
        account: &Account,
        plan: &OrderPlan,
    ) -> Sign<ExchangePrepared, KmsReceipt> {
        let mut receipts = Vec::new();
        let Ok(a) = self.adapter(to) else {
            return Sign::Failed(receipts);
        };
        let r = KMS_SCOPE
            .scope(KmsScope::Collect, async {
                each!(&*a, x => x.prepare(account, plan, &mut receipts).await)
            })
            .await;
        match r {
            Ok(prepared) => Sign::Signed(
                ExchangePrepared {
                    to: to.clone(),
                    prepared,
                },
                receipts,
            ),
            Err(_) => Sign::Failed(receipts),
        }
    }

    /// Once a day, drops the ids whose request lies two days before the request window (00:00 UTC yesterday). Such a
    /// request is refused as malformed before anything is looked up, and a signed order waits seconds, never days.
    fn forget_old_ids(&self) {
        use box_limits::request_id::{request_id_of_client_order_id, uuid_v7_millis, DAY_MS};
        use std::sync::atomic::Ordering;
        let Some(now) = self.clock.trusted_now_ms() else {
            return;
        };
        let since = box_limits::index::query_since(now) - 2 * DAY_MS;
        if self.sent_since.fetch_max(since, Ordering::SeqCst) >= since {
            return;
        }
        let old = |id: &str| {
            request_id_of_client_order_id(id)
                .and_then(|r| uuid_v7_millis(&r))
                .is_some_and(|at| at < since)
        };
        let mut sent = self.sent.lock().unwrap_or_else(|p| p.into_inner());
        sent.retain(|(_, id)| !old(id));
    }

    /// Sends once. A client order id this boot already sent is not sent again: the answer is `Unknown`, so box-main
    /// resolves it through `order_status`.
    pub async fn send(&self, prepared: ExchangePrepared) -> ExSent {
        let key = (
            prepared.to.exchange(),
            prepared.prepared.client_order_id.clone(),
        );
        self.forget_old_ids();
        {
            let mut sent = self.sent.lock().unwrap_or_else(|p| p.into_inner());
            if sent.contains(&key) {
                return ExSent::Unknown;
            }
            sent.insert(key);
        }
        let Ok(a) = self.adapter(&prepared.to) else {
            return ExSent::NotSent {
                reason: "exchange not configured".into(),
            };
        };
        // No KMS scope: a receipt made here would have nowhere to go, so a KMS call during a send fails closed
        // (`NotReached`, nothing signed, nothing sent with it).
        each!(&*a, x => x.send(&prepared.prepared).await)
    }

    /// `order_status` for box-main's `resolve`: any `Err` is `Unreachable` (keep asking, never `NotFound`). Its KMS
    /// calls are recorded for `ctx` before their signatures are used.
    pub async fn order_status(
        &self,
        ctx: &OrderCtx,
        to: &KeyServer,
        account: &Account,
        symbol: &str,
        client_order_id: &str,
    ) -> Status {
        let Ok(a) = self.adapter(to) else {
            return Status::Unreachable;
        };
        let mut receipts = Vec::new();
        let r = KMS_SCOPE
            .scope(KmsScope::Record(RecordTarget::Order(ctx.clone())), async {
                each!(&*a, x => x.order_status(account, symbol, client_order_id, &mut receipts).await)
            })
            .await;
        Self::status_of(r)
    }

    /// The size the exchange holds for the order an amend names; None when it can't be read. Recorded like a status read.
    pub async fn order_size(
        &self,
        ctx: &OrderCtx,
        to: &KeyServer,
        account: &Account,
        order: &OrderRequest,
    ) -> Option<box_ex_core::Amount> {
        let (a, plan) = (self.adapter(to).ok()?, self.plan_change(to, order).ok()?);
        let mut receipts = Vec::new();
        KMS_SCOPE
            .scope(KmsScope::Record(RecordTarget::Order(ctx.clone())), async {
                each!(&*a, x => x.order_size(account, &plan, &mut receipts).await)
            })
            .await
            .ok()
    }

    /// As [`Self::order_status`], for a cancel or an amend: whether it is in force.
    pub async fn change_status(
        &self,
        ctx: &OrderCtx,
        to: &KeyServer,
        account: &Account,
        order: &OrderRequest,
    ) -> Status {
        let (Ok(a), Ok(plan)) = (self.adapter(to), self.plan_change(to, order)) else {
            return Status::Unreachable;
        };
        let mut receipts = Vec::new();
        let r = KMS_SCOPE
            .scope(KmsScope::Record(RecordTarget::Order(ctx.clone())), async {
                each!(&*a, x => x.change_status(account, &plan, &mut receipts).await)
            })
            .await;
        Self::status_of(r)
    }

    /// Every fill of the account since `since`, at least in `symbols`, as the adapter lists them. Its KMS calls are
    /// recorded for `record` before their signatures are used. `Err`: the list is not complete, and nothing follows from it.
    pub async fn fills_of(
        &self,
        record: RecordTarget,
        to: &KeyServer,
        account: &Account,
        symbols: &[String],
        since: pb_formats::UnixMillis,
    ) -> Result<Vec<box_ex_core::Fill>, AdapterError> {
        let a = self.adapter(to)?;
        let mut receipts = Vec::new();
        KMS_SCOPE
            .scope(KmsScope::Record(record), async {
                each!(&*a, x => x.fills_of(account, symbols, since, &mut receipts).await)
            })
            .await
    }

    /// What `change_status` compares with: a cancel's plan, or the amended size and price as PB sent them (they passed
    /// every check when the change was approved).
    fn plan_change(&self, to: &KeyServer, order: &OrderRequest) -> Result<OrderPlan, AdapterError> {
        if is_cancel(order) {
            return self.plan_cancel(to, order);
        }
        let price = order
            .price
            .as_ref()
            .ok_or_else(|| AdapterError::Malformed("an amend needs a price".into()))?;
        let a = self.unbound(order.exchange)?;
        Ok(OrderPlan {
            instrument: each!(a, x => box_ex_core::Instrument::parse(&order.symbol, x.categories()))?,
            client_order_id: each!(a, x => x.client_order_id(&order.request_id))?,
            buy: true,
            qty: box_ex_core::decimal::positive(&order.qty, "quantity")?,
            limit_price: Some(box_ex_core::decimal::positive(price, "price")?),
            reduce_only: false,
            set_leverage: None,
            notional_usd: Default::default(),
            size_usd: Default::default(),
            terms: Default::default(),
            change: order.change.clone(),
        })
    }

    fn status_of(r: Result<OrderStatus, AdapterError>) -> Status {
        match r {
            Ok(OrderStatus::Found {
                state: OrderState::Rejected { code },
                ..
            }) => Status::Rejected { code },
            Ok(OrderStatus::Found {
                exchange_order_id, ..
            }) => Status::Live { exchange_order_id },
            Ok(OrderStatus::NotFound) => Status::NotFound,
            Err(_) => Status::Unreachable,
        }
    }

    /// The client order id the adapter sends for `request_id` (the one `order_status` looks up).
    pub fn client_order_id(
        &self,
        exchange: Exchange,
        request_id: &str,
    ) -> Result<String, AdapterError> {
        let a = self.unbound(exchange)?;
        each!(a, x => x.client_order_id(request_id))
    }

    /// The settle window at `to` (§23.4, §57.6): the longer of the adapter's own and its integration's, clamped to
    /// box-main's bounds; an unconfigured exchange gets the longest.
    pub fn settle_window(&self, to: &KeyServer) -> Duration {
        self.adapter(to)
            .map(|a| each!(&*a, x => x.settle_window()))
            .unwrap_or(MAX_SETTLE_WINDOW)
            .clamp(MIN_SETTLE_WINDOW, MAX_SETTLE_WINDOW)
    }
}

impl<K: KmsSigner, S: KmsCallSink> ExchangeOrders<K, BoxExchangeHttp, S> {
    /// The box's wiring: the trusted clock from `deps`.
    pub fn from_deps(
        deps: &BoxDeps,
        kms: Arc<K>,
        http: Arc<BoxExchangeHttp>,
        sink: Arc<S>,
        endpoints: &[ExchangeEndpoint],
    ) -> Result<Self, String> {
        let list: Vec<Exchange> = endpoints.iter().map(|e| e.exchange).collect();
        Self::new(
            kms,
            http,
            sink,
            Arc::new(TrustedNowClock::from_deps(deps)),
            &list,
        )
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// keys-intake's ExchangePort (FORMATS §42, §52, §55)
// ---------------------------------------------------------------------------------------------------------------------

/// What each exchange accepts (FORMATS §42.2: bring-your-own wherever the exchange takes a user-supplied public key;
/// pasted only for exchange-issued secrets). From the adapters' own key kinds (box-ex-core WIRING.md):
/// - Bybit: HMAC (pasted); RSA (bring-your-own, the user registers the public key).
/// - Binance: HMAC (pasted); Ed25519 and RSA (bring-your-own).
/// - OKX: HMAC (pasted), with the API passphrase.
/// - Deribit: HMAC (pasted).
/// - Coinbase (CDP): exchange-issued ECDSA P-256 or Ed25519 private keys (pasted).
pub fn exchange_profile(exchange: Exchange) -> keys_intake::ports::ExchangeProfile {
    use keys_intake::ports::{ExchangeProfile, Passphrase};
    use pb_formats::KeySpec::*;
    let (bring_your_own, pasted, passphrase) = match exchange {
        Exchange::Bybit => (vec![Rsa2048], vec![HmacSha256], Passphrase::None),
        Exchange::Binance => (vec![Ed25519, Rsa2048], vec![HmacSha256], Passphrase::None),
        Exchange::Okx => (vec![], vec![HmacSha256], Passphrase::Required),
        Exchange::Deribit => (vec![], vec![HmacSha256], Passphrase::None),
        Exchange::Coinbase => (vec![], vec![EcdsaP256, Ed25519], Passphrase::None),
    };
    ExchangeProfile {
        bring_your_own,
        pasted,
        passphrase,
    }
}

fn key_kind(spec: pb_formats::KeySpec) -> box_ex_core::KeyKind {
    use box_ex_core::KeyKind;
    use pb_formats::KeySpec::*;
    match spec {
        HmacSha256 | HmacSha512 => KeyKind::Hmac,
        Rsa2048 | Rsa4096 => KeyKind::Rsa,
        Ed25519 => KeyKind::Ed25519,
        EcdsaP256 => KeyKind::EcdsaP256,
    }
}

/// The key material for a pasted secret (keys-intake `key_material`). The errors are fixed text: never a byte of the
/// secret.
/// - HMAC: the secret's bytes exactly as the exchange signs with them (all four HMAC exchanges sign with the text).
/// - Coinbase ECDSA P-256: the CDP private key (PEM SEC1 or PKCS#8, also with literal `\n` escapes as in CDP's JSON,
///   or base64 DER), as PKCS#8 v1 DER.
/// - Coinbase Ed25519: the CDP secret (base64 of the 32-byte seed and 32-byte public key, or a PKCS#8 PEM), as
///   PKCS#8 v1 DER.
pub fn pasted_key_material(
    exchange: Exchange,
    spec: pb_formats::KeySpec,
    secret: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use pb_formats::KeySpec;
    use zeroize::Zeroizing;
    if !exchange_profile(exchange).pasted.contains(&spec) {
        return Err("this key type can't be pasted for this exchange".into());
    }
    // Built in place with full capacity, so no partly filled buffer holding the secret is freed unwiped.
    let trimmed = secret.trim();
    let mut text = Zeroizing::new(String::with_capacity(trimmed.len()));
    let mut rest = trimmed;
    while let Some(i) = rest.find("\\n") {
        text.push_str(&rest[..i]);
        text.push('\n');
        rest = &rest[i + 2..];
    }
    text.push_str(rest);
    match spec {
        KeySpec::HmacSha256 => {
            let ok = (1..=256).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_graphic());
            if !ok {
                return Err("the secret must be 1 to 256 printable characters".into());
            }
            Ok(Zeroizing::new(text.as_bytes().to_vec()))
        }
        KeySpec::EcdsaP256 => {
            // SEC1 or PKCS#8 (from_private_key_der takes both), as one PEM section or base64 DER.
            let der = match pem_section(&text) {
                Some((label, der)) if label == PEM_SEC1 || label == PEM_PKCS8 => Some(der),
                Some(_) => None,
                None => b64_wiped(&text),
            }
            .ok_or_else(|| "not an ECDSA P-256 private key".to_string())?;
            let kp = aws_lc_rs::signature::EcdsaKeyPair::from_private_key_der(
                &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                &der,
            )
            .map_err(|_| "not an ECDSA P-256 private key".to_string())?;
            let doc = kp
                .to_pkcs8v1()
                .map_err(|_| "the key could not be encoded".to_string())?;
            Ok(Zeroizing::new(doc.as_ref().to_vec()))
        }
        KeySpec::Ed25519 => {
            use aws_lc_rs::signature::Ed25519KeyPair;
            let kp = if let Some((label, der)) = pem_section(&text) {
                if label != PEM_PKCS8 {
                    return Err("not an Ed25519 private key".into());
                }
                Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
                    .map_err(|_| "not an Ed25519 private key".to_string())?
            } else {
                let raw =
                    b64_wiped(&text).ok_or_else(|| "not an Ed25519 private key".to_string())?;
                if raw.len() != 64 {
                    return Err("an Ed25519 secret is 64 bytes (seed and public key)".into());
                }
                Ed25519KeyPair::from_seed_and_public_key(&raw[..32], &raw[32..])
                    .map_err(|_| "the Ed25519 seed and public key don't match".to_string())?
            };
            let doc = kp
                .to_pkcs8v1()
                .map_err(|_| "the key could not be encoded".to_string())?;
            Ok(Zeroizing::new(doc.as_ref().to_vec()))
        }
        _ => Err("this key type can't be pasted for this exchange".into()),
    }
}

/// PEM labels of the private keys a pasted secret may be: SEC1 (`EC` keys) and PKCS#8.
const PEM_SEC1: &str = "EC PRIVATE KEY";
const PEM_PKCS8: &str = "PRIVATE KEY";

/// Base64 (whitespace ignored) decoded straight into a pre-sized buffer that is wiped on drop, on success and failure
/// alike: no intermediate copy of secret bytes is ever freed unwiped (3b-5 security pass).
fn b64_wiped(s: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    use base64::Engine;
    let mut compact = zeroize::Zeroizing::new(String::with_capacity(s.len()));
    compact.extend(s.chars().filter(|c| !c.is_whitespace()));
    let mut out = zeroize::Zeroizing::new(vec![0u8; compact.len() / 4 * 3 + 3]);
    let n = base64::engine::general_purpose::STANDARD
        .decode_slice(compact.as_bytes(), &mut out[..])
        .ok()?;
    out.truncate(n); // in place: no reallocation
    Some(out)
}

/// The first PEM section of `text`: its label and its body decoded by [`b64_wiped`]. One pass, no PEM library (whose
/// buffers aren't wiped). `None` when `text` has no complete section or the body isn't base64.
fn pem_section(text: &str) -> Option<(&str, zeroize::Zeroizing<Vec<u8>>)> {
    const DASHES: &str = "-----";
    let start = text.find(&format!("{DASHES}BEGIN "))? + DASHES.len() + "BEGIN ".len();
    let after = &text[start..];
    let label_end = after.find(DASHES)?;
    let label = &after[..label_end];
    let body = &after[label_end + DASHES.len()..];
    let end = body.find(&format!("{DASHES}END {label}{DASHES}"))?;
    Some((label, b64_wiped(&body[..end])?))
}
/// An adapter error as keys-intake's: no detail from the exchange (it could echo a key id or signature) except a short
/// refusal code.
fn exchange_error(e: AdapterError) -> keys_intake::ports::ExchangeError {
    use keys_intake::ports::ExchangeError;
    match e {
        AdapterError::Exchange { code, .. } => {
            let ok = !code.is_empty()
                && code.len() <= 32
                && code
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
            ExchangeError::Rejected(if ok { code } else { "rejected".into() })
        }
        AdapterError::Malformed(_) => ExchangeError::Rejected("malformed".into()),
        AdapterError::NoTrustedTime => ExchangeError::Unavailable("no trusted time".into()),
        AdapterError::Kms(_) => ExchangeError::Unavailable("kms".into()),
        AdapterError::ExchangeUnavailable(_) => ExchangeError::Unavailable("exchange".into()),
        AdapterError::Protocol(_) => ExchangeError::Unavailable("unexpected answer".into()),
    }
}

impl<K: KmsSigner, H: ApprovedHttp, S: KmsCallSink> ExchangeOrders<K, H, S> {
    fn checked_at(&self) -> Result<pb_formats::UnixMillis, keys_intake::ports::ExchangeError> {
        self.clock
            .trusted_now_ms()
            .ok_or_else(|| keys_intake::ports::ExchangeError::Unavailable("no trusted time".into()))
    }
}

impl<K: KmsSigner, H: ApprovedHttp, S: KmsCallSink> keys_intake::ports::ExchangePort
    for ExchangeOrders<K, H, S>
{
    fn profile(&self, exchange: Exchange) -> keys_intake::ports::ExchangeProfile {
        exchange_profile(exchange)
    }

    fn key_material(
        &self,
        exchange: Exchange,
        spec: pb_formats::KeySpec,
        secret: &str,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        pasted_key_material(exchange, spec, secret)
    }

    /// §52.2: signed in the enclave with the plaintext, no KMS key exists. Run with no KMS scope: an adapter that tried
    /// KMS here would fail closed (`NotReached`).
    async fn check_pasted(
        &self,
        req: &keys_intake::ports::PastedCheckRequest,
        material: &[u8],
        passphrase: Option<&str>,
    ) -> Result<pb_formats::keys::KeyVerification, keys_intake::ports::ExchangeError> {
        use box_ex_core::{KeyKind, PlainKey, SigningKey};
        use keys_intake::ports::{ExchangeError, Passphrase};
        let profile = exchange_profile(req.exchange);
        if !profile.pasted.contains(&req.key_spec) {
            return Err(ExchangeError::Rejected("unsupported_key_spec".into()));
        }
        if profile.passphrase == Passphrase::Required && passphrase.is_none_or(str::is_empty) {
            return Err(ExchangeError::Rejected("passphrase_required".into()));
        }
        let kind = key_kind(req.key_spec);
        let key = match kind {
            KeyKind::Hmac => {
                SigningKey::Plaintext(PlainKey::Hmac(zeroize::Zeroizing::new(material.to_vec())))
            }
            _ => SigningKey::Plaintext(PlainKey::Private {
                kind,
                pkcs8: zeroize::Zeroizing::new(material.to_vec()),
            }),
        };
        let account = Account {
            api_key: req.exchange_key_id.clone(),
            key,
            passphrase: passphrase.map(|p| zeroize::Zeroizing::new(p.to_string())),
        };
        let at = self.checked_at()?;
        let to = key_check_host(req.exchange)?;
        let a = self.adapter(&to).map_err(exchange_error)?;
        let mut receipts = Vec::new();
        each!(&*a, x => x.check_key(&account, at, &mut receipts).await).map_err(exchange_error)
    }

    /// Signed through KMS with the key named in the request; each KMS call is recorded in the owner's stream before
    /// its signature is used.
    async fn check_key(
        &self,
        req: &keys_intake::ports::KeyCheckRequest,
    ) -> Result<pb_formats::keys::KeyVerification, keys_intake::ports::ExchangeError> {
        use box_ex_core::SigningKey;
        use keys_intake::ports::{ExchangeError, Passphrase};
        // §71.57: keys-intake opens the key's sealed passphrase into the request (and answers Internal itself when an
        // exchange needs one and it's missing or won't open). An exchange that signs with one (OKX) is still refused,
        // distinctly and never as Unavailable, if none arrived: a guard, it doesn't clear by retrying.
        let required = exchange_profile(req.exchange).passphrase == Passphrase::Required;
        let passphrase = req.passphrase.as_deref().filter(|p| !p.is_empty());
        if required && passphrase.is_none() {
            return Err(ExchangeError::Rejected("passphrase_unavailable".into()));
        }
        let account = Account {
            api_key: req.exchange_key_id.clone(),
            key: SigningKey::Kms {
                key_arn: req.kms_key_arn.clone(),
                kind: key_kind(req.key_spec),
            },
            // Only to an exchange that signs with it.
            passphrase: passphrase
                .filter(|_| required)
                .map(|p| zeroize::Zeroizing::new(p.to_string())),
        };
        let at = self.checked_at()?;
        let to = key_check_host(req.exchange)?;
        let a = self.adapter(&to).map_err(exchange_error)?;
        let target = RecordTarget::Key {
            owner: req.owner.clone(),
            key_ref: req.key_ref.clone(),
        };
        let mut receipts = Vec::new();
        KMS_SCOPE
            .scope(KmsScope::Record(target), async {
                each!(&*a, x => x.check_key(&account, at, &mut receipts).await)
            })
            .await
            .map_err(exchange_error)
    }
}

/// box-ex's send outcome as box-main's [`Sent`]. `NotSent` (nothing left the box) is `Sent::NotSent`: refused as
/// ExchangeUnavailable at once (§55.2), with no status polling.
pub fn order_sent(s: ExSent) -> Sent {
    match s {
        ExSent::Accepted { exchange_order_id } => Sent::Accepted { exchange_order_id },
        ExSent::Rejected { code } => Sent::Rejected { code },
        ExSent::NotSent { .. } => Sent::NotSent,
        ExSent::Unknown => Sent::Unknown,
    }
}

/// `host` as a connect statement names it for a key of `exchange`, on a log without entries.
#[cfg(test)]
pub(crate) fn approved(exchange: Exchange, host: &str) -> KeyServer {
    use pb_formats::statement::{KeyIntake, StatementBody};
    box_ex_core::host::server_of_connect(&StatementBody::ConnectKey {
        exchange,
        intake: KeyIntake::Pasted,
        key_spec: pb_formats::KeySpec::HmacSha256,
        exchange_key_id: None,
        label: None,
        canary_role: None,
        tenant: None,
        exchange_host: Some(host.into()),
    })
    .unwrap()
    .approve(&box_ex_core::host::Approval::ConfigRoots)
    .unwrap_or_else(|e| panic!("{e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use box_ex_core::{request_time_ms, Instrument, KeyKind, SigningKey};
    use pb_formats::record::KmsOp;
    use std::collections::VecDeque;

    type Log = Arc<Mutex<Vec<String>>>;
    type KmsAnswer = Result<(Vec<u8>, KmsReceipt), KmsError>;

    // §71.13: test stand-in for box-main's trusted clock.
    #[allow(clippy::disallowed_methods)]
    fn tn(ms: u64) -> TrustedNow {
        TrustedNow::from_trusted_clock(ms)
    }

    const T: u64 = 1_796_671_172_000;
    const NONCE: &str = "00112233445566778899aabbccddeeff";

    fn receipt(id: &str) -> KmsReceipt {
        KmsReceipt {
            op: KmsOp::GenerateMac,
            aws_request_id: id.into(),
            client_nonce: NONCE.into(),
        }
    }

    /// KMS answers from a script, in order; logs each call.
    struct ScriptKms {
        script: Mutex<VecDeque<KmsAnswer>>,
        log: Log,
    }
    impl ScriptKms {
        fn next(&self) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            self.log.lock().unwrap().push("kms".into());
            self.script
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Err(KmsError::NotReached("script empty".into())))
        }
    }
    impl KmsSigner for ScriptKms {
        async fn generate_mac(
            &self,
            _: &str,
            _: MacAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            self.next()
        }
        async fn sign(
            &self,
            _: &str,
            _: SignAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            self.next()
        }
    }

    /// Records into the log, or fails.
    struct LogSink {
        log: Log,
        fail: bool,
    }
    impl KmsCallSink for LogSink {
        async fn kms_call(&self, ctx: &OrderCtx, r: &KmsReceipt) -> Result<(), ()> {
            if self.fail {
                return Err(());
            }
            assert_eq!(ctx.request_id, "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b");
            self.log
                .lock()
                .unwrap()
                .push(format!("record {:?} {}", r.aws_request_id, r.client_nonce));
            Ok(())
        }
        async fn kms_call_key(
            &self,
            owner: &IdentityId,
            _: &KeyRef,
            r: &KmsReceipt,
        ) -> Result<(), ()> {
            if self.fail {
                return Err(());
            }
            assert_eq!(
                *owner,
                serde_json::from_value::<IdentityId>(serde_json::json!("c".repeat(64))).unwrap()
            );
            self.log
                .lock()
                .unwrap()
                .push(format!("record-key {:?}", r.aws_request_id));
            Ok(())
        }
    }

    /// HTTP answers from a script; logs each request's path (never the query).
    struct ScriptHttp {
        script: Mutex<VecDeque<Result<HttpResponse, HttpError>>>,
        log: Log,
    }
    /// The approved server each test uses.
    fn on(exchange: Exchange) -> KeyServer {
        approved(
            exchange,
            match exchange {
                Exchange::Bybit => "api.bybit.example",
                _ => "api.other.example",
            },
        )
    }

    impl ApprovedHttp for ScriptHttp {
        async fn send_to(
            &self,
            to: &KeyServer,
            req: &HttpRequest,
        ) -> Result<HttpResponse, HttpError> {
            let path = req.url.split('?').next().unwrap_or("");
            let path = path
                .strip_prefix(&format!("https://{}", to.host()))
                .expect("the request names the approved server");
            if to.host() != "api.bybit.example" {
                self.log.lock().unwrap().push(format!("to {}", to.host()));
            }
            self.log.lock().unwrap().push(format!("http {path}"));
            self.script
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Err(HttpError::NotSent("script empty".into())))
        }
    }

    fn ok_json(v: serde_json::Value) -> Result<HttpResponse, HttpError> {
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: serde_json::to_vec(&v).unwrap(),
        })
    }

    fn list(items: serde_json::Value) -> Result<HttpResponse, HttpError> {
        ok_json(serde_json::json!({"retCode": 0, "retMsg": "OK", "result": {"list": items}}))
    }

    struct Rig {
        orders: ExchangeOrders<ScriptKms, ScriptHttp, LogSink>,
        kms: Arc<ScriptKms>,
        http: Arc<ScriptHttp>,
        log: Log,
    }

    fn rig(fail_record: bool, trusted: Option<u64>) -> Rig {
        let log: Log = Arc::default();
        let kms = Arc::new(ScriptKms {
            script: Mutex::default(),
            log: log.clone(),
        });
        let http = Arc::new(ScriptHttp {
            script: Mutex::default(),
            log: log.clone(),
        });
        let sink = Arc::new(LogSink {
            log: log.clone(),
            fail: fail_record,
        });
        let clock = Arc::new(TrustedNowClock::from_fn(move || trusted.map(tn)));
        let orders = ExchangeOrders::new(
            kms.clone(),
            http.clone(),
            sink,
            clock,
            &[Exchange::Bybit, Exchange::Coinbase],
        )
        .unwrap();
        Rig {
            orders,
            kms,
            http,
            log,
        }
    }

    impl Rig {
        fn kms(&self, r: Result<(Vec<u8>, KmsReceipt), KmsError>) {
            self.kms.script.lock().unwrap().push_back(r);
        }
        fn http(&self, r: Result<HttpResponse, HttpError>) {
            self.http.script.lock().unwrap().push_back(r);
        }
        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
    }

    fn account() -> Account {
        Account {
            api_key: "key-id".into(),
            key: SigningKey::Kms {
                key_arn: "arn:aws:kms:eu-central-1:111111111111:key/k".into(),
                kind: KeyKind::Hmac,
            },
            passphrase: None,
        }
    }

    fn ctx() -> OrderCtx {
        OrderCtx {
            tenant: serde_json::from_value(serde_json::json!("a".repeat(64))).unwrap(),
            key_ref: serde_json::from_value(serde_json::json!("b".repeat(64))).unwrap(),
            request_id: "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b".into(),
        }
    }

    const CID: &str = "0190a1b2c3d47e5f8a9b0c1d2e3f4a5b";

    fn spot_plan() -> OrderPlan {
        let d = |s| box_ex_core::decimal::parse_str(s).unwrap();
        OrderPlan {
            instrument: Instrument {
                category: "spot".into(),
                native: "BTCUSDT".into(),
            },
            client_order_id: CID.into(),
            buy: true,
            qty: d("0.001"),
            limit_price: Some(d("64960")),
            reduce_only: false,
            set_leverage: None,
            notional_usd: d("64.96"),
            size_usd: d("64.96"),
            terms: Default::default(),
            change: None,
        }
    }

    /// §47 / adapter rule 2: request time is the trusted now itself (never the enclave clock); no trusted time → no
    /// request.
    #[test]
    fn clock_is_trusted_now_only() {
        let none = TrustedNowClock::from_fn(|| None);
        assert_eq!(request_time_ms(&none), Err(AdapterError::NoTrustedTime));
        // An old trusted time stays old: the enclave clock (far later) is not used.
        let old = TrustedNowClock::from_fn(|| Some(tn(1_000)));
        assert_eq!(request_time_ms(&old), Ok(1_000));
        assert_eq!(old.local_now_ms(), 1_000);
    }

    /// No trusted time: the adapter builds no request (nothing signed, nothing sent).
    #[tokio::test]
    async fn no_trusted_time_signs_nothing() {
        let r = rig(false, None);
        r.kms(Ok((vec![1; 32], receipt("req-1"))));
        let s = r
            .orders
            .sign(&on(Exchange::Bybit), &account(), &spot_plan())
            .await;
        assert!(matches!(s, Sign::Failed(ref v) if v.is_empty()));
        assert!(r.log().is_empty(), "{:?}", r.log());
    }

    /// Outside an `ExchangeOrders` call the KMS port makes no call at all.
    #[tokio::test]
    async fn kms_outside_a_scope_is_not_called() {
        let r = rig(false, Some(T));
        r.kms(Ok((vec![1; 32], receipt("req-1"))));
        let k = RecordingKms {
            inner: r.kms.clone(),
            sink: Arc::new(LogSink {
                log: r.log.clone(),
                fail: false,
            }),
        };
        let e = k.generate_mac("arn", MacAlg::HmacSha256, b"x").await;
        assert!(matches!(e, Err(KmsError::NotReached(_))));
        assert!(r.log().is_empty());
    }

    /// Rank 13 (§23 step 2): `sign` hands back every receipt for box-main to record before `send`, and records
    /// nothing itself (no double record).
    #[tokio::test]
    async fn sign_returns_every_receipt() {
        let r = rig(false, Some(T));
        r.kms(Ok((vec![7; 32], receipt("req-1"))));
        match r
            .orders
            .sign(&on(Exchange::Bybit), &account(), &spot_plan())
            .await
        {
            Sign::Signed(p, receipts) => {
                assert_eq!(receipts, vec![receipt("req-1")]);
                assert_eq!(p.client_order_id(), CID);
                assert_eq!(p.exchange(), Exchange::Bybit);
            }
            Sign::Failed(_) => panic!("signing failed"),
        }
        assert_eq!(r.log(), ["kms"], "no record and no request from sign");
    }

    /// §61.1: a KMS call whose answer was lost comes back as a receipt with an empty request id and its nonce.
    #[tokio::test]
    async fn sign_lost_answer_is_a_receipt_by_nonce() {
        let r = rig(false, Some(T));
        r.kms(Err(KmsError::MaybeReached {
            receipt: receipt(""),
            reason: "reset".into(),
        }));
        match r
            .orders
            .sign(&on(Exchange::Bybit), &account(), &spot_plan())
            .await
        {
            Sign::Failed(receipts) => assert_eq!(receipts, vec![receipt("")]),
            Sign::Signed(..) => panic!("signed without KMS"),
        }
    }

    /// Never resend a prepared order: a client order id goes out once per boot; a second prepared copy answers
    /// `Unknown` without a request.
    #[tokio::test]
    async fn a_client_order_id_is_sent_once() {
        let r = rig(false, Some(T));
        r.kms(Ok((vec![7; 32], receipt("req-1"))));
        r.kms(Ok((vec![7; 32], receipt("req-2"))));
        let prep = || async {
            match r
                .orders
                .sign(&on(Exchange::Bybit), &account(), &spot_plan())
                .await
            {
                Sign::Signed(p, _) => p,
                Sign::Failed(_) => panic!("signing failed"),
            }
        };
        let (a, b) = (prep().await, prep().await);
        r.http(ok_json(serde_json::json!({
            "retCode": 0, "retMsg": "OK", "result": {"orderId": "ex-1", "orderLinkId": CID}
        })));
        assert_eq!(
            r.orders.send(a).await,
            ExSent::Accepted {
                exchange_order_id: "ex-1".into()
            }
        );
        assert_eq!(r.orders.send(b).await, ExSent::Unknown);
        let sends = r.log().iter().filter(|l| l.starts_with("http")).count();
        assert_eq!(sends, 1, "{:?}", r.log());
    }

    /// The once-guard never forgets: at its cap nothing more is sent (`NotSent`); an exchange that is not configured
    /// sends nothing either.
    #[tokio::test]
    async fn send_has_no_count_cap_never_resends_and_refuses_unconfigured_exchanges() {
        let r = rig(false, Some(T));
        r.kms(Ok((vec![7; 32], receipt("req-1"))));
        let p = match r
            .orders
            .sign(&on(Exchange::Bybit), &account(), &spot_plan())
            .await
        {
            Sign::Signed(p, _) => p,
            Sign::Failed(_) => panic!("signing failed"),
        };
        // FORMATS §71.152: no per-boot order count. With 200 000 ids already sent, the 200 001st still goes out.
        {
            let mut sent = r.orders.sent.lock().unwrap();
            for i in 0..200_000 {
                sent.insert((Exchange::Okx, format!("{i}")));
            }
        }
        let cid = p.prepared.client_order_id.clone();
        // (The rig scripts no exchange answer, so the outcome is the transport's; what matters is that it was tried.)
        let _ = r.orders.send(p).await;
        assert!(
            r.log().iter().any(|l| l.starts_with("http")),
            "the 200 001st was sent: {:?}",
            r.log()
        );
        // The no-double-send guard stays: the same client order id is never sent again (Unknown, nothing leaves).
        let before = r.log().len();
        let again = ExchangePrepared {
            to: on(Exchange::Bybit),
            prepared: Prepared {
                client_order_id: cid,
                requests: vec![],
            },
        };
        assert!(matches!(r.orders.send(again).await, ExSent::Unknown));
        assert_eq!(r.log().len(), before, "a resend sends nothing");
        let p = ExchangePrepared {
            to: on(Exchange::Deribit),
            prepared: Prepared {
                client_order_id: "other".into(),
                requests: vec![],
            },
        };
        r.orders.sent.lock().unwrap().clear();
        assert!(matches!(r.orders.send(p).await, ExSent::NotSent { .. }));
        assert_eq!(
            r.log(),
            ["kms", "http /v5/order/create"],
            "only the 200 001st left"
        );
    }
    /// The guard drops an id only long after its request is refused for its age, and never one it can't date.
    #[tokio::test]
    async fn the_never_resend_guard_forgets_only_requests_too_old_to_come_again() {
        use box_limits::request_id::{day_start, DAY_MS};
        let now = day_start(T as i64) + 1;
        let r = rig(false, Some(now as u64));
        let id = |at: i64| format!("{at:012x}7e5f8a9b0c1d2e3f4a5b");
        let window = day_start(now) - DAY_MS;
        let ids = [
            id(now),
            id(window),
            id(window - DAY_MS),
            id(window - 3 * DAY_MS),
            "x".into(),
        ];
        let has = |id: &String| {
            let sent = r.orders.sent.lock().unwrap();
            sent.contains(&(Exchange::Bybit, id.clone()))
        };
        for id in &ids {
            r.orders
                .sent
                .lock()
                .unwrap()
                .insert((Exchange::Bybit, id.clone()));
        }
        r.orders.forget_old_ids();
        assert_eq!(ids.each_ref().map(has), [true, true, true, false, true]);
        // Not again on the same day.
        r.orders
            .sent
            .lock()
            .unwrap()
            .insert((Exchange::Bybit, ids[3].clone()));
        r.orders.forget_old_ids();
        assert!(has(&ids[3]));
    }

    /// Rank 13 for status queries: each KMS call is recorded before the request it signs leaves.
    #[tokio::test]
    async fn status_records_each_kms_call_before_its_request() {
        let r = rig(false, Some(T));
        r.kms(Ok((vec![1; 32], receipt("req-1"))));
        r.kms(Ok((vec![2; 32], receipt("req-2"))));
        r.kms(Ok((vec![3; 32], receipt("req-3"))));
        r.http(list(serde_json::json!([])));
        r.http(list(serde_json::json!([])));
        r.http(list(serde_json::json!([])));
        let s = r
            .orders
            .order_status(
                &ctx(),
                &on(Exchange::Bybit),
                &account(),
                "spot:BTCUSDT",
                CID,
            )
            .await;
        assert_eq!(s, Status::NotFound);
        assert_eq!(
            r.log(),
            [
                "kms".to_string(),
                format!("record \"req-1\" {NONCE}"),
                "http /v5/order/realtime".into(),
                "kms".into(),
                format!("record \"req-2\" {NONCE}"),
                "http /v5/order/history".into(),
                "kms".into(),
                format!("record \"req-3\" {NONCE}"),
                "http /v5/order/history".into(),
            ]
        );
    }

    /// §61.1: a lost KMS answer during a status query is recorded by nonce (empty request id); the query is not sent
    /// and the answer is "keep asking".
    #[tokio::test]
    async fn status_lost_kms_answer_recorded_by_nonce() {
        let r = rig(false, Some(T));
        r.kms(Err(KmsError::MaybeReached {
            receipt: receipt(""),
            reason: "timeout".into(),
        }));
        let s = r
            .orders
            .order_status(
                &ctx(),
                &on(Exchange::Bybit),
                &account(),
                "spot:BTCUSDT",
                CID,
            )
            .await;
        assert_eq!(s, Status::Unreachable);
        assert_eq!(r.log(), ["kms".to_string(), format!("record \"\" {NONCE}")]);
    }

    /// A read of the fills follows the same rule, for an order and for the regular round: no record, no request.
    #[tokio::test]
    async fn fills_unrecorded_signature_is_not_used() {
        let c = ctx();
        for target in [
            RecordTarget::Order(c.clone()),
            RecordTarget::Key {
                owner: serde_json::from_value(serde_json::json!("c".repeat(64))).unwrap(),
                key_ref: c.key_ref.clone(),
            },
        ] {
            let r = rig(true, Some(T));
            r.kms(Ok((vec![1; 32], receipt("req-1"))));
            let fills = r
                .orders
                .fills_of(target, &on(Exchange::Bybit), &account(), &[], 0)
                .await;
            assert!(fills.is_err(), "{fills:?}");
            assert!(
                !r.log().iter().any(|l| l.starts_with("http")),
                "{:?}",
                r.log()
            );
        }
    }

    /// An exchange this box does not serve is asked nothing.
    #[tokio::test]
    async fn fills_of_an_unconfigured_exchange_are_an_error() {
        let r = rig(false, Some(T));
        let fills = r
            .orders
            .fills_of(
                RecordTarget::Order(ctx()),
                &on(Exchange::Deribit),
                &account(),
                &[],
                0,
            )
            .await;
        assert!(fills.is_err(), "{fills:?}");
        assert!(r.log().is_empty());
    }

    /// A KmsCall record that did not land: the signature is withheld, nothing is sent.
    #[tokio::test]
    async fn status_unrecorded_signature_is_not_used() {
        let r = rig(true, Some(T));
        r.kms(Ok((vec![1; 32], receipt("req-1"))));
        let s = r
            .orders
            .order_status(
                &ctx(),
                &on(Exchange::Bybit),
                &account(),
                "spot:BTCUSDT",
                CID,
            )
            .await;
        assert_eq!(s, Status::Unreachable);
        assert_eq!(r.log(), ["kms"]);
    }

    /// Every `order_status` error is "keep asking" (never `NotFound`); found orders map to Live / Rejected.
    #[tokio::test]
    async fn status_mapping() {
        let found = |status: &str| {
            list(
                serde_json::json!([{"orderId": "ex-9", "orderLinkId": CID, "orderStatus": status}]),
            )
        };
        let cases: Vec<(Vec<Result<HttpResponse, HttpError>>, Status)> = vec![
            (
                vec![Err(HttpError::NotSent("down".into()))],
                Status::Unreachable,
            ),
            (
                vec![Err(HttpError::MaybeSent("reset".into()))],
                Status::Unreachable,
            ),
            (
                vec![Ok(HttpResponse {
                    status: 502,
                    headers: vec![],
                    body: b"<html>".to_vec(),
                })],
                Status::Unreachable,
            ),
            (
                vec![ok_json(serde_json::json!({"nope": 1}))],
                Status::Unreachable,
            ),
            (
                vec![found("New")],
                Status::Live {
                    exchange_order_id: "ex-9".into(),
                },
            ),
            (
                vec![found("Filled")],
                Status::Live {
                    exchange_order_id: "ex-9".into(),
                },
            ),
            (
                vec![found("Rejected")],
                Status::Rejected {
                    code: "Rejected".into(),
                },
            ),
        ];
        for (answers, want) in cases {
            let r = rig(false, Some(T));
            r.kms(Ok((vec![1; 32], receipt("req-1"))));
            for a in answers {
                r.http(a);
            }
            let s = r
                .orders
                .order_status(
                    &ctx(),
                    &on(Exchange::Bybit),
                    &account(),
                    "spot:BTCUSDT",
                    CID,
                )
                .await;
            assert_eq!(s, want);
        }
        // Not configured: keep asking, never NotFound.
        let r = rig(false, Some(T));
        let s = r
            .orders
            .order_status(&ctx(), &on(Exchange::Okx), &account(), "spot:BTC-USDT", CID)
            .await;
        assert_eq!(s, Status::Unreachable);
    }

    /// §56.6 one reference per order: `plan_order` gives the reference it priced the plan on (one ticker read), and
    /// `plan_at` with that reference prices the same plan without reading the ticker again.
    #[tokio::test]
    async fn plan_carries_its_single_reference() {
        let r = rig(false, Some(T));
        r.http(list(
            serde_json::json!([{"symbol": "BTCUSDT", "lastPrice": "64000.50"}]),
        ));
        r.http(list(serde_json::json!([{
            "symbol": "BTCUSDT", "status": "Trading", "quoteCoin": "USDT",
            "priceFilter": {"tickSize": "0.01"},
            "lotSizeFilter": {"basePrecision": "0.000001", "minOrderQty": "0.000048"}
        }])));
        let order: OrderRequest = serde_json::from_value(serde_json::json!({
            "v": 1, "request_id": "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
            "tenant": "a".repeat(64), "key_ref": "b".repeat(64), "rulebook_version_seen": 1,
            "exchange": "bybit", "symbol": "spot:BTCUSDT", "side": "buy", "order_type": "market",
            "qty": "0.001", "price": null, "leverage": null, "reduce_only": false
        }))
        .unwrap();
        let (reference, plan) = r
            .orders
            .plan_order(&on(Exchange::Bybit), &order, None)
            .await
            .unwrap();
        assert_eq!(reference, pb_formats::Decimal("64000.5".into()));
        // A market order has no price; it is counted at the reference: 0.001 × 64000.5.
        assert_eq!(plan.limit_price, None);
        assert_eq!(
            box_ex_core::decimal::to_pb(plan.notional_usd),
            pb_formats::Decimal("64.0005".into())
        );
        assert_eq!(
            r.log(),
            [
                "http /v5/market/tickers",
                "http /v5/market/instruments-info"
            ]
        );
        // The same reference again: the same plan, no ticker read (rules are cached).
        let again = r
            .orders
            .plan_at(&on(Exchange::Bybit), &order, &reference, None)
            .await
            .unwrap();
        assert_eq!(again, plan);
        assert_eq!(r.log().len(), 2, "{:?}", r.log());
        // A reference that is not a positive exact decimal is refused before anything is read.
        for bad in ["0", "-1", "1e3", ""] {
            let e = r
                .orders
                .plan_at(
                    &on(Exchange::Bybit),
                    &order,
                    &pb_formats::Decimal(bad.into()),
                    None,
                )
                .await;
            assert!(matches!(e, Err(AdapterError::Malformed(_))), "{bad}: {e:?}");
        }
        assert_eq!(r.log().len(), 2);
        // Reference read by itself: unknown exchange → Malformed, nothing read.
        assert!(matches!(
            r.orders
                .reference_price(&on(Exchange::Okx), "spot:BTC-USDT")
                .await,
            Err(AdapterError::Malformed(_))
        ));
    }
    /// The adapter of a listed server takes what its integration makes stricter; another server's keeps the code's.
    #[test]
    fn a_listed_servers_adapter_has_the_integrations_settle_window() {
        use box_ex_core::host::{server_of_connect, Approval, Entry};
        use pb_formats::statement::{KeyIntake, StatementBody};
        let integration = serde_json::from_value(serde_json::json!({
            "exchange": "bybit",
            "hosts": [{ "api": "api.bybit.example", "private_stream": null, "tls_roots": ["MAA"] }],
            "settle_window_ms": 60000,
            "recv_window_ms": null,
            "not_definite": [],
            "refuse_permissions": []
        }))
        .unwrap();
        let entry = Entry::load(&integration, |_| Ok(())).unwrap();
        let named = server_of_connect(&StatementBody::ConnectKey {
            exchange: Exchange::Bybit,
            intake: KeyIntake::Pasted,
            key_spec: pb_formats::KeySpec::HmacSha256,
            exchange_key_id: None,
            label: None,
            canary_role: None,
            tenant: None,
            exchange_host: Some("api.bybit.example".into()),
        })
        .unwrap();
        let listed = named
            .approve(&Approval::Entry {
                in_force: Some(entry.clone()),
                newest: entry,
            })
            .unwrap();
        let r = rig(false, Some(T));
        assert_eq!(r.orders.settle_window(&listed), Duration::from_secs(60));
        assert_eq!(
            r.orders.settle_window(&on(Exchange::Bybit)),
            box_ex_bybit::SETTLE_WINDOW
        );
    }

    /// §23.4, §57.6: each adapter's own window, clamped to box-main's bounds.
    #[test]
    fn settle_windows_per_adapter() {
        let r = rig(false, Some(T));
        assert_eq!(
            r.orders.settle_window(&on(Exchange::Bybit)),
            box_ex_bybit::SETTLE_WINDOW
        );
        assert_eq!(
            r.orders.settle_window(&on(Exchange::Coinbase)),
            box_ex_coinbase::SETTLE_WINDOW
        );
        assert_eq!(
            r.orders.settle_window(&on(Exchange::Okx)),
            MAX_SETTLE_WINDOW
        );
        for w in [
            box_ex_bybit::SETTLE_WINDOW,
            box_ex_binance::SETTLE_WINDOW,
            box_ex_okx::SETTLE_WINDOW,
            box_ex_deribit::SETTLE_WINDOW,
            box_ex_coinbase::SETTLE_WINDOW,
        ] {
            assert!((MIN_SETTLE_WINDOW..=MAX_SETTLE_WINDOW).contains(&w));
        }
    }

    #[test]
    fn send_outcomes_map_safely() {
        assert_eq!(
            order_sent(ExSent::Accepted {
                exchange_order_id: "x".into()
            }),
            Sent::Accepted {
                exchange_order_id: "x".into()
            }
        );
        assert_eq!(
            order_sent(ExSent::Rejected { code: "c".into() }),
            Sent::Rejected { code: "c".into() }
        );
        assert_eq!(order_sent(ExSent::Unknown), Sent::Unknown);
        assert_eq!(
            order_sent(ExSent::NotSent { reason: "r".into() }),
            Sent::NotSent
        );
    }

    /// The writer's config fixture gives one endpoint per exchange, each with its roots.
    #[test]
    fn endpoints_from_the_dev_config() {
        let c = crate::config::BoxConfig::from_json(include_bytes!(
            "../../tests/fixtures/box-config.dev.json"
        ))
        .unwrap();
        let eps = ExchangeEndpoint::from_config(&c).unwrap();
        assert_eq!(eps.len(), c.exchanges.len());
        for ep in &eps {
            assert!(!ep.roots.is_empty());
        }
    }

    // ---- keys-intake ExchangePort ----

    use keys_intake::ports::{
        ExchangeError, ExchangePort, KeyCheckRequest, Passphrase, PastedCheckRequest,
    };
    use pb_formats::KeySpec;

    fn b64(b: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    /// FORMATS §42.2: every spec offered maps to a key kind its adapter signs with; OKX alone needs a passphrase.
    #[test]
    fn profiles_match_the_adapters() {
        for ex in [
            Exchange::Bybit,
            Exchange::Binance,
            Exchange::Okx,
            Exchange::Deribit,
            Exchange::Coinbase,
        ] {
            let p = exchange_profile(ex);
            assert!(!p.pasted.is_empty(), "{ex:?}");
            assert_eq!(p.passphrase == Passphrase::Required, ex == Exchange::Okx);
            for s in p.pasted.iter().chain(&p.bring_your_own) {
                assert!(
                    !matches!(s, KeySpec::HmacSha512 | KeySpec::Rsa4096),
                    "{ex:?} {s:?}"
                );
            }
        }
        assert_eq!(
            exchange_profile(Exchange::Binance).bring_your_own,
            [KeySpec::Ed25519, KeySpec::Rsa2048]
        );
        assert_eq!(
            exchange_profile(Exchange::Coinbase).pasted,
            [KeySpec::EcdsaP256, KeySpec::Ed25519]
        );
    }

    /// The keys page offers exactly the key types the box accepts, per exchange and intake, default first
    /// (keys-ui core.js EXCHANGE_KEY_SPECS mirrors exchange_profile).
    #[test]
    fn keys_ui_key_types_match_the_exchange_profiles() {
        use std::collections::BTreeMap;
        let js = include_str!("../../../keys-ui/assets/core.js");
        let marker = "export const EXCHANGE_KEY_SPECS = ";
        let start = js.find(marker).expect("table in core.js") + marker.len();
        let end = start + js[start..].find("};").expect("table end") + 1;
        let table: BTreeMap<String, BTreeMap<String, Vec<String>>> =
            serde_json::from_str(&js[start..end]).expect("the table is JSON");
        let names = |specs: &[pb_formats::KeySpec]| -> Vec<String> {
            specs
                .iter()
                .map(|s| {
                    serde_json::to_value(s)
                        .unwrap()
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .collect()
        };
        let all = [
            Exchange::Bybit,
            Exchange::Binance,
            Exchange::Okx,
            Exchange::Deribit,
            Exchange::Coinbase,
        ];
        assert_eq!(table.len(), all.len());
        for ex in all {
            let name = serde_json::to_value(ex)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned();
            let p = exchange_profile(ex);
            let row = &table[&name];
            assert_eq!(row["pasted"], names(&p.pasted), "{name} pasted");
            assert_eq!(
                row["bring_your_own"],
                names(&p.bring_your_own),
                "{name} bring_your_own"
            );
        }
    }

    /// HMAC secrets: the text bytes, trimmed; anything else refused with a message that holds none of the secret.
    #[test]
    fn hmac_key_material() {
        let m = pasted_key_material(Exchange::Bybit, KeySpec::HmacSha256, "  AbC123xyz  ").unwrap();
        assert_eq!(m.as_slice(), b"AbC123xyz");
        for bad in ["", "zq has-space", "zq\ttab"] {
            let e = pasted_key_material(Exchange::Okx, KeySpec::HmacSha256, bad).unwrap_err();
            assert!(!e.contains("zq"), "{e}");
        }
        let e = pasted_key_material(Exchange::Deribit, KeySpec::Ed25519, "zzz-secret").unwrap_err();
        assert!(!e.contains("zzz"));
        assert!(
            pasted_key_material(Exchange::Binance, KeySpec::Ed25519, "x").is_err(),
            "bring-your-own only"
        );
    }

    /// Coinbase P-256: a SEC1 or PKCS#8 private key (base64 DER here) becomes PKCS#8 v1 of the same key.
    #[test]
    fn coinbase_p256_key_material() {
        use aws_lc_rs::encoding::AsDer;
        use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING as P256};
        let kp = EcdsaKeyPair::generate(&P256).unwrap();
        let sec1 = kp.private_key().as_der().unwrap();
        let pkcs8 = kp.to_pkcs8v1().unwrap();
        for input in [b64(sec1.as_ref()), b64(pkcs8.as_ref())] {
            let m = pasted_key_material(Exchange::Coinbase, KeySpec::EcdsaP256, &input).unwrap();
            let back = EcdsaKeyPair::from_pkcs8(&P256, &m).unwrap();
            assert_eq!(back.public_key().as_ref(), kp.public_key().as_ref());
        }
        let e = pasted_key_material(Exchange::Coinbase, KeySpec::EcdsaP256, "bm90LWEta2V5")
            .unwrap_err();
        assert!(!e.contains("bm90"), "{e}");
    }

    /// A PEM section around test DER, built at test time (no armoured key text in the source).
    fn pem(label: &str, der: &[u8], escaped_newlines: bool) -> String {
        let d = "-----";
        let body = b64(der);
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        let nl = if escaped_newlines { "\\n" } else { "\n" };
        format!(
            "{d}BEGIN {label}{d}{nl}{}{nl}{d}END {label}{d}{nl}",
            lines.join(nl)
        )
    }

    /// The pasted PEM paths (own parser, wiped buffers; 3b-5 security pass): SEC1 and PKCS#8 P-256, CDP's JSON
    /// escapes, Ed25519 PKCS#8; a wrong label, a missing end or a bad body is refused.
    #[test]
    fn pasted_pem_keys() {
        use aws_lc_rs::encoding::AsDer;
        use aws_lc_rs::signature::{
            EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING as P256,
        };
        let kp = EcdsaKeyPair::generate(&P256).unwrap();
        let sec1 = kp.private_key().as_der().unwrap();
        let pkcs8 = kp.to_pkcs8v1().unwrap();
        for input in [
            pem(PEM_SEC1, sec1.as_ref(), false),
            pem(PEM_SEC1, sec1.as_ref(), true),
            pem(PEM_PKCS8, pkcs8.as_ref(), false),
        ] {
            let m = pasted_key_material(Exchange::Coinbase, KeySpec::EcdsaP256, &input).unwrap();
            let back = EcdsaKeyPair::from_pkcs8(&P256, &m).unwrap();
            assert_eq!(back.public_key().as_ref(), kp.public_key().as_ref());
        }
        for bad in [
            pem("RSA PRIVATE KEY", sec1.as_ref(), false),
            pem(PEM_SEC1, sec1.as_ref(), false).replace("END EC", "END XX"),
            pem(PEM_SEC1, b"\x00\x01", false),
        ] {
            assert!(pasted_key_material(Exchange::Coinbase, KeySpec::EcdsaP256, &bad).is_err());
        }
        let seed = aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA256,
            b"pb box-ex ed25519 pem test key",
        );
        let ed = Ed25519KeyPair::from_seed_unchecked(seed.as_ref()).unwrap();
        let m = pasted_key_material(
            Exchange::Coinbase,
            KeySpec::Ed25519,
            &pem(PEM_PKCS8, ed.to_pkcs8v1().unwrap().as_ref(), false),
        )
        .unwrap();
        let back = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&m).unwrap();
        assert_eq!(back.public_key().as_ref(), ed.public_key().as_ref());
        assert!(pasted_key_material(
            Exchange::Coinbase,
            KeySpec::Ed25519,
            &pem(PEM_SEC1, b"x", false)
        )
        .is_err());
        // The base64 helper: exact length, whitespace ignored, refusals.
        assert_eq!(b64_wiped("AAEC\n Aw==").unwrap().as_slice(), [0, 1, 2, 3]);
        assert!(b64_wiped("not base64!").is_none());
        assert!(pem_section("no pem here").is_none());
    }
    /// Coinbase Ed25519: base64 of seed ‖ public key becomes PKCS#8 v1 of the same key; a mismatched pair is refused.
    #[test]
    fn coinbase_ed25519_key_material() {
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
        // A test key derived from a fixed label at test time (FORMATS §44.8: no key material in git).
        let seed =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"pb box-ex ed25519 test key");
        let kp = Ed25519KeyPair::from_seed_unchecked(seed.as_ref()).unwrap();
        let raw = [seed.as_ref(), kp.public_key().as_ref()].concat();
        let m = pasted_key_material(Exchange::Coinbase, KeySpec::Ed25519, &b64(&raw)).unwrap();
        let back = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&m).unwrap();
        assert_eq!(back.public_key().as_ref(), kp.public_key().as_ref());
        let mut wrong = raw.clone();
        wrong[40] ^= 1;
        assert!(pasted_key_material(Exchange::Coinbase, KeySpec::Ed25519, &b64(&wrong)).is_err());
        assert!(
            pasted_key_material(Exchange::Coinbase, KeySpec::Ed25519, &b64(&raw[..32])).is_err()
        );
    }

    fn pasted_req(exchange: Exchange, spec: KeySpec) -> PastedCheckRequest {
        PastedCheckRequest {
            exchange,
            exchange_key_id: "key-id".into(),
            key_spec: spec,
        }
    }

    /// §52.2: a pasted check signs in the enclave (no KMS call), refuses a spec or passphrase the exchange doesn't
    /// take before asking it, and reports an unreachable exchange as Unavailable.
    #[tokio::test]
    async fn pasted_checks() {
        let r = rig(false, Some(T));
        let e = with_key_check_host(on(Exchange::Bybit), async {
            r.orders
                .check_pasted(&pasted_req(Exchange::Bybit, KeySpec::Ed25519), b"x", None)
                .await
        })
        .await;
        assert_eq!(
            e,
            Err(ExchangeError::Rejected("unsupported_key_spec".into()))
        );
        let r2 = rig(false, Some(T));
        let e = with_key_check_host(on(Exchange::Coinbase), async {
            r2.orders
                .check_pasted(
                    &pasted_req(Exchange::Coinbase, KeySpec::EcdsaP256),
                    b"x",
                    None,
                )
                .await
        })
        .await;
        assert!(e.is_err(), "Coinbase isn't configured in this rig");
        assert!(r.log().is_empty());
        r.http(Err(HttpError::NotSent("down".into())));
        let e = with_key_check_host(on(Exchange::Bybit), async {
            r.orders
                .check_pasted(
                    &pasted_req(Exchange::Bybit, KeySpec::HmacSha256),
                    b"s3cret",
                    None,
                )
                .await
        })
        .await;
        assert_eq!(e, Err(ExchangeError::Unavailable("exchange".into())));
        assert_eq!(
            r.log(),
            ["http /v5/user/query-api"],
            "signed in the enclave, no KMS"
        );
        // No trusted time: nothing is asked.
        let r = rig(false, None);
        let e = with_key_check_host(on(Exchange::Bybit), async {
            r.orders
                .check_pasted(
                    &pasted_req(Exchange::Bybit, KeySpec::HmacSha256),
                    b"s",
                    None,
                )
                .await
        })
        .await;
        assert_eq!(e, Err(ExchangeError::Unavailable("no trusted time".into())));
        assert!(r.log().is_empty());
    }

    fn key_req(exchange: Exchange) -> KeyCheckRequest {
        KeyCheckRequest {
            owner: serde_json::from_value(serde_json::json!("c".repeat(64))).unwrap(),
            key_ref: serde_json::from_value(serde_json::json!("b".repeat(64))).unwrap(),
            kms_key_arn: "arn:aws:kms:eu-central-1:111111111111:key/k".into(),
            exchange,
            exchange_key_id: "key-id".into(),
            key_spec: KeySpec::HmacSha256,
            checked_seq: 3,
            passphrase: None,
        }
    }

    /// A key check signs through KMS and records each call in the owner's stream before the request leaves; an
    /// unrecorded call withholds the signature; OKX (passphrase) is refused before anything is called.
    #[tokio::test]
    async fn key_checks_record_in_the_owners_stream() {
        let r = rig(false, Some(T));
        r.kms(Ok((vec![1; 32], receipt("req-1"))));
        r.http(Err(HttpError::NotSent("down".into())));
        let e = with_key_check_host(
            on(Exchange::Bybit),
            r.orders.check_key(&key_req(Exchange::Bybit)),
        )
        .await;
        assert_eq!(e, Err(ExchangeError::Unavailable("exchange".into())));
        assert_eq!(
            r.log(),
            [
                "kms".to_string(),
                "record-key \"req-1\"".into(),
                "http /v5/user/query-api".into()
            ]
        );
        let r = rig(true, Some(T));
        r.kms(Ok((vec![1; 32], receipt("req-1"))));
        let e = with_key_check_host(
            on(Exchange::Bybit),
            r.orders.check_key(&key_req(Exchange::Bybit)),
        )
        .await;
        assert_eq!(e, Err(ExchangeError::Unavailable("kms".into())));
        assert_eq!(
            r.log(),
            ["kms"],
            "nothing sent with an unrecorded signature"
        );
        let r = rig(false, Some(T));
        assert_eq!(
            with_key_check_host(
                on(Exchange::Okx),
                r.orders.check_key(&key_req(Exchange::Okx))
            )
            .await,
            Err(ExchangeError::Rejected("passphrase_unavailable".into())),
            "§71.57: without a passphrase, a distinct refusal, never Unavailable"
        );
        assert!(r.log().is_empty());
        // With the opened passphrase the guard lets it through (this rig has no OKX adapter: refused as malformed).
        let mut req = key_req(Exchange::Okx);
        req.passphrase = Some(zeroize::Zeroizing::new("pp".into()));
        assert_eq!(
            with_key_check_host(on(Exchange::Okx), r.orders.check_key(&req)).await,
            Err(ExchangeError::Rejected("malformed".into()))
        );
        req.passphrase = Some(zeroize::Zeroizing::new(String::new()));
        assert_eq!(
            with_key_check_host(on(Exchange::Okx), r.orders.check_key(&req)).await,
            Err(ExchangeError::Rejected("passphrase_unavailable".into())),
            "an empty one counts as none"
        );
    }

    /// Only a short code reaches the client; adapter detail never does.
    #[test]
    fn exchange_errors_are_short_codes() {
        let ex = |code: &str| AdapterError::Exchange {
            code: code.into(),
            message: "key-id s3cret".into(),
        };
        assert_eq!(
            exchange_error(ex("10003")),
            ExchangeError::Rejected("10003".into())
        );
        assert_eq!(
            exchange_error(ex("has space")),
            ExchangeError::Rejected("rejected".into())
        );
        assert_eq!(
            exchange_error(ex(&"x".repeat(33))),
            ExchangeError::Rejected("rejected".into())
        );
        assert_eq!(
            exchange_error(AdapterError::Malformed("s3cret".into())),
            ExchangeError::Rejected("malformed".into())
        );
        assert_eq!(
            exchange_error(AdapterError::ExchangeUnavailable("https://x?sig=1".into())),
            ExchangeError::Unavailable("exchange".into())
        );
    }
    /// Without an approved server in scope, or with another exchange's, a key check signs and dials nothing.
    #[tokio::test]
    async fn a_key_check_without_an_approved_server_dials_nothing() {
        let refused = Err(ExchangeError::Rejected("exchange_host_not_approved".into()));
        let r = rig(false, Some(T));
        let pasted = pasted_req(Exchange::Bybit, KeySpec::HmacSha256);
        let key = key_req(Exchange::Bybit);
        assert_eq!(r.orders.check_key(&key).await, refused);
        assert_eq!(r.orders.check_pasted(&pasted, b"s", None).await, refused);
        let other = on(Exchange::Coinbase);
        assert_eq!(
            with_key_check_host(other.clone(), r.orders.check_key(&key)).await,
            refused
        );
        assert_eq!(
            with_key_check_host(other, r.orders.check_pasted(&pasted, b"s", None)).await,
            refused
        );
        assert!(r.log().is_empty(), "{:?}", r.log());
    }

    /// Two approved servers of one exchange: each request goes to its own. An adapter with no server sends nothing.
    #[tokio::test]
    async fn each_server_gets_only_its_own_requests() {
        let r = rig(false, Some(T));
        for host in ["api.eu.bybit.example", "api.nl.bybit.example"] {
            let to = approved(Exchange::Bybit, host);
            let _ = r.orders.reference_price(&to, "spot:BTCUSDT").await;
            let log = r.log();
            assert_eq!(
                log[log.len() - 2..],
                [format!("to {host}"), "http /v5/market/tickers".into()]
            );
        }
        let before = r.log().len();
        let a = r.orders.unbound(Exchange::Bybit).unwrap();
        assert!(each!(a, x => x.reference_price("spot:BTCUSDT").await).is_err());
        assert_eq!(r.log().len(), before);
    }

    #[test]
    fn an_exchange_listed_twice_is_refused() {
        let r = ExchangeOrders::<ScriptKms, ScriptHttp, LogSink>::new(
            Arc::new(ScriptKms {
                script: Mutex::default(),
                log: Arc::default(),
            }),
            Arc::new(ScriptHttp {
                script: Mutex::default(),
                log: Arc::default(),
            }),
            Arc::new(LogSink {
                log: Arc::default(),
                fail: false,
            }),
            Arc::new(TrustedNowClock::from_fn(|| None)),
            &[Exchange::Bybit, Exchange::Bybit],
        );
        assert!(r.is_err(), "an exchange listed twice is refused");
    }
}

#[cfg(test)]
mod http_tests {
    use super::*;
    use crate::trusted_time::TrustedClock;
    use box_transport::connect::Via;
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const HOST: &str = "api.bybit.com";
    const SECRET_QUERY: &str = "signature=5ec7e7";
    const SECRET_HEADER: &str = "X-BAPI-SIGN";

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
                .push(rcgen::DnType::CommonName, "test exchange root");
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
    }

    #[derive(Clone)]
    enum Reply {
        Answer(&'static str),
        Big(usize),
        Close,
    }

    #[derive(Default)]
    struct Seen {
        /// Connections to the door's exchange port, and what each asked for.
        connections: AtomicUsize,
        asked: Mutex<Vec<String>>,
        heads: Mutex<Vec<String>>,
    }

    async fn server(ca: &Ca, reply: Reply) -> (std::net::SocketAddr, Arc<Seen>) {
        door(ca, reply, "HTTP/1.1 200 OK\r\n\r\n").await
    }

    /// The door's exchange port answering `answer`, with the exchange server behind it.
    async fn door(
        ca: &Ca,
        reply: Reply,
        answer: &'static str,
    ) -> (std::net::SocketAddr, Arc<Seen>) {
        let (cert, key) = ca.leaf(HOST);
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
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
                let (mut tcp, _) = l.accept().await.unwrap();
                s2.connections.fetch_add(1, Ordering::SeqCst);
                let (acceptor, seen, reply) = (acceptor.clone(), s2.clone(), reply.clone());
                tokio::spawn(async move {
                    let mut ask = Vec::new();
                    while !ask.ends_with(b"\r\n\r\n") {
                        match tcp.read_u8().await {
                            Ok(b) => ask.push(b),
                            Err(_) => return,
                        }
                    }
                    seen.asked
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&ask).into_owned());
                    let _ = tcp.write_all(answer.as_bytes()).await;
                    // Even after a refusal the exchange stays reachable here: only the box's own check stops it.
                    let Ok(mut s) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let n = s.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    seen.heads
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf).into_owned());
                    let out = match reply {
                        Reply::Answer(raw) => raw.as_bytes().to_vec(),
                        Reply::Big(n) => {
                            let mut o = format!("HTTP/1.1 200 OK\r\ncontent-length: {n}\r\n\r\n")
                                .into_bytes();
                            o.resize(o.len() + n, b'x');
                            o
                        }
                        Reply::Close => return,
                    };
                    let _ = s.write_all(&out).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        (addr, seen)
    }

    /// The box's client with its approved server.
    struct Client(BoxExchangeHttp, KeyServer);
    impl Client {
        async fn send(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
            self.0.send_to(&self.1, req).await
        }
    }

    fn client(addr: &str, roots: &Ca) -> Client {
        let connector = Connector::new([])
            .unwrap()
            .with_exchange_proxy(Via::Tcp { addr: addr.into() })
            .unwrap();
        let http = BoxExchangeHttp::new(
            Arc::new(connector),
            TrustedClock::new(),
            &[ExchangeEndpoint {
                exchange: Exchange::Bybit,
                roots: vec![roots.cert.clone()],
            }],
            Duration::from_secs(5),
        )
        .unwrap();
        Client(http, approved(Exchange::Bybit, HOST))
    }

    fn req(url: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: url.into(),
            headers: vec![(SECRET_HEADER.into(), "sig-value-123".into())],
            body: vec![],
        }
    }

    fn signed_url() -> String {
        format!("https://{HOST}/v5/order/realtime?category=spot&{SECRET_QUERY}")
    }

    fn clean(e: &HttpError) {
        let t = e.to_string();
        for leak in [HOST, SECRET_QUERY, "sig-value-123", "/v5/"] {
            assert!(!t.contains(leak), "error text {t:?} carries {leak:?}");
        }
    }

    /// One request on one connection, to the configured host with its own Host header and target.
    #[tokio::test]
    async fn sends_one_request() {
        let ca = Ca::new();
        let (addr, seen) = server(
            &ca,
            Reply::Answer("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}"),
        )
        .await;
        let r = client(&addr.to_string(), &ca)
            .send(&req(&signed_url()))
            .await
            .unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, b"{}".as_slice()));
        assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
        assert_eq!(
            *seen.asked.lock().unwrap(),
            [format!(
                "CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\n\r\n"
            )]
        );
        let head = seen.heads.lock().unwrap()[0].to_ascii_lowercase();
        assert!(head.starts_with(&format!(
            "get /v5/order/realtime?category=spot&{SECRET_QUERY} http/1.1\r\n"
        )));
        assert!(head.contains(&format!("host: {HOST}\r\n")), "{head}");
    }

    /// No redirect is followed: the 3xx goes back as the answer, and nothing is sent to the new location.
    #[tokio::test]
    async fn redirects_are_not_followed() {
        let ca = Ca::new();
        let (addr, seen) = server(
            &ca,
            Reply::Answer(
                "HTTP/1.1 307 Temporary Redirect\r\nlocation: https://api.bybit.com/elsewhere\r\ncontent-length: 0\r\n\r\n",
            ),
        )
        .await;
        let r = client(&addr.to_string(), &ca)
            .send(&req(&signed_url()))
            .await
            .unwrap();
        assert_eq!(r.status, 307);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
        assert_eq!(seen.heads.lock().unwrap().len(), 1);
    }

    /// The request may have arrived but no answer came: `MaybeSent`, no retry, no URL or secret in the text.
    #[tokio::test]
    async fn lost_answer_is_maybe_sent_without_retry() {
        let ca = Ca::new();
        let (addr, seen) = server(&ca, Reply::Close).await;
        let e = client(&addr.to_string(), &ca)
            .send(&req(&signed_url()))
            .await
            .unwrap_err();
        assert!(matches!(e, HttpError::MaybeSent(_)), "{e:?}");
        clean(&e);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn oversized_answer_is_maybe_sent() {
        let ca = Ca::new();
        let (addr, _) = server(&ca, Reply::Big(MAX_EXCHANGE_RESPONSE_BYTES + 1)).await;
        let e = client(&addr.to_string(), &ca)
            .send(&req(&signed_url()))
            .await
            .unwrap_err();
        assert!(matches!(e, HttpError::MaybeSent(_)), "{e:?}");
        clean(&e);
    }

    /// Refused before any connection: another host, plain http, a header the transport owns.
    #[tokio::test]
    async fn refused_before_dialling() {
        let ca = Ca::new();
        let (addr, seen) = server(
            &ca,
            Reply::Answer("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"),
        )
        .await;
        let c = client(&addr.to_string(), &ca);
        let mut host_header = req(&signed_url());
        host_header
            .headers
            .push(("Host".into(), "evil.example".into()));
        for r in [
            req(&format!("https://evil.example/v5/x?{SECRET_QUERY}")),
            req(&format!("https://{HOST}.evil.example/v5/x?{SECRET_QUERY}")),
            req(&format!("https://{HOST}:8443/v5/x?{SECRET_QUERY}")),
            req(&format!("https://user@{HOST}/v5/x?{SECRET_QUERY}")),
            req(&format!("http://{HOST}/v5/x?{SECRET_QUERY}")),
            host_header,
        ] {
            let e = c.send(&r).await.unwrap_err();
            assert!(matches!(e, HttpError::NotSent(_)), "{e:?}");
            clean(&e);
        }
        assert_eq!(seen.connections.load(Ordering::SeqCst), 0);
    }

    /// §71.29: only the exchange's own roots; a certificate from another CA fails before anything is written.
    #[tokio::test]
    async fn other_roots_are_not_trusted() {
        let (ca, other) = (Ca::new(), Ca::new());
        let (addr, seen) = server(
            &ca,
            Reply::Answer("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"),
        )
        .await;
        let e = client(&addr.to_string(), &other)
            .send(&req(&signed_url()))
            .await
            .unwrap_err();
        assert!(matches!(e, HttpError::NotSent(_)), "{e:?}");
        clean(&e);
        assert!(seen.heads.lock().unwrap().is_empty());
    }

    /// Anything but a complete 200 from the door: nothing is sent, not even a TLS hello.
    #[tokio::test]
    async fn a_door_refusal_sends_nothing() {
        let ca = Ca::new();
        for answer in [
            "HTTP/1.1 403 Forbidden\r\n\r\n",
            "HTTP/1.1 502 Bad Gateway\r\n\r\n",
            "HTTP/1.1 2000 OK\r\n\r\n",
            "HTTP/1.0 200 OK\r\n\r\n",
            "200 OK\r\n\r\n",
            "HTTP/1.1 200 OK\r\n",
        ] {
            let ok = Reply::Answer("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
            let (addr, seen) = door(&ca, ok, answer).await;
            let mut c = client(&addr.to_string(), &ca);
            c.0.call_timeout = Duration::from_millis(500);
            let e = c.send(&req(&signed_url())).await.unwrap_err();
            assert!(matches!(e, HttpError::NotSent(_)), "{answer:?}: {e:?}");
            clean(&e);
            assert!(seen.heads.lock().unwrap().is_empty(), "{answer:?}");
        }
    }

    /// The log tells a refusal by the door from an untrusted certificate.
    #[test]
    fn connect_failures_have_their_own_words() {
        use box_transport::Error as E;
        let bad = rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer);
        assert_eq!(connect_failure(&E::DoorRefused(403)), "door_refused 403");
        assert_eq!(connect_failure(&E::Tls(bad)), "tls_untrusted");
        assert_eq!(connect_failure(&E::ConnectTimeout), "unreachable");
    }

    /// An approved server of an exchange with no roots configured is never dialled.
    #[tokio::test]
    async fn an_exchange_without_roots_is_not_dialled() {
        let ca = Ca::new();
        let (addr, seen) = server(&ca, Reply::Close).await;
        let mut c = client(&addr.to_string(), &ca);
        c.1 = approved(Exchange::Okx, HOST);
        let e = c.send(&req(&signed_url())).await.unwrap_err();
        assert!(matches!(e, HttpError::NotSent(_)), "{e:?}");
        assert_eq!(seen.connections.load(Ordering::SeqCst), 0);
    }

    /// `host` under an entry for `exchange` that lists `HOST` with these roots.
    fn listed(exchange: Exchange, roots: &[&Ca], host: &str) -> Result<KeyServer, String> {
        use box_ex_core::host::{server_of_connect, Approval, Entry};
        let mut ders: Vec<&[u8]> = roots.iter().map(|c| c.cert.as_ref()).collect();
        ders.sort_by_key(|d| pb_formats::Hash32::of(d).0);
        let ders: Vec<_> = ders.into_iter().map(pb_formats::B64u::encode).collect();
        let integration = serde_json::from_value(serde_json::json!({
            "exchange": exchange,
            "hosts": [{ "api": HOST, "private_stream": null, "tls_roots": ders }],
            "settle_window_ms": 20000,
            "recv_window_ms": null,
            "not_definite": [],
            "refuse_permissions": []
        }))
        .unwrap();
        let entry = Entry::load(&integration, usable_root)?;
        let entry = Approval::Entry {
            in_force: Some(entry.clone()),
            newest: entry,
        };
        server_of_connect(&pb_formats::statement::StatementBody::ConnectKey {
            exchange,
            intake: pb_formats::statement::KeyIntake::Pasted,
            key_spec: pb_formats::KeySpec::HmacSha256,
            exchange_key_id: None,
            label: None,
            canary_role: None,
            tenant: None,
            exchange_host: Some(host.into()),
        })
        .ok_or("no server")?
        .approve(&entry)
        .map_err(|e| format!("{e:?}"))
    }

    /// Under an entry only that entry's roots count, for that exchange: not the config's, not another exchange's
    /// entry's, also when those were used a moment ago for the same host.
    #[tokio::test]
    async fn an_entrys_roots_count_only_for_its_own_exchange_and_never_mix() {
        let (real, other) = (Ca::new(), Ca::new());
        let (addr, seen) = server(
            &real,
            Reply::Answer("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}"),
        )
        .await;
        // The config trusts the server's real CA for Bybit; every answer below comes from the entries alone.
        let mut c = client(&addr.to_string(), &real);
        let get = req(&signed_url());
        c.1 = listed(Exchange::Bybit, &[&real], HOST).unwrap();
        assert_eq!(c.send(&get).await.unwrap().status, 200);
        for (why, to) in [
            ("a new entry", listed(Exchange::Bybit, &[&other], HOST)),
            ("another exchange", listed(Exchange::Okx, &[&other], HOST)),
        ] {
            c.1 = to.unwrap();
            let e = c.send(&get).await.unwrap_err();
            assert!(matches!(e, HttpError::NotSent(_)), "{why}: {e:?}");
            clean(&e);
        }
        assert_eq!(seen.heads.lock().unwrap().len(), 1);
        c.1 = listed(Exchange::Bybit, &[&real, &other], HOST).unwrap();
        assert_eq!(c.send(&get).await.unwrap().status, 200);
    }

    /// As on every log but the development one: the config's roots are not kept, so a server without an entry's roots is
    /// not dialled, and one with them is.
    #[tokio::test]
    async fn without_the_configs_roots_only_a_listed_server_is_dialled() {
        let ca = Ca::new();
        let (addr, seen) = server(
            &ca,
            Reply::Answer("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}"),
        )
        .await;
        let mut c = client(&addr.to_string(), &ca);
        c.0.tls.clear();
        let e = c.send(&req(&signed_url())).await.unwrap_err();
        assert!(matches!(e, HttpError::NotSent(_)), "{e:?}");
        assert_eq!(seen.connections.load(Ordering::SeqCst), 0);
        c.1 = listed(Exchange::Bybit, &[&ca], HOST).unwrap();
        assert_eq!(c.send(&req(&signed_url())).await.unwrap().status, 200);
    }

    /// A root must be one whole CA certificate that may sign certificates; one that is not refuses the entry.
    #[test]
    fn one_bad_root_refuses_the_entry() {
        let ca = Ca::new();
        assert_eq!(usable_root(&ca.cert), Ok(()));
        let (leaf, _) = ca.leaf(HOST);
        assert_eq!(usable_root(&leaf), Err("not a CA certificate".into()));
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![rcgen::KeyUsagePurpose::CrlSign];
        let crl_only = p.self_signed(&key).unwrap().der().clone();
        assert!(usable_root(&crl_only).is_err());
        let mut longer = ca.cert.to_vec();
        longer.push(0);
        assert_eq!(
            usable_root(&longer),
            Err("bytes after the certificate".into())
        );
        assert!(usable_root(&[0x30, 0x00]).is_err());
        assert!(usable_root(&[]).is_err());

        let bad = Ca {
            params: CertificateParams::new(Vec::<String>::new()).unwrap(),
            key,
            cert: leaf,
        };
        assert!(listed(Exchange::Bybit, &[&ca], HOST).is_ok());
        let e = listed(Exchange::Bybit, &[&ca, &bad], HOST).unwrap_err();
        assert!(e.ends_with("not a CA certificate"), "{e}");
    }

    #[tokio::test]
    async fn unreachable_is_not_sent() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        drop(l);
        let e = client(&addr.to_string(), &Ca::new())
            .send(&req(&signed_url()))
            .await
            .unwrap_err();
        assert!(matches!(e, HttpError::NotSent(_)), "{e:?}");
        clean(&e);
    }

    #[test]
    fn config_is_checked() {
        let connector = Arc::new(Connector::new([]).unwrap());
        let ep = |roots: Vec<CertificateDer<'static>>| ExchangeEndpoint {
            exchange: Exchange::Bybit,
            roots,
        };
        let new = |eps: &[ExchangeEndpoint]| {
            BoxExchangeHttp::new(
                connector.clone(),
                TrustedClock::new(),
                eps,
                Duration::from_secs(1),
            )
        };
        let ca = Ca::new();
        assert!(new(&[ep(vec![ca.cert.clone()])]).is_ok());
        assert!(new(&[]).is_err(), "no endpoints");
        assert!(new(&[ep(vec![])]).is_err(), "no roots");
        assert!(
            new(&[ep(vec![
                ca.cert.clone(),
                CertificateDer::from(vec![1, 2, 3])
            ])])
            .is_err(),
            "an unparsable root"
        );
        assert!(
            new(&[ep(vec![ca.cert.clone()]), ep(vec![ca.cert.clone()])]).is_err(),
            "one exchange listed twice"
        );
    }
}
