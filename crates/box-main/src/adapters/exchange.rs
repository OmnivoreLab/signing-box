//! box-ex adapters (box-ex-core WIRING.md; FORMATS §23, §47, §57, §61, §71.29).
//!
//! Owner: caphub-local-stack-5c (box-ex). See [`super`] for the rules.
//!
//! - [`BoxExchangeHttp`]: box-ex-core's `ExchangeHttp` over box-transport's public streams. One request per call, one
//!   connection per request; no redirect is followed (a 3xx goes back to the adapter as an answer, which maps it to
//!   `Unknown`); nothing is retried; only the configured exchange hosts are dialled, each with its own root list from
//!   the config (§71.29). Error text is fixed wording: never the URL, query string, header values or an inner error's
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
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::time::{timeout_at, Instant};

use super::{BoxDeps, BoxRecorder};
use crate::aws_http::Driver;
use crate::orders::{Sent, Sign, Status, MAX_SETTLE_WINDOW, MIN_SETTLE_WINDOW};
use crate::trusted_time::PublicTlsTime;

/// Exchanges are reached over HTTPS on 443 only.
pub const EXCHANGE_PORT: u16 = 443;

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

/// One exchange's endpoint from the image config (§71.29): its base URL (`https://<host>`, no port, no path) and the
/// roots its certificate must chain to.
#[derive(Clone, Debug)]
pub struct ExchangeEndpoint {
    pub exchange: Exchange,
    pub base_url: String,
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
                    base_url: e.base_url.clone(),
                    roots: e.roots().map_err(|e| e.to_string())?,
                })
            })
            .collect()
    }

    /// The host of `base_url`, lowercase, or why the URL is refused.
    pub fn host(&self) -> Result<String, String> {
        let host = self
            .base_url
            .strip_prefix("https://")
            .ok_or_else(|| format!("{:?} base_url is not https://<host>", self.exchange))?;
        let host = host.strip_suffix('/').unwrap_or(host);
        if host.is_empty()
            || host != host.to_ascii_lowercase()
            || host.contains(['/', '?', '#', '@', ':', '\\', '%'])
            || !matches!(
                ServerName::try_from(host.to_string()),
                Ok(ServerName::DnsName(_))
            )
        {
            return Err(format!(
                "{:?} base_url must be https://<lowercase host> with no port or path",
                self.exchange
            ));
        }
        Ok(host.to_string())
    }
}

/// box-ex-core's `ExchangeHttp` over box-transport (FORMATS §57.3).
pub struct BoxExchangeHttp {
    connector: Arc<Connector>,
    hosts: std::collections::HashMap<String, Arc<ClientConfig>>,
    call_timeout: Duration,
}

impl BoxExchangeHttp {
    /// One TLS client per exchange host, trusting only that exchange's roots. Certificate validity is judged on
    /// trusted time ([`PublicTlsTime`]).
    pub fn new(
        connector: Arc<Connector>,
        deps_clock: Arc<crate::trusted_time::TrustedClock>,
        endpoints: &[ExchangeEndpoint],
        call_timeout: Duration,
    ) -> Result<Self, String> {
        if endpoints.is_empty() || call_timeout.is_zero() {
            return Err("exchange client needs endpoints and a positive call timeout".into());
        }
        let mut hosts = std::collections::HashMap::new();
        let mut seen = HashSet::new();
        for ep in endpoints {
            if !seen.insert(ep.exchange) {
                return Err(format!("{:?} is listed twice", ep.exchange));
            }
            let host = ep.host()?;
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
            if hosts.insert(host, cfg).is_some() {
                return Err(format!(
                    "{:?} shares its host with another exchange",
                    ep.exchange
                ));
            }
        }
        Ok(BoxExchangeHttp {
            connector,
            hosts,
            call_timeout,
        })
    }

    /// From the box's handles: the connector and trusted clock in `deps`.
    pub fn from_deps(
        deps: &BoxDeps,
        endpoints: &[ExchangeEndpoint],
        call_timeout: Duration,
    ) -> Result<Self, String> {
        Self::new(
            deps.connector.clone(),
            deps.clock.clone(),
            endpoints,
            call_timeout,
        )
    }

    async fn send_once(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
        let not_sent = |m: &str| HttpError::NotSent(m.to_string());
        let maybe_sent = |m: &str| HttpError::MaybeSent(m.to_string());

        // Everything that can be refused is refused before a connection exists.
        let rest = req
            .url
            .strip_prefix("https://")
            .ok_or_else(|| not_sent("the request URL is not https"))?;
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let (host, target) = rest.split_at(split);
        let Some(cfg) = self.hosts.get(host) else {
            return Err(not_sent("the request host is not a configured exchange"));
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
        let stream = timeout_at(
            deadline,
            self.connector
                .connect_public(host, EXCHANGE_PORT, cfg.clone()),
        )
        .await
        .map_err(|_| not_sent("connect timed out"))?
        .map_err(|_| not_sent("connect or TLS failed"))?;
        let (mut sender, conn) = timeout_at(
            deadline,
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)),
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

impl ExchangeHttp for BoxExchangeHttp {
    async fn send(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
        self.send_once(req).await
    }
}

/// Shares one `ExchangeHttp` among the adapters.
pub struct SharedHttp<H>(pub Arc<H>);

impl<H> Clone for SharedHttp<H> {
    fn clone(&self) -> Self {
        SharedHttp(self.0.clone())
    }
}

impl<H: ExchangeHttp> ExchangeHttp for SharedHttp<H> {
    async fn send(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
        self.0.send(req).await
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
    /// An order's status query: the tenant's stream, with the order's request id.
    Order(OrderCtx),
    /// A key check (keys-intake `check_key`): the key owner's identity stream (FORMATS 8, 52).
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

/// A signed order, ready for exactly one [`ExchangeOrders::send`]. Not `Clone`: sending consumes it.
pub struct ExchangePrepared {
    exchange: Exchange,
    prepared: Prepared,
}

impl ExchangePrepared {
    pub fn exchange(&self) -> Exchange {
        self.exchange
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
            self.exchange,
            self.prepared.client_order_id,
            self.prepared.requests.len()
        )
    }
}

/// box-ex's order steps for box-main's `OrderPorts`, one adapter per configured exchange. Build exactly one per boot
/// and share it: the never-resend guard lives in it.
pub struct ExchangeOrders<K, H, S> {
    adapters: Vec<Adapter<RecordingKms<K, S>, SharedHttp<H>>>,
    sent: Mutex<HashSet<(Exchange, String)>>,
    /// The adapters' clock: key checks are dated by it (`checked_at`).
    clock: Arc<dyn Clock>,
}

impl<K: KmsSigner, H: ExchangeHttp, S: KmsCallSink> ExchangeOrders<K, H, S> {
    /// `endpoints`: (exchange, base URL) as in the config; at most one per exchange.
    pub fn new(
        kms: Arc<K>,
        http: Arc<H>,
        sink: Arc<S>,
        clock: Arc<dyn Clock>,
        endpoints: &[(Exchange, String)],
    ) -> Result<Self, String> {
        let mut adapters = Vec::new();
        let mut seen = HashSet::new();
        for (exchange, base_url) in endpoints {
            if !seen.insert(*exchange) {
                return Err(format!("{exchange:?} is listed twice"));
            }
            let k = RecordingKms {
                inner: kms.clone(),
                sink: sink.clone(),
            };
            let h = SharedHttp(http.clone());
            let c = clock.clone();
            adapters.push(match exchange {
                Exchange::Bybit => Adapter::Bybit(Bybit::new(k, h, base_url).with_trusted_clock(c)),
                Exchange::Binance => {
                    Adapter::Binance(Binance::new(k, h, base_url).with_trusted_clock(c))
                }
                Exchange::Okx => Adapter::Okx(Okx::new(k, h, base_url).with_trusted_clock(c)),
                Exchange::Deribit => {
                    Adapter::Deribit(Deribit::new(k, h, base_url).with_trusted_clock(c))
                }
                Exchange::Coinbase => {
                    Adapter::Coinbase(Coinbase::new(k, h, base_url).with_trusted_clock(c))
                }
            });
        }
        Ok(ExchangeOrders {
            adapters,
            sent: Mutex::new(HashSet::new()),
            clock,
        })
    }

    fn adapter(
        &self,
        exchange: Exchange,
    ) -> Result<&Adapter<RecordingKms<K, S>, SharedHttp<H>>, AdapterError> {
        self.adapters
            .iter()
            .find(|a| each!(a, x => x.exchange()) == exchange)
            .ok_or_else(|| AdapterError::Malformed(format!("{exchange:?} is not configured")))
    }

    /// The band reference (WIRING "band reference", §56.6): the mark price where the instrument has one, else the last
    /// trade, exactly as the adapter read it. One exchange call; pass the value to [`Self::plan_at`] and to box-limits
    /// (one reference per order). `Err` → `ExchangeUnavailable` (`Malformed` for an unknown symbol).
    pub async fn reference_price(
        &self,
        exchange: Exchange,
        symbol: &str,
    ) -> Result<pb_formats::Decimal, AdapterError> {
        let a = self.adapter(exchange)?;
        let reference = each!(a, x => x.reference_price(symbol).await)?;
        Ok(box_ex_core::decimal::to_pb(reference))
    }

    /// The plan at a reference from [`Self::reference_price`] (WIRING "plan"): no second reference call, so the plan is
    /// priced on exactly the reference box-limits checks. `ExchangeUnavailable` / `Protocol` → `ExchangeUnavailable`,
    /// `Malformed` → refused `Malformed`, `Exchange{code}` → refused `ExchangeRejected`.
    pub async fn plan_at(
        &self,
        order: &OrderRequest,
        reference: &pb_formats::Decimal,
        band_bps: Option<u32>,
    ) -> Result<OrderPlan, AdapterError> {
        let reference = box_ex_core::decimal::positive(reference, "reference price")?;
        let a = self.adapter(order.exchange)?;
        each!(a, x => x.plan(order, reference, band_bps).await)
    }

    /// Both in one, for a band that does not depend on the reference: `(reference, plan)`, the plan priced on that
    /// reference.
    pub async fn plan_order(
        &self,
        order: &OrderRequest,
        band_bps: Option<u32>,
    ) -> Result<(pb_formats::Decimal, OrderPlan), AdapterError> {
        let reference = self.reference_price(order.exchange, &order.symbol).await?;
        let plan = self.plan_at(order, &reference, band_bps).await?;
        Ok((reference, plan))
    }

    /// Signs the plan. Every KMS call's receipt comes back, whatever the outcome, for `record_kms_call` before
    /// [`Self::send`] (§23 step 2, §61.1; rank 13). A signed order with no receipt is never possible with a KMS key.
    pub async fn sign(
        &self,
        exchange: Exchange,
        account: &Account,
        plan: &OrderPlan,
    ) -> Sign<ExchangePrepared, KmsReceipt> {
        let mut receipts = Vec::new();
        let Ok(a) = self.adapter(exchange) else {
            return Sign::Failed(receipts);
        };
        let r = KMS_SCOPE
            .scope(KmsScope::Collect, async {
                each!(a, x => x.prepare(account, plan, &mut receipts).await)
            })
            .await;
        match r {
            Ok(prepared) => Sign::Signed(ExchangePrepared { exchange, prepared }, receipts),
            Err(_) => Sign::Failed(receipts),
        }
    }

    /// Sends once. A client order id this boot already sent is not sent again: the answer is `Unknown`, so box-main
    /// resolves it through `order_status`.
    pub async fn send(&self, prepared: ExchangePrepared) -> ExSent {
        let key = (prepared.exchange, prepared.prepared.client_order_id.clone());
        {
            let mut sent = self.sent.lock().unwrap_or_else(|p| p.into_inner());
            if sent.contains(&key) {
                return ExSent::Unknown;
            }
            sent.insert(key);
        }
        let Ok(a) = self.adapter(prepared.exchange) else {
            return ExSent::NotSent {
                reason: "exchange not configured".into(),
            };
        };
        // No KMS scope: a receipt made here would have nowhere to go, so a KMS call during a send fails closed
        // (`NotReached`, nothing signed, nothing sent with it).
        each!(a, x => x.send(&prepared.prepared).await)
    }

    /// `order_status` for box-main's `resolve`: any `Err` is `Unreachable` (keep asking, never `NotFound`). Its KMS
    /// calls are recorded for `ctx` before their signatures are used.
    pub async fn order_status(
        &self,
        ctx: &OrderCtx,
        exchange: Exchange,
        account: &Account,
        symbol: &str,
        client_order_id: &str,
    ) -> Status {
        let Ok(a) = self.adapter(exchange) else {
            return Status::Unreachable;
        };
        let mut receipts = Vec::new();
        let r = KMS_SCOPE
            .scope(KmsScope::Record(RecordTarget::Order(ctx.clone())), async {
                each!(a, x => x.order_status(account, symbol, client_order_id, &mut receipts).await)
            })
            .await;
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
        let a = self.adapter(exchange)?;
        each!(a, x => x.client_order_id(request_id))
    }

    /// The adapter's own settle window (§23.4, §57.6), clamped to box-main's bounds; an unconfigured exchange gets
    /// the longest.
    pub fn settle_window(&self, exchange: Exchange) -> Duration {
        self.adapter(exchange)
            .map(|a| each!(a, x => x.settle_window()))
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
        let list: Vec<(Exchange, String)> = endpoints
            .iter()
            .map(|e| (e.exchange, e.base_url.clone()))
            .collect();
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

impl<K: KmsSigner, H: ExchangeHttp, S: KmsCallSink> ExchangeOrders<K, H, S> {
    fn checked_at(&self) -> Result<pb_formats::UnixMillis, keys_intake::ports::ExchangeError> {
        self.clock
            .trusted_now_ms()
            .ok_or_else(|| keys_intake::ports::ExchangeError::Unavailable("no trusted time".into()))
    }
}

impl<K: KmsSigner, H: ExchangeHttp, S: KmsCallSink> keys_intake::ports::ExchangePort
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
        let a = self.adapter(req.exchange).map_err(exchange_error)?;
        let mut receipts = Vec::new();
        each!(a, x => x.check_key(&account, at, &mut receipts).await).map_err(exchange_error)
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
        let a = self.adapter(req.exchange).map_err(exchange_error)?;
        let target = RecordTarget::Key {
            owner: req.owner.clone(),
            key_ref: req.key_ref.clone(),
        };
        let mut receipts = Vec::new();
        KMS_SCOPE
            .scope(KmsScope::Record(target), async {
                each!(a, x => x.check_key(&account, at, &mut receipts).await)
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
    impl ExchangeHttp for ScriptHttp {
        async fn send(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
            let path = req.url.split('?').next().unwrap_or("");
            let path = path.trim_start_matches("https://api.bybit.com");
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
            &[
                (Exchange::Bybit, "https://api.bybit.com".to_string()),
                (Exchange::Coinbase, "https://api.coinbase.com".to_string()),
            ],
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
            ioc: true,
            reduce_only: false,
            set_leverage: None,
            notional_usd: d("64.96"),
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
            .sign(Exchange::Bybit, &account(), &spot_plan())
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
            .sign(Exchange::Bybit, &account(), &spot_plan())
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
            .sign(Exchange::Bybit, &account(), &spot_plan())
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
                .sign(Exchange::Bybit, &account(), &spot_plan())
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
            .sign(Exchange::Bybit, &account(), &spot_plan())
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
            exchange: Exchange::Bybit,
            prepared: Prepared {
                client_order_id: cid,
                requests: vec![],
            },
        };
        assert!(matches!(r.orders.send(again).await, ExSent::Unknown));
        assert_eq!(r.log().len(), before, "a resend sends nothing");
        let p = ExchangePrepared {
            exchange: Exchange::Deribit,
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
    /// Rank 13 for status queries: each KMS call is recorded before the request it signs leaves.
    #[tokio::test]
    async fn status_records_each_kms_call_before_its_request() {
        let r = rig(false, Some(T));
        r.kms(Ok((vec![1; 32], receipt("req-1"))));
        r.kms(Ok((vec![2; 32], receipt("req-2"))));
        r.http(list(serde_json::json!([])));
        r.http(list(serde_json::json!([])));
        let s = r
            .orders
            .order_status(&ctx(), Exchange::Bybit, &account(), "spot:BTCUSDT", CID)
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
            .order_status(&ctx(), Exchange::Bybit, &account(), "spot:BTCUSDT", CID)
            .await;
        assert_eq!(s, Status::Unreachable);
        assert_eq!(r.log(), ["kms".to_string(), format!("record \"\" {NONCE}")]);
    }

    /// A KmsCall record that did not land: the signature is withheld, nothing is sent.
    #[tokio::test]
    async fn status_unrecorded_signature_is_not_used() {
        let r = rig(true, Some(T));
        r.kms(Ok((vec![1; 32], receipt("req-1"))));
        let s = r
            .orders
            .order_status(&ctx(), Exchange::Bybit, &account(), "spot:BTCUSDT", CID)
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
                .order_status(&ctx(), Exchange::Bybit, &account(), "spot:BTCUSDT", CID)
                .await;
            assert_eq!(s, want);
        }
        // Not configured: keep asking, never NotFound.
        let r = rig(false, Some(T));
        let s = r
            .orders
            .order_status(&ctx(), Exchange::Okx, &account(), "spot:BTC-USDT", CID)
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
        let (reference, plan) = r.orders.plan_order(&order, Some(150)).await.unwrap();
        assert_eq!(reference, pb_formats::Decimal("64000.5".into()));
        // 64000.5 × 1.015 = 64960.5075, rounded inside the band onto the 0.01 tick.
        assert_eq!(
            box_ex_core::decimal::to_pb(plan.limit_price.unwrap()),
            pb_formats::Decimal("64960.5".into())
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
            .plan_at(&order, &reference, Some(150))
            .await
            .unwrap();
        assert_eq!(again, plan);
        assert_eq!(r.log().len(), 2, "{:?}", r.log());
        // A reference that is not a positive exact decimal is refused before anything is read.
        for bad in ["0", "-1", "1e3", ""] {
            let e = r
                .orders
                .plan_at(&order, &pb_formats::Decimal(bad.into()), Some(150))
                .await;
            assert!(matches!(e, Err(AdapterError::Malformed(_))), "{bad}: {e:?}");
        }
        assert_eq!(r.log().len(), 2);
        // Reference read by itself: unknown exchange → Malformed, nothing read.
        assert!(matches!(
            r.orders
                .reference_price(Exchange::Okx, "spot:BTC-USDT")
                .await,
            Err(AdapterError::Malformed(_))
        ));
    }
    /// §23.4, §57.6: each adapter's own window, clamped to box-main's bounds.
    #[test]
    fn settle_windows_per_adapter() {
        let r = rig(false, Some(T));
        assert_eq!(
            r.orders.settle_window(Exchange::Bybit),
            box_ex_bybit::SETTLE_WINDOW
        );
        assert_eq!(
            r.orders.settle_window(Exchange::Coinbase),
            box_ex_coinbase::SETTLE_WINDOW
        );
        assert_eq!(r.orders.settle_window(Exchange::Okx), MAX_SETTLE_WINDOW);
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

    /// The writer's config fixture gives one endpoint per exchange, each accepted by its host check and roots.
    #[test]
    fn endpoints_from_the_dev_config() {
        let c = crate::config::BoxConfig::from_json(include_bytes!(
            "../../tests/fixtures/box-config.dev.json"
        ))
        .unwrap();
        let eps = ExchangeEndpoint::from_config(&c).unwrap();
        assert_eq!(eps.len(), c.exchanges.len());
        for ep in &eps {
            ep.host().unwrap();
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
        let e = r
            .orders
            .check_pasted(&pasted_req(Exchange::Bybit, KeySpec::Ed25519), b"x", None)
            .await;
        assert_eq!(
            e,
            Err(ExchangeError::Rejected("unsupported_key_spec".into()))
        );
        let r2 = rig(false, Some(T));
        let e = r2
            .orders
            .check_pasted(
                &pasted_req(Exchange::Coinbase, KeySpec::EcdsaP256),
                b"x",
                None,
            )
            .await;
        assert!(e.is_err(), "Coinbase isn't configured in this rig");
        assert!(r.log().is_empty());
        r.http(Err(HttpError::NotSent("down".into())));
        let e = r
            .orders
            .check_pasted(
                &pasted_req(Exchange::Bybit, KeySpec::HmacSha256),
                b"s3cret",
                None,
            )
            .await;
        assert_eq!(e, Err(ExchangeError::Unavailable("exchange".into())));
        assert_eq!(
            r.log(),
            ["http /v5/user/query-api"],
            "signed in the enclave, no KMS"
        );
        // No trusted time: nothing is asked.
        let r = rig(false, None);
        let e = r
            .orders
            .check_pasted(
                &pasted_req(Exchange::Bybit, KeySpec::HmacSha256),
                b"s",
                None,
            )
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
        let e = r.orders.check_key(&key_req(Exchange::Bybit)).await;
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
        let e = r.orders.check_key(&key_req(Exchange::Bybit)).await;
        assert_eq!(e, Err(ExchangeError::Unavailable("kms".into())));
        assert_eq!(
            r.log(),
            ["kms"],
            "nothing sent with an unrecorded signature"
        );
        let r = rig(false, Some(T));
        assert_eq!(
            r.orders.check_key(&key_req(Exchange::Okx)).await,
            Err(ExchangeError::Rejected("passphrase_unavailable".into())),
            "§71.57: without a passphrase, a distinct refusal, never Unavailable"
        );
        assert!(r.log().is_empty());
        // With the opened passphrase the guard lets it through (this rig has no OKX adapter: refused as malformed).
        let mut req = key_req(Exchange::Okx);
        req.passphrase = Some(zeroize::Zeroizing::new("pp".into()));
        assert_eq!(
            r.orders.check_key(&req).await,
            Err(ExchangeError::Rejected("malformed".into()))
        );
        req.passphrase = Some(zeroize::Zeroizing::new(String::new()));
        assert_eq!(
            r.orders.check_key(&req).await,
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
    #[test]
    fn endpoint_hosts() {
        let ep = |u: &str| ExchangeEndpoint {
            exchange: Exchange::Bybit,
            base_url: u.into(),
            roots: vec![],
        };
        assert_eq!(ep("https://api.bybit.com").host().unwrap(), "api.bybit.com");
        assert_eq!(
            ep("https://api.bybit.com/").host().unwrap(),
            "api.bybit.com"
        );
        for bad in [
            "http://api.bybit.com",
            "https://api.bybit.com:8443",
            "https://api.bybit.com/v5",
            "https://user@api.bybit.com",
            "https://API.bybit.com",
            "https://10.0.0.1",
            "https://",
            "https://api.bybit.com?x",
        ] {
            assert!(ep(bad).host().is_err(), "{bad}");
        }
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
            &[
                (Exchange::Bybit, "https://a".into()),
                (Exchange::Bybit, "https://b".into()),
            ],
        );
        assert!(r.is_err(), "an exchange listed twice is refused");
    }
}

#[cfg(all(test, feature = "local-standin"))]
mod http_tests {
    use super::*;
    use crate::trusted_time::TrustedClock;
    use box_transport::connect::{Route, Via};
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
        connections: AtomicUsize,
        heads: Mutex<Vec<String>>,
    }

    async fn server(ca: &Ca, reply: Reply) -> (std::net::SocketAddr, Arc<Seen>) {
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
                let (tcp, _) = l.accept().await.unwrap();
                s2.connections.fetch_add(1, Ordering::SeqCst);
                let (acceptor, seen, reply) = (acceptor.clone(), s2.clone(), reply.clone());
                tokio::spawn(async move {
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

    fn client(addr: &str, roots: &Ca) -> BoxExchangeHttp {
        let connector = Connector::new([Route {
            host: HOST.into(),
            port: EXCHANGE_PORT,
            via: Via::Tcp { addr: addr.into() },
        }])
        .unwrap();
        BoxExchangeHttp::new(
            Arc::new(connector),
            TrustedClock::new(),
            &[ExchangeEndpoint {
                exchange: Exchange::Bybit,
                base_url: format!("https://{HOST}"),
                roots: vec![roots.cert.clone()],
            }],
            Duration::from_secs(5),
        )
        .unwrap()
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
            base_url: format!("https://{HOST}"),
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
        let mut okx = ep(vec![ca.cert.clone()]);
        okx.exchange = Exchange::Okx;
        assert!(
            new(&[ep(vec![ca.cert.clone()]), okx]).is_err(),
            "two exchanges on one host"
        );
    }
}
