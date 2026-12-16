//! Exchange adapters (box-ex-bybit / -okx / -binance / -deribit / -coinbase): one port for all five.
//! The tests drive an adapter against this session's mock exchange and then read back, from the
//! mock's request log, exactly what the adapter sent (`decode_sent`).

use pb_formats::keys::KeyVerification;
use pb_formats::order::{OrderRequest, RefusalReason};
use pb_formats::{Decimal, Exchange};
use serde_json::Value;

/// The test account's credentials as the mock exchange knows them. The harness signs with them as
/// plaintext keys (the pasted-secret path, F§52.2); KMS is never reached in tests.
#[derive(Clone)]
pub struct TestKey {
    pub exchange: Exchange,
    pub api_key: String,
    /// The HMAC secret (Bybit, OKX, Binance, Deribit), or the hex Ed25519 seed (Coinbase). Test-only.
    pub secret: String,
    /// OKX only.
    pub passphrase: Option<String>,
    /// The exchange API base URL (the mock).
    pub base_url: String,
}

impl std::fmt::Debug for TestKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "TestKey({:?}, {}, <secret redacted>)",
            self.exchange, self.api_key
        )
    }
}

/// How a send ended (F§14, §23.4).
#[derive(Clone, Debug, PartialEq)]
pub enum Placed {
    /// The exchange accepted it.
    Sent { exchange_order_id: String },
    /// The exchange answered with a rejection (`exchange_rejected`), or the box refused before sending.
    Rejected(RefusalReason),
    /// `MaybeSent`: the bytes may have left but no answer came back (broken connection, timeout): the
    /// order may be live, so this is never reported as rejected; it is resolved through `order_status`.
    Unknown,
    /// `NotSent`: nothing left the box (the exchange unreachable: DNS, connect refused). The caller
    /// answers `ExchangeUnavailable` (F§57.3, §55.2); no order can be live.
    NotSent(String),
}

/// What the exchange says about an order looked up by client order id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrderState {
    /// Resting or partly filled.
    Open,
    Filled,
    /// Cancelled or expired (an IOC limit that did not cross).
    Closed,
    /// The exchange does not know this client order id.
    NotFound,
}

/// The adapter contract the spec needs (SPEC-KEY-6/9, ORD-3/4/10/12; F§14, §23.4, §35.5).
pub trait ExchangeAdapter {
    /// The client order id sent for `request_id` (F§23.4).
    fn client_order_id(&self, request_id: &str) -> String;
    /// Key check at connect (F: S:Exchange keys): what the exchange reports about the key.
    fn check_key(&self) -> Result<KeyVerification, String>;
    /// Builds, signs and sends the order (the harness signs with plaintext test keys; the box signs
    /// through KMS). `band_bps` None: no band. A market request goes out as the exchange's own market
    /// order, with no price, and is refused while a band is set; a limit request goes out at its own price.
    /// A transport failure before bytes leave (host unreachable, instrument rules unreadable) is
    /// `NotSent` (F§57.3); a refusal of the order itself (off-lot quantity, unknown category, ...) is
    /// `Rejected(Malformed)`, never `NotSent` (which the caller answers 503 `ExchangeUnavailable`).
    fn place(
        &self,
        order: &OrderRequest,
        reference_price: &Decimal,
        band_bps: Option<u32>,
    ) -> Placed;
    /// `order_status` (F§23.4): the order's `<category>:<native symbol>` (F§57.4) plus the client order
    /// id, mapped to the exchange's own lookup (F§52.6). Err = could not ask (transient), never NotFound.
    fn order_status(&self, symbol: &str, client_order_id: &str) -> Result<OrderState, String>;
    /// The order's value at `price`: linear instruments qty × that price, the quote currency read as USD; inverse
    /// instruments the contract's USD amount.
    /// Err = it can't be computed (e.g. instrument data unreadable).
    fn notional_usd(&self, order: &OrderRequest, price: &Decimal) -> Result<Decimal, String>;
    /// The band reference for `symbol` (F§56.6): the exchange's mark price where it has one
    /// (derivatives), otherwise its last trade price (spot). Never bid or ask.
    fn reference_price(&self, symbol: &str) -> Result<Decimal, String>;
}

/// An order as it reached the exchange.
#[derive(Clone, Debug, PartialEq)]
pub struct SentOrder {
    pub client_order_id: String,
    /// The category or trade mode sent with the symbol, where the exchange takes one (Bybit `category`,
    /// OKX `tdMode`).
    pub category: Option<String>,
    /// The instrument and size as sent.
    pub symbol: Option<String>,
    pub qty: Option<String>,
    pub buy: bool,
    /// A limit order with immediate-or-cancel time in force.
    pub ioc_limit: bool,
    pub limit_price: Option<String>,
}

fn form(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), v.replace("%2D", "-").replace("%2d", "-")))
        .collect()
}

fn get<'a>(kv: &'a [(String, String)], k: &str) -> Option<&'a str> {
    kv.iter().find(|(a, _)| a == k).map(|(_, b)| b.as_str())
}

/// Decodes an order-placing request from the mock's log (`method`, `path` incl. query, `body`), using
/// each exchange's documented native fields. None = not an order placement.
pub fn decode_sent(exchange: Exchange, method: &str, path: &str, body: &str) -> Option<SentOrder> {
    let (route, query) = path.split_once('?').unwrap_or((path, ""));
    let json: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(String::from);
    match exchange {
        // POST /api/v3/order: type=LIMIT & timeInForce=IOC, newClientOrderId, price.
        Exchange::Binance if method == "POST" && route.ends_with("/order") => {
            let mut kv = form(query);
            kv.extend(form(body));
            Some(SentOrder {
                client_order_id: get(&kv, "newClientOrderId")?.to_string(),
                category: None,
                symbol: get(&kv, "symbol").map(String::from),
                qty: get(&kv, "quantity").map(String::from),
                buy: get(&kv, "side")? == "BUY",
                ioc_limit: get(&kv, "type") == Some("LIMIT")
                    && get(&kv, "timeInForce") == Some("IOC"),
                limit_price: get(&kv, "price").map(String::from),
            })
        }
        // POST /v5/order/create: orderType "Limit" & timeInForce "IOC", orderLinkId, price.
        Exchange::Bybit if method == "POST" && route == "/v5/order/create" => Some(SentOrder {
            client_order_id: s(&json, "orderLinkId")?,
            category: s(&json, "category"),
            symbol: s(&json, "symbol"),
            qty: s(&json, "qty"),
            buy: s(&json, "side")? == "Buy",
            ioc_limit: s(&json, "orderType").as_deref() == Some("Limit")
                && s(&json, "timeInForce").as_deref() == Some("IOC"),
            limit_price: s(&json, "price"),
        }),
        // POST /api/v5/trade/order: ordType "ioc" (limit IOC), clOrdId, px.
        Exchange::Okx if method == "POST" && route == "/api/v5/trade/order" => Some(SentOrder {
            client_order_id: s(&json, "clOrdId")?,
            category: s(&json, "tdMode"),
            symbol: s(&json, "instId"),
            qty: s(&json, "sz"),
            buy: s(&json, "side")? == "buy",
            ioc_limit: s(&json, "ordType").as_deref() == Some("ioc"),
            limit_price: s(&json, "px"),
        }),
        // private/buy or private/sell (query or JSON-RPC params): type "limit" & time_in_force
        // "immediate_or_cancel", label = client order id, price.
        Exchange::Deribit
            if route.ends_with("/private/buy")
                || route.ends_with("/private/sell")
                || json.get("method").is_some() =>
        {
            let rpc_method = s(&json, "method").unwrap_or_else(|| route.to_string());
            if !(rpc_method.ends_with("private/buy") || rpc_method.ends_with("private/sell")) {
                return None;
            }
            let params = json.get("params").cloned().unwrap_or(Value::Null);
            let kv = form(query);
            let field = |k: &str| {
                s(&params, k)
                    .or_else(|| get(&kv, k).map(String::from))
                    .or_else(|| params.get(k).map(|v| v.to_string()))
            };
            Some(SentOrder {
                client_order_id: field("label")?,
                category: None,
                symbol: field("instrument_name"),
                qty: field("amount"),
                buy: rpc_method.ends_with("private/buy"),
                ioc_limit: field("type").as_deref() == Some("limit")
                    && field("time_in_force").as_deref() == Some("immediate_or_cancel"),
                limit_price: field("price"),
            })
        }
        // POST /api/v3/brokerage/orders: order_configuration.sor_limit_ioc {base_size, limit_price}.
        Exchange::Coinbase if method == "POST" && route == "/api/v3/brokerage/orders" => {
            // order_configuration holds exactly one variant: sor_limit_ioc, limit_limit_gtc, market_market_ioc, ...
            let (kind, cfg) = json
                .get("order_configuration")
                .and_then(Value::as_object)
                .and_then(|m| m.iter().next())
                .map(|(k, v)| (k.as_str(), v.clone()))
                .unwrap_or(("", Value::Null));
            Some(SentOrder {
                client_order_id: s(&json, "client_order_id")?,
                category: None,
                symbol: s(&json, "product_id"),
                qty: s(&cfg, "base_size"),
                buy: s(&json, "side")? == "BUY",
                ioc_limit: kind == "sor_limit_ioc",
                limit_price: s(&cfg, "limit_price"),
            })
        }
        _ => None,
    }
}

/// Decimal strings equal as numbers ("64960" == "64960.0").
pub fn dec_eq(a: &str, b: &str) -> bool {
    fn norm(s: &str) -> String {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            s.to_string()
        }
    }
    norm(a) == norm(b)
}

// ---------- wiring: box-ex-* through a synchronous harness (crates/box-ex-core/WIRING.md) ----------

use box_ex_core as bx;
use std::io::{Read, Write};
use std::sync::Arc;

/// Blocking HTTP over a plain TCP stream to the session mock. A failure before any byte was written
/// is `NotSent`; anything after is `MaybeSent`. No redirects are followed, and error reasons never
/// carry the URL, query or header values (WIRING.md).
struct BlockingHttp;

impl bx::ExchangeHttp for BlockingHttp {
    async fn send(&self, req: &bx::HttpRequest) -> Result<bx::HttpResponse, bx::HttpError> {
        blocking_send(req)
    }
}

fn blocking_send(req: &bx::HttpRequest) -> Result<bx::HttpResponse, bx::HttpError> {
    let not_sent = |why: &str| bx::HttpError::NotSent(why.to_string());
    let maybe_sent = |why: &str| bx::HttpError::MaybeSent(why.to_string());
    let rest = req
        .url
        .strip_prefix("http://")
        .ok_or_else(|| not_sent("only plain http to the session mock"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| not_sent("bad port"))?),
        None => (authority, 80),
    };
    // Resolve and connect with a timeout: an unreachable host is NotSent, not a two-minute hang.
    let addr = std::net::ToSocketAddrs::to_socket_addrs(&(host, port))
        .ok()
        .and_then(|mut a| a.next())
        .ok_or_else(|| not_sent("name not resolved"))?;
    let mut s = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(10))
        .map_err(|_| not_sent("connect failed"))?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .ok();
    let mut head = format!(
        "{} {path} HTTP/1.1\r\nhost: {authority}\r\ncontent-length: {}\r\nconnection: close\r\n",
        req.method,
        req.body.len()
    );
    for (k, v) in &req.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    // Once writing starts, the request may have reached the exchange.
    s.write_all(head.as_bytes())
        .and_then(|_| s.write_all(&req.body))
        .map_err(|_| maybe_sent("write failed"))?;
    let mut raw = Vec::new();
    // Any read error, even after part of an answer, leaves the outcome unknown.
    if s.read_to_end(&mut raw).is_err() {
        return Err(maybe_sent("answer cut off"));
    }
    if raw.is_empty() {
        return Err(maybe_sent("connection closed with no answer"));
    }
    let r = crate::stack::s3::parse_http(&raw);
    if r.status == 0 {
        return Err(maybe_sent("unparsable answer"));
    }
    Ok(bx::HttpResponse {
        status: r.status,
        headers: r.headers,
        body: r.body,
    })
}

/// Trusted time for the harness: the system clock (the box's own trusted clock isn't in play here).
struct SysClock;

impl bx::Clock for SysClock {
    fn trusted_now_ms(&self) -> Option<i64> {
        Some(crate::fixtures::now_ms())
    }
}

/// Keys are plaintext in the harness (the pasted-secret path, F§52.2), so KMS is never reached.
struct NoKms;

impl bx::KmsSigner for NoKms {
    async fn generate_mac(
        &self,
        _key_arn: &str,
        _alg: bx::MacAlg,
        _message: &[u8],
    ) -> Result<(Vec<u8>, bx::KmsReceipt), bx::KmsError> {
        Err(bx::KmsError::NotReached(
            "no KMS in the spec harness".into(),
        ))
    }
    async fn sign(
        &self,
        _key_arn: &str,
        _alg: bx::SignAlg,
        _message: &[u8],
    ) -> Result<(Vec<u8>, bx::KmsReceipt), bx::KmsError> {
        Err(bx::KmsError::NotReached(
            "no KMS in the spec harness".into(),
        ))
    }
}

/// Polls once: with the blocking ports above, every adapter future completes on its first poll.
fn block_on<F: std::future::Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => {
            panic!("adapter future waited on something other than the ports")
        }
    }
}

/// The test key as box-ex sees it: HMAC from the secret's bytes; Coinbase an Ed25519 PKCS#8 key from
/// the hex seed; OKX with its passphrase.
fn account_of(key: &TestKey) -> bx::Account {
    let signing = if key.exchange == Exchange::Coinbase {
        let seed = hex::decode(&key.secret).expect("hex seed");
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend(seed);
        bx::SigningKey::Plaintext(bx::PlainKey::Private {
            kind: bx::KeyKind::Ed25519,
            pkcs8: zeroize::Zeroizing::new(der),
        })
    } else {
        bx::SigningKey::Plaintext(bx::PlainKey::Hmac(zeroize::Zeroizing::new(
            key.secret.as_bytes().to_vec(),
        )))
    };
    bx::Account {
        api_key: key.api_key.clone(),
        key: signing,
        passphrase: key
            .passphrase
            .as_ref()
            .map(|p| zeroize::Zeroizing::new(p.clone())),
    }
}

/// An adapter's instrument rules, which each box-ex crate exposes as an inherent `rules`.
trait Rules {
    fn rules_of(
        &self,
        i: &bx::Instrument,
    ) -> Result<bx::adapter::InstrumentRules, bx::AdapterError>;
}

macro_rules! rules_via_inherent {
    ($($t:ident),*) => {$(
        impl<K: bx::KmsSigner, H: bx::ExchangeHttp> Rules for $t<K, H> {
            fn rules_of(&self, i: &bx::Instrument) -> Result<bx::adapter::InstrumentRules, bx::AdapterError> {
                block_on(self.rules(i))
            }
        }
    )*};
}

use box_ex_binance::Binance;
use box_ex_bybit::Bybit;
use box_ex_coinbase::Coinbase;
use box_ex_deribit::Deribit;
use box_ex_okx::Okx;
rules_via_inherent!(Bybit, Binance, Okx, Deribit, Coinbase);

/// A box-ex adapter behind this suite's port, mapped as WIRING.md's order-path table says.
struct Wired<A> {
    a: A,
    account: bx::Account,
}

fn refusal_of(e: bx::AdapterError) -> Placed {
    match e {
        bx::AdapterError::Malformed(detail) => {
            Placed::Rejected(RefusalReason::Malformed { detail })
        }
        bx::AdapterError::ExchangeUnavailable(why) | bx::AdapterError::Protocol(why) => {
            Placed::NotSent(why)
        }
        bx::AdapterError::Exchange { code, .. } => {
            Placed::Rejected(RefusalReason::ExchangeRejected { code })
        }
        bx::AdapterError::Kms(_) => Placed::Rejected(RefusalReason::KmsUnavailable),
        bx::AdapterError::NoTrustedTime => Placed::Rejected(RefusalReason::Internal),
    }
}

impl<A: bx::ExchangeAdapter + Rules> ExchangeAdapter for Wired<A> {
    fn client_order_id(&self, request_id: &str) -> String {
        self.a
            .client_order_id(request_id)
            .unwrap_or_else(|e| panic!("client_order_id({request_id}): {e:?}"))
    }
    fn check_key(&self) -> Result<KeyVerification, String> {
        let mut receipts = Vec::new();
        block_on(
            self.a
                .check_key(&self.account, crate::fixtures::now_ms(), &mut receipts),
        )
        .map_err(|e| format!("{e:?}"))
    }
    fn place(
        &self,
        order: &OrderRequest,
        reference_price: &Decimal,
        band_bps: Option<u32>,
    ) -> Placed {
        let reference = match bx::decimal::parse(reference_price) {
            Ok(r) => r,
            Err(e) => return refusal_of(e),
        };
        let plan = match block_on(self.a.plan(order, reference, band_bps)) {
            Ok(p) => p,
            Err(e) => return refusal_of(e),
        };
        let mut receipts = Vec::new();
        let prepared = match block_on(self.a.prepare(&self.account, &plan, &mut receipts)) {
            Ok(p) => p,
            Err(e) => return refusal_of(e),
        };
        match block_on(self.a.send(&prepared)) {
            bx::adapter::Sent::Accepted { exchange_order_id } => Placed::Sent { exchange_order_id },
            bx::adapter::Sent::Rejected { code } => {
                Placed::Rejected(RefusalReason::ExchangeRejected { code })
            }
            bx::adapter::Sent::NotSent { reason } => Placed::NotSent(reason),
            bx::adapter::Sent::Unknown => Placed::Unknown,
        }
    }
    fn order_status(&self, symbol: &str, client_order_id: &str) -> Result<OrderState, String> {
        let mut receipts = Vec::new();
        match block_on(
            self.a
                .order_status(&self.account, symbol, client_order_id, &mut receipts),
        ) {
            Ok(bx::adapter::OrderStatus::Found { state, .. }) => Ok(match state {
                bx::adapter::OrderState::Open => OrderState::Open,
                bx::adapter::OrderState::Filled => OrderState::Filled,
                bx::adapter::OrderState::Closed | bx::adapter::OrderState::Rejected { .. } => {
                    OrderState::Closed
                }
            }),
            Ok(bx::adapter::OrderStatus::NotFound) => Ok(OrderState::NotFound),
            Err(e) => Err(format!("{e:?}")),
        }
    }
    fn notional_usd(&self, order: &OrderRequest, price: &Decimal) -> Result<Decimal, String> {
        let i = bx::Instrument::parse(&order.symbol, self.a.categories())
            .map_err(|e| format!("{e:?}"))?;
        let rules = self.a.rules_of(&i).map_err(|e| format!("{e:?}"))?;
        let qty = bx::decimal::parse(&order.qty).map_err(|e| format!("{e:?}"))?;
        let price = bx::decimal::parse(price).map_err(|e| format!("{e:?}"))?;
        bx::counted_notional(&rules, qty, price)
            .map(bx::decimal::to_pb)
            .map_err(|e| format!("{e:?}"))
    }
    fn reference_price(&self, symbol: &str) -> Result<Decimal, String> {
        block_on(self.a.reference_price(symbol))
            .map(bx::decimal::to_pb)
            .map_err(|e| format!("{e:?}"))
    }
}

/// The wired adapter for `key.exchange`.
pub fn adapter(key: &TestKey) -> Box<dyn ExchangeAdapter> {
    let clock: Arc<dyn bx::Clock> = Arc::new(SysClock);
    let account = account_of(key);
    let url = key.base_url.as_str();
    match key.exchange {
        Exchange::Bybit => Box::new(Wired {
            a: Bybit::new(NoKms, BlockingHttp, url).with_trusted_clock(clock),
            account,
        }),
        Exchange::Binance => Box::new(Wired {
            a: Binance::new(NoKms, BlockingHttp, url).with_trusted_clock(clock),
            account,
        }),
        Exchange::Okx => Box::new(Wired {
            a: Okx::new(NoKms, BlockingHttp, url).with_trusted_clock(clock),
            account,
        }),
        Exchange::Deribit => Box::new(Wired {
            a: Deribit::new(NoKms, BlockingHttp, url).with_trusted_clock(clock),
            account,
        }),
        Exchange::Coinbase => Box::new(Wired {
            a: Coinbase::new(NoKms, BlockingHttp, url).with_trusted_clock(clock),
            account,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_each_exchanges_native_ioc_limit() {
        let b = decode_sent(Exchange::Binance, "POST", "/api/v3/order?symbol=BTCUSDT&side=BUY&type=LIMIT&timeInForce=IOC&quantity=0.1&price=64960&newClientOrderId=0190abcd&timestamp=1&signature=x", "").unwrap();
        assert_eq!(
            (
                b.client_order_id.as_str(),
                b.buy,
                b.ioc_limit,
                b.limit_price.as_deref()
            ),
            ("0190abcd", true, true, Some("64960"))
        );
        let y = decode_sent(Exchange::Bybit, "POST", "/v5/order/create", r#"{"category":"linear","symbol":"BTCUSDT","side":"Sell","orderType":"Limit","qty":"0.1","price":"63040","timeInForce":"IOC","orderLinkId":"abc"}"#).unwrap();
        assert_eq!(
            (y.buy, y.ioc_limit, y.limit_price.as_deref()),
            (false, true, Some("63040"))
        );
        let o = decode_sent(Exchange::Okx, "POST", "/api/v5/trade/order", r#"{"instId":"BTC-USDT","tdMode":"cash","side":"buy","ordType":"ioc","sz":"0.1","px":"64960","clOrdId":"abc"}"#).unwrap();
        assert!(o.ioc_limit);
        let gtc = decode_sent(
            Exchange::Okx,
            "POST",
            "/api/v5/trade/order",
            r#"{"side":"buy","ordType":"limit","px":"1","clOrdId":"abc"}"#,
        )
        .unwrap();
        assert!(!gtc.ioc_limit, "a plain limit is not IOC");
        let d = decode_sent(Exchange::Deribit, "GET", "/api/v2/private/buy?instrument_name=BTC-PERPETUAL&amount=10&type=limit&price=64960&time_in_force=immediate_or_cancel&label=abc", "").unwrap();
        assert!(d.ioc_limit && d.buy);
        let c = decode_sent(Exchange::Coinbase, "POST", "/api/v3/brokerage/orders", r#"{"client_order_id":"0190abcd-0000-7000-8000-000000000000","product_id":"BTC-USD","side":"SELL","order_configuration":{"sor_limit_ioc":{"base_size":"0.1","limit_price":"63040"}}}"#).unwrap();
        assert!(c.ioc_limit && !c.buy);
        let mkt = decode_sent(Exchange::Coinbase, "POST", "/api/v3/brokerage/orders", r#"{"client_order_id":"x","side":"BUY","order_configuration":{"market_market_ioc":{"quote_size":"10"}}}"#).unwrap();
        assert!(!mkt.ioc_limit, "a native market order is not an IOC limit");
        let gtc = decode_sent(Exchange::Coinbase, "POST", "/api/v3/brokerage/orders", r#"{"client_order_id":"x","product_id":"BTC-USD","side":"BUY","order_configuration":{"limit_limit_gtc":{"base_size":"0.001","limit_price":"64000"}}}"#).unwrap();
        assert_eq!(
            (
                gtc.ioc_limit,
                gtc.qty.as_deref(),
                gtc.limit_price.as_deref()
            ),
            (false, Some("0.001"), Some("64000")),
            "a plain limit order: size and price decoded, not IOC"
        );
        assert_eq!(
            y.category.as_deref(),
            Some("linear"),
            "Bybit category decoded"
        );
        assert_eq!(
            o.category.as_deref(),
            Some("cash"),
            "OKX trade mode decoded"
        );
        let inst = |s: &SentOrder| (s.symbol.clone().unwrap(), s.qty.clone().unwrap());
        assert_eq!(inst(&b), ("BTCUSDT".into(), "0.1".into()));
        assert_eq!(inst(&y), ("BTCUSDT".into(), "0.1".into()));
        assert_eq!(inst(&o), ("BTC-USDT".into(), "0.1".into()));
        assert_eq!(inst(&d), ("BTC-PERPETUAL".into(), "10".into()));
        assert_eq!(inst(&c), ("BTC-USD".into(), "0.1".into()));
        assert!(decode_sent(Exchange::Bybit, "GET", "/v5/user/query-api", "").is_none());
        assert!(dec_eq("64960", "64960.00") && !dec_eq("64960", "6496"));
    }
}
