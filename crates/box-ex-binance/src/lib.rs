//! box-ex-binance: Binance spot and USD-M futures for the box gate (FORMATS §23, §52, §56, §57, §61).
//!
//! **One server per key.** Spot and USD-M futures are two servers, and a key is used only at the one its signed connect
//! statement names. The adapter trades `spot:` at a spot server and `usdm:` at a futures server, never both
//! ([`venue_of`]). Coin-margined futures have a third server (`dapi.binance.com`) and are not traded.
//! - spot: <https://developers.binance.com/docs/binance-spot-api-docs/rest-api/general-api-information>
//! - USD-M: <https://developers.binance.com/docs/derivatives/usds-margined-futures/general-info>
//!
//! **Endpoints:** only those in [`ENDPOINTS`]; nothing else is built or sent.
//!
//! **Signing (SIGNED endpoints):** every parameter in the query string, `recvWindow` and `timestamp`
//! last, then `signature` over that exact query string; header `X-MBX-APIKEY`. HMAC keys → lowercase
//! hex HMAC-SHA256 (KMS `GenerateMac`); RSA keys → base64 RSASSA-PKCS1-v1_5 SHA-256 and Ed25519 keys →
//! base64 Ed25519 (KMS `Sign`), percent-encoded in the query. The futures documentation names HMAC and RSA only, so
//! Ed25519 is refused there.
//!
//! **Spot orders:** `POST /api/v3/order`
//! (<https://github.com/binance/binance-spot-api-docs/blob/master/rest-api.md>, "New order"). `LIMIT` needs a time in
//! force, so a limit order without one is refused; post-only is `LIMIT_MAKER`. A trigger is `STOP_LOSS[_LIMIT]` for a
//! buy above or a sell below the market, `TAKE_PROFIT[_LIMIT]` for the two others.
//!
//! **Spot on cross margin:** the same orders at `POST /sapi/v1/margin/order`
//! (<https://developers.binance.com/docs/margin_trading/trade/Margin-Account-New-Order>), always with
//! `sideEffectType=NO_SIDE_EFFECT`: "using the existing assets in the Margin Account", so nothing is borrowed or repaid
//! (<https://www.binance.com/en/support/faq/how-to-use-the-sideeffecttype-parameter-with-the-margin-order-endpoints-f9fc51cda1984bf08b95e0d96c4570bc>).
//! These orders are not among the spot ones, so a look-up that finds nothing on spot asks there too.
//!
//! **Futures orders:** `POST /fapi/v1/order`, one-way positions only (`positionSide=BOTH`, which the exchange refuses on
//! a hedge-mode account), the order's own leverage set before it with `POST /fapi/v1/leverage`. Trigger orders live
//! apart, under an `algoId`: `/fapi/v1/algoOrder` (since 2025-12-09 `/fapi/v1/order` refuses them with `-4120`:
//! <https://developers.binance.com/docs/derivatives/change-log>).
//!
//! **Changes:** a cancel names the order by its id. An amend is the exchange's own change of that same order, never a
//! cancel with a new order: spot can only make an order smaller (`PUT /api/v3/order/amend/keepPriority`), futures take
//! a new size and price (`PUT /fapi/v1/order`).
//!
//! **Reference price (§56.6):** spot the last trade (`/api/v3/ticker/price`), futures the mark price
//! (`/fapi/v1/premiumIndex`). **Instrument rules (§57.5):** `exchangeInfo` `PRICE_FILTER.tickSize`,
//! `LOT_SIZE.stepSize` / `minQty`, the quote asset; cached per boot. Binance disables a rule by setting it to 0; such a
//! symbol is refused (fail closed).
//!
//! **Order status (§23.4, §52.6):** by client order id; `-2013` "Order does not exist." is the only `NotFound`. Spot
//! answers for an old cancelled order with a code of its own (`-2026`, archived after 90 days), which is an error here.
//! Futures stop listing a cancelled or expired order without fills 3 days after it was created
//! (<https://developers.binance.com/docs/derivatives/usds-margined-futures/trade/rest-api/Query-Order>), so there "no such
//! order" counts only for a young request.
//!
//! **Fills:** Binance lists trades only symbol by symbol, and a trade names its order by `orderId` alone. So they are read
//! for the symbols the caller names, and the client order id comes from the order itself
//! ([`ExchangeAdapter::fills_of`]). Two things are not found this way: a fill in a symbol that is not named, and the link
//! from a futures trigger order to the order it became when it went off, if Binance gives that one another client order
//! id (the documentation does not say).

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use box_ex_core::adapter::{
    try_plan, ContractKind, Fill, InstrumentRules, LeverageMode, OrderPlan, OrderState,
    OrderStatus, OrderTerms, Prepared, Sent,
};
use box_ex_core::client_id::{client_order_id, ClientIdForm};
use box_ex_core::decimal::{self, plain};
use box_ex_core::error::{malformed, protocol, AdapterError};
use box_ex_core::host::Tighten;
use box_ex_core::ports::{
    self, Account, ExchangeHttp, HttpError, HttpRequest, KeyKind, KmsReceipt, KmsSigner,
};
use box_ex_core::{ExchangeAdapter, HttpResponse, Instrument, RulesCache};
use pb_formats::keys::KeyVerification;
use pb_formats::order::{
    ChangeAction, MarginMode, OrderIdKind, OrderRequest, TimeInForce, TriggerDirection,
};
use pb_formats::{Exchange, UnixMillis};
use rust_decimal::Decimal as D;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::Duration;

/// Categories this adapter trades (FORMATS §61.7), each only at its own server ([`venue_of`]).
pub const CATEGORIES: &[&str] = &["spot", "usdm"];

/// What a Binance server trades.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Venue {
    Spot,
    Usdm,
}

impl Venue {
    fn category(self) -> &'static str {
        match self {
            Venue::Spot => "spot",
            Venue::Usdm => "usdm",
        }
    }
}

/// Binance's spot servers: <https://developers.binance.com/docs/wallet/general-info>.
pub const SPOT_SERVERS: &[&str] = &[
    "api.binance.com",
    "api-gcp.binance.com",
    "api1.binance.com",
    "api2.binance.com",
    "api3.binance.com",
    "api4.binance.com",
];

/// The USD-M futures servers, live and testnet:
/// <https://developers.binance.com/docs/derivatives/usds-margined-futures/general-info>.
pub const USDM_SERVERS: &[&str] = &["fapi.binance.com", "demo-fapi.binance.com"];

/// What the server in `base_url` trades. Futures only at a futures server by name. Any other name under
/// `binance.com` that is not a spot server (coin-margined futures, options, portfolio margin) trades nothing. A name
/// outside `binance.com` (a test exchange) speaks the spot API.
pub fn venue_of(base_url: &str) -> Option<Venue> {
    let host = base_url.strip_prefix("https://").unwrap_or(base_url);
    let host = host.split(['/', ':', '?']).next().unwrap_or("");
    if USDM_SERVERS.contains(&host) {
        Some(Venue::Usdm)
    } else if SPOT_SERVERS.contains(&host) {
        Some(Venue::Spot)
    } else if host == "binance.com" || host.ends_with(".binance.com") {
        None
    } else {
        Some(Venue::Spot)
    }
}

const SPOT_ORDER: &str = "/api/v3/order";
const MARGIN_ORDER: &str = "/sapi/v1/margin/order";
const SPOT_AMEND: &str = "/api/v3/order/amend/keepPriority";
const USDM_ORDER: &str = "/fapi/v1/order";
const USDM_ALGO: &str = "/fapi/v1/algoOrder";
const USDM_LEVERAGE: &str = "/fapi/v1/leverage";
const SPOT_TRADES: &str = "/api/v3/myTrades";
const MARGIN_TRADES: &str = "/sapi/v1/margin/myTrades";
const USDM_TRADES: &str = "/fapi/v1/userTrades";

/// Every request this adapter can make. The only setting among them is the futures leverage.
pub const ENDPOINTS: &[(Venue, &str, &str)] = &[
    (Venue::Spot, "GET", "/api/v3/exchangeInfo"),
    (Venue::Spot, "GET", "/api/v3/ticker/price"),
    (Venue::Spot, "GET", "/sapi/v1/account/apiRestrictions"),
    (Venue::Spot, "GET", SPOT_ORDER),
    (Venue::Spot, "POST", SPOT_ORDER),
    (Venue::Spot, "DELETE", SPOT_ORDER),
    (Venue::Spot, "PUT", SPOT_AMEND),
    (Venue::Spot, "GET", MARGIN_ORDER),
    (Venue::Spot, "POST", MARGIN_ORDER),
    (Venue::Spot, "DELETE", MARGIN_ORDER),
    (Venue::Spot, "GET", SPOT_TRADES),
    (Venue::Spot, "GET", MARGIN_TRADES),
    (Venue::Usdm, "GET", "/fapi/v1/exchangeInfo"),
    (Venue::Usdm, "GET", "/fapi/v1/premiumIndex"),
    (Venue::Usdm, "GET", USDM_ORDER),
    (Venue::Usdm, "POST", USDM_ORDER),
    (Venue::Usdm, "PUT", USDM_ORDER),
    (Venue::Usdm, "DELETE", USDM_ORDER),
    (Venue::Usdm, "GET", USDM_ALGO),
    (Venue::Usdm, "POST", USDM_ALGO),
    (Venue::Usdm, "DELETE", USDM_ALGO),
    (Venue::Usdm, "POST", USDM_LEVERAGE),
    (Venue::Usdm, "GET", USDM_TRADES),
];

/// `recvWindow`: Binance's default. A request held longer after signing is refused with `-1021`.
pub const RECV_WINDOW_MS: u64 = 5_000;

/// Settle window (FORMATS §23.4, §57.6). Source: rest-api.md, "APIs have a timeout of 10 seconds when
/// processing a request" (then `-1007`, execution status unknown), and a request is accepted up to
/// `recvWindow` after its timestamp, which is at most trusted now + 2 s (FORMATS §47): 2 s + 5 s + 10 s,
/// plus a 5 s margin for the query path.
pub const SETTLE_WINDOW: Duration = Duration::from_secs(22);

/// Error codes that mean the order was definitely not placed (errors.md). `-2010`
/// NEW_ORDER_REJECTED counts only when its message is not "Duplicate order sent." (an earlier attempt
/// with this client order id may be live). Absent, so unknown: -1000 unknown, -1001 disconnected,
/// -1003 / -1015 rate limits, -1006 unexpected response, -1007 timeout (execution status unknown),
/// -1008 server busy, and every code not listed. HTTP 5xx, 403 (WAF), 418 and 429 are unknown too.
pub const DEFINITE_REFUSALS: &[i64] = &[
    -1002, -1013, -1021, -1022, -1100, -1101, -1102, -1103, -1104, -1105, -1106, -1111, -1114,
    -1115, -1116, -1117, -1121, -1130, -2010, -2014, -2015,
];

/// As [`DEFINITE_REFUSALS`], for a spot cancel or amend: the matching engine refused it (errors.md,
/// `CANCEL_REJECTED` and `ORDER_AMEND_REJECTED`), or the
/// client order id is another order's (`-2039`).
pub const CHANGE_REFUSALS: &[i64] = &[-2011, -2038, -2039];

/// Codes that mean a futures order was definitely not placed: a request that is not valid, or an order refused for the
/// reason the code names (<https://developers.binance.com/docs/derivatives/usds-margined-futures/error-code>). Absent,
/// so unknown: `-1006` and `-1007` (execution status unknown), rate limits, `-4116` (a duplicate client order id: an
/// earlier attempt may be live) and every code not listed.
pub const USDM_REFUSALS: &[i64] = &[
    -1002, -1021, -1022, -1100, -1101, -1102, -1103, -1104, -1105, -1106, -1111, -1114, -1115,
    -1116, -1117, -1121, -1130, -2010, -2014, -2015, -2018, -2019, -2021, -2022, -2025, -2026,
    -2027, -4001, -4002, -4003, -4004, -4005, -4006, -4007, -4013, -4014, -4015, -4016, -4023,
    -4024, -4061, -4120, -4164, -5021, -5022,
];

/// As [`USDM_REFUSALS`], for a cancel or amend. `-5027` ("no need to modify the order") is absent: the order may already
/// be what was asked for.
pub const USDM_CHANGE_REFUSALS: &[i64] = &[-2011, -2013, -5024, -5025, -5026, -5029];

/// "No such order" for a query by client order id.
pub const NO_SUCH_ORDER: i64 = -2013;

/// "Order was canceled or expired with no executed qty over 90 days ago and has been archived." (errors.md)
const ORDER_ARCHIVED: &str = "-2026";

/// How long a futures "no such order" means that the order was never taken. Binance lists every order for 3 days; a day
/// less leaves room for clocks that differ.
const USDM_LISTED_MS: i64 = 2 * 24 * 3_600 * 1_000;

/// "Margin account does not exist." (<https://developers.binance.com/docs/margin_trading/error-code>): no order can be
/// there either.
const NO_MARGIN_ACCOUNT: &str = "-3003";
/// "Not a valid margin pair." (same page): nothing was traded in it on margin.
const NO_MARGIN_PAIR: &str = "-3028";

/// The most trades one answer holds: "max 1000" on all three lists
/// (<https://developers.binance.com/docs/binance-spot-api-docs/rest-api/account-endpoints>,
/// <https://developers.binance.com/docs/margin_trading/trade/Query-Margin-Account-Trade-List>,
/// <https://developers.binance.com/docs/derivatives/usds-margined-futures/trade/rest-api/Account-Trade-List>).
pub const TRADE_PAGE: usize = 1_000;
const HOUR_MS: i64 = 3_600 * 1_000;
/// The longest time one request asks for. Spot and margin: under 24 hours between `startTime` and `endTime`; futures: at
/// most 7 days (same pages).
const SPOT_TRADE_SPAN_MS: i64 = 23 * HOUR_MS;
const USDM_TRADE_SPAN_MS: i64 = 6 * 24 * HOUR_MS;
/// How far back fills are read at all: well inside the 3 months that futures keep them.
const FILL_HISTORY_MS: i64 = 30 * 24 * HOUR_MS;
/// The most requests one read of the fills makes, look-ups of orders included; past it the read fails. The orders it
/// looked up are kept, so the next read gets further.
pub const MAX_FILL_REQUESTS: usize = 200;
/// The most client order ids kept; past it the memory starts over.
const MAX_KEPT_NAMES: usize = 20_000;

// Refusals name the field that Binance has no way to take.
const LIMIT_NEEDS_TIF: &str = "time_in_force: Binance takes no limit order without one";
const MARKET_WITH_TIF: &str = "time_in_force: Binance takes none on a market order";
const SPOT_POST_ONLY_STOP: &str = "time_in_force: Binance spot has no post-only trigger order";
const TRIGGER_NEEDS_DIRECTION: &str =
    "trigger.direction: Binance needs the side from which the price is reached";
const NO_TAKE_PROFIT: &str =
    "take_profit: Binance takes none with an order; send it as a trigger order of its own";
const NO_STOP_LOSS: &str =
    "stop_loss: Binance takes none with an order; send it as a trigger order of its own";
const NO_ISOLATED_SPOT: &str = "margin_mode: isolated margin on Binance spot is not supported";
const MARGIN_NOT_BOUND: &str =
    "margin_mode: Binance futures take none with an order, it is a setting of the account";
const AMEND_TRIGGER: &str = "kind: Binance futures cannot amend a waiting trigger order";
const SPOT_AMEND_PRICE: &str = "price: Binance spot cannot change an order's price";
const SPOT_AMEND_QTY: &str = "qty: Binance spot can only make an order smaller";
const WHOLE_LEVERAGE: &str = "leverage: Binance takes whole numbers only";

/// "Duplicate order sent." (errors.md): matched loosely, so a reworded message still fails toward
/// `Unknown`, never toward a refusal of an order that may be live.
fn is_duplicate(msg: &str) -> bool {
    msg.to_ascii_lowercase().contains("duplicate")
}

/// `apiRestrictions` flags a trade-only key may have set (FORMATS §52.7). Any other `enable*` /
/// `permits*` flag that is true (withdrawals, transfers, margin, futures, options, …) makes the key
/// not trade-only, including flags Binance adds later.
pub const ALLOWED_FLAGS: &[&str] = &[
    "enableReading",
    "enableSpotAndMarginTrading",
    "enableFixApiTrade",
    "enableFixReadOnly",
];

/// Percent-encodes a base64 signature for the query string.
fn pct(s: &str) -> String {
    s.replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
}

pub struct Binance<K, H> {
    kms: K,
    http: H,
    base_url: String,
    venue: Option<Venue>,
    /// Request time comes from here (FORMATS §47: bounded by the trusted now).
    clock: std::sync::Arc<dyn box_ex_core::Clock>,
    /// What the exchange's signed integration makes stricter here.
    tighten: Tighten,
    rules: RulesCache<InstrumentRules>,
    names: Mutex<Names>,
}

/// The client order id of an order, by API key, order endpoint, symbol and `orderId`: as Binance told it, when it took
/// the order or when it was asked. Saves a look-up per order on every read of the fills.
type Names = HashMap<(String, &'static str, String, String), String>;

impl<K: KmsSigner, H: ExchangeHttp> Binance<K, H> {
    /// `base_url` e.g. `https://api.binance.com`; its name decides what is traded ([`venue_of`]).
    pub fn new(kms: K, http: H, base_url: &str) -> Self {
        Binance {
            kms,
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            venue: venue_of(base_url),
            clock: std::sync::Arc::new(box_ex_core::NoClock),
            tighten: Tighten::default(),
            rules: RulesCache::default(),
            names: Mutex::default(),
        }
    }

    /// The box's clock (box-main: its `TrustedClock`, FORMATS §47). Without one, nothing is sent.
    pub fn with_trusted_clock(mut self, clock: std::sync::Arc<dyn box_ex_core::Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// What the exchange's signed integration makes stricter than the code.
    pub fn with_tighten(mut self, tighten: Tighten) -> Self {
        self.tighten = tighten;
        self
    }

    fn instrument(&self, symbol: &str) -> Result<Instrument, AdapterError> {
        let i = Instrument::parse(symbol, CATEGORIES)?;
        match self.venue {
            Some(v) if v.category() == i.category => Ok(i),
            Some(Venue::Spot) => Err(malformed(
                "this key's server is not Binance's futures server, so it trades spot only",
            )),
            Some(Venue::Usdm) => Err(malformed(
                "this key's server is Binance's USD-M futures server, so it trades only usdm",
            )),
            None => Err(malformed("nothing is traded at this Binance server")),
        }
    }

    /// The URL of an endpoint on the list for this server; anything else is refused.
    fn url(&self, method: &str, path: &str, query: &str) -> Result<String, AdapterError> {
        if !ENDPOINTS
            .iter()
            .any(|(v, m, p)| Some(*v) == self.venue && *m == method && *p == path)
        {
            return Err(malformed("this request is not one the box makes"));
        }
        let sep = if query.is_empty() { "" } else { "?" };
        Ok(format!("{}{path}{sep}{query}", self.base_url))
    }

    /// The listed endpoint a built request goes to.
    fn endpoint(&self, req: &HttpRequest) -> Option<(&'static str, &'static str)> {
        let rest = req.url.strip_prefix(&self.base_url)?;
        let path = rest.split('?').next()?;
        ENDPOINTS
            .iter()
            .find(|(v, m, p)| Some(*v) == self.venue && *m == req.method && *p == path)
            .map(|(_, m, p)| (*m, *p))
    }

    /// A SIGNED request: `params` + `recvWindow` + `timestamp`, signed, everything in the query string.
    async fn signed(
        &self,
        account: &Account,
        method: &str,
        path: &str,
        params: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<HttpRequest, AdapterError> {
        // Before anything is signed.
        let url = self.url(method, path, "")?;
        if self.venue == Some(Venue::Usdm) && account.key.kind() == KeyKind::Ed25519 {
            return Err(malformed("Binance futures take HMAC or RSA keys"));
        }
        let sep = if params.is_empty() { "" } else { "&" };
        let query = format!(
            "{params}{sep}recvWindow={}&timestamp={}",
            self.tighten.recv_window_ms(RECV_WINDOW_MS),
            box_ex_core::request_time_ms(&*self.clock)?
        );
        let sig = match account.key.kind() {
            KeyKind::Hmac => hex::encode(
                ports::mac_sha256(&self.kms, &account.key, query.as_bytes(), receipts).await?,
            ),
            KeyKind::Rsa | KeyKind::Ed25519 => pct(&STANDARD
                .encode(ports::sign(&self.kms, &account.key, query.as_bytes(), receipts).await?)),
            other => {
                return Err(malformed(format!(
                    "Binance takes HMAC, RSA or Ed25519 keys, not {other:?}"
                )))
            }
        };
        Ok(HttpRequest {
            method: method.to_string(),
            url: format!("{url}?{query}&signature={sig}"),
            headers: vec![("X-MBX-APIKEY".to_string(), account.api_key.clone())],
            body: vec![],
        })
    }

    fn public(&self, path: &str, query: &str) -> Result<HttpRequest, AdapterError> {
        Ok(HttpRequest {
            method: "GET".into(),
            url: self.url("GET", path, query)?,
            headers: vec![],
            body: vec![],
        })
    }

    /// A read: 200 → the JSON; a Binance error → `Exchange`; unreachable, 5xx, rate limits → unavailable.
    async fn read(&self, req: &HttpRequest) -> Result<Value, AdapterError> {
        let resp = self.http.send(req).await.map_err(|e| match e {
            HttpError::NotSent(m) | HttpError::MaybeSent(m) => AdapterError::ExchangeUnavailable(m),
        })?;
        let body: Option<Value> = serde_json::from_slice(&resp.body).ok();
        if resp.status == 200 {
            return body.ok_or_else(|| protocol("answer is not JSON"));
        }
        match (resp.status, body.as_ref().and_then(error_of)) {
            (400..=499, Some((code, msg))) if !matches!(resp.status, 403 | 418 | 429) => {
                Err(AdapterError::Exchange {
                    code: code.to_string(),
                    message: msg,
                })
            }
            (s, _) => Err(AdapterError::ExchangeUnavailable(format!("HTTP {s}"))),
        }
    }

    /// The symbol's rules from the exchange's `exchangeInfo`, cached per boot (FORMATS §57.5).
    pub async fn rules(&self, i: &Instrument) -> Result<InstrumentRules, AdapterError> {
        self.rules
            .get_or_read(&i.qualified(), self.read_rules(i))
            .await
    }

    /// [`Self::rules`] straight from the exchange.
    async fn read_rules(&self, i: &Instrument) -> Result<InstrumentRules, AdapterError> {
        let key = i.qualified();
        let usdm = i.category == "usdm";
        // The futures endpoint takes no symbol and answers with all of them
        // (https://developers.binance.com/docs/derivatives/usds-margined-futures/market-data/rest-api/Exchange-Information).
        let req = if usdm {
            self.public("/fapi/v1/exchangeInfo", "")?
        } else {
            self.public("/api/v3/exchangeInfo", &format!("symbol={}", i.native))?
        };
        let v = self.read(&req).await?;
        let s = v["symbols"]
            .as_array()
            .ok_or_else(|| protocol("exchangeInfo without symbols"))?
            .iter()
            .find(|s| s["symbol"] == i.native.as_str())
            .ok_or_else(|| malformed(format!("Binance lists no symbol {key}")))?;
        if s["status"] != "TRADING" {
            return Err(malformed(format!("{key} is not trading ({})", s["status"])));
        }
        let filters = s["filters"]
            .as_array()
            .ok_or_else(|| protocol("exchangeInfo without filters"))?;
        let filter = |t: &str| filters.iter().find(|f| f["filterType"] == t);
        let field = |f: Option<&Value>, name: &str| -> Result<D, AdapterError> {
            let s = f
                .and_then(|f| f[name].as_str())
                .ok_or_else(|| protocol(format!("exchangeInfo without {name}")))?;
            decimal::parse_str(s).map_err(|_| protocol(format!("exchangeInfo {name} {s:?}")))
        };
        let r = InstrumentRules {
            tick: field(filter("PRICE_FILTER"), "tickSize")?,
            lot_step: field(filter("LOT_SIZE"), "stepSize")?,
            min_qty: field(filter("LOT_SIZE"), "minQty")?,
            kind: ContractKind::Linear {
                quote: s["quoteAsset"].as_str().unwrap_or("").to_string(),
            },
            leverage: if usdm {
                LeverageMode::PerInstrument
            } else {
                LeverageMode::Spot
            },
        };
        r.validate()?;
        Ok(r)
    }

    /// A signed look-up; `None`: the exchange says there is no such order.
    async fn look_up(
        &self,
        account: &Account,
        path: &str,
        params: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Option<Value>, AdapterError> {
        let req = self.signed(account, "GET", path, params, receipts).await?;
        match self.read(&req).await {
            Err(AdapterError::Exchange { code, .. })
                if code == NO_SUCH_ORDER.to_string()
                    || (path == MARGIN_ORDER && code == NO_MARGIN_ACCOUNT) =>
            {
                Ok(None)
            }
            other => other.map(Some),
        }
    }

    /// The order `c` names at `path`, checked to be that order on that symbol.
    async fn order_at(
        &self,
        account: &Account,
        path: &str,
        i: &Instrument,
        c: &Change<'_>,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Option<Value>, AdapterError> {
        let (params, id) = if path == USDM_ALGO {
            (format!("algoId={}", c.id), "algoId")
        } else {
            (change_params(i, c), "orderId")
        };
        let Some(o) = self.look_up(account, path, &params, receipts).await? else {
            return Ok(None);
        };
        if id_of(&o[id]).as_deref() != Some(c.id) || o["symbol"] != i.native.as_str() {
            return Err(protocol("answer for another order"));
        }
        Ok(Some(o))
    }

    /// A futures trigger order by its client id. Binance names its states without defining them
    /// (<https://developers.binance.com/docs/derivatives/usds-margined-futures/user-data-streams/Event-Algo-Order-Update>);
    /// none of them says that the order was never taken.
    async fn algo_status(
        &self,
        account: &Account,
        i: &Instrument,
        client_order_id: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<OrderStatus, AdapterError> {
        let params = format!("clientAlgoId={client_order_id}");
        let Some(o) = self.look_up(account, USDM_ALGO, &params, receipts).await? else {
            // The id begins with the request's time in milliseconds.
            let asked = client_order_id
                .get(..12)
                .and_then(|t| i64::from_str_radix(t, 16).ok())
                .ok_or_else(|| malformed("client order id without a time"))?;
            let now = box_ex_core::request_time_ms(&*self.clock)?;
            if now.saturating_sub(asked) > USDM_LISTED_MS {
                return Err(protocol("Binance may no longer list this order"));
            }
            return Ok(OrderStatus::NotFound);
        };
        if o["clientAlgoId"] != client_order_id || o["symbol"] != i.native.as_str() {
            return Err(protocol("answer for another order"));
        }
        let state = match o["algoStatus"].as_str() {
            Some("NEW" | "TRIGGERING" | "TRIGGERED") => OrderState::Open,
            Some("FINISHED" | "CANCELED" | "EXPIRED" | "REJECTED") => OrderState::Closed,
            other => return Err(protocol(format!("unknown status {other:?}"))),
        };
        Ok(OrderStatus::Found {
            exchange_order_id: id_of(&o["algoId"])
                .ok_or_else(|| protocol("order without algoId"))?,
            state,
        })
    }

    fn keep_name(&self, key: (String, &'static str, String, String), client_order_id: String) {
        let mut names = self.names.lock().unwrap_or_else(|p| p.into_inner());
        if names.len() >= MAX_KEPT_NAMES {
            names.clear();
        }
        names.insert(key, client_order_id);
    }

    /// Every trade in one symbol from `since` to `now`: `orderId` and time. `None`: the account has no margin there.
    ///
    /// Binance does not say which trades a full answer leaves out, and its `fromId` can't go with a time. So a full
    /// answer is dropped and each half of its time asked for again. The halves share their border, and a trade counts
    /// once by its id, so it does not matter whether the ends belong to the time asked for.
    #[allow(clippy::too_many_arguments)]
    async fn trades(
        &self,
        account: &Account,
        path: &str,
        i: &Instrument,
        since: UnixMillis,
        now: UnixMillis,
        left: &mut usize,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Option<Vec<(String, UnixMillis)>>, AdapterError> {
        let span = if path == USDM_TRADES {
            USDM_TRADE_SPAN_MS
        } else {
            SPOT_TRADE_SPAN_MS
        };
        let mut windows = vec![];
        let mut from = since;
        loop {
            let to = now.min(from + span);
            windows.push((from, to));
            if to >= now {
                break;
            }
            from = to;
        }
        let mut trades = BTreeMap::new();
        while let Some((from, to)) = windows.pop() {
            one_more(left)?;
            let params = format!(
                "symbol={}&startTime={from}&endTime={to}&limit={TRADE_PAGE}",
                i.native
            );
            let req = self.signed(account, "GET", path, &params, receipts).await?;
            let v = match self.read(&req).await {
                Err(AdapterError::Exchange { code, .. })
                    if path == MARGIN_TRADES
                        && (code == NO_MARGIN_ACCOUNT || code == NO_MARGIN_PAIR) =>
                {
                    return Ok(None)
                }
                other => other?,
            };
            let rows = v
                .as_array()
                .ok_or_else(|| protocol("the trades are not a list"))?;
            if rows.len() >= TRADE_PAGE {
                if to - from <= 1 {
                    return Err(protocol("more trades in a millisecond than Binance lists"));
                }
                let mid = from + (to - from) / 2;
                windows.extend([(mid, to), (from, mid)]);
                continue;
            }
            for t in rows {
                if t["symbol"] != i.native.as_str() {
                    return Err(protocol("a trade in another symbol"));
                }
                let (Some(id), Some(order), Some(at)) =
                    (t["id"].as_u64(), t["orderId"].as_u64(), t["time"].as_i64())
                else {
                    return Err(protocol("a trade without id, orderId or time"));
                };
                if at >= since {
                    trades.insert(id, (order.to_string(), at));
                }
            }
        }
        Ok(Some(trades.into_values().collect()))
    }

    /// The client order id of an order with trades, from memory or from the order itself.
    async fn name_of(
        &self,
        account: &Account,
        path: &'static str,
        i: &Instrument,
        id: &str,
        left: &mut usize,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<String, AdapterError> {
        let key = (
            account.api_key.clone(),
            path,
            i.native.clone(),
            id.to_string(),
        );
        let known = {
            let names = self.names.lock().unwrap_or_else(|p| p.into_inner());
            names.get(&key).cloned()
        };
        if let Some(name) = known {
            return Ok(name);
        }
        one_more(left)?;
        let c = Change {
            id,
            cancel: false,
            algo: false,
        };
        let o = self
            .order_at(account, path, i, &c, receipts)
            .await?
            .ok_or_else(|| protocol("a trade of an order Binance does not have"))?;
        let name = o["clientOrderId"]
            .as_str()
            .ok_or_else(|| protocol("order without clientOrderId"))?
            .to_string();
        self.keep_name(key, name.clone());
        Ok(name)
    }

    /// The request that cancels or amends the order `c` names.
    async fn change_request(
        &self,
        account: &Account,
        plan: &OrderPlan,
        c: &Change<'_>,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<HttpRequest, AdapterError> {
        let i = &plan.instrument;
        let path = c.path(i);
        let no_such = || malformed("exchange_order_id: Binance has no such order");
        if c.cancel {
            let (path, params) = if c.algo {
                // This cancel names no symbol, so the order is checked to be on the one PB named.
                self.order_at(account, path, i, c, receipts)
                    .await?
                    .ok_or_else(no_such)?;
                (path, format!("algoId={}", c.id))
            } else if path == SPOT_ORDER && self.is_on_margin(account, i, c, receipts).await {
                (MARGIN_ORDER, change_params(i, c))
            } else {
                (path, change_params(i, c))
            };
            return self
                .signed(account, "DELETE", path, &params, receipts)
                .await;
        }
        // An amend needs what only the exchange knows: the order's side, or its present size, price and client id.
        let o = self
            .order_at(account, path, i, c, receipts)
            .await?
            .ok_or_else(no_such)?;
        let target = change_params(i, c);
        let (path, params) = if path == USDM_ORDER {
            (USDM_ORDER, usdm_amend(plan, &target, &o)?)
        } else {
            (SPOT_AMEND, spot_amend(plan, &target, &o)?)
        };
        self.signed(account, "PUT", path, &params, receipts).await
    }

    /// Whether an order to cancel is surely a margin one: not on spot, and found on cross margin. In any doubt the
    /// cancel goes to spot and the exchange answers it: a failed look-up never holds a cancel back.
    async fn is_on_margin(
        &self,
        account: &Account,
        i: &Instrument,
        c: &Change<'_>,
        receipts: &mut Vec<KmsReceipt>,
    ) -> bool {
        matches!(
            self.order_at(account, SPOT_ORDER, i, c, receipts).await,
            Ok(None)
        ) && matches!(
            self.order_at(account, MARGIN_ORDER, i, c, receipts).await,
            Ok(Some(_))
        )
    }
}

/// Counts a request of a read of the fills.
fn one_more(left: &mut usize) -> Result<(), AdapterError> {
    *left = left
        .checked_sub(1)
        .ok_or_else(|| protocol("too many requests for one read of the fills"))?;
    Ok(())
}

/// The order a cancel or an amend is for, or any order looked up by its id.
struct Change<'a> {
    id: &'a str,
    cancel: bool,
    /// A futures trigger order, which has an `algoId` and its own endpoint. On spot a trigger order is an order like any
    /// other, under an `orderId`.
    algo: bool,
}

impl Change<'_> {
    fn path(&self, i: &Instrument) -> &'static str {
        match (i.category == "usdm", self.algo) {
            (false, _) => SPOT_ORDER,
            (true, false) => USDM_ORDER,
            (true, true) => USDM_ALGO,
        }
    }
}

/// The change in `plan`, `None` for a new order.
fn change_of(plan: &OrderPlan) -> Result<Option<Change<'_>>, AdapterError> {
    let Some(c) = &plan.change else {
        return Ok(None);
    };
    let id = c.exchange_order_id.as_str();
    // Binance's order ids are LONG numbers.
    if !(1..=19).contains(&id.len())
        || id.starts_with('0')
        || !id.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(malformed(
            "exchange_order_id: a Binance order id is a number",
        ));
    }
    if plan.terms != OrderTerms::default() || plan.set_leverage.is_some() || plan.reduce_only {
        return Err(malformed(
            "a cancel or an amend changes nothing but the order's size and price",
        ));
    }
    let cancel = c.action == ChangeAction::Cancel;
    let algo = c.kind == OrderIdKind::Trigger && plan.instrument.category == "usdm";
    if !cancel && algo {
        return Err(malformed(AMEND_TRIGGER));
    }
    Ok(Some(Change { id, cancel, algo }))
}

fn change_params(i: &Instrument, c: &Change<'_>) -> String {
    format!("symbol={}&orderId={}", i.native, c.id)
}

fn amend_price(plan: &OrderPlan) -> Result<D, AdapterError> {
    plan.limit_price
        .ok_or_else(|| malformed("price: an amended order needs it"))
}

/// Spot: "reduce the quantity" of the order, which keeps its id, price and priority
/// (<https://github.com/binance/binance-spot-api-docs/blob/master/faqs/order_amend_keep_priority.md>). `newQty` is "less
/// than the order's quantity", so it is the order's whole new size. Binance gives the order a new client order id unless
/// the present one is sent along, and the order is looked up by it.
fn spot_amend(plan: &OrderPlan, target: &str, o: &Value) -> Result<String, AdapterError> {
    if amend_price(plan)? != number(o, "price")? {
        return Err(malformed(SPOT_AMEND_PRICE));
    }
    if plan.qty >= number(o, "origQty")? {
        return Err(malformed(SPOT_AMEND_QTY));
    }
    // Any order of the account can be amended, so the id need not be one of the box's: Binance's own characters, none
    // of which can end a parameter.
    let cid = o["clientOrderId"].as_str().unwrap_or("");
    let ok = (1..=36).contains(&cid.len())
        && cid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b));
    if !ok {
        return Err(protocol("order without a plain client order id"));
    }
    Ok(format!(
        "{target}&newClientOrderId={cid}&newQty={}",
        plain(plan.qty)
    ))
}

/// Futures: `PUT /fapi/v1/order` takes the side, the whole new size and the price
/// (<https://developers.binance.com/docs/derivatives/usds-margined-futures/trade/rest-api/Modify-Order>). The side is the
/// order's own: an amend carries none.
fn usdm_amend(plan: &OrderPlan, target: &str, o: &Value) -> Result<String, AdapterError> {
    let side = match o["side"].as_str() {
        Some("BUY") => "BUY",
        Some("SELL") => "SELL",
        _ => return Err(protocol("order without a side")),
    };
    Ok(format!(
        "{target}&side={side}&quantity={}&price={}",
        plain(plan.qty),
        plain(amend_price(plan)?)
    ))
}

/// A new order's endpoint and parameters, every part of the plan in them, or the refusal. `plan` runs it too, so what
/// Binance cannot express is refused before the order is approved.
fn new_order(plan: &OrderPlan) -> Result<(&'static str, String), AdapterError> {
    let usdm = plan.instrument.category == "usdm";
    let t = &plan.terms;
    if t.take_profit.is_some() {
        return Err(malformed(NO_TAKE_PROFIT));
    }
    if t.stop_loss.is_some() {
        return Err(malformed(NO_STOP_LOSS));
    }
    let margin = match (usdm, t.margin_mode) {
        (_, None) | (false, Some(MarginMode::Cash)) => false,
        (false, Some(MarginMode::Cross)) => true,
        (false, Some(MarginMode::Isolated)) => return Err(malformed(NO_ISOLATED_SPOT)),
        (true, Some(_)) => return Err(malformed(MARGIN_NOT_BOUND)),
    };
    if !usdm && plan.set_leverage.is_some() {
        return Err(malformed("leverage: Binance spot orders carry none"));
    }
    if !usdm && plan.reduce_only {
        return Err(malformed("reduce_only: Binance spot orders carry none"));
    }
    let post_only = t.time_in_force == Some(TimeInForce::PostOnly);
    let tif = match (plan.limit_price, t.time_in_force) {
        // A futures trigger order has a default of its own (GTC), so there the field may stay out.
        (Some(_), None) if usdm && t.trigger.is_some() => None,
        (Some(_), None) => return Err(malformed(LIMIT_NEEDS_TIF)),
        (None, Some(_)) => return Err(malformed(MARKET_WITH_TIF)),
        (None, None) => None,
        (Some(_), Some(TimeInForce::Gtc)) => Some("GTC"),
        (Some(_), Some(TimeInForce::Ioc)) => Some("IOC"),
        (Some(_), Some(TimeInForce::Fok)) => Some("FOK"),
        (Some(_), Some(TimeInForce::PostOnly)) if usdm => Some("GTX"),
        // LIMIT_MAKER takes no time in force.
        (Some(_), Some(TimeInForce::PostOnly)) => None,
    };
    // Spot "Price above market price: STOP_LOSS BUY, TAKE_PROFIT SELL", below it the two others (rest-api.md); futures
    // are the same: a STOP buy and a TAKE_PROFIT sell go off when the price is at or above the trigger
    // (https://developers.binance.com/docs/derivatives/usds-margined-futures/trade/rest-api/New-Algo-Order).
    let trigger = match t.trigger {
        None => None,
        Some((_, None)) => return Err(malformed(TRIGGER_NEEDS_DIRECTION)),
        Some((p, Some(d))) => Some((p, (d == TriggerDirection::Up) == plan.buy)),
    };
    let limit = plan.limit_price.is_some();
    let kind = match (usdm, trigger.map(|(_, stop)| stop), limit) {
        (false, None, true) if post_only => "LIMIT_MAKER",
        (false, Some(_), true) if post_only => return Err(malformed(SPOT_POST_ONLY_STOP)),
        (_, None, true) => "LIMIT",
        (_, None, false) => "MARKET",
        (false, Some(true), false) => "STOP_LOSS",
        (false, Some(true), true) => "STOP_LOSS_LIMIT",
        (false, Some(false), false) => "TAKE_PROFIT",
        (false, Some(false), true) => "TAKE_PROFIT_LIMIT",
        (true, Some(true), false) => "STOP_MARKET",
        (true, Some(true), true) => "STOP",
        (true, Some(false), false) => "TAKE_PROFIT_MARKET",
        (true, Some(false), true) => "TAKE_PROFIT",
    };
    let algo = usdm && trigger.is_some();
    let mut q = String::new();
    if algo {
        q.push_str("algoType=CONDITIONAL&");
    }
    q.push_str(&format!(
        "symbol={}&side={}",
        plan.instrument.native,
        if plan.buy { "BUY" } else { "SELL" }
    ));
    if usdm {
        q.push_str("&positionSide=BOTH");
    }
    q.push_str(&format!("&type={kind}"));
    if let Some(tif) = tif {
        q.push_str(&format!("&timeInForce={tif}"));
    }
    q.push_str(&format!("&quantity={}", plain(plan.qty)));
    if let Some(p) = plan.limit_price {
        q.push_str(&format!("&price={}", plain(p)));
    }
    if let Some((p, _)) = trigger {
        let name = if algo { "triggerPrice" } else { "stopPrice" };
        q.push_str(&format!("&{name}={}", plain(p)));
    }
    if usdm {
        q.push_str(&format!("&reduceOnly={}", plan.reduce_only));
    }
    let id = if algo {
        "clientAlgoId"
    } else {
        "newClientOrderId"
    };
    q.push_str(&format!(
        "&{id}={}&newOrderRespType=ACK",
        plan.client_order_id
    ));
    if margin {
        q.push_str("&isIsolated=FALSE&sideEffectType=NO_SIDE_EFFECT");
    }
    let path = match (usdm, algo) {
        (false, _) if margin => MARGIN_ORDER,
        (false, _) => SPOT_ORDER,
        (true, false) => USDM_ORDER,
        (true, true) => USDM_ALGO,
    };
    Ok((path, q))
}

/// The leverage request before a futures order: "leverage" is a whole number
/// (<https://developers.binance.com/docs/derivatives/usds-margined-futures/trade/rest-api/Change-Initial-Leverage>).
fn leverage_params(plan: &OrderPlan) -> Result<Option<String>, AdapterError> {
    let Some(l) = plan.set_leverage else {
        return Ok(None);
    };
    if l < D::ONE || !l.fract().is_zero() {
        return Err(malformed(WHOLE_LEVERAGE));
    }
    Ok(Some(format!(
        "symbol={}&leverage={}",
        plan.instrument.native,
        plain(l)
    )))
}

/// Both go into signed query strings unescaped.
fn check_client_order_id(id: &str) -> Result<(), AdapterError> {
    let ok = id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    ok.then_some(())
        .ok_or_else(|| malformed("client order id is not 32 lowercase hex digits"))
}

/// A decimal string in an order answer.
fn number(o: &Value, field: &str) -> Result<D, AdapterError> {
    o[field]
        .as_str()
        .and_then(|s| decimal::parse_str(s).ok())
        .ok_or_else(|| protocol(format!("order without {field}")))
}

/// An order id in an answer: a number, or (as the box has always taken it) a string.
fn id_of(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

/// A parameter of a request this adapter built.
fn param<'a>(req: &'a HttpRequest, name: &str) -> Option<&'a str> {
    let (_, query) = req.url.split_once('?')?;
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// The end of a leverage request: `None` only when the exchange confirms exactly the symbol and leverage sent.
/// Otherwise the order is not sent.
fn leverage_failure(req: &HttpRequest, resp: Result<HttpResponse, HttpError>) -> Option<Sent> {
    let rejected = |code: String| Some(Sent::Rejected { code });
    let unconfirmed = || rejected("set_leverage_unconfirmed".into());
    let resp = match resp {
        Ok(r) => r,
        Err(HttpError::NotSent(reason)) => return Some(Sent::NotSent { reason }),
        Err(HttpError::MaybeSent(_)) => return unconfirmed(),
    };
    let Ok(v) = serde_json::from_slice::<Value>(&resp.body) else {
        return unconfirmed();
    };
    if resp.status != 200 {
        return match error_of(&v) {
            Some((code, _)) => rejected(format!("set_leverage:{code}")),
            None => unconfirmed(),
        };
    }
    let confirmed = v["symbol"]
        .as_str()
        .is_some_and(|s| param(req, "symbol") == Some(s))
        && v["leverage"]
            .as_u64()
            .is_some_and(|l| param(req, "leverage") == Some(l.to_string().as_str()));
    if confirmed {
        None
    } else {
        unconfirmed()
    }
}

/// `{"code": -2010, "msg": "..."}` → (code, message).
fn error_of(v: &Value) -> Option<(i64, String)> {
    Some((
        v["code"].as_i64()?,
        v["msg"]
            .as_str()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect(),
    ))
}

/// How a new spot order's answer maps (FORMATS §23.4, §57.3).
pub fn sent_of(resp: Result<HttpResponse, HttpError>) -> Sent {
    outcome(resp, |v| id_of(&v["orderId"]), &[DEFINITE_REFUSALS])
}

/// The send mapping: `id` reads the order's id from a 200, and only a code in `refusals` is a refusal.
fn outcome(
    resp: Result<HttpResponse, HttpError>,
    id: impl Fn(&Value) -> Option<String>,
    refusals: &[&[i64]],
) -> Sent {
    let resp = match resp {
        Ok(r) => r,
        Err(HttpError::NotSent(reason)) => return Sent::NotSent { reason },
        Err(HttpError::MaybeSent(_)) => return Sent::Unknown,
    };
    let Ok(v) = serde_json::from_slice::<Value>(&resp.body) else {
        return Sent::Unknown;
    };
    if resp.status == 200 {
        return match id(&v) {
            Some(exchange_order_id) => Sent::Accepted { exchange_order_id },
            None => Sent::Unknown,
        };
    }
    // 408: the backend timed out.
    if !(400..=499).contains(&resp.status) || matches!(resp.status, 403 | 408 | 418 | 429) {
        return Sent::Unknown;
    }
    match error_of(&v) {
        Some((code, msg)) if refusals.iter().any(|l| l.contains(&code)) && !is_duplicate(&msg) => {
            Sent::Rejected {
                code: code.to_string(),
            }
        }
        _ => Sent::Unknown,
    }
}

fn state_of(status: &str) -> Option<OrderState> {
    Some(match status {
        "NEW" | "PARTIALLY_FILLED" | "PENDING_NEW" | "PENDING_CANCEL" => OrderState::Open,
        "FILLED" => OrderState::Filled,
        "CANCELED" | "EXPIRED" | "EXPIRED_IN_MATCH" => OrderState::Closed,
        "REJECTED" => OrderState::Rejected {
            code: "REJECTED".into(),
        },
        _ => return None,
    })
}

/// What `/sapi/v1/account/apiRestrictions` says about a key (FORMATS §52.7): Binance reports
/// `ipRestrict` but not the list (an IP-restricted key is allowed, "list not reported").
pub fn key_verification(
    v: &Value,
    checked_at: UnixMillis,
) -> Result<KeyVerification, AdapterError> {
    let o = v
        .as_object()
        .ok_or_else(|| protocol("apiRestrictions is not an object"))?;
    let flag = |k: &str| -> Result<bool, AdapterError> {
        o.get(k)
            .and_then(Value::as_bool)
            .ok_or_else(|| protocol(format!("apiRestrictions without {k}")))
    };
    let trading = flag("enableSpotAndMarginTrading")?;
    let withdrawals = flag("enableWithdrawals")?;
    let ip_restrict = flag("ipRestrict")?;
    let extra = o
        .iter()
        .filter(|(k, _)| k.starts_with("enable") || k.starts_with("permits"))
        .any(|(k, val)| !ALLOWED_FLAGS.contains(&k.as_str()) && val.as_bool() != Some(false));
    Ok(KeyVerification {
        source_ip_refused: false,
        trade_only: trading && !extra,
        withdrawals_disabled: !withdrawals,
        ip_restricted: Some(ip_restrict),
        ip_locked_to: vec![],
        checked_at,
    })
}

impl<K: KmsSigner, H: ExchangeHttp> ExchangeAdapter for Binance<K, H> {
    fn exchange(&self) -> Exchange {
        Exchange::Binance
    }

    fn categories(&self) -> &'static [&'static str] {
        CATEGORIES
    }

    fn settle_window(&self) -> Duration {
        self.tighten.settle_window(SETTLE_WINDOW)
    }

    fn client_order_id(&self, request_id: &str) -> Result<String, AdapterError> {
        client_order_id(request_id, ClientIdForm::Hex32)
    }

    async fn reference_price(&self, symbol: &str) -> Result<D, AdapterError> {
        let i = self.instrument(symbol)?;
        let (path, field) = if i.category == "usdm" {
            ("/fapi/v1/premiumIndex", "markPrice")
        } else {
            ("/api/v3/ticker/price", "price")
        };
        let v = self
            .read(&self.public(path, &format!("symbol={}", i.native))?)
            .await?;
        if v["symbol"] != i.native.as_str() {
            return Err(protocol("ticker for another symbol"));
        }
        let px = v[field]
            .as_str()
            .ok_or_else(|| protocol("ticker without price"))?;
        decimal::positive_str(px, "price").map_err(|_| protocol(format!("ticker price {px:?}")))
    }

    async fn plan(
        &self,
        order: &OrderRequest,
        reference: D,
        band_bps: Option<u32>,
    ) -> Result<OrderPlan, AdapterError> {
        if order.exchange != Exchange::Binance {
            return Err(malformed("order is not for Binance"));
        }
        let i = self.instrument(&order.symbol)?;
        let cid = self.client_order_id(&order.request_id)?;
        // An amend is planned as a new limit order of its size and price.
        let mut order = order.clone();
        let change = order.change.take();
        if change
            .as_ref()
            .is_some_and(|c| c.action != ChangeAction::Amend)
        {
            return Err(malformed("a cancel has no size or price to plan"));
        }
        let mut plan = self
            .rules
            .plan(&i.qualified(), self.read_rules(&i), |rules| {
                try_plan(&order, i.clone(), cid.clone(), rules, reference, band_bps)
            })
            .await?;
        plan.change = change;
        if change_of(&plan)?.is_some() {
            amend_price(&plan)?;
        } else {
            new_order(&plan)?;
            leverage_params(&plan)?;
        }
        Ok(plan)
    }

    async fn prepare(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Prepared, AdapterError> {
        // All of it goes into the signed query string unescaped: checked here too, not only in plan().
        self.instrument(&plan.instrument.qualified())?;
        check_client_order_id(&plan.client_order_id)?;
        let mut requests = vec![];
        if let Some(c) = change_of(plan)? {
            requests.push(self.change_request(account, plan, &c, receipts).await?);
        } else {
            let (path, params) = new_order(plan)?;
            if let Some(l) = leverage_params(plan)? {
                requests.push(
                    self.signed(account, "POST", USDM_LEVERAGE, &l, receipts)
                        .await?,
                );
            }
            requests.push(
                self.signed(account, "POST", path, &params, receipts)
                    .await?,
            );
        }
        Ok(Prepared {
            client_order_id: plan.client_order_id.clone(),
            requests,
        })
    }

    async fn send(&self, prepared: &Prepared) -> Sent {
        let refused = |code: &str| Sent::Rejected { code: code.into() };
        let (leverage, order) = match &prepared.requests[..] {
            [order] => (None, order),
            [l, order] if self.endpoint(l) == Some(("POST", USDM_LEVERAGE)) => (Some(l), order),
            _ => return refused("unexpected_request_count"),
        };
        let (method, path) = match self.endpoint(order) {
            Some((m, p)) if m != "GET" && p != USDM_LEVERAGE => (m, p),
            _ => return refused("unexpected_request"),
        };
        if let Some(l) = leverage {
            if let Some(failed) = leverage_failure(l, self.http.send(l).await) {
                return failed;
            }
        }
        let resp = self.http.send(order).await;
        let usdm = self.venue == Some(Venue::Usdm);
        let id_field = if path == USDM_ALGO {
            "algoId"
        } else {
            "orderId"
        };
        if method == "POST" {
            let refusals = if usdm {
                USDM_REFUSALS
            } else {
                DEFINITE_REFUSALS
            };
            let sent = outcome(resp, |v| id_of(&v[id_field]), &[refusals]);
            let account = order.headers.iter().find(|(h, _)| h == "X-MBX-APIKEY");
            if let (Sent::Accepted { exchange_order_id }, Some(symbol), Some((_, account)), true) =
                (&sent, param(order, "symbol"), account, path != USDM_ALGO)
            {
                let id = exchange_order_id.clone();
                self.keep_name(
                    (account.clone(), path, symbol.to_string(), id),
                    prepared.client_order_id.clone(),
                );
            }
            return self.tighten.outcome(sent);
        }
        // A change is accepted only for the order it names. A futures amend can also end in the order's cancellation:
        // not accepted then, `change_status` looks.
        let named = param(order, id_field);
        let id = |v: &Value| {
            let o = if path == SPOT_AMEND {
                &v["amendedOrder"]
            } else {
                v
            };
            if path == USDM_ORDER
                && method == "PUT"
                && !matches!(
                    o["status"].as_str(),
                    Some("NEW" | "PARTIALLY_FILLED" | "FILLED")
                )
            {
                return None;
            }
            id_of(&o[id_field]).filter(|id| Some(id.as_str()) == named)
        };
        let refusals: [&[i64]; 2] = if usdm {
            [USDM_REFUSALS, USDM_CHANGE_REFUSALS]
        } else {
            [DEFINITE_REFUSALS, CHANGE_REFUSALS]
        };
        self.tighten.outcome(outcome(resp, id, &refusals))
    }

    async fn order_status(
        &self,
        account: &Account,
        symbol: &str,
        client_order_id: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<OrderStatus, AdapterError> {
        let i = self.instrument(symbol)?;
        check_client_order_id(client_order_id)?;
        let usdm = i.category == "usdm";
        let params = format!("symbol={}&origClientOrderId={client_order_id}", i.native);
        let path = if usdm { USDM_ORDER } else { SPOT_ORDER };
        let mut o = self.look_up(account, path, &params, receipts).await?;
        if o.is_none() && usdm {
            return self
                .algo_status(account, &i, client_order_id, receipts)
                .await;
        }
        if o.is_none() {
            o = self
                .look_up(account, MARGIN_ORDER, &params, receipts)
                .await?;
        }
        let Some(o) = o else {
            return Ok(OrderStatus::NotFound);
        };
        if o["clientOrderId"] != client_order_id {
            return Err(protocol("order answer for another client order id"));
        }
        let id = match &o["orderId"] {
            Value::Number(n) => n.to_string(),
            _ => return Err(protocol("order without orderId")),
        };
        let status = o["status"].as_str().unwrap_or("");
        let state =
            state_of(status).ok_or_else(|| protocol(format!("unknown status {status:?}")))?;
        Ok(OrderStatus::Found {
            exchange_order_id: id,
            state,
        })
    }

    async fn order_size(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<D, AdapterError> {
        let i = self.instrument(&plan.instrument.qualified())?;
        let c = change_of(plan)?
            .filter(|c| !c.cancel)
            .ok_or_else(|| malformed("not an amend"))?;
        let o = self
            .order_at(account, c.path(&i), &i, &c, receipts)
            .await?
            .ok_or_else(|| malformed("exchange_order_id: Binance has no such order"))?;
        if !matches!(o["status"].as_str(), Some("NEW" | "PARTIALLY_FILLED")) {
            return Err(malformed("exchange_order_id: the order is no longer open"));
        }
        let size = number(&o, "origQty")?;
        if size <= D::ZERO {
            return Err(protocol("order without a size"));
        }
        Ok(size)
    }

    async fn change_status(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<OrderStatus, AdapterError> {
        let i = self.instrument(&plan.instrument.qualified())?;
        let c = change_of(plan)?.ok_or_else(|| malformed("not a cancel or an amend"))?;
        let found = |state| {
            Ok(OrderStatus::Found {
                exchange_order_id: c.id.to_string(),
                state,
            })
        };
        let path = c.path(&i);
        let mut o = match self.order_at(account, path, &i, &c, receipts).await {
            Err(AdapterError::Exchange { code, .. })
                if c.cancel && path == SPOT_ORDER && code == ORDER_ARCHIVED =>
            {
                return found(OrderState::Closed)
            }
            other => other?,
        };
        if o.is_none() && c.cancel && path == SPOT_ORDER {
            o = self
                .order_at(account, MARGIN_ORDER, &i, &c, receipts)
                .await?;
        }
        let Some(o) = o else {
            if path != SPOT_ORDER {
                // An older order without fills is dropped from the list the moment it is cancelled.
                return Err(protocol("Binance no longer lists this order"));
            }
            return Ok(OrderStatus::NotFound);
        };
        let field = if c.algo { "algoStatus" } else { "status" };
        let status = o[field].as_str().unwrap_or("");
        if !c.cancel {
            let price = amend_price(plan)?;
            let state =
                state_of(status).ok_or_else(|| protocol(format!("unknown status {status:?}")))?;
            if number(&o, "origQty")? != plan.qty || number(&o, "price")? != price {
                return Ok(OrderStatus::NotFound);
            }
            return found(state);
        }
        match (c.algo, status) {
            (_, "CANCELED" | "EXPIRED" | "REJECTED") | (false, "EXPIRED_IN_MATCH") => {
                found(OrderState::Closed)
            }
            (false, "FILLED") => found(OrderState::Filled),
            (_, "NEW") | (false, "PARTIALLY_FILLED" | "PENDING_NEW") => Ok(OrderStatus::NotFound),
            // It went off before the cancel: the cancel is not in force.
            (true, "TRIGGERED" | "FINISHED") => Ok(OrderStatus::NotFound),
            _ => Err(protocol(format!("unclear status {status:?}"))),
        }
    }

    /// Binance lists fills only per symbol, on both servers. Without the symbols the list could miss fills, so there is
    /// none: see `fills_of`.
    async fn fills_since(
        &self,
        _account: &Account,
        _since: UnixMillis,
        _receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Vec<Fill>, AdapterError> {
        Err(malformed(
            "Binance lists fills only symbol by symbol, so the account's list cannot be complete",
        ))
    }

    /// The trades of these symbols, spot and cross margin at a spot server, each with the client order id of its order.
    /// A fill in a symbol that is not named here is not found: Binance has no list that would show it.
    async fn fills_of(
        &self,
        account: &Account,
        symbols: &[String],
        since: UnixMillis,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Vec<Fill>, AdapterError> {
        let now = box_ex_core::request_time_ms(&*self.clock)?;
        if since < now.saturating_sub(FILL_HISTORY_MS) {
            return Err(malformed("fills are read for the last 30 days only"));
        }
        let since = since.min(now);
        let lists: &[(&str, &'static str)] = match self.venue {
            Some(Venue::Spot) => &[(SPOT_TRADES, SPOT_ORDER), (MARGIN_TRADES, MARGIN_ORDER)],
            Some(Venue::Usdm) => &[(USDM_TRADES, USDM_ORDER)],
            None => return Err(malformed("nothing is traded at this Binance server")),
        };
        let mut left = MAX_FILL_REQUESTS;
        let mut fills = vec![];
        for symbol in symbols.iter().collect::<BTreeSet<_>>() {
            let i = self.instrument(symbol)?;
            for &(list, orders) in lists {
                let trades = self
                    .trades(account, list, &i, since, now, &mut left, receipts)
                    .await?;
                for (order, at) in trades.unwrap_or_default() {
                    let client_order_id = self
                        .name_of(account, orders, &i, &order, &mut left, receipts)
                        .await?;
                    fills.push(Fill {
                        client_order_id,
                        at,
                    });
                }
            }
        }
        Ok(fills)
    }

    async fn check_key(
        &self,
        account: &Account,
        checked_at: UnixMillis,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<KeyVerification, AdapterError> {
        // What a key may do is told only by the wallet API, at the spot servers
        // (https://developers.binance.com/docs/wallet/account/api-key-permission).
        if self.venue != Some(Venue::Spot) {
            return Err(malformed(
                "this Binance server does not tell what a key may do, so the key cannot be checked",
            ));
        }
        let req = self
            .signed(
                account,
                "GET",
                "/sapi/v1/account/apiRestrictions",
                "",
                receipts,
            )
            .await?;
        let v = self.read(&req).await?;
        let report = key_verification(&v, checked_at)?;
        let set = v.as_object().into_iter().flatten();
        let set = set.filter(|(_, on)| **on != Value::Bool(false));
        Ok(self.tighten.key_check(set.map(|(k, _)| k), report))
    }
}
