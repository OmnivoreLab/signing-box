//! box-ex-bybit — Bybit v5 for the box gate (FORMATS §23, §52, §56, §57, §61). Ported from the Go
//! reference `caphub-exchange-signer/internal/exchange/bybit` (request shapes, signing, permission
//! reading) and `internal/exchange/exchange.go` (which answers are definite refusals).
//!
//! **Categories (FORMATS §57.4):** `spot:`, `linear:`, `inverse:`, `option:` + Bybit's native symbol
//! (`linear:BTCUSDT`, `spot:BTCUSDT`, `inverse:BTCUSD`, `option:BTC-27MAR26-70000-P-USDT`).
//!
//! **Signing:** `timestamp + api_key + recv_window + payload` (GET: the raw query string, POST: the raw
//! body); HMAC keys → lowercase hex HMAC-SHA256 (KMS `GenerateMac`), RSA keys → base64
//! RSASSA-PKCS1-v1_5 SHA-256 (KMS `Sign`). Headers `X-BAPI-API-KEY`, `-SIGN`, `-TIMESTAMP`,
//! `-RECV-WINDOW`, and `-SIGN-TYPE: 2` for HMAC.
//!
//! **Orders** (`POST /v5/order/create`, https://bybit-exchange.github.io/docs/v5/order/create-order):
//! Bybit's own `Market` or `Limit` order with `orderLinkId` = the 32-hex client order id and the native
//! `reduceOnly`. Time in force, trigger, take-profit and stop-loss go out as the order names them; one it
//! does not name is not sent, and Bybit's default applies. What Bybit has no way to express is refused,
//! naming the field. An order that names a leverage is preceded by
//! `POST /v5/position/set-leverage` (buy = sell = that leverage); `110043` "Set leverage has not been
//! modified" means it is already in place and counts as success. Spot and options have no such setting.
//!
//! **Changes:** `POST /v5/order/cancel` and `/v5/order/amend`, by `orderId`. Bybit's answer only says it took
//! the request; whether the change is in force is read from the order (`change_status`).
//!
//! **Fills:** `GET /v5/execution/list`, every page of every category.
//!
//! **Endpoints:** only those in [`ENDPOINTS`] can be built.
//!
//! **Reference price (FORMATS §56.6):** `/v5/market/tickers` `markPrice` for linear/inverse and
//! options, `lastPrice` for spot. **Instrument rules (§57.5):** `/v5/market/instruments-info`
//! (`priceFilter.tickSize`; derivatives and options `lotSizeFilter.qtyStep`/`minOrderQty`, spot
//! `basePrecision`/`minOrderQty`), cached per boot (for an option read with each order). Inverse contracts
//! are 1 USD each. An option order is valued by [`value_option`], with the underlying's index price.
//!
//! **Order status (§23.4, §52.6):** `GET /v5/order/realtime?category&orderLinkId&symbol`, then the order
//! history without and with the orders that ended unfilled; Bybit answers an unknown id with `retCode 0`
//! and an empty list, and only that from all three is `NotFound`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use box_ex_core::adapter::{
    check_exchange_order_id, try_plan, value_option, ContractKind, Fill, InstrumentRules,
    LeverageMode, OptionMarket, OrderPlan, OrderState, OrderStatus, OrderTerms, Prepared, Sent,
    USD_QUOTES,
};
use box_ex_core::client_id::{client_order_id, ClientIdForm};
use box_ex_core::decimal::{self, plain};
use box_ex_core::error::{malformed, protocol, AdapterError};
use box_ex_core::host::Tighten;
use box_ex_core::ports::{
    self, Account, ExchangeHttp, HttpError, HttpRequest, KeyKind, KmsReceipt, KmsSigner,
};
use box_ex_core::{ExchangeAdapter, Instrument, RulesCache};
use pb_formats::keys::KeyVerification;
use pb_formats::order::{
    ChangeAction, MarginMode, OrderChange, OrderIdKind, OrderRequest, TimeInForce, TriggerDirection,
};
use pb_formats::{Exchange, UnixMillis};
use rust_decimal::Decimal as D;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::Duration;

/// Categories this adapter trades (FORMATS §57.4, §61).
pub const CATEGORIES: &[&str] = &["spot", "linear", "inverse", "option"];

const INSTRUMENTS: &str = "/v5/market/instruments-info";
const OPTION_COINS: &str = "/v5/market/option-base-coins";
const TICKERS: &str = "/v5/market/tickers";
const QUERY_API: &str = "/v5/user/query-api";
const SET_LEVERAGE: &str = "/v5/position/set-leverage";
const ORDER_CREATE: &str = "/v5/order/create";
const ORDER_AMEND: &str = "/v5/order/amend";
const ORDER_CANCEL: &str = "/v5/order/cancel";
const ORDER_REALTIME: &str = "/v5/order/realtime";
const ORDER_HISTORY: &str = "/v5/order/history";
const EXECUTIONS: &str = "/v5/execution/list";

/// Every request this adapter can build. Nothing else is ever signed or sent.
pub const ENDPOINTS: &[(&str, &str)] = &[
    ("GET", INSTRUMENTS),
    ("GET", OPTION_COINS),
    ("GET", TICKERS),
    ("GET", QUERY_API),
    ("GET", ORDER_REALTIME),
    ("GET", ORDER_HISTORY),
    ("GET", EXECUTIONS),
    ("POST", SET_LEVERAGE),
    ("POST", ORDER_CREATE),
    ("POST", ORDER_AMEND),
    ("POST", ORDER_CANCEL),
];

/// The fills of every category in [`CATEGORIES`] but options, which are asked per base coin. Linear is asked without a
/// settle coin and for each of the two there are: Bybit does not document whether a query without one covers both
/// (https://bybit-exchange.github.io/docs/v5/order/execution).
const FILL_QUERIES: &[&str] = &[
    "category=spot",
    "category=linear",
    "category=linear&settleCoin=USDT",
    "category=linear&settleCoin=USDC",
    "category=inverse",
];

const DAY_MS: i64 = 86_400_000;

/// A fills query with only `startTime` covers the 7 days from it
/// (https://bybit-exchange.github.io/docs/v5/order/execution). The next one starts 6 days later, so the last one
/// reaches at least a day past the box's clock.
const FILL_STEP_MS: i64 = 6 * DAY_MS;

/// Bybit keeps two years of fills ("Get Trade History (2 years)", same page).
const FILL_HISTORY_MS: i64 = 730 * DAY_MS;

/// The largest page (same page).
const FILL_PAGE: usize = 100;

/// More pages than this in one query: the list is not complete.
pub const MAX_FILL_PAGES: usize = 100;

/// `execType`s that fill no order: funding fees, deliveries, settlements and stock splits
/// (https://bybit-exchange.github.io/docs/v5/enum, "execType"). Any other, also one not known here, is a fill.
const NOT_FILLS: &[&str] = &[
    "Funding",
    "Delivery",
    "Settle",
    "ForwardSplitSettle",
    "ForwardSplitOpen",
    "ReverseSplitSettle",
    "ReverseSplitOpen",
];

/// `X-BAPI-RECV-WINDOW`: Bybit's documented default and the Go reference's value. Bybit accepts a
/// request while `server_time - recv_window <= timestamp < server_time + 1000`; a request signed and
/// then held longer (e.g. a slow KmsCall write) is refused with `10002`, a definite refusal.
pub const RECV_WINDOW_MS: u64 = 5_000;

/// `retCode` 10010 "unmatched IP": Bybit refused the call because its source IP is not in the key's list
/// (FORMATS 71.138).
pub const SOURCE_IP_REFUSED: &str = "10010";

/// Settle window (FORMATS §23.4, §57.6). Source: Bybit documents order creation as asynchronous and
/// `/v5/order/realtime` as possibly delayed (docs v5/order/open-order), without a figure; the Go
/// reference has none. A request still in flight can be accepted until `RECV_WINDOW_MS` after its
/// timestamp, which is at most trusted now + 2 s (FORMATS §47, `TRUSTED_SLACK_MS`): 2 s + 5 s, plus an 8 s
/// margin for the query delay.
pub const SETTLE_WINDOW: Duration = Duration::from_secs(15);

/// `retCode`s that are a definite "not placed" answer to `/v5/order/create` or
/// `/v5/position/set-leverage`: the Go reference's `bybitDefinite` (`exchange.go`; source
/// https://bybit-exchange.github.io/docs/v5/error) without its cancel-only codes (110001, 110008,
/// 110010, 110019, 170139, 170142, 170213: "order filled / cancelled / does not exist", which on a
/// create would point at an existing order). Deliberately absent, so the outcome is unknown:
/// 10000 server timeout, 10006 / 10018 rate limits, 10014 duplicate request, 10016 server error,
/// 110072 / 170141 duplicate client order id, 110079 order processing, 170001 internal error,
/// 170007 / 170146 timeouts, 170149 generic create failure, 170210 unspecific rejection, and every
/// code not listed.
pub const DEFINITE_REFUSALS: &[i64] = &[
    10001, 10002, 10003, 10004, 10005, 10007, 10010, 10029, 33004, // request / auth
    110003, 110004, 110006, 110007, 110012, 110013, 110016, 110017, 110018, 110020, 110021, 110023,
    110032, 110040, 110042, 110044, 110045, 110066, 110074, 110086, 110090,
    110094, // derivatives
    170105, 170115, 170116, 170117, 170121, 170124, 170130, 170131, 170132, 170133, 170134, 170136,
    170137, 170140, 170148, 170151, 170157, 170193, 170194, // spot
];

/// `retCode`s of `/v5/order/cancel` that say the order was not cancelled by this request
/// (https://bybit-exchange.github.io/docs/v5/error): the request or key was refused, the order does not exist, is
/// filled or already cancelled, or cannot be cancelled. Every other code is unknown.
pub const CANCEL_REFUSALS: &[i64] = &[
    10001, 10002, 10003, 10004, 10005, 10007, 10010, 10029, 33004, // request / auth
    110001, 110008, 110010, 110019, // derivatives
    170139, 170142, 170145, 170213, // spot
];

/// As [`CANCEL_REFUSALS`], for `/v5/order/amend`: also a new size or price Bybit does not take.
pub const AMEND_REFUSALS: &[i64] = &[
    10001, 10002, 10003, 10004, 10005, 10007, 10010, 10029, 33004, // request / auth
    110001, 110003, 110004, 110006, 110007, 110008, 110010, 110012, 110019, 110022, 110064,
    110094, // derivatives
    170131, 170132, 170133, 170134, 170136, 170137, 170139, 170140, 170142, 170193, 170194,
    170213, // spot
];

/// `set-leverage` with the leverage already in place: "Set leverage has not been modified."
/// (https://bybit-exchange.github.io/docs/v5/error).
pub const LEVERAGE_NOT_MODIFIED: i64 = 110043;

/// Grants a trade-only key may hold (Go reference `Grant*` constants). Any other grant (wallet,
/// transfers, conversion, earn, copy trading, …) makes the key not trade-only.
pub const TRADE_GRANTS: &[&str] = &[
    "Spot:SpotTrade",
    "ContractTrade:Order",
    "ContractTrade:Position",
    "Options:OptionsTrade",
    "Derivatives:DerivativesTrade",
];

/// Inverse contracts are worth 1 USD each (Bybit inverse perpetuals and futures).
const INVERSE_CONTRACT_USD: D = D::ONE;

pub struct Bybit<K, H> {
    kms: K,
    http: H,
    base_url: String,
    /// Request time comes from here (FORMATS §47: bounded by the trusted now).
    clock: std::sync::Arc<dyn box_ex_core::Clock>,
    /// What the exchange's signed integration makes stricter here.
    tighten: Tighten,
    rules: RulesCache<InstrumentRules>,
}

impl<K: KmsSigner, H: ExchangeHttp> Bybit<K, H> {
    /// `base_url` e.g. `https://api.bybit.com` (no trailing slash needed).
    pub fn new(kms: K, http: H, base_url: &str) -> Self {
        Bybit {
            kms,
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            clock: std::sync::Arc::new(box_ex_core::NoClock),
            tighten: Tighten::default(),
            rules: RulesCache::default(),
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
        Instrument::parse(symbol, CATEGORIES)
    }

    /// The address of one of [`ENDPOINTS`]; anything else is refused.
    fn url(&self, method: &str, path: &str, query: &str) -> Result<String, AdapterError> {
        if !ENDPOINTS.contains(&(method, path)) {
            return Err(malformed(format!(
                "{method} {path} is not a request this adapter makes"
            )));
        }
        Ok(if query.is_empty() {
            format!("{}{path}", self.base_url)
        } else {
            format!("{}{path}?{query}", self.base_url)
        })
    }

    /// A signed request. `query` and `body` are sent exactly as signed.
    async fn signed(
        &self,
        account: &Account,
        method: &str,
        path: &str,
        query: &str,
        body: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<HttpRequest, AdapterError> {
        let url = self.url(method, path, query)?;
        let ts = box_ex_core::request_time_ms(&*self.clock)?.to_string();
        let payload = if method == "GET" { query } else { body };
        let window = self.tighten.recv_window_ms(RECV_WINDOW_MS);
        let message = format!("{ts}{}{window}{payload}", account.api_key);
        let (sign, sign_type) = match account.key.kind() {
            KeyKind::Hmac => {
                let mac = ports::mac_sha256(&self.kms, &account.key, message.as_bytes(), receipts)
                    .await?;
                (hex::encode(mac), Some("2"))
            }
            KeyKind::Rsa => {
                let sig =
                    ports::sign(&self.kms, &account.key, message.as_bytes(), receipts).await?;
                (STANDARD.encode(sig), None)
            }
            other => {
                return Err(malformed(format!(
                    "Bybit takes HMAC or RSA keys, not {other:?}"
                )))
            }
        };
        let mut headers = vec![
            ("X-BAPI-API-KEY".to_string(), account.api_key.clone()),
            ("X-BAPI-SIGN".to_string(), sign),
            ("X-BAPI-TIMESTAMP".to_string(), ts),
            ("X-BAPI-RECV-WINDOW".to_string(), window.to_string()),
        ];
        if let Some(t) = sign_type {
            headers.push(("X-BAPI-SIGN-TYPE".to_string(), t.to_string()));
        }
        if method != "GET" {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        Ok(HttpRequest {
            method: method.to_string(),
            url,
            headers,
            body: body.as_bytes().to_vec(),
        })
    }

    /// Sends a read (idempotent) request and returns `result`. Unreachable or 5xx → unavailable;
    /// a non-zero retCode → `Exchange`.
    async fn read(&self, req: &HttpRequest) -> Result<Value, AdapterError> {
        self.read_as(req, false).await
    }

    /// [`Self::read`] for the key check only: an HTTP 401 whose body carries a non-zero `retCode` is that code, so
    /// 10010 is recognised whichever status Bybit pairs it with (FORMATS 71.138); a 401 without one stays
    /// `http_401`. Orders keep [`Self::read`]'s mapping.
    async fn read_check(&self, req: &HttpRequest) -> Result<Value, AdapterError> {
        self.read_as(req, true).await
    }

    async fn read_as(&self, req: &HttpRequest, code_on_401: bool) -> Result<Value, AdapterError> {
        let resp = self.http.send(req).await.map_err(|e| match e {
            HttpError::NotSent(m) | HttpError::MaybeSent(m) => AdapterError::ExchangeUnavailable(m),
        })?;
        let coded_401 = code_on_401
            && resp.status == 401
            && serde_json::from_slice::<Value>(&resp.body)
                .ok()
                .and_then(|v| v["retCode"].as_i64())
                .is_some_and(|c| c != 0);
        if resp.status == 401 && !coded_401 {
            return Err(AdapterError::Exchange {
                code: "http_401".into(),
                message: "unauthorized".into(),
            });
        }
        if resp.status != 200 && !coded_401 {
            return Err(AdapterError::ExchangeUnavailable(format!(
                "HTTP {}",
                resp.status
            )));
        }
        let env: Value =
            serde_json::from_slice(&resp.body).map_err(|_| protocol("answer is not JSON"))?;
        let code = env["retCode"]
            .as_i64()
            .ok_or_else(|| protocol("answer without retCode"))?;
        if code != 0 {
            // Bybit echoes the signed string (with the API key) in some messages: scrub it, as the Go
            // reference does, and drop control characters.
            let mut msg = env["retMsg"].as_str().unwrap_or("").to_string();
            if let Some((_, k)) = req.headers.iter().find(|(h, _)| h == "X-BAPI-API-KEY") {
                if !k.is_empty() {
                    msg = msg.replace(k.as_str(), "<api-key>");
                }
            }
            let msg: String = msg.chars().filter(|c| !c.is_control()).take(200).collect();
            return Err(AdapterError::Exchange {
                code: code.to_string(),
                message: msg,
            });
        }
        Ok(env["result"].clone())
    }

    fn public(&self, path: &str, query: &str) -> Result<HttpRequest, AdapterError> {
        Ok(HttpRequest {
            method: "GET".into(),
            url: self.url("GET", path, query)?,
            headers: vec![],
            body: vec![],
        })
    }

    /// The ticker of one instrument (https://bybit-exchange.github.io/docs/v5/market/tickers).
    async fn ticker(&self, i: &Instrument) -> Result<Value, AdapterError> {
        let q = format!("category={}&symbol={}", i.category, i.native);
        let result = self.read(&self.public(TICKERS, &q)?).await?;
        let list = result["list"]
            .as_array()
            .ok_or_else(|| protocol("tickers without list"))?;
        list.iter()
            .find(|t| t["symbol"] == i.native.as_str())
            .cloned()
            .ok_or_else(|| malformed(format!("Bybit has no ticker for {}", i.qualified())))
    }

    /// What an option listed as `item` is valued with: its contract, its mark price and its underlying's index price,
    /// both read now, in one answer.
    async fn option_market(
        &self,
        i: &Instrument,
        item: &Value,
    ) -> Result<OptionMarket, AdapterError> {
        let (call, strike) = option_contract(item)?;
        let t = self.ticker(i).await?;
        Ok(OptionMarket {
            // Order quantities are in coins: "A BTC option priced at 1,000 USDT × 0.01 BTC has a total premium of
            // 10 USDT"
            // (https://announcements.bybit.com/en/article/tick-size-updates-for-eth-and-btc-options--art81a704df214d/).
            coins: D::ONE,
            call,
            strike,
            underlying: price_of(&t, "indexPrice")?,
            mark: price_of(&t, "markPrice")?,
            // `option_contract` takes no other.
            priced_in_coin: false,
        })
    }

    /// Every fills query. An options query without a base coin covers BTC only
    /// (https://bybit-exchange.github.io/docs/v5/order/execution), so Bybit is asked which coins have options
    /// (https://bybit-exchange.github.io/docs/v5/market/option-base-coins).
    async fn fill_queries(&self) -> Result<Vec<String>, AdapterError> {
        let mut queries: Vec<String> = FILL_QUERIES.iter().map(|q| q.to_string()).collect();
        let result = self.read(&self.public(OPTION_COINS, "")?).await?;
        let list = result["list"]
            .as_array()
            .ok_or_else(|| protocol("option-base-coins without list"))?;
        for c in list {
            let coin = c["baseCoin"]
                .as_str()
                .filter(|c| {
                    (1..=32).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_alphanumeric())
                })
                .ok_or_else(|| protocol("option-base-coins baseCoin is not a coin"))?;
            let q = format!("category=option&baseCoin={coin}");
            if !queries.contains(&q) {
                queries.push(q);
            }
        }
        if queries.len() == FILL_QUERIES.len() {
            return Err(protocol("option-base-coins names no coin"));
        }
        Ok(queries)
    }

    /// The orders the first of `lookups` that finds any names. Realtime holds open orders and only the latest 500 closed ones per category
    /// (and loses closed orders when Bybit restarts); history covers the rest (docs v5/order/open-order).
    async fn find_orders(
        &self,
        account: &Account,
        lookups: &[(&str, String)],
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Vec<Value>, AdapterError> {
        for (path, query) in lookups {
            let req = self
                .signed(account, "GET", path, query, "", receipts)
                .await?;
            let result = self.read(&req).await?;
            let list = result["list"]
                .as_array()
                .ok_or_else(|| protocol(format!("{path} without list")))?;
            if !list.is_empty() {
                return Ok(list.clone());
            }
        }
        Ok(vec![])
    }

    /// Every page of one fills query, each fill with what tells it from the others.
    async fn fill_pages(
        &self,
        account: &Account,
        query: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Vec<(FillKey, Fill)>, AdapterError> {
        let mut fills = vec![];
        let mut cursors = HashSet::new();
        let mut page = query.to_string();
        for _ in 0..MAX_FILL_PAGES {
            let req = self
                .signed(account, "GET", EXECUTIONS, &page, "", receipts)
                .await?;
            let result = self.read(&req).await?;
            let list = result["list"]
                .as_array()
                .ok_or_else(|| protocol("execution/list without list"))?;
            for e in list {
                fills.extend(fill(e)?);
            }
            let cursor = result["nextPageCursor"]
                .as_str()
                .ok_or_else(|| protocol("execution/list without nextPageCursor"))?;
            if cursor.is_empty() {
                return Ok(fills);
            }
            // Bybit hands the cursor out percent-encoded, as it goes into the query.
            let plain = cursor.len() <= 1024
                && cursor
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"%-_.~:,".contains(&b));
            if !plain {
                return Err(protocol("execution/list cursor is not plain"));
            }
            if !cursors.insert(cursor.to_string()) {
                return Err(protocol("execution/list repeats a page cursor"));
            }
            page = format!("{query}&cursor={cursor}");
        }
        Err(protocol("execution/list has too many pages"))
    }

    /// The instrument's rules from `/v5/market/instruments-info`, cached per boot (FORMATS §57.5).
    pub async fn rules(&self, i: &Instrument) -> Result<InstrumentRules, AdapterError> {
        self.rules
            .get_or_read(&i.qualified(), self.read_rules(i))
            .await
    }

    /// [`Self::rules`] straight from the exchange.
    async fn read_rules(&self, i: &Instrument) -> Result<InstrumentRules, AdapterError> {
        rules_of(i, &self.read_instrument(i).await?)
    }

    /// The instrument's entry in `/v5/market/instruments-info`, if it trades.
    async fn read_instrument(&self, i: &Instrument) -> Result<Value, AdapterError> {
        let key = i.qualified();
        let q = format!("category={}&symbol={}", i.category, i.native);
        let result = self.read(&self.public(INSTRUMENTS, &q)?).await?;
        let list = result["list"]
            .as_array()
            .ok_or_else(|| protocol("instruments-info without list"))?;
        let item = list
            .iter()
            .find(|x| x["symbol"] == i.native.as_str())
            .ok_or_else(|| malformed(format!("Bybit lists no instrument {key}")))?;
        if item["status"] != "Trading" {
            return Err(malformed(format!(
                "{key} is not trading ({})",
                item["status"]
            )));
        }
        Ok(item.clone())
    }
}

/// The trading rules of the instrument listed as `item`.
fn rules_of(i: &Instrument, item: &Value) -> Result<InstrumentRules, AdapterError> {
    let key = i.qualified();
    let field = |v: &Value, what: &str| -> Result<D, AdapterError> {
        let s = v
            .as_str()
            .ok_or_else(|| protocol(format!("instruments-info without {what}")))?;
        decimal::positive_str(s, what)
            .map_err(|_| protocol(format!("instruments-info {what} {s:?}")))
    };
    let lot = &item["lotSizeFilter"];
    let tick = field(&item["priceFilter"]["tickSize"], "tickSize")?;
    let min_qty = field(&lot["minOrderQty"], "minOrderQty")?;
    let quote = item["quoteCoin"].as_str().unwrap_or("").to_string();
    let r = match i.category.as_str() {
        "spot" => InstrumentRules {
            tick,
            lot_step: field(&lot["basePrecision"], "basePrecision")?,
            min_qty,
            kind: ContractKind::Linear { quote },
            leverage: LeverageMode::Spot,
        },
        "linear" => InstrumentRules {
            tick,
            lot_step: field(&lot["qtyStep"], "qtyStep")?,
            min_qty,
            kind: ContractKind::Linear { quote },
            leverage: LeverageMode::PerInstrument,
        },
        // For the steps: the value comes from [`value_option`]. Set-leverage takes linear and inverse only.
        "option" => InstrumentRules {
            tick,
            lot_step: field(&lot["qtyStep"], "qtyStep")?,
            min_qty,
            kind: ContractKind::Linear { quote },
            leverage: LeverageMode::Account,
        },
        _ if quote != "USD" => {
            return Err(protocol(format!(
                "inverse {key} quoted in {quote:?}, not USD contracts"
            )))
        }
        _ => InstrumentRules {
            tick,
            lot_step: field(&lot["qtyStep"], "qtyStep")?,
            min_qty,
            kind: ContractKind::Inverse {
                contract_usd: INVERSE_CONTRACT_USD,
            },
            leverage: LeverageMode::PerInstrument,
        },
    };
    r.validate()?;
    Ok(r)
}

/// Whether the option listed as `item` is a call, and its strike. Bybit gives the strike in the symbol only:
/// `BTC-27MAR26-70000-P-USDT` (https://bybit-exchange.github.io/docs/v5/market/instrument). Options priced or settled in
/// anything but USD or a USD stablecoin are refused: their price would be read in the wrong currency.
fn option_contract(item: &Value) -> Result<(bool, D), AdapterError> {
    let text = |field: &str| {
        item[field]
            .as_str()
            .ok_or_else(|| protocol(format!("option without {field}")))
    };
    for field in ["quoteCoin", "settleCoin"] {
        let coin = text(field)?;
        if !USD_QUOTES.contains(&coin) {
            return Err(malformed(format!(
                "option {field} {coin:?} is not a USD currency"
            )));
        }
    }
    let name: Vec<&str> = text("symbol")?.split('-').collect();
    let (base, strike, letter) = match name[..] {
        [base, _, strike, letter] | [base, _, strike, letter, _] => (base, strike, letter),
        _ => return Err(protocol("option symbol not understood")),
    };
    if base != text("baseCoin")? {
        return Err(protocol("option symbol on another coin"));
    }
    let call = match (letter, text("optionsType")?) {
        ("C", "Call") => true,
        ("P", "Put") => false,
        _ => return Err(protocol("option type not understood")),
    };
    let strike = decimal::positive_str(strike, "strike")
        .map_err(|_| protocol(format!("option strike {strike:?}")))?;
    Ok((call, strike))
}

/// What tells one fill from another: execId, orderId, leavesQty (Bybit's own advice for ordering them,
/// https://bybit-exchange.github.io/docs/v5/order/execution).
type FillKey = (String, String, String);

/// One entry of `/v5/execution/list`; `None` when it fills no order ([`NOT_FILLS`]).
fn fill(e: &Value) -> Result<Option<(FillKey, Fill)>, AdapterError> {
    let text = |field: &str| {
        e[field]
            .as_str()
            .ok_or_else(|| protocol(format!("fill without {field}")))
    };
    if NOT_FILLS.contains(&text("execType")?) {
        return Ok(None);
    }
    let at = text("execTime")?
        .parse::<UnixMillis>()
        .ok()
        .filter(|t| *t > 0)
        .ok_or_else(|| protocol("fill execTime is not a time"))?;
    let id = text("execId")?;
    if id.is_empty() {
        return Err(protocol("fill without execId"));
    }
    Ok(Some((
        (
            id.to_string(),
            text("orderId")?.to_string(),
            text("leavesQty")?.to_string(),
        ),
        Fill {
            client_order_id: text("orderLinkId")?.to_string(),
            at,
        },
    )))
}

/// Where an order is looked for, `query` naming it by an id. History leaves cancelled, rejected and deactivated orders
/// out unless they are asked for, and asked for, it leaves partly filled ones out
/// (https://bybit-exchange.github.io/docs/v5/order/order-list): both are asked.
fn lookups(query: String) -> [(&'static str, String); 3] {
    let ended = format!("{query}&orderStatus=Cancelled,Rejected,Deactivated");
    [
        (ORDER_REALTIME, query.clone()),
        (ORDER_HISTORY, query),
        (ORDER_HISTORY, ended),
    ]
}

/// The plan's own request, the one after any set-leverage: its path and body. What Bybit has no way to
/// express is refused, never left out.
fn last_request(plan: &OrderPlan) -> Result<(&'static str, Value), AdapterError> {
    let category = plan.instrument.category.as_str();
    if !CATEGORIES.contains(&category) {
        return Err(malformed(format!("category {category} is not supported")));
    }
    match &plan.change {
        Some(change) => change_body(plan, change),
        None => Ok((ORDER_CREATE, create_body(plan)?)),
    }
}

/// `/v5/order/create` (https://bybit-exchange.github.io/docs/v5/order/create-order).
fn create_body(plan: &OrderPlan) -> Result<Value, AdapterError> {
    let i = &plan.instrument;
    let spot = i.category == "spot";
    let option = i.category == "option";
    let terms = &plan.terms;
    let mut body = json!({
        "category": i.category,
        "symbol": i.native,
        "side": if plan.buy { "Buy" } else { "Sell" },
        "qty": plain(plan.qty),
        "orderLinkId": plan.client_order_id,
    });
    match plan.limit_price {
        Some(p) => {
            body["orderType"] = json!("Limit");
            body["price"] = json!(plain(p));
        }
        // FORMATS §71.151: no band → Bybit's own market order. On spot `marketUnit: baseCoin` keeps `qty` in the
        // base coin (a spot market buy is otherwise sized in the quote coin), for orders with a trigger too
        // (https://bybit-exchange.github.io/docs/changelog/v5, 2024-06-20).
        None => {
            body["orderType"] = json!("Market");
            if spot {
                body["marketUnit"] = json!("baseCoin");
            }
        }
    }
    if let Some(t) = terms.time_in_force {
        // "Market order will always use IOC".
        if plan.limit_price.is_none() && t != TimeInForce::Ioc {
            return Err(malformed(
                "time_in_force: a Bybit market order is always immediate-or-cancel",
            ));
        }
        body["timeInForce"] = json!(match t {
            TimeInForce::Gtc => "GTC",
            TimeInForce::Ioc => "IOC",
            TimeInForce::Fok => "FOK",
            TimeInForce::PostOnly => "PostOnly",
        });
    }
    match terms.margin_mode {
        None => {}
        // 0: spot trading, 1: margin trading, which Bybit has in cross margin only
        // (https://www.bybit.com/en/help-center/article/Margin-Calculations-Under-Different-Margin-Modes).
        Some(MarginMode::Cash) if spot => body["isLeverage"] = json!(0),
        Some(MarginMode::Cross) if spot => body["isLeverage"] = json!(1),
        Some(MarginMode::Isolated) if spot => {
            return Err(malformed("margin_mode: Bybit spot has no isolated margin"));
        }
        // A setting of the account (https://bybit-exchange.github.io/docs/v5/account/set-margin-mode).
        Some(_) => {
            return Err(malformed(
                "margin_mode: Bybit takes none with a derivatives order",
            ));
        }
    }
    if plan.reduce_only {
        if spot {
            return Err(malformed("reduce_only: not available on Bybit spot"));
        }
        body["reduceOnly"] = json!(true);
    }
    if let Some((price, direction)) = terms.trigger {
        if option {
            return Err(malformed("trigger: not available on Bybit options"));
        }
        body["triggerPrice"] = json!(plain(price));
        match (spot, direction) {
            (true, None) => body["orderFilter"] = json!("StopOrder"),
            (true, Some(_)) => {
                return Err(malformed("trigger: Bybit spot takes no direction"));
            }
            (false, Some(TriggerDirection::Up)) => body["triggerDirection"] = json!(1),
            (false, Some(TriggerDirection::Down)) => body["triggerDirection"] = json!(2),
            (false, None) => return Err(malformed("trigger: Bybit futures need its direction")),
        }
    }
    // Each exit: this order's size, at the market.
    for (field, name, kind, price) in [
        (
            "take_profit",
            "takeProfit",
            "tpOrderType",
            terms.take_profit,
        ),
        ("stop_loss", "stopLoss", "slOrderType", terms.stop_loss),
    ] {
        let Some(price) = price else { continue };
        let refuse = |why: &str| Err(malformed(format!("{field}: {why}")));
        if option {
            return refuse("Bybit options close the whole position, not this order's size");
        }
        // "When reduceOnly is true, take profit/stop loss cannot be set".
        if plan.reduce_only {
            return refuse("Bybit takes none with a reduce-only order");
        }
        // "Spot Limit order supports take profit, stop loss".
        if spot && plan.limit_price.is_none() {
            return refuse("Bybit spot takes it with limit orders only");
        }
        body[name] = json!(plain(price));
        if spot {
            body[kind] = json!("Market");
        } else {
            // Partial: sized to what this order fills, where Full, the default, would replace the whole position's
            // exits. They are market orders, the default of `tpOrderType` and `slOrderType` here.
            body["tpslMode"] = json!("Partial");
        }
    }
    Ok(body)
}

/// A cancel (https://bybit-exchange.github.io/docs/v5/order/cancel-order) or an amend
/// (https://bybit-exchange.github.io/docs/v5/order/amend-order) of the order `change` names.
fn change_body(
    plan: &OrderPlan,
    change: &OrderChange,
) -> Result<(&'static str, Value), AdapterError> {
    check_exchange_order_id(&change.exchange_order_id)?;
    // What no cancel or amend request can say.
    if plan.terms != OrderTerms::default() || plan.reduce_only || plan.set_leverage.is_some() {
        return Err(malformed("a cancel or an amend carries no other terms"));
    }
    let i = &plan.instrument;
    let mut body = json!({
        "category": i.category,
        "symbol": i.native,
        "orderId": change.exchange_order_id,
    });
    match change.action {
        ChangeAction::Cancel => {
            if plan.limit_price.is_some() || !plan.qty.is_zero() {
                return Err(malformed("a cancel carries no size or price"));
            }
            // Spot keeps waiting orders apart. Futures take the id alone.
            if i.category == "spot" {
                body["orderFilter"] = json!(match change.kind {
                    OrderIdKind::Order => "Order",
                    OrderIdKind::Trigger => "StopOrder",
                });
            }
            Ok((ORDER_CANCEL, body))
        }
        // No `orderFilter` here: the amend page has none, for spot trigger orders either.
        ChangeAction::Amend => {
            let price = plan
                .limit_price
                .filter(|p| *p > D::ZERO && plan.qty > D::ZERO)
                .ok_or_else(|| malformed("an amended order needs its size and limit price"))?;
            body["qty"] = json!(plain(plan.qty));
            body["price"] = json!(plain(price));
            Ok((ORDER_AMEND, body))
        }
    }
}

/// Whether a prepared request is the write `path`.
fn is_write(req: &HttpRequest, path: &str) -> bool {
    req.method == "POST" && req.url.ends_with(path)
}

/// How one answer to a send ended.
enum Answer {
    Ok(Value),
    Code(i64),
    Unclear,
}

fn answer(resp: Result<box_ex_core::HttpResponse, HttpError>) -> Result<Answer, HttpError> {
    let resp = resp?;
    if resp.status != 200 {
        return Ok(Answer::Unclear);
    }
    let Ok(env) = serde_json::from_slice::<Value>(&resp.body) else {
        return Ok(Answer::Unclear);
    };
    Ok(match env["retCode"].as_i64() {
        Some(0) => Answer::Ok(env["result"].clone()),
        Some(code) => Answer::Code(code),
        None => Answer::Unclear,
    })
}

/// A positive price in a ticker.
fn price_of(ticker: &Value, field: &str) -> Result<D, AdapterError> {
    let px = ticker[field]
        .as_str()
        .ok_or_else(|| protocol(format!("ticker without {field}")))?;
    decimal::positive_str(px, field).map_err(|_| protocol(format!("ticker {field} {px:?}")))
}

fn state_of(status: &str) -> Option<OrderState> {
    Some(match status {
        "New" | "PartiallyFilled" | "Untriggered" | "Triggered" | "Active" => OrderState::Open,
        "Filled" => OrderState::Filled,
        "Cancelled" | "PartiallyFilledCanceled" | "Deactivated" => OrderState::Closed,
        "Rejected" => OrderState::Rejected {
            code: "Rejected".into(),
        },
        _ => return None,
    })
}

/// The key's permissions as `Group:Name`.
fn grants_of(perms: &serde_json::Map<String, Value>) -> Result<Vec<String>, AdapterError> {
    let mut grants = vec![];
    for (group, items) in perms {
        let items = items
            .as_array()
            .ok_or_else(|| protocol(format!("permissions.{group} is not a list")))?;
        for it in items {
            let it = it
                .as_str()
                .ok_or_else(|| protocol("permission item is not a string"))?
                .trim();
            if !it.is_empty() {
                grants.push(format!("{group}:{it}"));
            }
        }
    }
    Ok(grants)
}

/// What `/v5/user/query-api` says about a key (FORMATS §52.7, §55.3; Go reference `normalise`).
pub fn key_verification(
    result: &Value,
    checked_at: UnixMillis,
) -> Result<KeyVerification, AdapterError> {
    let perms = result["permissions"]
        .as_object()
        .ok_or_else(|| protocol("query-api without permissions"))?;
    let read_only = match result["readOnly"].as_i64() {
        Some(0) => false,
        Some(1) => true,
        _ => return Err(protocol("query-api readOnly is not 0 or 1")),
    };
    let grants = grants_of(perms)?;
    let can_trade = grants.iter().any(|g| TRADE_GRANTS.contains(&g.as_str()));
    let only_trade = grants.iter().all(|g| TRADE_GRANTS.contains(&g.as_str()));
    let ips = result["ips"]
        .as_array()
        .ok_or_else(|| protocol("query-api without ips"))?;
    let mut list = vec![];
    let mut open = false;
    for e in ips {
        for ip in e
            .as_str()
            .ok_or_else(|| protocol("ips entry is not a string"))?
            .split(',')
        {
            let ip = ip.trim();
            if ip == "*" {
                open = true;
            } else if !ip.is_empty() {
                list.push(ip.to_string());
            }
        }
    }
    if open {
        list.clear();
    }
    Ok(KeyVerification {
        source_ip_refused: false,
        trade_only: !read_only && can_trade && only_trade,
        // Any grant naming withdrawals, however Bybit spells it (FORMATS §52.7).
        withdrawals_disabled: !grants
            .iter()
            .any(|g| g.to_ascii_lowercase().contains("withdraw")),
        ip_restricted: Some(!open && !list.is_empty()),
        ip_locked_to: list,
        checked_at,
    })
}

impl<K: KmsSigner, H: ExchangeHttp> ExchangeAdapter for Bybit<K, H> {
    fn exchange(&self) -> Exchange {
        Exchange::Bybit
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
        let field = if i.category == "spot" {
            "lastPrice"
        } else {
            "markPrice"
        };
        price_of(&self.ticker(&i).await?, field)
    }

    async fn plan(
        &self,
        order: &OrderRequest,
        reference: D,
        band_bps: Option<u32>,
    ) -> Result<OrderPlan, AdapterError> {
        if order.exchange != Exchange::Bybit {
            return Err(malformed("order is not for Bybit"));
        }
        let i = self.instrument(&order.symbol)?;
        let cid = self.client_order_id(&order.request_id)?;
        let make = |rules: &InstrumentRules| {
            try_plan(order, i.clone(), cid.clone(), rules, reference, band_bps)
        };
        // Refused here already, before anything is approved: what `last_request` cannot express.
        if i.category == "option" {
            let item = self.read_instrument(&i).await?;
            let mut plan = make(&rules_of(&i, &item)?).map_err(AdapterError::from)?;
            last_request(&plan)?;
            value_option(&mut plan, &self.option_market(&i, &item).await?)?;
            return Ok(plan);
        }
        let plan = self
            .rules
            .plan(&i.qualified(), self.read_rules(&i), make)
            .await?;
        last_request(&plan)?;
        Ok(plan)
    }

    async fn prepare(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Prepared, AdapterError> {
        let i = &plan.instrument;
        let (path, body) = last_request(plan)?;
        let mut requests = vec![];
        if let Some(lev) = plan.set_leverage {
            if !matches!(i.category.as_str(), "linear" | "inverse") {
                return Err(malformed(format!(
                    "leverage: {} has no leverage setting",
                    i.category
                )));
            }
            let body = json!({
                "category": i.category, "symbol": i.native,
                "buyLeverage": plain(lev), "sellLeverage": plain(lev),
            })
            .to_string();
            requests.push(
                self.signed(account, "POST", SET_LEVERAGE, "", &body, receipts)
                    .await?,
            );
        }
        let body = body.to_string();
        requests.push(
            self.signed(account, "POST", path, "", &body, receipts)
                .await?,
        );
        Ok(Prepared {
            client_order_id: plan.client_order_id.clone(),
            requests,
        })
    }

    async fn send(&self, prepared: &Prepared) -> Sent {
        let Some((order, pre)) = prepared.requests.split_last() else {
            return Sent::Rejected {
                code: "nothing_to_send".into(),
            };
        };
        let create = is_write(order, ORDER_CREATE);
        let refusals = if create {
            DEFINITE_REFUSALS
        } else if is_write(order, ORDER_CANCEL) {
            CANCEL_REFUSALS
        } else if is_write(order, ORDER_AMEND) {
            AMEND_REFUSALS
        } else {
            return Sent::Rejected {
                code: "unexpected_request".into(),
            };
        };
        if pre.iter().any(|r| !create || !is_write(r, SET_LEVERAGE)) {
            return Sent::Rejected {
                code: "unexpected_precondition".into(),
            };
        }
        // A change is answered with the id of the order it names; any other answer is not about it.
        let named = serde_json::from_slice::<Value>(&order.body)
            .ok()
            .and_then(|b| b["orderId"].as_str().map(str::to_string));
        for req in pre {
            match answer(self.http.send(req).await) {
                Err(HttpError::NotSent(reason)) => return Sent::NotSent { reason },
                Err(HttpError::MaybeSent(_)) | Ok(Answer::Unclear) => {
                    return Sent::Rejected {
                        code: "set_leverage_unconfirmed".into(),
                    }
                }
                Ok(Answer::Code(LEVERAGE_NOT_MODIFIED)) | Ok(Answer::Ok(_)) => {}
                Ok(Answer::Code(code)) => {
                    return Sent::Rejected {
                        code: format!("set_leverage:{code}"),
                    }
                }
            }
        }
        self.tighten
            .outcome(match answer(self.http.send(order).await) {
                Err(HttpError::NotSent(reason)) => Sent::NotSent { reason },
                Err(HttpError::MaybeSent(_)) | Ok(Answer::Unclear) => Sent::Unknown,
                Ok(Answer::Ok(result)) => match result["orderId"].as_str() {
                    Some(id) if !id.is_empty() && (create || named.as_deref() == Some(id)) => {
                        Sent::Accepted {
                            exchange_order_id: id.to_string(),
                        }
                    }
                    _ => Sent::Unknown,
                },
                Ok(Answer::Code(code)) if refusals.contains(&code) => Sent::Rejected {
                    code: code.to_string(),
                },
                Ok(Answer::Code(_)) => Sent::Unknown,
            })
    }

    async fn order_status(
        &self,
        account: &Account,
        symbol: &str,
        client_order_id: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<OrderStatus, AdapterError> {
        let i = self.instrument(symbol)?;
        let ok = client_order_id.len() == 32
            && client_order_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !ok {
            return Err(malformed("client order id is not 32 lowercase hex digits"));
        }
        let q = format!(
            "category={}&orderLinkId={client_order_id}&symbol={}",
            i.category, i.native
        );
        // Only an empty list from all of them is Bybit's "no such order".
        let list = self.find_orders(account, &lookups(q), receipts).await?;
        if list.is_empty() {
            return Ok(OrderStatus::NotFound);
        }
        let o = list
            .iter()
            .find(|o| o["orderLinkId"] == client_order_id)
            .ok_or_else(|| protocol("order/realtime answered other orders"))?;
        let id = o["orderId"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| protocol("order without orderId"))?;
        let status = o["orderStatus"].as_str().unwrap_or("");
        let state =
            state_of(status).ok_or_else(|| protocol(format!("unknown orderStatus {status:?}")))?;
        Ok(OrderStatus::Found {
            exchange_order_id: id.to_string(),
            state,
        })
    }

    async fn order_size(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<D, AdapterError> {
        let change = plan
            .change
            .as_ref()
            .filter(|c| c.action == ChangeAction::Amend)
            .ok_or_else(|| malformed("not an amend"))?;
        last_request(plan)?;
        let i = &plan.instrument;
        let id = change.exchange_order_id.as_str();
        let q = format!("category={}&orderId={id}&symbol={}", i.category, i.native);
        // Only an open order can be amended, and those are all here.
        let req = self
            .signed(account, "GET", ORDER_REALTIME, &q, "", receipts)
            .await?;
        let result = self.read(&req).await?;
        if result["category"] != i.category.as_str() {
            return Err(protocol("order/realtime answered another category"));
        }
        let o = result["list"]
            .as_array()
            .ok_or_else(|| protocol("order/realtime without list"))?
            .iter()
            .find(|o| o["orderId"] == id && o["symbol"] == i.native.as_str())
            .ok_or_else(|| malformed(format!("Bybit has no such order on {}", i.qualified())))?;
        let status = o["orderStatus"].as_str().unwrap_or("");
        if state_of(status) != Some(OrderState::Open) {
            return Err(malformed(format!("the order is not open ({status:?})")));
        }
        // `qty` is the whole order; what is still unfilled is `leavesQty`
        // (https://bybit-exchange.github.io/docs/v5/order/open-order).
        let qty = o["qty"]
            .as_str()
            .ok_or_else(|| protocol("order without qty"))?;
        decimal::positive_str(qty, "qty").map_err(|_| protocol(format!("order qty {qty:?}")))
    }

    async fn change_status(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<OrderStatus, AdapterError> {
        let change = plan
            .change
            .as_ref()
            .ok_or_else(|| malformed("not a cancel or an amend"))?;
        last_request(plan)?;
        let i = &plan.instrument;
        let id = change.exchange_order_id.as_str();
        let q = format!("category={}&orderId={id}&symbol={}", i.category, i.native);
        let list = self.find_orders(account, &lookups(q), receipts).await?;
        if list.is_empty() {
            return Ok(OrderStatus::NotFound);
        }
        // Bybit looks at the order id before the symbol, so the symbol is compared here.
        let o = list
            .iter()
            .find(|o| o["orderId"] == id && o["symbol"] == i.native.as_str())
            .ok_or_else(|| protocol("the order lookup answered other orders"))?;
        let status = o["orderStatus"].as_str().unwrap_or("");
        let state =
            state_of(status).ok_or_else(|| protocol(format!("unknown orderStatus {status:?}")))?;
        let in_force = match change.action {
            ChangeAction::Cancel => state != OrderState::Open,
            ChangeAction::Amend => {
                let number = |field: &str| {
                    o[field]
                        .as_str()
                        .and_then(|s| decimal::parse_str(s).ok())
                        .ok_or_else(|| protocol(format!("order without {field}")))
                };
                number("qty")? == plan.qty
                    && Some(number("price")?) == plan.limit_price
                    && !matches!(state, OrderState::Rejected { .. })
            }
        };
        if !in_force {
            return Ok(OrderStatus::NotFound);
        }
        Ok(OrderStatus::Found {
            exchange_order_id: id.to_string(),
            // A rejected order has ended, which is what a cancel asks for: the cancel itself was not rejected.
            state: match state {
                OrderState::Rejected { .. } => OrderState::Closed,
                s => s,
            },
        })
    }

    async fn fills_since(
        &self,
        account: &Account,
        since: UnixMillis,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Vec<Fill>, AdapterError> {
        let now = box_ex_core::request_time_ms(&*self.clock)?;
        if since < now.saturating_sub(FILL_HISTORY_MS) {
            return Err(malformed("Bybit keeps two years of fills"));
        }
        let mut fills = vec![];
        let mut seen = HashSet::new();
        for query in self.fill_queries().await? {
            let mut start = since.min(now);
            while start <= now {
                let q = format!("{query}&startTime={start}&limit={FILL_PAGE}");
                for (key, f) in self.fill_pages(account, &q, receipts).await? {
                    // The queries overlap, by a day and by settle coin.
                    if f.at >= since && seen.insert(key) {
                        fills.push(f);
                    }
                }
                start += FILL_STEP_MS;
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
        let req = self
            .signed(account, "GET", QUERY_API, "", "", receipts)
            .await?;
        match self.read_check(&req).await {
            // FORMATS 71.138: Bybit refused the call for its source IP (the door's is not in the key's list).
            Err(AdapterError::Exchange { code, .. }) if code == SOURCE_IP_REFUSED => {
                Ok(KeyVerification::source_ip_refused(checked_at))
            }
            r => {
                let result = r?;
                let report = key_verification(&result, checked_at)?;
                let perms = result["permissions"].as_object();
                let grants = perms.map(grants_of).transpose()?.unwrap_or_default();
                Ok(self.tighten.key_check(grants, report))
            }
        }
    }
}
