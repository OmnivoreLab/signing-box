//! box-ex-okx — OKX spot, perpetual swaps, futures and options for the box gate, over OKX's V5 API.
//!
//! Sources, named below by their anchors or dates:
//! - the API guide, <https://www.okx.com/docs-v5/en/> (its algo-trading part also at <https://tr.okx.com/docs-v5/en/>);
//! - the changelog, <https://www.okx.com/docs-v5/log_en/>.
//!
//! **Categories:** `spot`, `swap`, `future` and `option`, each followed by OKX's instrument id (`swap:BTC-USDT-SWAP`).
//! Sizes are coins on spot and contracts everywhere else.
//!
//! **Signing:** `OK-ACCESS-SIGN` = base64(HMAC-SHA256(timestamp + METHOD + requestPath (+ `?query`) +
//! body)), with `OK-ACCESS-KEY`, `OK-ACCESS-TIMESTAMP` (ISO 8601 UTC, milliseconds) and
//! `OK-ACCESS-PASSPHRASE` (decrypted in enclave memory for the request only). OKX keys are HMAC keys.
//! Every request goes to a path on [`SIGNED_ENDPOINTS`] or [`PUBLIC_ENDPOINTS`]; nothing else can be built.
//!
//! **Orders:** a new order is `POST /api/v5/trade/order`, one that waits for a price `POST /api/v5/trade/order-algo`
//! (`ordType: trigger`). The client order id is `clOrdId`, or `algoClOrdId` on a waiting order. What PB sent is sent as it
//! is; what OKX has no field for is refused ([`expressible`]).
//!
//! **Leverage:** `POST /api/v5/account/set-leverage` goes first, only when the order names a leverage, and the order is
//! sent only after OKX confirmed exactly that value for that margin mode.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use box_ex_core::adapter::{
    try_plan, value_option, ContractKind, Fill, InstrumentRules, LeverageMode, OptionMarket,
    OrderPlan, OrderState, OrderStatus, Prepared, Sent, USD_QUOTES,
};
use box_ex_core::client_id::{client_order_id, ClientIdForm};
use box_ex_core::decimal::{self, mul_exact, plain};
use box_ex_core::error::{malformed, protocol, AdapterError};
use box_ex_core::host::Tighten;
use box_ex_core::ports::{
    self, Account, ExchangeHttp, HttpError, HttpRequest, KeyKind, KmsReceipt, KmsSigner,
};
use box_ex_core::{check_exchange_order_id, ExchangeAdapter, HttpResponse, Instrument, RulesCache};
use pb_formats::keys::KeyVerification;
use pb_formats::order::{ChangeAction, MarginMode, OrderIdKind, OrderRequest, TimeInForce};
use pb_formats::{Exchange, UnixMillis};
use rust_decimal::Decimal as D;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

/// Categories this adapter trades.
pub const CATEGORIES: &[&str] = &["spot", "swap", "future", "option"];

const ORDER: &str = "/api/v5/trade/order";
const CANCEL_ORDER: &str = "/api/v5/trade/cancel-order";
const AMEND_ORDER: &str = "/api/v5/trade/amend-order";
const ALGO_ORDER: &str = "/api/v5/trade/order-algo";
const CANCEL_ALGOS: &str = "/api/v5/trade/cancel-algos";
const SET_LEVERAGE: &str = "/api/v5/account/set-leverage";
const FILLS: &str = "/api/v5/trade/fills";
const FILLS_HISTORY: &str = "/api/v5/trade/fills-history";
const ALGO_HISTORY: &str = "/api/v5/trade/orders-algo-history";
const ACCOUNT_CONFIG: &str = "/api/v5/account/config";
const INSTRUMENTS: &str = "/api/v5/public/instruments";
const MARK_PRICE: &str = "/api/v5/public/mark-price";
const TICKER: &str = "/api/v5/market/ticker";
const INDEX_TICKERS: &str = "/api/v5/market/index-tickers";

/// Everything a signed request can be. The one setting among them is leverage.
pub const SIGNED_ENDPOINTS: &[(&str, &str)] = &[
    ("POST", ORDER),
    ("POST", CANCEL_ORDER),
    ("POST", AMEND_ORDER),
    ("POST", ALGO_ORDER),
    ("POST", CANCEL_ALGOS),
    ("POST", SET_LEVERAGE),
    ("GET", ORDER),
    ("GET", ALGO_ORDER),
    ("GET", FILLS),
    ("GET", FILLS_HISTORY),
    ("GET", ALGO_HISTORY),
    ("GET", ACCOUNT_CONFIG),
];

/// Everything read without a signature, always with GET.
pub const PUBLIC_ENDPOINTS: &[&str] = &[INSTRUMENTS, MARK_PRICE, TICKER, INDEX_TICKERS];

fn path_of(path_query: &str) -> &str {
    path_query.split('?').next().unwrap_or_default()
}

/// OKX's `instType` for a category.
fn inst_type(category: &str) -> Result<&'static str, AdapterError> {
    Ok(match category {
        "spot" => "SPOT",
        "swap" => "SWAP",
        "future" => "FUTURES",
        "option" => "OPTION",
        _ => return Err(malformed(format!("category {category:?} is not traded"))),
    })
}

/// The instrument types whose fills are read: spot traded on margin is reported as MARGIN.
const FILL_TYPES: &[&str] = &["SPOT", "MARGIN", "SWAP", "FUTURES", "OPTION"];

/// Rows per page, OKX's maximum.
const PAGE: usize = 100;
/// Most pages read of one list. A longer one is an error, never cut short.
pub const MAX_PAGES: usize = 100;

/// OKX keeps a cancelled order that never filled for 2 hours only ("Get order history"). After that "Order does not
/// exist" says nothing about an order that was placed, so it is believed only this long after the request was made.
const NOT_FOUND_MS: i64 = 110 * 60_000;

const DAY_MS: i64 = 86_400_000;
/// `/trade/fills` reaches back 3 days; older fills are read from `/trade/fills-history` (3 months). Both with a margin.
const RECENT_MS: i64 = 3 * DAY_MS - 3_600_000;
const HISTORY_MS: i64 = 89 * DAY_MS;

/// Code 50110 "your IP is not in the linking trusted IP addresses": OKX refused the call because its source IP is
/// not in the key's list (FORMATS 71.138).
pub const SOURCE_IP_REFUSED: &str = "50110";

/// Settle window (FORMATS §23.4, §57.6). Source: OKX accepts a request whose `OK-ACCESS-TIMESTAMP` is
/// within 30 seconds of its server time ("REST Authentication"; otherwise `50102` "Timestamp request
/// expired"), so a request in flight can still be accepted up to 30 s after its timestamp, which is at
/// most trusted now + 2 s (FORMATS §47): 2 s + 30 s, plus an 8 s margin.
pub const SETTLE_WINDOW: Duration = Duration::from_secs(40);

/// Codes that mean the order was definitely not placed ("Error Code": API class 501xx — rejected before
/// processing — parameter errors, and trade-class refusals), as the top-level `code` or the order's
/// `sCode`. Deliberately absent, so unknown: 1 / 2 without a listed `sCode`, 50001 service unavailable,
/// 50004 endpoint timeout ("does not mean that the request was successful or failed"), 50005, 50011 /
/// 50013 / 50040 / 50061 rate limits and busy, 50026 system error, 50042 repeated request, 50071 and
/// 51016 client order id already exists, 51149 order timed out, and every code not listed.
pub const DEFINITE_REFUSALS: &[&str] = &[
    // general: request shape and account state
    "50000", "50002", "50006", "50007", "50008", "50009", "50012", "50014", "50015", "50016",
    "50024", "50027", "50028", "50029", "50030", "50032", "50033", "50035", "50051", "50052",
    // API class: authentication
    "50100", "50101", "50102", "50103", "50104", "50105", "50106", "50107", "50110", "50111",
    "50112", "50113", "50114", "50119", "50120", "50121", "50122", "50123",
    // trade class
    "51000", "51001", "51008", "51009", "51010", "51015", "51020", "51021", "51022", "51024",
    "51121",
];

/// "Order does not exist" for a lookup by client order id.
pub const NO_SUCH_ORDER: &str = "51603";

/// Codes of a cancel or an amend that changed nothing (changelog 2023-08-16): 51400 "Cancellation failed as the order has
/// been filled, canceled or does not exist", 51503 "Order modification failed as the order has been filled, canceled or
/// does not exist"; and 51603 "Order does not exist" (error codes). They say nothing about a new order.
pub const CHANGE_REFUSALS: &[&str] = &["51400", "51503", NO_SUCH_ORDER];

/// Permissions a trade-only key may report (`perm`: comma-separated `read_only`, `trade`, `withdraw`).
pub const TRADE_PERMS: &[&str] = &["read_only", "trade"];

/// `2026-12-07T22:50:01.123Z` from Unix milliseconds (proleptic Gregorian, UTC).
pub fn iso_ms(ms: i64) -> String {
    let (secs, milli) = (ms.div_euclid(1000), ms.rem_euclid(1000));
    let (days, sod) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{milli:03}Z",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    )
}

pub struct Okx<K, H> {
    kms: K,
    http: H,
    base_url: String,
    /// Request time comes from here (FORMATS §47: bounded by the trusted now).
    clock: std::sync::Arc<dyn box_ex_core::Clock>,
    /// What the exchange's signed integration makes stricter here.
    tighten: Tighten,
    rules: RulesCache<InstrumentRules>,
}

impl<K: KmsSigner, H: ExchangeHttp> Okx<K, H> {
    /// `base_url` e.g. `https://www.okx.com`.
    pub fn new(kms: K, http: H, base_url: &str) -> Self {
        Okx {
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

    /// A signed request; `path_query` and `body` are sent exactly as signed.
    async fn signed(
        &self,
        account: &Account,
        method: &str,
        path_query: &str,
        body: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<HttpRequest, AdapterError> {
        if !SIGNED_ENDPOINTS.contains(&(method, path_of(path_query))) {
            return Err(malformed("not an endpoint this adapter uses"));
        }
        if account.key.kind() != KeyKind::Hmac {
            return Err(malformed("OKX takes HMAC keys"));
        }
        let passphrase = account
            .passphrase
            .as_ref()
            .ok_or_else(|| malformed("OKX keys need their passphrase"))?;
        let ts = iso_ms(box_ex_core::request_time_ms(&*self.clock)?);
        let prehash = format!("{ts}{method}{path_query}{body}");
        let sign = STANDARD.encode(
            ports::mac_sha256(&self.kms, &account.key, prehash.as_bytes(), receipts).await?,
        );
        let mut headers = vec![
            ("OK-ACCESS-KEY".to_string(), account.api_key.clone()),
            ("OK-ACCESS-SIGN".to_string(), sign),
            ("OK-ACCESS-TIMESTAMP".to_string(), ts),
            ("OK-ACCESS-PASSPHRASE".to_string(), passphrase.to_string()),
        ];
        if method != "GET" {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        Ok(HttpRequest {
            method: method.to_string(),
            url: format!("{}{path_query}", self.base_url),
            headers,
            body: body.as_bytes().to_vec(),
        })
    }

    fn public(&self, path_query: &str) -> Result<HttpRequest, AdapterError> {
        if !PUBLIC_ENDPOINTS.contains(&path_of(path_query)) {
            return Err(malformed("not an endpoint this adapter uses"));
        }
        Ok(HttpRequest {
            method: "GET".into(),
            url: format!("{}{path_query}", self.base_url),
            headers: vec![],
            body: vec![],
        })
    }

    /// A read: `code` "0" → `data`; another code → `Exchange`; unreachable, 5xx, 429 → unavailable.
    async fn read(&self, req: &HttpRequest) -> Result<Value, AdapterError> {
        let resp = self.http.send(req).await.map_err(|e| match e {
            HttpError::NotSent(m) | HttpError::MaybeSent(m) => AdapterError::ExchangeUnavailable(m),
        })?;
        if resp.status >= 500 || resp.status == 429 {
            return Err(AdapterError::ExchangeUnavailable(format!(
                "HTTP {}",
                resp.status
            )));
        }
        let v: Value =
            serde_json::from_slice(&resp.body).map_err(|_| protocol("answer is not JSON"))?;
        let code = v["code"]
            .as_str()
            .ok_or_else(|| protocol("answer without code"))?;
        // OKX codes are short digit strings; anything else is not an answer we understand (and is never
        // recorded as a code).
        if code.is_empty() || code.len() > 8 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(protocol("answer code is not a short digit string"));
        }
        if code != "0" {
            let msg: String = v["msg"]
                .as_str()
                .unwrap_or("")
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect();
            return Err(AdapterError::Exchange {
                code: code.to_string(),
                message: msg,
            });
        }
        if resp.status != 200 {
            return Err(AdapterError::ExchangeUnavailable(format!(
                "HTTP {}",
                resp.status
            )));
        }
        Ok(v["data"].clone())
    }

    /// The instrument's rules. Spot's are cached per boot. A contract's are read each time, because the size of one
    /// contract is part of them and decides what the order is worth.
    pub async fn rules(&self, i: &Instrument) -> Result<InstrumentRules, AdapterError> {
        if i.category != "spot" {
            return self.read_rules(i).await;
        }
        self.rules
            .get_or_read(&i.qualified(), self.read_rules(i))
            .await
    }

    /// The instrument as OKX lists it ("Get instruments"; `instFamily` is required for options).
    async fn read_instrument(&self, i: &Instrument) -> Result<Value, AdapterError> {
        let key = i.qualified();
        let t = inst_type(&i.category)?;
        let family = match t {
            "OPTION" => format!("&instFamily={}", option_family(&i.native)?),
            _ => String::new(),
        };
        let data = match self
            .read(&self.public(&format!(
                "{INSTRUMENTS}?instType={t}{family}&instId={}",
                i.native
            ))?)
            .await
        {
            Err(AdapterError::Exchange { code, .. }) if code == "51001" => {
                return Err(malformed(format!("OKX lists no instrument {key}")))
            }
            other => other?,
        };
        let item = data
            .as_array()
            .ok_or_else(|| protocol("instruments without data"))?
            .iter()
            .find(|x| x["instId"] == i.native.as_str())
            .ok_or_else(|| malformed(format!("OKX lists no instrument {key}")))?;
        if item["instType"] != t {
            return Err(protocol(format!("{key} listed as another type")));
        }
        if item["state"] != "live" {
            return Err(malformed(format!("{key} is not live ({})", item["state"])));
        }
        Ok(item.clone())
    }

    /// [`Self::rules`] straight from the exchange.
    async fn read_rules(&self, i: &Instrument) -> Result<InstrumentRules, AdapterError> {
        rules_of(i, &self.read_instrument(i).await?)
    }

    /// The mark price of a contract ("Get mark price"), in the unit of its limit prices: for an option, coins.
    async fn mark_price(&self, i: &Instrument) -> Result<D, AdapterError> {
        let t = inst_type(&i.category)?;
        let data = self
            .read(&self.public(&format!("{MARK_PRICE}?instType={t}&instId={}", i.native))?)
            .await?;
        let m = data
            .as_array()
            .and_then(|d| d.iter().find(|m| m["instId"] == i.native.as_str()))
            .ok_or_else(|| protocol("mark price for another instrument"))?;
        price(m, "markPx")
    }

    /// What an option listed as `item` is valued with: its contract, the index price of its underlying, read now, and
    /// `mark`, its own current price.
    async fn option_market(&self, item: &Value, mark: D) -> Result<OptionMarket, AdapterError> {
        let ContractKind::LinearContracts { coins, .. } = option_kind(item)? else {
            return Err(protocol("option without a contract size"));
        };
        let call = match item["optType"].as_str() {
            Some("C") => true,
            Some("P") => false,
            _ => return Err(protocol("option without optType")),
        };
        let uly = text(item, "uly")?;
        let data = self
            .read(&self.public(&format!("{INDEX_TICKERS}?instId={uly}"))?)
            .await?;
        let index = data
            .as_array()
            .and_then(|d| d.iter().find(|x| x["instId"] == uly))
            .ok_or_else(|| protocol("index price for another index"))?;
        Ok(OptionMarket {
            coins,
            call,
            strike: price(item, "stk")?,
            underlying: price(index, "idxPx")?,
            mark,
            // `option_kind` takes no other.
            priced_in_coin: true,
        })
    }

    /// A signed GET of one list, page after page until an empty one. `id` is the field the pages are cut by: `after`
    /// returns what is older than it. An order of pages that could hide a row is an error.
    async fn pages(
        &self,
        account: &Account,
        query: &str,
        id: &str,
        receipts: &mut Vec<KmsReceipt>,
        mut each: impl FnMut(&[Value]) -> Result<bool, AdapterError> + Send,
    ) -> Result<(), AdapterError> {
        let mut seen: HashSet<u64> = HashSet::new();
        let mut cursor: Option<u64> = None;
        for _ in 0..MAX_PAGES {
            let after = cursor.map(|c| format!("&after={c}")).unwrap_or_default();
            let pq = format!("{query}&limit={PAGE}{after}");
            let req = self.signed(account, "GET", &pq, "", receipts).await?;
            let data = self.read(&req).await?;
            let rows = data
                .as_array()
                .ok_or_else(|| protocol("list without data"))?;
            let ids = rows
                .iter()
                .map(|r| {
                    r[id]
                        .as_str()
                        .and_then(|s| s.parse::<u64>().ok())
                        .ok_or_else(|| protocol(format!("row without {id}")))
                })
                .collect::<Result<Vec<u64>, _>>()?;
            let (Some(first), Some(last)) = (ids.first(), ids.last()) else {
                return Ok(());
            };
            if first < last || cursor.is_some_and(|c| ids.iter().any(|i| *i >= c)) {
                return Err(protocol("pages are not newest first"));
            }
            if !ids.iter().all(|i| seen.insert(*i)) {
                return Err(protocol("a row came twice"));
            }
            if !each(rows)? {
                return Ok(());
            }
            cursor = Some(*last);
        }
        Err(protocol(format!("more than {MAX_PAGES} pages")))
    }

    /// The answer when OKX knows no such order. Request ids are UUIDv7, so the client order id made of one starts with
    /// the request's time in milliseconds; past [`NOT_FOUND_MS`] the answer is not known.
    fn not_found(&self, client_order_id: &str) -> Result<OrderStatus, AdapterError> {
        let made = client_order_id
            .get(..12)
            .and_then(|t| i64::from_str_radix(t, 16).ok())
            .ok_or_else(|| malformed("client order id without a time"))?;
        let age = box_ex_core::request_time_ms(&*self.clock)?.saturating_sub(made);
        if age > NOT_FOUND_MS {
            return Err(protocol(
                "OKX may have dropped the order from its list: whether it was placed is not known",
            ));
        }
        Ok(OrderStatus::NotFound)
    }

    /// The order a cancel or an amend names, checked to be that order on that instrument. `None`: no such order.
    async fn changed_order(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Option<Value>, AdapterError> {
        let c = plan
            .change
            .as_ref()
            .ok_or_else(|| malformed("not a cancel or an amend"))?;
        check_exchange_order_id(&c.exchange_order_id)?;
        let (native, want) = (&plan.instrument.native, &c.exchange_order_id);
        let (pq, id) = match c.kind {
            OrderIdKind::Order => (format!("{ORDER}?instId={native}&ordId={want}"), "ordId"),
            OrderIdKind::Trigger => (format!("{ALGO_ORDER}?algoId={want}"), "algoId"),
        };
        let o = self.lookup(account, &pq, receipts).await?;
        if let Some(o) = &o {
            if o[id] != want.as_str() || o["instId"] != native.as_str() {
                return Err(protocol("order details for another order"));
            }
        }
        Ok(o)
    }

    /// One order or waiting order, by the query given; `None`: OKX says there is no such order.
    async fn lookup(
        &self,
        account: &Account,
        path_query: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Option<Value>, AdapterError> {
        let req = self
            .signed(account, "GET", path_query, "", receipts)
            .await?;
        match self.read(&req).await {
            Err(AdapterError::Exchange { code, .. }) if code == NO_SUCH_ORDER => Ok(None),
            Err(e) => Err(e),
            Ok(data) => data
                .as_array()
                .and_then(|d| d.first())
                .cloned()
                .map(Some)
                .ok_or_else(|| protocol("order details without data")),
        }
    }
}

/// The instrument's rules from OKX's listing of it.
fn rules_of(i: &Instrument, item: &Value) -> Result<InstrumentRules, AdapterError> {
    let kind = match i.category.as_str() {
        "spot" => ContractKind::Linear {
            quote: item["quoteCcy"].as_str().unwrap_or("").to_string(),
        },
        "option" => option_kind(item)?,
        _ => contract_kind(item)?,
    };
    let r = InstrumentRules {
        tick: field(item, "tickSz")?,
        lot_step: field(item, "lotSz")?,
        min_qty: field(item, "minSz")?,
        kind,
        leverage: match i.category.as_str() {
            "spot" => LeverageMode::Spot,
            // "Set leverage" has no case for options: an order that names one cannot get it.
            "option" => LeverageMode::Account,
            _ => LeverageMode::PerInstrument,
        },
    };
    r.validate()?;
    Ok(r)
}

fn text<'a>(item: &'a Value, name: &str) -> Result<&'a str, AdapterError> {
    item[name]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| protocol(format!("instruments without {name}")))
}

fn field(item: &Value, name: &str) -> Result<D, AdapterError> {
    let s = item[name]
        .as_str()
        .ok_or_else(|| protocol(format!("instruments without {name}")))?;
    decimal::parse_str(s).map_err(|_| protocol(format!("instruments {name} {s:?}")))
}

fn price(item: &Value, name: &str) -> Result<D, AdapterError> {
    let s = item[name]
        .as_str()
        .ok_or_else(|| protocol(format!("answer without {name}")))?;
    decimal::positive_str(s, name).map_err(|_| protocol(format!("{name} {s:?}")))
}

/// `BTC-USD` of `BTC-USD-250328-90000-C`.
fn option_family(native: &str) -> Result<&str, AdapterError> {
    let parts: Vec<&str> = native.rsplitn(4, '-').collect();
    match parts[..] {
        ["C" | "P", strike, expiry, family]
            if !strike.is_empty() && !expiry.is_empty() && family.contains('-') =>
        {
            Ok(family)
        }
        _ => Err(malformed(format!("{native:?} is not an option of OKX"))),
    }
}

/// The two currencies of an underlying, `BTC-USD`.
fn underlying(item: &Value) -> Result<(&str, &str), AdapterError> {
    let uly = text(item, "uly")?;
    uly.split_once('-')
        .filter(|(b, q)| !b.is_empty() && !q.is_empty() && !q.contains('-'))
        .ok_or_else(|| protocol(format!("underlying {uly:?}")))
}

/// The size of one swap or futures contract ("Get instruments": `ctVal`, `ctMult`, `ctValCcy`, `ctType`, `settleCcy`).
/// Linear: coins of the underlying, settled in its quote currency. Inverse: an amount of USD, settled in the coin. Any
/// other combination is refused, since its size is not understood.
fn contract_kind(item: &Value) -> Result<ContractKind, AdapterError> {
    let (base, quote) = underlying(item)?;
    let (unit, settle) = (text(item, "ctValCcy")?, text(item, "settleCcy")?);
    let size = mul_exact(field(item, "ctVal")?, field(item, "ctMult")?)?;
    let usd = |c: &str| USD_QUOTES.contains(&c);
    match text(item, "ctType")? {
        "linear" if unit == base && (settle == quote || (usd(settle) && usd(quote))) => {
            Ok(ContractKind::LinearContracts {
                quote: quote.to_string(),
                coins: size,
            })
        }
        "inverse" if unit == "USD" && quote == "USD" && settle == base => {
            Ok(ContractKind::Inverse { contract_usd: size })
        }
        t => Err(malformed(format!(
            "contract size not understood: {t}, {unit}, settled in {settle}"
        ))),
    }
}

/// The size of one option contract: coins of an underlying quoted in USD, priced and settled in that coin. Any other is
/// refused: its price would be read in the wrong currency. The order's value comes from [`value_option`] only, because
/// size times price is an amount of coins.
fn option_kind(item: &Value) -> Result<ContractKind, AdapterError> {
    let (base, quote) = underlying(item)?;
    let (unit, settle) = (text(item, "ctValCcy")?, text(item, "settleCcy")?);
    if quote != "USD" || unit != base || settle != base {
        return Err(malformed(format!(
            "contract size not understood: option on {quote}, {unit}, settled in {settle}"
        )));
    }
    Ok(ContractKind::LinearContracts {
        quote: settle.to_string(),
        coins: mul_exact(field(item, "ctVal")?, field(item, "ctMult")?)?,
    })
}

/// Refuses what OKX has no way to express, naming the field; everything else goes out as PB sent it.
pub fn expressible(plan: &OrderPlan) -> Result<(), AdapterError> {
    let t = &plan.terms;
    inst_type(&plan.instrument.category)?;
    let spot = plan.instrument.category == "spot";
    if let Some(c) = &plan.change {
        check_exchange_order_id(&c.exchange_order_id)?;
        return match (c.action, c.kind) {
            // "Amend algo order" requires newTriggerPx for a trigger order (changelog 2024-08-14), and an amend has none.
            (ChangeAction::Amend, OrderIdKind::Trigger) => Err(malformed(
                "an order that waits for its trigger cannot be amended: OKX also requires a trigger price",
            )),
            (ChangeAction::Amend, OrderIdKind::Order) if plan.limit_price.is_none() => {
                Err(malformed("price: an amend needs the new price"))
            }
            _ => Ok(()),
        };
    }
    let margin = t
        .margin_mode
        .ok_or_else(|| malformed("margin_mode: OKX requires it with every order"))?;
    let market = plan.limit_price.is_none();
    let cash_spot = spot && margin == MarginMode::Cash;
    // "Place order", `sz`: a market buy on margin is sized in the quote currency, and `tgtCcy` is for SPOT market orders
    // only. "Place algo order": `tgtCcy` is for conditional orders only. The size of these would be read as USD.
    if spot && market && plan.buy && (!cash_spot || t.trigger.is_some()) {
        return Err(malformed(
            "qty: OKX takes the size of this market buy in the quote currency, not in coins",
        ));
    }
    if plan.set_leverage.is_some() {
        // "Set leverage": MARGIN in cross is set per pair or per currency, depending on the account's mode.
        if spot && margin != MarginMode::Isolated {
            return Err(malformed(
                "leverage: on spot OKX sets it for one market only with isolated margin",
            ));
        }
        if margin == MarginMode::Cash {
            return Err(malformed("leverage: OKX has none in margin_mode cash"));
        }
    }
    if cash_spot && plan.reduce_only {
        return Err(malformed("reduce_only: OKX has none for spot in cash"));
    }
    if market && t.time_in_force.is_some() {
        return Err(malformed("time_in_force: a market order has none on OKX"));
    }
    if let Some((_, direction)) = t.trigger {
        // "Place algo order", trigger order: `triggerPx`, `orderPx`, `triggerPxType`, `advanceOrdType` (fok, ioc) and
        // `attachAlgoOrds`.
        if direction.is_some() {
            return Err(malformed("trigger direction: OKX takes none"));
        }
        if t.time_in_force == Some(TimeInForce::PostOnly) {
            return Err(malformed("time_in_force: no post_only with a trigger"));
        }
    }
    // Error 51333: "reduce-only order in one-way mode cannot attach TPSL" (changelog 2023-09-20).
    if plan.reduce_only && (t.take_profit.is_some() || t.stop_loss.is_some()) {
        return Err(malformed(
            "take_profit and stop_loss: OKX attaches none to a reduce-only order",
        ));
    }
    Ok(())
}

fn td_mode(m: MarginMode) -> &'static str {
    match m {
        MarginMode::Cash => "cash",
        MarginMode::Cross => "cross",
        MarginMode::Isolated => "isolated",
    }
}

/// The requests of a plan in sending order: path and body.
fn requests_of(plan: &OrderPlan) -> Result<Vec<(&'static str, Value)>, AdapterError> {
    expressible(plan)?;
    let inst_id = &plan.instrument.native;
    let t = &plan.terms;
    if let Some(c) = &plan.change {
        let id = &c.exchange_order_id;
        return Ok(vec![match (c.action, c.kind) {
            (ChangeAction::Cancel, OrderIdKind::Order) => {
                (CANCEL_ORDER, json!({"instId": inst_id, "ordId": id}))
            }
            (ChangeAction::Cancel, OrderIdKind::Trigger) => {
                (CANCEL_ALGOS, json!([{"instId": inst_id, "algoId": id}]))
            }
            // `newSz` is the whole new size, what is already filled included.
            (ChangeAction::Amend, _) => (
                AMEND_ORDER,
                json!({
                    "instId": inst_id,
                    "ordId": id,
                    "newSz": plain(plan.qty),
                    "newPx": plan.limit_price.map(plain),
                }),
            ),
        }]);
    }
    let mode = t
        .margin_mode
        .map(td_mode)
        .ok_or_else(|| malformed("margin_mode is missing"))?;
    let mut out = vec![];
    if let Some(l) = plan.set_leverage {
        // "Set leverage": with `instId` and `mgnMode` it holds for the contract (swaps, and every isolated position) or
        // for all futures of the underlying (futures in cross), so in each case for the order that follows. With
        // separate long and short positions OKX wants `posSide` too, refuses, and the order is not sent.
        out.push((
            SET_LEVERAGE,
            json!({"instId": inst_id, "lever": plain(l), "mgnMode": mode}),
        ));
    }
    let mut body = json!({
        "instId": inst_id,
        "tdMode": mode,
        "side": if plan.buy { "buy" } else { "sell" },
        "sz": plain(plan.qty),
    });
    let path = match t.trigger {
        Some((px, _)) => {
            body["ordType"] = json!("trigger");
            body["algoClOrdId"] = json!(plan.client_order_id);
            body["triggerPx"] = json!(plain(px));
            body["orderPx"] = json!(plan.limit_price.map_or("-1".to_string(), plain));
            match t.time_in_force {
                Some(TimeInForce::Ioc) => body["advanceOrdType"] = json!("ioc"),
                Some(TimeInForce::Fok) => body["advanceOrdType"] = json!("fok"),
                _ => {}
            }
            ALGO_ORDER
        }
        None => {
            body["clOrdId"] = json!(plan.client_order_id);
            match plan.limit_price {
                Some(p) => {
                    body["ordType"] = json!(match t.time_in_force {
                        None | Some(TimeInForce::Gtc) => "limit",
                        Some(TimeInForce::Ioc) => "ioc",
                        Some(TimeInForce::Fok) => "fok",
                        Some(TimeInForce::PostOnly) => "post_only",
                    });
                    body["px"] = json!(plain(p));
                }
                None => {
                    body["ordType"] = json!("market");
                    // `sz` in coins: a market buy is otherwise sized in the quote currency.
                    if mode == "cash" && plan.instrument.category == "spot" {
                        body["tgtCcy"] = json!("base_ccy");
                    }
                }
            }
            ORDER
        }
    };
    if plan.reduce_only {
        body["reduceOnly"] = json!(true);
    }
    if t.take_profit.is_some() || t.stop_loss.is_some() {
        // An order price of -1 executes at the market.
        let mut a = json!({});
        if let Some(p) = t.take_profit {
            a["tpTriggerPx"] = json!(plain(p));
            a["tpOrdPx"] = json!("-1");
        }
        if let Some(p) = t.stop_loss {
            a["slTriggerPx"] = json!(plain(p));
            a["slOrdPx"] = json!("-1");
        }
        body["attachAlgoOrds"] = json!([a]);
    }
    out.push((path, body));
    Ok(out)
}

/// How an order answer maps (FORMATS §23.4, §57.3): the order's own `sCode` decides when present.
pub fn sent_of(resp: Result<HttpResponse, HttpError>) -> Sent {
    answer_of(resp, "ordId", &[])
}

/// [`sent_of`], with the field that holds the order's id and further codes that mean "not done". OKX answers on two
/// levels: `code` for the request and `sCode` for the one order in it. Done needs both to be 0.
fn answer_of(resp: Result<HttpResponse, HttpError>, id_field: &str, also_refused: &[&str]) -> Sent {
    let resp = match resp {
        Ok(r) => r,
        Err(HttpError::NotSent(reason)) => return Sent::NotSent { reason },
        Err(HttpError::MaybeSent(_)) => return Sent::Unknown,
    };
    if resp.status >= 500 || resp.status == 429 || resp.status == 403 {
        return Sent::Unknown;
    }
    let Ok(v) = serde_json::from_slice::<Value>(&resp.body) else {
        return Sent::Unknown;
    };
    let items = v["data"].as_array().map(Vec::as_slice).unwrap_or_default();
    if items.len() > 1 {
        return Sent::Unknown;
    }
    let item = items.first();
    let s_code = item.and_then(|i| i["sCode"].as_str());
    let refused = |c: &str| DEFINITE_REFUSALS.contains(&c) || also_refused.contains(&c);
    match (v["code"].as_str(), s_code) {
        (Some("0"), Some("0")) => match item.and_then(|i| i[id_field].as_str()) {
            Some(id) if resp.status == 200 && !id.is_empty() => Sent::Accepted {
                exchange_order_id: id.to_string(),
            },
            _ => Sent::Unknown,
        },
        (Some("1"), Some(c)) | (Some(c), None) if refused(c) => Sent::Rejected {
            code: c.to_string(),
        },
        _ => Sent::Unknown,
    }
}

/// Whether OKX answered that exactly the leverage asked for is set. Otherwise how the send ends: the order behind it
/// was never sent.
fn leverage_answer(req: &HttpRequest, resp: Result<HttpResponse, HttpError>) -> Result<(), Sent> {
    let unconfirmed = || Sent::Rejected {
        code: "set_leverage_unconfirmed".into(),
    };
    let resp = match resp {
        Ok(r) => r,
        Err(HttpError::NotSent(reason)) => return Err(Sent::NotSent { reason }),
        Err(HttpError::MaybeSent(_)) => return Err(unconfirmed()),
    };
    let (Ok(want), Ok(v)) = (
        serde_json::from_slice::<Value>(&req.body),
        serde_json::from_slice::<Value>(&resp.body),
    ) else {
        return Err(unconfirmed());
    };
    match v["code"].as_str() {
        Some("0") if resp.status == 200 => {}
        Some(c) if c != "0" && c.len() <= 8 && c.bytes().all(|b| b.is_ascii_digit()) => {
            return Err(Sent::Rejected {
                code: format!("set_leverage:{c}"),
            })
        }
        _ => return Err(unconfirmed()),
    }
    let lever = |x: &Value| x["lever"].as_str().and_then(|s| decimal::parse_str(s).ok());
    let items = v["data"].as_array().map(Vec::as_slice).unwrap_or_default();
    let set = !items.is_empty()
        && lever(&want).is_some()
        && items
            .iter()
            .all(|x| lever(x) == lever(&want) && x["mgnMode"] == want["mgnMode"]);
    set.then_some(()).ok_or_else(unconfirmed)
}

fn state_of(state: &str) -> Option<OrderState> {
    Some(match state {
        "live" | "partially_filled" => OrderState::Open,
        "filled" => OrderState::Filled,
        "canceled" | "mmp_canceled" => OrderState::Closed,
        _ => return None,
    })
}

/// A waiting order's state ("Get algo order details"). `effective`: the price was reached and its order went out, so
/// nothing waits any more.
fn algo_state_of(state: &str) -> Option<OrderState> {
    Some(match state {
        "live" | "pause" | "partially_effective" => OrderState::Open,
        "effective" | "canceled" | "order_failed" | "partially_failed" => OrderState::Closed,
        _ => return None,
    })
}

/// The order's id and state from its details.
fn found(
    o: &Value,
    id_field: &str,
    state_of: fn(&str) -> Option<OrderState>,
) -> Result<(String, OrderState), AdapterError> {
    let id = o[id_field]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| protocol(format!("order without {id_field}")))?;
    let st = o["state"].as_str().unwrap_or("");
    let state = state_of(st).ok_or_else(|| {
        let shown: String = st.chars().filter(|c| !c.is_control()).take(32).collect();
        protocol(format!("unknown state {shown:?}"))
    })?;
    Ok((id.to_string(), state))
}

/// What `/api/v5/account/config` says about a key (FORMATS §52.7): `perm` and the bound `ip` list
/// (empty string = no IP bound).
pub fn key_verification(
    data: &Value,
    checked_at: UnixMillis,
) -> Result<KeyVerification, AdapterError> {
    let c = data
        .as_array()
        .and_then(|d| d.first())
        .ok_or_else(|| protocol("config without data"))?;
    let perm = c["perm"]
        .as_str()
        .ok_or_else(|| protocol("config without perm"))?;
    let perms: Vec<&str> = perm
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    let ip = c["ip"]
        .as_str()
        .ok_or_else(|| protocol("config without ip"))?;
    let ips: Vec<String> = ip
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(String::from)
        .collect();
    Ok(KeyVerification {
        source_ip_refused: false,
        trade_only: perms.contains(&"trade") && perms.iter().all(|p| TRADE_PERMS.contains(p)),
        withdrawals_disabled: !perms
            .iter()
            .any(|p| p.to_ascii_lowercase().contains("withdraw")),
        ip_restricted: Some(!ips.is_empty()),
        ip_locked_to: ips,
        checked_at,
    })
}

impl<K: KmsSigner, H: ExchangeHttp> ExchangeAdapter for Okx<K, H> {
    fn exchange(&self) -> Exchange {
        Exchange::Okx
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

    /// Spot: the last trade. Contracts and options: the mark price.
    async fn reference_price(&self, symbol: &str) -> Result<D, AdapterError> {
        let i = self.instrument(symbol)?;
        if i.category != "spot" {
            return self.mark_price(&i).await;
        }
        let data = self
            .read(&self.public(&format!("{TICKER}?instId={}", i.native))?)
            .await?;
        let t = data
            .as_array()
            .and_then(|d| d.iter().find(|t| t["instId"] == i.native.as_str()))
            .ok_or_else(|| protocol("ticker for another instrument"))?;
        price(t, "last")
    }

    async fn plan(
        &self,
        order: &OrderRequest,
        reference: D,
        band_bps: Option<u32>,
    ) -> Result<OrderPlan, AdapterError> {
        if order.exchange != Exchange::Okx {
            return Err(malformed("order is not for OKX"));
        }
        let i = self.instrument(&order.symbol)?;
        let cid = self.client_order_id(&order.request_id)?;
        let spot = i.category == "spot";
        let borrowing = matches!(
            order.margin_mode,
            Some(MarginMode::Cross | MarginMode::Isolated)
        );
        // An amend is planned as a new limit order of its size and price, and then names the order it changes.
        if order
            .change
            .as_ref()
            .is_some_and(|c| c.action != ChangeAction::Amend)
        {
            return Err(malformed("a cancel needs no plan of the instrument"));
        }
        let mut new_order = order.clone();
        new_order.change = None;
        let make = |rules: &InstrumentRules| {
            let mut rules = rules.clone();
            if spot && borrowing {
                // On margin the same market has a leverage and takes reduce-only ("Place order", "Set leverage").
                rules.leverage = LeverageMode::PerInstrument;
            }
            try_plan(
                &new_order,
                i.clone(),
                cid.clone(),
                &rules,
                reference,
                band_bps,
            )
        };
        if spot {
            let mut plan = self
                .rules
                .plan(&i.qualified(), self.read_rules(&i), make)
                .await?;
            plan.change = order.change.clone();
            expressible(&plan)?;
            return Ok(plan);
        }
        let item = self.read_instrument(&i).await?;
        let mut plan = make(&rules_of(&i, &item)?).map_err(AdapterError::from)?;
        plan.change = order.change.clone();
        expressible(&plan)?;
        if i.category == "option" {
            value_option(&mut plan, &self.option_market(&item, reference).await?)?;
        }
        Ok(plan)
    }

    async fn prepare(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Prepared, AdapterError> {
        let mut requests = vec![];
        for (path, body) in requests_of(plan)? {
            requests.push(
                self.signed(account, "POST", path, &body.to_string(), receipts)
                    .await?,
            );
        }
        Ok(Prepared {
            client_order_id: plan.client_order_id.clone(),
            requests,
        })
    }

    async fn send(&self, prepared: &Prepared) -> Sent {
        let path = |r: &HttpRequest| -> String {
            let pq = r.url.strip_prefix(&self.base_url).unwrap_or_default();
            path_of(pq).to_string()
        };
        let refuse = |code: &str| Sent::Rejected { code: code.into() };
        let order = match &prepared.requests[..] {
            [order] => order,
            [leverage, order] if path(leverage) == SET_LEVERAGE && path(order) != SET_LEVERAGE => {
                if let Err(end) = leverage_answer(leverage, self.http.send(leverage).await) {
                    return end;
                }
                order
            }
            _ => return refuse("unexpected_request_count"),
        };
        const NONE: &[&str] = &[];
        let (id, also_refused) = match path(order).as_str() {
            ORDER => ("ordId", NONE),
            ALGO_ORDER => ("algoId", NONE),
            CANCEL_ORDER | AMEND_ORDER => ("ordId", CHANGE_REFUSALS),
            CANCEL_ALGOS => ("algoId", CHANGE_REFUSALS),
            _ => return refuse("unexpected_request"),
        };
        let sent = answer_of(self.http.send(order).await, id, also_refused);
        self.tighten.outcome(sent)
    }

    /// The order may be a working one or one that waits for its trigger, and only OKX knows which: `NotFound` needs
    /// "Order does not exist" for both.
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
        let order = format!("{ORDER}?instId={}&clOrdId={client_order_id}", i.native);
        let algo = format!("{ALGO_ORDER}?algoClOrdId={client_order_id}");
        type States = fn(&str) -> Option<OrderState>;
        let places: [(&str, &str, &str, States); 2] = [
            (order.as_str(), "clOrdId", "ordId", state_of as States),
            (
                algo.as_str(),
                "algoClOrdId",
                "algoId",
                algo_state_of as States,
            ),
        ];
        for (pq, client_id, id, states) in places {
            let Some(o) = self.lookup(account, pq, receipts).await? else {
                continue;
            };
            if o[client_id] != client_order_id {
                return Err(protocol("order details for another client order id"));
            }
            let (exchange_order_id, state) = found(&o, id, states)?;
            return Ok(OrderStatus::Found {
                exchange_order_id,
                state,
            });
        }
        self.not_found(client_order_id)
    }

    async fn order_size(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<D, AdapterError> {
        let o = self
            .changed_order(account, plan, receipts)
            .await?
            .ok_or_else(|| malformed("OKX has no such order"))?;
        // A working order ("Get order details") or a waiting one ("Get algo order details"). `sz` is its whole size.
        let open: &[&str] = match plan.change.as_ref().map(|c| c.kind) {
            Some(OrderIdKind::Trigger) => &["live", "pause"],
            _ => &["live", "partially_filled"],
        };
        if !o["state"].as_str().is_some_and(|s| open.contains(&s)) {
            return Err(malformed("the order is not open"));
        }
        price(&o, "sz")
    }

    async fn change_status(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<OrderStatus, AdapterError> {
        let Some(o) = self.changed_order(account, plan, receipts).await? else {
            return self.not_found(&plan.client_order_id);
        };
        let c = plan
            .change
            .as_ref()
            .ok_or_else(|| malformed("not a cancel or an amend"))?;
        let trigger = c.kind == OrderIdKind::Trigger;
        let (exchange_order_id, state) = if trigger {
            found(&o, "algoId", algo_state_of)?
        } else {
            found(&o, "ordId", state_of)?
        };
        let in_force = match c.action {
            // A trigger that was reached has put a working order on the market: that cancel came too late.
            ChangeAction::Cancel if trigger => {
                matches!(o["state"].as_str(), Some("canceled" | "order_failed"))
            }
            ChangeAction::Amend if trigger => {
                return Err(malformed(
                    "an order that waits for its trigger is not amended",
                ))
            }
            ChangeAction::Cancel => state != OrderState::Open,
            ChangeAction::Amend => {
                field(&o, "sz")? == plan.qty && Some(field(&o, "px")?) == plan.limit_price
            }
        };
        if !in_force {
            return Ok(OrderStatus::NotFound);
        }
        Ok(OrderStatus::Found {
            exchange_order_id,
            state,
        })
    }

    /// "Get transaction details": a fill carries its order's `clOrdId`. The order a trigger sent has none; OKX's list of
    /// triggered orders says which of ours it came from (`algoClOrdId`, `ordId`, `ordIdList`). The take-profit or
    /// stop-loss of an order has no id of ours, and its fills are returned without one.
    async fn fills_since(
        &self,
        account: &Account,
        since: UnixMillis,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Vec<Fill>, AdapterError> {
        let age = box_ex_core::request_time_ms(&*self.clock)?.saturating_sub(since);
        if since < 1 || age > HISTORY_MS {
            return Err(malformed("OKX keeps fills for 3 months only"));
        }
        let lists: &[&str] = if age > RECENT_MS {
            &[FILLS_HISTORY, FILLS]
        } else {
            &[FILLS]
        };
        // (order id, client order id, time), each bill once: the two lists overlap.
        let mut rows: Vec<(String, String, UnixMillis)> = vec![];
        let mut bills: HashSet<String> = HashSet::new();
        for list in lists {
            for t in FILL_TYPES {
                // Whether `begin` is inclusive is not documented: one millisecond earlier, and filtered here.
                let query = format!("{list}?instType={t}&begin={}", since - 1);
                self.pages(account, &query, "billId", receipts, |page| {
                    for f in page {
                        let get = |name: &str| {
                            f[name]
                                .as_str()
                                .ok_or_else(|| protocol(format!("fill without {name}")))
                        };
                        let at: UnixMillis = get("fillTime")?
                            .parse()
                            .map_err(|_| protocol("fill without a time"))?;
                        let (order, client) = (get("ordId")?, get("clOrdId")?);
                        if bills.insert(get("billId")?.to_string()) && at >= since {
                            rows.push((order.to_string(), client.to_string(), at));
                        }
                    }
                    Ok(true)
                })
                .await?;
            }
        }
        let mut unnamed: HashSet<String> = rows
            .iter()
            .filter(|(order, client, _)| client.is_empty() && !order.is_empty())
            .map(|(order, _, _)| order.clone())
            .collect();
        let mut names: HashMap<String, String> = HashMap::new();
        if !unnamed.is_empty() {
            let query = format!("{ALGO_HISTORY}?ordType=trigger&state=effective");
            self.pages(account, &query, "algoId", receipts, |page| {
                for a in page {
                    let client = a["algoClOrdId"]
                        .as_str()
                        .ok_or_else(|| protocol("triggered order without algoClOrdId"))?;
                    let listed = a["ordIdList"].as_array().map(Vec::as_slice);
                    let ids = listed.unwrap_or_default().iter().chain([&a["ordId"]]);
                    for id in ids.filter_map(Value::as_str) {
                        if unnamed.remove(id) {
                            names.insert(id.to_string(), client.to_string());
                        }
                    }
                }
                Ok(!unnamed.is_empty())
            })
            .await?;
        }
        Ok(rows
            .into_iter()
            .map(|(order, client, at)| Fill {
                client_order_id: match names.get(&order) {
                    Some(name) if client.is_empty() => name.clone(),
                    _ => client,
                },
                at,
            })
            .collect())
    }

    async fn check_key(
        &self,
        account: &Account,
        checked_at: UnixMillis,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<KeyVerification, AdapterError> {
        let req = self
            .signed(account, "GET", ACCOUNT_CONFIG, "", receipts)
            .await?;
        match self.read(&req).await {
            // FORMATS 71.138: OKX refused the call for its source IP (the door's is not in the key's list).
            Err(AdapterError::Exchange { code, .. }) if code == SOURCE_IP_REFUSED => {
                Ok(KeyVerification::source_ip_refused(checked_at))
            }
            r => {
                let data = r?;
                let report = key_verification(&data, checked_at)?;
                let perms = data[0]["perm"].as_str().unwrap_or("");
                Ok(self
                    .tighten
                    .key_check(perms.split(',').map(str::trim), report))
            }
        }
    }
}
