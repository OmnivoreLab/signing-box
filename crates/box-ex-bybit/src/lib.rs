//! box-ex-bybit — Bybit v5 for the box gate (FORMATS §23, §52, §56, §57, §61). Ported from the Go
//! reference `caphub-exchange-signer/internal/exchange/bybit` (request shapes, signing, permission
//! reading) and `internal/exchange/exchange.go` (which answers are definite refusals).
//!
//! **Categories (FORMATS §57.4):** `spot:`, `linear:`, `inverse:` + Bybit's native symbol
//! (`linear:BTCUSDT`, `spot:BTCUSDT`, `inverse:BTCUSD`). `option` is not supported (§61).
//!
//! **Signing:** `timestamp + api_key + recv_window + payload` (GET: the raw query string, POST: the raw
//! body); HMAC keys → lowercase hex HMAC-SHA256 (KMS `GenerateMac`), RSA keys → base64
//! RSASSA-PKCS1-v1_5 SHA-256 (KMS `Sign`). Headers `X-BAPI-API-KEY`, `-SIGN`, `-TIMESTAMP`,
//! `-RECV-WINDOW`, and `-SIGN-TYPE: 2` for HMAC.
//!
//! **Orders:** every order is a `Limit` (market orders as `IOC` at the band edge, FORMATS §35.5) with
//! `orderLinkId` = the 32-hex client order id and Bybit's native `reduceOnly`. Linear and inverse
//! orders are preceded by `POST /v5/position/set-leverage` (buy = sell = the plan's leverage);
//! `110043` "leverage not modified" counts as success (FORMATS §61). Spot has no leverage setting.
//!
//! **Reference price (FORMATS §56.6):** `/v5/market/tickers` `markPrice` for linear/inverse,
//! `lastPrice` for spot. **Instrument rules (§57.5):** `/v5/market/instruments-info`
//! (`priceFilter.tickSize`; derivatives `lotSizeFilter.qtyStep`/`minOrderQty`, spot
//! `basePrecision`/`minOrderQty`), cached per boot. Inverse contracts are 1 USD each.
//!
//! **Order status (§23.4, §52.6):** `GET /v5/order/realtime?category&orderLinkId&symbol`; Bybit answers
//! an unknown id with `retCode 0` and an empty list, which is the only `NotFound`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use box_ex_core::adapter::{
    plan_order, ContractKind, InstrumentRules, LeverageMode, OrderPlan, OrderState, OrderStatus,
    Prepared, Sent,
};
use box_ex_core::client_id::{client_order_id, ClientIdForm};
use box_ex_core::decimal::{self, plain};
use box_ex_core::error::{malformed, protocol, AdapterError};
use box_ex_core::ports::{
    self, Account, ExchangeHttp, HttpError, HttpRequest, KeyKind, KmsReceipt, KmsSigner,
};
use box_ex_core::{ExchangeAdapter, Instrument};
use pb_formats::keys::KeyVerification;
use pb_formats::order::OrderRequest;
use pb_formats::{Exchange, UnixMillis};
use rust_decimal::Decimal as D;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

/// Categories this adapter trades (FORMATS §57.4, §61).
pub const CATEGORIES: &[&str] = &["spot", "linear", "inverse"];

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

/// `set-leverage` with the leverage already in place.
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
    rules: Mutex<HashMap<String, InstrumentRules>>,
}

impl<K: KmsSigner, H: ExchangeHttp> Bybit<K, H> {
    /// `base_url` e.g. `https://api.bybit.com` (no trailing slash needed).
    pub fn new(kms: K, http: H, base_url: &str) -> Self {
        Bybit {
            kms,
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            clock: std::sync::Arc::new(box_ex_core::NoClock),
            rules: Mutex::new(HashMap::new()),
        }
    }

    /// The box's clock (box-main: its `TrustedClock`, FORMATS §47). Without one, nothing is sent.
    pub fn with_trusted_clock(mut self, clock: std::sync::Arc<dyn box_ex_core::Clock>) -> Self {
        self.clock = clock;
        self
    }

    fn instrument(&self, symbol: &str) -> Result<Instrument, AdapterError> {
        Instrument::parse(symbol, CATEGORIES)
    }

    fn url(&self, path: &str, query: &str) -> String {
        if query.is_empty() {
            format!("{}{path}", self.base_url)
        } else {
            format!("{}{path}?{query}", self.base_url)
        }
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
        let ts = box_ex_core::request_time_ms(&*self.clock)?.to_string();
        let payload = if method == "GET" { query } else { body };
        let message = format!("{ts}{}{RECV_WINDOW_MS}{payload}", account.api_key);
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
            ("X-BAPI-RECV-WINDOW".to_string(), RECV_WINDOW_MS.to_string()),
        ];
        if let Some(t) = sign_type {
            headers.push(("X-BAPI-SIGN-TYPE".to_string(), t.to_string()));
        }
        if method != "GET" {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        Ok(HttpRequest {
            method: method.to_string(),
            url: self.url(path, query),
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

    fn public(&self, path: &str, query: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: self.url(path, query),
            headers: vec![],
            body: vec![],
        }
    }

    /// The instrument's rules from `/v5/market/instruments-info`, cached per boot (FORMATS §57.5).
    pub async fn rules(&self, i: &Instrument) -> Result<InstrumentRules, AdapterError> {
        let key = i.qualified();
        if let Some(r) = self
            .rules
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return Ok(r.clone());
        }
        let q = format!("category={}&symbol={}", i.category, i.native);
        let result = self
            .read(&self.public("/v5/market/instruments-info", &q))
            .await?;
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
        self.rules
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, r.clone());
        Ok(r)
    }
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
        SETTLE_WINDOW
    }

    fn client_order_id(&self, request_id: &str) -> Result<String, AdapterError> {
        client_order_id(request_id, ClientIdForm::Hex32)
    }

    async fn reference_price(&self, symbol: &str) -> Result<D, AdapterError> {
        let i = self.instrument(symbol)?;
        let q = format!("category={}&symbol={}", i.category, i.native);
        let result = self.read(&self.public("/v5/market/tickers", &q)).await?;
        let list = result["list"]
            .as_array()
            .ok_or_else(|| protocol("tickers without list"))?;
        let t = list
            .iter()
            .find(|t| t["symbol"] == i.native.as_str())
            .ok_or_else(|| malformed(format!("Bybit has no ticker for {symbol}")))?;
        let field = if i.category == "spot" {
            "lastPrice"
        } else {
            "markPrice"
        };
        let px = t[field]
            .as_str()
            .ok_or_else(|| protocol(format!("ticker without {field}")))?;
        decimal::positive_str(px, field).map_err(|_| protocol(format!("ticker {field} {px:?}")))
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
        let rules = self.rules(&i).await?;
        plan_order(order, i, cid, &rules, reference, band_bps)
    }

    async fn prepare(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Prepared, AdapterError> {
        let i = &plan.instrument;
        if !CATEGORIES.contains(&i.category.as_str()) {
            return Err(malformed(format!(
                "category {} is not supported",
                i.category
            )));
        }
        let mut requests = vec![];
        if let Some(lev) = plan.set_leverage {
            if i.category == "spot" {
                return Err(malformed("spot has no leverage setting"));
            }
            let body = json!({
                "category": i.category, "symbol": i.native,
                "buyLeverage": plain(lev), "sellLeverage": plain(lev),
            })
            .to_string();
            requests.push(
                self.signed(
                    account,
                    "POST",
                    "/v5/position/set-leverage",
                    "",
                    &body,
                    receipts,
                )
                .await?,
            );
        }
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
                body["timeInForce"] = json!(if plan.ioc { "IOC" } else { "GTC" });
            }
            // FORMATS §71.151: no band → Bybit's own market order. On spot `marketUnit: baseCoin` keeps `qty` in the
            // base coin (a spot market buy is otherwise sized in the quote coin).
            None => {
                body["orderType"] = json!("Market");
                if i.category == "spot" {
                    body["marketUnit"] = json!("baseCoin");
                }
            }
        }
        if plan.reduce_only {
            body["reduceOnly"] = json!(true);
        }
        let body = body.to_string();
        requests.push(
            self.signed(account, "POST", "/v5/order/create", "", &body, receipts)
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
        if pre
            .iter()
            .any(|r| !r.url.contains("/v5/position/set-leverage"))
        {
            return Sent::Rejected {
                code: "unexpected_precondition".into(),
            };
        }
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
        match answer(self.http.send(order).await) {
            Err(HttpError::NotSent(reason)) => Sent::NotSent { reason },
            Err(HttpError::MaybeSent(_)) | Ok(Answer::Unclear) => Sent::Unknown,
            Ok(Answer::Ok(result)) => match result["orderId"].as_str() {
                Some(id) if !id.is_empty() => Sent::Accepted {
                    exchange_order_id: id.to_string(),
                },
                _ => Sent::Unknown,
            },
            Ok(Answer::Code(code)) if DEFINITE_REFUSALS.contains(&code) => Sent::Rejected {
                code: code.to_string(),
            },
            Ok(Answer::Code(_)) => Sent::Unknown,
        }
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
        // Realtime holds open orders and only the latest 500 closed ones per category (and loses closed
        // orders when Bybit restarts); history covers the rest (docs v5/order/open-order, Go reference
        // `FindOrder`). Only both answering an empty list is Bybit's "no such order".
        let mut list = vec![];
        for path in ["/v5/order/realtime", "/v5/order/history"] {
            let req = self.signed(account, "GET", path, &q, "", receipts).await?;
            let result = self.read(&req).await?;
            list = result["list"]
                .as_array()
                .ok_or_else(|| protocol(format!("{path} without list")))?
                .clone();
            if !list.is_empty() {
                break;
            }
        }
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

    async fn check_key(
        &self,
        account: &Account,
        checked_at: UnixMillis,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<KeyVerification, AdapterError> {
        let req = self
            .signed(account, "GET", "/v5/user/query-api", "", "", receipts)
            .await?;
        match self.read_check(&req).await {
            // FORMATS 71.138: Bybit refused the call for its source IP (the door's is not in the key's list).
            Err(AdapterError::Exchange { code, .. }) if code == SOURCE_IP_REFUSED => {
                Ok(KeyVerification::source_ip_refused(checked_at))
            }
            r => key_verification(&r?, checked_at),
        }
    }
}
