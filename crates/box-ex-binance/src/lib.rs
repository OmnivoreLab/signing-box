//! box-ex-binance — Binance spot for the box gate (FORMATS §23, §52, §56, §57, §61). No Go reference
//! covers Binance; the sources are Binance's spot API docs (github.com/binance/binance-spot-api-docs:
//! rest-api.md, errors.md, filters.md, and the wallet `apiRestrictions` endpoint).
//!
//! **Categories (FORMATS §57.4, §61.7):** `spot:` + Binance's native symbol (`spot:BTCUSDT`). USD-M
//! futures (`usdm:`) come later.
//!
//! **Signing (SIGNED endpoints):** every parameter in the query string, `recvWindow` and `timestamp`
//! last, then `signature` over that exact query string; header `X-MBX-APIKEY`. HMAC keys → lowercase
//! hex HMAC-SHA256 (KMS `GenerateMac`); RSA keys → base64 RSASSA-PKCS1-v1_5 SHA-256 and Ed25519 keys →
//! base64 Ed25519 (KMS `Sign`), percent-encoded in the query.
//!
//! **Orders:** `POST /api/v3/order` with `type=LIMIT`, `timeInForce=IOC` (market orders at the band
//! edge, FORMATS §35.5) or `GTC`, `newClientOrderId` = the 32-hex client order id,
//! `newOrderRespType=ACK`. Spot has no leverage setting and no reduce-only (FORMATS §61).
//!
//! **Reference price (§56.6):** `/api/v3/ticker/price` (last trade). **Instrument rules (§57.5):**
//! `/api/v3/exchangeInfo?symbol=` `PRICE_FILTER.tickSize`, `LOT_SIZE.stepSize` / `minQty`, the quote
//! asset; cached per boot. Binance disables a rule by setting it to 0; such a symbol is refused (fail
//! closed).
//!
//! **Order status (§23.4, §52.6):** `GET /api/v3/order?symbol&origClientOrderId`; `-2013` "Order does
//! not exist." is the only `NotFound`.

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
use box_ex_core::{ExchangeAdapter, HttpResponse, Instrument};
use pb_formats::keys::KeyVerification;
use pb_formats::order::OrderRequest;
use pb_formats::{Exchange, UnixMillis};
use rust_decimal::Decimal as D;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

/// Categories this adapter trades (FORMATS §61.7).
pub const CATEGORIES: &[&str] = &["spot"];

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

/// "No such order" for a query by client order id.
pub const NO_SUCH_ORDER: i64 = -2013;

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
    /// Request time comes from here (FORMATS §47: bounded by the trusted now).
    clock: std::sync::Arc<dyn box_ex_core::Clock>,
    rules: Mutex<HashMap<String, InstrumentRules>>,
}

impl<K: KmsSigner, H: ExchangeHttp> Binance<K, H> {
    /// `base_url` e.g. `https://api.binance.com`.
    pub fn new(kms: K, http: H, base_url: &str) -> Self {
        Binance {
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

    /// A SIGNED request: `params` + `recvWindow` + `timestamp`, signed, everything in the query string.
    async fn signed(
        &self,
        account: &Account,
        method: &str,
        path: &str,
        params: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<HttpRequest, AdapterError> {
        let sep = if params.is_empty() { "" } else { "&" };
        let query = format!(
            "{params}{sep}recvWindow={RECV_WINDOW_MS}&timestamp={}",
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
            url: format!("{}{path}?{query}&signature={sig}", self.base_url),
            headers: vec![("X-MBX-APIKEY".to_string(), account.api_key.clone())],
            body: vec![],
        })
    }

    fn public(&self, path: &str, query: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: format!("{}{path}?{query}", self.base_url),
            headers: vec![],
            body: vec![],
        }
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

    /// The symbol's rules from `/api/v3/exchangeInfo`, cached per boot (FORMATS §57.5).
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
        let v = self
            .read(&self.public("/api/v3/exchangeInfo", &format!("symbol={}", i.native)))
            .await?;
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
            leverage: LeverageMode::Spot,
        };
        r.validate()?;
        self.rules
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, r.clone());
        Ok(r)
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

/// How an order answer maps (FORMATS §23.4, §57.3).
pub fn sent_of(resp: Result<HttpResponse, HttpError>) -> Sent {
    let resp = match resp {
        Ok(r) => r,
        Err(HttpError::NotSent(reason)) => return Sent::NotSent { reason },
        Err(HttpError::MaybeSent(_)) => return Sent::Unknown,
    };
    let Ok(v) = serde_json::from_slice::<Value>(&resp.body) else {
        return Sent::Unknown;
    };
    if resp.status == 200 {
        return match &v["orderId"] {
            Value::Number(n) => Sent::Accepted {
                exchange_order_id: n.to_string(),
            },
            Value::String(s) if !s.is_empty() => Sent::Accepted {
                exchange_order_id: s.clone(),
            },
            _ => Sent::Unknown,
        };
    }
    if !(400..=499).contains(&resp.status) || matches!(resp.status, 403 | 418 | 429) {
        return Sent::Unknown;
    }
    match error_of(&v) {
        Some((code, msg)) if DEFINITE_REFUSALS.contains(&code) && !is_duplicate(&msg) => {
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
        SETTLE_WINDOW
    }

    fn client_order_id(&self, request_id: &str) -> Result<String, AdapterError> {
        client_order_id(request_id, ClientIdForm::Hex32)
    }

    async fn reference_price(&self, symbol: &str) -> Result<D, AdapterError> {
        let i = self.instrument(symbol)?;
        let v = self
            .read(&self.public("/api/v3/ticker/price", &format!("symbol={}", i.native)))
            .await?;
        if v["symbol"] != i.native.as_str() {
            return Err(protocol("ticker for another symbol"));
        }
        let px = v["price"]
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
        if i.category != "spot" || plan.set_leverage.is_some() || plan.reduce_only {
            return Err(malformed(
                "Binance spot orders carry no leverage or reduce-only",
            ));
        }
        // Both go into the signed query string unescaped: re-check them here, not only in plan().
        Instrument::parse(&i.qualified(), CATEGORIES)?;
        let cid_ok = plan.client_order_id.len() == 32
            && plan
                .client_order_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !cid_ok {
            return Err(malformed("client order id is not 32 lowercase hex digits"));
        }
        let side = if plan.buy { "BUY" } else { "SELL" };
        let params = match plan.limit_price {
            Some(p) => format!(
                "symbol={}&side={side}&type=LIMIT&timeInForce={}&quantity={}&price={}&newClientOrderId={}&newOrderRespType=ACK",
                i.native,
                if plan.ioc { "IOC" } else { "GTC" },
                plain(plan.qty),
                plain(p),
                plan.client_order_id,
            ),
            // FORMATS §71.151: no band → Binance's own market order, `quantity` in the base asset.
            None => format!(
                "symbol={}&side={side}&type=MARKET&quantity={}&newClientOrderId={}&newOrderRespType=ACK",
                i.native,
                plain(plan.qty),
                plan.client_order_id,
            ),
        };
        let req = self
            .signed(account, "POST", "/api/v3/order", &params, receipts)
            .await?;
        Ok(Prepared {
            client_order_id: plan.client_order_id.clone(),
            requests: vec![req],
        })
    }

    async fn send(&self, prepared: &Prepared) -> Sent {
        match &prepared.requests[..] {
            [order] => sent_of(self.http.send(order).await),
            _ => Sent::Rejected {
                code: "unexpected_request_count".into(),
            },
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
        let params = format!("symbol={}&origClientOrderId={client_order_id}", i.native);
        let req = self
            .signed(account, "GET", "/api/v3/order", &params, receipts)
            .await?;
        let o = match self.read(&req).await {
            Err(AdapterError::Exchange { code, .. }) if code == NO_SUCH_ORDER.to_string() => {
                return Ok(OrderStatus::NotFound)
            }
            other => other?,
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

    async fn check_key(
        &self,
        account: &Account,
        checked_at: UnixMillis,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<KeyVerification, AdapterError> {
        let req = self
            .signed(
                account,
                "GET",
                "/sapi/v1/account/apiRestrictions",
                "",
                receipts,
            )
            .await?;
        key_verification(&self.read(&req).await?, checked_at)
    }
}
