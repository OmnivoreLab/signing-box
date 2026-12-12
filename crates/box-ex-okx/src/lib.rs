//! box-ex-okx — OKX spot for the box gate (FORMATS §23, §52, §56, §57, §61). No Go reference covers
//! OKX; the source is OKX's v5 API documentation (www.okx.com/docs-v5/en: "REST Authentication",
//! "Place order", "Get order details", "Get instruments", "Get ticker", "Get account configuration",
//! "Error Code").
//!
//! **Categories (FORMATS §57.4, §61.7):** `spot:` + OKX's instrument id (`spot:BTC-USDT`), traded in
//! cash mode (`tdMode: "cash"`). Swaps (`swap:`) come later, with a contract-size notional rule.
//!
//! **Signing:** `OK-ACCESS-SIGN` = base64(HMAC-SHA256(timestamp + METHOD + requestPath (+ `?query`) +
//! body)), with `OK-ACCESS-KEY`, `OK-ACCESS-TIMESTAMP` (ISO 8601 UTC, milliseconds) and
//! `OK-ACCESS-PASSPHRASE` (decrypted in enclave memory for the request only). OKX keys are HMAC keys.
//!
//! **Orders:** `POST /api/v5/trade/order` `{instId, tdMode: "cash", side, ordType: "ioc" | "limit", px,
//! sz, clOrdId}` (market orders as IOC limits at the band edge, FORMATS §35.5); `clOrdId` = the 32-hex
//! client order id. Spot has no leverage setting and no reduce-only (FORMATS §61).
//!
//! **Reference (§56.6):** `/api/v5/market/ticker` `last`. **Rules (§57.5):**
//! `/api/v5/public/instruments?instType=SPOT&instId=` `tickSz`, `lotSz`, `minSz`, `quoteCcy`, `state`
//! live; cached per boot. **Status (§23.4, §52.6):** `GET /api/v5/trade/order?instId&clOrdId`; code
//! `51603` "Order does not exist" is the only `NotFound`.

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
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

/// Categories this adapter trades (FORMATS §61.7).
pub const CATEGORIES: &[&str] = &["spot"];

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
    rules: Mutex<HashMap<String, InstrumentRules>>,
}

impl<K: KmsSigner, H: ExchangeHttp> Okx<K, H> {
    /// `base_url` e.g. `https://www.okx.com`.
    pub fn new(kms: K, http: H, base_url: &str) -> Self {
        Okx {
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

    /// A signed request; `path_query` and `body` are sent exactly as signed.
    async fn signed(
        &self,
        account: &Account,
        method: &str,
        path_query: &str,
        body: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<HttpRequest, AdapterError> {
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

    fn public(&self, path_query: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: format!("{}{path_query}", self.base_url),
            headers: vec![],
            body: vec![],
        }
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

    /// The instrument's rules from `/api/v5/public/instruments`, cached per boot (FORMATS §57.5).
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
        let data = match self
            .read(&self.public(&format!(
                "/api/v5/public/instruments?instType=SPOT&instId={}",
                i.native
            )))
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
        if item["state"] != "live" {
            return Err(malformed(format!("{key} is not live ({})", item["state"])));
        }
        let field = |name: &str| -> Result<D, AdapterError> {
            let s = item[name]
                .as_str()
                .ok_or_else(|| protocol(format!("instruments without {name}")))?;
            decimal::parse_str(s).map_err(|_| protocol(format!("instruments {name} {s:?}")))
        };
        let r = InstrumentRules {
            tick: field("tickSz")?,
            lot_step: field("lotSz")?,
            min_qty: field("minSz")?,
            kind: ContractKind::Linear {
                quote: item["quoteCcy"].as_str().unwrap_or("").to_string(),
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

/// How an order answer maps (FORMATS §23.4, §57.3): the order's own `sCode` decides when present.
pub fn sent_of(resp: Result<HttpResponse, HttpError>) -> Sent {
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
    let item = v["data"].as_array().and_then(|d| d.first());
    let s_code = item.and_then(|i| i["sCode"].as_str());
    match (v["code"].as_str(), s_code) {
        (Some("0"), Some("0")) => match item.and_then(|i| i["ordId"].as_str()) {
            Some(id) if resp.status == 200 && !id.is_empty() => Sent::Accepted {
                exchange_order_id: id.to_string(),
            },
            _ => Sent::Unknown,
        },
        (Some("1"), Some(c)) | (Some(c), None) if DEFINITE_REFUSALS.contains(&c) => {
            Sent::Rejected {
                code: c.to_string(),
            }
        }
        _ => Sent::Unknown,
    }
}

fn state_of(state: &str) -> Option<OrderState> {
    Some(match state {
        "live" | "partially_filled" => OrderState::Open,
        "filled" => OrderState::Filled,
        "canceled" | "mmp_canceled" => OrderState::Closed,
        _ => return None,
    })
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
        SETTLE_WINDOW
    }

    fn client_order_id(&self, request_id: &str) -> Result<String, AdapterError> {
        client_order_id(request_id, ClientIdForm::Hex32)
    }

    async fn reference_price(&self, symbol: &str) -> Result<D, AdapterError> {
        let i = self.instrument(symbol)?;
        let data = self
            .read(&self.public(&format!("/api/v5/market/ticker?instId={}", i.native)))
            .await?;
        let t = data
            .as_array()
            .and_then(|d| d.iter().find(|t| t["instId"] == i.native.as_str()))
            .ok_or_else(|| protocol("ticker for another instrument"))?;
        let px = t["last"]
            .as_str()
            .ok_or_else(|| protocol("ticker without last"))?;
        decimal::positive_str(px, "last").map_err(|_| protocol(format!("ticker last {px:?}")))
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
                "OKX spot orders carry no leverage or reduce-only",
            ));
        }
        let mut body = json!({
            "instId": i.native,
            "tdMode": "cash",
            "side": if plan.buy { "buy" } else { "sell" },
            "sz": plain(plan.qty),
            "clOrdId": plan.client_order_id,
        });
        match plan.limit_price {
            Some(p) => {
                body["ordType"] = json!(if plan.ioc { "ioc" } else { "limit" });
                body["px"] = json!(plain(p));
            }
            // FORMATS §71.151: no band → OKX's own market order; `tgtCcy` keeps `sz` in the base currency (a spot
            // market buy is otherwise sized in the quote currency).
            None => {
                body["ordType"] = json!("market");
                body["tgtCcy"] = json!("base_ccy");
            }
        }
        let body = body.to_string();
        let req = self
            .signed(account, "POST", "/api/v5/trade/order", &body, receipts)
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
        let pq = format!(
            "/api/v5/trade/order?instId={}&clOrdId={client_order_id}",
            i.native
        );
        let req = self.signed(account, "GET", &pq, "", receipts).await?;
        let data = match self.read(&req).await {
            Err(AdapterError::Exchange { code, .. }) if code == NO_SUCH_ORDER => {
                return Ok(OrderStatus::NotFound)
            }
            other => other?,
        };
        let o = data
            .as_array()
            .and_then(|d| d.first())
            .ok_or_else(|| protocol("order details without data"))?;
        if o["clOrdId"] != client_order_id {
            return Err(protocol("order details for another client order id"));
        }
        let id = o["ordId"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| protocol("order without ordId"))?;
        let st = o["state"].as_str().unwrap_or("");
        let state = state_of(st).ok_or_else(|| {
            let shown: String = st.chars().filter(|c| !c.is_control()).take(32).collect();
            protocol(format!("unknown state {shown:?}"))
        })?;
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
            .signed(account, "GET", "/api/v5/account/config", "", receipts)
            .await?;
        match self.read(&req).await {
            // FORMATS 71.138: OKX refused the call for its source IP (the door's is not in the key's list).
            Err(AdapterError::Exchange { code, .. }) if code == SOURCE_IP_REFUSED => {
                Ok(KeyVerification::source_ip_refused(checked_at))
            }
            r => key_verification(&r?, checked_at),
        }
    }
}
