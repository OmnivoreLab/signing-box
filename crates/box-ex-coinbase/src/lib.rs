//! box-ex-coinbase — Coinbase Advanced Trade spot for the box gate (FORMATS §23, §52, §56, §57, §61). No
//! Go reference covers Coinbase; the source is Coinbase's CDP docs ("JWT authentication",
//! advanced-trade-spec.yaml: Create Order, List Orders, Get Public Product, Get API Key Permissions).
//!
//! **Categories (FORMATS §57.4, §61.7):** `spot:` + Coinbase's product id (`spot:BTC-USD`).
//!
//! **Signing:** every private request carries `Authorization: Bearer <JWT>`, the JWT signed by the
//! account's KMS key: ES256 for ECDSA P-256 keys (KMS returns DER; the JWS takes raw r‖s) or EdDSA for
//! Ed25519 keys. Header `{alg, kid: <key name>, nonce, typ: JWT}`, claims `{iss: "cdp", sub: <key name>,
//! nbf, exp, uri: "<METHOD> <host><path>"}` (no scheme, port or query). The JWT lives
//! `JWT_LIFETIME_S`: after that Coinbase refuses it, which bounds the settle window.
//!
//! **Orders:** `POST /api/v3/brokerage/orders` `{client_order_id: <canonical request UUID>, product_id,
//! side, order_configuration}` with `sor_limit_ioc {base_size, limit_price}` for market orders (at the
//! band edge, FORMATS §35.5) and `limit_limit_gtc {base_size, limit_price, post_only: false}` for limits.
//!
//! **Reference (§56.6):** public `/api/v3/brokerage/market/products/{id}` `price` (last trade).
//! **Rules (§57.5):** the same product's `price_increment` (tick), `base_increment` (lot),
//! `base_min_size`, `quote_currency_id`, status `online`; cached per boot. **Status (§23.4, §52.6):**
//! List Orders has no client-order-id filter, so the adapter pages `orders/historical/batch` for the
//! product and matches `client_order_id`; `NotFound` only when every page was read without it.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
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
use box_ex_core::{new_client_nonce, ExchangeAdapter, HttpResponse, Instrument};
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

/// JWT lifetime (`exp - nbf`; Coinbase allows at most 120 s).
pub const JWT_LIFETIME_S: i64 = 30;

/// Settle window (FORMATS §23.4, §57.6). Source: Coinbase refuses a JWT after its `exp` (CDP "JWT
/// authentication"; `exp` is at most trusted now + 2 s + `JWT_LIFETIME_S`, FORMATS §47), but documents no
/// leeway after it, and common JWT validators allow 60 s: lifetime 30 s + 60 s leeway + 10 s for List
/// Orders. Shorten once a live probe measures Coinbase's leeway.
pub const SETTLE_WINDOW: Duration = Duration::from_secs(100);

/// `error_response.error` values (Create Order, `success: false`) that mean the order was not placed.
/// Deliberately absent, so unknown: UNKNOWN_FAILURE_REASON, COMMANDER_REJECTED_NEW_ORDER (unspecific),
/// and every value not listed.
pub const DEFINITE_FAILURES: &[&str] = &[
    "UNSUPPORTED_ORDER_CONFIGURATION",
    "INVALID_SIDE",
    "INVALID_PRODUCT_ID",
    "INVALID_SIZE_PRECISION",
    "INVALID_PRICE_PRECISION",
    "INSUFFICIENT_FUND",
    "INSUFFICIENT_FUNDS",
    "INVALID_LEDGER_BALANCE",
    "ORDER_ENTRY_DISABLED",
    "INELIGIBLE_PAIR",
    "INVALID_LIMIT_PRICE_POST_ONLY",
    "INVALID_LIMIT_PRICE",
    "INVALID_NO_LIQUIDITY",
    "INVALID_REQUEST",
    "UNTRADABLE_PRODUCT",
    "GEOFENCING_RESTRICTION",
    "LIMIT_PRICE_TOO_FAR_FROM_MARKET",
];

/// HTTP-level errors (JSON `error`) that mean the request was refused before any processing.
pub const DEFINITE_HTTP_ERRORS: &[&str] =
    &["INVALID_ARGUMENT", "PERMISSION_DENIED", "UNAUTHENTICATED"];

/// List Orders page size and the most pages read before giving up on proving absence.
const PAGE: usize = 1000;
const MAX_PAGES: usize = 10;

/// A DER `ECDSA-Sig-Value` (SEQUENCE of two INTEGERs) as the JWS raw form: r‖s, 32 bytes each.
pub fn der_to_raw_p256(der: &[u8]) -> Result<[u8; 64], AdapterError> {
    let bad = || protocol("ECDSA signature is not a DER P-256 signature");
    let (&tag, rest) = der.split_first().ok_or_else(bad)?;
    let (&len, mut body) = rest.split_first().ok_or_else(bad)?;
    if tag != 0x30 || len as usize != body.len() || len >= 0x80 {
        return Err(bad());
    }
    let mut out = [0u8; 64];
    for half in 0..2 {
        let (&t, r) = body.split_first().ok_or_else(bad)?;
        let (&l, r) = r.split_first().ok_or_else(bad)?;
        let l = l as usize;
        if t != 0x02 || l == 0 || l > 33 || r.len() < l {
            return Err(bad());
        }
        let (int, r) = r.split_at(l);
        let int = if l == 33 {
            if int[0] != 0 {
                return Err(bad());
            }
            &int[1..]
        } else {
            int
        };
        out[half * 32 + 32 - int.len()..half * 32 + 32].copy_from_slice(int);
        body = r;
    }
    if !body.is_empty() {
        return Err(bad());
    }
    Ok(out)
}

pub struct Coinbase<K, H> {
    kms: K,
    http: H,
    base_url: String,
    /// `host` as the JWT `uri` claim names it: no scheme, no port.
    host: String,
    /// Request time comes from here (FORMATS §47: bounded by the trusted now).
    clock: std::sync::Arc<dyn box_ex_core::Clock>,
    rules: Mutex<HashMap<String, InstrumentRules>>,
}

impl<K: KmsSigner, H: ExchangeHttp> Coinbase<K, H> {
    /// `base_url` e.g. `https://api.coinbase.com`.
    pub fn new(kms: K, http: H, base_url: &str) -> Self {
        let base_url = base_url.trim_end_matches('/').to_string();
        let authority = base_url
            .split_once("://")
            .map_or(base_url.as_str(), |(_, a)| a);
        let host = authority
            .split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .to_string();
        Coinbase {
            kms,
            http,
            base_url,
            host,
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

    /// The JWT for one request (`path` without query).
    async fn jwt(
        &self,
        account: &Account,
        method: &str,
        path: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<String, AdapterError> {
        let alg = match account.key.kind() {
            KeyKind::EcdsaP256 => "ES256",
            KeyKind::Ed25519 => "EdDSA",
            other => {
                return Err(malformed(format!(
                    "Coinbase takes ECDSA P-256 or Ed25519 keys, not {other:?}"
                )))
            }
        };
        let nbf = box_ex_core::request_time_ms(&*self.clock)?.div_euclid(1000);
        let header =
            json!({"alg": alg, "kid": account.api_key, "nonce": new_client_nonce(), "typ": "JWT"});
        let claims = json!({
            "iss": "cdp", "sub": account.api_key, "nbf": nbf, "exp": nbf + JWT_LIFETIME_S,
            "uri": format!("{method} {}{path}", self.host),
        });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let sig = ports::sign(&self.kms, &account.key, input.as_bytes(), receipts).await?;
        let sig = match account.key.kind() {
            KeyKind::EcdsaP256 => der_to_raw_p256(&sig)?.to_vec(),
            _ if sig.len() == 64 => sig,
            _ => return Err(protocol("Ed25519 signature is not 64 bytes")),
        };
        Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig)))
    }

    async fn signed(
        &self,
        account: &Account,
        method: &str,
        path: &str,
        query: &str,
        body: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<HttpRequest, AdapterError> {
        let jwt = self.jwt(account, method, path, receipts).await?;
        let mut headers = vec![("Authorization".to_string(), format!("Bearer {jwt}"))];
        if method != "GET" {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        let sep = if query.is_empty() { "" } else { "?" };
        Ok(HttpRequest {
            method: method.to_string(),
            url: format!("{}{path}{sep}{query}", self.base_url),
            headers,
            body: body.as_bytes().to_vec(),
        })
    }

    fn public(&self, path: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: format!("{}{path}", self.base_url),
            headers: vec![],
            body: vec![],
        }
    }

    /// A read: 200 → the JSON; a JSON error → `Exchange`; unreachable, 5xx, 429 → unavailable.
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
        let v: Option<Value> = serde_json::from_slice(&resp.body).ok();
        if resp.status == 200 {
            return v.ok_or_else(|| protocol("answer is not JSON"));
        }
        let code = match (resp.status, v.as_ref().and_then(|v| v["error"].as_str())) {
            (_, Some(e)) if plain_code(e) => e.to_string(),
            (401, _) => "UNAUTHENTICATED".to_string(),
            (s, _) => format!("http_{s}"),
        };
        let msg: String = v
            .as_ref()
            .and_then(|v| v["message"].as_str())
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        Err(AdapterError::Exchange { code, message: msg })
    }

    /// The product's rules from the public product endpoint, cached per boot (FORMATS §57.5).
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
        let p = match self
            .read(&self.public(&format!("/api/v3/brokerage/market/products/{}", i.native)))
            .await
        {
            Err(AdapterError::Exchange { code, .. })
                if code == "NOT_FOUND" || code == "INVALID_ARGUMENT" =>
            {
                return Err(malformed(format!("Coinbase lists no product {key}")))
            }
            other => other?,
        };
        if p["product_id"] != i.native.as_str() {
            return Err(protocol("product answer for another product"));
        }
        // A product that aliases another (BTC-USDC → BTC-USD, one unified book) files its orders under the
        // canonical id, where a status lookup by this id would miss them.
        if p["alias"].as_str().is_some_and(|a| !a.is_empty()) {
            return Err(malformed(format!(
                "{key} is an alias of {}: use the canonical product",
                p["alias"]
            )));
        }
        let usable = p["status"] == "online"
            && p["trading_disabled"] == false
            && p["is_disabled"] == false
            && p["cancel_only"] == false
            && p["product_type"] == "SPOT";
        if !usable {
            return Err(malformed(format!(
                "{key} is not tradable ({})",
                p["status"]
            )));
        }
        let field = |name: &str| -> Result<D, AdapterError> {
            let s = p[name]
                .as_str()
                .ok_or_else(|| protocol(format!("product without {name}")))?;
            decimal::parse_str(s).map_err(|_| protocol(format!("product {name} {s:?}")))
        };
        let r = InstrumentRules {
            tick: field("price_increment")?,
            lot_step: field("base_increment")?,
            min_qty: field("base_min_size")?,
            kind: ContractKind::Linear {
                quote: p["quote_currency_id"].as_str().unwrap_or("").to_string(),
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

/// An error code as Coinbase names them (`INVALID_ARGUMENT`): anything else is not recorded as a code.
fn plain_code(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Any answer field naming a duplicate client order id: the order may be live (never a refusal).
fn mentions_duplicate(v: &Value) -> bool {
    let fields = [
        &v["error"],
        &v["message"],
        &v["error_details"],
        &v["error_response"]["error"],
        &v["error_response"]["message"],
        &v["error_response"]["error_details"],
        &v["error_response"]["new_order_failure_reason"],
        &v["error_response"]["preview_failure_reason"],
        &v["failure_reason"],
    ];
    fields.iter().any(|f| {
        f.as_str()
            .is_some_and(|s| s.to_ascii_lowercase().contains("duplicate"))
    })
}

fn canonical_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(c),
        })
}

/// How a Create Order answer maps (FORMATS §23.4, §57.3).
pub fn sent_of(resp: Result<HttpResponse, HttpError>) -> Sent {
    let resp = match resp {
        Ok(r) => r,
        Err(HttpError::NotSent(reason)) => return Sent::NotSent { reason },
        Err(HttpError::MaybeSent(_)) => return Sent::Unknown,
    };
    let v: Option<Value> = serde_json::from_slice(&resp.body).ok();
    if v.as_ref().is_some_and(mentions_duplicate) {
        return Sent::Unknown;
    }
    match (resp.status, v) {
        (200, Some(v)) => match (
            v["success"].as_bool(),
            v["success_response"]["order_id"].as_str(),
        ) {
            (Some(true), Some(id)) if !id.is_empty() => Sent::Accepted {
                exchange_order_id: id.to_string(),
            },
            (Some(false), Some(id)) if !id.is_empty() => Sent::Unknown,
            (Some(false), _) => match v["error_response"]["error"].as_str() {
                Some(e) if DEFINITE_FAILURES.contains(&e) => Sent::Rejected {
                    code: e.to_string(),
                },
                _ => Sent::Unknown,
            },
            _ => Sent::Unknown,
        },
        (401, _) => Sent::Rejected {
            code: "UNAUTHENTICATED".into(),
        },
        (400 | 403, Some(v)) => match v["error"].as_str() {
            Some(e) if DEFINITE_HTTP_ERRORS.contains(&e) => Sent::Rejected {
                code: e.to_string(),
            },
            _ => Sent::Unknown,
        },
        _ => Sent::Unknown,
    }
}

fn state_of(status: &str) -> Option<OrderState> {
    Some(match status {
        "OPEN" | "PENDING" | "QUEUED" | "CANCEL_QUEUED" | "EDIT_QUEUED" => OrderState::Open,
        "FILLED" => OrderState::Filled,
        "CANCELLED" | "EXPIRED" => OrderState::Closed,
        "FAILED" => OrderState::Rejected {
            code: "FAILED".into(),
        },
        _ => return None,
    })
}

/// What Get API Key Permissions says (FORMATS §52.7): Coinbase reports no IP data.
pub fn key_verification(
    v: &Value,
    checked_at: UnixMillis,
) -> Result<KeyVerification, AdapterError> {
    let flag = |k: &str| {
        v[k].as_bool()
            .ok_or_else(|| protocol(format!("key_permissions without {k}")))
    };
    let (trade, transfer) = (flag("can_trade")?, flag("can_transfer")?);
    // Any other `can_*` power (today none; Coinbase may add some) is outside trading: fail closed.
    let extra = v.as_object().is_some_and(|o| {
        o.iter().any(|(k, val)| {
            k.starts_with("can_")
                && !matches!(k.as_str(), "can_view" | "can_trade" | "can_transfer")
                && val != &Value::Bool(false)
        })
    });
    Ok(KeyVerification {
        source_ip_refused: false,
        trade_only: trade && !transfer && !extra,
        withdrawals_disabled: !transfer,
        ip_restricted: None,
        ip_locked_to: vec![],
        checked_at,
    })
}

impl<K: KmsSigner, H: ExchangeHttp> ExchangeAdapter for Coinbase<K, H> {
    fn exchange(&self) -> Exchange {
        Exchange::Coinbase
    }

    fn categories(&self) -> &'static [&'static str] {
        CATEGORIES
    }

    fn settle_window(&self) -> Duration {
        SETTLE_WINDOW
    }

    fn client_order_id(&self, request_id: &str) -> Result<String, AdapterError> {
        client_order_id(request_id, ClientIdForm::CanonicalUuid)
    }

    async fn reference_price(&self, symbol: &str) -> Result<D, AdapterError> {
        let i = self.instrument(symbol)?;
        let p = self
            .read(&self.public(&format!("/api/v3/brokerage/market/products/{}", i.native)))
            .await?;
        if p["product_id"] != i.native.as_str() {
            return Err(protocol("product answer for another product"));
        }
        let px = p["price"]
            .as_str()
            .ok_or_else(|| protocol("product without price"))?;
        decimal::positive_str(px, "price").map_err(|_| protocol(format!("product price {px:?}")))
    }

    async fn plan(
        &self,
        order: &OrderRequest,
        reference: D,
        band_bps: Option<u32>,
    ) -> Result<OrderPlan, AdapterError> {
        if order.exchange != Exchange::Coinbase {
            return Err(malformed("order is not for Coinbase"));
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
        Instrument::parse(&i.qualified(), CATEGORIES)?;
        if !canonical_uuid(&plan.client_order_id) {
            return Err(malformed(
                "client order id is not a lowercase canonical UUID",
            ));
        }
        if plan.set_leverage.is_some() || plan.reduce_only {
            return Err(malformed(
                "Coinbase spot orders carry no leverage or reduce-only",
            ));
        }
        let q = plain(plan.qty);
        let config = match (plan.limit_price, plan.ioc) {
            (Some(p), true) => json!({"sor_limit_ioc": {"base_size": q, "limit_price": plain(p)}}),
            (Some(p), false) => {
                json!({"limit_limit_gtc": {"base_size": q, "limit_price": plain(p), "post_only": false}})
            }
            // FORMATS §71.151: no band → Coinbase's own market order, sized in the base asset.
            (None, _) => json!({"market_market_ioc": {"base_size": q}}),
        };
        let body = json!({
            "client_order_id": plan.client_order_id,
            "product_id": i.native,
            "side": if plan.buy { "BUY" } else { "SELL" },
            "order_configuration": config,
        })
        .to_string();
        let req = self
            .signed(
                account,
                "POST",
                "/api/v3/brokerage/orders",
                "",
                &body,
                receipts,
            )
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
        if !canonical_uuid(client_order_id) {
            return Err(malformed(
                "client order id is not a lowercase canonical UUID",
            ));
        }
        let path = "/api/v3/brokerage/orders/historical/batch";
        let mut cursor = String::new();
        for _ in 0..MAX_PAGES {
            let mut q = format!("product_ids={}&limit={PAGE}", i.native);
            if !cursor.is_empty() {
                q.push_str(&format!("&cursor={cursor}"));
            }
            let req = self.signed(account, "GET", path, &q, "", receipts).await?;
            let v = self.read(&req).await?;
            let orders = v["orders"]
                .as_array()
                .ok_or_else(|| protocol("List Orders without orders"))?;
            if orders.iter().any(|o| !o["client_order_id"].is_string()) {
                return Err(protocol("List Orders entry without client_order_id"));
            }
            if let Some(o) = orders
                .iter()
                .find(|o| o["client_order_id"] == client_order_id)
            {
                let id = o["order_id"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| protocol("order without order_id"))?;
                let st = o["status"].as_str().unwrap_or("");
                let state =
                    state_of(st).ok_or_else(|| protocol(format!("unknown status {st:?}")))?;
                return Ok(OrderStatus::Found {
                    exchange_order_id: id.to_string(),
                    state,
                });
            }
            match v["has_next"].as_bool() {
                Some(false) => return Ok(OrderStatus::NotFound),
                Some(true) => {}
                None => return Err(protocol("List Orders without has_next")),
            }
            cursor = v["cursor"]
                .as_str()
                .filter(|c| !c.is_empty())
                .ok_or_else(|| protocol("has_next without cursor"))?
                .to_string();
            if !cursor
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(protocol("cursor is not URL-safe"));
            }
        }
        Err(protocol(
            "order not in the first pages of List Orders: absence cannot be proven",
        ))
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
                "/api/v3/brokerage/key_permissions",
                "",
                "",
                receipts,
            )
            .await?;
        key_verification(&self.read(&req).await?, checked_at)
    }
}
