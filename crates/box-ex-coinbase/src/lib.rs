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
//! side, order_configuration}`; the configuration's name carries the time in force, so a limit order must
//! name one ([`order_configuration`]):
//!
//! | order | configuration |
//! |---|---|
//! | market (none or IOC) | `market_market_ioc {base_size}` |
//! | limit GTC, post-only | `limit_limit_gtc {base_size, limit_price, post_only}` |
//! | limit IOC | `sor_limit_ioc {base_size, limit_price}` |
//! | limit FOK | `limit_limit_fok {base_size, limit_price}` |
//! | stop-limit GTC | `stop_limit_stop_limit_gtc {base_size, limit_price, stop_price, stop_direction}` |
//!
//! Everything else is refused: a stop without a limit price (Coinbase has none), a market FOK (perpetuals
//! only), take-profit and stop-loss legs (both legs of Coinbase's attached bracket are limit orders, not
//! market orders), any margin mode but cash. Sources:
//! <https://docs.cdp.coinbase.com/api-reference/advanced-trade-api/rest-api/orders/create-order>,
//! <https://docs.cdp.coinbase.com/coinbase-app/advanced-trade-apis/guides/orders>.
//!
//! **Cancel:** `orders/batch_cancel` with exactly one id; the answer is that id's own result. It names no product, so the
//! order is read first and the cancel leaves only if it is on the plan's product. **Amend:**
//! `orders/edit` with the whole new size and price, planned like a new limit order of that size and price; Coinbase
//! edits good-till-cancelled limit orders only, so [`ExchangeAdapter::order_size`] refuses any other. Both
//! are only taken on by that answer; whether they are in force is read from the order itself
//! ([`ExchangeAdapter::change_status`]).
//!
//! **Fills:** `orders/historical/fills`, every page. A fill carries no client order id, so it is read from
//! the fills' orders, many per request.
//!
//! **Reference (§56.6):** public `/api/v3/brokerage/market/products/{id}` `price` (last trade).
//! **Rules (§57.5):** the same product's `price_increment` (tick), `base_increment` (lot),
//! `base_min_size`, `quote_currency_id`, status `online`; cached per boot. **Status (§23.4, §52.6):**
//! List Orders has no client-order-id filter, so the adapter pages `orders/historical/batch` for the
//! product and matches `client_order_id`; `NotFound` only when every page was read without it.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use box_ex_core::adapter::{
    check_exchange_order_id, try_plan, ContractKind, Fill, InstrumentRules, LeverageMode,
    OrderPlan, OrderState, OrderStatus, OrderTerms, Prepared, Sent,
};
use box_ex_core::client_id::{client_order_id, ClientIdForm};
use box_ex_core::decimal::{self, plain};
use box_ex_core::error::{malformed, protocol, AdapterError};
use box_ex_core::host::Tighten;
use box_ex_core::ports::{
    self, Account, ExchangeHttp, HttpError, HttpRequest, KeyKind, KmsReceipt, KmsSigner,
};
use box_ex_core::{new_client_nonce, ExchangeAdapter, HttpResponse, Instrument, RulesCache};
use pb_formats::keys::KeyVerification;
use pb_formats::order::{
    ChangeAction, MarginMode, OrderChange, OrderIdKind, OrderRequest, TimeInForce, TriggerDirection,
};
use pb_formats::{Exchange, UnixMillis};
use rust_decimal::Decimal as D;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// Categories this adapter trades (FORMATS §61.7).
pub const CATEGORIES: &[&str] = &["spot"];

const ORDERS: &str = "/api/v3/brokerage/orders";
const CANCEL: &str = "/api/v3/brokerage/orders/batch_cancel";
const EDIT: &str = "/api/v3/brokerage/orders/edit";
const LIST: &str = "/api/v3/brokerage/orders/historical/batch";
const FILLS: &str = "/api/v3/brokerage/orders/historical/fills";
const KEY_PERMISSIONS: &str = "/api/v3/brokerage/key_permissions";

/// Every signed request this adapter can make: method and path. Anything else is refused before it is signed.
pub const ENDPOINTS: &[(&str, &str)] = &[
    ("POST", ORDERS),
    ("POST", CANCEL),
    ("POST", EDIT),
    ("GET", LIST),
    ("GET", FILLS),
    ("GET", KEY_PERMISSIONS),
];

/// The only unsigned request: GET this path followed by a product id.
pub const PUBLIC_PRODUCT: &str = "/api/v3/brokerage/market/products/";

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

/// `failure_reason` values of a cancel that mean it was not taken on ("Invalid permissions", "Invalid product id",
/// "Invalid FCM trading session":
/// <https://docs.cdp.coinbase.com/api-reference/advanced-trade-api/rest-api/orders/cancel-order>). The others are
/// internal errors, an earlier cancel still running, a replacement in progress or a filled order: the order says.
pub const DEFINITE_CANCEL_FAILURES: &[&str] = &[
    "NOT_ALLOWED_TO_CANCEL",
    "INVALID_CANCEL_PRODUCT_ID",
    "INVALID_CANCEL_FCM_TRADING_SESSION",
];

/// `edit_failure_reason` values that mean the order was left as it was
/// (<https://docs.cdp.coinbase.com/api-reference/advanced-trade-api/rest-api/orders/edit-order>). Deliberately absent,
/// so unknown: UNKNOWN_EDIT_ORDER_FAILURE_REASON, COMMANDER_REJECTED_EDIT_ORDER (unspecific),
/// ORDER_IS_ALREADY_BEING_REPLACED, EDIT_REQUEST_EQUAL_TO_ORIGINAL_REQUEST (the order already has this size and
/// price), and every value not listed.
pub const DEFINITE_EDIT_FAILURES: &[&str] = &[
    "CANNOT_EDIT_TO_BELOW_FILLED_SIZE",
    "ORDER_NOT_FOUND",
    "ONLY_LIMIT_ORDER_EDITS_SUPPORTED",
    "INVALID_EDITED_SIZE",
    "INVALID_EDITED_PRICE",
    "ONLY_OPEN_ORDERS_CAN_BE_EDITED",
    "SIZE_IN_QUOTE_EDITS_NOT_ALLOWED",
    "PORTFOLIO_NOT_ALLOWED_FOR_EDITS",
    "CANNOT_EDIT_ORDER_PENDING_CANCEL",
    "CANNOT_EDIT_TRIGGERED_ORDER",
    "ORDER_EDIT_ORDER_TYPE_NOT_SUPPORTED",
    "EXCEEDED_MAX_ALLOWED_EDIT_REQUEST_COUNT",
];

/// Why a cancel was refused without being sent: what the read before it said.
pub const CANCEL_OTHER: &str = "cancel_refused_order_is_on_another_instrument";
pub const CANCEL_NO_ORDER: &str = "cancel_refused_no_such_order_on_this_instrument";
pub const CANCEL_UNREAD: &str = "cancel_refused_order_could_not_be_read";

/// List Orders page size and the most pages read before giving up on proving absence.
const PAGE: usize = 1000;
const MAX_PAGES: usize = 10;

/// List Fills page size (Coinbase's default; it documents no maximum) and the most pages read.
const FILL_PAGE: usize = 100;
const MAX_FILL_PAGES: usize = 50;

/// Orders looked up by id per request, and the most such requests for one list of fills.
const ID_CHUNK: usize = 50;
const MAX_ID_REQUESTS: usize = 20;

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
    /// What the exchange's signed integration makes stricter here.
    tighten: Tighten,
    rules: RulesCache<InstrumentRules>,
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
        // `exp` ends the time in which Coinbase takes the request, so an integration's receive window shortens it.
        let in_code = JWT_LIFETIME_S.unsigned_abs() * 1000;
        let lifetime = i64::try_from(self.tighten.recv_window_ms(in_code) / 1000).unwrap_or(0);
        let header =
            json!({"alg": alg, "kid": account.api_key, "nonce": new_client_nonce(), "typ": "JWT"});
        let claims = json!({
            "iss": "cdp", "sub": account.api_key, "nbf": nbf, "exp": nbf + lifetime,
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
        if !ENDPOINTS.contains(&(method, path)) {
            return Err(malformed("not a request this adapter makes"));
        }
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

    /// `i` is parsed, so its native symbol holds no character that could change the path.
    fn product(&self, i: &Instrument) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: format!("{}{PUBLIC_PRODUCT}{}", self.base_url, i.native),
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
        self.rules
            .get_or_read(&i.qualified(), self.read_rules(i))
            .await
    }

    /// [`Self::rules`] straight from the exchange.
    async fn read_rules(&self, i: &Instrument) -> Result<InstrumentRules, AdapterError> {
        let key = i.qualified();
        let p = match self.read(&self.product(i)).await {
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
        Ok(r)
    }

    /// The orders with these exchange order ids, in one request: each at most once, and none that was not asked for.
    /// An id Coinbase lists no order for is missing from the answer.
    async fn orders_by_id(
        &self,
        account: &Account,
        ids: &[String],
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<BTreeMap<String, Value>, AdapterError> {
        let mut q = String::new();
        for id in ids {
            check_exchange_order_id(id)?;
            q.push_str(&format!("order_ids={id}&"));
        }
        q.push_str(&format!("limit={ID_CHUNK}"));
        let req = self.signed(account, "GET", LIST, &q, "", receipts).await?;
        listed(&self.read(&req).await?, ids)
    }

    /// Whether the order `id` is on the product `look` (from [`cancel_look`]) asks about. Err: why its cancel is not sent.
    async fn check_cancel(&self, look: &HttpRequest, id: &str) -> Result<(), &'static str> {
        let product = look
            .url
            .strip_prefix(self.base_url.as_str())
            .and_then(|u| u.strip_prefix(LIST))
            .and_then(|u| u.strip_prefix("?product_ids="))
            .and_then(|q| q.split_once('&'))
            .map(|(product, _)| product)
            .filter(|p| look.method == "GET" && look.url.ends_with(&cancel_look(p, id)))
            .ok_or("unexpected_request")?;
        let orders = self
            .read(look)
            .await
            .and_then(|v| listed(&v, &[id.to_string()]))
            .map_err(|_| CANCEL_UNREAD)?;
        let o = orders.get(id).ok_or(CANCEL_NO_ORDER)?;
        match o["product_id"].as_str() {
            Some(p) if p == product => Ok(()),
            Some(_) => Err(CANCEL_OTHER),
            None => Err(CANCEL_UNREAD),
        }
    }

    /// The order that `plan` changes, as Coinbase holds it now; None: Coinbase lists no such order.
    async fn changed_order(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Option<Value>, AdapterError> {
        let id = &plan
            .change
            .as_ref()
            .ok_or_else(|| malformed("not a cancel or an amend"))?
            .exchange_order_id;
        let mut orders = self
            .orders_by_id(account, std::slice::from_ref(id), receipts)
            .await?;
        let Some(o) = orders.remove(id) else {
            return Ok(None);
        };
        if o["product_id"] != plan.instrument.native.as_str() {
            return Err(protocol("the order is for another product"));
        }
        Ok(Some(o))
    }
}

/// The query of the read before a cancel: the order `id`, on this product.
fn cancel_look(product: &str, id: &str) -> String {
    format!("product_ids={product}&order_ids={id}&limit={ID_CHUNK}")
}

/// The orders of a List Orders answer to a request for `ids`, by id.
fn listed(v: &Value, ids: &[String]) -> Result<BTreeMap<String, Value>, AdapterError> {
    nothing_withheld(v)?;
    if v["has_next"].as_bool() != Some(false) {
        return Err(protocol("List Orders by id is not one complete page"));
    }
    let orders = v["orders"]
        .as_array()
        .ok_or_else(|| protocol("List Orders without orders"))?;
    let mut out = BTreeMap::new();
    for o in orders {
        let id = o["order_id"].as_str().unwrap_or("");
        if !ids.iter().any(|i| i == id) || out.insert(id.to_string(), o.clone()).is_some() {
            return Err(protocol("List Orders by id answered with another order"));
        }
    }
    Ok(out)
}

/// The `order_configuration` for a new order, exactly as planned, or a refusal: nothing is filled in or left out.
/// <https://docs.cdp.coinbase.com/api-reference/advanced-trade-api/rest-api/orders/create-order>
pub fn order_configuration(plan: &OrderPlan) -> Result<Value, AdapterError> {
    let t = &plan.terms;
    if t.margin_mode.is_some_and(|m| m != MarginMode::Cash) {
        return Err(malformed("margin_mode: Coinbase spot orders are cash only"));
    }
    // Coinbase's only form, the attached `trigger_bracket_gtc`, takes its profit with a limit order at the price, and
    // its stop "with a limit price 5% higher for BUYS and 5% lower for SELLS": neither closes at the market.
    if t.take_profit.is_some() {
        return Err(malformed(
            "take_profit: Coinbase has no take-profit that closes at the market",
        ));
    }
    if t.stop_loss.is_some() {
        return Err(malformed(
            "stop_loss: Coinbase has no stop-loss that closes at the market",
        ));
    }
    let size = plain(plan.qty);
    let Some(price) = plan.limit_price.map(plain) else {
        if t.trigger.is_some() {
            return Err(malformed(
                "trigger: Coinbase has no stop order without a limit price",
            ));
        }
        return match t.time_in_force {
            None | Some(TimeInForce::Ioc) => Ok(json!({"market_market_ioc": {"base_size": size}})),
            Some(_) => Err(malformed(
                "time_in_force: a Coinbase spot market order is ioc only",
            )),
        };
    };
    let Some(tif) = t.time_in_force else {
        return Err(malformed(
            "time_in_force: a Coinbase limit order needs one: gtc, ioc, fok or post_only",
        ));
    };
    if let Some((stop, direction)) = t.trigger {
        if tif != TimeInForce::Gtc {
            return Err(malformed(
                "time_in_force: a Coinbase stop-limit order is gtc only",
            ));
        }
        let direction = match direction {
            Some(TriggerDirection::Up) => "STOP_DIRECTION_STOP_UP",
            Some(TriggerDirection::Down) => "STOP_DIRECTION_STOP_DOWN",
            None => {
                return Err(malformed(
                    "trigger.direction: a Coinbase stop-limit order needs one",
                ))
            }
        };
        return Ok(json!({"stop_limit_stop_limit_gtc": {
            "base_size": size,
            "limit_price": price,
            "stop_price": plain(stop),
            "stop_direction": direction,
        }}));
    }
    Ok(match tif {
        TimeInForce::Gtc => {
            json!({"limit_limit_gtc": {"base_size": size, "limit_price": price, "post_only": false}})
        }
        TimeInForce::PostOnly => {
            json!({"limit_limit_gtc": {"base_size": size, "limit_price": price, "post_only": true}})
        }
        TimeInForce::Ioc => json!({"sor_limit_ioc": {"base_size": size, "limit_price": price}}),
        TimeInForce::Fok => json!({"limit_limit_fok": {"base_size": size, "limit_price": price}}),
    })
}

const CHANGE_ONLY: &str = "a cancel or an amend carries only the order's id, size and price";
const AMEND_KIND: &str = "kind: Coinbase amends gtc limit orders, not waiting stop-limit orders";

/// What can be refused about an amend before anything is read.
fn check_amend(order: &OrderRequest, c: &OrderChange) -> Result<(), AdapterError> {
    if c.action != ChangeAction::Amend {
        return Err(malformed("a cancel is not planned like an order"));
    }
    let more = order.leverage.is_some()
        || order.reduce_only
        || order.time_in_force.is_some()
        || order.margin_mode.is_some()
        || order.trigger.is_some()
        || order.take_profit.is_some()
        || order.stop_loss.is_some();
    if more {
        return Err(malformed(CHANGE_ONLY));
    }
    if c.kind != OrderIdKind::Order {
        return Err(malformed(AMEND_KIND));
    }
    check_exchange_order_id(&c.exchange_order_id)
}

/// The path and body of a cancel or an amend.
fn change_request(
    plan: &OrderPlan,
    c: &OrderChange,
) -> Result<(&'static str, Value), AdapterError> {
    check_exchange_order_id(&c.exchange_order_id)?;
    if plan.terms != OrderTerms::default() {
        return Err(malformed(CHANGE_ONLY));
    }
    match (c.action, plan.limit_price) {
        // Coinbase keeps waiting stop-limit orders with all others: one cancel for both kinds.
        (ChangeAction::Cancel, None) if plan.qty == D::ZERO => {
            Ok((CANCEL, json!({"order_ids": [c.exchange_order_id]})))
        }
        // "Only limit order types, with time in force type of good-till-cancelled can be edited":
        // https://coinbase.github.io/coinbase-advanced-py/coinbase.rest.html. What an edit without a stop price does to
        // a waiting stop-limit order is not documented.
        (ChangeAction::Amend, _) if c.kind != OrderIdKind::Order => Err(malformed(AMEND_KIND)),
        (ChangeAction::Amend, Some(price)) if plan.qty > D::ZERO => Ok((
            EDIT,
            json!({"order_id": c.exchange_order_id, "size": plain(plan.qty), "price": plain(price)}),
        )),
        _ => Err(malformed("not a whole cancel or amend")),
    }
}

/// Coinbase can answer a history request without the data it holds, asking for a second-factor token
/// (`proof_token_required`): such a list proves nothing.
fn nothing_withheld(v: &Value) -> Result<(), AdapterError> {
    match &v["proof_token_required"] {
        Value::Null | Value::Bool(false) => Ok(()),
        _ => Err(protocol(
            "the answer is withheld: a proof token is required",
        )),
    }
}

/// A paging cursor, which goes into the next URL.
fn url_safe(cursor: &str) -> Result<(), AdapterError> {
    cursor
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        .then_some(())
        .ok_or_else(|| protocol("cursor is not URL-safe"))
}

/// The whole size and the price of a good-till-cancelled limit order now: those of its latest accepted edit
/// (`edit_history`, the latest 5), or of its configuration if it was never edited. None: another kind of order.
fn terms_now(o: &Value) -> Result<Option<(D, D)>, AdapterError> {
    let c = &o["order_configuration"]["limit_limit_gtc"];
    if !c.is_object() {
        return Ok(None);
    }
    let edits: &[Value] = match &o["edit_history"] {
        Value::Null => &[],
        Value::Array(a) => a,
        _ => return Err(protocol("edit_history is not a list")),
    };
    let mut latest: Option<(UnixMillis, &Value)> = None;
    for e in edits {
        let at = e["replace_accept_timestamp"]
            .as_str()
            .and_then(rfc3339_ms)
            .ok_or_else(|| protocol("edit without its time"))?;
        match latest {
            Some((t, _)) if t > at => {}
            _ => latest = Some((at, e)),
        }
    }
    let (size, price) = match latest {
        Some((_, e)) => (&e["size"], &e["price"]),
        None => (&c["base_size"], &c["limit_price"]),
    };
    let number = |v: &Value| {
        v.as_str()
            .and_then(|s| decimal::positive_str(s, "order").ok())
            .ok_or_else(|| protocol("order without a readable size and price"))
    };
    Ok(Some((number(size)?, number(price)?)))
}

/// Whether Coinbase is still working on an edit of the order.
fn edit_running(o: &Value) -> bool {
    let pending = &o["current_pending_replace"];
    o["status"] == "EDIT_QUEUED"
        || ["price", "size"]
            .iter()
            .any(|k| pending[*k].as_str().is_some_and(|s| !s.is_empty()))
}

/// Days since 1970-01-01 of a date in the Gregorian calendar.
fn days_of(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// The date `days` after 1970-01-01: year, month, day.
fn date_of(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, doy - (153 * mp + 2) / 5 + 1)
}

/// Unix seconds as `2021-05-31T09:59:59Z`.
pub fn rfc3339(secs: i64) -> String {
    let (y, m, d) = date_of(secs.div_euclid(86_400));
    let s = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

/// The Unix milliseconds of `2021-05-31T09:59:59[.fraction]Z` (the form Coinbase answers with); anything else is
/// `None`.
pub fn rfc3339_ms(s: &str) -> Option<UnixMillis> {
    let b = s.as_bytes();
    let shape = b.len() >= 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[b.len() - 1] == b'Z';
    if !shape {
        return None;
    }
    let digits = |r: std::ops::Range<usize>| -> Option<i64> {
        let part = &b[r];
        part.iter()
            .all(u8::is_ascii_digit)
            .then(|| part.iter().fold(0, |n, c| n * 10 + i64::from(c - b'0')))
    };
    let (y, m, d) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let (hh, mm, ss) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);
    let days = days_of(y, m, d);
    if !(1..=12).contains(&m) || date_of(days) != (y, m, d) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let fraction = &b[19..b.len() - 1];
    let ms = match fraction.split_first() {
        None => 0,
        Some((b'.', f)) if (1..=9).contains(&f.len()) && f.iter().all(u8::is_ascii_digit) => (0..3)
            .fold(0, |n, i| {
                n * 10 + f.get(i).map_or(0, |c| i64::from(c - b'0'))
            }),
        Some(_) => return None,
    };
    Some((days * 86_400 + hh * 3600 + mm * 60 + ss) * 1000 + ms)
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
    let (status, v) = match answer_of(resp) {
        Ok(a) => a,
        Err(s) => return s,
    };
    if v.as_ref().is_some_and(mentions_duplicate) {
        return Sent::Unknown;
    }
    match (status, v) {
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
        (status, v) => refused_http(status, v.as_ref()),
    }
}

/// An answer other than 200: refused before any processing, or unknown.
fn refused_http(status: u16, v: Option<&Value>) -> Sent {
    match (status, v) {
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

/// How the answer to a cancel of the order `id` maps: only its own result counts, and `success` says the cancel was
/// taken on, not that the order is gone.
pub fn cancel_sent_of(resp: Result<HttpResponse, HttpError>, id: &str) -> Sent {
    let (status, v) = match answer_of(resp) {
        Ok(a) => a,
        Err(s) => return s,
    };
    let (200, Some(v)) = (status, &v) else {
        return refused_http(status, v.as_ref());
    };
    let Some([r]) = v["results"].as_array().map(Vec::as_slice) else {
        return Sent::Unknown;
    };
    if r["order_id"] != id {
        return Sent::Unknown;
    }
    match (r["success"].as_bool(), r["failure_reason"].as_str()) {
        (Some(true), None | Some("" | "UNKNOWN_CANCEL_FAILURE_REASON")) => Sent::Accepted {
            exchange_order_id: id.to_string(),
        },
        (Some(false), Some(e)) if DEFINITE_CANCEL_FAILURES.contains(&e) => Sent::Rejected {
            code: e.to_string(),
        },
        _ => Sent::Unknown,
    }
}

/// How the answer to an edit of the order `id` maps. Rejected only if every error it names is a definite one.
pub fn edit_sent_of(resp: Result<HttpResponse, HttpError>, id: &str) -> Sent {
    edit_outcome(resp, id, &Tighten::default())
}

fn edit_outcome(resp: Result<HttpResponse, HttpError>, id: &str, tighten: &Tighten) -> Sent {
    let (status, v) = match answer_of(resp) {
        Ok(a) => a,
        Err(s) => return s,
    };
    let (200, Some(v)) = (status, &v) else {
        return refused_http(status, v.as_ref());
    };
    let errors: &[Value] = match &v["errors"] {
        Value::Null => &[],
        Value::Array(a) => a,
        _ => return Sent::Unknown,
    };
    let reason = |e: &Value| e["edit_failure_reason"].as_str().unwrap_or("").to_string();
    match (v["success"].as_bool(), errors) {
        (Some(true), []) => Sent::Accepted {
            exchange_order_id: id.to_string(),
        },
        (Some(false), [first, ..])
            if errors.iter().map(reason).all(|e| {
                let in_code = DEFINITE_EDIT_FAILURES.contains(&e.as_str());
                tighten.is_definite_refusal(&e, in_code)
            }) =>
        {
            Sent::Rejected {
                code: reason(first),
            }
        }
        _ => Sent::Unknown,
    }
}

/// The status and JSON of an answer, or how the send ended without one.
fn answer_of(resp: Result<HttpResponse, HttpError>) -> Result<(u16, Option<Value>), Sent> {
    match resp {
        Ok(r) => Ok((r.status, serde_json::from_slice(&r.body).ok())),
        Err(HttpError::NotSent(reason)) => Err(Sent::NotSent { reason }),
        Err(HttpError::MaybeSent(_)) => Err(Sent::Unknown),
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
        self.tighten.settle_window(SETTLE_WINDOW)
    }

    fn client_order_id(&self, request_id: &str) -> Result<String, AdapterError> {
        client_order_id(request_id, ClientIdForm::CanonicalUuid)
    }

    async fn reference_price(&self, symbol: &str) -> Result<D, AdapterError> {
        let i = self.instrument(symbol)?;
        let p = self.read(&self.product(&i)).await?;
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
        if let Some(c) = &order.change {
            check_amend(order, c)?;
        }
        // An amend is planned like a new order of its size and price.
        let new = OrderRequest {
            change: None,
            ..order.clone()
        };
        let mut plan = self
            .rules
            .plan(&i.qualified(), self.read_rules(&i), |rules| {
                try_plan(&new, i.clone(), cid.clone(), rules, reference, band_bps)
            })
            .await?;
        // Refused here, with its reason, rather than when it is signed.
        match &order.change {
            Some(c) => {
                plan.change = Some(c.clone());
                change_request(&plan, c)?;
            }
            None => {
                order_configuration(&plan)?;
            }
        }
        Ok(plan)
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
        let (path, body) = match &plan.change {
            Some(c) => change_request(plan, c)?,
            None => (
                ORDERS,
                json!({
                    "client_order_id": plan.client_order_id,
                    "product_id": i.native,
                    "side": if plan.buy { "BUY" } else { "SELL" },
                    "order_configuration": order_configuration(plan)?,
                }),
            ),
        };
        let mut requests = vec![];
        if let Some(c) = plan.change.as_ref().filter(|_| path == CANCEL) {
            let q = cancel_look(&i.native, &c.exchange_order_id);
            requests.push(self.signed(account, "GET", LIST, &q, "", receipts).await?);
        }
        requests.push(
            self.signed(account, "POST", path, "", &body.to_string(), receipts)
                .await?,
        );
        Ok(Prepared {
            client_order_id: plan.client_order_id.clone(),
            requests,
        })
    }

    async fn send(&self, prepared: &Prepared) -> Sent {
        let refused = |code: &str| Sent::Rejected { code: code.into() };
        // Only a cancel is two requests: the read of its order, then the cancel.
        let (look, req) = match &prepared.requests[..] {
            [req] => (None, req),
            [look, req] if req.url.ends_with(CANCEL) => (Some(look), req),
            _ => return refused("unexpected_request_count"),
        };
        // Cancels and edits answer for the order their own body names.
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let path = req.url.strip_prefix(self.base_url.as_str()).unwrap_or("");
        match (req.method.as_str(), path) {
            ("POST", ORDERS) => self.tighten.outcome(sent_of(self.http.send(req).await)),
            ("POST", CANCEL) => match (look, body["order_ids"][0].as_str()) {
                (Some(look), Some(id)) => {
                    if let Err(why) = self.check_cancel(look, id).await {
                        return refused(why);
                    }
                    let sent = cancel_sent_of(self.http.send(req).await, id);
                    self.tighten.outcome(sent)
                }
                _ => refused("unexpected_request"),
            },
            ("POST", EDIT) => match body["order_id"].as_str() {
                Some(id) => {
                    let sent = edit_outcome(self.http.send(req).await, id, &self.tighten);
                    self.tighten.outcome(sent)
                }
                None => refused("unexpected_request"),
            },
            _ => refused("unexpected_request"),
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
        let mut cursor = String::new();
        for _ in 0..MAX_PAGES {
            let mut q = format!("product_ids={}&limit={PAGE}", i.native);
            if !cursor.is_empty() {
                q.push_str(&format!("&cursor={cursor}"));
            }
            let req = self.signed(account, "GET", LIST, &q, "", receipts).await?;
            let v = self.read(&req).await?;
            nothing_withheld(&v)?;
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
            url_safe(&cursor)?;
        }
        Err(protocol(
            "order not in the first pages of List Orders: absence cannot be proven",
        ))
    }

    async fn order_size(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<D, AdapterError> {
        if !plan
            .change
            .as_ref()
            .is_some_and(|c| c.action == ChangeAction::Amend)
        {
            return Err(malformed("not an amend"));
        }
        let o = self
            .changed_order(account, plan, receipts)
            .await?
            .ok_or_else(|| malformed("Coinbase lists no such order"))?;
        if o["status"] != "OPEN" || o["pending_cancel"] == true || edit_running(&o) {
            return Err(malformed(
                "the order is not open, or a change of it is running",
            ));
        }
        if o["size_in_quote"] == true {
            return Err(malformed("the order's size is an amount of money"));
        }
        // Whatever kind the request names: an edit can't say what becomes of a stop price.
        let (size, _) = terms_now(&o)?.ok_or_else(|| malformed(AMEND_KIND))?;
        Ok(size)
    }

    async fn change_status(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<OrderStatus, AdapterError> {
        let c = plan
            .change
            .as_ref()
            .ok_or_else(|| malformed("not a cancel or an amend"))?;
        let id = &c.exchange_order_id;
        let Some(o) = self.changed_order(account, plan, receipts).await? else {
            return Ok(OrderStatus::NotFound);
        };
        let st = o["status"].as_str().unwrap_or("");
        let state = state_of(st).ok_or_else(|| protocol(format!("unknown status {st:?}")))?;
        let open = state == OrderState::Open;
        let found = |state| OrderStatus::Found {
            exchange_order_id: id.clone(),
            state,
        };
        // Neither done nor refused yet: asked again.
        let running = |what: &str| AdapterError::ExchangeUnavailable(format!("{what} is running"));
        match c.action {
            ChangeAction::Cancel if !open => Ok(found(match state {
                // The order is gone, which is all a cancel asks for.
                OrderState::Rejected { .. } => OrderState::Closed,
                s => s,
            })),
            ChangeAction::Cancel if st == "CANCEL_QUEUED" || o["pending_cancel"] == true => {
                Err(running("the cancel"))
            }
            ChangeAction::Cancel => Ok(OrderStatus::NotFound),
            ChangeAction::Amend => {
                let price = plan
                    .limit_price
                    .ok_or_else(|| malformed("an amend needs its price"))?;
                if terms_now(&o)? == Some((plan.qty, price)) {
                    return Ok(found(state));
                }
                if open && edit_running(&o) {
                    return Err(running("the edit"));
                }
                Ok(OrderStatus::NotFound)
            }
        }
    }

    async fn fills_since(
        &self,
        account: &Account,
        since: UnixMillis,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Vec<Fill>, AdapterError> {
        if since < 0 {
            return Err(malformed("fills since before 1970"));
        }
        // Coinbase returns fills after this time, not at it: ask from a second earlier and drop what is older.
        let start = rfc3339((since.div_euclid(1000) - 1).max(0));
        // Exchange order id and time of every fill.
        let mut fills: Vec<(String, UnixMillis)> = vec![];
        let mut cursor = String::new();
        let mut complete = false;
        for _ in 0..MAX_FILL_PAGES {
            let mut q =
                format!("product_types=SPOT&start_sequence_timestamp={start}&limit={FILL_PAGE}");
            if !cursor.is_empty() {
                q.push_str(&format!("&cursor={cursor}"));
            }
            let req = self.signed(account, "GET", FILLS, &q, "", receipts).await?;
            let v = self.read(&req).await?;
            nothing_withheld(&v)?;
            let page = v["fills"]
                .as_array()
                .ok_or_else(|| protocol("List Fills without fills"))?;
            for f in page {
                let id = f["order_id"]
                    .as_str()
                    .filter(|id| check_exchange_order_id(id).is_ok())
                    .ok_or_else(|| protocol("fill without a plain order_id"))?;
                let at = f["trade_time"]
                    .as_str()
                    .and_then(rfc3339_ms)
                    .ok_or_else(|| protocol("fill without a readable trade_time"))?;
                if at >= since {
                    fills.push((id.to_string(), at));
                }
            }
            // There is no has_next: an empty cursor, or a page with nothing on it, ends the list.
            let next = v["cursor"]
                .as_str()
                .ok_or_else(|| protocol("List Fills without cursor"))?;
            if page.is_empty() || next.is_empty() {
                complete = true;
                break;
            }
            url_safe(next)?;
            if next == cursor {
                return Err(protocol("List Fills repeats its cursor"));
            }
            cursor = next.to_string();
        }
        if !complete {
            return Err(protocol("more fills than are read"));
        }
        let ids: BTreeSet<&String> = fills.iter().map(|(id, _)| id).collect();
        let ids: Vec<String> = ids.into_iter().cloned().collect();
        if ids.len() > ID_CHUNK * MAX_ID_REQUESTS {
            return Err(protocol("fills of more orders than are looked up"));
        }
        let mut client_ids = BTreeMap::new();
        for chunk in ids.chunks(ID_CHUNK) {
            let orders = self.orders_by_id(account, chunk, receipts).await?;
            for id in chunk {
                let cid = orders
                    .get(id)
                    .and_then(|o| o["client_order_id"].as_str())
                    .ok_or_else(|| protocol("a filled order's client_order_id can't be read"))?;
                client_ids.insert(id.clone(), cid.to_string());
            }
        }
        Ok(fills
            .into_iter()
            .map(|(id, at)| Fill {
                client_order_id: client_ids.get(&id).cloned().unwrap_or_default(),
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
            .signed(account, "GET", KEY_PERMISSIONS, "", "", receipts)
            .await?;
        let v = self.read(&req).await?;
        let report = key_verification(&v, checked_at)?;
        let held = v.as_object().into_iter().flatten();
        let held = held.filter(|(_, on)| **on != Value::Bool(false));
        Ok(self.tighten.key_check(held.map(|(k, _)| k), report))
    }
}
