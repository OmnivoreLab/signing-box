//! box-ex-deribit — Deribit futures for the box gate (FORMATS §23, §52, §56, §57, §61). Ported from the
//! Go reference `caphub-exchange-signer/internal/exchange/deribit` (instrument names, order params,
//! scope parsing) and its definite-refusal list (`exchange.go` `deribitDefinite`), with Deribit's docs
//! (docs.deribit.com: authentication, private/buy, get_order_state_by_label, errors) where the box
//! differs: the key lives in KMS, so requests are signed (`deri-hmac-sha256`), never authenticated by
//! sending the secret (`client_credentials`, which the Go reference uses).
//!
//! **Categories (FORMATS §57.4, §61.7):** `future:` + Deribit's instrument name: perpetuals and dated
//! futures (`future:BTC-PERPETUAL`, `future:BTC-27DEC26`, linear `future:BTC_USDC-PERPETUAL`). Options
//! and spot are not supported.
//!
//! **Signing:** `Authorization: deri-hmac-sha256 id=<client id>,ts=<ms>,sig=<hex>,nonce=<nonce>`, sig =
//! hex HMAC-SHA256 over `ts\nnonce\nMETHOD\nURI\nbody\n` (KMS `GenerateMac`). HMAC keys only (Deribit's
//! asymmetric keys need a token flow; not supported). The key check uses `public/auth`
//! `client_signature` (hex HMAC over `ts\nnonce\n`) to read the key's scope.
//!
//! **Orders:** JSON-RPC `private/buy` / `private/sell` `{instrument_name, amount, type: "limit", price,
//! time_in_force: immediate_or_cancel | good_til_cancelled, label: <32-hex client order id>,
//! valid_until, reduce_only}`. Inverse futures take `amount` in USD (the notional is that amount,
//! FORMATS §52.8); linear ones in the base coin. `valid_until` = signing time + 5 s: the matching engine
//! only starts on the order before then, which bounds the settle window. Deribit margin is account-wide
//! (cross): there is no per-instrument leverage to set (FORMATS §61.2, `LeverageMode::Account`).
//!
//! **Numbers:** Deribit sends prices and sizes as JSON numbers; their exact text is read (serde_json
//! [`field_text`]) and must be plain decimals.
//!
//! **Reference (§56.6):** `public/ticker` `mark_price`. **Rules (§57.5):** `public/get_instrument`
//! `tick_size`, `contract_size` (lot), `min_trade_amount`, kind `future`, `instrument_type` reversed /
//! linear, cached per boot. **Status (§23.4, §52.6):** `private/get_order_state_by_label` (orders closed
//! within the last 30 minutes), then `private/get_order_history_by_instrument` with `historical`; only
//! both lacking the label is `NotFound`.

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
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

/// Categories this adapter trades (FORMATS §61.7).
pub const CATEGORIES: &[&str] = &["future"];

/// `valid_until` = signing time + this: after it the matching engine does not start on the order
/// (private/buy docs). A request held longer is answered `timed_out` (treated as unknown).
pub const VALID_FOR_MS: i64 = 5_000;

/// Settle window (FORMATS §23.4, §57.6). Source: `valid_until` (above) bounds when an order can still
/// start: signing time (at most trusted now + 2 s, FORMATS §47) + 5 s, plus an 8 s margin for the
/// order-state query.
pub const SETTLE_WINDOW: Duration = Duration::from_secs(15);

/// JSON-RPC error codes that mean the order was definitely not placed: the Go reference's
/// `deribitDefinite` (source "RPC Error Codes", docs.deribit.com/articles/errors) without its
/// cancel-only codes (10004 order_not_found, 10010 already_closed, 10025 invalid_order_id, 10029
/// not_owner_of_order, 11008 already_filled, 11044 not_open_order). Deliberately absent, so unknown:
/// 10001 generic error, 10028 too_many_requests, 10040 retry, 10041 settlement_in_progress, 10047
/// matching_engine_queue_full, 11030 / 11031 unspecific, 11094 internal_server_error, 13028
/// temporarily_unavailable, 13032 non_unique_order_label, 13503 unavailable, 13888 timed_out, and
/// every code not listed.
pub const DEFINITE_REFUSALS: &[i64] = &[
    -32700, -32602, -32601, -32600, -32000, // JSON-RPC
    10000, 13004, 13009, 13021, 11042, // auth
    10002, 10003, 10005, 10006, 10007, 10009, 10011, 10012, 10013, 10014, 10015, 10016, 10017,
    10018, 10019, 10020, 10021, 10023, 10026, 10027, 10031, 10032, 10037, 10039, 10043, 11029,
    11043, 11049, 11050, 11054, 11055, 13020,
];

/// History page size for the status fallback (Deribit's maximum).
const HISTORY_PAGE: usize = 1000;

/// Exchange text in an error message: no control characters, at most 32 characters.
fn short(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(32).collect()
}

/// The raw text of `key`'s value in the JSON object `obj`, top level only. Deribit sends prices and
/// sizes as JSON numbers; serde_json (without features that would change number handling for the
/// whole workspace) parses them as f64, so their exact digits are read from the text. Callers have
/// already parsed `obj` with serde_json, so it is valid JSON. A key present twice → `None`.
pub fn field_text<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let b = obj.as_bytes();
    let mut i = 0;
    let ws = |i: &mut usize| {
        while *i < b.len() && b[*i].is_ascii_whitespace() {
            *i += 1;
        }
    };
    // Past one string starting at b[i] == '"'.
    let skip_string = |i: &mut usize| {
        *i += 1;
        while *i < b.len() && b[*i] != b'"' {
            *i += if b[*i] == b'\\' { 2 } else { 1 };
        }
        *i += 1;
    };
    ws(&mut i);
    if b.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    let mut found = None;
    loop {
        ws(&mut i);
        match b.get(i)? {
            b'}' => return found,
            b',' => {
                i += 1;
                continue;
            }
            b'"' => {}
            _ => return None,
        }
        let k0 = i + 1;
        skip_string(&mut i);
        let k = obj.get(k0..i.checked_sub(1)?)?;
        ws(&mut i);
        if b.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        ws(&mut i);
        let v0 = i;
        match b.get(i)? {
            b'"' => skip_string(&mut i),
            b'{' | b'[' => {
                let mut depth = 0usize;
                loop {
                    match b.get(i)? {
                        b'"' => {
                            skip_string(&mut i);
                            continue;
                        }
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => depth -= 1,
                        _ => {}
                    }
                    i += 1;
                    if depth == 0 {
                        break;
                    }
                }
            }
            _ => {
                while i < b.len()
                    && !matches!(b[i], b',' | b'}' | b']')
                    && !b[i].is_ascii_whitespace()
                {
                    i += 1;
                }
            }
        }
        if k == key {
            if found.is_some() {
                return None;
            }
            found = Some(obj.get(v0..i)?);
        }
    }
}

/// A numeric field's exact text as a decimal (plain digits only, never through f64).
fn exact(obj: &str, key: &str) -> Result<D, AdapterError> {
    let text = field_text(obj, key).ok_or_else(|| protocol(format!("answer without {key}")))?;
    decimal::parse_str(text)
        .map_err(|_| protocol(format!("{key} {:?} is not a plain decimal", short(text))))
}

/// A settlement currency as Deribit names them (the Go reference's `^[A-Z0-9]{2,10}$`): it goes into
/// signed query strings.
fn currency_ok(c: &str) -> bool {
    (2..=10).contains(&c.len())
        && c.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

#[derive(Clone)]
struct Info {
    rules: InstrumentRules,
    /// `currency` for the order-state lookups.
    currency: String,
    /// Whether new orders may go to it. An expired dated future stays readable, so its orders can still
    /// be resolved (FORMATS §23.5).
    active: bool,
}

pub struct Deribit<K, H> {
    kms: K,
    http: H,
    base_url: String,
    /// Request time comes from here (FORMATS §47: bounded by the trusted now).
    clock: std::sync::Arc<dyn box_ex_core::Clock>,
    info: Mutex<HashMap<String, Info>>,
}

impl<K: KmsSigner, H: ExchangeHttp> Deribit<K, H> {
    /// `base_url` e.g. `https://www.deribit.com`.
    pub fn new(kms: K, http: H, base_url: &str) -> Self {
        Deribit {
            kms,
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            clock: std::sync::Arc::new(box_ex_core::NoClock),
            info: Mutex::new(HashMap::new()),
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

    fn hmac_only(account: &Account) -> Result<(), AdapterError> {
        if account.key.kind() != KeyKind::Hmac {
            return Err(malformed("Deribit takes HMAC keys"));
        }
        Ok(())
    }

    /// A request signed with the `deri-hmac-sha256` header; `uri` (path + query) and `body` are sent
    /// exactly as signed.
    async fn signed(
        &self,
        account: &Account,
        method: &str,
        uri: &str,
        body: &str,
        ts: i64,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<HttpRequest, AdapterError> {
        Self::hmac_only(account)?;
        let nonce = new_client_nonce();
        let to_sign = format!("{ts}\n{nonce}\n{method}\n{uri}\n{body}\n");
        let sig = hex::encode(
            ports::mac_sha256(&self.kms, &account.key, to_sign.as_bytes(), receipts).await?,
        );
        let mut headers = vec![(
            "Authorization".to_string(),
            format!(
                "deri-hmac-sha256 id={},ts={ts},sig={sig},nonce={nonce}",
                account.api_key
            ),
        )];
        if method != "GET" {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        Ok(HttpRequest {
            method: method.to_string(),
            url: format!("{}{uri}", self.base_url),
            headers,
            body: body.as_bytes().to_vec(),
        })
    }

    fn public(&self, uri: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: format!("{}{uri}", self.base_url),
            headers: vec![],
            body: vec![],
        }
    }

    /// Sends a read and hands the body to `f` with the `result` text. A JSON-RPC error → `Exchange`;
    /// unreachable, 5xx, 429 or an unreadable answer → unavailable / protocol.
    async fn read<T>(
        &self,
        req: &HttpRequest,
        f: impl FnOnce(&str) -> Result<T, AdapterError>,
    ) -> Result<T, AdapterError> {
        let resp = self.http.send(req).await.map_err(|e| match e {
            HttpError::NotSent(m) | HttpError::MaybeSent(m) => AdapterError::ExchangeUnavailable(m),
        })?;
        if resp.status >= 500 || resp.status == 429 {
            return Err(AdapterError::ExchangeUnavailable(format!(
                "HTTP {}",
                resp.status
            )));
        }
        let text = std::str::from_utf8(&resp.body).map_err(|_| protocol("answer is not UTF-8"))?;
        let env: Value =
            serde_json::from_str(text).map_err(|_| protocol("answer is not JSON-RPC"))?;
        if !env["error"].is_null() {
            let code = env["error"]["code"]
                .as_i64()
                .ok_or_else(|| protocol("error without a numeric code"))?;
            let msg: String = env["error"]["message"]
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
        // A result counts only under HTTP 200 (a 4xx carrying one is not an answer we trust).
        if resp.status != 200 {
            return Err(protocol(format!(
                "HTTP {} without a JSON-RPC error",
                resp.status
            )));
        }
        f(field_text(text, "result").ok_or_else(|| protocol("answer without result"))?)
    }

    /// The instrument's rules and currency from `public/get_instrument`, cached per boot (§57.5).
    async fn info(&self, i: &Instrument) -> Result<Info, AdapterError> {
        let key = i.qualified();
        if let Some(x) = self
            .info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return Ok(x.clone());
        }
        let req = self.public(&format!(
            "/api/v2/public/get_instrument?instrument_name={}",
            i.native
        ));
        let got = self.read(&req, |text| {
            let x: Value =
                serde_json::from_str(text).map_err(|_| protocol("get_instrument result"))?;
            let s = |k: &str| {
                x[k].as_str()
                    .ok_or_else(|| protocol(format!("get_instrument without {k}")))
            };
            if s("instrument_name")? != i.native {
                return Err(protocol("get_instrument answered another instrument"));
            }
            let is_active = x["is_active"]
                .as_bool()
                .ok_or_else(|| protocol("get_instrument without is_active"))?;
            if s("kind")? != "future" {
                return Err(malformed(format!(
                    "{key} is not a future ({})",
                    short(s("kind")?)
                )));
            }
            let quote = s("quote_currency")?;
            let kind = match x["instrument_type"].as_str() {
                // Inverse: `amount` is USD, the notional is the amount (FORMATS §52.8).
                Some("reversed") if quote == "USD" => ContractKind::Inverse {
                    contract_usd: D::ONE,
                },
                Some("linear") => ContractKind::Linear {
                    quote: quote.to_string(),
                },
                other => {
                    return Err(protocol(format!(
                        "{key}: instrument_type {:?} / quote {:?}",
                        other.map(short),
                        short(quote)
                    )))
                }
            };
            let currency = s("settlement_currency")?;
            if !currency_ok(currency) {
                return Err(protocol(format!(
                    "settlement_currency {:?}",
                    short(currency)
                )));
            }
            let rules = InstrumentRules {
                tick: exact(text, "tick_size")?,
                lot_step: exact(text, "contract_size")?,
                min_qty: exact(text, "min_trade_amount")?,
                kind,
                leverage: LeverageMode::Account,
            };
            rules.validate()?;
            Ok(Info {
                rules,
                currency: currency.to_string(),
                active: is_active,
            })
        });
        let got = match got.await {
            Err(AdapterError::Exchange { code, .. }) if code == "-32602" || code == "13020" => {
                return Err(malformed(format!("Deribit lists no instrument {key}")))
            }
            other => other?,
        };
        self.info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, got.clone());
        Ok(got)
    }

    /// The instrument's rules (for `counted_notional`).
    pub async fn rules(&self, i: &Instrument) -> Result<InstrumentRules, AdapterError> {
        Ok(self.info(i).await?.rules)
    }
}

/// How an order answer maps (FORMATS §23.4, §57.3).
pub fn sent_of(resp: Result<HttpResponse, HttpError>) -> Sent {
    let resp = match resp {
        Ok(r) => r,
        Err(HttpError::NotSent(reason)) => return Sent::NotSent { reason },
        Err(HttpError::MaybeSent(_)) => return Sent::Unknown,
    };
    if resp.status >= 500 || resp.status == 429 {
        return Sent::Unknown;
    }
    let Ok(v) = serde_json::from_slice::<Value>(&resp.body) else {
        return Sent::Unknown;
    };
    if let Some(code) = v["error"]["code"].as_i64() {
        return if DEFINITE_REFUSALS.contains(&code) {
            Sent::Rejected {
                code: code.to_string(),
            }
        } else {
            Sent::Unknown
        };
    }
    match v["result"]["order"]["order_id"].as_str() {
        Some(id) if resp.status == 200 && !id.is_empty() => Sent::Accepted {
            exchange_order_id: id.to_string(),
        },
        _ => Sent::Unknown,
    }
}

fn state_of(state: &str) -> Option<OrderState> {
    Some(match state {
        "open" | "untriggered" => OrderState::Open,
        "filled" => OrderState::Filled,
        "cancelled" => OrderState::Closed,
        "rejected" => OrderState::Rejected {
            code: "rejected".into(),
        },
        _ => return None,
    })
}

/// The order with `label` in a list of Deribit orders, if any.
fn find_label(list: &[Value], label: &str) -> Result<Option<OrderStatus>, AdapterError> {
    let Some(o) = list.iter().find(|o| o["label"] == label) else {
        return Ok(None);
    };
    let id = o["order_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| protocol("order without order_id"))?;
    let st = o["order_state"].as_str().unwrap_or("");
    let state = state_of(st).ok_or_else(|| protocol(format!("unknown order_state {st:?}")))?;
    Ok(Some(OrderStatus::Found {
        exchange_order_id: id.to_string(),
        state,
    }))
}

/// What `public/auth` says about a key's scope (FORMATS §52.7; Go reference `ParseScope` /
/// `permissionsFrom`, policy.go): trade-only = `trade:read_write` and every
/// other functional scope `:read` or `:none`, except that `block_trade`, `block_rfq` and `custody` must be
/// `:none`; `account:read_write` (manages sub-accounts), `wallet:read_write` and any unknown entry fail
/// closed. `mainaccount` is informational (Go DESIGN "Decisions (24 Nov 2026)"). Withdrawals need
/// `wallet:read_write`. Deribit's IP allowlist is not readable with a
/// trade-only scope, so no IP data is reported (allowed, §52.7).
pub fn key_verification(
    scope: &str,
    checked_at: UnixMillis,
) -> Result<KeyVerification, AdapterError> {
    let grants: Vec<&str> = scope
        .split_whitespace()
        .filter(|s| {
            !(*s == "connection"
                || s.starts_with("session:")
                || s.starts_with("expires:")
                || s.starts_with("ip:"))
        })
        .collect();
    if grants.is_empty() {
        return Err(protocol("empty scope"));
    }
    let functional = |g: &str| {
        g.split_once(':').is_some_and(|(name, level)| {
            !name.is_empty()
                && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                && matches!(level, "read" | "read_write" | "none")
        })
    };
    let trade = grants.contains(&"trade:read_write");
    // Areas whose any access is outside trading (block trades, RFQs, custody).
    const NONE_ONLY: &[&str] = &["block_trade", "block_rfq", "custody"];
    let others_ok = grants
        .iter()
        .filter(|g| **g != "trade:read_write" && **g != "mainaccount")
        .all(|g| {
            functional(g)
                && !g.ends_with(":read_write")
                && g.split_once(':')
                    .is_some_and(|(area, level)| level == "none" || !NONE_ONLY.contains(&area))
        });
    // `mainaccount` marks the main account and grants nothing; any other unknown entry may grant
    // anything, withdrawals included.
    let withdraw = grants
        .iter()
        .any(|g| *g == "wallet:read_write" || (*g != "mainaccount" && !functional(g)));
    Ok(KeyVerification {
        source_ip_refused: false,
        trade_only: trade && others_ok,
        withdrawals_disabled: !withdraw,
        ip_restricted: None,
        ip_locked_to: vec![],
        checked_at,
    })
}

impl<K: KmsSigner, H: ExchangeHttp> ExchangeAdapter for Deribit<K, H> {
    fn exchange(&self) -> Exchange {
        Exchange::Deribit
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
        let req = self.public(&format!(
            "/api/v2/public/ticker?instrument_name={}",
            i.native
        ));
        self.read(&req, |text| {
            let t: Value = serde_json::from_str(text).map_err(|_| protocol("ticker result"))?;
            if t["instrument_name"] != i.native.as_str() {
                return Err(protocol("ticker for another instrument"));
            }
            let px = exact(text, "mark_price")?;
            if px <= D::ZERO {
                return Err(protocol("mark_price is not positive"));
            }
            Ok(px)
        })
        .await
    }

    async fn plan(
        &self,
        order: &OrderRequest,
        reference: D,
        band_bps: Option<u32>,
    ) -> Result<OrderPlan, AdapterError> {
        if order.exchange != Exchange::Deribit {
            return Err(malformed("order is not for Deribit"));
        }
        let i = self.instrument(&order.symbol)?;
        let cid = self.client_order_id(&order.request_id)?;
        let info = self.info(&i).await?;
        if !info.active {
            return Err(malformed(format!("{} is not active", i.qualified())));
        }
        let rules = info.rules;
        plan_order(order, i, cid, &rules, reference, band_bps)
    }

    async fn prepare(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Prepared, AdapterError> {
        let i = &plan.instrument;
        // The body is assembled as text (exact decimals as JSON numbers): re-check what goes into it.
        Instrument::parse(&i.qualified(), CATEGORIES)?;
        let cid_ok = plan.client_order_id.len() == 32
            && plan
                .client_order_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !cid_ok {
            return Err(malformed("client order id is not 32 lowercase hex digits"));
        }
        if plan.set_leverage.is_some() {
            return Err(malformed("Deribit has no per-instrument leverage to set"));
        }
        let ts = box_ex_core::request_time_ms(&*self.clock)?;
        let method = if plan.buy {
            "private/buy"
        } else {
            "private/sell"
        };
        let reduce = if plan.reduce_only {
            ",\"reduce_only\":true"
        } else {
            ""
        };
        // FORMATS §71.151: no band → Deribit's own market order (no price).
        let priced = match plan.limit_price {
            Some(p) => format!("\"type\":\"limit\",\"price\":{}", plain(p)),
            None => "\"type\":\"market\"".to_string(),
        };
        let body = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{ts},\"method\":\"{method}\",\"params\":{{\"instrument_name\":\"{}\",\"amount\":{},{priced},\"time_in_force\":\"{}\",\"label\":\"{}\",\"valid_until\":{}{reduce}}}}}",
            i.native,
            plain(plan.qty),
            if plan.ioc { "immediate_or_cancel" } else { "good_til_cancelled" },
            plan.client_order_id,
            ts + VALID_FOR_MS,
        );
        let req = self
            .signed(
                account,
                "POST",
                &format!("/api/v2/{method}"),
                &body,
                ts,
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
        let ok = client_order_id.len() == 32
            && client_order_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !ok {
            return Err(malformed("client order id is not 32 lowercase hex digits"));
        }
        let currency = self.info(&i).await?.currency;
        // Recent orders (open, and closed within the last 30 minutes).
        let uri = format!(
            "/api/v2/private/get_order_state_by_label?currency={currency}&label={client_order_id}"
        );
        let req = self
            .signed(
                account,
                "GET",
                &uri,
                "",
                box_ex_core::request_time_ms(&*self.clock)?,
                receipts,
            )
            .await?;
        let recent: Vec<Value> = self
            .read(&req, |text| {
                serde_json::from_str(text).map_err(|_| protocol("order list"))
            })
            .await?;
        if let Some(found) = find_label(&recent, client_order_id)? {
            return Ok(found);
        }
        // The same recent window by instrument (it does not depend on the currency being right), then
        // the indexed history for older orders (unfilled and old ones included). `historical=true`
        // leaves out the last 30 minutes, which the first two lookups cover.
        for historical in [false, true] {
            let uri = format!(
                "/api/v2/private/get_order_history_by_instrument?instrument_name={}&count={HISTORY_PAGE}&include_old=true&include_unfilled=true&historical={historical}",
                i.native
            );
            let req = self
                .signed(
                    account,
                    "GET",
                    &uri,
                    "",
                    box_ex_core::request_time_ms(&*self.clock)?,
                    receipts,
                )
                .await?;
            let list: Vec<Value> = self
                .read(&req, |text| {
                    serde_json::from_str(text).map_err(|_| protocol("order history"))
                })
                .await?;
            if let Some(found) = find_label(&list, client_order_id)? {
                return Ok(found);
            }
            if list.len() >= HISTORY_PAGE {
                return Err(protocol(
                    "order history page is full: absence cannot be proven",
                ));
            }
        }
        Ok(OrderStatus::NotFound)
    }

    async fn check_key(
        &self,
        account: &Account,
        checked_at: UnixMillis,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<KeyVerification, AdapterError> {
        Self::hmac_only(account)?;
        let ts = box_ex_core::request_time_ms(&*self.clock)?;
        let nonce = new_client_nonce();
        let sig = hex::encode(
            ports::mac_sha256(
                &self.kms,
                &account.key,
                format!("{ts}\n{nonce}\n").as_bytes(),
                receipts,
            )
            .await?,
        );
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": ts, "method": "public/auth",
            "params": {"grant_type": "client_signature", "client_id": account.api_key, "timestamp": ts,
                       "signature": sig, "nonce": nonce, "data": ""},
        })
        .to_string();
        let req = HttpRequest {
            method: "POST".into(),
            url: format!("{}/api/v2/public/auth", self.base_url),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: body.into_bytes(),
        };
        // The access token in the answer is not kept: only the scope is read.
        let scope = self
            .read(&req, |text| {
                let v: Value = serde_json::from_str(text).map_err(|_| protocol("auth result"))?;
                v["scope"]
                    .as_str()
                    .map(String::from)
                    .ok_or_else(|| protocol("auth result without scope"))
            })
            .await?;
        key_verification(&scope, checked_at)
    }
}

#[cfg(test)]
mod field_text_tests {
    use super::field_text;

    /// Exact digits of top-level fields, whatever comes before them; nested and duplicated keys are
    /// not taken.
    #[test]
    fn reads_exact_top_level_text() {
        let o = r#" { "a" : {"mark_price": 1, "x": [1, {"y": "}"}]}, "s": "q\"mark_price\"", "mark_price" : 64010.123456789012345678 , "n": null } "#;
        assert_eq!(
            field_text(o, "mark_price"),
            Some("64010.123456789012345678")
        );
        assert_eq!(field_text(o, "s"), Some(r#""q\"mark_price\"""#));
        assert_eq!(
            field_text(o, "a").map(|s| s.len()),
            Some(r#"{"mark_price": 1, "x": [1, {"y": "}"}]}"#.len())
        );
        assert_eq!(field_text(o, "n"), Some("null"));
        assert_eq!(field_text(o, "missing"), None);
        assert_eq!(
            field_text(r#"{"p":1,"p":2}"#, "p"),
            None,
            "duplicate keys refused"
        );
        assert_eq!(field_text(r#"[{"p":1}]"#, "p"), None, "not an object");
        assert_eq!(field_text(r#"{"p":6.4e4}"#, "p"), Some("6.4e4"));
        assert_eq!(field_text(r#"{"p":-1}"#, "p"), Some("-1"));
    }
}
