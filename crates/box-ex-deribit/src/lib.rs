//! box-ex-deribit — Deribit futures and options for the box gate (FORMATS §23, §52, §56, §57, §61). Ported from the
//! Go reference `caphub-exchange-signer/internal/exchange/deribit` (instrument names, order params,
//! scope parsing) and its definite-refusal list (`exchange.go` `deribitDefinite`), with Deribit's docs
//! (docs.deribit.com: authentication, private/buy, get_order_state_by_label, errors) where the box
//! differs: the key lives in KMS, so requests are signed (`deri-hmac-sha256`), never authenticated by
//! sending the secret (`client_credentials`, which the Go reference uses).
//!
//! **Categories (FORMATS §57.4, §61.7):** `future:` + Deribit's instrument name: perpetuals and dated
//! futures (`future:BTC-PERPETUAL`, `future:BTC-27DEC26`, linear `future:BTC_USDC-PERPETUAL`);
//! `option:` + its name (`option:BTC-27DEC26-60000-C`): amounts in coins, prices in the coin (inverse) or the USD
//! stablecoin (linear). An option order is valued by [`value_option`], with the underlying's index price.
//! Spot is not supported.
//!
//! **Signing:** `Authorization: deri-hmac-sha256 id=<client id>,ts=<ms>,sig=<hex>,nonce=<nonce>`, sig =
//! hex HMAC-SHA256 over `ts\nnonce\nMETHOD\nURI\nbody\n` (KMS `GenerateMac`). HMAC keys only (Deribit's
//! asymmetric keys need a token flow; not supported). The key check uses `public/auth`
//! `client_signature` (hex HMAC over `ts\nnonce\n`) to read the key's scope.
//!
//! **Orders:** JSON-RPC `private/buy` / `private/sell` `{instrument_name, amount, type: limit | market, price,
//! time_in_force, post_only, reject_post_only, label: <32-hex client order id>, valid_until, reduce_only}`
//! (docs.deribit.com/api-reference/trading/private-buy). What the order doesn't say is not sent, so Deribit's
//! default applies. Post-only always goes with `reject_post_only`: without it Deribit changes the price.
//! Inverse futures take `amount` in USD (the notional is that amount, FORMATS §52.8); linear ones in the base
//! coin. `valid_until` = signing time + 5 s: the matching engine only starts on the order before then, which
//! bounds the settle window.
//!
//! **Refused:** trigger orders, take-profit and stop-loss. Deribit requires a `trigger` reference
//! (`index_price`, `mark_price` or `last_price`) with each of them and documents no default, the order doesn't
//! name one, and the box doesn't choose.
//! ccxt 4.5.35 fills in `last_price`, but only for an order given as `stopLossPrice` or `takeProfitPrice`
//! (js/src/deribit.js:2045-2063). With a plain `triggerPrice` it sends a `market` or `limit` order without
//! `trigger_price`, which does not wait. So no default is taken from there either.
//!
//! **Margin and leverage:** the margin model belongs to the account (segregated or cross collateral, standard or
//! portfolio); the API has no isolated margin per position and no leverage setting
//! (docs.deribit.com/api-reference/account-management/private-change_margin_model). `MarginMode::Cross` here
//! means: positions share the account's margin, under the account's own model, which the box neither reads nor
//! changes; nothing is sent for it. Cash and isolated can't be expressed. A leverage is never set
//! (`LeverageMode::Account`), so an order that names one is refused by the caller.
//!
//! **Changes:** `private/cancel` and `private/edit` by Deribit's order id. Neither names an instrument, so the
//! instrument's open orders are read first, and the change leaves only if the order is one of them. An edit can't change an order's type
//! (no such parameter), but it takes `reduce_only` and `reject_post_only` as false unless told otherwise. So the
//! order is read first, and the edit sent is the one that keeps the order's own flags. An edit of a trigger order
//! needs its trigger price and one of an iceberg order its visible size; an amend has neither, so it is refused.
//!
//! **Numbers:** Deribit sends prices and sizes as JSON numbers; their exact text is read (serde_json
//! [`field_text`]) and must be plain decimals.
//!
//! **Reference (§56.6):** `public/ticker` `mark_price`. **Rules (§57.5):** `public/get_instrument`
//! `tick_size`, `contract_size` (lot), `min_trade_amount`, `kind` (the category), `instrument_type` reversed /
//! linear, cached per boot. **Status (§23.4, §52.6):** `private/get_order_state_by_label` (orders closed
//! within the last 30 minutes), then `private/get_order_history_by_instrument` with `historical`; only
//! both lacking the label is `NotFound`.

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
use box_ex_core::{new_client_nonce, ExchangeAdapter, HttpResponse, Instrument, RulesCache};
use pb_formats::keys::KeyVerification;
use pb_formats::order::{
    ChangeAction, MarginMode, OrderChange, OrderIdKind, OrderRequest, TimeInForce,
};
use pb_formats::{Exchange, UnixMillis};
use rust_decimal::Decimal as D;
use serde_json::Value;
use std::collections::HashSet;
use std::time::Duration;

/// Categories this adapter trades (FORMATS §61.7).
pub const CATEGORIES: &[&str] = &["future", "option"];

/// Every API method this adapter calls. A request to any other is never built.
pub const METHODS: &[&str] = &[
    "public/auth",
    "public/get_instrument",
    "public/ticker",
    "private/buy",
    "private/sell",
    "private/edit",
    "private/cancel",
    "private/get_open_orders_by_instrument",
    "private/get_order_state",
    "private/get_order_state_by_label",
    "private/get_order_history_by_instrument",
    "private/get_user_trades_by_currency_and_time",
];

/// Every currency Deribit lists a user's trades by
/// (docs.deribit.com/api-reference/trading/private-get_user_trades_by_currency_and_time).
pub const CURRENCIES: &[&str] = &["BTC", "ETH", "USDC", "USDT", "EURR"];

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

/// The codes that mean a cancel was definitely not carried out: the request itself was refused (JSON-RPC,
/// authorization). Any code about the order's state is absent, so the order is looked up. Same source.
pub const CANCEL_REFUSALS: &[i64] = &[
    -32700, -32602, -32601, -32600, -32000, 10000, 13004, 13009, 13021, 11042,
];

/// `order_not_found`: "The order can't be found by ID or label" (docs.deribit.com/articles/errors).
const ORDER_NOT_FOUND: &str = "10004";

/// Trades per request (Deribit's maximum) and the most requests for one list of fills.
const FILLS_PAGE: usize = 1000;
pub const MAX_FILL_REQUESTS: usize = 200;

/// The path of the open-orders read, up to the instrument.
const OPEN_ORDERS: &str = "/api/v2/private/get_open_orders_by_instrument?instrument_name=";
const REDUCE_ONLY: &str = ",\"reduce_only\":true";
/// What an edit says to keep an order as it is: neither flag, reduce-only, post-only, both. Without
/// `reject_post_only` Deribit would change the price of a post-only order.
const EDIT_FLAGS: [&str; 4] = [
    "",
    REDUCE_ONLY,
    ",\"post_only\":true,\"reject_post_only\":true",
    ",\"reduce_only\":true,\"post_only\":true,\"reject_post_only\":true",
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
    skip_ws(b, &mut i);
    if b.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    let mut found = None;
    loop {
        skip_ws(b, &mut i);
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
        skip_string(b, &mut i);
        let k = obj.get(k0..i.checked_sub(1)?)?;
        skip_ws(b, &mut i);
        if b.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        skip_ws(b, &mut i);
        let v0 = i;
        skip_value(b, &mut i)?;
        if k == key {
            if found.is_some() {
                return None;
            }
            found = Some(obj.get(v0..i)?);
        }
    }
}

/// The raw text of each element of the JSON list `list`; like [`field_text`], for text serde_json has accepted.
fn elements(list: &str) -> Option<Vec<&str>> {
    let b = list.as_bytes();
    let mut i = 0;
    skip_ws(b, &mut i);
    if b.get(i) != Some(&b'[') {
        return None;
    }
    i += 1;
    let mut out = vec![];
    loop {
        skip_ws(b, &mut i);
        match b.get(i)? {
            b']' => return Some(out),
            b',' => i += 1,
            b'}' => return None,
            _ => {
                let v0 = i;
                skip_value(b, &mut i)?;
                out.push(list.get(v0..i)?);
            }
        }
    }
}

fn skip_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && b[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

/// Past one string starting at b[i] == '"'.
fn skip_string(b: &[u8], i: &mut usize) {
    *i += 1;
    while *i < b.len() && b[*i] != b'"' {
        *i += if b[*i] == b'\\' { 2 } else { 1 };
    }
    *i += 1;
}

/// Past one value starting at b[i].
fn skip_value(b: &[u8], i: &mut usize) -> Option<()> {
    match b.get(*i)? {
        b'"' => skip_string(b, i),
        b'{' | b'[' => {
            let mut depth = 0usize;
            loop {
                match b.get(*i)? {
                    b'"' => {
                        skip_string(b, i);
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => depth -= 1,
                    _ => {}
                }
                *i += 1;
                if depth == 0 {
                    break;
                }
            }
        }
        _ => {
            while *i < b.len()
                && !matches!(b[*i], b',' | b'}' | b']')
                && !b[*i].is_ascii_whitespace()
            {
                *i += 1;
            }
        }
    }
    Some(())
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

/// Refuses a path whose API method is not one of [`METHODS`].
fn check_method(uri: &str) -> Result<(), AdapterError> {
    uri.strip_prefix("/api/v2/")
        .map(|m| m.split('?').next().unwrap_or(m))
        .is_some_and(|m| METHODS.contains(&m))
        .then_some(())
        .ok_or_else(|| malformed("not a method this adapter calls"))
}

/// Refuses, by the field's name, what Deribit has no exact way to express; nothing is dropped.
fn check_terms(t: &OrderTerms, market: bool) -> Result<(), AdapterError> {
    for (field, named) in [
        ("trigger", t.trigger.is_some()),
        ("take_profit", t.take_profit.is_some()),
        ("stop_loss", t.stop_loss.is_some()),
    ] {
        if named {
            return Err(malformed(format!(
                "{field}: Deribit must be told which price sets it off (index, mark or last), and the order does not say"
            )));
        }
    }
    if !matches!(t.margin_mode, None | Some(MarginMode::Cross)) {
        return Err(malformed(
            "margin_mode: on Deribit positions share the account's margin, only cross can be expressed",
        ));
    }
    if market && t.time_in_force == Some(TimeInForce::PostOnly) {
        return Err(malformed(
            "time_in_force: Deribit takes no post-only market order",
        ));
    }
    Ok(())
}

/// `time_in_force` as Deribit spells it; nothing where the order doesn't say.
fn tif_params(tif: Option<TimeInForce>) -> &'static str {
    match tif {
        None => "",
        Some(TimeInForce::Gtc) => ",\"time_in_force\":\"good_til_cancelled\"",
        Some(TimeInForce::Ioc) => ",\"time_in_force\":\"immediate_or_cancel\"",
        Some(TimeInForce::Fok) => ",\"time_in_force\":\"fill_or_kill\"",
        Some(TimeInForce::PostOnly) => {
            ",\"time_in_force\":\"good_til_cancelled\",\"post_only\":true,\"reject_post_only\":true"
        }
    }
}

/// Why a cancel was refused without being sent: what the read before it said.
pub const CANCEL_OTHER: &str = "cancel_refused_order_is_on_another_instrument";
pub const CANCEL_NO_ORDER: &str = "cancel_refused_no_such_order_on_this_instrument";
pub const CANCEL_UNREAD: &str = "cancel_refused_order_could_not_be_read";

const TRIGGER_AMEND: &str =
    "kind: Deribit needs a trigger order's trigger price to amend it, and an amend has none";

/// Which of [`EDIT_FLAGS`] keeps the flags of the order to edit, from the list of the instrument's open orders. Err
/// (a fixed code): it is not there, or an edit of it would change more than its size and price.
fn edit_for(open_orders: &str, native: &str, id: &str) -> Result<usize, &'static str> {
    let list: Vec<Value> = serde_json::from_str(open_orders).map_err(|_| "order_unreadable")?;
    let mut hits = list.iter().filter(|o| o["order_id"] == id);
    let (Some(o), None) = (hits.next(), hits.next()) else {
        return Err("order_not_open");
    };
    if o["instrument_name"] != native {
        return Err("order_on_another_instrument");
    }
    if o["order_state"] != "open" {
        return Err("order_not_open");
    }
    let plain = o["order_type"] == "limit"
        && matches!(&o["mmp"], Value::Null | Value::Bool(false))
        && ["trigger", "advanced", "display_amount"]
            .iter()
            .all(|k| o[*k].is_null());
    if !plain {
        return Err("not_a_plain_limit_order");
    }
    let (Some(reduce), Some(post)) = (o["reduce_only"].as_bool(), o["post_only"].as_bool()) else {
        return Err("order_unreadable");
    };
    Ok(usize::from(reduce) + 2 * usize::from(post))
}

/// Whether the order `id` is in the list of the instrument's open orders, waiting trigger orders included (`type` is
/// `all` by default: docs.deribit.com/api-reference/trading/private-get_open_orders_by_instrument). Err: why its cancel
/// is not sent.
fn check_cancel(open_orders: &str, native: &str, id: &str) -> Result<(), &'static str> {
    let list: Vec<Value> = serde_json::from_str(open_orders).map_err(|_| CANCEL_UNREAD)?;
    let mut hits = list.iter().filter(|o| o["order_id"] == id);
    match (hits.next(), hits.next()) {
        (None, _) => Err(CANCEL_NO_ORDER),
        (Some(_), Some(_)) => Err(CANCEL_UNREAD),
        (Some(o), None) => match o["instrument_name"].as_str() {
            Some(n) if n == native => Ok(()),
            Some(_) => Err(CANCEL_OTHER),
            None => Err(CANCEL_UNREAD),
        },
    }
}

/// What an option is, from `public/get_instrument`.
#[derive(Clone, Copy)]
struct OptionContract {
    /// Inverse options: premium, limit price and mark price are in the coin. Linear ones: in the USD stablecoin.
    priced_in_coin: bool,
    strike: D,
    call: bool,
}

#[derive(Clone)]
struct Info {
    /// For an option the steps only: its `kind` is a stand-in, and the value comes from [`value_option`].
    rules: InstrumentRules,
    option: Option<OptionContract>,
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
    /// What the exchange's signed integration makes stricter here.
    tighten: Tighten,
    info: RulesCache<Info>,
}

impl<K: KmsSigner, H: ExchangeHttp> Deribit<K, H> {
    /// `base_url` e.g. `https://www.deribit.com`.
    pub fn new(kms: K, http: H, base_url: &str) -> Self {
        Deribit {
            kms,
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            clock: std::sync::Arc::new(box_ex_core::NoClock),
            tighten: Tighten::default(),
            info: RulesCache::default(),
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

    /// How long after signing the matching engine may still start on a request.
    fn valid_for_ms(&self) -> i64 {
        let ms = self.tighten.recv_window_ms(VALID_FOR_MS.unsigned_abs());
        i64::try_from(ms).unwrap_or(0)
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
        check_method(uri)?;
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

    fn public(&self, uri: &str) -> Result<HttpRequest, AdapterError> {
        check_method(uri)?;
        Ok(HttpRequest {
            method: "GET".into(),
            url: format!("{}{uri}", self.base_url),
            headers: vec![],
            body: vec![],
        })
    }

    /// A signed GET's `result` text.
    async fn get(
        &self,
        account: &Account,
        uri: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<String, AdapterError> {
        let ts = box_ex_core::request_time_ms(&*self.clock)?;
        let req = self.signed(account, "GET", uri, "", ts, receipts).await?;
        self.read(&req, |text| Ok(text.to_string())).await
    }

    /// One page of the instrument's closed orders. `historical` leaves out the last 30 minutes; without it there is
    /// nothing else (docs.deribit.com/api-reference/trading/private-get_order_history_by_instrument).
    async fn history(
        &self,
        account: &Account,
        i: &Instrument,
        historical: bool,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<String, AdapterError> {
        let uri = format!(
            "/api/v2/private/get_order_history_by_instrument?instrument_name={}&count={HISTORY_PAGE}&include_old=true&include_unfilled=true&historical={historical}",
            i.native
        );
        self.get(account, &uri, receipts).await
    }

    /// The order with Deribit's id `id`, as its exact JSON text, if it is open or closed within the last 30 minutes
    /// (docs.deribit.com/api-reference/trading/private-get_order_state). Err: it is another instrument's.
    async fn recent_order(
        &self,
        account: &Account,
        i: &Instrument,
        id: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Option<String>, AdapterError> {
        let uri = format!("/api/v2/private/get_order_state?order_id={id}");
        match self.get(account, &uri, receipts).await {
            Ok(o) => {
                let v: Value = serde_json::from_str(&o).map_err(|_| protocol("order"))?;
                if v["order_id"] != id || v["instrument_name"] != i.native.as_str() {
                    return Err(protocol("get_order_state answered another order"));
                }
                Ok(Some(o))
            }
            Err(AdapterError::Exchange { code, .. }) if code == ORDER_NOT_FOUND => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// [`Self::recent_order`], then the instrument's history. None: Deribit has no such order.
    async fn order_by_id(
        &self,
        account: &Account,
        i: &Instrument,
        id: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Option<String>, AdapterError> {
        if let Some(o) = self.recent_order(account, i, id, receipts).await? {
            return Ok(Some(o));
        }
        for historical in [false, true] {
            let list = self.history(account, i, historical, receipts).await?;
            let parsed: Vec<Value> =
                serde_json::from_str(&list).map_err(|_| protocol("order history"))?;
            if let Some(n) = parsed.iter().position(|o| o["order_id"] == id) {
                return elements(&list)
                    .and_then(|e| e.get(n).map(|o| Some(o.to_string())))
                    .ok_or_else(|| protocol("order history"));
            }
            if parsed.len() >= HISTORY_PAGE {
                return Err(protocol(
                    "order history page is full: absence cannot be proven",
                ));
            }
        }
        Ok(None)
    }

    /// The signed requests of a change: first the read of the instrument's open orders. Of a cancel: then the cancel.
    /// Of an amend: then the edit with each of [`EDIT_FLAGS`]; [`Self::send_edit`] sends exactly one of them.
    async fn prepare_change(
        &self,
        account: &Account,
        plan: &OrderPlan,
        change: &OrderChange,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Vec<HttpRequest>, AdapterError> {
        let id = &change.exchange_order_id;
        check_exchange_order_id(id)?;
        let ts = box_ex_core::request_time_ms(&*self.clock)?;
        let call = |method: &str, params: String| {
            format!("{{\"jsonrpc\":\"2.0\",\"id\":{ts},\"method\":\"{method}\",\"params\":{{{params}}}}}")
        };
        let open = format!("{OPEN_ORDERS}{}", plan.instrument.native);
        if change.action == ChangeAction::Cancel {
            let body = call("private/cancel", format!("\"order_id\":\"{id}\""));
            let uri = "/api/v2/private/cancel";
            return Ok(vec![
                self.signed(account, "GET", &open, "", ts, receipts).await?,
                self.signed(account, "POST", uri, &body, ts, receipts)
                    .await?,
            ]);
        }
        if change.kind != OrderIdKind::Order {
            return Err(malformed(TRIGGER_AMEND));
        }
        if plan.reduce_only || plan.terms != Default::default() {
            return Err(malformed("an amend changes an order's size and price only"));
        }
        let price = plan
            .limit_price
            .filter(|p| *p > D::ZERO && plan.qty > D::ZERO)
            .ok_or_else(|| malformed("an amend needs the order's new size and price"))?;
        let mut out = vec![self.signed(account, "GET", &open, "", ts, receipts).await?];
        for flags in EDIT_FLAGS {
            let body = call(
                "private/edit",
                format!(
                    "\"order_id\":\"{id}\",\"amount\":{},\"price\":{},\"valid_until\":{}{flags}",
                    plain(plan.qty),
                    plain(price),
                    ts + self.valid_for_ms(),
                ),
            );
            let uri = "/api/v2/private/edit";
            out.push(
                self.signed(account, "POST", uri, &body, ts, receipts)
                    .await?,
            );
        }
        Ok(out)
    }

    /// Reads the instrument's open orders, then sends the cancel if its order is one of them.
    async fn send_cancel(&self, open: &HttpRequest, cancel: &HttpRequest) -> Sent {
        let refused = |code: &str| Sent::Rejected { code: code.into() };
        let (Some((_, native)), Some(id)) =
            (open.url.split_once(OPEN_ORDERS), change_target(cancel))
        else {
            return refused("unexpected_request");
        };
        let checked = self
            .read(open, |text| Ok(check_cancel(text, native, &id)))
            .await;
        match checked {
            Ok(Ok(())) => {}
            Ok(Err(why)) => return refused(why),
            Err(_) => return refused(CANCEL_UNREAD),
        }
        self.tighten.outcome(changed_of(
            self.http.send(cancel).await,
            "/order_id",
            &id,
            CANCEL_REFUSALS,
        ))
    }

    /// Reads the order, then sends the one edit that keeps its flags. Until then nothing of the edit has left.
    async fn send_edit(&self, open: &HttpRequest, edits: &[HttpRequest]) -> Sent {
        let target = edits.first().and_then(change_target);
        let (Some((_, native)), Some(id)) = (open.url.split_once(OPEN_ORDERS), target) else {
            return Sent::Rejected {
                code: "unexpected_request".into(),
            };
        };
        let edit = match self
            .read(open, |text| Ok(edit_for(text, native, &id)))
            .await
        {
            Ok(Ok(n)) => edits.get(n).ok_or("unexpected_request"),
            Ok(Err(code)) => Err(code),
            Err(AdapterError::Exchange { code, .. }) => return Sent::Rejected { code },
            Err(_) => {
                return Sent::NotSent {
                    reason: "the order to amend could not be read".into(),
                }
            }
        };
        match edit {
            Ok(edit) => self.tighten.outcome(changed_of(
                self.http.send(edit).await,
                "/order/order_id",
                &id,
                DEFINITE_REFUSALS,
            )),
            Err(code) => Sent::Rejected { code: code.into() },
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
        self.info
            .get_or_read(&i.qualified(), self.read_info(i))
            .await
    }

    /// [`Self::info`] straight from the exchange.
    async fn read_info(&self, i: &Instrument) -> Result<Info, AdapterError> {
        let key = i.qualified();
        let req = self.public(&format!(
            "/api/v2/public/get_instrument?instrument_name={}",
            i.native
        ))?;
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
            if s("kind")? != i.category {
                return Err(malformed(format!(
                    "{key} is not of kind {} ({})",
                    i.category,
                    short(s("kind")?)
                )));
            }
            let quote = s("quote_currency")?;
            let currency = s("settlement_currency")?;
            let option = match i.category.as_str() {
                "option" => Some(OptionContract {
                    // The premium of an inverse option is paid in the coin it settles in
                    // (support.deribit.com/hc/en-us/articles/31424939096093-Inverse-Options).
                    priced_in_coin: match s("instrument_type")? {
                        "reversed" if s("base_currency")? == currency => true,
                        "linear" if quote == currency && USD_QUOTES.contains(&quote) => false,
                        other => {
                            return Err(protocol(format!(
                                "{key}: instrument_type {:?} / quote {:?}",
                                short(other),
                                short(quote)
                            )))
                        }
                    },
                    strike: exact(text, "strike")?,
                    call: match s("option_type")? {
                        "call" => true,
                        "put" => false,
                        _ => return Err(protocol("get_instrument option_type")),
                    },
                }),
                _ => None,
            };
            let kind = match x["instrument_type"].as_str() {
                _ if option.is_some() => ContractKind::Linear {
                    quote: "USD".into(),
                },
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
            if !currency_ok(currency) {
                return Err(protocol(format!(
                    "settlement_currency {:?}",
                    short(currency)
                )));
            }
            let contract = exact(text, "contract_size")?;
            let min_qty = exact(text, "min_trade_amount")?;
            let rules = InstrumentRules {
                tick: exact(text, "tick_size")?,
                // Options trade in parts of a contract: size 1, smallest order 0.1
                // (docs.deribit.com/api-reference/market-data/public-get_instrument, example).
                lot_step: if option.is_some() {
                    contract.min(min_qty)
                } else {
                    contract
                },
                min_qty,
                kind,
                leverage: LeverageMode::Account,
            };
            rules.validate()?;
            Ok(Info {
                rules,
                option,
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
        Ok(got)
    }

    /// The instrument's rules (for `counted_notional`). An option's value is not a matter of these: refused.
    pub async fn rules(&self, i: &Instrument) -> Result<InstrumentRules, AdapterError> {
        let info = self.info(i).await?;
        if info.option.is_some() {
            return Err(malformed(
                "an option's value is not its size times its price",
            ));
        }
        Ok(info.rules)
    }

    /// `field` of the instrument's `public/ticker`, positive.
    async fn ticker(&self, i: &Instrument, field: &str) -> Result<D, AdapterError> {
        let req = self.public(&format!(
            "/api/v2/public/ticker?instrument_name={}",
            i.native
        ))?;
        self.read(&req, |text| {
            let t: Value = serde_json::from_str(text).map_err(|_| protocol("ticker result"))?;
            if t["instrument_name"] != i.native.as_str() {
                return Err(protocol("ticker for another instrument"));
            }
            let px = exact(text, field)?;
            if px <= D::ZERO {
                return Err(protocol(format!("{field} is not positive")));
            }
            Ok(px)
        })
        .await
    }

    /// The index price of an option's underlying ("Current index price",
    /// docs.deribit.com/api-reference/market-data/public-ticker).
    async fn option_index(&self, i: &Instrument) -> Result<D, AdapterError> {
        self.ticker(i, "index_price").await
    }
}

/// How an order answer maps (FORMATS §23.4, §57.3).
pub fn sent_of(resp: Result<HttpResponse, HttpError>) -> Sent {
    answer_of(resp, "/order/order_id", DEFINITE_REFUSALS)
}

/// [`sent_of`] for a cancel or an edit of the order `id`: an answer about another order is not one.
fn changed_of(resp: Result<HttpResponse, HttpError>, at: &str, id: &str, refusals: &[i64]) -> Sent {
    match answer_of(resp, at, refusals) {
        Sent::Accepted { exchange_order_id } if exchange_order_id != id => Sent::Unknown,
        sent => sent,
    }
}

/// `at`: where the result holds the order's id.
fn answer_of(resp: Result<HttpResponse, HttpError>, at: &str, refusals: &[i64]) -> Sent {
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
        return if refusals.contains(&code) {
            Sent::Rejected {
                code: code.to_string(),
            }
        } else {
            Sent::Unknown
        };
    }
    match v["result"].pointer(at).and_then(Value::as_str) {
        Some(id) if resp.status == 200 && !id.is_empty() => Sent::Accepted {
            exchange_order_id: id.to_string(),
        },
        _ => Sent::Unknown,
    }
}

/// The order a prepared cancel or edit names.
fn change_target(req: &HttpRequest) -> Option<String> {
    let v: Value = serde_json::from_slice(&req.body).ok()?;
    v["params"]["order_id"].as_str().map(String::from)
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

/// A trade's id, time and the label of its order (empty: the order has none).
fn trade_of(t: &Value) -> Result<(String, i64, String), AdapterError> {
    let id = t["trade_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| protocol("trade without trade_id"))?;
    let at = t["timestamp"]
        .as_i64()
        .ok_or_else(|| protocol("trade without timestamp"))?;
    let label = match &t["label"] {
        Value::Null => "",
        Value::String(s) => s,
        _ => return Err(protocol("trade label is not text")),
    };
    Ok((id.to_string(), at, label.to_string()))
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
        self.tighten.settle_window(SETTLE_WINDOW)
    }

    fn client_order_id(&self, request_id: &str) -> Result<String, AdapterError> {
        client_order_id(request_id, ClientIdForm::Hex32)
    }

    async fn reference_price(&self, symbol: &str) -> Result<D, AdapterError> {
        self.ticker(&self.instrument(symbol)?, "mark_price").await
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
        if let Some(c) = &order.change {
            if c.kind != OrderIdKind::Order {
                return Err(malformed(TRIGGER_AMEND));
            }
        }
        let index = match i.category.as_str() {
            "option" => Some(self.option_index(&i).await?),
            _ => None,
        };
        self.info
            .plan(&i.qualified(), self.read_info(&i), |info| {
                if !info.active {
                    return Err(malformed(format!("{} is not active", i.qualified())).into());
                }
                let mut plan = try_plan(
                    order,
                    i.clone(),
                    cid.clone(),
                    &info.rules,
                    reference,
                    band_bps,
                )?;
                check_terms(&plan.terms, plan.limit_price.is_none())?;
                if let (Some(underlying), Some(contract)) = (index, info.option) {
                    let market = OptionMarket {
                        // "For options and linear futures it is the underlying base currency coin": `amount`,
                        // docs.deribit.com/api-reference/trading/private-buy.
                        coins: D::ONE,
                        call: contract.call,
                        strike: contract.strike,
                        underlying,
                        mark: reference,
                        priced_in_coin: contract.priced_in_coin,
                    };
                    value_option(&mut plan, &market)?;
                }
                Ok(plan)
            })
            .await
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
            return Err(malformed("leverage: Deribit has no setting for it"));
        }
        if let Some(change) = &plan.change {
            return Ok(Prepared {
                client_order_id: plan.client_order_id.clone(),
                requests: self.prepare_change(account, plan, change, receipts).await?,
            });
        }
        let t = &plan.terms;
        check_terms(t, plan.limit_price.is_none())?;
        let ts = box_ex_core::request_time_ms(&*self.clock)?;
        let method = if plan.buy {
            "private/buy"
        } else {
            "private/sell"
        };
        let reduce = if plan.reduce_only { REDUCE_ONLY } else { "" };
        // FORMATS §71.151: no band → Deribit's own market order (no price).
        let priced = match plan.limit_price {
            Some(p) => format!("\"type\":\"limit\",\"price\":{}", plain(p)),
            None => "\"type\":\"market\"".to_string(),
        };
        let body = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{ts},\"method\":\"{method}\",\"params\":{{\"instrument_name\":\"{}\",\"amount\":{},{priced}{},\"label\":\"{}\",\"valid_until\":{}{reduce}}}}}",
            i.native,
            plain(plan.qty),
            tif_params(t.time_in_force),
            plan.client_order_id,
            ts + self.valid_for_ms(),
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
            [open, cancel] if cancel.url.ends_with("/private/cancel") => {
                self.send_cancel(open, cancel).await
            }
            // Never without the read before it.
            [cancel] if cancel.url.ends_with("/private/cancel") => Sent::Rejected {
                code: "unexpected_request".into(),
            },
            [order] => self.tighten.outcome(sent_of(self.http.send(order).await)),
            [open, edits @ ..] if edits.len() == EDIT_FLAGS.len() => {
                self.send_edit(open, edits).await
            }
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
        let recent: Vec<Value> = serde_json::from_str(&self.get(account, &uri, receipts).await?)
            .map_err(|_| protocol("order list"))?;
        if let Some(found) = find_label(&recent, client_order_id)? {
            return Ok(found);
        }
        // The same recent window by instrument (it does not depend on the currency being right), then
        // the indexed history for older orders (unfilled and old ones included). `historical=true`
        // leaves out the last 30 minutes, which the first two lookups cover.
        for historical in [false, true] {
            let list = self.history(account, &i, historical, receipts).await?;
            let list: Vec<Value> =
                serde_json::from_str(&list).map_err(|_| protocol("order history"))?;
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

    /// `amount` is the whole order, `filled_amount` is apart from it
    /// (docs.deribit.com/api-reference/trading/private-get_order_state).
    async fn order_size(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<D, AdapterError> {
        let i = self.instrument(&plan.instrument.qualified())?;
        let change = plan
            .change
            .as_ref()
            .filter(|c| c.action == ChangeAction::Amend)
            .ok_or_else(|| malformed("not an amend"))?;
        let id = &change.exchange_order_id;
        check_exchange_order_id(id)?;
        let text = self
            .recent_order(account, &i, id, receipts)
            .await?
            .ok_or_else(|| malformed("Deribit has no such order"))?;
        let o: Value = serde_json::from_str(&text).map_err(|_| protocol("order"))?;
        if o["order_state"] != "open" {
            return Err(malformed("the order is not open"));
        }
        let size = exact(&text, "amount")?;
        if size <= D::ZERO {
            return Err(protocol("order amount is not positive"));
        }
        Ok(size)
    }

    /// By Deribit's order id. A cancel is in force once the order is finished, however it ended; an amend once the
    /// order has exactly the new size and price.
    async fn change_status(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<OrderStatus, AdapterError> {
        let i = self.instrument(&plan.instrument.qualified())?;
        let change = plan
            .change
            .as_ref()
            .ok_or_else(|| malformed("not a cancel or an amend"))?;
        let id = &change.exchange_order_id;
        check_exchange_order_id(id)?;
        let Some(text) = self.order_by_id(account, &i, id, receipts).await? else {
            return Ok(OrderStatus::NotFound);
        };
        let o: Value = serde_json::from_str(&text).map_err(|_| protocol("order"))?;
        let st = o["order_state"].as_str().unwrap_or("");
        if st == "triggered" {
            // The waiting order has set off another one, which this change did not reach.
            return Ok(OrderStatus::NotFound);
        }
        let state =
            state_of(st).ok_or_else(|| protocol(format!("unknown order_state {:?}", short(st))))?;
        let found = |state| {
            Ok(OrderStatus::Found {
                exchange_order_id: id.clone(),
                state,
            })
        };
        match change.action {
            ChangeAction::Cancel if state == OrderState::Open => Ok(OrderStatus::NotFound),
            ChangeAction::Cancel => found(match state {
                OrderState::Filled => OrderState::Filled,
                _ => OrderState::Closed,
            }),
            ChangeAction::Amend => {
                let same = exact(&text, "amount")? == plan.qty
                    && Some(exact(&text, "price")?) == plan.limit_price;
                if same {
                    found(state)
                } else {
                    Ok(OrderStatus::NotFound)
                }
            }
        }
    }

    /// `private/get_user_trades_by_currency_and_time` for every one of [`CURRENCIES`], first the recent trades (24
    /// hours), then the historical ones, which leave those out
    /// (docs.deribit.com/api-reference/trading/private-get_user_trades_by_currency_and_time). The docs don't say
    /// which trades a cut-off answer holds, so none is used: its time range is halved until every answer is whole.
    async fn fills_since(
        &self,
        account: &Account,
        since: UnixMillis,
        receipts: &mut Vec<KmsReceipt>,
    ) -> Result<Vec<Fill>, AdapterError> {
        if since < 0 {
            return Err(malformed("fills since before 1970"));
        }
        let now = box_ex_core::request_time_ms(&*self.clock)?;
        let mut fills = vec![];
        let mut counted: HashSet<(&str, String)> = HashSet::new();
        let mut requests = 0;
        for historical in [false, true] {
            for currency in CURRENCIES {
                let mut pass: HashSet<String> = HashSet::new();
                // The last range has no end: the box's clock may be behind Deribit's.
                let mut ranges: Vec<(i64, Option<i64>)> = vec![(since, None)];
                while let Some((from, to)) = ranges.pop() {
                    requests += 1;
                    if requests > MAX_FILL_REQUESTS {
                        return Err(protocol("too many pages of fills"));
                    }
                    let end = to
                        .map(|t| format!("&end_timestamp={t}"))
                        .unwrap_or_default();
                    let uri = format!(
                        "/api/v2/private/get_user_trades_by_currency_and_time?currency={currency}&kind=any&start_timestamp={from}{end}&count={FILLS_PAGE}&historical={historical}"
                    );
                    let page: Value =
                        serde_json::from_str(&self.get(account, &uri, receipts).await?)
                            .map_err(|_| protocol("trades"))?;
                    let (Some(trades), Some(more)) =
                        (page["trades"].as_array(), page["has_more"].as_bool())
                    else {
                        return Err(protocol("trades without a list or has_more"));
                    };
                    if more || trades.len() >= FILLS_PAGE {
                        let last = to.unwrap_or(now);
                        if from >= last {
                            return Err(protocol("more fills at one time than one page holds"));
                        }
                        let mid = from + (last - from) / 2;
                        ranges.push((mid + 1, to));
                        ranges.push((from, Some(mid)));
                        continue;
                    }
                    for t in trades {
                        let (id, at, label) = trade_of(t)?;
                        if at < from || to.is_some_and(|to| at > to) {
                            return Err(protocol("a trade outside the time range asked for"));
                        }
                        if !pass.insert(id.clone()) {
                            return Err(protocol("a repeated page of fills"));
                        }
                        // Between the two passes a trade can move from recent to historical.
                        if counted.insert((*currency, id)) {
                            fills.push(Fill {
                                client_order_id: label,
                                at,
                            });
                        }
                    }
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
        let uri = "/api/v2/public/auth";
        check_method(uri)?;
        let req = HttpRequest {
            method: "POST".into(),
            url: format!("{}{uri}", self.base_url),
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
        let report = key_verification(&scope, checked_at)?;
        Ok(self.tighten.key_check(scope.split_whitespace(), report))
    }
}

#[cfg(test)]
mod field_text_tests {
    use super::{check_method, elements, field_text, METHODS};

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

    #[test]
    fn splits_a_list_exactly() {
        assert_eq!(elements("[]"), Some(vec![]));
        assert_eq!(
            elements(r#" [ {"a":[1,2],"s":"]}"} , 1.50,"x" ] "#),
            Some(vec![r#"{"a":[1,2],"s":"]}"}"#, "1.50", r#""x""#])
        );
        for bad in ["{}", "[1", "[}", ""] {
            assert_eq!(elements(bad), None, "{bad}");
        }
    }

    #[test]
    fn only_listed_methods_are_called() {
        for m in METHODS {
            assert!(check_method(&format!("/api/v2/{m}")).is_ok());
            assert!(check_method(&format!("/api/v2/{m}?a=b")).is_ok());
        }
        for bad in [
            "/api/v2/private/withdraw",
            "/api/v2/private/submit_transfer_to_subaccount",
            "/api/v2/private/change_margin_model",
            "/api/v2/private/cancel_all",
            "/api/v2/private/buy/",
            "/api/v1/private/buy",
            "private/buy",
            "",
        ] {
            assert!(check_method(bad).is_err(), "{bad}");
        }
    }
}
