//! What an order is worth, from each exchange's own answers to the rule book's limits: an order worth 1,000,000 USD is
//! refused under a limit of 10,000, in every product, whatever currency its price is quoted in.

use box_ex_core::adapter::ExchangeAdapter;
use box_ex_core::decimal::{parse_str, to_pb};
use box_ex_core::ports::{
    ExchangeHttp, HttpError, HttpRequest, HttpResponse, KmsError, KmsReceipt, KmsSigner, MacAlg,
    SignAlg,
};
use box_ex_core::{Amount as D, OrderPlan};
use box_limits::{band_for, check, Account, AccountIndex, Input};
use pb_formats::order::{OrderRequest, RefusalReason};
use pb_formats::rulebook::{AccountRules, Approvers, RuleBook};
use pb_formats::{Decimal, Hash32, FORMAT_VERSION};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

/// The time in the request id below.
const NOW: i64 = 1_796_671_172_000;
/// Every underlying costs this.
const BTC: &str = "100000";

struct Public(Mutex<VecDeque<Value>>);
impl ExchangeHttp for &Public {
    async fn send(&self, _: &HttpRequest) -> Result<HttpResponse, HttpError> {
        let next = self.0.lock().unwrap().pop_front();
        let v = next.ok_or_else(|| HttpError::NotSent("no more answers".into()))?;
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: v.to_string().into_bytes(),
        })
    }
}

/// Planning signs nothing.
struct NoKms;
impl KmsSigner for NoKms {
    async fn generate_mac(
        &self,
        _: &str,
        _: MacAlg,
        _: &[u8],
    ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        Err(KmsError::NotReached("not here".into()))
    }
    async fn sign(&self, _: &str, _: SignAlg, _: &[u8]) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        Err(KmsError::NotReached("not here".into()))
    }
}

fn d(s: &str) -> Decimal {
    Decimal(s.into())
}

/// A limit order at `price`, as PB would send it to that exchange.
fn order(exchange: &str, symbol: &str, side: &str, qty: &str, price: &str) -> OrderRequest {
    let ms = format!("{NOW:012x}");
    let mut v = json!({
        "v": 1, "request_id": format!("{}-{}-7000-8000-000000000001", &ms[..8], &ms[8..]),
        "tenant": "a".repeat(64), "key_ref": "b".repeat(64), "rulebook_version_seen": 1,
        "exchange": exchange, "symbol": symbol, "side": side, "order_type": "limit",
        "qty": qty, "price": price, "leverage": null, "reduce_only": false, "time_in_force": "gtc"
    });
    if exchange == "okx" {
        let mode = if symbol.starts_with("spot:") {
            "cash"
        } else {
            "cross"
        };
        v["margin_mode"] = json!(mode);
    }
    serde_json::from_value(v).unwrap()
}

/// The order's plan and the answer of the limits, with a size limit of `max` and no other.
fn limited(
    o: &OrderRequest,
    reference: &str,
    plan: &OrderPlan,
    max: &str,
) -> Result<D, RefusalReason> {
    let rb = RuleBook {
        v: FORMAT_VERSION,
        tenant: None,
        version: 1,
        prev_hash: None,
        tenant_name: "Test Fund".into(),
        keys_host: "keys.example.test".into(),
        rulebook_kms_key_arn: None,
        approvers: Approvers {
            threshold: 1,
            identities: vec![Hash32::of(b"approver")],
        },
        accept_fast_lane: false,
        defaults: AccountRules {
            markets: None,
            max_order_notional_usd: Some(d(max)),
            max_leverage: None,
            daily_turnover_usd: None,
            price_band_bps: None,
        },
        accounts: BTreeMap::new(),
        issued_at: NOW,
    };
    let index = AccountIndex::new(Account {
        tenant: o.tenant.clone(),
        key_ref: o.key_ref.clone(),
    });
    let reference = d(reference);
    check(&Input {
        rulebook: &rb,
        order: o,
        reference_price: &reference,
        band: &band_for(&rb, o, &reference).unwrap(),
        notional_usd: &to_pb(plan.notional_usd),
        size_usd: &to_pb(plan.size_usd),
        index: &index,
        switches: None,
        now: NOW,
    })
}

/// One order and the exchange's public answers it is planned with.
struct Case {
    symbol: &'static str,
    side: &'static str,
    qty: &'static str,
    price: &'static str,
    /// The size for the order limit; the value for turnover is 1,000,000 in every case.
    size: &'static str,
    answers: Vec<Value>,
}

fn case(symbol: &'static str, qty: &'static str, answers: Vec<Value>) -> Case {
    Case {
        symbol,
        side: "buy",
        qty,
        price: BTC,
        size: "1000000",
        answers,
    }
}

async fn each<A: ExchangeAdapter>(
    exchange: &str,
    cases: Vec<Case>,
    adapter: impl Fn(&'static Public, &str) -> A,
) {
    for c in cases {
        let o = order(exchange, c.symbol, c.side, c.qty, c.price);
        let why = format!("{exchange} {} {}", c.side, c.symbol);
        let http: &'static Public = Box::leak(Box::new(Public(Mutex::new(c.answers.into()))));
        let plan = adapter(http, c.symbol)
            .plan(&o, parse_str(c.price).unwrap(), None)
            .await
            .unwrap_or_else(|e| panic!("{why}: {e}"));
        let usd = |s: &str| parse_str(s).unwrap();
        assert_eq!(
            (plan.size_usd, plan.notional_usd),
            (usd(c.size), usd("1000000")),
            "{why}"
        );
        assert_eq!(
            limited(&o, c.price, &plan, "10000"),
            Err(RefusalReason::OrderTooLarge),
            "{why}"
        );
        assert_eq!(
            limited(&o, c.price, &plan, c.size),
            Ok(usd("1000000")),
            "{why}: exactly at its size"
        );
    }
}

#[tokio::test]
async fn a_million_on_bybit() {
    let info = |symbol: &str, quote: &str, step: &str| {
        json!({"retCode": 0, "result": {"list": [{
            "symbol": symbol, "status": "Trading", "quoteCoin": quote,
            "priceFilter": {"tickSize": "0.5"},
            "lotSizeFilter": {step: "1", "minOrderQty": "1"}}]}})
    };
    let option = |symbol: &str, quote: &str, settle: &str| {
        let kind = if symbol.contains("-C") { "Call" } else { "Put" };
        vec![
            json!({"retCode": 0, "result": {"list": [{
                "symbol": symbol, "status": "Trading", "baseCoin": "BTC", "quoteCoin": quote,
                "settleCoin": settle, "optionsType": kind, "priceFilter": {"tickSize": "5"},
                "lotSizeFilter": {"qtyStep": "0.01", "minOrderQty": "0.01"}}]}}),
            json!({"retCode": 0, "result": {"list": [{
                "symbol": symbol, "markPrice": "9000", "indexPrice": BTC}]}}),
        ]
    };
    each(
        "bybit",
        vec![
            case(
                "spot:BTCUSDT",
                "10",
                vec![info("BTCUSDT", "USDT", "basePrecision")],
            ),
            case(
                "linear:BTCUSDT",
                "10",
                vec![info("BTCUSDT", "USDT", "qtyStep")],
            ),
            // One contract is one USD, whatever the price.
            case(
                "inverse:BTCUSD",
                "1000000",
                vec![info("BTCUSD", "USD", "qtyStep")],
            ),
            // 100 options on one coin each, at 10,000 USDT.
            Case {
                price: "10000",
                ..case(
                    "option:BTC-27DEC26-100000-C-USDT",
                    "100",
                    option("BTC-27DEC26-100000-C-USDT", "USDT", "USDT"),
                )
            },
            Case {
                price: "10000",
                ..case(
                    "option:BTC-27DEC26-100000-P",
                    "100",
                    option("BTC-27DEC26-100000-P", "USD", "USDC"),
                )
            },
            // Sold: 10 BTC of the underlying; a margin of 10 % and the option's price for each.
            Case {
                side: "sell",
                price: "10000",
                size: "200000",
                ..case(
                    "option:BTC-27DEC26-100000-C-USDT",
                    "10",
                    option("BTC-27DEC26-100000-C-USDT", "USDT", "USDT"),
                )
            },
        ],
        |http, _| box_ex_bybit::Bybit::new(NoKms, http, "https://bybit.test"),
    )
    .await;
}

#[tokio::test]
async fn a_million_on_binance() {
    let info = || {
        json!({"symbols": [{
            "symbol": "BTCUSDT", "status": "TRADING", "quoteAsset": "USDT", "contractType": "PERPETUAL",
            "filters": [{"filterType": "PRICE_FILTER", "tickSize": "0.1"},
                        {"filterType": "LOT_SIZE", "minQty": "0.001", "stepSize": "0.001"}]}]})
    };
    each(
        "binance",
        vec![
            case("spot:BTCUSDT", "10", vec![info()]),
            case("usdm:BTCUSDT", "10", vec![info()]),
        ],
        |http, symbol| {
            let base = if symbol.starts_with("usdm:") {
                "https://fapi.binance.com"
            } else {
                "https://api.binance.com"
            };
            box_ex_binance::Binance::new(NoKms, http, base)
        },
    )
    .await;
}

#[tokio::test]
async fn a_million_on_coinbase() {
    let product = json!({"product_id": "BTC-USD", "price": BTC, "price_increment": "0.01",
        "base_increment": "0.00000001", "base_min_size": "0.00000001", "quote_currency_id": "USD",
        "status": "online", "trading_disabled": false, "is_disabled": false, "cancel_only": false,
        "product_type": "SPOT"});
    each(
        "coinbase",
        vec![case("spot:BTC-USD", "10", vec![product])],
        |http, _| box_ex_coinbase::Coinbase::new(NoKms, http, "https://coinbase.test"),
    )
    .await;
}

#[tokio::test]
async fn a_million_on_deribit() {
    let call = "BTC-27DEC26-100000-C";
    let put = "BTC_USDC-27DEC26-100000-P";
    // `kind` and `inverse` of an instrument with sizes of 1 and the tick given.
    let info = |name: &str, kind: &str, inverse: bool, tick: f64| {
        let (t, settle, quote) = match (inverse, kind) {
            (true, "option") => ("reversed", "BTC", "BTC"),
            (true, _) => ("reversed", "BTC", "USD"),
            _ => ("linear", "USDC", "USDC"),
        };
        json!({"jsonrpc": "2.0", "result": {"instrument_name": name, "kind": kind,
            "instrument_type": t, "is_active": true, "settlement_currency": settle,
            "quote_currency": quote, "base_currency": "BTC", "tick_size": tick, "contract_size": 1,
            "min_trade_amount": 1, "strike": 100000,
            "option_type": if name.ends_with('C') { "call" } else { "put" }}})
    };
    let index = |name: &str| {
        json!({"jsonrpc": "2.0", "result": {"instrument_name": name, "mark_price": 1,
            "index_price": 100000}})
    };
    each(
        "deribit",
        vec![
            case(
                "future:BTC-PERPETUAL",
                "1000000",
                vec![info("BTC-PERPETUAL", "future", true, 0.5)],
            ),
            case(
                "future:BTC_USDC-PERPETUAL",
                "10",
                vec![info("BTC_USDC-PERPETUAL", "future", false, 0.5)],
            ),
            // 100 options at 0.1 BTC, that is 10,000 USD each.
            Case {
                price: "0.1",
                ..case(
                    "option:BTC-27DEC26-100000-C",
                    "100",
                    vec![index(call), info(call, "option", true, 0.1)],
                )
            },
            // Sold: 10 BTC of the underlying; a margin of 10 % and the option's price, 0.1 BTC, for each.
            Case {
                side: "sell",
                price: "0.1",
                size: "200000",
                ..case(
                    "option:BTC-27DEC26-100000-C",
                    "10",
                    vec![index(call), info(call, "option", true, 0.1)],
                )
            },
            Case {
                price: "10000",
                ..case(
                    "option:BTC_USDC-27DEC26-100000-P",
                    "100",
                    vec![index(put), info(put, "option", false, 5.0)],
                )
            },
        ],
        |http, _| box_ex_deribit::Deribit::new(NoKms, http, "https://deribit.test"),
    )
    .await;
}

#[tokio::test]
async fn a_million_on_okx() {
    let ok = |v: Value| json!({"code": "0", "msg": "", "data": [v]});
    let item = |id: &str, t: &str, edit: Value| {
        let mut v = json!({"instType": t, "instId": id, "state": "live", "quoteCcy": "", "tickSz": "0.1",
            "lotSz": "1", "minSz": "1", "uly": "BTC-USD", "instFamily": "BTC-USD", "ctMult": "1",
            "ctVal": "", "ctValCcy": "BTC", "settleCcy": "BTC", "ctType": "", "optType": "", "stk": ""});
        for (k, x) in edit.as_object().unwrap() {
            v[k] = x.clone();
        }
        ok(v)
    };
    let name = "BTC-USD-261225-100000-C";
    let option = || {
        vec![
            item(
                name,
                "OPTION",
                json!({"ctVal": "1", "ctMult": "0.01", "optType": "C", "stk": "100000"}),
            ),
            ok(json!({"instId": "BTC-USD", "idxPx": BTC})),
        ]
    };
    let linear = json!({"uly": "BTC-USDT", "instFamily": "BTC-USDT", "ctType": "linear",
        "ctVal": "0.01", "settleCcy": "USDT"});
    let inverse = json!({"ctType": "inverse", "ctVal": "100", "ctValCcy": "USD"});
    each(
        "okx",
        vec![
            case(
                "spot:BTC-USDT",
                "10",
                vec![item("BTC-USDT", "SPOT", json!({"quoteCcy": "USDT"}))],
            ),
            case(
                "swap:BTC-USDT-SWAP",
                "1000",
                vec![item("BTC-USDT-SWAP", "SWAP", linear.clone())],
            ),
            case(
                "future:BTC-USDT-261225",
                "1000",
                vec![item("BTC-USDT-261225", "FUTURES", linear)],
            ),
            // 100 USD a contract.
            case(
                "swap:BTC-USD-SWAP",
                "10000",
                vec![item("BTC-USD-SWAP", "SWAP", inverse)],
            ),
            // 10,000 contracts of 0.01 BTC at 0.1 BTC a coin.
            Case {
                price: "0.1",
                ..case("option:BTC-USD-261225-100000-C", "10000", option())
            },
            Case {
                side: "sell",
                price: "0.1",
                size: "200000",
                ..case("option:BTC-USD-261225-100000-C", "1000", option())
            },
        ],
        |http, _| box_ex_okx::Okx::new(NoKms, http, "https://okx.test"),
    )
    .await;
}
