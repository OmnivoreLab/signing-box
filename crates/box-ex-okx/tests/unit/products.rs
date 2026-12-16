//! Contracts and options, margin modes, waiting orders, take-profit and stop-loss, leverage, cancel and amend, fills:
//! the exact bodies, every refusal, both answer codes, the pages, and the endpoints.

use super::*;
use box_ex_core::{ContractKind, Fill, Instrument, LeverageMode, OrderPlan, OrderTerms, Prepared};
use box_ex_okx::{CATEGORIES, CHANGE_REFUSALS, MAX_PAGES, PUBLIC_ENDPOINTS, SIGNED_ENDPOINTS};
use pb_formats::order::{
    ChangeAction, MarginMode, OrderChange, OrderIdKind, TimeInForce, TriggerDirection,
};

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;

fn dd(s: &str) -> D {
    s.parse().unwrap()
}

fn acct() -> Account {
    account(KeyKind::Hmac, Some("pp"))
}

fn inst(symbol: &str) -> Instrument {
    Instrument::parse(symbol, CATEGORIES).unwrap()
}

/// A limit buy of 2 at 64000 in cross, nothing else.
fn plan_on(symbol: &str) -> OrderPlan {
    OrderPlan {
        instrument: inst(symbol),
        client_order_id: CID.into(),
        buy: true,
        qty: dd("2"),
        limit_price: Some(dd("64000")),
        reduce_only: false,
        set_leverage: None,
        notional_usd: D::ONE,
        size_usd: D::ONE,
        terms: OrderTerms {
            margin_mode: Some(MarginMode::Cross),
            ..OrderTerms::default()
        },
        change: None,
    }
}

fn change(action: ChangeAction, kind: OrderIdKind) -> OrderPlan {
    let mut p = plan_on("swap:BTC-USDT-SWAP");
    p.terms = OrderTerms::default();
    p.change = Some(OrderChange {
        action,
        exchange_order_id: "777".into(),
        kind,
    });
    p
}

/// The signed requests as (path, body); every signature is checked.
async fn requests(plan: &OrderPlan) -> Vec<(String, Value)> {
    let (kms, http) = (FakeKms::default(), Script::default());
    let mut receipts = vec![];
    let p = adapter(&kms, &http)
        .prepare(&acct(), plan, &mut receipts)
        .await
        .unwrap();
    assert_eq!(receipts.len(), p.requests.len());
    assert!(http.sent().is_empty());
    p.requests
        .iter()
        .map(|r| {
            let path = r.url.strip_prefix("https://okx.test").unwrap();
            let body = std::str::from_utf8(&r.body).unwrap();
            assert_eq!(r.method, "POST");
            assert_eq!(
                header(r, "OK-ACCESS-SIGN"),
                expected_sign(&format!("{NOW_ISO}POST{path}{body}"))
            );
            (path.to_string(), serde_json::from_str(body).unwrap())
        })
        .collect()
}

async fn one(plan: &OrderPlan) -> (String, Value) {
    let mut r = requests(plan).await;
    assert_eq!(r.len(), 1);
    r.remove(0)
}

/// Refused before any KMS call, with a text that names the field.
async fn refused(plan: &OrderPlan, names: &str) {
    let (kms, http) = (FakeKms::default(), Script::default());
    let r = adapter(&kms, &http)
        .prepare(&acct(), plan, &mut vec![])
        .await;
    match r {
        Err(AdapterError::Malformed(m)) => assert!(m.contains(names), "{names}: {m}"),
        other => panic!("{names}: {other:?}"),
    }
    assert_eq!(*kms.0.lock().unwrap(), 0);
    assert!(http.sent().is_empty());
}

const ORDER: &str = "/api/v5/trade/order";
const ALGO: &str = "/api/v5/trade/order-algo";

/// Every category in every margin mode: what PB sent, as it sent it.
#[tokio::test]
async fn every_category_goes_out_in_every_margin_mode() {
    for symbol in [
        "spot:BTC-USDT",
        "swap:BTC-USDT-SWAP",
        "future:BTC-USDT-260327",
        "option:BTC-USD-260327-90000-C",
    ] {
        for (mode, sent) in [
            (MarginMode::Cash, "cash"),
            (MarginMode::Cross, "cross"),
            (MarginMode::Isolated, "isolated"),
        ] {
            let mut p = plan_on(symbol);
            p.terms.margin_mode = Some(mode);
            let id = symbol.split_once(':').unwrap().1;
            assert_eq!(
                one(&p).await,
                (
                    ORDER.to_string(),
                    json!({"instId": id, "tdMode": sent, "side": "buy", "ordType": "limit",
                           "px": "64000", "sz": "2", "clOrdId": CID})
                )
            );
            // A market sell; only spot in cash says which currency its size is in.
            p.buy = false;
            p.limit_price = None;
            let mut want = json!({"instId": id, "tdMode": sent, "side": "sell",
                                  "ordType": "market", "sz": "2", "clOrdId": CID});
            if symbol.starts_with("spot") && sent == "cash" {
                want["tgtCcy"] = json!("base_ccy");
            }
            assert_eq!(one(&p).await, (ORDER.to_string(), want), "{symbol} {sent}");
        }
        let mut p = plan_on(symbol);
        p.terms.margin_mode = None;
        refused(&p, "margin_mode").await;
    }
}

/// The time in force is OKX's `ordType`; a market order has none.
#[tokio::test]
async fn time_in_force_is_the_order_type() {
    for (tif, ord_type) in [
        (None, "limit"),
        (Some(TimeInForce::Gtc), "limit"),
        (Some(TimeInForce::Ioc), "ioc"),
        (Some(TimeInForce::Fok), "fok"),
        (Some(TimeInForce::PostOnly), "post_only"),
    ] {
        let mut p = plan_on("swap:BTC-USDT-SWAP");
        p.terms.time_in_force = tif;
        assert_eq!(
            one(&p).await,
            (
                ORDER.to_string(),
                json!({"instId": "BTC-USDT-SWAP", "tdMode": "cross", "side": "buy",
                       "ordType": ord_type, "px": "64000", "sz": "2", "clOrdId": CID})
            )
        );
        p.limit_price = None;
        if tif.is_some() {
            refused(&p, "time_in_force").await;
        }
    }
}

/// A trigger goes to the waiting orders, with the box's id as `algoClOrdId`; -1 is the market.
#[tokio::test]
async fn triggers_are_waiting_orders() {
    let mut p = plan_on("swap:BTC-USDT-SWAP");
    p.terms.trigger = Some((dd("63000.5"), None));
    let body = |price: &str| {
        json!({"instId": "BTC-USDT-SWAP", "tdMode": "cross", "side": "buy", "ordType": "trigger",
               "sz": "2", "algoClOrdId": CID, "triggerPx": "63000.5", "orderPx": price})
    };
    assert_eq!(one(&p).await, (ALGO.to_string(), body("64000")));
    p.terms.time_in_force = Some(TimeInForce::Gtc);
    assert_eq!(one(&p).await, (ALGO.to_string(), body("64000")));
    for (tif, sent) in [(TimeInForce::Ioc, "ioc"), (TimeInForce::Fok, "fok")] {
        p.terms.time_in_force = Some(tif);
        let mut want = body("64000");
        want["advanceOrdType"] = json!(sent);
        assert_eq!(one(&p).await, (ALGO.to_string(), want));
    }
    p.terms.time_in_force = None;
    p.limit_price = None;
    assert_eq!(one(&p).await, (ALGO.to_string(), body("-1")));

    // Spot in cash: limit orders and market sells.
    let mut s = plan_on("spot:BTC-USDT");
    s.terms.margin_mode = Some(MarginMode::Cash);
    s.terms.trigger = Some((dd("63000.5"), None));
    let spot = |side: &str, price: &str| {
        json!({"instId": "BTC-USDT", "tdMode": "cash", "side": side, "ordType": "trigger",
               "sz": "2", "algoClOrdId": CID, "triggerPx": "63000.5", "orderPx": price})
    };
    assert_eq!(one(&s).await, (ALGO.to_string(), spot("buy", "64000")));
    s.buy = false;
    s.limit_price = None;
    assert_eq!(one(&s).await, (ALGO.to_string(), spot("sell", "-1")));
}

/// What OKX has no field for is refused and named, never dropped.
#[tokio::test]
async fn a_trigger_that_cannot_be_said_is_refused() {
    let mut base = plan_on("swap:BTC-USDT-SWAP");
    base.terms.trigger = Some((dd("63000.5"), None));
    for d in [TriggerDirection::Up, TriggerDirection::Down] {
        let mut p = base.clone();
        p.terms.trigger = Some((dd("63000.5"), Some(d)));
        refused(&p, "trigger direction").await;
    }
    let mut p = base.clone();
    p.terms.time_in_force = Some(TimeInForce::PostOnly);
    refused(&p, "time_in_force").await;
    for tif in [TimeInForce::Gtc, TimeInForce::Ioc, TimeInForce::Fok] {
        let mut p = base.clone();
        p.limit_price = None;
        p.terms.time_in_force = Some(tif);
        refused(&p, "time_in_force").await;
    }
}

/// A closing stop: reduce-only goes out with the trigger, for a market and for a limit exit.
#[tokio::test]
async fn a_trigger_can_be_reduce_only() {
    for (category, id) in [("swap", "BTC-USDT-SWAP"), ("future", "BTC-USDT-260327")] {
        for (price, sent) in [(None, "-1"), (Some(dd("62900")), "62900")] {
            let mut p = plan_on(&format!("{category}:{id}"));
            p.buy = false;
            p.limit_price = price;
            p.reduce_only = true;
            p.terms.trigger = Some((dd("63000.5"), None));
            assert_eq!(
                one(&p).await,
                (
                    ALGO.to_string(),
                    json!({"instId": id, "tdMode": "cross", "side": "sell", "ordType": "trigger",
                           "sz": "2", "algoClOrdId": CID, "triggerPx": "63000.5", "orderPx": sent,
                           "reduceOnly": true})
                )
            );
            p.terms.stop_loss = Some(dd("60000"));
            refused(&p, "stop_loss").await;
        }
    }
    // Spot in cash has no reduce-only, with a trigger or without.
    let mut p = plan_on("spot:BTC-USDT");
    p.terms.margin_mode = Some(MarginMode::Cash);
    p.terms.trigger = Some((dd("63000.5"), None));
    p.reduce_only = true;
    refused(&p, "reduce_only").await;
}

/// OKX would take the size of these spot buys in USDT: 2 coins would become 2 USDT.
#[tokio::test]
async fn a_spot_market_buy_sized_in_the_quote_currency_is_refused() {
    for (mode, trigger) in [
        (MarginMode::Cross, false),
        (MarginMode::Isolated, false),
        (MarginMode::Cash, true),
        (MarginMode::Cross, true),
    ] {
        let mut p = plan_on("spot:BTC-USDT");
        p.limit_price = None;
        p.terms.margin_mode = Some(mode);
        p.terms.trigger = trigger.then(|| (dd("63000.5"), None));
        refused(&p, "qty").await;
    }
}

/// Take-profit and stop-loss, each alone and together, on working and on waiting orders: market exits.
#[tokio::test]
async fn take_profit_and_stop_loss_are_attached() {
    let (tp, sl) = (Some(dd("70000")), Some(dd("60000.5")));
    for (tp, sl, attached) in [
        (tp, None, json!([{"tpTriggerPx": "70000", "tpOrdPx": "-1"}])),
        (
            None,
            sl,
            json!([{"slTriggerPx": "60000.5", "slOrdPx": "-1"}]),
        ),
        (
            tp,
            sl,
            json!([{"tpTriggerPx": "70000", "tpOrdPx": "-1", "slTriggerPx": "60000.5",
                    "slOrdPx": "-1"}]),
        ),
    ] {
        let mut p = plan_on("future:BTC-USDT-260327");
        (p.terms.take_profit, p.terms.stop_loss) = (tp, sl);
        assert_eq!(
            one(&p).await,
            (
                ORDER.to_string(),
                json!({"instId": "BTC-USDT-260327", "tdMode": "cross", "side": "buy",
                       "ordType": "limit", "px": "64000", "sz": "2", "clOrdId": CID,
                       "attachAlgoOrds": attached})
            )
        );
        let mut w = p.clone();
        w.terms.trigger = Some((dd("63000"), None));
        assert_eq!(
            one(&w).await,
            (
                ALGO.to_string(),
                json!({"instId": "BTC-USDT-260327", "tdMode": "cross", "side": "buy",
                       "ordType": "trigger", "sz": "2", "algoClOrdId": CID, "triggerPx": "63000",
                       "orderPx": "64000", "attachAlgoOrds": attached})
            )
        );
        p.reduce_only = true;
        refused(&p, "take_profit").await;
    }
}

#[tokio::test]
async fn reduce_only_is_sent() {
    for symbol in ["swap:BTC-USDT-SWAP", "spot:BTC-USDT"] {
        let mut p = plan_on(symbol);
        p.reduce_only = true;
        let id = symbol.split_once(':').unwrap().1;
        assert_eq!(
            one(&p).await,
            (
                ORDER.to_string(),
                json!({"instId": id, "tdMode": "cross", "side": "buy", "ordType": "limit",
                       "px": "64000", "sz": "2", "clOrdId": CID, "reduceOnly": true})
            )
        );
    }
    let mut p = plan_on("spot:BTC-USDT");
    p.reduce_only = true;
    p.terms.margin_mode = Some(MarginMode::Cash);
    refused(&p, "reduce_only").await;
}

const SET: &str = "/api/v5/account/set-leverage";

/// The leverage is set first, for the order's own instrument and margin mode, with the order's value.
#[tokio::test]
async fn leverage_is_set_before_the_order() {
    for (symbol, mode, sent) in [
        ("swap:BTC-USDT-SWAP", MarginMode::Cross, "cross"),
        ("swap:BTC-USDT-SWAP", MarginMode::Isolated, "isolated"),
        ("future:BTC-USDT-260327", MarginMode::Cross, "cross"),
        ("future:BTC-USDT-260327", MarginMode::Isolated, "isolated"),
        ("spot:BTC-USDT", MarginMode::Isolated, "isolated"),
    ] {
        let mut p = plan_on(symbol);
        p.terms.margin_mode = Some(mode);
        p.set_leverage = Some(dd("2.50"));
        let id = symbol.split_once(':').unwrap().1;
        let order = json!({"instId": id, "tdMode": sent, "side": "buy", "ordType": "limit",
                           "px": "64000", "sz": "2", "clOrdId": CID});
        assert_eq!(
            requests(&p).await,
            [
                (
                    SET.to_string(),
                    json!({"instId": id, "lever": "2.5", "mgnMode": sent})
                ),
                (ORDER.to_string(), order)
            ]
        );
    }
    for (symbol, mode) in [
        ("spot:BTC-USDT", MarginMode::Cash),
        ("spot:BTC-USDT", MarginMode::Cross),
        ("swap:BTC-USDT-SWAP", MarginMode::Cash),
    ] {
        let mut p = plan_on(symbol);
        p.terms.margin_mode = Some(mode);
        p.set_leverage = Some(dd("2"));
        refused(&p, "leverage").await;
    }
}

/// The order goes out only after OKX confirmed exactly this leverage for this margin mode.
#[tokio::test]
async fn an_unconfirmed_leverage_stops_the_order() {
    let mut p = plan_on("swap:BTC-USDT-SWAP");
    p.set_leverage = Some(dd("3"));
    let set = |lever: &str, mode: &str| {
        ok(json!([{"instId": "BTC-USDT-SWAP", "lever": lever, "mgnMode": mode, "posSide": ""}]))
    };
    let unconfirmed = || Sent::Rejected {
        code: "set_leverage_unconfirmed".into(),
    };
    for (answer, want) in [
        (set("5", "cross"), unconfirmed()),
        (set("3", "isolated"), unconfirmed()),
        (ok(json!([])), unconfirmed()),
        (ok(json!([{"mgnMode": "cross"}])), unconfirmed()),
        (reply(502, json!({})), unconfirmed()),
        (Err(HttpError::MaybeSent("timeout".into())), unconfirmed()),
        (
            Err(HttpError::NotSent("down".into())),
            Sent::NotSent {
                reason: "down".into(),
            },
        ),
        (
            reply(200, json!({"code": "59000", "msg": "", "data": []})),
            Sent::Rejected {
                code: "set_leverage:59000".into(),
            },
        ),
    ] {
        let (kms, http) = (FakeKms::default(), Script::new(vec![answer]));
        let a = adapter(&kms, &http);
        let prepared = a.prepare(&acct(), &p, &mut vec![]).await.unwrap();
        assert_eq!(a.send(&prepared).await, want);
        assert_eq!(http.sent().len(), 1, "the order was not sent");
    }
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![set("3.0", "cross"), place("0", "9", "0")]),
    );
    let a = adapter(&kms, &http);
    let prepared = a.prepare(&acct(), &p, &mut vec![]).await.unwrap();
    assert_eq!(
        a.send(&prepared).await,
        Sent::Accepted {
            exchange_order_id: "9".into()
        }
    );
    assert!(
        http.sent() == prepared.requests,
        "the prepared bytes, in order"
    );
}

#[tokio::test]
async fn cancel_and_amend_bodies() {
    use ChangeAction::{Amend, Cancel};
    use OrderIdKind::{Order, Trigger};
    assert_eq!(
        one(&change(Cancel, Order)).await,
        (
            "/api/v5/trade/cancel-order".to_string(),
            json!({"instId": "BTC-USDT-SWAP", "ordId": "777"})
        )
    );
    assert_eq!(
        one(&change(Cancel, Trigger)).await,
        (
            "/api/v5/trade/cancel-algos".to_string(),
            json!([{"instId": "BTC-USDT-SWAP", "algoId": "777"}])
        )
    );
    assert_eq!(
        one(&change(Amend, Order)).await,
        (
            "/api/v5/trade/amend-order".to_string(),
            json!({"instId": "BTC-USDT-SWAP", "ordId": "777", "newSz": "2", "newPx": "64000"})
        )
    );
    refused(&change(Amend, Trigger), "trigger price").await;
    let mut p = change(Amend, Order);
    p.limit_price = None;
    refused(&p, "price").await;
    let mut p = change(Cancel, Order);
    if let Some(c) = &mut p.change {
        c.exchange_order_id = "7&instId=ETH-USDT".into();
    }
    refused(&p, "order id").await;
}

/// `code` and the item's `sCode` are both read, for every kind of request.
#[tokio::test]
async fn both_answer_codes_are_read_for_every_request() {
    use ChangeAction::{Amend, Cancel};
    let mut waiting = plan_on("swap:BTC-USDT-SWAP");
    waiting.terms.trigger = Some((dd("63000"), None));
    for (plan, id, is_change) in [
        (plan_on("swap:BTC-USDT-SWAP"), "ordId", false),
        (waiting, "algoId", false),
        (change(Cancel, OrderIdKind::Order), "ordId", true),
        (change(Cancel, OrderIdKind::Trigger), "algoId", true),
        (change(Amend, OrderIdKind::Order), "ordId", true),
    ] {
        let answer = |code: &str, s_code: &str, value: &str| {
            let mut item = json!({"sCode": s_code, "sMsg": ""});
            item[id] = json!(value);
            reply(200, json!({"code": code, "msg": "", "data": [item]}))
        };
        let rejected = |c: &str| Sent::Rejected { code: c.into() };
        let mut cases = vec![
            (
                answer("0", "0", "9"),
                Sent::Accepted {
                    exchange_order_id: "9".into(),
                },
            ),
            (answer("0", "51000", "9"), Sent::Unknown),
            (answer("1", "0", "9"), Sent::Unknown),
            (answer("0", "0", ""), Sent::Unknown),
            (answer("1", "51000", ""), rejected("51000")),
            (answer("1", "50004", ""), Sent::Unknown),
            (
                reply(200, json!({"code": "50102", "msg": "", "data": []})),
                rejected("50102"),
            ),
            (
                reply(
                    200,
                    json!({"code": "0", "data": [{"sCode": "0", "ordId": "9", "algoId": "9"},
                                                 {"sCode": "0", "ordId": "8", "algoId": "8"}]}),
                ),
                Sent::Unknown,
            ),
            (reply(502, json!({})), Sent::Unknown),
            (Err(HttpError::MaybeSent("timeout".into())), Sent::Unknown),
        ];
        for c in CHANGE_REFUSALS {
            let want = if is_change {
                rejected(c)
            } else {
                Sent::Unknown
            };
            cases.push((answer("1", c, ""), want));
        }
        for (i, (answer, want)) in cases.into_iter().enumerate() {
            let (kms, http) = (FakeKms::default(), Script::new(vec![answer]));
            let a = adapter(&kms, &http);
            let p = a.prepare(&acct(), &plan, &mut vec![]).await.unwrap();
            assert_eq!(a.send(&p).await, want, "{id} change {is_change} case {i}");
        }
    }
}

/// `send` takes what `prepare` builds and nothing else.
#[tokio::test]
async fn send_refuses_other_requests() {
    let (kms, http) = (FakeKms::default(), Script::default());
    let a = adapter(&kms, &http);
    let mut p = plan_on("swap:BTC-USDT-SWAP");
    p.set_leverage = Some(dd("3"));
    let good = a.prepare(&acct(), &p, &mut vec![]).await.unwrap().requests;
    let (set, order) = (good[0].clone(), good[1].clone());
    let mut elsewhere = order.clone();
    elsewhere.url = "https://okx.test/api/v5/asset/transfer".into();
    let mut other_host = order.clone();
    other_host.url = format!("https://other.test{ORDER}");
    for requests in [
        vec![set.clone()],
        vec![elsewhere.clone()],
        vec![other_host],
        vec![order.clone(), set.clone()],
        vec![set.clone(), set.clone()],
        vec![elsewhere, order.clone()],
        vec![set.clone(), set, order],
    ] {
        let sent = a
            .send(&Prepared {
                client_order_id: CID.into(),
                requests,
            })
            .await;
        assert!(matches!(sent, Sent::Rejected { .. }), "{sent:?}");
    }
    assert!(http.sent().is_empty());
}

fn contract(id: &str, edit: &[(&str, &str)]) -> Value {
    let mut v = json!({"instType": "SWAP", "instId": id, "uly": "BTC-USDT", "instFamily": "BTC-USDT",
        "ctType": "linear", "ctVal": "0.01", "ctMult": "1", "ctValCcy": "BTC", "settleCcy": "USDT",
        "quoteCcy": "", "tickSz": "0.1", "lotSz": "0.01", "minSz": "0.01", "state": "live"});
    for (k, x) in edit {
        v[*k] = json!(x);
    }
    v
}

const INVERSE: &[(&str, &str)] = &[
    ("uly", "BTC-USD"),
    ("ctType", "inverse"),
    ("ctVal", "100"),
    ("ctValCcy", "USD"),
    ("settleCcy", "BTC"),
    ("lotSz", "1"),
    ("minSz", "1"),
];

/// The size of a contract comes from OKX and is read again for every order.
#[tokio::test]
async fn contract_sizes() {
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![
            ok(json!([contract("BTC-USDT-SWAP", &[])])),
            ok(json!([contract("BTC-USDT-SWAP", &[("ctMult", "10")])])),
            ok(json!([contract("BTC-USD-SWAP", INVERSE)])),
            ok(json!([contract(
                "BTC-USDT-260327",
                &[("instType", "FUTURES")]
            )])),
            ok(json!([contract(
                "BTC-USD_UM-SWAP",
                &[("uly", "BTC-USD"), ("settleCcy", "USDC")]
            )])),
        ]),
    );
    let a = adapter(&kms, &http);
    let linear = |quote: &str, coins: &str| ContractKind::LinearContracts {
        quote: quote.into(),
        coins: dd(coins),
    };
    for (symbol, kind) in [
        ("swap:BTC-USDT-SWAP", linear("USDT", "0.01")),
        ("swap:BTC-USDT-SWAP", linear("USDT", "0.1")),
        (
            "swap:BTC-USD-SWAP",
            ContractKind::Inverse {
                contract_usd: dd("100"),
            },
        ),
        ("future:BTC-USDT-260327", linear("USDT", "0.01")),
        ("swap:BTC-USD_UM-SWAP", linear("USD", "0.01")),
    ] {
        let r = a.rules(&inst(symbol)).await.unwrap();
        assert_eq!(
            (r.kind, r.leverage, r.tick),
            (kind, LeverageMode::PerInstrument, dd("0.1"))
        );
    }
    let urls: Vec<String> = http.sent().into_iter().map(|r| r.url.clone()).collect();
    let url = |t: &str, id: &str| {
        format!("https://okx.test/api/v5/public/instruments?instType={t}&instId={id}")
    };
    assert_eq!(
        urls,
        [
            url("SWAP", "BTC-USDT-SWAP"),
            url("SWAP", "BTC-USDT-SWAP"),
            url("SWAP", "BTC-USD-SWAP"),
            url("FUTURES", "BTC-USDT-260327"),
            url("SWAP", "BTC-USD_UM-SWAP"),
        ]
    );
}

/// A contract whose size is not exactly understood is not traded.
#[tokio::test]
async fn contract_sizes_not_understood_are_refused() {
    let linear: &[&[(&str, &str)]] = &[
        &[("ctValCcy", "USDT")],
        &[("ctValCcy", "ETH")],
        &[("ctValCcy", "")],
        &[("ctType", "")],
        &[("ctType", "quanto")],
        &[("ctType", "inverse")],
        &[("settleCcy", "BTC")],
        &[("settleCcy", "")],
        &[("uly", "")],
        &[("uly", "BTCUSDT")],
        &[("uly", "BTC-USDT-X")],
        &[("ctVal", "0")],
        &[("ctVal", "")],
        &[("ctMult", "-1")],
        &[("ctMult", "")],
        &[("instType", "FUTURES")],
        &[("state", "suspend")],
        &[("state", "preopen")],
        &[("tickSz", "0")],
    ];
    let inverse: &[&[(&str, &str)]] = &[
        &[("ctValCcy", "BTC")],
        &[("settleCcy", "USDT")],
        &[("uly", "BTC-USDT")],
        &[("ctType", "linear")],
    ];
    type Edits<'a> = &'a [(&'a str, &'a str)];
    let start: [(Edits, &[Edits]); 2] = [(&[], linear), (INVERSE, inverse)];
    for (base, edits) in start {
        for edit in edits {
            let all = [base, *edit].concat();
            let (kms, http) = (
                FakeKms::default(),
                Script::new(vec![ok(json!([contract("BTC-USDT-SWAP", &all)]))]),
            );
            let r = adapter(&kms, &http)
                .rules(&inst("swap:BTC-USDT-SWAP"))
                .await;
            assert!(
                matches!(
                    r,
                    Err(AdapterError::Malformed(_) | AdapterError::Protocol(_))
                ),
                "{edit:?}: {r:?}"
            );
        }
    }
}

/// The order's value.
fn worth(p: &OrderPlan) -> Option<D> {
    Some(p.notional_usd)
}

/// plan: contracts × coins × price, the leverage the order names, the terms as sent; an amend is planned as a new limit
/// order and keeps what it changes.
#[tokio::test]
async fn contract_orders_and_amends_are_planned() {
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![
            ok(json!([contract("BTC-USDT-SWAP", &[])])),
            ok(json!([contract("BTC-USDT-SWAP", &[])])),
            ok(json!([contract("BTC-USDT-SWAP", &[])])),
        ]),
    );
    let a = adapter(&kms, &http);
    let r = D::from(64000);
    let o = order(
        "swap:BTC-USDT-SWAP",
        "buy",
        "limit",
        "2",
        Some("64000"),
        Some("3"),
        false,
    );
    let p = a.plan(&o, r, None).await.unwrap();
    assert_eq!(worth(&p), Some(dd("1280")), "2 × 0.01 × 64000");
    assert_eq!(
        (p.set_leverage, &p.terms.margin_mode),
        (Some(dd("3")), &Some(MarginMode::Cross))
    );

    let mut amend = o.clone();
    (amend.leverage, amend.margin_mode) = (None, None);
    amend.change = Some(OrderChange {
        action: ChangeAction::Amend,
        exchange_order_id: "777".into(),
        kind: OrderIdKind::Order,
    });
    let p = a.plan(&amend, r, None).await.unwrap();
    assert_eq!(
        (p.change.clone(), worth(&p)),
        (amend.change.clone(), Some(dd("1280")))
    );
    let mut off = amend.clone();
    off.qty = pb_formats::Decimal("2.001".into());
    assert!(matches!(
        a.plan(&off, r, None).await,
        Err(AdapterError::Malformed(_))
    ));
    let mut cancel = amend;
    if let Some(c) = &mut cancel.change {
        c.action = ChangeAction::Cancel;
    }
    assert!(matches!(
        a.plan(&cancel, r, None).await,
        Err(AdapterError::Malformed(_))
    ));
    assert_eq!(http.sent().len(), 3);
}

/// The refusals come from plan already, where the caller gets their text; the instrument is the only thing read.
#[tokio::test]
async fn plan_refuses_what_cannot_be_said() {
    type Edit = fn(&mut pb_formats::order::OrderRequest);
    let edits: [(&str, Edit); 3] = [
        ("margin_mode", |o| o.margin_mode = None),
        ("time_in_force", |o| {
            o.order_type = pb_formats::order::OrderType::Market;
            o.price = None;
            o.time_in_force = Some(TimeInForce::Gtc);
        }),
        ("trigger direction", |o| {
            o.trigger = Some(pb_formats::order::Trigger {
                price: pb_formats::Decimal("63000".into()),
                direction: Some(TriggerDirection::Down),
            })
        }),
    ];
    for (names, edit) in edits {
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![ok(json!([contract("BTC-USDT-SWAP", &[])]))]),
        );
        let mut o = order(
            "swap:BTC-USDT-SWAP",
            "buy",
            "limit",
            "2",
            Some("64000"),
            None,
            false,
        );
        edit(&mut o);
        match adapter(&kms, &http).plan(&o, D::from(64000), None).await {
            Err(AdapterError::Malformed(m)) => assert!(m.contains(names), "{m}"),
            other => panic!("{names}: {other:?}"),
        }
    }
}

/// On spot, margin decides whether a leverage and reduce-only exist.
#[tokio::test]
async fn spot_on_margin_is_planned() {
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![instruments(
            "0.1",
            "0.00000001",
            "0.00001",
            "USDT",
            "live",
        )]),
    );
    let a = adapter(&kms, &http);
    let mut o = order(
        "spot:BTC-USDT",
        "buy",
        "limit",
        "0.001",
        Some("64000"),
        Some("3"),
        true,
    );
    let plan = |o| {
        let a = &a;
        async move { a.plan(&o, D::from(64000), None).await }
    };
    assert!(plan(o.clone()).await.is_err(), "reduce-only in cash");
    o.reduce_only = false;
    assert!(plan(o.clone()).await.is_err(), "leverage in cash");
    o.margin_mode = Some(MarginMode::Cross);
    assert!(plan(o.clone()).await.is_err(), "leverage in cross");
    // A reduce-only order sets no leverage, also when it names one.
    o.reduce_only = true;
    for mode in [MarginMode::Cross, MarginMode::Isolated] {
        o.margin_mode = Some(mode);
        let p = plan(o.clone()).await.unwrap();
        assert_eq!((p.set_leverage, p.reduce_only), (None, true));
    }
    o.reduce_only = false;
    let p = plan(o.clone()).await.unwrap();
    assert_eq!((p.set_leverage, p.reduce_only), (Some(dd("3")), false));
}

#[tokio::test]
async fn contracts_are_referenced_at_the_mark_price() {
    let row =
        |id: &str, px: Value| json!({"instType": "SWAP", "instId": id, "markPx": px, "ts": "1"});
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![
            ok(json!([
                row("ETH-USDT-SWAP", json!("1")),
                row("BTC-USDT-SWAP", json!("64000.5"))
            ])),
            ok(json!([row("ETH-USDT-SWAP", json!("1"))])),
            ok(json!([row("BTC-USDT-SWAP", json!("0"))])),
            ok(json!([row("BTC-USDT-SWAP", json!(64000))])),
            ok(json!([])),
            reply(503, json!({})),
        ]),
    );
    let a = adapter(&kms, &http);
    let s = "swap:BTC-USDT-SWAP";
    assert_eq!(a.reference_price(s).await, Ok(dd("64000.5")));
    for _ in 0..5 {
        assert!(a.reference_price(s).await.is_err());
    }
    assert!(http.sent().iter().all(|r| r.headers.is_empty()
        && r.url
            == "https://okx.test/api/v5/public/mark-price?instType=SWAP&instId=BTC-USDT-SWAP"));
}

const OPTION: &str = "BTC-USD-260327-90000-C";

fn option(edit: &[(&str, &str)]) -> Value {
    let mut v = contract(
        OPTION,
        &[
            ("instType", "OPTION"),
            ("uly", "BTC-USD"),
            ("instFamily", "BTC-USD"),
            ("ctType", ""),
            ("ctVal", "1"),
            ("ctMult", "0.01"),
            ("settleCcy", "BTC"),
            ("optType", "C"),
            ("stk", "90000"),
            ("tickSz", "0.0001"),
        ],
    );
    for (k, x) in edit {
        v[*k] = json!(x);
    }
    v
}

fn index(px: &str) -> Reply {
    ok(json!([{"instId": "ETH-USD", "idxPx": "1"}, {"instId": "BTC-USD", "idxPx": px}]))
}

/// An option order is worth USD, never its coins: a purchase its premium, a sale its margin for the size and the
/// underlying for turnover, an amend the larger of each.
#[tokio::test]
async fn option_orders_are_valued_in_usd() {
    let symbol = format!("option:{OPTION}");
    // 200 contracts of 0.01 BTC are 2 BTC. The strike is 26000 out of the money, so the margin is 7 % of 64000 = 4480
    // and the option's price.
    for (side, t, price, amend, size, turnover) in [
        ("buy", "limit", Some("0.02"), false, "2560", "2560"),
        ("buy", "market", None, false, "1280", "1280"),
        ("sell", "limit", Some("0.02"), false, "11520", "128000"),
        ("sell", "market", None, false, "10240", "128000"),
        ("buy", "limit", Some("0.02"), true, "11520", "128000"),
    ] {
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![ok(json!([option(&[])])), index("64000")]),
        );
        let mut o = order(&symbol, side, t, "200", price, None, false);
        o.change = amend.then(|| OrderChange {
            action: ChangeAction::Amend,
            exchange_order_id: "777".into(),
            kind: OrderIdKind::Order,
        });
        let p = adapter(&kms, &http)
            .plan(&o, dd("0.01"), None)
            .await
            .unwrap();
        assert_eq!(
            (p.size_usd, p.notional_usd),
            (dd(size), dd(turnover)),
            "{side} {t}, amend {amend}"
        );
        assert_eq!(p.change, o.change);
        let urls: Vec<String> = http.sent().into_iter().map(|r| r.url.clone()).collect();
        assert_eq!(
            urls,
            [
                format!(
                    "https://okx.test/api/v5/public/instruments?instType=OPTION&instFamily=BTC-USD&instId={OPTION}"
                ),
                "https://okx.test/api/v5/market/index-tickers?instId=BTC-USD".to_string(),
            ]
        );
    }
}

/// Priced or settled in anything but the coin, of no known kind, or without an index price: no value, so no order.
#[tokio::test]
async fn options_that_cannot_be_valued_are_refused() {
    let o = order(
        &format!("option:{OPTION}"),
        "buy",
        "limit",
        "200",
        Some("0.02"),
        None,
        false,
    );
    for edit in [
        ("settleCcy", "USDC"),
        ("settleCcy", "USDT"),
        ("settleCcy", "USD"),
        ("ctValCcy", "USD"),
        ("ctVal", "0"),
        ("ctMult", ""),
        ("optType", ""),
        ("stk", ""),
        ("stk", "0"),
        ("uly", ""),
        ("uly", "BTC-EUR"),
    ] {
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![ok(json!([option(&[edit])])), index("64000")]),
        );
        let r = adapter(&kms, &http).plan(&o, dd("0.01"), None).await;
        assert!(r.is_err(), "{edit:?}: {r:?}");
    }
    for bad in [
        index("0"),
        index(""),
        ok(json!([{"instId": "ETH-USD", "idxPx": "64000"}])),
        ok(json!([])),
        reply(503, json!({})),
    ] {
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![ok(json!([option(&[])])), bad]),
        );
        let r = adapter(&kms, &http).plan(&o, dd("0.01"), None).await;
        assert!(r.is_err(), "{r:?}");
    }
}

/// A name that is no option of OKX is never asked for.
#[tokio::test]
async fn option_names() {
    for name in [
        "BTC-USD",
        "BTC-260327-90000-C",
        "BTC-USD-260327-90000-X",
        "BTC-USD--90000-C",
    ] {
        let (kms, http) = (FakeKms::default(), Script::default());
        let r = adapter(&kms, &http)
            .rules(&inst(&format!("option:{name}")))
            .await;
        assert!(
            matches!(r, Err(AdapterError::Malformed(_))),
            "{name}: {r:?}"
        );
        assert!(http.sent().is_empty());
    }
}

fn waiting(state: &str) -> Reply {
    ok(
        json!([{"instId": "BTC-USDT-SWAP", "algoId": "777", "algoClOrdId": CID, "state": state,
               "sz": "5"}]),
    )
}

fn working(state: &str, sz: &str, px: &str) -> Reply {
    ok(
        json!([{"instId": "BTC-USDT-SWAP", "ordId": "777", "clOrdId": "", "state": state, "sz": sz,
               "px": px}]),
    )
}

/// A lost answer to a waiting order: it is found by the same id, so it is never sent twice.
#[tokio::test]
async fn a_waiting_order_is_found_by_the_same_id() {
    let s = "swap:BTC-USDT-SWAP";
    for (state, want) in [
        ("live", OrderState::Open),
        ("pause", OrderState::Open),
        ("partially_effective", OrderState::Open),
        ("effective", OrderState::Closed),
        ("canceled", OrderState::Closed),
        ("order_failed", OrderState::Closed),
        ("partially_failed", OrderState::Closed),
    ] {
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![missing(), waiting(state)]),
        );
        let mut receipts = vec![];
        let r = adapter(&kms, &http)
            .order_status(&acct(), s, CID, &mut receipts)
            .await;
        assert_eq!(
            r,
            Ok(OrderStatus::Found {
                exchange_order_id: "777".into(),
                state: want
            })
        );
        assert_eq!(receipts.len(), 2);
        let urls: Vec<String> = http.sent().into_iter().map(|r| r.url.clone()).collect();
        assert_eq!(
            urls,
            [
                format!("https://okx.test{ORDER}?instId=BTC-USDT-SWAP&clOrdId={CID}"),
                format!("https://okx.test{ALGO}?algoClOrdId={CID}"),
            ]
        );
    }
    // Anything but "Order does not exist" for both is an error.
    for second in [
        waiting("new_state"),
        ok(json!([])),
        ok(json!([{"algoId": "777", "algoClOrdId": "other", "state": "live"}])),
        reply(200, json!({"code": "51000", "msg": "", "data": []})),
        reply(503, json!({})),
    ] {
        let (kms, http) = (FakeKms::default(), Script::new(vec![missing(), second]));
        let r = adapter(&kms, &http)
            .order_status(&acct(), s, CID, &mut vec![])
            .await;
        assert!(r.is_err(), "{r:?}");
    }
}

/// OKX drops a cancelled, unfilled order from its list after 2 hours: an old order is never "not found".
#[tokio::test]
async fn an_old_order_is_never_not_found() {
    let made = NOW - 60_000;
    struct At(i64);
    impl box_ex_core::Clock for At {
        fn trusted_now_ms(&self) -> Option<i64> {
            Some(self.0)
        }
        fn local_now_ms(&self) -> i64 {
            self.0
        }
    }
    for (age, known) in [
        (60_000, true),
        (110 * 60_000, true),
        (110 * 60_000 + 1, false),
    ] {
        let kms = FakeKms::default();
        let http = Script::new(vec![missing(), missing(), missing()]);
        let a = Okx::new(&kms, &http, "https://okx.test")
            .with_trusted_clock(std::sync::Arc::new(At(made + age)));
        let status = a
            .order_status(&acct(), "swap:BTC-USDT-SWAP", CID, &mut vec![])
            .await;
        let changed = a
            .change_status(
                &acct(),
                &change(ChangeAction::Cancel, OrderIdKind::Order),
                &mut vec![],
            )
            .await;
        for r in [status, changed] {
            if known {
                assert_eq!(r, Ok(OrderStatus::NotFound));
            } else {
                assert!(matches!(r, Err(AdapterError::Protocol(_))), "{r:?}");
            }
        }
    }
}

#[tokio::test]
async fn change_status_says_whether_the_change_is_in_force() {
    use ChangeAction::{Amend, Cancel};
    use OrderIdKind::{Order, Trigger};
    let cases = [
        (
            Cancel,
            Order,
            working("canceled", "5", "1"),
            Some(OrderState::Closed),
        ),
        (
            Cancel,
            Order,
            working("mmp_canceled", "5", "1"),
            Some(OrderState::Closed),
        ),
        (
            Cancel,
            Order,
            working("filled", "5", "1"),
            Some(OrderState::Filled),
        ),
        (Cancel, Order, working("live", "5", "1"), None),
        (Cancel, Order, working("partially_filled", "5", "1"), None),
        (Cancel, Order, missing(), None),
        (
            Cancel,
            Trigger,
            waiting("canceled"),
            Some(OrderState::Closed),
        ),
        (
            Cancel,
            Trigger,
            waiting("order_failed"),
            Some(OrderState::Closed),
        ),
        (Cancel, Trigger, waiting("live"), None),
        // Reached: its order is on the market and was not cancelled.
        (Cancel, Trigger, waiting("effective"), None),
        (
            Amend,
            Order,
            working("live", "2.0", "64000"),
            Some(OrderState::Open),
        ),
        (
            Amend,
            Order,
            working("filled", "2", "64000.0"),
            Some(OrderState::Filled),
        ),
        (Amend, Order, working("live", "5", "64000"), None),
        (Amend, Order, working("live", "2", "63000"), None),
    ];
    for (i, (action, kind, answer, want)) in cases.into_iter().enumerate() {
        let (kms, http) = (FakeKms::default(), Script::new(vec![answer]));
        let r = adapter(&kms, &http)
            .change_status(&acct(), &change(action, kind), &mut vec![])
            .await;
        let want = want.map_or(OrderStatus::NotFound, |state| OrderStatus::Found {
            exchange_order_id: "777".into(),
            state,
        });
        assert_eq!(r, Ok(want), "case {i}");
        let query = match kind {
            Order => format!("{ORDER}?instId=BTC-USDT-SWAP&ordId=777"),
            Trigger => format!("{ALGO}?algoId=777"),
        };
        assert_eq!(http.sent()[0].url, format!("https://okx.test{query}"));
    }
    for bad in [
        ok(json!([{"instId": "BTC-USDT-SWAP", "ordId": "778", "state": "canceled"}])),
        ok(json!([{"instId": "ETH-USDT-SWAP", "ordId": "777", "state": "canceled"}])),
        working("gone", "5", "1"),
        ok(json!([])),
        reply(503, json!({})),
    ] {
        let (kms, http) = (FakeKms::default(), Script::new(vec![bad]));
        let r = adapter(&kms, &http)
            .change_status(&acct(), &change(Cancel, Order), &mut vec![])
            .await;
        assert!(r.is_err(), "{r:?}");
    }
    let (kms, http) = (FakeKms::default(), Script::default());
    let r = adapter(&kms, &http)
        .change_status(&acct(), &plan_on("swap:BTC-USDT-SWAP"), &mut vec![])
        .await;
    assert!(
        r.is_err() && http.sent().is_empty(),
        "no change in the plan"
    );
}

/// The whole size of the open order an amend names, from OKX; anything else is an error.
#[tokio::test]
async fn order_size_is_the_open_orders_whole_size() {
    use OrderIdKind::{Order, Trigger};
    let cases = [
        (Order, working("live", "5", "1"), Some("5")),
        (Order, working("partially_filled", "5.50", "1"), Some("5.5")),
        (Order, working("filled", "5", "1"), None),
        (Order, working("canceled", "5", "1"), None),
        (Order, working("live", "0", "1"), None),
        (Order, working("live", "", "1"), None),
        (Order, missing(), None),
        (
            Order,
            ok(json!([{"instId": "ETH-USDT-SWAP", "ordId": "777", "state": "live", "sz": "5"}])),
            None,
        ),
        (
            Order,
            ok(json!([{"instId": "BTC-USDT-SWAP", "ordId": "778", "state": "live", "sz": "5"}])),
            None,
        ),
        (Order, reply(503, json!({})), None),
        (Trigger, waiting("live"), Some("5")),
        (Trigger, waiting("effective"), None),
        (
            Trigger,
            ok(json!([{"instId": "ETH-USDT-SWAP", "algoId": "777", "state": "live", "sz": "5"}])),
            None,
        ),
    ];
    for (i, (kind, answer, want)) in cases.into_iter().enumerate() {
        let (kms, http) = (FakeKms::default(), Script::new(vec![answer]));
        let r = adapter(&kms, &http)
            .order_size(&acct(), &change(ChangeAction::Amend, kind), &mut vec![])
            .await;
        match want {
            Some(w) => assert_eq!(r, Ok(dd(w)), "case {i}"),
            None => assert!(r.is_err(), "case {i}: {r:?}"),
        }
    }
}

fn fill(bill: u64, order: &str, client: &str, at: i64) -> Value {
    json!({"instType": "SWAP", "instId": "BTC-USDT-SWAP", "billId": bill.to_string(),
           "ordId": order, "clOrdId": client, "fillTime": at.to_string(), "ts": at.to_string()})
}

fn empty() -> Reply {
    ok(json!([]))
}

fn urls(http: &Script) -> Vec<String> {
    http.sent()
        .into_iter()
        .map(|r| r.url.replace("https://okx.test/api/v5/trade/", ""))
        .collect()
}

/// Every type, every page until an empty one; a fill before `since` is left out.
#[tokio::test]
async fn fills_of_every_type_and_page() {
    let since = NOW - DAY;
    let other = "f".repeat(32);
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![
            ok(json!([
                fill(30, "1", CID, NOW),
                fill(20, "2", &other, NOW - 5)
            ])),
            ok(json!([
                fill(10, "1", CID, since),
                fill(9, "3", CID, since - 1)
            ])),
            empty(),
            empty(),
            ok(json!([fill(40, "4", CID, NOW - 7)])),
            empty(),
            empty(),
            empty(),
        ]),
    );
    let mut receipts = vec![];
    let fills = adapter(&kms, &http)
        .fills_since(&acct(), since, &mut receipts)
        .await
        .unwrap();
    let f = |id: &str, at: i64| Fill {
        client_order_id: id.into(),
        at,
    };
    assert_eq!(
        fills,
        [
            f(CID, NOW),
            f(&other, NOW - 5),
            f(CID, since),
            f(CID, NOW - 7)
        ]
    );
    let q =
        |t: &str, after: &str| format!("fills?instType={t}&begin={}&limit=100{after}", since - 1);
    assert_eq!(
        urls(&http),
        [
            q("SPOT", ""),
            q("SPOT", "&after=20"),
            q("SPOT", "&after=9"),
            q("MARGIN", ""),
            q("SWAP", ""),
            q("SWAP", "&after=40"),
            q("FUTURES", ""),
            q("OPTION", ""),
        ]
    );
    assert_eq!(receipts.len(), 8);
}

/// Older than 3 days: the long list too, each fill once. Older than 3 months: not complete, so an error.
#[tokio::test]
async fn older_fills_come_from_the_history() {
    let since = NOW - 5 * DAY;
    let mut replies = vec![ok(json!([
        fill(30, "1", CID, NOW),
        fill(20, "1", CID, NOW - 4 * DAY)
    ]))];
    replies.extend((0..5).map(|_| empty()));
    replies.push(ok(json!([fill(30, "1", CID, NOW)])));
    replies.extend((0..5).map(|_| empty()));
    let (kms, http) = (FakeKms::default(), Script::new(replies));
    let fills = adapter(&kms, &http)
        .fills_since(&acct(), since, &mut vec![])
        .await
        .unwrap();
    assert_eq!(fills.len(), 2);
    let sent = urls(&http);
    assert_eq!(sent.len(), 12);
    assert!(sent[..6].iter().all(|u| u.starts_with("fills-history?")));
    assert!(sent[6..].iter().all(|u| u.starts_with("fills?")));

    for since in [NOW - 90 * DAY, 0, -1] {
        let (kms, http) = (FakeKms::default(), Script::default());
        let r = adapter(&kms, &http)
            .fills_since(&acct(), since, &mut vec![])
            .await;
        assert!(r.is_err() && http.sent().is_empty(), "{since}");
    }
}

/// The order a trigger sent has no client id; OKX's list of triggered orders names ours.
#[tokio::test]
async fn fills_of_a_triggered_order_carry_the_boxs_id() {
    let since = NOW - DAY;
    let triggered = |algo: u64, client: &str, order: &str, list: Value| json!({"algoId": algo.to_string(), "algoClOrdId": client, "ordId": order, "ordIdList": list});
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![
            ok(json!([
                fill(30, "100", "", NOW),
                fill(29, "200", "", NOW),
                fill(28, "300", "", NOW)
            ])),
            empty(),
            empty(),
            empty(),
            empty(),
            empty(),
            ok(json!([triggered(9, CID, "100", json!(["100"]))])),
            ok(json!([triggered(
                8,
                "manual",
                "201",
                json!(["200", "201"])
            )])),
            empty(),
        ]),
    );
    let fills = adapter(&kms, &http)
        .fills_since(&acct(), since, &mut vec![])
        .await
        .unwrap();
    let ids: Vec<&str> = fills.iter().map(|f| f.client_order_id.as_str()).collect();
    assert_eq!(ids, [CID, "manual", ""]);
    let q = "orders-algo-history?ordType=trigger&state=effective&limit=100";
    assert_eq!(
        urls(&http)[6..],
        [
            q.to_string(),
            format!("{q}&after=9"),
            format!("{q}&after=8")
        ]
    );
}

/// A list that may be incomplete is an error, never a shorter list.
#[tokio::test]
async fn incomplete_fills_are_an_error() {
    let f = |bill: u64| fill(bill, "1", CID, NOW);
    let broken = |k: &str, v: Value| {
        let mut x = f(30);
        x[k] = v;
        vec![ok(json!([x]))]
    };
    let cases: Vec<(Vec<Reply>, &str)> = vec![
        (
            vec![ok(json!([f(30)])), ok(json!([f(30)]))],
            "repeated cursor",
        ),
        (vec![ok(json!([f(30)])), ok(json!([f(40)]))], "newer page"),
        (vec![ok(json!([f(20), f(30)]))], "oldest first"),
        (vec![ok(json!([f(30), f(30)]))], "a row twice"),
        (
            vec![ok(json!([f(30)])), reply(429, json!({}))],
            "second page fails",
        ),
        (vec![ok(json!({}))], "no list"),
        (broken("billId", json!("")), "no billId"),
        (broken("clOrdId", Value::Null), "no clOrdId"),
        (broken("ordId", Value::Null), "no ordId"),
        (broken("fillTime", json!("")), "no time"),
        (
            (0..MAX_PAGES as u64)
                .map(|i| ok(json!([f(10_000 - i)])))
                .collect(),
            "too many pages",
        ),
    ];
    for (replies, why) in cases {
        let (kms, http) = (FakeKms::default(), Script::new(replies));
        let r = adapter(&kms, &http)
            .fills_since(&acct(), NOW - DAY, &mut vec![])
            .await;
        assert!(r.is_err(), "{why}");
    }
}

/// The endpoints in the code are these and no others: nothing that moves, lends or converts money, and no setting but
/// leverage.
#[test]
fn the_endpoints() {
    let signed: Vec<String> = SIGNED_ENDPOINTS
        .iter()
        .map(|(m, p)| format!("{m} {p}"))
        .collect();
    assert_eq!(
        signed,
        [
            "POST /api/v5/trade/order",
            "POST /api/v5/trade/cancel-order",
            "POST /api/v5/trade/amend-order",
            "POST /api/v5/trade/order-algo",
            "POST /api/v5/trade/cancel-algos",
            "POST /api/v5/account/set-leverage",
            "GET /api/v5/trade/order",
            "GET /api/v5/trade/order-algo",
            "GET /api/v5/trade/fills",
            "GET /api/v5/trade/fills-history",
            "GET /api/v5/trade/orders-algo-history",
            "GET /api/v5/account/config",
        ]
    );
    assert_eq!(
        PUBLIC_ENDPOINTS,
        [
            "/api/v5/public/instruments",
            "/api/v5/public/mark-price",
            "/api/v5/market/ticker",
            "/api/v5/market/index-tickers",
        ]
    );
    for word in [
        "asset",
        "withdraw",
        "transfer",
        "rfq",
        "sprd",
        "convert",
        "loan",
        "borrow",
        "users",
        "finance",
        "set-position-mode",
        "set-account-level",
    ] {
        assert!(!signed.iter().any(|s| s.contains(word)), "{word}");
    }
}

/// Every request the adapter makes, by every method it has, is on the two lists.
#[tokio::test]
async fn every_request_is_on_the_lists() {
    let mut sent = vec![];
    for symbol in [
        "spot:BTC-USDT",
        "swap:BTC-USDT-SWAP",
        "future:BTC-USDT-260327",
        "option:BTC-USD-260327-90000-C",
    ] {
        let kms = FakeKms::default();
        let http = Script::new((0..40).map(|_| empty()).collect());
        let a = adapter(&kms, &http);
        let _ = a.reference_price(symbol).await;
        let _ = a.rules(&inst(symbol)).await;
        let http_option = Script::new(vec![ok(json!([option(&[])])), index("64000")]);
        if symbol == format!("option:{OPTION}") {
            let o = order(symbol, "buy", "limit", "200", Some("0.02"), None, false);
            adapter(&kms, &http_option)
                .plan(&o, dd("0.01"), None)
                .await
                .unwrap();
            sent.extend(http_option.sent());
        }
        let _ = a.order_status(&acct(), symbol, CID, &mut vec![]).await;
        let _ = a.check_key(&acct(), 1, &mut vec![]).await;
        let _ = a.fills_since(&acct(), NOW - 5 * DAY, &mut vec![]).await;
        for kind in [OrderIdKind::Order, OrderIdKind::Trigger] {
            let p = change(ChangeAction::Cancel, kind);
            let _ = a.change_status(&acct(), &p, &mut vec![]).await;
            let _ = a.order_size(&acct(), &p, &mut vec![]).await;
            sent.extend(a.prepare(&acct(), &p, &mut vec![]).await.unwrap().requests);
        }
        let mut p = plan_on(symbol);
        sent.extend(a.prepare(&acct(), &p, &mut vec![]).await.unwrap().requests);
        p.terms.trigger = Some((dd("63000"), None));
        sent.extend(a.prepare(&acct(), &p, &mut vec![]).await.unwrap().requests);
        sent.extend(http.sent());
    }
    assert!(sent.len() > 60);
    for r in sent {
        let path = r.url.strip_prefix("https://okx.test").unwrap();
        let path = path.split('?').next().unwrap();
        if r.headers.is_empty() {
            assert!(
                r.method == "GET" && PUBLIC_ENDPOINTS.contains(&path),
                "{path}"
            );
        } else {
            assert!(
                SIGNED_ENDPOINTS.contains(&(r.method.as_str(), path)),
                "{path}"
            );
        }
    }
}
