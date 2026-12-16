//! Every order kind, cancel and amend as the exact request that goes out, every refusal, and that nothing outside the
//! adapter's endpoint list is ever built.

use aws_lc_rs::hmac;
use box_ex_binance::{
    venue_of, Binance, Venue, CHANGE_REFUSALS, DEFINITE_REFUSALS, ENDPOINTS, MAX_FILL_REQUESTS,
    TRADE_PAGE, USDM_CHANGE_REFUSALS, USDM_REFUSALS,
};
use box_ex_core::adapter::{plan_cancel, Fill, OrderPlan, OrderState, OrderStatus, Prepared, Sent};
use box_ex_core::ports::{
    Account, ExchangeHttp, HttpError, HttpRequest, HttpResponse, KeyKind, KmsError, KmsReceipt,
    KmsSigner, MacAlg, PlainKey, SignAlg, SigningKey,
};
use box_ex_core::{AdapterError, ExchangeAdapter, Instrument};
use pb_formats::order::{
    AmendRequest, CancelRequest, ChangeAction, OrderChange, OrderIdKind, OrderRequest,
};
use rust_decimal::Decimal as D;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::Mutex;
use zeroize::Zeroizing;

const NOW: i64 = 1_765_000_000_000;
const SECRET: &[u8] = b"test-secret-not-real";
/// A request made at `NOW`.
const REQ_ID: &str = "019af232-b200-7e5f-8a9b-0c1d2e3f4a5b";
const CID: &str = "019af232b2007e5f8a9b0c1d2e3f4a5b";
const SPOT: &str = "https://api.binance.com";
const USDM: &str = "https://fapi.binance.com";

type Reply = Result<HttpResponse, HttpError>;

#[derive(Default)]
struct Script {
    replies: Mutex<VecDeque<Reply>>,
    sent: Mutex<Vec<HttpRequest>>,
}

impl Script {
    fn new(replies: Vec<Reply>) -> Self {
        Script {
            replies: Mutex::new(replies.into()),
            sent: Mutex::new(vec![]),
        }
    }
    fn sent(&self) -> Vec<HttpRequest> {
        self.sent.lock().unwrap().clone()
    }
}

impl ExchangeHttp for &Script {
    async fn send(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
        self.sent.lock().unwrap().push(req.clone());
        self.replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(HttpError::NotSent("script empty".into())))
    }
}

/// The tests sign with a key in memory.
struct NoKms;
impl KmsSigner for NoKms {
    async fn generate_mac(
        &self,
        _: &str,
        _: MacAlg,
        _: &[u8],
    ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        Err(KmsError::NotReached("no KMS here".into()))
    }
    async fn sign(&self, _: &str, _: SignAlg, _: &[u8]) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        Err(KmsError::NotReached("no KMS here".into()))
    }
}

fn account() -> Account {
    Account {
        api_key: "test-api-key".into(),
        key: SigningKey::Plaintext(PlainKey::Hmac(Zeroizing::new(SECRET.to_vec()))),
        passphrase: None,
    }
}

fn adapter<'a>(base: &str, http: &'a Script) -> Binance<NoKms, &'a Script> {
    Binance::new(NoKms, http, base)
        .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)))
}

fn reply(status: u16, v: Value) -> Reply {
    Ok(HttpResponse {
        status,
        headers: vec![],
        body: v.to_string().into_bytes(),
    })
}
fn err(code: i64, msg: &str) -> Reply {
    reply(400, json!({"code": code, "msg": msg}))
}
fn none() -> Reply {
    err(-2013, "Order does not exist.")
}

fn info() -> Reply {
    reply(
        200,
        json!({"symbols": [
            {"symbol": "ETHUSDT", "status": "TRADING", "quoteAsset": "USDT", "filters": []},
            {"symbol": "BTCUSDT", "status": "TRADING", "quoteAsset": "USDT", "contractType": "PERPETUAL",
             "filters": [
                {"filterType": "PRICE_FILTER", "tickSize": "0.10"},
                {"filterType": "LOT_SIZE", "minQty": "0.001", "stepSize": "0.001"}]},
        ]}),
    )
}

fn dd(s: &str) -> D {
    s.parse().unwrap()
}

fn with(mut base: Value, extra: Value) -> Value {
    for (k, v) in extra.as_object().unwrap() {
        base[k] = v.clone();
    }
    base
}

fn order(symbol: &str, extra: Value) -> OrderRequest {
    let base = json!({
        "v": 1, "request_id": REQ_ID, "tenant": "a".repeat(64), "key_ref": "b".repeat(64),
        "rulebook_version_seen": 1, "exchange": "binance", "symbol": symbol, "side": "buy",
        "order_type": "market", "qty": "0.01", "price": null, "leverage": null, "reduce_only": false
    });
    serde_json::from_value(with(base, extra)).unwrap()
}

fn change_json(symbol: &str, id: &str, kind: &str) -> Value {
    json!({
        "v": 1, "request_id": REQ_ID, "tenant": "a".repeat(64), "key_ref": "b".repeat(64),
        "rulebook_version_seen": 1, "exchange": "binance", "symbol": symbol,
        "exchange_order_id": id, "kind": kind
    })
}

fn cancel(symbol: &str, id: &str, kind: &str) -> OrderPlan {
    let c: CancelRequest = serde_json::from_value(change_json(symbol, id, kind)).unwrap();
    let i = Instrument::parse(symbol, &["spot", "usdm"]).unwrap();
    plan_cancel(&c.into(), i, CID.into()).unwrap()
}

fn amend(symbol: &str, id: &str, kind: &str, qty: &str, price: &str) -> OrderRequest {
    let v = with(
        change_json(symbol, id, kind),
        json!({"qty": qty, "price": price}),
    );
    serde_json::from_value::<AmendRequest>(v).unwrap().into()
}

fn signed(base: &str, path: &str, params: &str) -> String {
    let q = format!("{params}&recvWindow=5000&timestamp={NOW}");
    let sig = hex::encode(hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, SECRET),
        q.as_bytes(),
    ));
    format!("{base}{path}?{q}&signature={sig}")
}

fn lines(reqs: &[HttpRequest]) -> Vec<(String, String)> {
    reqs.iter()
        .map(|r| (r.method.clone(), r.url.clone()))
        .collect()
}

fn refused(text: &str) -> AdapterError {
    AdapterError::Malformed(text.into())
}

async fn plan(base: &str, o: &OrderRequest) -> Result<OrderPlan, AdapterError> {
    let http = Script::new(vec![info()]);
    adapter(base, &http).plan(o, D::from(64_000), None).await
}

/// Plans and prepares `o`, and returns the requests as (method, URL).
async fn built(base: &str, o: &OrderRequest) -> Vec<(String, String)> {
    let plan = plan(base, o).await.unwrap();
    let http = Script::new(vec![]);
    let p = adapter(base, &http)
        .prepare(&account(), &plan, &mut vec![])
        .await
        .unwrap();
    assert!(http.sent().is_empty(), "a new order asks nothing");
    assert!(p.requests.iter().all(|r| r.body.is_empty()
        && r.headers == [("X-MBX-APIKEY".to_string(), "test-api-key".to_string())]));
    lines(&p.requests)
}

fn post(base: &str, path: &str, params: &str) -> (String, String) {
    ("POST".into(), signed(base, path, params))
}

const TAIL: &str = "&newClientOrderId=019af232b2007e5f8a9b0c1d2e3f4a5b&newOrderRespType=ACK";

/// Every spot order kind, in cash and on cross margin: the same parameters, and margin always without side effects.
#[tokio::test]
async fn spot_orders() {
    let limit =
        |tif: &str| json!({"order_type": "limit", "price": "64000.5", "time_in_force": tif});
    let mut cases = vec![];
    for (side, name) in [("buy", "BUY"), ("sell", "SELL")] {
        let s = json!({ "side": side });
        cases.push((
            s.clone(),
            format!("symbol=BTCUSDT&side={name}&type=MARKET&quantity=0.01{TAIL}"),
        ));
        for (tif, sent) in [
            ("gtc", "LIMIT&timeInForce=GTC"),
            ("ioc", "LIMIT&timeInForce=IOC"),
            ("fok", "LIMIT&timeInForce=FOK"),
            ("post_only", "LIMIT_MAKER"),
        ] {
            cases.push((
                with(limit(tif), s.clone()),
                format!("symbol=BTCUSDT&side={name}&type={sent}&quantity=0.01&price=64000.5{TAIL}"),
            ));
        }
        for dir in ["up", "down"] {
            let kind = match (side, dir) {
                ("buy", "up") | ("sell", "down") => "STOP_LOSS",
                _ => "TAKE_PROFIT",
            };
            let t = with(
                s.clone(),
                json!({"trigger": {"price": "65000", "direction": dir}}),
            );
            cases.push((
                t.clone(),
                format!(
                    "symbol=BTCUSDT&side={name}&type={kind}&quantity=0.01&stopPrice=65000{TAIL}"
                ),
            ));
            for (tif, sent) in [("gtc", "GTC"), ("ioc", "IOC"), ("fok", "FOK")] {
                cases.push((
                    with(limit(tif), t.clone()),
                    format!(
                        "symbol=BTCUSDT&side={name}&type={kind}_LIMIT&timeInForce={sent}\
                         &quantity=0.01&price=64000.5&stopPrice=65000{TAIL}"
                    ),
                ));
            }
        }
    }
    for (extra, q) in cases {
        for mode in [Value::Null, json!("cash")] {
            let o = order(
                "spot:BTCUSDT",
                with(extra.clone(), json!({"margin_mode": mode})),
            );
            assert_eq!(built(SPOT, &o).await, [post(SPOT, "/api/v3/order", &q)]);
        }
        let o = order("spot:BTCUSDT", with(extra, json!({"margin_mode": "cross"})));
        let q = format!("{q}&isIsolated=FALSE&sideEffectType=NO_SIDE_EFFECT");
        assert_eq!(
            built(SPOT, &o).await,
            [post(SPOT, "/sapi/v1/margin/order", &q)]
        );
    }
}

/// Every futures order kind; trigger orders have their own endpoint; the order's leverage is set first, and only when
/// the order names it. A reduce-only order sets none, also when it names one.
#[tokio::test]
async fn futures_orders() {
    let head = |name: &str| format!("symbol=BTCUSDT&side={name}&positionSide=BOTH");
    let mut cases = vec![];
    for (side, name) in [("buy", "BUY"), ("sell", "SELL")] {
        for ro in [false, true] {
            let s = json!({"side": side, "reduce_only": ro});
            cases.push((
                s.clone(),
                "/fapi/v1/order",
                format!(
                    "{}&type=MARKET&quantity=0.01&reduceOnly={ro}{TAIL}",
                    head(name)
                ),
            ));
            for (tif, sent) in [
                ("gtc", "GTC"),
                ("ioc", "IOC"),
                ("fok", "FOK"),
                ("post_only", "GTX"),
            ] {
                let l = json!({"order_type": "limit", "price": "64000.5", "time_in_force": tif});
                cases.push((
                    with(l, s.clone()),
                    "/fapi/v1/order",
                    format!(
                        "{}&type=LIMIT&timeInForce={sent}&quantity=0.01&price=64000.5&reduceOnly={ro}{TAIL}",
                        head(name)
                    ),
                ));
            }
            for dir in ["up", "down"] {
                let kind = match (side, dir) {
                    ("buy", "up") | ("sell", "down") => "STOP",
                    _ => "TAKE_PROFIT",
                };
                let t = with(
                    s.clone(),
                    json!({"trigger": {"price": "65000", "direction": dir}}),
                );
                let tail = format!(
                    "&triggerPrice=65000&reduceOnly={ro}&clientAlgoId={CID}&newOrderRespType=ACK"
                );
                cases.push((
                    t.clone(),
                    "/fapi/v1/algoOrder",
                    format!(
                        "algoType=CONDITIONAL&{}&type={kind}_MARKET&quantity=0.01{tail}",
                        head(name)
                    ),
                ));
                for (tif, sent) in [
                    (Value::Null, ""),
                    (json!("gtc"), "&timeInForce=GTC"),
                    (json!("ioc"), "&timeInForce=IOC"),
                    (json!("fok"), "&timeInForce=FOK"),
                    (json!("post_only"), "&timeInForce=GTX"),
                ] {
                    let l =
                        json!({"order_type": "limit", "price": "64000.5", "time_in_force": tif});
                    cases.push((
                        with(l, t.clone()),
                        "/fapi/v1/algoOrder",
                        format!(
                            "algoType=CONDITIONAL&{}&type={kind}{sent}&quantity=0.01&price=64000.5{tail}",
                            head(name)
                        ),
                    ));
                }
            }
        }
    }
    for (extra, path, q) in cases {
        let o = order("usdm:BTCUSDT", extra.clone());
        assert_eq!(built(USDM, &o).await, [post(USDM, path, &q)]);
        let o = order("usdm:BTCUSDT", with(extra, json!({"leverage": "7.0"})));
        let mut want = vec![post(USDM, path, &q)];
        if !o.reduce_only {
            want.insert(
                0,
                post(USDM, "/fapi/v1/leverage", "symbol=BTCUSDT&leverage=7"),
            );
        }
        assert_eq!(built(USDM, &o).await, want);
    }
}

/// What Binance has no way to take is refused when the order is planned, and the text names the field.
#[tokio::test]
async fn refusals_name_the_field() {
    let limit = json!({"order_type": "limit", "price": "64000"});
    let gtc = with(limit.clone(), json!({"time_in_force": "gtc"}));
    let trigger = json!({"trigger": {"price": "65000", "direction": "up"}});
    let no_direction = json!({"trigger": {"price": "65000", "direction": null}});
    let legs = "Binance takes none with an order; send it as a trigger order of its own";
    let market_tif = "time_in_force: Binance takes none on a market order";
    let limit_tif = "time_in_force: Binance takes no limit order without one";
    let direction = "trigger.direction: Binance needs the side from which the price is reached";
    let mut cases: Vec<(&str, Value, String)> = vec![];
    for sym in ["spot:BTCUSDT", "usdm:BTCUSDT"] {
        cases.push((sym, limit.clone(), limit_tif.into()));
        for tif in ["gtc", "ioc", "fok", "post_only"] {
            let t = json!({ "time_in_force": tif });
            cases.push((sym, t.clone(), market_tif.into()));
            cases.push((sym, with(trigger.clone(), t), market_tif.into()));
        }
        cases.push((sym, no_direction.clone(), direction.into()));
        cases.push((
            sym,
            with(gtc.clone(), no_direction.clone()),
            direction.into(),
        ));
        cases.push((
            sym,
            json!({"take_profit": "70000"}),
            format!("take_profit: {legs}"),
        ));
        cases.push((
            sym,
            with(gtc.clone(), json!({"stop_loss": "60000"})),
            format!("stop_loss: {legs}"),
        ));
    }
    cases.push((
        "spot:BTCUSDT",
        with(limit.clone(), trigger.clone()),
        limit_tif.into(),
    ));
    cases.push((
        "spot:BTCUSDT",
        with(with(limit, trigger), json!({"time_in_force": "post_only"})),
        "time_in_force: Binance spot has no post-only trigger order".into(),
    ));
    cases.push((
        "spot:BTCUSDT",
        json!({"margin_mode": "isolated"}),
        "margin_mode: isolated margin on Binance spot is not supported".into(),
    ));
    for mode in ["cash", "cross", "isolated"] {
        cases.push((
            "usdm:BTCUSDT",
            json!({ "margin_mode": mode }),
            "margin_mode: Binance futures take none with an order, it is a setting of the account"
                .into(),
        ));
    }
    for l in ["2.5", "0.5"] {
        cases.push((
            "usdm:BTCUSDT",
            json!({ "leverage": l }),
            "leverage: Binance takes whole numbers only".into(),
        ));
    }
    for (sym, extra, text) in cases {
        let base = if sym.starts_with("spot") { SPOT } else { USDM };
        assert_eq!(
            plan(base, &order(sym, extra.clone())).await,
            Err(refused(&text)),
            "{sym} {extra}"
        );
    }
}

/// A plan that did not come from `plan` is held to the same: nothing is signed for it.
#[tokio::test]
async fn prepare_refuses_what_plan_refuses() {
    let good = plan(SPOT, &order("spot:BTCUSDT", json!({}))).await.unwrap();
    let mut bad = vec![];
    let mut p = good.clone();
    p.terms.take_profit = Some(dd("70000"));
    bad.push(p);
    let mut p = good.clone();
    p.terms.stop_loss = Some(dd("60000"));
    bad.push(p);
    let mut p = good.clone();
    p.terms.trigger = Some((dd("65000"), None));
    bad.push(p);
    let mut p = good.clone();
    p.limit_price = Some(dd("64000"));
    bad.push(p);
    let mut p = good;
    p.reduce_only = true;
    bad.push(p);
    // A change with anything else in it, and ids that are not plain numbers.
    let mut p = cancel("spot:BTCUSDT", "77", "order");
    p.terms.trigger = Some((dd("65000"), None));
    bad.push(p);
    let mut p = cancel("spot:BTCUSDT", "77", "order");
    p.set_leverage = Some(D::ONE);
    bad.push(p);
    for id in [
        "",
        "0",
        "077",
        "-77",
        "7a",
        "77&symbol=ETHUSDT",
        "12345678901234567890",
    ] {
        let mut p = cancel("spot:BTCUSDT", "77", "order");
        p.change = Some(OrderChange {
            action: ChangeAction::Cancel,
            exchange_order_id: id.into(),
            kind: OrderIdKind::Order,
        });
        bad.push(p);
    }
    for p in bad {
        let http = Script::new(vec![]);
        let r = adapter(SPOT, &http)
            .prepare(&account(), &p, &mut vec![])
            .await;
        assert!(matches!(r, Err(AdapterError::Malformed(_))), "{p:?}: {r:?}");
        assert!(http.sent().is_empty());
    }
}

/// Each server trades its own products and nothing else; a key's other product is refused before any request.
#[tokio::test]
async fn one_server_one_product() {
    for (url, want) in [
        ("https://api.binance.com", Some(Venue::Spot)),
        ("https://api4.binance.com/", Some(Venue::Spot)),
        ("https://api-gcp.binance.com", Some(Venue::Spot)),
        ("https://fapi.binance.com", Some(Venue::Usdm)),
        ("https://demo-fapi.binance.com", Some(Venue::Usdm)),
        ("https://dapi.binance.com", None),
        ("https://eapi.binance.com", None),
        ("https://papi.binance.com", None),
        ("https://binance.com", None),
        ("https://fapi.binance.com.example", Some(Venue::Spot)),
        ("https://binance.test", Some(Venue::Spot)),
    ] {
        assert_eq!(venue_of(url), want, "{url}");
    }
    for (base, sym) in [
        (SPOT, "usdm:BTCUSDT"),
        (USDM, "spot:BTCUSDT"),
        ("https://dapi.binance.com", "spot:BTCUSDT"),
        ("https://dapi.binance.com", "usdm:BTCUSDT"),
        (SPOT, "coinm:BTCUSD_PERP"),
        (USDM, "coinm:BTCUSD_PERP"),
    ] {
        let http = Script::new(vec![]);
        let a = adapter(base, &http);
        let mut r = vec![];
        let o = order(sym, json!({}));
        assert!(a.plan(&o, D::from(64_000), None).await.is_err());
        assert!(a.reference_price(sym).await.is_err());
        assert!(a.order_status(&account(), sym, CID, &mut r).await.is_err());
        if !sym.starts_with("coinm") {
            let c = cancel(sym, "77", "order");
            assert!(a.prepare(&account(), &c, &mut r).await.is_err());
            assert!(a.change_status(&account(), &c, &mut r).await.is_err());
        }
        assert!(http.sent().is_empty(), "{base} {sym}");
    }
    // Only the spot servers tell what a key may do.
    for base in [USDM, "https://dapi.binance.com"] {
        let http = Script::new(vec![]);
        assert_eq!(
            adapter(base, &http)
                .check_key(&account(), 1, &mut vec![])
                .await,
            Err(refused(
                "this Binance server does not tell what a key may do, so the key cannot be checked"
            ))
        );
        assert!(http.sent().is_empty());
    }
}

/// The futures documentation names HMAC and RSA keys only.
#[tokio::test]
async fn futures_take_no_ed25519_key() {
    let p = plan(USDM, &order("usdm:BTCUSDT", json!({}))).await.unwrap();
    let ed = Account {
        api_key: "test-api-key".into(),
        key: SigningKey::Kms {
            key_arn: "arn:aws:kms:eu-central-1:111122223333:key/k".into(),
            kind: KeyKind::Ed25519,
        },
        passphrase: None,
    };
    let http = Script::new(vec![]);
    assert_eq!(
        adapter(USDM, &http).prepare(&ed, &p, &mut vec![]).await,
        Err(refused("Binance futures take HMAC or RSA keys"))
    );
}

/// Futures rules come from the list of all symbols, the reference is the mark price.
#[tokio::test]
async fn futures_rules_and_mark_price() {
    let http = Script::new(vec![
        info(),
        reply(
            200,
            json!({"symbol": "BTCUSDT", "markPrice": "64001.25000000", "indexPrice": "64000"}),
        ),
        reply(200, json!({"symbol": "ETHUSDT", "markPrice": "3000"})),
        reply(200, json!({"symbol": "BTCUSDT", "indexPrice": "64000"})),
    ]);
    let a = adapter(USDM, &http);
    let p = a
        .plan(
            &order("usdm:BTCUSDT", json!({"leverage": "3"})),
            D::from(64_000),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        (p.qty, p.set_leverage, p.notional_usd),
        (dd("0.01"), Some(D::from(3)), D::from(640))
    );
    assert_eq!(
        a.reference_price("usdm:BTCUSDT").await,
        Ok(dd("64001.25000000"))
    );
    for _ in 0..2 {
        assert!(matches!(
            a.reference_price("usdm:BTCUSDT").await,
            Err(AdapterError::Protocol(_))
        ));
    }
    let sent = lines(&http.sent());
    assert_eq!(sent[0].1, format!("{USDM}/fapi/v1/exchangeInfo"));
    assert_eq!(
        sent[1].1,
        format!("{USDM}/fapi/v1/premiumIndex?symbol=BTCUSDT")
    );
}

const ID: &str = "symbol=BTCUSDT&orderId=77";

fn held(extra: Value) -> Reply {
    reply(
        200,
        with(
            json!({
                "symbol": "BTCUSDT", "orderId": 77, "orderListId": -1, "clientOrderId": "x-1.a:b/c_D",
                "price": "64000.00", "origQty": "0.050", "executedQty": "0.010", "status": "PARTIALLY_FILLED",
                "timeInForce": "GTC", "type": "LIMIT", "side": "SELL", "positionSide": "BOTH"
            }),
            extra,
        ),
    )
}

fn algo(extra: Value) -> Reply {
    let base = json!({
        "algoId": 77, "clientAlgoId": CID, "symbol": "BTCUSDT", "algoStatus": "NEW"
    });
    reply(200, with(base, extra))
}

/// A cancel names the order by its id, at the endpoint that holds it. On spot a failed look-up never holds it back.
#[tokio::test]
async fn cancels() {
    let delete =
        |base: &str, path: &str, params: &str| ("DELETE".to_string(), signed(base, path, params));
    let spot = delete(SPOT, "/api/v3/order", ID);
    let margin = delete(SPOT, "/sapi/v1/margin/order", ID);
    for (replies, want) in [
        (vec![held(json!({}))], &spot),
        (vec![none(), held(json!({}))], &margin),
        (vec![none(), none()], &spot),
        (
            vec![none(), err(-3003, "Margin account does not exist.")],
            &spot,
        ),
        (vec![none(), reply(500, json!({}))], &spot),
        (vec![reply(500, json!({}))], &spot),
        (vec![], &spot),
    ] {
        for kind in ["order", "trigger"] {
            let http = Script::new(replies.clone());
            let p = adapter(SPOT, &http)
                .prepare(&account(), &cancel("spot:BTCUSDT", "77", kind), &mut vec![])
                .await
                .unwrap();
            assert_eq!(lines(&p.requests), std::slice::from_ref(want));
        }
    }
    let http = Script::new(vec![]);
    let a = adapter(USDM, &http);
    let p = a
        .prepare(
            &account(),
            &cancel("usdm:BTCUSDT", "77", "order"),
            &mut vec![],
        )
        .await
        .unwrap();
    assert_eq!(lines(&p.requests), [delete(USDM, "/fapi/v1/order", ID)]);
    assert!(http.sent().is_empty());
    // A trigger order's cancel carries no symbol, so the order is looked at first.
    let c = cancel("usdm:BTCUSDT", "77", "trigger");
    let http = Script::new(vec![
        algo(json!({})),
        algo(json!({"symbol": "ETHUSDT"})),
        none(),
        Err(HttpError::NotSent("down".into())),
    ]);
    let a = adapter(USDM, &http);
    let p = a.prepare(&account(), &c, &mut vec![]).await.unwrap();
    assert_eq!(
        lines(&p.requests),
        [delete(USDM, "/fapi/v1/algoOrder", "algoId=77")]
    );
    assert_eq!(
        lines(&http.sent()),
        [(
            "GET".to_string(),
            signed(USDM, "/fapi/v1/algoOrder", "algoId=77")
        )]
    );
    for _ in 0..3 {
        assert!(a.prepare(&account(), &c, &mut vec![]).await.is_err());
    }
}

/// An amend is planned like a new limit order of its size and price, without a time in force; a cancel is not planned.
#[tokio::test]
async fn amend_plans() {
    for (base, sym) in [(SPOT, "spot:BTCUSDT"), (USDM, "usdm:BTCUSDT")] {
        let o = amend(sym, "77", "order", "0.02", "64000");
        let p = plan(base, &o).await.unwrap();
        assert_eq!(
            (p.qty, p.limit_price, p.notional_usd, p.set_leverage),
            (dd("0.02"), Some(dd("64000")), D::from(1280), None)
        );
        assert_eq!(p.change, o.change);
        for bad in [
            amend(sym, "77", "order", "0.0205", "64000"),
            amend(sym, "77", "order", "0.02", "64000.05"),
            amend(sym, "x77", "order", "0.02", "64000"),
        ] {
            assert!(matches!(
                plan(base, &bad).await,
                Err(AdapterError::Malformed(_))
            ));
        }
        let c: CancelRequest = serde_json::from_value(change_json(sym, "77", "order")).unwrap();
        assert!(plan(base, &c.into()).await.is_err());
    }
    assert!(plan(
        SPOT,
        &amend("spot:BTCUSDT", "77", "trigger", "0.02", "64000")
    )
    .await
    .is_ok());
    assert_eq!(
        plan(
            USDM,
            &amend("usdm:BTCUSDT", "77", "trigger", "0.02", "64000")
        )
        .await,
        Err(refused(
            "kind: Binance futures cannot amend a waiting trigger order"
        ))
    );
}

/// Spot can only make an order smaller; the order keeps its client id. Never a cancel with a new order.
#[tokio::test]
async fn spot_amends() {
    let get = ("GET".to_string(), signed(SPOT, "/api/v3/order", ID));
    let run = |o: OrderRequest, r: Reply| async move {
        let p = plan(SPOT, &o).await.unwrap();
        let http = Script::new(vec![r]);
        let got = adapter(SPOT, &http)
            .prepare(&account(), &p, &mut vec![])
            .await
            .map(|p| lines(&p.requests));
        (got, lines(&http.sent()))
    };
    let smaller = || amend("spot:BTCUSDT", "77", "order", "0.02", "64000");
    let (got, sent) = run(smaller(), held(json!({}))).await;
    assert_eq!(
        got.unwrap(),
        [(
            "PUT".to_string(),
            signed(
                SPOT,
                "/api/v3/order/amend/keepPriority",
                &format!("{ID}&newClientOrderId=x-1.a:b/c_D&newQty=0.02")
            )
        )]
    );
    assert_eq!(sent, [get]);
    for (qty, price, text) in [
        (
            "0.02",
            "64001",
            "price: Binance spot cannot change an order's price",
        ),
        (
            "0.05",
            "64000",
            "qty: Binance spot can only make an order smaller",
        ),
        (
            "0.06",
            "64000",
            "qty: Binance spot can only make an order smaller",
        ),
    ] {
        let o = amend("spot:BTCUSDT", "77", "order", qty, price);
        assert_eq!(run(o, held(json!({}))).await.0, Err(refused(text)));
    }
    for r in [
        none(),
        held(json!({"orderId": 78})),
        held(json!({"symbol": "ETHUSDT"})),
        held(json!({"clientOrderId": "a&newQty=9"})),
        held(json!({"clientOrderId": ""})),
        held(json!({"origQty": null})),
        Err(HttpError::NotSent("down".into())),
    ] {
        assert!(run(smaller(), r).await.0.is_err());
    }
}

/// A futures amend takes its side from the order itself.
#[tokio::test]
async fn futures_amends() {
    let p = plan(
        USDM,
        &amend("usdm:BTCUSDT", "77", "order", "0.02", "63999.9"),
    )
    .await
    .unwrap();
    for side in ["BUY", "SELL"] {
        let http = Script::new(vec![held(json!({ "side": side }))]);
        let got = adapter(USDM, &http)
            .prepare(&account(), &p, &mut vec![])
            .await
            .unwrap();
        let q = format!("{ID}&side={side}&quantity=0.02&price=63999.9");
        assert_eq!(
            lines(&got.requests),
            [("PUT".to_string(), signed(USDM, "/fapi/v1/order", &q))]
        );
    }
    for r in [
        none(),
        held(json!({"side": "BOTH"})),
        held(json!({"orderId": 1})),
    ] {
        let http = Script::new(vec![r]);
        let got = adapter(USDM, &http)
            .prepare(&account(), &p, &mut vec![])
            .await;
        assert!(got.is_err());
    }
}

/// The whole size of an open order, what has filled included.
#[tokio::test]
async fn order_sizes() {
    for (base, sym) in [(SPOT, "spot:BTCUSDT"), (USDM, "usdm:BTCUSDT")] {
        let p = plan(base, &amend(sym, "77", "order", "0.02", "64000"))
            .await
            .unwrap();
        for status in ["NEW", "PARTIALLY_FILLED"] {
            let http = Script::new(vec![held(json!({ "status": status }))]);
            let got = adapter(base, &http)
                .order_size(&account(), &p, &mut vec![])
                .await;
            assert_eq!(got, Ok(dd("0.050")));
        }
        for r in [
            none(),
            held(json!({"status": "FILLED"})),
            held(json!({"status": "CANCELED"})),
            held(json!({"status": "EXPIRED"})),
            held(json!({"status": null})),
            held(json!({"symbol": "ETHUSDT"})),
            held(json!({"orderId": 78})),
            held(json!({"origQty": "0"})),
            held(json!({"origQty": 0.05})),
            Err(HttpError::MaybeSent("t".into())),
        ] {
            let http = Script::new(vec![r]);
            let got = adapter(base, &http)
                .order_size(&account(), &p, &mut vec![])
                .await;
            assert!(got.is_err(), "{got:?}");
        }
        let http = Script::new(vec![]);
        let c = cancel(sym, "77", "order");
        assert!(adapter(base, &http)
            .order_size(&account(), &c, &mut vec![])
            .await
            .is_err());
        assert!(http.sent().is_empty());
    }
}

fn found(state: OrderState) -> Result<OrderStatus, AdapterError> {
    Ok(OrderStatus::Found {
        exchange_order_id: "77".into(),
        state,
    })
}

#[tokio::test]
async fn cancel_status() {
    let st = |s: &str| held(json!({ "status": s }));
    let al = |s: &str| algo(json!({ "algoStatus": s }));
    let spot = cancel("spot:BTCUSDT", "77", "order");
    let usdm = cancel("usdm:BTCUSDT", "77", "order");
    let trigger = cancel("usdm:BTCUSDT", "77", "trigger");
    let archived = || {
        err(-2026, "Order was canceled or expired with no executed qty over 90 days ago and has been archived.")
    };
    for (base, p, replies, want) in [
        (SPOT, &spot, vec![st("CANCELED")], found(OrderState::Closed)),
        (SPOT, &spot, vec![st("EXPIRED")], found(OrderState::Closed)),
        (SPOT, &spot, vec![st("FILLED")], found(OrderState::Filled)),
        (SPOT, &spot, vec![archived()], found(OrderState::Closed)),
        (SPOT, &spot, vec![st("NEW")], Ok(OrderStatus::NotFound)),
        (
            SPOT,
            &spot,
            vec![st("PARTIALLY_FILLED")],
            Ok(OrderStatus::NotFound),
        ),
        (
            SPOT,
            &spot,
            vec![none(), st("CANCELED")],
            found(OrderState::Closed),
        ),
        (SPOT, &spot, vec![none(), none()], Ok(OrderStatus::NotFound)),
        (USDM, &usdm, vec![st("CANCELED")], found(OrderState::Closed)),
        (USDM, &usdm, vec![st("NEW")], Ok(OrderStatus::NotFound)),
        (
            USDM,
            &trigger,
            vec![al("CANCELED")],
            found(OrderState::Closed),
        ),
        (USDM, &trigger, vec![al("NEW")], Ok(OrderStatus::NotFound)),
        (
            USDM,
            &trigger,
            vec![al("TRIGGERED")],
            Ok(OrderStatus::NotFound),
        ),
        (
            USDM,
            &trigger,
            vec![al("FINISHED")],
            Ok(OrderStatus::NotFound),
        ),
    ] {
        let http = Script::new(replies);
        let got = adapter(base, &http)
            .change_status(&account(), p, &mut vec![])
            .await;
        assert_eq!(got, want);
    }
    // Unclear, or no longer listed: never an answer.
    for (base, p, r) in [
        (SPOT, &spot, st("PENDING_CANCEL")),
        (SPOT, &spot, st("")),
        (SPOT, &spot, held(json!({"orderId": 78}))),
        (SPOT, &spot, reply(503, json!({}))),
        (USDM, &usdm, none()),
        (USDM, &usdm, archived()),
        (USDM, &trigger, none()),
        (USDM, &trigger, al("TRIGGERING")),
    ] {
        let http = Script::new(vec![r]);
        let got = adapter(base, &http)
            .change_status(&account(), p, &mut vec![])
            .await;
        assert!(got.is_err(), "{got:?}");
    }
}

#[tokio::test]
async fn amend_status() {
    for (base, sym) in [(SPOT, "spot:BTCUSDT"), (USDM, "usdm:BTCUSDT")] {
        let p = plan(base, &amend(sym, "77", "order", "0.02", "64000"))
            .await
            .unwrap();
        for (extra, want) in [
            (json!({"origQty": "0.020"}), found(OrderState::Open)),
            (
                json!({"origQty": "0.020", "status": "FILLED"}),
                found(OrderState::Filled),
            ),
            (json!({}), Ok(OrderStatus::NotFound)),
            (
                json!({"origQty": "0.020", "price": "64000.1"}),
                Ok(OrderStatus::NotFound),
            ),
        ] {
            let http = Script::new(vec![held(extra)]);
            let got = adapter(base, &http)
                .change_status(&account(), &p, &mut vec![])
                .await;
            assert_eq!(got, want);
        }
    }
}

/// A sent order is looked for wherever it can be. Futures forget cancelled orders after 3 days, so there "no such order"
/// is an answer only for a young request.
#[tokio::test]
async fn order_status_looks_everywhere() {
    let own = || held(json!({"clientOrderId": CID, "status": "NEW"}));
    let q = format!("symbol=BTCUSDT&origClientOrderId={CID}");
    let http = Script::new(vec![
        none(),
        own(),
        none(),
        err(-3003, "Margin account does not exist."),
        none(),
        err(-2015, "Invalid API-key, IP, or permissions for action."),
        err(-2026, "archived"),
    ]);
    let a = adapter(SPOT, &http);
    let ask = || async {
        a.order_status(&account(), "spot:BTCUSDT", CID, &mut vec![])
            .await
    };
    assert_eq!(ask().await, found(OrderState::Open));
    assert_eq!(ask().await, Ok(OrderStatus::NotFound));
    assert!(ask().await.is_err());
    assert!(ask().await.is_err());
    let get = |base: &str, path: &str, q: &str| ("GET".to_string(), signed(base, path, q));
    assert_eq!(
        lines(&http.sent())[..2],
        [
            get(SPOT, "/api/v3/order", &q),
            get(SPOT, "/sapi/v1/margin/order", &q)
        ]
    );

    let http = Script::new(vec![
        own(),
        none(),
        algo(json!({"algoStatus": "TRIGGERED"})),
        none(),
        algo(json!({"algoStatus": "REJECTED"})),
        none(),
        none(),
        none(),
        algo(json!({"symbol": "ETHUSDT"})),
    ]);
    let a = adapter(USDM, &http);
    let ask = |cid: String| {
        let a = &a;
        async move {
            a.order_status(&account(), "usdm:BTCUSDT", &cid, &mut vec![])
                .await
        }
    };
    assert_eq!(ask(CID.into()).await, found(OrderState::Open));
    assert_eq!(ask(CID.into()).await, found(OrderState::Open));
    assert_eq!(ask(CID.into()).await, found(OrderState::Closed));
    assert_eq!(ask(CID.into()).await, Ok(OrderStatus::NotFound));
    assert!(ask(CID.into()).await.is_err());
    assert_eq!(
        lines(&http.sent())[1..3],
        [
            get(USDM, "/fapi/v1/order", &q),
            get(USDM, "/fapi/v1/algoOrder", &format!("clientAlgoId={CID}"))
        ]
    );
    let day = 24 * 3_600 * 1_000;
    for (age, known) in [(day, true), (2 * day, true), (2 * day + 1, false)] {
        let http = Script::new(vec![none(), none()]);
        let cid = format!("{:012x}7e5f8a9b0c1d2e3f4a5b", NOW - age);
        let got = adapter(USDM, &http)
            .order_status(&account(), "usdm:BTCUSDT", &cid, &mut vec![])
            .await;
        assert_eq!(got == Ok(OrderStatus::NotFound), known, "{age}: {got:?}");
        assert!(known || got.is_err());
    }
}

/// Binance has no list of the whole account's fills: none is better than one that may miss some.
#[tokio::test]
async fn fills_are_refused() {
    for base in [SPOT, USDM] {
        let http = Script::new(vec![]);
        assert_eq!(
            adapter(base, &http)
                .fills_since(&account(), 0, &mut vec![])
                .await,
            Err(refused(
                "Binance lists fills only symbol by symbol, so the account's list cannot be complete"
            ))
        );
        assert!(http.sent().is_empty());
    }
}

const HOUR: i64 = 3_600 * 1_000;

fn trade(id: u64, order: u64, at: i64) -> Value {
    json!({"symbol": "BTCUSDT", "id": id, "orderId": order, "time": at, "price": "1", "qty": "1"})
}

/// An answer to a look-up of an order by its id.
fn named(order: u64, client_order_id: &str) -> Reply {
    reply(
        200,
        json!({"symbol": "BTCUSDT", "orderId": order, "clientOrderId": client_order_id}),
    )
}

fn list(trades: Vec<Value>) -> Reply {
    reply(200, Value::Array(trades))
}

/// A trades request, as it goes out.
fn trades_url(base: &str, path: &str, from: i64, to: i64) -> (String, String) {
    let params = format!("symbol=BTCUSDT&startTime={from}&endTime={to}&limit=1000");
    ("GET".into(), signed(base, path, &params))
}

fn order_url(base: &str, path: &str, id: u64) -> (String, String) {
    let params = format!("symbol=BTCUSDT&orderId={id}");
    ("GET".into(), signed(base, path, &params))
}

fn fill(client_order_id: &str, at: i64) -> Fill {
    Fill {
        client_order_id: client_order_id.into(),
        at,
    }
}

async fn fills(
    base: &str,
    symbol: &str,
    since: i64,
    replies: Vec<Reply>,
) -> (Result<Vec<Fill>, AdapterError>, Vec<(String, String)>) {
    let http = Script::new(replies);
    let got = adapter(base, &http)
        .fills_of(&account(), &[symbol.into()], since, &mut vec![])
        .await;
    (got, lines(&http.sent()))
}

/// Spot and cross margin, a day's window at a time; each order is looked up once however many trades it has, and a trade
/// both windows show counts once.
#[tokio::test]
async fn spot_fills_carry_their_orders_client_id() {
    let since = NOW - 30 * HOUR;
    let mid = since + 23 * HOUR;
    let (got, sent) = fills(
        SPOT,
        "spot:BTCUSDT",
        since,
        vec![
            list(vec![trade(2, 77, mid), trade(3, 78, NOW - 5)]),
            list(vec![trade(1, 77, since), trade(2, 77, mid)]),
            named(77, CID),
            named(78, "web_1"),
            list(vec![trade(9, 77, NOW - 1)]),
            list(vec![]),
            named(77, "on-margin"),
        ],
    )
    .await;
    assert_eq!(
        got,
        Ok(vec![
            fill(CID, since),
            fill(CID, mid),
            fill("web_1", NOW - 5),
            fill("on-margin", NOW - 1),
        ])
    );
    assert_eq!(
        sent,
        [
            trades_url(SPOT, "/api/v3/myTrades", mid, NOW),
            trades_url(SPOT, "/api/v3/myTrades", since, mid),
            order_url(SPOT, "/api/v3/order", 77),
            order_url(SPOT, "/api/v3/order", 78),
            trades_url(SPOT, "/sapi/v1/margin/myTrades", mid, NOW),
            trades_url(SPOT, "/sapi/v1/margin/myTrades", since, mid),
            order_url(SPOT, "/sapi/v1/margin/order", 77),
        ]
    );
}

/// An account, or a pair, without margin has no margin trades; any other error there ends the read.
#[tokio::test]
async fn no_margin_is_no_margin_fills() {
    for (code, ok) in [(-3003, true), (-3028, true), (-3021, false), (-1121, false)] {
        let (got, sent) = fills(
            SPOT,
            "spot:BTCUSDT",
            NOW - HOUR,
            vec![list(vec![]), err(code, "no")],
        )
        .await;
        assert_eq!(got.is_ok(), ok, "{code}: {got:?}");
        assert_eq!(sent.len(), 2);
    }
}

#[tokio::test]
async fn futures_fills_need_one_list() {
    let since = NOW - 48 * HOUR;
    let (got, sent) = fills(
        USDM,
        "usdm:BTCUSDT",
        since,
        vec![
            // One before the time asked for does not count, nor is its order looked up.
            list(vec![trade(1, 76, since - 1), trade(2, 77, NOW - 5)]),
            named(77, CID),
        ],
    )
    .await;
    assert_eq!(got, Ok(vec![fill(CID, NOW - 5)]));
    assert_eq!(
        sent,
        [
            trades_url(USDM, "/fapi/v1/userTrades", since, NOW),
            order_url(USDM, "/fapi/v1/order", 77),
        ]
    );
}

/// A full answer may have left trades out: its time is asked for again in halves.
#[tokio::test]
async fn a_full_answer_is_split() {
    let since = NOW - 100;
    let full = || list((0..TRADE_PAGE as u64).map(|n| trade(n, 77, NOW)).collect());
    let (got, sent) = fills(
        USDM,
        "usdm:BTCUSDT",
        since,
        vec![
            full(),
            list(vec![trade(1, 77, since)]),
            list(vec![trade(2, 77, NOW)]),
            named(77, CID),
        ],
    )
    .await;
    assert_eq!(got, Ok(vec![fill(CID, since), fill(CID, NOW)]));
    assert_eq!(
        sent[..3],
        [
            trades_url(USDM, "/fapi/v1/userTrades", since, NOW),
            trades_url(USDM, "/fapi/v1/userTrades", since, since + 50),
            trades_url(USDM, "/fapi/v1/userTrades", since + 50, NOW),
        ]
    );
    // A full answer for a single millisecond can't be split.
    let (got, sent) = fills(USDM, "usdm:BTCUSDT", NOW - 1, vec![full()]).await;
    assert!(got.is_err(), "{got:?}");
    assert_eq!(sent.len(), 1);
}

/// An order this adapter placed is known by its id already, and one looked up is not looked up again.
#[tokio::test]
async fn a_known_order_is_not_looked_up() {
    let plan = plan(USDM, &order("usdm:BTCUSDT", json!({}))).await.unwrap();
    let placed = prepared(USDM, &plan, vec![]).await;
    let trades = || list(vec![trade(1, 77, NOW - 2), trade(2, 78, NOW - 1)]);
    let http = Script::new(vec![
        reply(200, json!({"orderId": 77})),
        trades(),
        named(78, "web_1"),
        trades(),
    ]);
    let a = adapter(USDM, &http);
    let took = Sent::Accepted {
        exchange_order_id: "77".into(),
    };
    assert_eq!(a.send(&placed).await, took);
    for _ in 0..2 {
        let got = a
            .fills_of(
                &account(),
                &["usdm:BTCUSDT".into()],
                NOW - HOUR,
                &mut vec![],
            )
            .await;
        assert_eq!(got, Ok(vec![fill(CID, NOW - 2), fill("web_1", NOW - 1)]));
    }
    assert_eq!(http.sent().len(), 4);
    // Another account's key knows nothing of them.
    let other = Account {
        api_key: "another-key".into(),
        ..account()
    };
    let got = a
        .fills_of(&other, &["usdm:BTCUSDT".into()], NOW - HOUR, &mut vec![])
        .await;
    assert!(got.is_err(), "the script is empty: {got:?}");
    assert_eq!(http.sent().len(), 5);
}

/// The requests of one read are bounded; what it looked up is kept, so the next one gets through.
#[tokio::test]
async fn a_read_of_the_fills_is_bounded() {
    let orders = MAX_FILL_REQUESTS as u64;
    let all = || list((1..=orders).map(|n| trade(n, n, NOW - 1)).collect());
    let mut replies = vec![all()];
    replies.extend((1..orders).map(|n| named(n, CID)));
    replies.extend([all(), named(orders, CID)]);
    let http = Script::new(replies);
    let a = adapter(USDM, &http);
    let symbols = ["usdm:BTCUSDT".to_string()];
    let got = a
        .fills_of(&account(), &symbols, NOW - HOUR, &mut vec![])
        .await;
    assert!(got.is_err(), "{got:?}");
    assert_eq!(http.sent().len(), MAX_FILL_REQUESTS);
    let got = a
        .fills_of(&account(), &symbols, NOW - HOUR, &mut vec![])
        .await;
    assert_eq!(got.unwrap().len(), MAX_FILL_REQUESTS);
}

/// Anything unclear makes the whole list an error, never a shorter list.
#[tokio::test]
async fn unclear_fills_are_an_error() {
    let one = || list(vec![trade(1, 77, NOW - 1)]);
    let changed = |extra: Value| list(vec![with(trade(1, 77, NOW - 1), extra)]);
    for (why, replies) in [
        ("unreachable", vec![Err(HttpError::NotSent("down".into()))]),
        ("busy", vec![reply(429, json!({"code": -1003, "msg": "x"}))]),
        ("not a list", vec![reply(200, json!({}))]),
        (
            "another symbol",
            vec![changed(json!({"symbol": "ETHUSDT"}))],
        ),
        ("no order id", vec![changed(json!({"orderId": null}))]),
        ("an id in words", vec![changed(json!({"orderId": "7&x=1"}))]),
        ("no trade id", vec![changed(json!({"id": null}))]),
        ("no time", vec![changed(json!({"time": null}))]),
        ("no such order", vec![one(), none()]),
        ("another order", vec![one(), named(78, CID)]),
        (
            "no client id",
            vec![
                one(),
                reply(200, json!({"symbol": "BTCUSDT", "orderId": 77})),
            ],
        ),
        ("order unreachable", vec![one()]),
    ] {
        let (got, _) = fills(USDM, "usdm:BTCUSDT", NOW - HOUR, replies).await;
        assert!(got.is_err(), "{why}: {got:?}");
    }
    // Refused before anything is asked: the other server's symbol, and a time too long ago.
    for (symbol, since) in [("spot:BTCUSDT", NOW - HOUR), ("usdm:BTCUSDT", 0)] {
        let (got, sent) = fills(USDM, symbol, since, vec![]).await;
        assert!(got.is_err(), "{symbol}: {got:?}");
        assert!(sent.is_empty());
    }
}

/// With no symbol there is nothing to ask.
#[tokio::test]
async fn no_symbols_no_requests() {
    let http = Script::new(vec![]);
    let got = adapter(SPOT, &http)
        .fills_of(&account(), &[], NOW - HOUR, &mut vec![])
        .await;
    assert_eq!(got, Ok(vec![]));
    assert!(http.sent().is_empty());
}

async fn send(base: &str, p: &Prepared, replies: Vec<Reply>) -> (Sent, usize) {
    let http = Script::new(replies);
    let s = adapter(base, &http).send(p).await;
    (s, http.sent().len())
}

async fn prepared(base: &str, plan: &OrderPlan, replies: Vec<Reply>) -> Prepared {
    let http = Script::new(replies);
    adapter(base, &http)
        .prepare(&account(), plan, &mut vec![])
        .await
        .unwrap()
}

/// The order goes out only after the exchange confirmed exactly the leverage asked for.
#[tokio::test]
async fn the_order_waits_for_its_leverage() {
    let o = order("usdm:BTCUSDT", json!({"leverage": "7"}));
    let p = prepared(USDM, &plan(USDM, &o).await.unwrap(), vec![]).await;
    let set = || {
        reply(
            200,
            json!({"leverage": 7, "maxNotionalValue": "1000000", "symbol": "BTCUSDT"}),
        )
    };
    assert_eq!(
        send(USDM, &p, vec![set(), reply(200, json!({"orderId": 77}))]).await,
        (
            Sent::Accepted {
                exchange_order_id: "77".into()
            },
            2
        )
    );
    assert_eq!(
        send(USDM, &p, vec![set(), Err(HttpError::MaybeSent("t".into()))]).await,
        (Sent::Unknown, 2)
    );
    let unconfirmed = || Sent::Rejected {
        code: "set_leverage_unconfirmed".into(),
    };
    for (r, want) in [
        (
            reply(200, json!({"leverage": 8, "symbol": "BTCUSDT"})),
            unconfirmed(),
        ),
        (
            reply(200, json!({"leverage": 7, "symbol": "ETHUSDT"})),
            unconfirmed(),
        ),
        (reply(200, json!({})), unconfirmed()),
        (reply(500, json!({})), unconfirmed()),
        (Err(HttpError::MaybeSent("t".into())), unconfirmed()),
        (
            err(-4028, "Leverage 7 is not valid"),
            Sent::Rejected {
                code: "set_leverage:-4028".into(),
            },
        ),
        (
            Err(HttpError::NotSent("down".into())),
            Sent::NotSent {
                reason: "down".into(),
            },
        ),
    ] {
        assert_eq!(send(USDM, &p, vec![r]).await, (want, 1));
    }
}

/// What each answer means for orders and changes; an answer about another order is no answer.
#[tokio::test]
async fn send_answers() {
    let ok = || Sent::Accepted {
        exchange_order_id: "77".into(),
    };
    let no = |c: i64| Sent::Rejected {
        code: c.to_string(),
    };
    let trigger = json!({"trigger": {"price": "65000", "direction": "up"}});
    let algo_order = plan(USDM, &order("usdm:BTCUSDT", trigger)).await.unwrap();
    let futures_order = plan(USDM, &order("usdm:BTCUSDT", json!({}))).await.unwrap();
    let spot_amend = plan(SPOT, &amend("spot:BTCUSDT", "77", "order", "0.02", "64000"))
        .await
        .unwrap();
    let futures_amend = plan(USDM, &amend("usdm:BTCUSDT", "77", "order", "0.02", "64000"))
        .await
        .unwrap();
    let algo_order = prepared(USDM, &algo_order, vec![]).await;
    let futures_order = prepared(USDM, &futures_order, vec![]).await;
    let spot_amend = prepared(SPOT, &spot_amend, vec![held(json!({}))]).await;
    let futures_amend = prepared(USDM, &futures_amend, vec![held(json!({}))]).await;
    let spot_cancel = cancel("spot:BTCUSDT", "77", "order");
    let spot_cancel_p = prepared(SPOT, &spot_cancel, vec![held(json!({}))]).await;
    let margin_cancel = prepared(SPOT, &spot_cancel, vec![none(), held(json!({}))]).await;
    let algo_cancel = cancel("usdm:BTCUSDT", "77", "trigger");
    let algo_cancel = prepared(USDM, &algo_cancel, vec![algo(json!({}))]).await;
    for (base, p, r, want) in [
        (USDM, &algo_order, reply(200, json!({"algoId": 77})), ok()),
        (
            USDM,
            &algo_order,
            reply(200, json!({"orderId": 77})),
            Sent::Unknown,
        ),
        (
            USDM,
            &algo_order,
            err(-2021, "Order would immediately trigger."),
            no(-2021),
        ),
        (
            USDM,
            &futures_order,
            err(-5022, "Post Only order will be rejected."),
            no(-5022),
        ),
        (
            USDM,
            &futures_order,
            err(-4116, "ClientOrderId is duplicated."),
            Sent::Unknown,
        ),
        (
            USDM,
            &futures_order,
            err(-1007, "Timeout waiting for response."),
            Sent::Unknown,
        ),
        (
            USDM,
            &futures_order,
            err(-2011, "Unknown order sent."),
            Sent::Unknown,
        ),
        (
            USDM,
            &futures_order,
            reply(408, json!({"code": -2019, "msg": ""})),
            Sent::Unknown,
        ),
        (
            USDM,
            &futures_order,
            reply(503, json!({"code": -2019, "msg": ""})),
            Sent::Unknown,
        ),
        (
            SPOT,
            &spot_amend,
            reply(200, json!({"amendedOrder": {"orderId": 77}})),
            ok(),
        ),
        (
            SPOT,
            &spot_amend,
            reply(200, json!({"amendedOrder": {"orderId": 78}})),
            Sent::Unknown,
        ),
        (
            SPOT,
            &spot_amend,
            reply(200, json!({"orderId": 77})),
            Sent::Unknown,
        ),
        (
            SPOT,
            &spot_amend,
            err(
                -2038,
                "The requested action would change no state; rejecting.",
            ),
            no(-2038),
        ),
        (
            SPOT,
            &spot_cancel_p,
            reply(200, json!({"orderId": 77, "status": "CANCELED"})),
            ok(),
        ),
        (
            SPOT,
            &spot_cancel_p,
            reply(200, json!({"orderId": 78})),
            Sent::Unknown,
        ),
        (
            SPOT,
            &spot_cancel_p,
            err(-2011, "Unknown order sent."),
            no(-2011),
        ),
        (
            SPOT,
            &margin_cancel,
            reply(200, json!({"orderId": "77"})),
            ok(),
        ),
        (
            USDM,
            &algo_cancel,
            reply(200, json!({"algoId": 77, "code": "200", "msg": "success"})),
            ok(),
        ),
        (
            USDM,
            &algo_cancel,
            reply(200, json!({"algoId": 78, "code": "200"})),
            Sent::Unknown,
        ),
        (
            USDM,
            &futures_amend,
            reply(200, json!({"orderId": 77, "status": "NEW"})),
            ok(),
        ),
        // An amend can end in a cancellation.
        (
            USDM,
            &futures_amend,
            reply(200, json!({"orderId": 77, "status": "CANCELED"})),
            Sent::Unknown,
        ),
        (
            USDM,
            &futures_amend,
            err(-5027, "No need to modify the order."),
            Sent::Unknown,
        ),
        (
            USDM,
            &futures_amend,
            err(-5026, "Exceed maximum modify order limit."),
            no(-5026),
        ),
    ] {
        let why = format!("{p:?} {r:?}");
        assert_eq!(send(base, p, vec![r]).await, (want, 1), "{why}");
    }
}

/// Codes that leave the outcome open are on no refusal list.
#[test]
fn open_outcomes_are_never_refusals() {
    for c in [
        -1000, -1001, -1003, -1006, -1007, -1008, -1015, -1016, -2026, -4116, -5027, -5043,
    ] {
        for l in [DEFINITE_REFUSALS, CHANGE_REFUSALS, USDM_CHANGE_REFUSALS] {
            assert!(!l.contains(&c), "{c}");
        }
        // On futures -2026 is "order type not supported with reduceOnly".
        assert!(c == -2026 || !USDM_REFUSALS.contains(&c), "{c}");
    }
    for l in [DEFINITE_REFUSALS, USDM_REFUSALS] {
        assert!(!l.contains(&-2011) && !l.contains(&-2013));
    }
}

/// The list of endpoints, exactly: no withdrawal, transfer, loan, conversion or setting but the futures leverage.
/// Everything the other tests build is compared in full; here, requests made elsewhere are not sent.
#[tokio::test]
async fn nothing_outside_the_endpoint_list() {
    use Venue::{Spot, Usdm};
    assert_eq!(
        ENDPOINTS,
        &[
            (Spot, "GET", "/api/v3/exchangeInfo"),
            (Spot, "GET", "/api/v3/ticker/price"),
            (Spot, "GET", "/sapi/v1/account/apiRestrictions"),
            (Spot, "GET", "/api/v3/order"),
            (Spot, "POST", "/api/v3/order"),
            (Spot, "DELETE", "/api/v3/order"),
            (Spot, "PUT", "/api/v3/order/amend/keepPriority"),
            (Spot, "GET", "/sapi/v1/margin/order"),
            (Spot, "POST", "/sapi/v1/margin/order"),
            (Spot, "DELETE", "/sapi/v1/margin/order"),
            (Spot, "GET", "/api/v3/myTrades"),
            (Spot, "GET", "/sapi/v1/margin/myTrades"),
            (Usdm, "GET", "/fapi/v1/exchangeInfo"),
            (Usdm, "GET", "/fapi/v1/premiumIndex"),
            (Usdm, "GET", "/fapi/v1/order"),
            (Usdm, "POST", "/fapi/v1/order"),
            (Usdm, "PUT", "/fapi/v1/order"),
            (Usdm, "DELETE", "/fapi/v1/order"),
            (Usdm, "GET", "/fapi/v1/algoOrder"),
            (Usdm, "POST", "/fapi/v1/algoOrder"),
            (Usdm, "DELETE", "/fapi/v1/algoOrder"),
            (Usdm, "POST", "/fapi/v1/leverage"),
            (Usdm, "GET", "/fapi/v1/userTrades"),
        ]
    );
    let req = |method: &str, url: String| HttpRequest {
        method: method.into(),
        url,
        headers: vec![],
        body: vec![],
    };
    let refused = |code: &str| Sent::Rejected { code: code.into() };
    for (base, method, url) in [
        (
            SPOT,
            "POST",
            format!("{SPOT}/sapi/v1/capital/withdraw/apply?x=1"),
        ),
        (SPOT, "POST", format!("{SPOT}/sapi/v1/asset/transfer?x=1")),
        (
            SPOT,
            "POST",
            format!("{SPOT}/sapi/v1/margin/borrow-repay?x=1"),
        ),
        (
            SPOT,
            "POST",
            format!("{SPOT}/sapi/v1/convert/acceptQuote?x=1"),
        ),
        (
            SPOT,
            "POST",
            format!("{SPOT}/api/v3/order/cancelReplace?x=1"),
        ),
        (SPOT, "DELETE", format!("{SPOT}/api/v3/openOrders?x=1")),
        (SPOT, "GET", format!("{SPOT}/api/v3/order?x=1")),
        (SPOT, "POST", format!("{SPOT}/fapi/v1/order?x=1")),
        (
            SPOT,
            "POST",
            "https://other.example/api/v3/order?x=1".into(),
        ),
        (USDM, "POST", format!("{USDM}/fapi/v1/marginType?x=1")),
        (
            USDM,
            "POST",
            format!("{USDM}/fapi/v1/positionSide/dual?x=1"),
        ),
        (USDM, "POST", format!("{USDM}/fapi/v1/leverage?x=1")),
        (USDM, "POST", format!("{USDM}/api/v3/order?x=1")),
    ] {
        let one = Prepared {
            client_order_id: CID.into(),
            requests: vec![req(method, url.clone())],
        };
        assert_eq!(
            send(base, &one, vec![]).await,
            (refused("unexpected_request"), 0),
            "{method} {url}"
        );
    }
    // Two requests only as leverage and order.
    let o = || req("POST", format!("{USDM}/fapi/v1/order?x=1"));
    let l = || req("POST", format!("{USDM}/fapi/v1/leverage?x=1"));
    for requests in [vec![], vec![o(), o()], vec![o(), l()], vec![l(), l(), o()]] {
        let p = Prepared {
            client_order_id: CID.into(),
            requests,
        };
        assert_eq!(
            send(USDM, &p, vec![]).await,
            (refused("unexpected_request_count"), 0)
        );
    }
}
