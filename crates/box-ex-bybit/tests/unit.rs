//! box-ex-bybit against scripted HTTP answers: exact request bytes and signatures, the send mapping
//! (FORMATS §23.4, §57.3, §61), order status, key checks (§52.7) and instrument rules (§57.5).

#![allow(clippy::type_complexity)] // scripted-reply tables in the review tests

use aws_lc_rs::hmac;
use box_ex_bybit::{key_verification, Bybit, RECV_WINDOW_MS};
use box_ex_core::adapter::{OrderState, OrderStatus, Sent};
use box_ex_core::ports::{
    Account, ExchangeHttp, HttpError, HttpRequest, HttpResponse, KeyKind, KmsError, KmsReceipt,
    KmsSigner, MacAlg, PlainKey, SignAlg, SigningKey,
};
use box_ex_core::{AdapterError, ExchangeAdapter};
use pb_formats::record::KmsOp;
use rust_decimal::Decimal as D;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::Mutex;
use zeroize::Zeroizing;

const NOW: i64 = 1_765_000_000_000;
const SECRET: &[u8] = b"test-secret-not-real";
const REQ_ID: &str = "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
const CID: &str = "0190a1b2c3d47e5f8a9b0c1d2e3f4a5b";

type Reply = Result<HttpResponse, HttpError>;

/// Answers requests in order from a script and records what was sent.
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

fn ok(result: Value) -> Reply {
    body(200, json!({"retCode": 0, "retMsg": "OK", "result": result}))
}
fn code(c: i64) -> Reply {
    body(200, json!({"retCode": c, "retMsg": "nope", "result": {}}))
}
fn body(status: u16, v: Value) -> Reply {
    Ok(HttpResponse {
        status,
        headers: vec![],
        body: v.to_string().into_bytes(),
    })
}

/// KMS that MACs with SECRET and records each call.
#[derive(Default)]
struct FakeKms(Mutex<Vec<String>>);
impl KmsSigner for FakeKms {
    async fn generate_mac(
        &self,
        arn: &str,
        _: MacAlg,
        m: &[u8],
    ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        self.0.lock().unwrap().push(arn.to_string());
        let mac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, SECRET), m);
        let n = self.0.lock().unwrap().len();
        Ok((
            mac.as_ref().to_vec(),
            KmsReceipt {
                op: KmsOp::GenerateMac,
                aws_request_id: format!("rid-{n}"),
                client_nonce: format!("{n:032x}"),
            },
        ))
    }
    async fn sign(&self, _: &str, _: SignAlg, _: &[u8]) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        Err(KmsError::NotReached("no asymmetric keys here".into()))
    }
}

fn kms_account() -> Account {
    Account {
        api_key: "test-api-key".into(),
        key: SigningKey::Kms {
            key_arn: "arn:aws:kms:eu-central-1:111122223333:key/k".into(),
            kind: KeyKind::Hmac,
        },
        passphrase: None,
    }
}

fn plain_account() -> Account {
    Account {
        api_key: "test-api-key".into(),
        key: SigningKey::Plaintext(PlainKey::Hmac(Zeroizing::new(SECRET.to_vec()))),
        passphrase: None,
    }
}

fn adapter<'a>(kms: &'a FakeKms, http: &'a Script) -> Bybit<&'a FakeKms, &'a Script> {
    Bybit::new(kms, http, "https://bybit.test/")
        .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)))
}

impl KmsSigner for &FakeKms {
    async fn generate_mac(
        &self,
        arn: &str,
        a: MacAlg,
        m: &[u8],
    ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        (*self).generate_mac(arn, a, m).await
    }
    async fn sign(
        &self,
        arn: &str,
        a: SignAlg,
        m: &[u8],
    ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        (*self).sign(arn, a, m).await
    }
}

fn order(
    symbol: &str,
    side: &str,
    t: &str,
    qty: &str,
    price: Option<&str>,
    lev: Option<&str>,
    ro: bool,
) -> pb_formats::order::OrderRequest {
    serde_json::from_value(json!({
        "v": 1, "request_id": REQ_ID, "tenant": "a".repeat(64), "key_ref": "b".repeat(64),
        "rulebook_version_seen": 1, "exchange": "bybit", "symbol": symbol, "side": side, "order_type": t,
        "qty": qty, "price": price, "leverage": lev, "reduce_only": ro
    }))
    .unwrap()
}

fn instrument(
    category: &str,
    tick: &str,
    step_field: &str,
    step: &str,
    min: &str,
    quote: &str,
) -> Reply {
    ok(json!({"category": category, "list": [{
        "symbol": "BTCUSDT", "status": "Trading", "quoteCoin": quote,
        "priceFilter": {"tickSize": tick},
        "lotSizeFilter": {step_field: step, "minOrderQty": min},
    }]}))
}

fn header<'a>(r: &'a HttpRequest, name: &str) -> &'a str {
    r.headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("no {name}"))
}

fn expected_sign(api_key: &str, payload: &str) -> String {
    let msg = format!("{NOW}{api_key}{RECV_WINDOW_MS}{payload}");
    hex::encode(hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, SECRET),
        msg.as_bytes(),
    ))
}

/// FORMATS §35.5, §57.5, §61: a linear market buy is set-leverage (1 when none) then an IOC limit at
/// the band edge rounded down onto the tick, signed over exactly the bytes sent; one KMS receipt each.
#[tokio::test]
async fn linear_market_order_is_set_leverage_then_ioc_limit() {
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![instrument(
            "linear", "0.5", "qtyStep", "0.001", "0.001", "USDT",
        )]),
    );
    let a = adapter(&kms, &http);
    let o = order(
        "linear:BTCUSDT",
        "buy",
        "market",
        "0.002",
        None,
        Some("1"),
        false,
    );
    let plan = a.plan(&o, D::new(6400037, 2), Some(150)).await.unwrap();
    // 64000.37 × 1.015 = 64960.37555 → down onto 0.5 → 64960; counted at the upper edge rounded up,
    // 64960.5 (FORMATS §61.5) → 0.002 × 64960.5 = 129.921.
    assert_eq!(
        (
            plan.limit_price.unwrap(),
            plan.notional_usd,
            plan.set_leverage
        ),
        (D::from(64960), D::new(129921, 3), Some(D::ONE))
    );
    let mut receipts = vec![];
    let p = a
        .prepare(&kms_account(), &plan, &mut receipts)
        .await
        .unwrap();
    assert_eq!(receipts.len(), 2);
    assert_eq!(p.client_order_id, CID);
    let [lev, create] = &p.requests[..] else {
        panic!("two requests")
    };
    assert_eq!(lev.url, "https://bybit.test/v5/position/set-leverage");
    let lb: Value = serde_json::from_slice(&lev.body).unwrap();
    assert_eq!(
        lb,
        json!({"category": "linear", "symbol": "BTCUSDT", "buyLeverage": "1", "sellLeverage": "1"})
    );
    assert_eq!(create.url, "https://bybit.test/v5/order/create");
    let b: Value = serde_json::from_slice(&create.body).unwrap();
    assert_eq!(
        b,
        json!({"category": "linear", "symbol": "BTCUSDT", "side": "Buy", "orderType": "Limit",
        "qty": "0.002", "price": "64960", "timeInForce": "IOC", "orderLinkId": CID})
    );
    for r in [lev, create] {
        assert_eq!(
            header(r, "X-BAPI-SIGN"),
            expected_sign("test-api-key", std::str::from_utf8(&r.body).unwrap())
        );
        assert_eq!(header(r, "X-BAPI-TIMESTAMP"), NOW.to_string());
        assert_eq!(header(r, "X-BAPI-RECV-WINDOW"), "5000");
        assert_eq!(header(r, "X-BAPI-SIGN-TYPE"), "2");
        assert_eq!(header(r, "X-BAPI-API-KEY"), "test-api-key");
    }
    // FORMATS §61.2: a reduce-only close sets no leverage and carries the native flag.
    let ro = order(
        "linear:BTCUSDT",
        "sell",
        "market",
        "0.002",
        None,
        None,
        true,
    );
    let plan = a.plan(&ro, D::new(6400037, 2), Some(150)).await.unwrap();
    assert_eq!(plan.set_leverage, None);
    let p = a.prepare(&kms_account(), &plan, &mut vec![]).await.unwrap();
    let [create] = &p.requests[..] else {
        panic!("reduce-only: the order alone")
    };
    let b: Value = serde_json::from_slice(&create.body).unwrap();
    assert_eq!(
        (b["reduceOnly"].clone(), b["side"].clone()),
        (json!(true), json!("Sell"))
    );
    // FORMATS §71.151: no band → Bybit's own market order (no price, no timeInForce); on spot `marketUnit:
    // baseCoin` keeps qty in the base coin.
    let mut native = plan.clone();
    native.limit_price = None;
    let n = a
        .prepare(&kms_account(), &native, &mut vec![])
        .await
        .unwrap();
    let nb: Value = serde_json::from_slice(&n.requests[0].body).unwrap();
    assert_eq!(
        nb,
        json!({"category": "linear", "symbol": "BTCUSDT", "side": "Sell", "orderType": "Market",
        "qty": "0.002", "orderLinkId": CID, "reduceOnly": true})
    );
    let mut spot = native.clone();
    spot.instrument.category = "spot".into();
    spot.reduce_only = false;
    spot.buy = true;
    let s = a.prepare(&kms_account(), &spot, &mut vec![]).await.unwrap();
    let sb: Value = serde_json::from_slice(&s.requests[0].body).unwrap();
    assert_eq!(
        sb,
        json!({"category": "spot", "symbol": "BTCUSDT", "side": "Buy", "orderType": "Market",
        "marketUnit": "baseCoin", "qty": "0.002", "orderLinkId": CID})
    );
    // FORMATS §71.152: an order with no leverage sends no set-leverage, only the order (the exchange's setting stands).
    let mut no_lev = o.clone();
    no_lev.leverage = None;
    let plan = a.plan(&no_lev, D::from(64000), Some(150)).await.unwrap();
    assert_eq!(plan.set_leverage, None);
    let p = a.prepare(&kms_account(), &plan, &mut vec![]).await.unwrap();
    let [create] = &p.requests[..] else {
        panic!("no leverage: the order alone")
    };
    assert_eq!(create.url, "https://bybit.test/v5/order/create");
}

/// Spot: no set-leverage, GTC limit at its own price, no reduceOnly field; spot reduce-only and
/// leverage > 1 are Malformed (FORMATS §61); `option` is not a Bybit category.
#[tokio::test]
async fn spot_limit_and_refusals() {
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![instrument(
            "spot",
            "0.01",
            "basePrecision",
            "0.000001",
            "0.000048",
            "USDT",
        )]),
    );
    let a = adapter(&kms, &http);
    let plan = a
        .plan(
            &order(
                "spot:BTCUSDT",
                "sell",
                "limit",
                "0.0001",
                Some("64500.01"),
                Some("1"),
                false,
            ),
            D::from(64000),
            Some(150),
        )
        .await
        .unwrap();
    assert_eq!(
        (plan.set_leverage, plan.notional_usd),
        (None, D::new(6496, 3)) // §61.5: 0.0001 × the upper edge 64960
    );
    let mut receipts = vec![];
    let p = a
        .prepare(&plain_account(), &plan, &mut receipts)
        .await
        .unwrap();
    assert!(
        receipts.is_empty(),
        "a pasted secret signs without KMS (FORMATS §52.2)"
    );
    let [create] = &p.requests[..] else {
        panic!("one request")
    };
    let b: Value = serde_json::from_slice(&create.body).unwrap();
    assert_eq!(b["timeInForce"], "GTC");
    assert_eq!(b["price"], "64500.01");
    assert!(b.get("reduceOnly").is_none());
    for o in [
        order(
            "spot:BTCUSDT",
            "sell",
            "market",
            "0.0001",
            None,
            Some("2"),
            false,
        ),
        order("spot:BTCUSDT", "sell", "market", "0.0001", None, None, true),
        order(
            "spot:BTCUSDT",
            "sell",
            "market",
            "0.0000015",
            None,
            None,
            false,
        ), // off basePrecision
        order(
            "option:BTC-27DEC26-60000-C",
            "buy",
            "market",
            "1",
            None,
            None,
            false,
        ),
        order("BTCUSDT", "buy", "market", "1", None, None, false),
    ] {
        assert!(
            matches!(
                a.plan(&o, D::from(64000), Some(150)).await,
                Err(AdapterError::Malformed(_))
            ),
            "{}",
            o.symbol
        );
    }
    assert_eq!(http.sent().len(), 1, "rules are cached per boot");
}

/// FORMATS §52.8: inverse contracts count 1 USD each, whatever the price.
#[tokio::test]
async fn inverse_notional_is_contracts() {
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![instrument(
            "inverse", "0.5", "qtyStep", "1", "1", "USD",
        )]),
    );
    let a = adapter(&kms, &http);
    let plan = a
        .plan(
            &order(
                "inverse:BTCUSDT",
                "sell",
                "market",
                "250",
                None,
                Some("2"),
                false,
            ),
            D::from(64000),
            Some(150),
        )
        .await
        .unwrap();
    assert_eq!(
        (
            plan.notional_usd,
            plan.limit_price.unwrap(),
            plan.set_leverage
        ),
        (D::from(250), D::from(63040), Some(D::from(2)))
    );
}

async fn prepared(kms: &FakeKms, http: &Script) -> box_ex_core::Prepared {
    let a = adapter(kms, http);
    let plan = a
        .plan(
            &order(
                "linear:BTCUSDT",
                "buy",
                "market",
                "0.001",
                None,
                Some("1"),
                false,
            ),
            D::from(64000),
            Some(150),
        )
        .await
        .unwrap();
    a.prepare(&kms_account(), &plan, &mut vec![]).await.unwrap()
}

/// FORMATS §23.4, §57.3, §61: how answers map. Only listed codes are Rejected; anything after the
/// order's bytes may have left is Unknown; a failed set-leverage means the order was never sent.
#[tokio::test]
async fn send_mapping() {
    let rules = || instrument("linear", "0.1", "qtyStep", "0.001", "0.001", "USDT");
    let cases: Vec<(Vec<Reply>, Sent, usize)> = vec![
        (
            vec![
                ok(json!({})),
                ok(json!({"orderId": "o-1", "orderLinkId": CID})),
            ],
            Sent::Accepted {
                exchange_order_id: "o-1".into(),
            },
            2,
        ),
        (
            vec![code(110043), ok(json!({"orderId": "o-2"}))],
            Sent::Accepted {
                exchange_order_id: "o-2".into(),
            },
            2,
        ),
        (
            vec![ok(json!({})), code(110007)],
            Sent::Rejected {
                code: "110007".into(),
            },
            2,
        ),
        (vec![ok(json!({})), code(110072)], Sent::Unknown, 2), // duplicate orderLinkId
        (vec![ok(json!({})), code(10006)], Sent::Unknown, 2),  // rate limit
        (vec![ok(json!({})), code(170149)], Sent::Unknown, 2), // generic create failure
        (vec![ok(json!({})), body(502, json!({}))], Sent::Unknown, 2),
        (
            vec![
                ok(json!({})),
                Ok(HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: b"<html>".to_vec(),
                }),
            ],
            Sent::Unknown,
            2,
        ),
        (
            vec![ok(json!({})), Err(HttpError::MaybeSent("timeout".into()))],
            Sent::Unknown,
            2,
        ),
        (
            vec![ok(json!({})), Err(HttpError::NotSent("refused".into()))],
            Sent::NotSent {
                reason: "refused".into(),
            },
            2,
        ),
        (
            vec![ok(json!({})), ok(json!({"orderId": ""}))],
            Sent::Unknown,
            2,
        ),
        (
            vec![code(110013)],
            Sent::Rejected {
                code: "set_leverage:110013".into(),
            },
            1,
        ),
        (
            vec![Err(HttpError::MaybeSent("reset".into()))],
            Sent::Rejected {
                code: "set_leverage_unconfirmed".into(),
            },
            1,
        ),
        (
            vec![body(503, json!({}))],
            Sent::Rejected {
                code: "set_leverage_unconfirmed".into(),
            },
            1,
        ),
        (
            vec![Err(HttpError::NotSent("dns".into()))],
            Sent::NotSent {
                reason: "dns".into(),
            },
            1,
        ),
    ];
    for (i, (replies, want, n)) in cases.into_iter().enumerate() {
        let kms = FakeKms::default();
        let mut all = vec![rules()];
        all.extend(replies);
        let http = Script::new(all);
        let p = prepared(&kms, &http).await;
        let got = adapter(&kms, &http).send(&p).await;
        assert_eq!(got, want, "case {i}");
        assert_eq!(
            http.sent().len(),
            1 + n,
            "case {i}: requests sent after the rules read"
        );
    }
}

/// FORMATS §23.4, §52.6: status by category + orderLinkId + symbol, signed over the query string;
/// only Bybit's empty list is NotFound, everything else unclear is an error.
#[tokio::test]
async fn order_status_mapping() {
    let kms = FakeKms::default();
    let found = |status: &str| {
        ok(json!({"list": [{"orderId": "o-9", "orderLinkId": CID, "orderStatus": status}]}))
    };
    let http = Script::new(vec![
        found("Filled"),
        found("PartiallyFilledCanceled"),
        found("New"),
        ok(json!({"list": []})),
        ok(json!({"list": []})), // history too: only then NotFound
        found("Mystery"),
        ok(json!({"list": [{"orderId": "o-8", "orderLinkId": "other", "orderStatus": "Filled"}]})),
        code(10005),
        Err(HttpError::MaybeSent("t".into())),
    ]);
    let a = adapter(&kms, &http);
    let st = |s: OrderState| {
        Ok(OrderStatus::Found {
            exchange_order_id: "o-9".into(),
            state: s,
        })
    };
    let mut r = vec![];
    let acct = kms_account();
    assert_eq!(
        a.order_status(&acct, "linear:BTCUSDT", CID, &mut r).await,
        st(OrderState::Filled)
    );
    assert_eq!(
        a.order_status(&acct, "linear:BTCUSDT", CID, &mut r).await,
        st(OrderState::Closed)
    );
    assert_eq!(
        a.order_status(&acct, "linear:BTCUSDT", CID, &mut r).await,
        st(OrderState::Open)
    );
    assert_eq!(
        a.order_status(&acct, "linear:BTCUSDT", CID, &mut r).await,
        Ok(OrderStatus::NotFound)
    );
    assert!(matches!(
        a.order_status(&acct, "linear:BTCUSDT", CID, &mut r).await,
        Err(AdapterError::Protocol(_))
    ));
    assert!(matches!(
        a.order_status(&acct, "linear:BTCUSDT", CID, &mut r).await,
        Err(AdapterError::Protocol(_))
    ));
    assert!(matches!(
        a.order_status(&acct, "linear:BTCUSDT", CID, &mut r).await,
        Err(AdapterError::Exchange { .. })
    ));
    assert!(matches!(
        a.order_status(&acct, "linear:BTCUSDT", CID, &mut r).await,
        Err(AdapterError::ExchangeUnavailable(_))
    ));
    assert!(matches!(
        a.order_status(&acct, "linear:BTCUSDT", "not-a-cid", &mut r)
            .await,
        Err(AdapterError::Malformed(_))
    ));
    let q = &http.sent()[0];
    assert_eq!(
        q.url,
        format!(
            "https://bybit.test/v5/order/realtime?category=linear&orderLinkId={CID}&symbol=BTCUSDT"
        )
    );
    assert_eq!(
        header(q, "X-BAPI-SIGN"),
        expected_sign(
            "test-api-key",
            &format!("category=linear&orderLinkId={CID}&symbol=BTCUSDT")
        )
    );
    assert_eq!(
        r.len(),
        9,
        "one KMS receipt per signed query (realtime + history for NotFound)"
    );
}

/// FORMATS §56.6: mark price for derivatives, last trade for spot.
#[tokio::test]
async fn reference_price_mark_or_last() {
    let kms = FakeKms::default();
    let t = json!({"list": [{"symbol": "BTCUSDT", "lastPrice": "64000", "markPrice": "64010.5"}]});
    let http = Script::new(vec![
        ok(t.clone()),
        ok(t),
        Err(HttpError::NotSent("down".into())),
    ]);
    let a = adapter(&kms, &http);
    assert_eq!(
        a.reference_price("linear:BTCUSDT").await.unwrap(),
        D::new(640105, 1)
    );
    assert_eq!(
        a.reference_price("spot:BTCUSDT").await.unwrap(),
        D::from(64000)
    );
    assert!(matches!(
        a.reference_price("spot:BTCUSDT").await,
        Err(AdapterError::ExchangeUnavailable(_))
    ));
    assert_eq!(
        http.sent()[0].url,
        "https://bybit.test/v5/market/tickers?category=linear&symbol=BTCUSDT"
    );
    assert!(
        http.sent()[0].headers.is_empty(),
        "public endpoint, unsigned"
    );
}

/// FORMATS §52.7, §55.3: trade-only means trade grants and nothing else; withdrawals off; the IP list
/// as reported ("*" = not restricted).
#[test]
fn key_verification_rules() {
    let perms = |extra: Value| {
        let mut p = json!({"Spot": ["SpotTrade"], "ContractTrade": ["Order", "Position"], "Wallet": [], "Exchange": []});
        for (k, v) in extra.as_object().unwrap() {
            p[k] = v.clone();
        }
        p
    };
    let v = |read_only: i64, p: Value, ips: Value| {
        key_verification(
            &json!({"readOnly": read_only, "permissions": p, "ips": ips}),
            7,
        )
        .unwrap()
    };
    let good = v(0, perms(json!({})), json!(["10.0.0.1,10.0.0.2"]));
    assert!(good.trade_only && good.withdrawals_disabled);
    assert_eq!(
        (good.ip_restricted, good.ip_locked_to.clone()),
        (
            Some(true),
            vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()]
        )
    );
    let w = v(0, perms(json!({"Wallet": ["Withdraw"]})), json!(["*"]));
    assert!(!w.trade_only && !w.withdrawals_disabled);
    assert_eq!((w.ip_restricted, w.ip_locked_to.len()), (Some(false), 0));
    assert!(!v(0, perms(json!({"Wallet": ["AccountTransfer"]})), json!([])).trade_only);
    assert!(
        !v(
            0,
            perms(json!({"Exchange": ["ExchangeHistory"]})),
            json!([])
        )
        .trade_only
    );
    assert!(
        !v(1, perms(json!({})), json!([])).trade_only,
        "read-only key cannot trade"
    );
    assert!(
        !v(0, json!({"Wallet": []}), json!([])).trade_only,
        "no trade grant"
    );
    assert_eq!(
        v(0, perms(json!({})), json!(["1.2.3.4", "*"])).ip_restricted,
        Some(false)
    );
    assert!(key_verification(&json!({"readOnly": 2, "permissions": {}, "ips": []}), 7).is_err());
    assert!(key_verification(&json!({"readOnly": 0, "ips": []}), 7).is_err());
}

/// A non-zero answer from query-api is an exchange error, unreachable is ExchangeUnavailable (§55.2).
#[tokio::test]
async fn check_key_errors() {
    let kms = FakeKms::default();
    let http = Script::new(vec![
        code(10003),
        Err(HttpError::NotSent("dns".into())),
        body(401, json!({})),
    ]);
    let a = adapter(&kms, &http);
    let mut r = vec![];
    assert!(
        matches!(a.check_key(&plain_account(), 1, &mut r).await, Err(AdapterError::Exchange { code, .. }) if code == "10003")
    );
    assert!(matches!(
        a.check_key(&plain_account(), 1, &mut r).await,
        Err(AdapterError::ExchangeUnavailable(_))
    ));
    assert!(matches!(
        a.check_key(&plain_account(), 1, &mut r).await,
        Err(AdapterError::Exchange { .. })
    ));
    assert!(
        r.is_empty(),
        "pasted-secret checks make no KMS call (FORMATS §52.2)"
    );
    assert_eq!(http.sent()[0].url, "https://bybit.test/v5/user/query-api");
}

/// Instrument data that would switch a check off is refused, not used (FORMATS §57.5).
#[tokio::test]
async fn bad_instrument_data_is_refused() {
    for (reply, why) in [
        (
            instrument("linear", "0", "qtyStep", "0.001", "0.001", "USDT"),
            "zero tick",
        ),
        (
            instrument("linear", "0.1", "qtyStep", "0.001", "0.001", "BTC"),
            "non-USD quote",
        ),
        (
            ok(
                json!({"list": [{"symbol": "BTCUSDT", "status": "Closed", "priceFilter": {"tickSize": "0.1"}, "lotSizeFilter": {"qtyStep": "0.001", "minOrderQty": "0.001"}}]}),
            ),
            "not trading",
        ),
        (ok(json!({"list": []})), "unknown"),
        (
            instrument("linear", "0.1", "basePrecision", "0.001", "0.001", "USDT"),
            "no qtyStep",
        ),
    ] {
        let (kms, http) = (FakeKms::default(), Script::new(vec![reply]));
        let r = adapter(&kms, &http)
            .plan(
                &order(
                    "linear:BTCUSDT",
                    "buy",
                    "market",
                    "0.001",
                    None,
                    Some("1"),
                    false,
                ),
                D::from(64000),
                Some(150),
            )
            .await;
        assert!(
            matches!(
                r,
                Err(AdapterError::Malformed(_)) | Err(AdapterError::Protocol(_))
            ),
            "{why}: {r:?}"
        );
    }
}

/// Test-review gaps for a6101f0: the RSA path, KMS failures inside `prepare`, every send / status
/// branch, key-check shapes, instruments-info per category and the rules cache, reference-price errors.
mod review_gaps {
    use super::*;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use box_ex_bybit::{CATEGORIES, DEFINITE_REFUSALS};
    use box_ex_core::{ContractKind, Instrument, InstrumentRules, LeverageMode, Prepared};
    use std::sync::Arc;

    fn dd(s: &str) -> D {
        s.parse().unwrap()
    }

    fn raw(status: u16, b: &[u8]) -> Reply {
        Ok(HttpResponse {
            status,
            headers: vec![],
            body: b.to_vec(),
        })
    }

    fn inst(s: &str) -> Instrument {
        Instrument::parse(s, CATEGORIES).unwrap()
    }

    /// KMS answering MAC and Sign calls alike from a script; records each call's operation and the
    /// exact message. Cloneable so the test keeps a handle after the adapter takes one.
    #[derive(Clone, Default)]
    struct ScriptKms {
        replies: Arc<Mutex<VecDeque<Result<Vec<u8>, KmsError>>>>,
        calls: Arc<Mutex<Vec<(KmsOp, Vec<u8>)>>>,
    }

    impl ScriptKms {
        fn new(replies: Vec<Result<Vec<u8>, KmsError>>) -> Self {
            ScriptKms {
                replies: Arc::new(Mutex::new(replies.into())),
                calls: Arc::default(),
            }
        }
        fn calls(&self) -> Vec<(KmsOp, Vec<u8>)> {
            self.calls.lock().unwrap().clone()
        }
        fn answer(&self, op: KmsOp, m: &[u8]) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            let n = {
                let mut c = self.calls.lock().unwrap();
                c.push((op, m.to_vec()));
                c.len()
            };
            let r = self
                .replies
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Err(KmsError::NotReached("script empty".into())));
            r.map(|out| {
                (
                    out,
                    KmsReceipt {
                        op,
                        aws_request_id: format!("rid-{n}"),
                        client_nonce: format!("{n:032x}"),
                    },
                )
            })
        }
    }

    impl KmsSigner for ScriptKms {
        async fn generate_mac(
            &self,
            _: &str,
            _: MacAlg,
            m: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            self.answer(KmsOp::GenerateMac, m)
        }
        async fn sign(
            &self,
            _: &str,
            alg: SignAlg,
            m: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            assert_eq!(
                alg,
                SignAlg::RsaPkcs1Sha256,
                "Bybit RSA is PKCS#1 v1.5 SHA-256"
            );
            self.answer(KmsOp::Sign, m)
        }
    }

    fn kms_rsa_account() -> Account {
        Account {
            api_key: "rsa-key".into(),
            key: SigningKey::Kms {
                key_arn: "arn:aws:kms:eu-central-1:111122223333:key/r".into(),
                kind: KeyKind::Rsa,
            },
            passphrase: None,
        }
    }

    /// A linear market buy's plan (set-leverage + order), made with its own adapter.
    async fn linear_plan() -> box_ex_core::OrderPlan {
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![instrument(
                "linear", "0.1", "qtyStep", "0.001", "0.001", "USDT",
            )]),
        );
        adapter(&kms, &http)
            .plan(
                &order(
                    "linear:BTCUSDT",
                    "buy",
                    "market",
                    "0.001",
                    None,
                    Some("1"),
                    false,
                ),
                D::from(64000),
                Some(150),
            )
            .await
            .unwrap()
    }

    /// RSA keys (KMS `Sign`): the signature is standard base64 (with padding) of what KMS returned,
    /// over `timestamp + api_key + recv_window + body`, and no `X-BAPI-SIGN-TYPE` header is sent
    /// (that header means HMAC). One `Sign` receipt per request.
    #[tokio::test]
    async fn rsa_kms_keys_sign_base64_without_sign_type() {
        let sig = vec![0xfb, 0xff, 0x00, 0x10, 0x3e];
        let kms = ScriptKms::new(vec![Ok(sig.clone()), Ok(sig.clone())]);
        let http = Script::new(vec![]);
        let a = Bybit::new(kms.clone(), &http, "https://bybit.test")
            .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)));
        let mut receipts = vec![];
        let p = a
            .prepare(&kms_rsa_account(), &linear_plan().await, &mut receipts)
            .await
            .unwrap();
        assert_eq!(p.requests.len(), 2);
        let calls = kms.calls();
        assert_eq!(calls.len(), 2);
        for (r, (op, msg)) in p.requests.iter().zip(&calls) {
            assert_eq!(*op, KmsOp::Sign);
            let body = std::str::from_utf8(&r.body).unwrap();
            assert_eq!(
                std::str::from_utf8(msg).unwrap(),
                format!("{NOW}rsa-key{RECV_WINDOW_MS}{body}")
            );
            assert_eq!(header(r, "X-BAPI-SIGN"), "+/8AED4=", "standard base64");
            assert!(
                r.headers.iter().all(|(k, _)| k != "X-BAPI-SIGN-TYPE"),
                "{r:?}"
            );
            assert_eq!(header(r, "X-BAPI-API-KEY"), "rsa-key");
        }
        let got: Vec<_> = receipts
            .iter()
            .map(|r| (r.op, r.aws_request_id.as_str()))
            .collect();
        assert_eq!(got, [(KmsOp::Sign, "rid-1"), (KmsOp::Sign, "rid-2")]);
        assert!(http.sent().is_empty(), "prepare sends nothing");
    }

    /// FORMATS §52.2: a pasted RSA key signs the key check locally (no KMS call, no receipt); the
    /// base64 signature verifies with the public key over `timestamp + api_key + recv_window` (GET with
    /// an empty query string).
    #[tokio::test]
    async fn pasted_rsa_keys_sign_verifiably_without_kms() {
        use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
        use aws_lc_rs::signature::{self, KeyPair, RsaKeyPair, UnparsedPublicKey};
        let kp = RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let der: Pkcs8V1Der = kp.as_der().unwrap();
        let acct = Account {
            api_key: "rsa-key".into(),
            key: SigningKey::Plaintext(PlainKey::Private {
                kind: KeyKind::Rsa,
                pkcs8: Zeroizing::new(der.as_ref().to_vec()),
            }),
            passphrase: None,
        };
        let kms = FakeKms::default();
        let http = Script::new(vec![ok(
            json!({"readOnly": 0, "permissions": {"Spot": ["SpotTrade"]}, "ips": ["10.0.0.1"]}),
        )]);
        let mut receipts = vec![];
        let v = adapter(&kms, &http)
            .check_key(&acct, 9, &mut receipts)
            .await
            .unwrap();
        assert!(v.trade_only && v.checked_at == 9);
        assert!(receipts.is_empty() && kms.0.lock().unwrap().is_empty());
        let req = &http.sent()[0];
        assert!(req.headers.iter().all(|(k, _)| k != "X-BAPI-SIGN-TYPE"));
        assert!(
            req.headers.iter().all(|(k, _)| k != "Content-Type"),
            "GET carries no body"
        );
        let sig = B64.decode(header(req, "X-BAPI-SIGN")).unwrap();
        assert_eq!(sig.len(), 256);
        UnparsedPublicKey::new(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            kp.public_key().as_ref(),
        )
        .verify(format!("{NOW}rsa-key{RECV_WINDOW_MS}").as_bytes(), &sig)
        .unwrap();
    }

    /// Bybit takes HMAC or RSA only: Ed25519 / ECDSA keys are Malformed before any KMS call or request.
    #[tokio::test]
    async fn other_key_kinds_are_refused_before_anything_leaves() {
        let kms = ScriptKms::new(vec![]);
        let http = Script::new(vec![]);
        let a = Bybit::new(kms.clone(), &http, "https://bybit.test")
            .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)));
        let plan = linear_plan().await;
        for kind in [KeyKind::Ed25519, KeyKind::EcdsaP256] {
            let acct = Account {
                api_key: "k".into(),
                key: SigningKey::Kms {
                    key_arn: "arn:x".into(),
                    kind,
                },
                passphrase: None,
            };
            let mut r = vec![];
            assert!(
                matches!(
                    a.check_key(&acct, 1, &mut r).await,
                    Err(AdapterError::Malformed(_))
                ),
                "{kind:?}"
            );
            assert!(matches!(
                a.prepare(&acct, &plan, &mut r).await,
                Err(AdapterError::Malformed(_))
            ));
            assert!(matches!(
                a.order_status(&acct, "linear:BTCUSDT", CID, &mut r).await,
                Err(AdapterError::Malformed(_))
            ));
            assert!(r.is_empty());
        }
        assert!(kms.calls().is_empty() && http.sent().is_empty());
    }

    /// FORMATS §57.1, §61: a KMS failure inside `prepare` stops it at that request, and every call that
    /// reached (or may have reached) AWS keeps its receipt: a lost answer by nonce with an empty request
    /// id, a refused call with its id; a call that never left records nothing.
    #[tokio::test]
    async fn kms_failures_in_prepare_stop_and_keep_every_receipt() {
        let plan = linear_plan().await;
        let lost = |op| KmsError::MaybeReached {
            receipt: KmsReceipt {
                op,
                aws_request_id: String::new(),
                client_nonce: "ab".repeat(16),
            },
            reason: "timeout after write".into(),
        };
        let failed = KmsError::Failed {
            receipt: KmsReceipt {
                op: KmsOp::GenerateMac,
                aws_request_id: "rid-denied".into(),
                client_nonce: "cd".repeat(16),
            },
            code: "AccessDeniedException".into(),
        };
        let lost_receipt = |op| KmsReceipt {
            op,
            aws_request_id: String::new(),
            client_nonce: "ab".repeat(16),
        };
        let mac_ok = |n: usize| KmsReceipt {
            op: KmsOp::GenerateMac,
            aws_request_id: format!("rid-{n}"),
            client_nonce: format!("{n:032x}"),
        };
        let cases: Vec<(
            Account,
            Vec<Result<Vec<u8>, KmsError>>,
            KmsError,
            Vec<KmsReceipt>,
            usize,
        )> = vec![
            // set-leverage MAC answered, the order's answer lost: both recorded.
            (
                kms_account(),
                vec![Ok(vec![1]), Err(lost(KmsOp::GenerateMac))],
                lost(KmsOp::GenerateMac),
                vec![mac_ok(1), lost_receipt(KmsOp::GenerateMac)],
                2,
            ),
            // set-leverage's MAC refused: recorded, the order is never MACed.
            (
                kms_account(),
                vec![Err(failed.clone())],
                failed.clone(),
                vec![KmsReceipt {
                    op: KmsOp::GenerateMac,
                    aws_request_id: "rid-denied".into(),
                    client_nonce: "cd".repeat(16),
                }],
                1,
            ),
            // Never reached AWS: no receipt.
            (
                kms_account(),
                vec![Err(KmsError::NotReached("connect".into()))],
                KmsError::NotReached("connect".into()),
                vec![],
                1,
            ),
            // RSA: a lost Sign answer is recorded too.
            (
                kms_rsa_account(),
                vec![Err(lost(KmsOp::Sign))],
                lost(KmsOp::Sign),
                vec![lost_receipt(KmsOp::Sign)],
                1,
            ),
        ];
        for (i, (acct, replies, want_err, want_receipts, want_calls)) in
            cases.into_iter().enumerate()
        {
            let kms = ScriptKms::new(replies);
            let http = Script::new(vec![]);
            let a = Bybit::new(kms.clone(), &http, "https://bybit.test")
                .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)));
            let mut receipts = vec![];
            assert_eq!(
                a.prepare(&acct, &plan, &mut receipts).await,
                Err(AdapterError::Kms(want_err)),
                "case {i}"
            );
            assert_eq!(receipts, want_receipts, "case {i}");
            assert_eq!(kms.calls().len(), want_calls, "case {i}");
            assert!(http.sent().is_empty(), "case {i}");
        }
    }

    /// The send branches `send_mapping` leaves out: nothing to send, set-leverage answers the adapter
    /// cannot read (the order is then never sent), an order answer without a usable code or id, and a
    /// listed refusal such as 10002 (signed, then held past the recv window).
    #[tokio::test]
    async fn send_edge_cases() {
        let (kms, http) = (FakeKms::default(), Script::new(vec![]));
        assert_eq!(
            adapter(&kms, &http)
                .send(&Prepared {
                    client_order_id: CID.into(),
                    requests: vec![],
                })
                .await,
            Sent::Rejected {
                code: "nothing_to_send".into()
            }
        );
        assert!(http.sent().is_empty());
        let unconfirmed = || Sent::Rejected {
            code: "set_leverage_unconfirmed".into(),
        };
        let cases: Vec<(Vec<Reply>, Sent, usize)> = vec![
            (vec![raw(200, b"<html>")], unconfirmed(), 1),
            (
                vec![body(200, json!({"retMsg": "no code"}))],
                unconfirmed(),
                1,
            ),
            (vec![body(401, json!({}))], unconfirmed(), 1),
            (
                vec![
                    ok(json!({})),
                    body(200, json!({"retCode": 0, "result": {}})),
                ],
                Sent::Unknown,
                2,
            ),
            (
                vec![
                    ok(json!({})),
                    body(200, json!({"retCode": "0", "result": {"orderId": "x"}})),
                ],
                Sent::Unknown,
                2,
            ),
            (
                vec![ok(json!({})), code(10002)],
                Sent::Rejected {
                    code: "10002".into(),
                },
                2,
            ),
            // "Leverage not modified" is success only as an answer to set-leverage.
            (vec![ok(json!({})), code(110043)], Sent::Unknown, 2),
        ];
        for (i, (replies, want, n)) in cases.into_iter().enumerate() {
            let kms = FakeKms::default();
            let mut all = vec![instrument(
                "linear", "0.1", "qtyStep", "0.001", "0.001", "USDT",
            )];
            all.extend(replies);
            let http = Script::new(all);
            let p = prepared(&kms, &http).await;
            assert_eq!(adapter(&kms, &http).send(&p).await, want, "case {i}");
            assert_eq!(http.sent().len(), 1 + n, "case {i}");
        }
    }

    /// FORMATS §57.3: codes whose outcome is unknown (timeouts, rate limits, duplicates, generic
    /// failures) must never be on the definite-refusal list: a duplicate orderLinkId refused as
    /// "Rejected" would record a live order as not placed.
    #[test]
    fn unknown_outcome_codes_are_never_definite_refusals() {
        for c in [
            0, 10000, 10006, 10014, 10016, 10018, 110043, 110072, 110079, 170001, 170007, 170141,
            170146, 170149, 170210,
        ] {
            assert!(!DEFINITE_REFUSALS.contains(&c), "{c}");
        }
        let mut sorted = DEFINITE_REFUSALS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), DEFINITE_REFUSALS.len(), "no duplicates");
    }

    /// FORMATS §23.4, §52.6: every Bybit orderStatus maps to a state.
    #[tokio::test]
    async fn order_status_maps_every_bybit_status() {
        let table = [
            ("New", OrderState::Open),
            ("PartiallyFilled", OrderState::Open),
            ("Untriggered", OrderState::Open),
            ("Triggered", OrderState::Open),
            ("Active", OrderState::Open),
            ("Filled", OrderState::Filled),
            ("Cancelled", OrderState::Closed),
            ("PartiallyFilledCanceled", OrderState::Closed),
            ("Deactivated", OrderState::Closed),
            (
                "Rejected",
                OrderState::Rejected {
                    code: "Rejected".into(),
                },
            ),
        ];
        let kms = FakeKms::default();
        let http = Script::new(
            table
                .iter()
                .map(|(s, _)| {
                    ok(json!({"list": [{"orderId": "o-1", "orderLinkId": CID, "orderStatus": s}]}))
                })
                .collect(),
        );
        let a = adapter(&kms, &http);
        for (s, want) in table {
            assert_eq!(
                a.order_status(&kms_account(), "inverse:BTCUSD", CID, &mut vec![])
                    .await,
                Ok(OrderStatus::Found {
                    exchange_order_id: "o-1".into(),
                    state: want
                }),
                "{s}"
            );
        }
        assert!(http.sent()[0].url.ends_with(&format!(
            "?category=inverse&orderLinkId={CID}&symbol=BTCUSD"
        )));
    }

    /// Answer shapes: our order among others is found; anything unreadable is an error, never NotFound.
    #[tokio::test]
    async fn order_status_answer_shapes() {
        let kms = FakeKms::default();
        let http = Script::new(vec![
            ok(json!({"list": [
                {"orderId": "o-7", "orderLinkId": "f".repeat(32), "orderStatus": "Filled"},
                {"orderId": "o-1", "orderLinkId": CID, "orderStatus": "New"}]})),
            ok(json!({"list": [{"orderLinkId": CID, "orderStatus": "Filled"}]})),
            ok(json!({"list": [{"orderId": "", "orderLinkId": CID, "orderStatus": "Filled"}]})),
            ok(json!({"list": [{"orderId": "o-1", "orderLinkId": CID}]})),
            ok(json!({})),
            raw(200, b"<html>"),
            body(200, json!({"retMsg": "no code", "result": {"list": []}})),
            body(401, json!({})),
            body(502, json!({})),
            Err(HttpError::NotSent("dns".into())),
        ]);
        let a = adapter(&kms, &http);
        let acct = kms_account();
        let mut r = vec![];
        macro_rules! ask {
            () => {
                a.order_status(&acct, "linear:BTCUSDT", CID, &mut r)
            };
        }
        assert_eq!(
            ask!().await,
            Ok(OrderStatus::Found {
                exchange_order_id: "o-1".into(),
                state: OrderState::Open
            })
        );
        for what in [
            "no orderId",
            "empty orderId",
            "no orderStatus",
            "no list",
            "not JSON",
            "no retCode",
        ] {
            assert!(
                matches!(ask!().await, Err(AdapterError::Protocol(_))),
                "{what}"
            );
        }
        assert!(
            matches!(ask!().await, Err(AdapterError::Exchange { code, .. }) if code == "http_401")
        );
        assert!(matches!(
            ask!().await,
            Err(AdapterError::ExchangeUnavailable(_))
        ));
        assert!(matches!(
            ask!().await,
            Err(AdapterError::ExchangeUnavailable(_))
        ));
        assert_eq!(r.len(), 10, "one KMS receipt per signed query");
    }

    /// Bad client order ids and symbols are Malformed before anything is signed or sent; so is an
    /// order for another exchange.
    #[tokio::test]
    async fn bad_inputs_never_leave_the_box() {
        let kms = FakeKms::default();
        let http = Script::new(vec![]);
        let a = adapter(&kms, &http);
        let mut r = vec![];
        for cid in [
            CID.to_uppercase(),
            CID[..31].to_string(),
            format!("{CID}0"),
            REQ_ID.to_string(),
            format!("g{}", &CID[1..]),
            String::new(),
        ] {
            assert!(
                matches!(
                    a.order_status(&kms_account(), "linear:BTCUSDT", &cid, &mut r)
                        .await,
                    Err(AdapterError::Malformed(_))
                ),
                "{cid:?}"
            );
        }
        for sym in [
            "option:BTC-27DEC26-60000-C",
            "BTCUSDT",
            "linear:BTC/USDT",
            "linear:BTCUSDT&category=spot",
            "linear:",
        ] {
            assert!(
                matches!(
                    a.order_status(&kms_account(), sym, CID, &mut r).await,
                    Err(AdapterError::Malformed(_))
                ),
                "{sym}"
            );
            assert!(
                matches!(
                    a.reference_price(sym).await,
                    Err(AdapterError::Malformed(_))
                ),
                "{sym}"
            );
        }
        let mut other = order(
            "linear:BTCUSDT",
            "buy",
            "market",
            "0.001",
            None,
            Some("1"),
            false,
        );
        other.exchange = pb_formats::Exchange::Okx;
        assert!(matches!(
            a.plan(&other, D::from(64000), Some(150)).await,
            Err(AdapterError::Malformed(_))
        ));
        assert!(r.is_empty() && kms.0.lock().unwrap().is_empty());
        assert!(http.sent().is_empty());
    }

    /// FORMATS §23.4, §23.5 (restart resolution): Bybit's /v5/order/realtime holds only the latest
    /// 500 closed orders per category and, on a unified account, loses closed orders when Bybit
    /// restarts ("query them through order history", docs v5/order/open-order). An empty realtime
    /// list is therefore not Bybit's own "no such order": the Go reference (`FindOrder`) asks
    /// /v5/order/history before answering not found.
    #[tokio::test]
    async fn not_found_needs_the_order_history_too() {
        let kms = FakeKms::default();
        let http = Script::new(vec![
            ok(json!({"list": []})),
            ok(json!({"list": [{"orderId": "o-1", "orderLinkId": CID, "orderStatus": "Filled"}]})),
        ]);
        let a = adapter(&kms, &http);
        assert_eq!(
            a.order_status(&kms_account(), "linear:BTCUSDT", CID, &mut vec![])
                .await,
            Ok(OrderStatus::Found {
                exchange_order_id: "o-1".into(),
                state: OrderState::Filled
            })
        );
        let sent = http.sent();
        assert_eq!(sent.len(), 2);
        assert!(sent[1].url.contains("/v5/order/history?"), "{:?}", sent[1]);
    }

    /// FORMATS §52.7, §55.3: key-check shapes the first test leaves out.
    #[test]
    fn key_verification_shapes() {
        let kv = |v: Value| key_verification(&v, 7);
        let spot = json!({"Spot": ["SpotTrade"]});
        // Comma lists with spaces and empty pieces; items trimmed, empty items ignored.
        let v = kv(
            json!({"readOnly": 0, "permissions": {"Spot": [" SpotTrade "], "Wallet": [""]},
                          "ips": [" 10.0.0.1 , ,10.0.0.2", "", "10.0.0.3"]}),
        )
        .unwrap();
        assert!(v.trade_only && v.withdrawals_disabled && v.checked_at == 7);
        assert_eq!(
            (v.ip_restricted, v.ip_locked_to),
            (
                Some(true),
                vec!["10.0.0.1".to_string(), "10.0.0.2".into(), "10.0.0.3".into()]
            )
        );
        // No entries, or "*" anywhere (also inside a comma list): not restricted, no list.
        for ips in [json!([]), json!(["10.0.0.1,*"]), json!(["*", "10.0.0.1"])] {
            let v = kv(json!({"readOnly": 0, "permissions": spot, "ips": ips})).unwrap();
            assert_eq!(
                (v.ip_restricted, v.ip_locked_to.len()),
                (Some(false), 0),
                "{ips}"
            );
        }
        // Each trade grant alone is trade-only.
        for (g, i) in [
            ("Spot", "SpotTrade"),
            ("ContractTrade", "Order"),
            ("ContractTrade", "Position"),
            ("Options", "OptionsTrade"),
            ("Derivatives", "DerivativesTrade"),
        ] {
            let v = kv(json!({"readOnly": 0, "permissions": {g: [i]}, "ips": []})).unwrap();
            assert!(v.trade_only, "{g}:{i}");
        }
        // Any other grant next to a trade grant is not trade-only; Withdraw also turns withdrawals on.
        for (g, i) in [
            ("Wallet", "SubMemberTransfer"),
            ("Earn", "Earn"),
            ("CopyTrading", "CopyTrading"),
            ("BlockTrade", "BlockTrade"),
            ("NFT", "NFTQueryProductList"),
            ("Exchange", "ExchangeHistory"),
        ] {
            let v = kv(
                json!({"readOnly": 0, "permissions": {"Spot": ["SpotTrade"], g: [i]}, "ips": []}),
            )
            .unwrap();
            assert!(!v.trade_only && v.withdrawals_disabled, "{g}:{i}");
        }
        // Shapes the adapter cannot read are errors, never a verification.
        for bad in [
            json!({"readOnly": 0, "permissions": spot}),
            json!({"readOnly": 0, "permissions": spot, "ips": "*"}),
            json!({"readOnly": 0, "permissions": spot, "ips": [1]}),
            json!({"readOnly": 0, "permissions": {"Spot": "SpotTrade"}, "ips": []}),
            json!({"readOnly": 0, "permissions": {"Spot": [1]}, "ips": []}),
            json!({"readOnly": 0, "permissions": [], "ips": []}),
            json!({"permissions": spot, "ips": []}),
            json!({"readOnly": "0", "permissions": spot, "ips": []}),
            json!({"readOnly": true, "permissions": spot, "ips": []}),
        ] {
            assert!(
                matches!(kv(bad.clone()), Err(AdapterError::Protocol(_))),
                "{bad}"
            );
        }
    }

    /// FORMATS §57.5: instruments-info per category. Spot steps by `basePrecision` (a `qtyStep`, if
    /// any, is ignored), linear/inverse by `qtyStep`; inverse is 1 USD contracts; leverage mode per
    /// category. Rules are cached per `category:symbol`, read from the public endpoint, unsigned.
    #[tokio::test]
    async fn instrument_rules_per_category_and_the_cache() {
        let item = |sym: &str, quote: &str, tick: &str, lot: Value| {
            json!({"symbol": sym, "status": "Trading", "quoteCoin": quote,
                   "priceFilter": {"tickSize": tick}, "lotSizeFilter": lot})
        };
        let kms = FakeKms::default();
        let http = Script::new(vec![
            ok(json!({"list": [
                item("ETHUSDT", "USDT", "0.5", json!({"basePrecision": "0.1", "minOrderQty": "1"})),
                item("BTCUSDT", "USDT", "0.01", json!({"basePrecision": "0.000001", "qtyStep": "0.01", "minOrderQty": "0.000048"}))]})),
            ok(
                json!({"list": [item("BTCUSDT", "USDT", "0.10", json!({"qtyStep": "0.001", "basePrecision": "0.5", "minOrderQty": "0.001"}))]}),
            ),
            ok(
                json!({"list": [item("BTCUSD", "USD", "0.5", json!({"qtyStep": "1", "minOrderQty": "1"}))]}),
            ),
        ]);
        let a = adapter(&kms, &http);
        assert_eq!(
            a.rules(&inst("spot:BTCUSDT")).await.unwrap(),
            InstrumentRules {
                tick: dd("0.01"),
                lot_step: dd("0.000001"),
                min_qty: dd("0.000048"),
                kind: ContractKind::Linear {
                    quote: "USDT".into()
                },
                leverage: LeverageMode::Spot,
            }
        );
        assert_eq!(
            a.rules(&inst("linear:BTCUSDT")).await.unwrap(),
            InstrumentRules {
                tick: dd("0.1"),
                lot_step: dd("0.001"),
                min_qty: dd("0.001"),
                kind: ContractKind::Linear {
                    quote: "USDT".into()
                },
                leverage: LeverageMode::PerInstrument,
            }
        );
        assert_eq!(
            a.rules(&inst("inverse:BTCUSD")).await.unwrap(),
            InstrumentRules {
                tick: dd("0.5"),
                lot_step: D::ONE,
                min_qty: D::ONE,
                kind: ContractKind::Inverse {
                    contract_usd: D::ONE
                },
                leverage: LeverageMode::PerInstrument,
            }
        );
        for s in ["spot:BTCUSDT", "linear:BTCUSDT", "inverse:BTCUSD"] {
            a.rules(&inst(s)).await.unwrap();
        }
        let sent = http.sent();
        let urls: Vec<&str> = sent.iter().map(|r| r.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                "https://bybit.test/v5/market/instruments-info?category=spot&symbol=BTCUSDT",
                "https://bybit.test/v5/market/instruments-info?category=linear&symbol=BTCUSDT",
                "https://bybit.test/v5/market/instruments-info?category=inverse&symbol=BTCUSD",
            ],
            "one read per category:symbol, then cached"
        );
        assert!(sent
            .iter()
            .all(|r| r.headers.is_empty() && r.method == "GET"));
        // Spot's basePrecision decides the lot: 0.0001 is on it (and off the ignored qtyStep 0.01);
        // the same quantity is off linear's qtyStep 0.001.
        let o = |sym: &str| order(sym, "sell", "market", "0.0001", None, None, false);
        assert!(a
            .plan(&o("spot:BTCUSDT"), D::from(64000), Some(150))
            .await
            .is_ok());
        assert!(matches!(
            a.plan(&o("linear:BTCUSDT"), D::from(64000), Some(150))
                .await,
            Err(AdapterError::Malformed(_))
        ));
        assert_eq!(http.sent().len(), 3);
    }

    /// A failed or refused rules read is not cached: the next plan reads again.
    #[tokio::test]
    async fn failed_rule_reads_are_not_cached() {
        let kms = FakeKms::default();
        let http = Script::new(vec![
            Err(HttpError::NotSent("down".into())),
            code(10001),
            instrument("linear", "0", "qtyStep", "0.001", "0.001", "USDT"),
            instrument("linear", "0.1", "qtyStep", "0.001", "0.001", "BTC"),
            instrument("linear", "0.1", "qtyStep", "0.001", "0.001", "USDT"),
        ]);
        let a = adapter(&kms, &http);
        let li = inst("linear:BTCUSDT");
        assert!(matches!(
            a.rules(&li).await,
            Err(AdapterError::ExchangeUnavailable(_))
        ));
        assert!(
            matches!(a.rules(&li).await, Err(AdapterError::Exchange { code, .. }) if code == "10001")
        );
        assert!(matches!(
            a.rules(&li).await,
            Err(AdapterError::Protocol(_) | AdapterError::Malformed(_))
        ));
        assert!(matches!(
            a.rules(&li).await,
            Err(AdapterError::Malformed(_))
        ));
        assert_eq!(a.rules(&li).await.unwrap().tick, dd("0.1"));
        assert_eq!(a.rules(&li).await.unwrap().tick, dd("0.1"));
        assert_eq!(http.sent().len(), 5);
    }

    /// instruments-info shapes that must refuse rather than switch a check off.
    #[tokio::test]
    async fn more_bad_instrument_data_is_refused() {
        let full = |sym: &str, status: &str, quote: Option<&str>, tick: Value, lot: Value| {
            let mut v = json!({"symbol": sym, "status": status, "priceFilter": {"tickSize": tick}, "lotSizeFilter": lot});
            if let Some(q) = quote {
                v["quoteCoin"] = json!(q);
            }
            ok(json!({"list": [v]}))
        };
        let lin = json!({"qtyStep": "0.001", "minOrderQty": "0.001"});
        for (symbol, reply, why) in [
            (
                "spot:BTCUSDT",
                full(
                    "BTCUSDT",
                    "Trading",
                    Some("USDT"),
                    json!("0.01"),
                    lin.clone(),
                ),
                "spot without basePrecision",
            ),
            (
                "spot:ETHBTC",
                full(
                    "ETHBTC",
                    "Trading",
                    Some("BTC"),
                    json!("0.00001"),
                    json!({"basePrecision": "0.0001", "minOrderQty": "0.0001"}),
                ),
                "spot quoted in BTC",
            ),
            (
                "linear:BTCUSDT",
                full("BTCUSDT", "Trading", None, json!("0.1"), lin.clone()),
                "no quoteCoin is not USD",
            ),
            (
                "linear:BTCUSDT",
                full("BTCUSDT", "Trading", Some("USDT"), json!(0.1), lin.clone()),
                "numeric tickSize",
            ),
            (
                "linear:BTCUSDT",
                full("BTCUSDT", "Trading", Some("USDT"), Value::Null, lin.clone()),
                "no tickSize",
            ),
            (
                "linear:BTCUSDT",
                full(
                    "BTCUSDT",
                    "Trading",
                    Some("USDT"),
                    json!("0.1"),
                    json!({"qtyStep": "1e-3", "minOrderQty": "0.001"}),
                ),
                "exponent qtyStep",
            ),
            (
                "linear:BTCUSDT",
                full(
                    "BTCUSDT",
                    "Trading",
                    Some("USDT"),
                    json!("0.1"),
                    json!({"qtyStep": "0.001"}),
                ),
                "no minOrderQty",
            ),
            (
                "linear:BTCUSDT",
                full(
                    "BTCUSDT",
                    "PreLaunch",
                    Some("USDT"),
                    json!("0.1"),
                    lin.clone(),
                ),
                "pre-launch",
            ),
            ("linear:BTCUSDT", ok(json!({})), "no list"),
            (
                "linear:BTCUSDT",
                full(
                    "ETHUSDT",
                    "Trading",
                    Some("USDT"),
                    json!("0.1"),
                    lin.clone(),
                ),
                "another symbol only",
            ),
        ] {
            let (kms, http) = (FakeKms::default(), Script::new(vec![reply]));
            let r = adapter(&kms, &http).rules(&inst(symbol)).await;
            assert!(
                matches!(
                    r,
                    Err(AdapterError::Malformed(_)) | Err(AdapterError::Protocol(_))
                ),
                "{why}: {r:?}"
            );
        }
    }

    /// FORMATS §56.6: reference-price errors and the inverse mark; a long retMsg is capped.
    #[tokio::test]
    async fn reference_price_errors() {
        let t = |v: Value| ok(json!({"list": [v]}));
        let kms = FakeKms::default();
        let http = Script::new(vec![
            t(json!({"symbol": "BTCUSD", "lastPrice": "64000", "markPrice": "64005.5"})),
            ok(json!({"list": [{"symbol": "ETHUSDT", "lastPrice": "1", "markPrice": "1"}]})),
            ok(json!({})),
            t(json!({"symbol": "BTCUSDT", "lastPrice": "64000"})),
            t(json!({"symbol": "BTCUSDT", "lastPrice": "0", "markPrice": "0"})),
            t(json!({"symbol": "BTCUSDT", "lastPrice": "-1"})),
            t(json!({"symbol": "BTCUSDT", "lastPrice": "1e3"})),
            t(json!({"symbol": "BTCUSDT", "lastPrice": 64000})),
            body(200, json!({"retCode": 10001, "retMsg": "x".repeat(500)})),
            body(503, json!({})),
            raw(200, b"<html>"),
        ]);
        let a = adapter(&kms, &http);
        assert_eq!(
            a.reference_price("inverse:BTCUSD").await.unwrap(),
            dd("64005.5")
        );
        assert!(matches!(
            a.reference_price("linear:BTCUSDT").await,
            Err(AdapterError::Malformed(_))
        ));
        for (sym, what) in [
            ("linear:BTCUSDT", "no list"),
            ("linear:BTCUSDT", "linear without markPrice"),
            ("linear:BTCUSDT", "zero mark"),
            ("spot:BTCUSDT", "negative last"),
            ("spot:BTCUSDT", "exponent"),
            ("spot:BTCUSDT", "number, not string"),
        ] {
            assert!(
                matches!(a.reference_price(sym).await, Err(AdapterError::Protocol(_))),
                "{what}"
            );
        }
        match a.reference_price("spot:BTCUSDT").await {
            Err(AdapterError::Exchange { code, message }) => {
                assert_eq!(code, "10001");
                assert_eq!(message.chars().count(), 200, "retMsg capped");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            a.reference_price("spot:BTCUSDT").await,
            Err(AdapterError::ExchangeUnavailable(_))
        ));
        assert!(matches!(
            a.reference_price("spot:BTCUSDT").await,
            Err(AdapterError::Protocol(_))
        ));
        assert_eq!(
            http.sent()[0].url,
            "https://bybit.test/v5/market/tickers?category=inverse&symbol=BTCUSD"
        );
        assert_eq!(http.sent().len(), 11);
    }
}

/// Regression pins for the slice-1 review fixes (11bd2cb) that the tests above do not hold yet.
mod slice1_fixes {
    use super::*;
    use box_ex_bybit::{CATEGORIES, DEFINITE_REFUSALS};
    use box_ex_core::{Instrument, Prepared};

    fn inst(s: &str) -> Instrument {
        Instrument::parse(s, CATEGORIES).unwrap()
    }

    fn linear_info() -> Reply {
        instrument("linear", "0.1", "qtyStep", "0.001", "0.001", "USDT")
    }

    fn inverse_info(quote: Option<&str>) -> Reply {
        let mut item = json!({"symbol": "BTCUSD", "status": "Trading",
            "priceFilter": {"tickSize": "0.5"}, "lotSizeFilter": {"qtyStep": "1", "minOrderQty": "1"}});
        if let Some(q) = quote {
            item["quoteCoin"] = json!(q);
        }
        ok(json!({"category": "inverse", "list": [item]}))
    }

    /// send only sends set-leverage requests ahead of the order: any other precondition is refused and
    /// nothing leaves.
    #[tokio::test]
    async fn send_refuses_preconditions_other_than_set_leverage() {
        let (kms, http) = (FakeKms::default(), Script::new(vec![linear_info()]));
        let p = prepared(&kms, &http).await;
        let [lev, create] = &p.requests[..] else {
            panic!("set-leverage + order")
        };
        let read = HttpRequest {
            method: "GET".into(),
            url: format!("https://bybit.test/v5/order/realtime?category=linear&orderLinkId={CID}&symbol=BTCUSDT"),
            headers: vec![],
            body: vec![],
        };
        let a = adapter(&kms, &http);
        for requests in [
            vec![create.clone(), create.clone()],
            vec![lev.clone(), read.clone(), create.clone()],
            vec![read, lev.clone(), create.clone()],
        ] {
            assert_eq!(
                a.send(&Prepared {
                    client_order_id: CID.into(),
                    requests,
                })
                .await,
                Sent::Rejected {
                    code: "unexpected_precondition".into()
                }
            );
        }
        assert_eq!(http.sent().len(), 1, "only the instruments-info read left");
    }

    /// The refusal list is create-only: cancel-only codes ("order filled / cancelled / does not exist")
    /// would point at an existing order on a create, so they are Unknown, never Rejected.
    #[tokio::test]
    async fn cancel_only_codes_are_unknown_on_a_create() {
        for c in [110001, 110008, 110010, 110019, 170139, 170142, 170213] {
            assert!(!DEFINITE_REFUSALS.contains(&c), "{c}");
            let kms = FakeKms::default();
            let http = Script::new(vec![linear_info(), ok(json!({})), code(c)]);
            let p = prepared(&kms, &http).await;
            assert_eq!(adapter(&kms, &http).send(&p).await, Sent::Unknown, "{c}");
            assert_eq!(http.sent().len(), 3, "{c}");
        }
    }

    /// Bybit echoes the signed string (with the API key) in some retMsg texts: every occurrence of the
    /// API key is replaced and control characters are dropped, on signed reads and key checks alike.
    #[tokio::test]
    async fn ret_msg_is_scrubbed_of_the_api_key_and_control_characters() {
        let msg = format!(
            "error sign! origin_string[{NOW}test-api-key5000]\n\r\tkey=test-api-key\u{1b}[31m\u{0}end"
        );
        let answer = || body(200, json!({"retCode": 10004, "retMsg": msg, "result": {}}));
        let (kms, http) = (FakeKms::default(), Script::new(vec![answer(), answer()]));
        let a = adapter(&kms, &http);
        let check = a.check_key(&plain_account(), 1, &mut vec![]).await;
        let status = a
            .order_status(&kms_account(), "linear:BTCUSDT", CID, &mut vec![])
            .await;
        for r in [check.map(|_| ()), status.map(|_| ())] {
            match r {
                Err(AdapterError::Exchange { code, message }) => {
                    assert_eq!(code, "10004");
                    assert!(!message.contains("test-api-key"), "{message:?}");
                    assert_eq!(message.matches("<api-key>").count(), 2, "{message:?}");
                    assert!(!message.chars().any(char::is_control), "{message:?}");
                    assert!(message.ends_with("[31mend"), "{message:?}");
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// FORMATS §52.7: any grant naming withdrawals turns withdrawals on, however Bybit spells it.
    #[test]
    fn withdrawals_are_detected_however_spelled() {
        for (group, item) in [
            ("Wallet", "withdraw"),
            ("Wallet", "WITHDRAW"),
            ("Wallet", "WithdrawAll"),
            ("Wallet", "FiatWithdrawal"),
            ("Withdrawal", "Any"),
        ] {
            let v = key_verification(
                &json!({"readOnly": 0, "permissions": {"Spot": ["SpotTrade"], group: [item]}, "ips": []}),
                1,
            )
            .unwrap();
            assert!(
                !v.withdrawals_disabled && !v.trade_only,
                "{group}:{item}: {v:?}"
            );
        }
    }

    /// FORMATS §52.8, §57.5: inverse instruments must be USD contracts; any other or missing quoteCoin
    /// is refused (and not cached), never counted as 1 USD contracts.
    #[tokio::test]
    async fn inverse_instruments_must_be_usd_contracts() {
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![
                inverse_info(Some("USDT")),
                inverse_info(Some("BTC")),
                inverse_info(Some("")),
                inverse_info(None),
                inverse_info(Some("USD")),
            ]),
        );
        let a = adapter(&kms, &http);
        let i = inst("inverse:BTCUSD");
        for q in ["USDT", "BTC", "empty", "missing"] {
            assert!(
                matches!(a.rules(&i).await, Err(AdapterError::Protocol(_))),
                "{q}"
            );
        }
        let r = a.rules(&i).await.unwrap();
        assert_eq!(
            r.kind,
            box_ex_core::ContractKind::Inverse {
                contract_usd: D::ONE
            }
        );
        assert_eq!(http.sent().len(), 5, "refused reads are not cached");
    }

    /// FORMATS §61.2: an inverse plan without set-leverage is refused unless it is reduce-only (which
    /// sends the order alone, with the native flag); a spot plan carrying set-leverage is refused. No
    /// KMS call for a refused plan.
    #[tokio::test]
    async fn set_leverage_guard_for_inverse_and_spot() {
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![
                inverse_info(Some("USD")),
                instrument(
                    "spot",
                    "0.01",
                    "basePrecision",
                    "0.000001",
                    "0.000001",
                    "USDT",
                ),
            ]),
        );
        let a = adapter(&kms, &http);
        let o =
            |ro: bool, side: &str| order("inverse:BTCUSD", side, "market", "10", None, None, ro);
        // FORMATS §71.152: an inverse order with no leverage plans no set-leverage and goes out as the order alone.
        let no_lev = a
            .plan(&o(false, "buy"), D::from(64000), Some(150))
            .await
            .unwrap();
        assert_eq!(no_lev.set_leverage, None, "inverse without leverage");
        let spot = order("spot:BTCUSDT", "buy", "market", "0.001", None, None, false);
        let mut spot_lev = a.plan(&spot, D::from(64000), Some(150)).await.unwrap();
        assert_eq!(spot_lev.set_leverage, None);
        spot_lev.set_leverage = Some(D::ONE);
        let mut receipts = vec![];
        for (p, why) in [(&spot_lev, "spot with set-leverage")] {
            assert!(
                matches!(
                    a.prepare(&kms_account(), p, &mut receipts).await,
                    Err(AdapterError::Malformed(_))
                ),
                "{why}"
            );
        }
        assert!(receipts.is_empty() && kms.0.lock().unwrap().is_empty());
        let ro = a
            .plan(&o(true, "sell"), D::from(64000), Some(150))
            .await
            .unwrap();
        assert_eq!(ro.set_leverage, None);
        let p = a.prepare(&kms_account(), &ro, &mut receipts).await.unwrap();
        let [create] = &p.requests[..] else {
            panic!("reduce-only: the order alone")
        };
        assert!(create.url.ends_with("/v5/order/create"));
        let b: Value = serde_json::from_slice(&create.body).unwrap();
        assert_eq!(
            (b["category"].clone(), b["reduceOnly"].clone()),
            (json!("inverse"), json!(true))
        );
        assert_eq!(receipts.len(), 1);
    }

    /// The order-history fallback (FORMATS §23.4): only realtime AND history both answering an empty
    /// list is NotFound. A history read that fails is an error (never NotFound); a realtime read that
    /// fails is an error without asking history; a realtime hit never asks history.
    #[tokio::test]
    async fn history_fallback_never_turns_an_error_into_not_found() {
        let empty = || ok(json!({"list": []}));
        let hit = || {
            ok(json!({"list": [{"orderId": "o-1", "orderLinkId": CID, "orderStatus": "Filled"}]}))
        };
        let cases: Vec<(
            &str,
            Vec<Reply>,
            fn(&Result<OrderStatus, AdapterError>) -> bool,
            usize,
        )> = vec![
            (
                "history 503",
                vec![empty(), body(503, json!({}))],
                |r| matches!(r, Err(AdapterError::ExchangeUnavailable(_))),
                2,
            ),
            (
                "history not sent",
                vec![empty(), Err(HttpError::NotSent("dns".into()))],
                |r| matches!(r, Err(AdapterError::ExchangeUnavailable(_))),
                2,
            ),
            (
                "history retCode",
                vec![empty(), code(10002)],
                |r| matches!(r, Err(AdapterError::Exchange { code, .. }) if code == "10002"),
                2,
            ),
            (
                "history without list",
                vec![empty(), ok(json!({}))],
                |r| matches!(r, Err(AdapterError::Protocol(_))),
                2,
            ),
            (
                "history lists another order",
                vec![
                    empty(),
                    ok(
                        json!({"list": [{"orderId": "o-2", "orderLinkId": "other", "orderStatus": "Filled"}]}),
                    ),
                ],
                |r| matches!(r, Err(AdapterError::Protocol(_))),
                2,
            ),
            (
                "realtime 503",
                vec![body(503, json!({})), empty()],
                |r| matches!(r, Err(AdapterError::ExchangeUnavailable(_))),
                1,
            ),
            (
                "realtime hit",
                vec![hit(), empty()],
                |r| {
                    matches!(
                        r,
                        Ok(OrderStatus::Found {
                            state: OrderState::Filled,
                            ..
                        })
                    )
                },
                1,
            ),
            (
                "both empty",
                vec![empty(), empty()],
                |r| *r == Ok(OrderStatus::NotFound),
                2,
            ),
        ];
        for (why, replies, check, n) in cases {
            let (kms, http) = (FakeKms::default(), Script::new(replies));
            let mut receipts = vec![];
            let r = adapter(&kms, &http)
                .order_status(&kms_account(), "linear:BTCUSDT", CID, &mut receipts)
                .await;
            assert!(check(&r), "{why}: {r:?}");
            let sent = http.sent();
            assert_eq!((sent.len(), receipts.len()), (n, n), "{why}");
            let q = format!("?category=linear&orderLinkId={CID}&symbol=BTCUSDT");
            assert!(
                sent[0].url.ends_with(&format!("/v5/order/realtime{q}")),
                "{why}"
            );
            if n == 2 {
                assert!(
                    sent[1].url.ends_with(&format!("/v5/order/history{q}")),
                    "{why}"
                );
                assert_eq!(header(&sent[1], "X-BAPI-API-KEY"), "test-api-key");
            }
        }
    }
}

/// FORMATS 71.138: retCode 10010 (the call came from an IP not in the key's list), with HTTP 200 or 401, is a
/// verification flagged `source_ip_refused` with worst-case placeholders, never an error; a 401 without a retCode
/// stays an error, and a later good answer is an ordinary verification.
#[tokio::test]
async fn check_key_source_ip_refused_is_a_verification() {
    let kms = FakeKms::default();
    let good = body(
        200,
        json!({"retCode": 0, "retMsg": "OK", "result": {
            "readOnly": 0, "permissions": {"ContractTrade": ["Order", "Position"]}, "ips": ["203.0.113.184"]
        }}),
    );
    let http = Script::new(vec![
        code(10010),
        body(
            401,
            json!({"retCode": 10010, "retMsg": "Unmatched IP, please check your API key's bound IP addresses."}),
        ),
        body(401, json!({})),
        good,
    ]);
    let a = adapter(&kms, &http);
    let mut r = vec![];
    for at in [5, 6] {
        let v = a.check_key(&plain_account(), at, &mut r).await.unwrap();
        assert_eq!(v, pb_formats::keys::KeyVerification::source_ip_refused(at));
        assert!(v.source_ip_refused && !v.trade_only && !v.withdrawals_disabled);
    }
    assert!(matches!(
        a.check_key(&plain_account(), 7, &mut r).await,
        Err(AdapterError::Exchange { code, .. }) if code == "http_401"
    ));
    let v = a.check_key(&plain_account(), 8, &mut r).await.unwrap();
    assert!(
        !v.source_ip_refused && v.ip_locked_to == ["203.0.113.184"],
        "{v:?}"
    );
}
