//! box-ex-bybit against scripted HTTP answers: exact request bytes and signatures, the send mapping
//! of orders, order status, key checks and instrument rules.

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

/// A linear limit buy with leverage is set-leverage then Bybit's plain limit at its own
/// price, signed over exactly the bytes sent; one KMS receipt each. A market order goes out with no price.
#[tokio::test]
async fn linear_orders_are_set_leverage_then_the_order() {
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
        "limit",
        "0.002",
        Some("64960"),
        Some("1"),
        false,
    );
    let plan = a.plan(&o, D::new(6400037, 2), Some(150)).await.unwrap();
    // Counted at its own price: 0.002 × 64960 = 129.92.
    assert_eq!(
        (
            plan.limit_price.unwrap(),
            plan.notional_usd,
            plan.set_leverage
        ),
        (D::from(64960), D::new(12992, 2), Some(D::ONE))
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
        "qty": "0.002", "price": "64960", "orderLinkId": CID})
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
    // A reduce-only close sets no leverage and carries the native flag.
    let ro = order(
        "linear:BTCUSDT",
        "sell",
        "market",
        "0.002",
        None,
        None,
        true,
    );
    let plan = a.plan(&ro, D::new(6400037, 2), None).await.unwrap();
    assert_eq!((plan.limit_price, plan.set_leverage), (None, None));
    let p = a.prepare(&kms_account(), &plan, &mut vec![]).await.unwrap();
    let [create] = &p.requests[..] else {
        panic!("reduce-only: the order alone")
    };
    // No band → Bybit's own market order (no price, no timeInForce); on spot `marketUnit:
    // baseCoin` keeps qty in the base coin.
    let b: Value = serde_json::from_slice(&create.body).unwrap();
    assert_eq!(
        b,
        json!({"category": "linear", "symbol": "BTCUSDT", "side": "Sell", "orderType": "Market",
        "qty": "0.002", "orderLinkId": CID, "reduceOnly": true})
    );
    let mut spot = plan.clone();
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
    // An order with no leverage sends no set-leverage, only the order (the exchange's setting stands).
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

/// Spot: no set-leverage, a limit at its own price, no reduceOnly field; spot reduce-only and
/// leverage > 1 are Malformed; `future` is not a Bybit category.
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
        (None, D::new(6450001, 6)) // 0.0001 × 64500.01
    );
    let mut receipts = vec![];
    let p = a
        .prepare(&plain_account(), &plan, &mut receipts)
        .await
        .unwrap();
    assert!(receipts.is_empty(), "a pasted secret signs without KMS");
    let [create] = &p.requests[..] else {
        panic!("one request")
    };
    let b: Value = serde_json::from_slice(&create.body).unwrap();
    assert!(
        b.get("timeInForce").is_none(),
        "only when the order names one"
    );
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
            "future:BTC-27DEC26-60000-C",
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
                a.plan(&o, D::from(64000), None).await,
                Err(AdapterError::Malformed(_))
            ),
            "{}",
            o.symbol
        );
    }
    assert_eq!(
        http.sent().len(),
        2,
        "rules are cached; only the order off the step reads them again"
    );
}

/// Inverse contracts count 1 USD each, whatever the price.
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
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        (plan.notional_usd, plan.limit_price, plan.set_leverage),
        (D::from(250), None, Some(D::from(2)))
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
            None,
        )
        .await
        .unwrap();
    a.prepare(&kms_account(), &plan, &mut vec![]).await.unwrap()
}

/// How answers map. Only listed codes are Rejected; anything after the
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

/// Status by category + orderLinkId + symbol, signed over the query string;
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
        ok(json!({"list": []})),
        ok(json!({"list": []})), // both histories too: only then NotFound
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
        10,
        "one KMS receipt per signed query (realtime + both histories for NotFound)"
    );
}

/// Mark price for derivatives, last trade for spot.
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

/// One wrong right at a time, everything else as a good key (trade grants, read-write, locked to the door IP): the
/// withdrawal right alone (Bybit: master accounts only), and a sub-account's AccountTransfer alone. Each makes the key
/// not trade-only, so it is refused; only Withdraw also turns withdrawals on. The IP lock stays as reported.
#[test]
fn one_wallet_right_alone_makes_a_locked_trade_key_refusable() {
    let v = |wallet: Value| {
        key_verification(
            &json!({
                "readOnly": 0,
                "permissions": {"Spot": ["SpotTrade"], "ContractTrade": ["Order", "Position"], "Wallet": wallet},
                "ips": ["203.0.113.84"],
            }),
            7,
        )
        .unwrap()
    };
    let good = v(json!([]));
    assert!(good.trade_only && good.withdrawals_disabled);
    let locked = |k: &pb_formats::keys::KeyVerification| {
        (k.ip_restricted, k.ip_locked_to.clone()) == (Some(true), vec!["203.0.113.84".to_string()])
    };
    assert!(locked(&good));
    let withdraw = v(json!(["Withdraw"]));
    assert!(!withdraw.trade_only, "Withdraw is not a trade grant");
    assert!(
        !withdraw.withdrawals_disabled,
        "Withdraw turns withdrawals on"
    );
    assert!(
        locked(&withdraw),
        "the IP is right: Withdraw is the only reason"
    );
    let transfer = v(json!(["AccountTransfer"]));
    assert!(!transfer.trade_only, "AccountTransfer is not a trade grant");
    assert!(
        transfer.withdrawals_disabled,
        "AccountTransfer is no withdrawal right"
    );
    assert!(
        locked(&transfer),
        "the IP is right: AccountTransfer is the only reason"
    );
}

/// Trade-only means trade grants and nothing else; withdrawals off; the IP list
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

/// A non-zero answer from query-api is an exchange error, unreachable is ExchangeUnavailable.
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
    assert!(r.is_empty(), "pasted-secret checks make no KMS call");
    assert_eq!(http.sent()[0].url, "https://bybit.test/v5/user/query-api");
}

/// Instrument data that would switch a check off is refused, not used.
#[tokio::test]
async fn bad_instrument_data_is_refused() {
    for (reply, why) in [
        (
            instrument("linear", "0", "qtyStep", "0.001", "0.001", "USDT"),
            "zero tick",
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
                None,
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
                None,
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

    /// A pasted RSA key signs the key check locally (no KMS call, no receipt); the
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

    /// A KMS failure inside `prepare` stops it at that request, and every call that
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

    /// Codes whose outcome is unknown (timeouts, rate limits, duplicates, generic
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

    /// Every Bybit orderStatus maps to a state.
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
            "future:BTC-27DEC26-60000-C",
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
            a.plan(&other, D::from(64000), None).await,
            Err(AdapterError::Malformed(_))
        ));
        assert!(r.is_empty() && kms.0.lock().unwrap().is_empty());
        assert!(http.sent().is_empty());
    }

    /// Restart resolution: Bybit's /v5/order/realtime holds only the latest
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

    /// Key-check shapes the first test leaves out.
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

    /// The instruments-info reply per category. Spot steps by `basePrecision` (a `qtyStep`, if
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
            .plan(&o("spot:BTCUSDT"), D::from(64000), None)
            .await
            .is_ok());
        assert!(matches!(
            a.plan(&o("linear:BTCUSDT"), D::from(64000), None).await,
            Err(AdapterError::Malformed(_))
        ));
        assert_eq!(http.sent().len(), 4, "the off-step order reads once more");
    }

    /// A failed or refused rules read is not cached: the next plan reads again.
    #[tokio::test]
    async fn failed_rule_reads_are_not_cached() {
        let kms = FakeKms::default();
        let http = Script::new(vec![
            Err(HttpError::NotSent("down".into())),
            code(10001),
            instrument("linear", "0", "qtyStep", "0.001", "0.001", "USDT"),
            instrument("linear", "0.1", "qtyStep", "0.001", "-0.001", "USDT"),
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
            Err(AdapterError::Protocol(_) | AdapterError::Malformed(_))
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

    /// Reference-price errors and the inverse mark; a long retMsg is capped.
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

    /// Any grant naming withdrawals turns withdrawals on, however Bybit spells it.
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

    /// Inverse instruments must be USD contracts; any other or missing quoteCoin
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

    /// An inverse plan without set-leverage is refused unless it is reduce-only (which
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
        // An inverse order with no leverage plans no set-leverage and goes out as the order alone.
        let no_lev = a
            .plan(&o(false, "buy"), D::from(64000), None)
            .await
            .unwrap();
        assert_eq!(no_lev.set_leverage, None, "inverse without leverage");
        let spot = order("spot:BTCUSDT", "buy", "market", "0.001", None, None, false);
        let mut spot_lev = a.plan(&spot, D::from(64000), None).await.unwrap();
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
            .plan(&o(true, "sell"), D::from(64000), None)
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

    /// The order-history fallback: only realtime AND both history reads (the second for orders that
    /// ended unfilled) answering an empty list is NotFound. A history read that fails is an error (never NotFound); a realtime read that
    /// fails is an error without asking history; a realtime hit never asks history.
    #[tokio::test]
    async fn history_fallback_never_turns_an_error_into_not_found() {
        let empty = || ok(json!({"list": []}));
        let hit = || {
            ok(json!({"list": [{"orderId": "o-1", "orderLinkId": CID, "orderStatus": "Filled"}]}))
        };
        let ended = || {
            ok(
                json!({"list": [{"orderId": "o-1", "orderLinkId": CID, "orderStatus": "Cancelled"}]}),
            )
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
                "cancelled without a fill",
                vec![empty(), empty(), ended()],
                |r| {
                    matches!(
                        r,
                        Ok(OrderStatus::Found {
                            state: OrderState::Closed,
                            ..
                        })
                    )
                },
                3,
            ),
            (
                "ended orders 503",
                vec![empty(), empty(), body(503, json!({}))],
                |r| matches!(r, Err(AdapterError::ExchangeUnavailable(_))),
                3,
            ),
            (
                "all empty",
                vec![empty(), empty(), empty()],
                |r| *r == Ok(OrderStatus::NotFound),
                3,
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
            if n == 3 {
                assert!(
                    sent[2].url.ends_with(&format!(
                        "/v5/order/history{q}&orderStatus=Cancelled,Rejected,Deactivated"
                    )),
                    "{why}"
                );
            }
            if n >= 2 {
                assert!(
                    sent[1].url.ends_with(&format!("/v5/order/history{q}")),
                    "{why}"
                );
                assert_eq!(header(&sent[1], "X-BAPI-API-KEY"), "test-api-key");
            }
        }
    }
}

/// A retCode 10010 (the call came from an IP not in the key's list), with HTTP 200 or 401, is a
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

/// Rules are read again, once, when an order does not fit the kept tick, lot step or minimum.
mod rules_reread {
    use super::*;
    use pb_formats::order::OrderRequest;

    const SYMBOL: &str = "linear:BTCUSDT";

    fn rules(tick: &str, step: &str, min: &str) -> Reply {
        instrument("linear", tick, "qtyStep", step, min, "USDT")
    }

    fn make(kind: &str, qty: &str, price: Option<&str>) -> OrderRequest {
        order(SYMBOL, "buy", kind, qty, price, None, false)
    }

    fn limit(qty: &str, price: &str) -> OrderRequest {
        make("limit", qty, Some(price))
    }

    fn refused(text: &str) -> AdapterError {
        AdapterError::Malformed(text.into())
    }

    /// The exchange made its steps finer: one more read, and the order is planned exactly as asked. The new rules
    /// are kept.
    #[tokio::test]
    async fn finer_steps_are_read_once_and_the_order_is_unchanged() {
        for (qty, price) in [
            ("0.01", "64000.1"),   // off the kept tick
            ("0.0105", "64000"),   // off the kept lot step
            ("0.002", "64000"),    // below the kept minimum
            ("0.0025", "64000.1"), // all of them
        ] {
            let kms = FakeKms::default();
            let http = Script::new(vec![
                rules("0.5", "0.001", "0.01"),
                rules("0.1", "0.0001", "0.0001"),
            ]);
            let a = adapter(&kms, &http);
            let r = D::from(64000);
            a.plan(&limit("0.01", "64000.5"), r, None).await.unwrap();
            assert_eq!(http.sent().len(), 1);
            let p = a.plan(&limit(qty, price), r, None).await.unwrap();
            assert_eq!(
                (p.qty, p.limit_price),
                (qty.parse::<D>().unwrap(), Some(price.parse::<D>().unwrap()))
            );
            a.plan(&limit(qty, price), r, None).await.unwrap();
            let sent = http.sent();
            assert_eq!(sent.len(), 2, "{qty} at {price}");
            assert_eq!(sent[0].url, sent[1].url);
        }
    }

    /// Still off with the new rules: refused after one more read, and further bad orders read nothing.
    #[tokio::test]
    async fn an_order_that_still_does_not_fit_is_refused_after_one_reread() {
        let kms = FakeKms::default();
        let http = Script::new(vec![
            rules("0.5", "0.001", "0.001"),
            rules("0.1", "0.001", "0.001"),
            rules("0.01", "0.001", "0.001"),
        ]);
        let a = adapter(&kms, &http);
        let r = D::from(64000);
        a.plan(&limit("0.01", "64000"), r, None).await.unwrap();
        for _ in 0..3 {
            assert_eq!(
                a.plan(&limit("0.01", "64000.05"), r, None).await,
                Err(refused("price 64000.05 is not on the tick 0.1"))
            );
            assert_eq!(http.sent().len(), 2);
        }
        assert_eq!(
            a.plan(&limit("0.0105", "64000"), r, None).await,
            Err(refused(
                "quantity 0.0105 is not a multiple of the lot step 0.001"
            ))
        );
        assert_eq!(http.sent().len(), 2, "one re-read per instrument");
    }

    /// A failed re-read: the first refusal stands, the kept rules stay, and the next bad order does not try again.
    #[tokio::test]
    async fn a_failed_reread_keeps_the_refusal_and_the_rules() {
        for failed in [
            Err(HttpError::NotSent("down".into())),
            rules("0", "0.001", "0.001"),
        ] {
            let kms = FakeKms::default();
            let http = Script::new(vec![rules("0.5", "0.001", "0.001"), failed]);
            let a = adapter(&kms, &http);
            let r = D::from(64000);
            a.plan(&limit("0.01", "64000"), r, None).await.unwrap();
            for _ in 0..2 {
                assert_eq!(
                    a.plan(&limit("0.01", "64000.1"), r, None).await,
                    Err(refused("price 64000.1 is not on the tick 0.5"))
                );
                assert_eq!(http.sent().len(), 2);
            }
            a.plan(&limit("0.01", "64000.5"), r, None).await.unwrap();
            assert_eq!(http.sent().len(), 2);
        }
    }

    /// Refusals that newer steps cannot change read nothing.
    #[tokio::test]
    async fn other_refusals_do_not_reread() {
        let kms = FakeKms::default();
        let http = Script::new(vec![
            rules("0.5", "0.001", "0.001"),
            rules("0.1", "0.0001", "0.0001"),
        ]);
        let a = adapter(&kms, &http);
        let r = D::from(64000);
        a.plan(&limit("0.01", "64000"), r, None).await.unwrap();
        for (o, band) in [
            (make("market", "0.01", Some("64000.1")), None), // a market order with a price
            (make("limit", "0.01", None), None),             // a limit order without one
            (limit("0", "64000"), None),
        ] {
            assert!(matches!(
                a.plan(&o, r, band).await,
                Err(AdapterError::Malformed(_))
            ));
        }
        assert_eq!(http.sent().len(), 1);
    }

    /// Rules just read for this order are not read again for it; the next order may.
    #[tokio::test]
    async fn the_first_read_is_not_repeated() {
        let kms = FakeKms::default();
        let http = Script::new(vec![
            rules("0.5", "0.001", "0.001"),
            rules("0.1", "0.001", "0.001"),
        ]);
        let a = adapter(&kms, &http);
        let (o, r) = (limit("0.01", "64000.1"), D::from(64000));
        assert_eq!(
            a.plan(&o, r, None).await,
            Err(refused("price 64000.1 is not on the tick 0.5"))
        );
        assert_eq!(http.sent().len(), 1);
        a.plan(&o, r, None).await.unwrap();
        assert_eq!(http.sent().len(), 2);
    }
}

/// Everything an order can say beyond size and price: sent on exactly, or refused before anything is signed.
mod order_terms {
    use super::*;
    use box_ex_core::OrderPlan;

    /// An order for 0.002 (10 contracts on inverse) BTCUSDT; a price makes it a limit order.
    fn make(category: &str, price: Option<&str>, extra: Value) -> pb_formats::order::OrderRequest {
        let qty = if category == "inverse" { "10" } else { "0.002" };
        let mut o = json!({
            "v": 1, "request_id": REQ_ID, "tenant": "a".repeat(64), "key_ref": "b".repeat(64),
            "rulebook_version_seen": 1, "exchange": "bybit", "symbol": format!("{category}:BTCUSDT"),
            "side": "buy", "order_type": if price.is_some() { "limit" } else { "market" },
            "qty": qty, "price": price, "leverage": null, "reduce_only": false
        });
        for (k, v) in extra.as_object().unwrap() {
            o[k] = v.clone();
        }
        serde_json::from_value(o).unwrap()
    }

    fn rules(category: &str) -> Reply {
        match category {
            "spot" => instrument("spot", "0.5", "basePrecision", "0.001", "0.001", "USDT"),
            "linear" => instrument("linear", "0.5", "qtyStep", "0.001", "0.001", "USDT"),
            _ => instrument("inverse", "0.5", "qtyStep", "1", "1", "USD"),
        }
    }

    async fn plan(
        category: &str,
        price: Option<&str>,
        extra: Value,
    ) -> Result<OrderPlan, AdapterError> {
        let (kms, http) = (FakeKms::default(), Script::new(vec![rules(category)]));
        adapter(&kms, &http)
            .plan(&make(category, price, extra), D::from(64000), None)
            .await
    }

    /// The requests of an order as (path, body), in order.
    async fn requests(plan: &OrderPlan) -> Vec<(String, Value)> {
        let (kms, http) = (FakeKms::default(), Script::new(vec![]));
        let p = adapter(&kms, &http)
            .prepare(&kms_account(), plan, &mut vec![])
            .await
            .unwrap();
        p.requests
            .iter()
            .map(|r| {
                assert_eq!(r.method, "POST");
                (
                    r.url.replace("https://bybit.test", ""),
                    serde_json::from_slice(&r.body).unwrap(),
                )
            })
            .collect()
    }

    /// The whole body: the order's fixed part with `more` added.
    fn body_of(category: &str, price: Option<&str>, more: &Value) -> Value {
        let mut b = json!({
            "category": category, "symbol": "BTCUSDT", "side": "Buy", "orderLinkId": CID,
            "qty": if category == "inverse" { "10" } else { "0.002" },
        });
        match price {
            Some(p) => {
                b["orderType"] = json!("Limit");
                b["price"] = json!(p);
            }
            None => {
                b["orderType"] = json!("Market");
                if category == "spot" {
                    b["marketUnit"] = json!("baseCoin");
                }
            }
        }
        for (k, v) in more.as_object().unwrap() {
            b[k] = v.clone();
        }
        b
    }

    fn merged(a: &Value, b: &Value) -> Value {
        let mut a = a.clone();
        for (k, v) in b.as_object().unwrap() {
            a[k] = v.clone();
        }
        a
    }

    /// Every time in force with every trigger, take-profit, stop-loss and reduce-only setting a category takes.
    #[tokio::test]
    async fn every_supported_combination_has_its_exact_body() {
        let limit_tifs = [
            (json!({}), json!({})),
            (
                json!({"time_in_force": "gtc"}),
                json!({"timeInForce": "GTC"}),
            ),
            (
                json!({"time_in_force": "ioc"}),
                json!({"timeInForce": "IOC"}),
            ),
            (
                json!({"time_in_force": "fok"}),
                json!({"timeInForce": "FOK"}),
            ),
            (
                json!({"time_in_force": "post_only"}),
                json!({"timeInForce": "PostOnly"}),
            ),
        ];
        let spot = [
            (json!({}), json!({})),
            (json!({"margin_mode": "cash"}), json!({"isLeverage": 0})),
            (json!({"margin_mode": "cross"}), json!({"isLeverage": 1})),
            (
                json!({"trigger": {"price": "65000.5", "direction": null}}),
                json!({"triggerPrice": "65000.5", "orderFilter": "StopOrder"}),
            ),
        ];
        // On top of those, with a limit price only.
        let spot_limit = [
            (
                json!({"take_profit": "70000"}),
                json!({"takeProfit": "70000", "tpOrderType": "Market"}),
            ),
            (
                json!({"stop_loss": "60000.5"}),
                json!({"stopLoss": "60000.5", "slOrderType": "Market"}),
            ),
            (
                json!({"take_profit": "70000", "stop_loss": "60000.5", "margin_mode": "cross",
                    "trigger": {"price": "65000.5", "direction": null}}),
                json!({"takeProfit": "70000", "tpOrderType": "Market",
                    "stopLoss": "60000.5", "slOrderType": "Market", "isLeverage": 1,
                    "triggerPrice": "65000.5", "orderFilter": "StopOrder"}),
            ),
        ];
        let futures = [
            (json!({}), json!({})),
            (json!({"reduce_only": true}), json!({"reduceOnly": true})),
            (
                json!({"trigger": {"price": "65000.5", "direction": "up"}}),
                json!({"triggerPrice": "65000.5", "triggerDirection": 1}),
            ),
            (
                json!({"trigger": {"price": "63000", "direction": "down"}}),
                json!({"triggerPrice": "63000", "triggerDirection": 2}),
            ),
            (
                json!({"trigger": {"price": "63000", "direction": "down"}, "reduce_only": true}),
                json!({"triggerPrice": "63000", "triggerDirection": 2, "reduceOnly": true}),
            ),
            (
                json!({"take_profit": "70000"}),
                json!({"tpslMode": "Partial", "takeProfit": "70000"}),
            ),
            (
                json!({"stop_loss": "60000.5"}),
                json!({"tpslMode": "Partial", "stopLoss": "60000.5"}),
            ),
            (
                json!({"take_profit": "70000", "stop_loss": "60000.5"}),
                json!({"tpslMode": "Partial", "takeProfit": "70000", "stopLoss": "60000.5"}),
            ),
            (
                json!({"take_profit": "70000", "stop_loss": "60000.5",
                    "trigger": {"price": "65000.5", "direction": "up"}}),
                json!({"tpslMode": "Partial", "takeProfit": "70000", "stopLoss": "60000.5",
                    "triggerPrice": "65000.5", "triggerDirection": 1}),
            ),
        ];
        for category in ["spot", "linear", "inverse"] {
            for price in [None, Some("64000.5")] {
                let mut shapes = match category {
                    "spot" => spot.to_vec(),
                    _ => futures.to_vec(),
                };
                if category == "spot" && price.is_some() {
                    shapes.extend(spot_limit.clone());
                }
                for (tif_in, tif_out) in &limit_tifs {
                    let tif = tif_in["time_in_force"].as_str();
                    if price.is_none() && !matches!(tif, None | Some("ioc")) {
                        continue; // refused, see `unsupported_terms_are_refused`
                    }
                    for (extra, more) in &shapes {
                        let p = plan(category, price, merged(tif_in, extra)).await.unwrap();
                        assert_eq!(
                            requests(&p).await,
                            [(
                                "/v5/order/create".to_string(),
                                body_of(category, price, &merged(tif_out, more))
                            )],
                            "{category} {price:?} {tif_in} {extra}"
                        );
                    }
                }
            }
        }
    }

    /// Each refusal comes from `plan`, so before any approval, and from `prepare` for a plan made otherwise, with
    /// nothing signed.
    #[tokio::test]
    async fn unsupported_terms_are_refused() {
        let limit = Some("64000.5");
        let up = json!({"price": "65000.5", "direction": "up"});
        let bare = json!({"price": "65000.5", "direction": null});
        let mut cases = vec![
            ("spot", limit, json!({"margin_mode": "isolated"})),
            ("spot", limit, json!({"trigger": up})),
            ("spot", None, json!({"trigger": up})),
            ("spot", None, json!({"take_profit": "70000"})),
            ("spot", None, json!({"stop_loss": "60000"})),
        ];
        for c in ["spot", "linear", "inverse"] {
            for tif in ["gtc", "fok", "post_only"] {
                cases.push((c, None, json!({"time_in_force": tif})));
            }
        }
        for c in ["linear", "inverse"] {
            for m in ["cash", "cross", "isolated"] {
                cases.push((c, limit, json!({"margin_mode": m})));
            }
            for price in [None, limit] {
                cases.push((c, price, json!({"trigger": bare})));
                for exit in ["take_profit", "stop_loss"] {
                    cases.push((c, price, json!({exit: "70000", "reduce_only": true})));
                }
            }
        }
        for (category, price, extra) in cases {
            let why = format!("{category} {price:?} {extra}");
            let o = make(category, price, extra.clone());
            let field = extra.as_object().unwrap().keys().next().unwrap().clone();
            let field = if field == "reduce_only" {
                "take_profit or stop_loss".to_string()
            } else {
                field
            };
            match plan(category, price, extra).await {
                Err(AdapterError::Malformed(m)) => assert!(
                    field
                        .split(" or ")
                        .any(|f| m.starts_with(&format!("{f}: "))),
                    "{why}: {m}"
                ),
                r => panic!("{why}: {r:?}"),
            }
            let mut p = plan(category, price, json!({})).await.unwrap();
            p.reduce_only = o.reduce_only;
            p.terms.time_in_force = o.time_in_force;
            p.terms.margin_mode = o.margin_mode;
            p.terms.trigger = o
                .trigger
                .as_ref()
                .map(|t| (t.price.0.parse().unwrap(), t.direction));
            p.terms.take_profit = o.take_profit.as_ref().map(|d| d.0.parse().unwrap());
            p.terms.stop_loss = o.stop_loss.as_ref().map(|d| d.0.parse().unwrap());
            let (kms, http) = (FakeKms::default(), Script::new(vec![]));
            assert!(
                matches!(
                    adapter(&kms, &http)
                        .prepare(&kms_account(), &p, &mut vec![])
                        .await,
                    Err(AdapterError::Malformed(_))
                ),
                "{why}"
            );
            assert!(kms.0.lock().unwrap().is_empty() && http.sent().is_empty());
        }
    }

    /// Only the order's own leverage is set, ahead of the order; spot has none.
    #[tokio::test]
    async fn leverage_is_set_before_the_order_with_its_own_value() {
        for category in ["linear", "inverse"] {
            let extra =
                json!({"leverage": "2.5", "trigger": {"price": "65000", "direction": "up"}});
            let p = plan(category, Some("64000"), extra).await.unwrap();
            assert_eq!(
                requests(&p).await,
                [
                    (
                        "/v5/position/set-leverage".to_string(),
                        json!({"category": category, "symbol": "BTCUSDT",
                            "buyLeverage": "2.5", "sellLeverage": "2.5"})
                    ),
                    (
                        "/v5/order/create".to_string(),
                        body_of(
                            category,
                            Some("64000"),
                            &json!({"triggerPrice": "65000", "triggerDirection": 1})
                        )
                    ),
                ]
            );
        }
        assert!(plan("spot", Some("64000"), json!({"leverage": "2"}))
            .await
            .is_err());
    }

    /// Perpetuals and dated futures, settled in USDT or USDC or in the coin.
    #[tokio::test]
    async fn perpetuals_and_dated_futures() {
        for (symbol, quote) in [
            ("linear:BTCUSDT", "USDT"),
            ("linear:BTCUSDT-25DEC26", "USDT"),
            ("linear:BTCPERP", "USDC"),
            ("linear:BTC-25DEC26", "USDC"),
            ("inverse:BTCUSD", "USD"),
            ("inverse:BTCUSDZ26", "USD"),
        ] {
            let (category, native) = symbol.split_once(':').unwrap();
            let (kms, http) = (
                FakeKms::default(),
                Script::new(vec![ok(json!({"list": [{
                    "symbol": native, "status": "Trading", "quoteCoin": quote,
                    "priceFilter": {"tickSize": "0.5"},
                    "lotSizeFilter": {"qtyStep": "1", "minOrderQty": "1"},
                }]}))]),
            );
            let o = order(symbol, "buy", "limit", "3", Some("64000"), None, false);
            let a = adapter(&kms, &http);
            let p = a.plan(&o, D::from(64000), None).await.unwrap();
            assert_eq!(
                requests(&p).await,
                [(
                    "/v5/order/create".to_string(),
                    json!({"category": category, "symbol": native, "side": "Buy",
                        "orderType": "Limit", "qty": "3", "price": "64000", "orderLinkId": CID})
                )]
            );
        }
    }
}

/// Options: the instrument's rules, what an order is worth from Bybit's own answers, and the exact bodies.
mod options {
    use super::*;
    use box_ex_bybit::CATEGORIES;
    use box_ex_core::{ContractKind, Instrument, InstrumentRules, LeverageMode, OrderPlan};
    use pb_formats::order::{MarginMode, TimeInForce, TriggerDirection};

    const NATIVE: &str = "BTC-27MAR26-70000-P-USDT";

    fn inst() -> Instrument {
        Instrument::parse(&format!("option:{NATIVE}"), CATEGORIES).unwrap()
    }

    /// Bybit's entry for the option, with `edit` on top.
    fn info(edit: Value) -> Reply {
        let mut v = json!({
            "symbol": NATIVE, "status": "Trading", "baseCoin": "BTC", "quoteCoin": "USDT",
            "settleCoin": "USDT", "optionsType": "Put",
            "priceFilter": {"minPrice": "5", "maxPrice": "1110000", "tickSize": "5"},
            "lotSizeFilter": {"maxOrderQty": "500", "minOrderQty": "0.01", "qtyStep": "0.01"},
        });
        for (k, x) in edit.as_object().unwrap() {
            v[k] = x.clone();
        }
        ok(json!({"category": "option", "list": [v]}))
    }

    /// Its ticker: mark 410, index 100,000.
    fn ticker(edit: Value) -> Reply {
        let mut v = json!({"symbol": NATIVE, "lastPrice": "435", "markPrice": "410",
            "indexPrice": "100000", "underlyingPrice": "100321.5"});
        for (k, x) in edit.as_object().unwrap() {
            v[k] = x.clone();
        }
        ok(json!({"category": "option", "list": [v]}))
    }

    fn plan(price: Option<&str>) -> OrderPlan {
        OrderPlan {
            instrument: inst(),
            client_order_id: CID.into(),
            buy: false,
            qty: D::new(5, 1),
            limit_price: price.map(|p| p.parse().unwrap()),
            reduce_only: false,
            set_leverage: None,
            notional_usd: Default::default(),
            size_usd: Default::default(),
            terms: Default::default(),
            change: None,
        }
    }

    fn dd(s: &str) -> D {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn rules_and_reference() {
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![info(json!({})), ticker(json!({"markPrice": "410.5"}))]),
        );
        let a = adapter(&kms, &http);
        assert_eq!(
            a.rules(&inst()).await.unwrap(),
            InstrumentRules {
                tick: D::from(5),
                lot_step: D::new(1, 2),
                min_qty: D::new(1, 2),
                kind: ContractKind::Linear {
                    quote: "USDT".into()
                },
                leverage: LeverageMode::Account,
            }
        );
        assert_eq!(
            a.reference_price(&format!("option:{NATIVE}")).await,
            Ok(dd("410.5"))
        );
        let urls: Vec<String> = http.sent().into_iter().map(|r| r.url.clone()).collect();
        assert_eq!(
            urls,
            [
                format!(
                    "https://bybit.test/v5/market/instruments-info?category=option&symbol={NATIVE}"
                ),
                format!("https://bybit.test/v5/market/tickers?category=option&symbol={NATIVE}"),
            ]
        );
    }

    fn order_at(side: &str, price: Option<&str>) -> pb_formats::order::OrderRequest {
        let kind = if price.is_some() { "limit" } else { "market" };
        let symbol = format!("option:{NATIVE}");
        order(&symbol, side, kind, "0.5", price, None, false)
    }

    /// Bought: the premium for both limits, at the limit price, else at the mark. Sold: the underlying for turnover, and
    /// the margin for the size: 30,000 out of the money, so 7 % of 100,000 and the option's price, for each coin.
    #[tokio::test]
    async fn values_bought_and_sold() {
        for (side, price, size, notional) in [
            ("buy", Some("425"), "212.5", "212.5"),
            ("buy", None, "205", "205"),
            ("sell", Some("425"), "3712.5", "50000"),
            ("sell", None, "3705", "50000"),
        ] {
            let (kms, http) = (
                FakeKms::default(),
                Script::new(vec![info(json!({})), ticker(json!({}))]),
            );
            let p = adapter(&kms, &http)
                .plan(&order_at(side, price), D::from(410), None)
                .await
                .unwrap();
            assert_eq!(
                (p.size_usd, p.notional_usd),
                (dd(size), dd(notional)),
                "{side} {price:?}"
            );
            assert_eq!(http.sent().len(), 2);
        }
        // An amend names no side: the larger of both.
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![info(json!({})), ticker(json!({}))]),
        );
        let mut o = order_at("buy", Some("425"));
        o.change = Some(
            serde_json::from_value(
                json!({"action": "amend", "exchange_order_id": "o-1", "kind": "order"}),
            )
            .unwrap(),
        );
        let p = adapter(&kms, &http)
            .plan(&o, D::from(410), None)
            .await
            .unwrap();
        assert_eq!((p.size_usd, p.notional_usd), (dd("3712.5"), dd("50000")));
    }

    /// An option settled in USDC is quoted in USD and valued the same.
    #[tokio::test]
    async fn a_usdc_option() {
        let name = "BTC-27MAR26-70000-P";
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![
                info(json!({"symbol": name, "quoteCoin": "USD", "settleCoin": "USDC"})),
                ticker(json!({"symbol": name})),
            ]),
        );
        let symbol = format!("option:{name}");
        let o = order(&symbol, "buy", "limit", "0.5", Some("425"), None, false);
        let p = adapter(&kms, &http)
            .plan(&o, D::from(410), None)
            .await
            .unwrap();
        assert_eq!((p.size_usd, p.notional_usd), (dd("212.5"), dd("212.5")));
    }

    /// Whatever Bybit does not say clearly refuses the order, bought or sold.
    #[tokio::test]
    async fn no_plan_without_every_input() {
        let contract = [
            json!({"quoteCoin": "BTC"}),
            json!({"settleCoin": "BTC"}),
            json!({"settleCoin": null}),
            json!({"baseCoin": "ETH"}),
            json!({"baseCoin": null}),
            json!({"optionsType": "Call"}),
            json!({"optionsType": null}),
        ];
        let prices = [
            json!({"indexPrice": null}),
            json!({"indexPrice": ""}),
            json!({"indexPrice": "0"}),
            json!({"indexPrice": 100000}),
            json!({"markPrice": null}),
            json!({"markPrice": ""}),
            json!({"markPrice": "0"}),
            json!({"symbol": "BTC-27MAR26-70000-C-USDT"}),
        ];
        let mut cases: Vec<(String, Vec<Reply>)> = vec![];
        for _ in ["buy", "sell"] {
            for e in &contract {
                cases.push((e.to_string(), vec![info(e.clone()), ticker(json!({}))]));
            }
            for e in &prices {
                cases.push((e.to_string(), vec![info(json!({})), ticker(e.clone())]));
            }
            cases.push(("no ticker".into(), vec![info(json!({})), code(10016)]));
        }
        let half = cases.len() / 2;
        for (n, (why, replies)) in cases.into_iter().enumerate() {
            let side = if n < half { "buy" } else { "sell" };
            let (kms, http) = (FakeKms::default(), Script::new(replies));
            let r = adapter(&kms, &http)
                .plan(&order_at(side, Some("425")), D::from(410), None)
                .await;
            assert!(r.is_err(), "{side} {why}: {r:?}");
        }
        // A symbol that does not name its strike and type.
        for name in [
            "BTC-27MAR26-P",
            "BTC-27MAR26-x-P-USDT",
            "BTC-27MAR26-70000-X",
        ] {
            let (kms, http) = (
                FakeKms::default(),
                Script::new(vec![
                    info(json!({"symbol": name})),
                    ticker(json!({"symbol": name})),
                ]),
            );
            let symbol = format!("option:{name}");
            let o = order(&symbol, "buy", "limit", "0.5", Some("425"), None, false);
            let r = adapter(&kms, &http).plan(&o, D::from(410), None).await;
            assert!(matches!(r, Err(AdapterError::Protocol(_))), "{name}: {r:?}");
        }
    }

    #[tokio::test]
    async fn exact_bodies() {
        let (kms, http) = (FakeKms::default(), Script::new(vec![]));
        let a = adapter(&kms, &http);
        for (price, tif, reduce_only, want) in [
            (
                Some("425"),
                Some(TimeInForce::Gtc),
                false,
                json!({"orderType": "Limit", "price": "425", "timeInForce": "GTC"}),
            ),
            (
                Some("425"),
                None,
                false,
                json!({"orderType": "Limit", "price": "425"}),
            ),
            (
                Some("425"),
                Some(TimeInForce::PostOnly),
                true,
                json!({"orderType": "Limit", "price": "425", "timeInForce": "PostOnly",
                    "reduceOnly": true}),
            ),
            (
                None,
                None,
                true,
                json!({"orderType": "Market", "reduceOnly": true}),
            ),
        ] {
            let mut p = plan(price);
            p.terms.time_in_force = tif;
            p.reduce_only = reduce_only;
            let mut body = json!({"category": "option", "symbol": NATIVE, "side": "Sell",
                "qty": "0.5", "orderLinkId": CID});
            for (k, v) in want.as_object().unwrap() {
                body[k] = v.clone();
            }
            let sent = a.prepare(&kms_account(), &p, &mut vec![]).await.unwrap();
            let [r] = &sent.requests[..] else {
                panic!("one request")
            };
            assert_eq!(r.url, "https://bybit.test/v5/order/create");
            assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap(), body);
        }
    }

    /// What Bybit has no way to say about an option, each naming its field.
    #[tokio::test]
    async fn refusals() {
        let edits: Vec<(&str, fn(&mut OrderPlan))> = vec![
            ("trigger", |p| {
                p.terms.trigger = Some((D::from(425), Some(TriggerDirection::Up)))
            }),
            ("take_profit", |p| p.terms.take_profit = Some(D::from(425))),
            ("stop_loss", |p| p.terms.stop_loss = Some(D::from(425))),
            ("margin_mode", |p| {
                p.terms.margin_mode = Some(MarginMode::Cross)
            }),
            ("leverage", |p| p.set_leverage = Some(D::ONE)),
            ("time_in_force", |p| {
                p.limit_price = None;
                p.terms.time_in_force = Some(TimeInForce::Gtc);
            }),
        ];
        for (field, edit) in edits {
            let mut p = plan(Some("425"));
            edit(&mut p);
            let (kms, http) = (FakeKms::default(), Script::new(vec![]));
            let r = adapter(&kms, &http)
                .prepare(&kms_account(), &p, &mut vec![])
                .await;
            match r {
                Err(AdapterError::Malformed(m)) => {
                    assert!(m.starts_with(&format!("{field}: ")), "{field}: {m}")
                }
                r => panic!("{field}: {r:?}"),
            }
            assert!(kms.0.lock().unwrap().is_empty());
        }
    }
}

/// Cancel and amend: the exact requests, what each answer means, and whether the change is in force.
mod changes {
    use super::*;
    use box_ex_bybit::{AMEND_REFUSALS, CANCEL_REFUSALS, CATEGORIES};
    use box_ex_core::{plan_cancel, Instrument, OrderPlan, Prepared};
    use pb_formats::order::{AmendRequest, CancelRequest, OrderRequest};

    const ID: &str = "c6f055d9-7f21-4079-913d-e6523a9cfffa";

    fn cancel(category: &str, kind: &str) -> OrderPlan {
        let c: CancelRequest = serde_json::from_value(json!({
            "v": 1, "request_id": REQ_ID, "tenant": "a".repeat(64), "key_ref": "b".repeat(64),
            "rulebook_version_seen": 1, "exchange": "bybit", "symbol": format!("{category}:BTCUSDT"),
            "exchange_order_id": ID, "kind": kind
        }))
        .unwrap();
        let o = OrderRequest::from(c);
        let i = Instrument::parse(&o.symbol, CATEGORIES).unwrap();
        plan_cancel(&o, i, CID.into()).unwrap()
    }

    fn amend(category: &str, kind: &str) -> OrderPlan {
        let a: AmendRequest = serde_json::from_value(json!({
            "v": 1, "request_id": REQ_ID, "tenant": "a".repeat(64), "key_ref": "b".repeat(64),
            "rulebook_version_seen": 1, "exchange": "bybit", "symbol": format!("{category}:BTCUSDT"),
            "exchange_order_id": ID, "kind": kind, "qty": "3", "price": "64000.5"
        }))
        .unwrap();
        let o = OrderRequest::from(a);
        OrderPlan {
            instrument: Instrument::parse(&o.symbol, CATEGORIES).unwrap(),
            client_order_id: CID.into(),
            buy: true,
            qty: o.qty.0.parse().unwrap(),
            limit_price: o.price.map(|p| p.0.parse().unwrap()),
            reduce_only: false,
            set_leverage: None,
            notional_usd: Default::default(),
            size_usd: Default::default(),
            terms: Default::default(),
            change: o.change,
        }
    }

    /// An amend is planned as a new limit order of its size and price, against the instrument's rules, and valued.
    #[tokio::test]
    async fn an_amend_is_planned_like_a_limit_order() {
        let amend_at = |qty: &str, price: &str| {
            let a: AmendRequest = serde_json::from_value(json!({
                "v": 1, "request_id": REQ_ID, "tenant": "a".repeat(64), "key_ref": "b".repeat(64),
                "rulebook_version_seen": 1, "exchange": "bybit", "symbol": "linear:BTCUSDT",
                "exchange_order_id": ID, "kind": "order", "qty": qty, "price": price
            }))
            .unwrap();
            OrderRequest::from(a)
        };
        let rules = || instrument("linear", "0.5", "qtyStep", "1", "1", "USDT");
        let (kms, http) = (FakeKms::default(), Script::new(vec![rules()]));
        let p = adapter(&kms, &http)
            .plan(&amend_at("3", "64000.5"), D::from(64000), None)
            .await
            .unwrap();
        assert_eq!(p.notional_usd, D::new(1920015, 1)); // 3 × 64000.5
        let want = OrderPlan {
            notional_usd: p.notional_usd,
            size_usd: p.notional_usd,
            ..amend("linear", "order")
        };
        assert_eq!(p, want);
        for (qty, price) in [("3.5", "64000.5"), ("0", "64000.5"), ("3", "64000.2")] {
            let (kms, http) = (FakeKms::default(), Script::new(vec![rules(), rules()]));
            assert!(
                matches!(
                    adapter(&kms, &http)
                        .plan(&amend_at(qty, price), D::from(64000), None)
                        .await,
                    Err(AdapterError::Malformed(_))
                ),
                "{qty} at {price}"
            );
        }
    }

    /// The whole size of the open order an amend names, from one signed read; anything else is an error.
    #[tokio::test]
    async fn order_size() {
        let held = |category: &str, id: &str, symbol: &str, status: &str, qty: Value| {
            ok(
                json!({"category": category, "list": [{"orderId": id, "symbol": symbol,
                "orderStatus": status, "qty": qty, "leavesQty": "1", "cumExecQty": "4"}]}),
            )
        };
        for category in ["spot", "linear", "inverse", "option"] {
            for status in ["New", "PartiallyFilled", "Untriggered"] {
                let (kms, http) = (
                    FakeKms::default(),
                    Script::new(vec![held(category, ID, "BTCUSDT", status, json!("5.0"))]),
                );
                let mut receipts = vec![];
                assert_eq!(
                    adapter(&kms, &http)
                        .order_size(&kms_account(), &amend(category, "order"), &mut receipts)
                        .await,
                    Ok(D::from(5)),
                    "{category} {status}"
                );
                assert_eq!((receipts.len(), http.sent().len()), (1, 1));
                let q = format!("category={category}&orderId={ID}&symbol=BTCUSDT");
                let sent = &http.sent()[0];
                assert_eq!(
                    sent.url,
                    format!("https://bybit.test/v5/order/realtime?{q}")
                );
                assert_eq!(
                    header(sent, "X-BAPI-SIGN"),
                    expected_sign("test-api-key", &q)
                );
            }
        }
        let p = amend("linear", "order");
        let size = |category: &str, id: &str, symbol: &str, status: &str, qty: Value| {
            vec![held(category, id, symbol, status, qty)]
        };
        for (why, replies) in [
            ("category", size("spot", ID, "BTCUSDT", "New", json!("5"))),
            ("id", size("linear", "other", "BTCUSDT", "New", json!("5"))),
            ("symbol", size("linear", ID, "ETHUSDT", "New", json!("5"))),
            (
                "filled",
                size("linear", ID, "BTCUSDT", "Filled", json!("5")),
            ),
            (
                "cancelled",
                size("linear", ID, "BTCUSDT", "Cancelled", json!("5")),
            ),
            (
                "unknown status",
                size("linear", ID, "BTCUSDT", "Mystery", json!("5")),
            ),
            ("zero", size("linear", ID, "BTCUSDT", "New", json!("0"))),
            ("empty", size("linear", ID, "BTCUSDT", "New", json!(""))),
            ("a number", size("linear", ID, "BTCUSDT", "New", json!(5))),
            (
                "no order",
                vec![ok(json!({"category": "linear", "list": []}))],
            ),
            ("no list", vec![ok(json!({"category": "linear"}))]),
            ("no category", vec![found("New", "5", "64000")]),
            ("a code", vec![code(10016)]),
            ("no answer", vec![Err(HttpError::MaybeSent("t".into()))]),
        ] {
            let (kms, http) = (FakeKms::default(), Script::new(replies));
            let r = adapter(&kms, &http)
                .order_size(&kms_account(), &p, &mut vec![])
                .await;
            assert!(r.is_err(), "{why}: {r:?}");
            assert_eq!(http.sent().len(), 1, "{why}");
        }
        // Neither a cancel nor a new order has a size to look up.
        let mut new = p.clone();
        new.change = None;
        for p in [cancel("linear", "order"), new] {
            let (kms, http) = (FakeKms::default(), Script::new(vec![]));
            assert!(matches!(
                adapter(&kms, &http)
                    .order_size(&kms_account(), &p, &mut vec![])
                    .await,
                Err(AdapterError::Malformed(_))
            ));
            assert!(http.sent().is_empty() && kms.0.lock().unwrap().is_empty());
        }
    }

    async fn prepare(p: &OrderPlan) -> Prepared {
        let (kms, http) = (FakeKms::default(), Script::new(vec![]));
        adapter(&kms, &http)
            .prepare(&kms_account(), p, &mut vec![])
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn exact_requests() {
        for category in ["spot", "linear", "inverse", "option"] {
            for kind in ["order", "trigger"] {
                let mut want = json!({"category": category, "symbol": "BTCUSDT", "orderId": ID});
                if category == "spot" {
                    want["orderFilter"] = json!(if kind == "trigger" {
                        "StopOrder"
                    } else {
                        "Order"
                    });
                }
                let p = prepare(&cancel(category, kind)).await;
                let [r] = &p.requests[..] else {
                    panic!("one request")
                };
                assert_eq!(r.method, "POST");
                assert_eq!(r.url, "https://bybit.test/v5/order/cancel");
                assert_eq!(serde_json::from_slice::<Value>(&r.body).unwrap(), want);

                let p = prepare(&amend(category, kind)).await;
                let [r] = &p.requests[..] else {
                    panic!("one request")
                };
                assert_eq!(r.method, "POST");
                assert_eq!(r.url, "https://bybit.test/v5/order/amend");
                assert_eq!(
                    serde_json::from_slice::<Value>(&r.body).unwrap(),
                    json!({"category": category, "symbol": "BTCUSDT", "orderId": ID,
                        "qty": "3", "price": "64000.5"})
                );
                assert_eq!(
                    header(r, "X-BAPI-SIGN"),
                    expected_sign("test-api-key", std::str::from_utf8(&r.body).unwrap())
                );
            }
        }
    }

    /// A change that says more than a change can, or lacks its size or price, is not signed.
    #[tokio::test]
    async fn malformed_changes_are_refused() {
        let amend = amend("linear", "order");
        let cancel = cancel("linear", "order");
        let edits: Vec<(&OrderPlan, fn(&mut OrderPlan))> = vec![
            (&amend, |p| p.limit_price = None),
            (&amend, |p| p.qty = D::ZERO),
            (&amend, |p| p.terms.take_profit = Some(D::ONE)),
            (&amend, |p| p.reduce_only = true),
            (&amend, |p| p.set_leverage = Some(D::ONE)),
            (&cancel, |p| p.qty = D::ONE),
            (&cancel, |p| p.limit_price = Some(D::ONE)),
            (&cancel, |p| p.terms.stop_loss = Some(D::ONE)),
            (&cancel, |p| p.set_leverage = Some(D::ONE)),
            (&cancel, |p| {
                p.change.as_mut().unwrap().exchange_order_id = "a&b".into()
            }),
            (&cancel, |p| p.instrument.category = "future".into()),
        ];
        for (n, (base, edit)) in edits.into_iter().enumerate() {
            let mut p = base.clone();
            edit(&mut p);
            let (kms, http) = (FakeKms::default(), Script::new(vec![]));
            let a = adapter(&kms, &http);
            assert!(
                matches!(
                    a.prepare(&kms_account(), &p, &mut vec![]).await,
                    Err(AdapterError::Malformed(_))
                ),
                "case {n}"
            );
            assert!(kms.0.lock().unwrap().is_empty());
        }
    }

    /// Accepted only with the id of the order named; refused only for the listed codes; the rest is unknown.
    #[tokio::test]
    async fn answers() {
        for (plan, refusals, other) in [
            (cancel("linear", "order"), CANCEL_REFUSALS, 110003),
            (amend("linear", "order"), AMEND_REFUSALS, 170145),
        ] {
            let p = prepare(&plan).await;
            let rejected = |c: i64| Sent::Rejected {
                code: c.to_string(),
            };
            let mut cases = vec![
                (
                    ok(json!({"orderId": ID, "orderLinkId": ""})),
                    Sent::Accepted {
                        exchange_order_id: ID.into(),
                    },
                ),
                (ok(json!({"orderId": "another"})), Sent::Unknown),
                (ok(json!({"orderId": ""})), Sent::Unknown),
                (ok(json!({})), Sent::Unknown),
                (body(502, json!({})), Sent::Unknown),
                (Err(HttpError::MaybeSent("t".into())), Sent::Unknown),
                (
                    Err(HttpError::NotSent("dns".into())),
                    Sent::NotSent {
                        reason: "dns".into(),
                    },
                ),
            ];
            cases.extend(refusals.iter().map(|c| (code(*c), rejected(*c))));
            for c in [
                10000, 10006, 10016, 10018, 110043, 110079, 170001, 170007, 170147, 170150, 170191,
                170212, other,
            ] {
                assert!(!refusals.contains(&c), "{c}");
                cases.push((code(c), Sent::Unknown));
            }
            for (n, (reply, want)) in cases.into_iter().enumerate() {
                let (kms, http) = (FakeKms::default(), Script::new(vec![reply]));
                assert_eq!(adapter(&kms, &http).send(&p).await, want, "case {n}");
                assert_eq!(http.sent().len(), 1, "case {n}");
            }
        }
    }

    fn found(status: &str, qty: &str, price: &str) -> Reply {
        ok(
            json!({"list": [{"orderId": ID, "orderLinkId": "x", "symbol": "BTCUSDT",
            "orderStatus": status, "qty": qty, "price": price}]}),
        )
    }

    async fn status(plan: &OrderPlan, reply: Reply) -> Result<OrderStatus, AdapterError> {
        let (kms, http) = (FakeKms::default(), Script::new(vec![reply]));
        adapter(&kms, &http)
            .change_status(&kms_account(), plan, &mut vec![])
            .await
    }

    fn in_force(state: OrderState) -> Result<OrderStatus, AdapterError> {
        Ok(OrderStatus::Found {
            exchange_order_id: ID.into(),
            state,
        })
    }

    #[tokio::test]
    async fn a_cancel_is_in_force_once_the_order_has_ended() {
        let p = cancel("linear", "order");
        for (s, want) in [
            ("New", Ok(OrderStatus::NotFound)),
            ("PartiallyFilled", Ok(OrderStatus::NotFound)),
            ("Untriggered", Ok(OrderStatus::NotFound)),
            ("Triggered", Ok(OrderStatus::NotFound)),
            ("Filled", in_force(OrderState::Filled)),
            ("Cancelled", in_force(OrderState::Closed)),
            ("PartiallyFilledCanceled", in_force(OrderState::Closed)),
            ("Deactivated", in_force(OrderState::Closed)),
            ("Rejected", in_force(OrderState::Closed)),
        ] {
            assert_eq!(status(&p, found(s, "3", "64000.5")).await, want, "{s}");
        }
    }

    #[tokio::test]
    async fn an_amend_is_in_force_at_exactly_its_size_and_price() {
        let p = amend("linear", "order");
        for (s, qty, price, want) in [
            ("New", "3", "64000.5", in_force(OrderState::Open)),
            ("New", "3.000", "64000.50", in_force(OrderState::Open)),
            ("Filled", "3", "64000.5", in_force(OrderState::Filled)),
            ("New", "2", "64000.5", Ok(OrderStatus::NotFound)),
            ("New", "3", "64000", Ok(OrderStatus::NotFound)),
            ("Rejected", "3", "64000.5", Ok(OrderStatus::NotFound)),
        ] {
            assert_eq!(
                status(&p, found(s, qty, price)).await,
                want,
                "{s} {qty} {price}"
            );
        }
        for (qty, price) in [("", "64000.5"), ("3", ""), ("x", "64000.5")] {
            assert!(matches!(
                status(&p, found("New", qty, price)).await,
                Err(AdapterError::Protocol(_))
            ));
        }
    }

    /// No such order only after the open orders, the history and the history of ended orders are all empty; anything
    /// unreadable, also another order or symbol, is an error.
    #[tokio::test]
    async fn lookups_and_errors() {
        let p = cancel("spot", "trigger");
        let empty = || ok(json!({"list": []}));
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![empty(), empty(), empty()]),
        );
        let mut receipts = vec![];
        assert_eq!(
            adapter(&kms, &http)
                .change_status(&kms_account(), &p, &mut receipts)
                .await,
            Ok(OrderStatus::NotFound)
        );
        assert_eq!(receipts.len(), 3);
        let urls: Vec<String> = http.sent().into_iter().map(|r| r.url.clone()).collect();
        let q = format!("category=spot&orderId={ID}&symbol=BTCUSDT");
        assert_eq!(
            urls,
            [
                format!("https://bybit.test/v5/order/realtime?{q}"),
                format!("https://bybit.test/v5/order/history?{q}"),
                format!(
                    "https://bybit.test/v5/order/history?{q}&orderStatus=Cancelled,Rejected,Deactivated"
                ),
            ]
        );
        let order = |id: &str, symbol: &str, s: &str| {
            ok(json!({"list": [{"orderId": id, "symbol": symbol, "orderStatus": s}]}))
        };
        for reply in [
            order("other", "BTCUSDT", "Cancelled"),
            order(ID, "ETHUSDT", "Cancelled"),
            order(ID, "BTCUSDT", "Mystery"),
            ok(json!({})),
        ] {
            assert!(matches!(
                status(&p, reply).await,
                Err(AdapterError::Protocol(_))
            ));
        }
        for reply in [code(10016), Err(HttpError::MaybeSent("t".into()))] {
            assert!(status(&p, reply).await.is_err());
        }
        // A plain order is not a change.
        let mut plain = p.clone();
        plain.change = None;
        assert!(matches!(
            status(&plain, empty()).await,
            Err(AdapterError::Malformed(_))
        ));
    }
}

/// The account's fills: every category, window and page, or an error.
mod fills {
    use super::*;
    use box_ex_bybit::MAX_FILL_PAGES;
    use box_ex_core::Fill;

    const DAY: i64 = 86_400_000;

    fn exec(id: &str, kind: &str, link: &str, at: i64) -> Value {
        json!({"execId": id, "orderId": "o", "leavesQty": "0", "execType": kind,
            "orderLinkId": link, "execTime": at.to_string()})
    }

    fn page(list: Vec<Value>, cursor: &str) -> Reply {
        ok(json!({"list": list, "nextPageCursor": cursor}))
    }

    fn coins(coins: &[&str]) -> Reply {
        let list: Vec<Value> = coins.iter().map(|c| json!({"baseCoin": c})).collect();
        ok(json!({"list": list}))
    }

    /// Options on BTC and ETH, then `replies`: the result and the fills queries sent.
    async fn run(
        mut replies: Vec<Reply>,
        since: i64,
    ) -> (Result<Vec<Fill>, AdapterError>, Vec<String>) {
        replies.insert(0, coins(&["BTC", "ETH", "BTC"]));
        let (kms, http) = (FakeKms::default(), Script::new(replies));
        let mut receipts = vec![];
        let r = adapter(&kms, &http)
            .fills_since(&kms_account(), since, &mut receipts)
            .await;
        let urls: Vec<String> = http
            .sent()
            .iter()
            .filter(|r| !r.url.ends_with("/v5/market/option-base-coins"))
            .map(|r| {
                assert_eq!((r.method.as_str(), r.body.len()), ("GET", 0));
                let q = r
                    .url
                    .strip_prefix("https://bybit.test/v5/execution/list?")
                    .unwrap();
                assert_eq!(header(r, "X-BAPI-SIGN"), expected_sign("test-api-key", q));
                q.to_string()
            })
            .collect();
        assert_eq!(receipts.len(), urls.len());
        (r, urls)
    }

    #[tokio::test]
    async fn all_categories_and_pages() {
        let since = NOW - DAY;
        let fill = |id: &str, at: i64| Fill {
            client_order_id: id.into(),
            at,
        };
        let (r, urls) = run(
            vec![
                page(
                    vec![exec("1", "Trade", CID, NOW - 5)],
                    "132766%3A2%2C132766%3A2",
                ),
                page(
                    vec![
                        exec("2", "Trade", "", NOW - 6),
                        exec("1", "Trade", CID, NOW - 5), // the same fill again
                    ],
                    "",
                ),
                page(
                    vec![
                        exec("3", "Funding", "", NOW - 7),
                        exec("4", "BustTrade", "", NOW - 8),
                        exec("5", "SomethingNew", "x", NOW - 9),
                    ],
                    "",
                ),
                page(vec![exec("5", "SomethingNew", "x", NOW - 9)], ""), // also under its settle coin
                page(vec![exec("7", "Trade", "usdc", since)], ""),
                page(vec![exec("6", "Trade", "early", since - 1)], ""),
                page(vec![], ""),
                page(vec![exec("8", "Trade", "eth option", NOW)], ""),
            ],
            since,
        )
        .await;
        assert_eq!(
            r.unwrap(),
            [
                fill(CID, NOW - 5),
                fill("", NOW - 6),
                fill("", NOW - 8),
                fill("x", NOW - 9),
                fill("usdc", since),
                fill("eth option", NOW),
            ]
        );
        let w = format!("startTime={since}&limit=100");
        assert_eq!(
            urls,
            [
                format!("category=spot&{w}"),
                format!("category=spot&{w}&cursor=132766%3A2%2C132766%3A2"),
                format!("category=linear&{w}"),
                format!("category=linear&settleCoin=USDT&{w}"),
                format!("category=linear&settleCoin=USDC&{w}"),
                format!("category=inverse&{w}"),
                format!("category=option&baseCoin=BTC&{w}"),
                format!("category=option&baseCoin=ETH&{w}"),
            ]
        );
    }

    /// One query covers 7 days: a longer time is asked in steps of 6, up to past now. A fill both see is one fill.
    #[tokio::test]
    async fn windows() {
        let since = NOW - 12 * DAY;
        let seen_twice = || page(vec![exec("1", "Trade", CID, since + 6 * DAY)], "");
        let mut replies = vec![seen_twice(), seen_twice(), page(vec![], "")];
        replies.extend((0..18).map(|_| page(vec![], "")));
        let (r, urls) = run(replies, since).await;
        assert_eq!(r.unwrap().len(), 1);
        let want: Vec<String> = [
            "category=spot",
            "category=linear",
            "category=linear&settleCoin=USDT",
            "category=linear&settleCoin=USDC",
            "category=inverse",
            "category=option&baseCoin=BTC",
            "category=option&baseCoin=ETH",
        ]
        .iter()
        .flat_map(|c| [since, since + 6 * DAY, NOW].map(|t| format!("{c}&startTime={t}&limit=100")))
        .collect();
        assert_eq!(urls, want);
        // A start after now is asked from now.
        let (r, urls) = run((0..7).map(|_| page(vec![], "")).collect(), NOW + DAY).await;
        assert_eq!(r, Ok(vec![]));
        assert_eq!(urls[0], format!("category=spot&startTime={NOW}&limit=100"));
        // Longer ago than Bybit keeps fills.
        for since in [NOW - 731 * DAY, 0, -1, i64::MIN] {
            let (r, urls) = run(vec![], since).await;
            assert!(matches!(r, Err(AdapterError::Malformed(_))));
            assert!(urls.is_empty());
        }
    }

    /// Whatever leaves the list incomplete or unreadable is an error, never a shorter list.
    #[tokio::test]
    async fn incomplete_lists_are_errors() {
        let since = NOW - DAY;
        let none = || page(vec![], "");
        let without = |field: &str| {
            let mut e = exec("1", "Trade", CID, NOW);
            e.as_object_mut().unwrap().remove(field);
            vec![page(vec![e], "")]
        };
        let cases: Vec<(&str, Vec<Reply>)> = vec![
            (
                "the same cursor twice",
                vec![page(vec![], "a"), page(vec![], "a"), none()],
            ),
            (
                "an earlier cursor again",
                vec![page(vec![], "a"), page(vec![], "b"), page(vec![], "a")],
            ),
            (
                "a cursor with a parameter",
                vec![page(vec![], "a&symbol=X")],
            ),
            ("no cursor field", vec![ok(json!({"list": []}))]),
            ("no list", vec![ok(json!({"nextPageCursor": ""}))]),
            ("no execId", without("execId")),
            ("no execType", without("execType")),
            ("no execTime", without("execTime")),
            ("no orderLinkId", without("orderLinkId")),
            (
                "execTime not a number",
                vec![ok(json!({"nextPageCursor": "", "list": [
                    {"execId": "1", "orderId": "o", "leavesQty": "0", "execType": "Trade",
                        "orderLinkId": "", "execTime": "soon"}]}))],
            ),
            (
                "the second page fails",
                vec![
                    page(vec![exec("1", "Trade", CID, NOW)], "a"),
                    body(502, json!({})),
                ],
            ),
            (
                "the last query fails",
                vec![none(), none(), none(), none(), none(), none(), code(10006)],
            ),
        ];
        for (why, replies) in cases {
            let (r, _) = run(replies, since).await;
            assert!(r.is_err(), "{why}");
        }
        for coins in [
            coins(&[]),
            coins(&["BTC&x=1"]),
            coins(&[""]),
            ok(json!({})),
            code(10016),
        ] {
            let (kms, http) = (FakeKms::default(), Script::new(vec![coins]));
            let r = adapter(&kms, &http)
                .fills_since(&kms_account(), since, &mut vec![])
                .await;
            assert!(r.is_err());
            assert_eq!(http.sent().len(), 1);
        }
        let endless = (0..MAX_FILL_PAGES + 5)
            .map(|n| page(vec![], &format!("c{n}")))
            .collect();
        let (r, urls) = run(endless, since).await;
        assert!(matches!(r, Err(AdapterError::Protocol(_))));
        assert_eq!(urls.len(), MAX_FILL_PAGES);
    }
}

/// The adapter makes these requests and no other: no withdrawal, transfer, loan, conversion or account setting.
mod endpoints {
    use super::*;
    use box_ex_bybit::{CATEGORIES, ENDPOINTS};
    use box_ex_core::Prepared;

    const ALLOWED: [(&str, &str); 11] = [
        ("GET", "/v5/market/instruments-info"),
        ("GET", "/v5/market/option-base-coins"),
        ("GET", "/v5/market/tickers"),
        ("GET", "/v5/user/query-api"),
        ("GET", "/v5/order/realtime"),
        ("GET", "/v5/order/history"),
        ("GET", "/v5/execution/list"),
        ("POST", "/v5/position/set-leverage"),
        ("POST", "/v5/order/create"),
        ("POST", "/v5/order/amend"),
        ("POST", "/v5/order/cancel"),
    ];

    fn change(action: &str) -> pb_formats::order::OrderChange {
        serde_json::from_value(
            json!({"action": action, "exchange_order_id": "o-1", "kind": "order"}),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn every_request_is_on_the_list() {
        assert_eq!(ENDPOINTS, ALLOWED);
        assert_eq!(CATEGORIES, ["spot", "linear", "inverse", "option"]);
        let empty = || ok(json!({"list": [], "nextPageCursor": ""}));
        let kms = FakeKms::default();
        let mut replies = vec![
            instrument("linear", "0.5", "qtyStep", "0.001", "0.001", "USDT"),
            ok(json!({"list": [{"symbol": "BTCUSDT", "markPrice": "64000"}]})),
        ];
        // Three lookups of an order, three of a change, one of a size, the option coins, then the fills.
        replies.extend((0..7).map(|_| empty()));
        replies.push(ok(json!({"list": [{"baseCoin": "BTC"}]})));
        replies.extend((0..6).map(|_| empty()));
        let http = Script::new(replies);
        let a = adapter(&kms, &http);
        let acct = kms_account();
        let o = order(
            "linear:BTCUSDT",
            "buy",
            "limit",
            "0.002",
            Some("64000"),
            Some("2"),
            false,
        );
        let plan = a.plan(&o, D::from(64000), None).await.unwrap();
        let mut amend = plan.clone();
        amend.set_leverage = None;
        amend.change = Some(change("amend"));
        let mut cancel = amend.clone();
        cancel.change = Some(change("cancel"));
        cancel.qty = D::ZERO;
        cancel.limit_price = None;
        let mut r = vec![];
        a.reference_price("linear:BTCUSDT").await.unwrap();
        let _ = a.order_status(&acct, "linear:BTCUSDT", CID, &mut r).await;
        let _ = a.change_status(&acct, &cancel, &mut r).await;
        let _ = a.order_size(&acct, &amend, &mut r).await;
        let _ = a.fills_since(&acct, NOW, &mut r).await;
        let _ = a.check_key(&acct, 1, &mut r).await;
        let mut built = http.sent();
        for p in [&plan, &amend, &cancel] {
            built.extend(a.prepare(&acct, p, &mut r).await.unwrap().requests);
        }
        let mut used: Vec<(String, String)> = vec![];
        for q in &built {
            let path = q.url.strip_prefix("https://bybit.test").unwrap();
            let path = path.split('?').next().unwrap();
            assert!(
                ALLOWED.contains(&(q.method.as_str(), path)),
                "{} {path}",
                q.method
            );
            used.push((q.method.clone(), path.to_string()));
        }
        for (m, p) in ALLOWED {
            assert!(
                used.contains(&(m.to_string(), p.to_string())),
                "{m} {p} was not exercised"
            );
        }
    }

    /// A request that is not one of the order writes is not sent, even if it was prepared somehow.
    #[tokio::test]
    async fn send_refuses_anything_else() {
        let (kms, http) = (FakeKms::default(), Script::new(vec![]));
        let a = adapter(&kms, &http);
        let req = |method: &str, path: &str| HttpRequest {
            method: method.into(),
            url: format!("https://bybit.test{path}"),
            headers: vec![],
            body: b"{}".to_vec(),
        };
        for (requests, want) in [
            (
                vec![req("POST", "/v5/asset/withdraw/create")],
                "unexpected_request",
            ),
            (
                vec![req("POST", "/v5/position/set-leverage")],
                "unexpected_request",
            ),
            (vec![req("GET", "/v5/order/create")], "unexpected_request"),
            (
                vec![req("POST", "/v5/order/create?x=/v5/order/creat")],
                "unexpected_request",
            ),
            (
                vec![
                    req("POST", "/v5/position/set-leverage"),
                    req("POST", "/v5/order/cancel"),
                ],
                "unexpected_precondition",
            ),
            (
                vec![
                    req("POST", "/v5/account/set-margin-mode"),
                    req("POST", "/v5/order/create"),
                ],
                "unexpected_precondition",
            ),
        ] {
            assert_eq!(
                a.send(&Prepared {
                    client_order_id: CID.into(),
                    requests,
                })
                .await,
                Sent::Rejected { code: want.into() }
            );
        }
        assert!(http.sent().is_empty());
    }
}

// What an exchange's integration makes stricter.

/// Settles in 60 s, a 3 s receive window, one code off the list of definite refusals, one more refused permission.
fn tighten() -> box_ex_core::host::Tighten {
    box_ex_core::host::Tighten::of(
        &serde_json::from_value(json!({
            "exchange": "bybit",
            "hosts": [{ "api": "api.exchange.example", "private_stream": null, "tls_roots": ["MAA"] }],
            "settle_window_ms": 60000,
            "recv_window_ms": 3000,
            "not_definite": ["110007"],
            "refuse_permissions": ["ContractTrade:Position"]
        }))
        .unwrap(),
    )
}

/// A request already signed, as `prepare` leaves it.
fn signed(method: &str, url: &str, body: Value) -> box_ex_core::Prepared {
    box_ex_core::Prepared {
        client_order_id: "cid".into(),
        requests: vec![HttpRequest {
            method: method.into(),
            url: url.into(),
            headers: vec![],
            body: body.to_string().into_bytes(),
        }],
    }
}

#[tokio::test]
async fn an_integration_tightens_bybit() {
    let kms = FakeKms::default();
    // The code taken off the list leaves the outcome unknown; another definite one stays a refusal.
    let http = Script::new(vec![code(110007), code(110007), code(110004)]);
    let p = signed("POST", "https://bybit.test/v5/order/create", json!({}));
    let kept = adapter(&kms, &http).send(&p).await;
    assert_eq!(
        kept,
        Sent::Rejected {
            code: "110007".into()
        }
    );
    let a = adapter(&kms, &http).with_tighten(tighten());
    assert_eq!(a.send(&p).await, Sent::Unknown);
    assert_eq!(
        a.send(&p).await,
        Sent::Rejected {
            code: "110004".into()
        }
    );
    assert_eq!(a.settle_window(), std::time::Duration::from_secs(60));

    let key = || {
        ok(
            json!({"readOnly": 0, "permissions": {"ContractTrade": ["Order", "Position"]}, "ips": ["10.0.0.1"]}),
        )
    };
    // A key that passes by the code alone is refused for the permission the integration refuses.
    let http = Script::new(vec![key(), key()]);
    let plain = adapter(&kms, &http)
        .check_key(&plain_account(), 1, &mut vec![])
        .await;
    assert!(plain.unwrap().trade_only);
    let a = adapter(&kms, &http).with_tighten(tighten());
    let v = a.check_key(&plain_account(), 1, &mut vec![]).await.unwrap();
    assert!(!v.trade_only);
    let windows: Vec<_> = http
        .sent()
        .iter()
        .map(|r| header(r, "X-BAPI-RECV-WINDOW").to_string())
        .collect();
    assert_eq!(windows, ["5000", "3000"]);
    // The signature covers the shorter window.
    let r = &http.sent()[1];
    let want = hex::encode(hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, SECRET),
        format!("{NOW}test-api-key3000").as_bytes(),
    ));
    assert_eq!(header(r, "X-BAPI-SIGN"), want);
}
