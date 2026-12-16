//! box-ex-binance against scripted HTTP answers: exact query strings and signatures, the send mapping
//! (FORMATS §23.4, §57.3), order status, key checks (§52.7) and instrument rules (§57.5).

use aws_lc_rs::hmac;
use box_ex_binance::{key_verification, sent_of, Binance};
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

#[derive(Default)]
struct FakeKms(Mutex<usize>);
impl KmsSigner for &FakeKms {
    async fn generate_mac(
        &self,
        _: &str,
        _: MacAlg,
        m: &[u8],
    ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        let n = {
            let mut g = self.0.lock().unwrap();
            *g += 1;
            *g
        };
        let mac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, SECRET), m);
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
        // A fixed signature whose base64 has '+', '/' and '=' to check the percent-encoding.
        Ok((
            vec![0xfb, 0xff, 0xbf, 0x01],
            KmsReceipt {
                op: KmsOp::Sign,
                aws_request_id: "rid-s".into(),
                client_nonce: "0".repeat(32),
            },
        ))
    }
}

fn account(kind: KeyKind) -> Account {
    Account {
        api_key: "test-api-key".into(),
        key: SigningKey::Kms {
            key_arn: "arn:aws:kms:eu-central-1:111122223333:key/k".into(),
            kind,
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

fn adapter<'a>(kms: &'a FakeKms, http: &'a Script) -> Binance<&'a FakeKms, &'a Script> {
    Binance::new(kms, http, "https://binance.test")
        .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)))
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
    let mut v = json!({
        "v": 1, "request_id": REQ_ID, "tenant": "a".repeat(64), "key_ref": "b".repeat(64),
        "rulebook_version_seen": 1, "exchange": "binance", "symbol": symbol, "side": side, "order_type": t,
        "qty": qty, "price": price, "leverage": lev, "reduce_only": ro
    });
    if t == "limit" {
        v["time_in_force"] = json!("gtc");
    }
    serde_json::from_value(v).unwrap()
}

fn exchange_info(tick: &str, step: &str, min: &str, quote: &str, status: &str) -> Reply {
    reply(
        200,
        json!({"symbols": [{
            "symbol": "BTCUSDT", "status": status, "quoteAsset": quote,
            "filters": [
                {"filterType": "PRICE_FILTER", "minPrice": "0.01000000", "maxPrice": "1000000.00000000", "tickSize": tick},
                {"filterType": "LOT_SIZE", "minQty": min, "maxQty": "9000.00000000", "stepSize": step},
                {"filterType": "NOTIONAL", "minNotional": "5.00000000"},
            ],
        }]}),
    )
}

fn hmac_hex(msg: &str) -> String {
    hex::encode(hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, SECRET),
        msg.as_bytes(),
    ))
}

/// FORMATS §35.5, §57.5: a limit buy is Binance's plain LIMIT at its own price, a market buy its own MARKET with no
/// price; every parameter in the signed query string, the signature over exactly that string.
#[tokio::test]
async fn limit_and_market_buys_are_signed() {
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![exchange_info(
            "0.01000000",
            "0.00001000",
            "0.00001000",
            "USDT",
            "TRADING",
        )]),
    );
    let a = adapter(&kms, &http);
    let plan = a
        .plan(
            &order(
                "spot:BTCUSDT",
                "buy",
                "limit",
                "0.00123",
                Some("64960.37"),
                None,
                false,
            ),
            D::new(6400037, 2),
            Some(150),
        )
        .await
        .unwrap();
    assert_eq!(plan.limit_price.unwrap(), D::new(6496037, 2)); // inside 64000.37 × 1.015 = 64960.37555
    assert_eq!(plan.set_leverage, None);
    let mut receipts = vec![];
    let p = a
        .prepare(&account(KeyKind::Hmac), &plan, &mut receipts)
        .await
        .unwrap();
    assert_eq!(receipts.len(), 1);
    let [r] = &p.requests[..] else {
        panic!("one request")
    };
    let query = format!(
        "symbol=BTCUSDT&side=BUY&type=LIMIT&timeInForce=GTC&quantity=0.00123&price=64960.37&newClientOrderId={CID}&newOrderRespType=ACK&recvWindow=5000&timestamp={NOW}"
    );
    assert_eq!(
        r.url,
        format!(
            "https://binance.test/api/v3/order?{query}&signature={}",
            hmac_hex(&query)
        )
    );
    assert_eq!((r.method.as_str(), r.body.len()), ("POST", 0));
    assert_eq!(
        r.headers,
        vec![("X-MBX-APIKEY".to_string(), "test-api-key".to_string())]
    );
    let dbg = format!("{r:?}");
    assert!(
        !dbg.contains(&hmac_hex(&query)),
        "the signature must not appear in Debug: {dbg}"
    );
    // FORMATS §71.151: no band → Binance's own market order (no price, no timeInForce).
    let native = a
        .plan(
            &order(
                "spot:BTCUSDT",
                "buy",
                "market",
                "0.00123",
                None,
                None,
                false,
            ),
            D::new(6400037, 2),
            None,
        )
        .await
        .unwrap();
    assert_eq!(native.limit_price, None);
    let n = a
        .prepare(&account(KeyKind::Hmac), &native, &mut vec![])
        .await
        .unwrap();
    let q = format!(
        "symbol=BTCUSDT&side=BUY&type=MARKET&quantity=0.00123&newClientOrderId={CID}&newOrderRespType=ACK&recvWindow=5000&timestamp={NOW}"
    );
    assert_eq!(
        n.requests[0].url,
        format!(
            "https://binance.test/api/v3/order?{q}&signature={}",
            hmac_hex(&q)
        )
    );
}

/// RSA / Ed25519 signatures are base64, percent-encoded in the query.
#[tokio::test]
async fn asymmetric_signatures_are_percent_encoded() {
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![exchange_info(
            "0.01", "0.00001", "0.00001", "USDT", "TRADING",
        )]),
    );
    let a = adapter(&kms, &http);
    let plan = a
        .plan(
            &order(
                "spot:BTCUSDT",
                "sell",
                "limit",
                "0.001",
                Some("70000"),
                None,
                false,
            ),
            D::from(64000),
            Some(150),
        )
        .await
        .unwrap();
    for kind in [KeyKind::Rsa, KeyKind::Ed25519] {
        let p = a.prepare(&account(kind), &plan, &mut vec![]).await.unwrap();
        assert!(
            p.requests[0]
                .url
                .ends_with("&signature=%2B%2F%2B%2FAQ%3D%3D"),
            "{kind:?}"
        );
        assert!(p.requests[0]
            .url
            .contains("timeInForce=GTC&quantity=0.001&price=70000&"));
    }
    assert!(matches!(
        a.prepare(&account(KeyKind::EcdsaP256), &plan, &mut vec![])
            .await,
        Err(AdapterError::Malformed(_))
    ));
}

/// FORMATS §52.2: a pasted secret signs in memory, no KMS call.
#[tokio::test]
async fn pasted_secret_makes_no_kms_call() {
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![reply(
            200,
            json!({
                "ipRestrict": true, "enableReading": true, "enableWithdrawals": false, "enableInternalTransfer": false,
                "enableMargin": false, "enableFutures": false, "permitsUniversalTransfer": false, "enableVanillaOptions": false,
                "enableFixApiTrade": false, "enableFixReadOnly": false, "enableSpotAndMarginTrading": true,
                "enablePortfolioMarginTrading": false, "createTime": 1
            }),
        )]),
    );
    let a = adapter(&kms, &http);
    let mut receipts = vec![];
    let v = a
        .check_key(&plain_account(), 9, &mut receipts)
        .await
        .unwrap();
    assert!(receipts.is_empty() && *kms.0.lock().unwrap() == 0);
    assert!(v.trade_only && v.withdrawals_disabled);
    assert_eq!(
        (v.ip_restricted, v.ip_locked_to.len(), v.checked_at),
        (Some(true), 0, 9)
    );
    let q = format!("recvWindow=5000&timestamp={NOW}");
    assert_eq!(
        http.sent()[0].url,
        format!(
            "https://binance.test/sapi/v1/account/apiRestrictions?{q}&signature={}",
            hmac_hex(&q)
        )
    );
}

/// FORMATS §52.7: trade-only = spot trading and no other enable*/permits* flag; withdrawals off.
#[test]
fn key_verification_rules() {
    let base = json!({
        "ipRestrict": false, "enableReading": true, "enableWithdrawals": false, "enableInternalTransfer": false,
        "enableMargin": false, "enableFutures": false, "permitsUniversalTransfer": false,
        "enableSpotAndMarginTrading": true, "enableFixApiTrade": true, "enableFixReadOnly": true
    });
    let with = |k: &str, v: bool| {
        let mut x = base.clone();
        x[k] = json!(v);
        key_verification(&x, 1).unwrap()
    };
    let ok = key_verification(&base, 1).unwrap();
    assert!(ok.trade_only && ok.withdrawals_disabled && ok.ip_restricted == Some(false));
    let w = with("enableWithdrawals", true);
    assert!(!w.trade_only && !w.withdrawals_disabled);
    for k in [
        "enableInternalTransfer",
        "permitsUniversalTransfer",
        "enableMargin",
        "enableFutures",
        "enableSomethingNew",
        "permitsNewThing",
    ] {
        assert!(!with(k, true).trade_only, "{k}");
    }
    assert!(!with("enableSpotAndMarginTrading", false).trade_only);
    let mut odd = base.clone();
    odd["enableMargin"] = json!("yes");
    assert!(
        !key_verification(&odd, 1).unwrap().trade_only,
        "a non-boolean flag fails closed"
    );
    for k in [
        "ipRestrict",
        "enableWithdrawals",
        "enableSpotAndMarginTrading",
    ] {
        let mut missing = base.clone();
        missing.as_object_mut().unwrap().remove(k);
        assert!(key_verification(&missing, 1).is_err(), "{k}");
    }
}

fn ok_resp(status: u16, v: Value) -> Result<HttpResponse, HttpError> {
    Ok(HttpResponse {
        status,
        headers: vec![],
        body: v.to_string().into_bytes(),
    })
}

/// FORMATS §23.4, §57.3: only listed codes are Rejected (-2010 except a duplicate); 5xx, WAF,
/// rate limits, timeouts and unparsable answers are Unknown; nothing sent is NotSent.
#[test]
fn send_mapping() {
    let cases: Vec<(Result<HttpResponse, HttpError>, Sent)> = vec![
        (
            ok_resp(
                200,
                json!({"symbol": "BTCUSDT", "orderId": 28, "clientOrderId": CID}),
            ),
            Sent::Accepted {
                exchange_order_id: "28".into(),
            },
        ),
        (ok_resp(200, json!({"symbol": "BTCUSDT"})), Sent::Unknown),
        (
            ok_resp(
                400,
                json!({"code": -2010, "msg": "Account has insufficient balance for requested action."}),
            ),
            Sent::Rejected {
                code: "-2010".into(),
            },
        ),
        (
            ok_resp(400, json!({"code": -2010, "msg": "Duplicate order sent."})),
            Sent::Unknown,
        ),
        (
            ok_resp(
                400,
                json!({"code": -1013, "msg": "Filter failure: LOT_SIZE"}),
            ),
            Sent::Rejected {
                code: "-1013".into(),
            },
        ),
        (
            ok_resp(
                400,
                json!({"code": -1021, "msg": "Timestamp for this request is outside of the recvWindow."}),
            ),
            Sent::Rejected {
                code: "-1021".into(),
            },
        ),
        (
            ok_resp(
                401,
                json!({"code": -2015, "msg": "Invalid API-key, IP, or permissions for action."}),
            ),
            Sent::Rejected {
                code: "-2015".into(),
            },
        ),
        (
            ok_resp(
                400,
                json!({"code": -1007, "msg": "Timeout waiting for response from backend server."}),
            ),
            Sent::Unknown,
        ),
        (
            ok_resp(400, json!({"code": -1015, "msg": "Too many new orders."})),
            Sent::Unknown,
        ),
        (
            ok_resp(429, json!({"code": -1003, "msg": "Too many requests"})),
            Sent::Unknown,
        ),
        (
            ok_resp(403, json!({"code": -2010, "msg": "x"})),
            Sent::Unknown,
        ),
        (
            ok_resp(503, json!({"code": -1001, "msg": "Internal error"})),
            Sent::Unknown,
        ),
        (
            Ok(HttpResponse {
                status: 400,
                headers: vec![],
                body: b"<html>".to_vec(),
            }),
            Sent::Unknown,
        ),
        (Err(HttpError::MaybeSent("timeout".into())), Sent::Unknown),
        (
            Err(HttpError::NotSent("refused".into())),
            Sent::NotSent {
                reason: "refused".into(),
            },
        ),
    ];
    for (i, (resp, want)) in cases.into_iter().enumerate() {
        assert_eq!(sent_of(resp), want, "case {i}");
    }
}

/// FORMATS §23.4, §52.6: status by symbol + origClientOrderId; only -2013 is NotFound.
#[tokio::test]
async fn order_status_mapping() {
    let found = |status: &str| {
        reply(
            200,
            json!({"symbol": "BTCUSDT", "orderId": 77, "clientOrderId": CID, "status": status}),
        )
    };
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![
            found("FILLED"),
            found("EXPIRED"),
            found("NEW"),
            found("REJECTED"),
            err(-2013, "Order does not exist."), // spot
            err(-2013, "Order does not exist."), // cross margin
            found("WEIRD"),
            reply(
                200,
                json!({"orderId": 77, "clientOrderId": "other", "status": "FILLED"}),
            ),
            err(-2015, "Invalid API-key, IP, or permissions for action."),
            reply(502, json!({})),
            Err(HttpError::MaybeSent("t".into())),
        ]),
    );
    let a = adapter(&kms, &http);
    let acct = account(KeyKind::Hmac);
    let mut r = vec![];
    let st = |s: OrderState| {
        Ok(OrderStatus::Found {
            exchange_order_id: "77".into(),
            state: s,
        })
    };
    assert_eq!(
        a.order_status(&acct, "spot:BTCUSDT", CID, &mut r).await,
        st(OrderState::Filled)
    );
    assert_eq!(
        a.order_status(&acct, "spot:BTCUSDT", CID, &mut r).await,
        st(OrderState::Closed)
    );
    assert_eq!(
        a.order_status(&acct, "spot:BTCUSDT", CID, &mut r).await,
        st(OrderState::Open)
    );
    assert_eq!(
        a.order_status(&acct, "spot:BTCUSDT", CID, &mut r).await,
        st(OrderState::Rejected {
            code: "REJECTED".into()
        })
    );
    assert_eq!(
        a.order_status(&acct, "spot:BTCUSDT", CID, &mut r).await,
        Ok(OrderStatus::NotFound)
    );
    assert!(matches!(
        a.order_status(&acct, "spot:BTCUSDT", CID, &mut r).await,
        Err(AdapterError::Protocol(_))
    ));
    assert!(matches!(
        a.order_status(&acct, "spot:BTCUSDT", CID, &mut r).await,
        Err(AdapterError::Protocol(_))
    ));
    assert!(matches!(
        a.order_status(&acct, "spot:BTCUSDT", CID, &mut r).await,
        Err(AdapterError::Exchange { .. })
    ));
    assert!(matches!(
        a.order_status(&acct, "spot:BTCUSDT", CID, &mut r).await,
        Err(AdapterError::ExchangeUnavailable(_))
    ));
    assert!(matches!(
        a.order_status(&acct, "spot:BTCUSDT", CID, &mut r).await,
        Err(AdapterError::ExchangeUnavailable(_))
    ));
    assert!(matches!(
        a.order_status(&acct, "spot:BTCUSDT", "nope", &mut r).await,
        Err(AdapterError::Malformed(_))
    ));
    let q = format!("symbol=BTCUSDT&origClientOrderId={CID}&recvWindow=5000&timestamp={NOW}");
    assert_eq!(
        http.sent()[0].url,
        format!(
            "https://binance.test/api/v3/order?{q}&signature={}",
            hmac_hex(&q)
        )
    );
    assert_eq!(r.len(), 11);
}

/// FORMATS §56.6, §61.7: spot reference is the last trade; a spot server trades only spot; spot
/// refuses leverage > 1 and reduce-only.
#[tokio::test]
async fn reference_price_and_refusals() {
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![
            reply(200, json!({"symbol": "BTCUSDT", "price": "64000.12000000"})),
            Err(HttpError::NotSent("down".into())),
            exchange_info("0.01", "0.00001", "0.00001", "USDT", "TRADING"),
        ]),
    );
    let a = adapter(&kms, &http);
    assert_eq!(
        a.reference_price("spot:BTCUSDT").await.unwrap(),
        D::new(6400012000000, 8)
    );
    assert!(matches!(
        a.reference_price("spot:BTCUSDT").await,
        Err(AdapterError::ExchangeUnavailable(_))
    ));
    assert_eq!(
        http.sent()[0].url,
        "https://binance.test/api/v3/ticker/price?symbol=BTCUSDT"
    );
    for (o, why) in [
        (
            order("usdm:BTCUSDT", "buy", "market", "0.001", None, None, false),
            "usdm at a spot server",
        ),
        (
            order(
                "spot:BTCUSDT",
                "buy",
                "market",
                "0.001",
                None,
                Some("3"),
                false,
            ),
            "spot leverage",
        ),
        (
            order("spot:BTCUSDT", "sell", "market", "0.001", None, None, true),
            "spot reduce-only",
        ),
        (
            order(
                "spot:BTCUSDT",
                "sell",
                "market",
                "0.000015",
                None,
                None,
                false,
            ),
            "off the step",
        ),
    ] {
        assert!(
            matches!(
                a.plan(&o, D::from(64000), None).await,
                Err(AdapterError::Malformed(_))
            ),
            "{why}"
        );
    }
}

/// FORMATS §57.5: zero (disabled) rules and non-trading symbols are refused.
#[tokio::test]
async fn bad_exchange_info_is_refused() {
    for (reply, why) in [
        (
            exchange_info("0.00000000", "0.00001", "0.00001", "USDT", "TRADING"),
            "tick rule disabled",
        ),
        (
            exchange_info("0.01", "0.00000000", "0.00001", "USDT", "TRADING"),
            "step disabled",
        ),
        (
            exchange_info("0.01", "0.00001", "0.00001", "USDT", "BREAK"),
            "not trading",
        ),
        (reply(200, json!({"symbols": []})), "unknown symbol"),
        (
            reply(400, json!({"code": -1121, "msg": "Invalid symbol."})),
            "exchange says invalid",
        ),
    ] {
        let (kms, http) = (FakeKms::default(), Script::new(vec![reply]));
        let r = adapter(&kms, &http)
            .plan(
                &order("spot:BTCUSDT", "buy", "market", "0.001", None, None, false),
                D::from(64000),
                None,
            )
            .await;
        assert!(r.is_err(), "{why}: {r:?}");
    }
}

/// Test review pass on 5e757f3: the send / status / key-check / exchangeInfo / signing edges the
/// first tests leave out.
mod review_gaps {
    use super::*;
    use aws_lc_rs::signature::{self, KeyPair, UnparsedPublicKey};
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use box_ex_binance::{DEFINITE_REFUSALS, NO_SUCH_ORDER};
    use box_ex_core::adapter::OrderPlan;
    use box_ex_core::{Instrument, Prepared};

    /// A check on one order-status answer.
    type StatusCheck = fn(&Result<OrderStatus, AdapterError>) -> bool;
    /// A pasted key: kind, PKCS#8, public key, and the algorithm that verifies its signatures.
    type PastedKey = (
        KeyKind,
        Vec<u8>,
        Vec<u8>,
        &'static dyn signature::VerificationAlgorithm,
    );

    fn raw(status: u16, b: &[u8]) -> Reply {
        Ok(HttpResponse {
            status,
            headers: vec![],
            body: b.to_vec(),
        })
    }

    fn dd(s: &str) -> D {
        s.parse().unwrap()
    }

    fn spot() -> Instrument {
        Instrument::parse("spot:BTCUSDT", &["spot"]).unwrap()
    }

    fn good_info() -> Reply {
        exchange_info("0.01", "0.00001", "0.00001", "USDT", "TRADING")
    }

    fn market_buy() -> pb_formats::order::OrderRequest {
        order("spot:BTCUSDT", "buy", "market", "0.001", None, None, false)
    }

    /// A market plan for 0.001 BTCUSDT, read through `a` (one exchangeInfo reply scripted).
    async fn plan_with<K: KmsSigner, H: ExchangeHttp>(a: &Binance<K, H>) -> OrderPlan {
        a.plan(&market_buy(), D::from(64000), None).await.unwrap()
    }

    /// The signed query string of a request (everything between `?` and `&signature=`) and the
    /// signature as it appears in the URL.
    fn split_signed(url: &str) -> (&str, &str) {
        let (_, q) = url.split_once('?').unwrap();
        q.rsplit_once("&signature=").unwrap()
    }

    /// Never called: asymmetric pasted keys sign in memory (FORMATS §52.2).
    struct NoKms;
    impl KmsSigner for &NoKms {
        async fn generate_mac(
            &self,
            _: &str,
            _: MacAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            panic!("no KMS call expected")
        }
        async fn sign(
            &self,
            _: &str,
            _: SignAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            panic!("no KMS call expected")
        }
    }

    fn receipt(n: u8, answered: bool) -> KmsReceipt {
        KmsReceipt {
            op: KmsOp::Sign,
            aws_request_id: if answered {
                format!("rid-{n}")
            } else {
                String::new()
            },
            client_nonce: format!("{n:032x}"),
        }
    }

    /// Records what KMS was asked to sign, with which algorithm.
    #[derive(Default)]
    struct RecKms(Mutex<Vec<(Option<SignAlg>, Vec<u8>)>>);
    impl KmsSigner for &RecKms {
        async fn generate_mac(
            &self,
            _: &str,
            alg: MacAlg,
            m: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            assert_eq!(alg, MacAlg::HmacSha256);
            self.0.lock().unwrap().push((None, m.to_vec()));
            let mac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, SECRET), m);
            Ok((mac.as_ref().to_vec(), receipt(1, true)))
        }
        async fn sign(
            &self,
            _: &str,
            alg: SignAlg,
            m: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            self.0.lock().unwrap().push((Some(alg), m.to_vec()));
            Ok((vec![0xfb, 0xff, 0xbf, 0x01], receipt(2, true)))
        }
    }

    /// Answers every call with the next scripted KMS error.
    struct FailKms(Mutex<VecDeque<KmsError>>);
    impl KmsSigner for &FailKms {
        async fn generate_mac(
            &self,
            _: &str,
            _: MacAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            Err(self.0.lock().unwrap().pop_front().unwrap())
        }
        async fn sign(
            &self,
            _: &str,
            _: SignAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            Err(self.0.lock().unwrap().pop_front().unwrap())
        }
    }

    /// FORMATS §23.4, §57.3: the send mapping per status, code shape and body shape. Rejected only for
    /// a parsed numeric code on the list under a plain 4xx; everything else that came back is Unknown.
    #[test]
    fn send_mapping_edges() {
        let rejected = |c: &str| Sent::Rejected { code: c.into() };
        let insufficient = "Account has insufficient balance for requested action.";
        let cases: Vec<(&str, Reply, Sent)> = vec![
            (
                "418 IP ban",
                reply(
                    418,
                    json!({"code": -1003, "msg": "Way too many requests; IP banned."}),
                ),
                Sent::Unknown,
            ),
            (
                "429 with a listed code",
                reply(429, json!({"code": -2010, "msg": insufficient})),
                Sent::Unknown,
            ),
            (
                "500 with a listed code",
                reply(500, json!({"code": -2010, "msg": insufficient})),
                Sent::Unknown,
            ),
            ("302", reply(302, json!({})), Sent::Unknown),
            (
                "unlisted 4xx code",
                err(-1099, "Not found, unauthenticated, or unauthorized."),
                Sent::Unknown,
            ),
            (
                "cancel-only code on a create",
                err(-2011, "Unknown order sent."),
                Sent::Unknown,
            ),
            (
                "no-such-order code on a create",
                err(-2013, "Order does not exist."),
                Sent::Unknown,
            ),
            (
                "server busy",
                err(-1008, "Server is currently overloaded."),
                Sent::Unknown,
            ),
            (
                "code as a string",
                reply(400, json!({"code": "-2010", "msg": insufficient})),
                Sent::Unknown,
            ),
            (
                "no code",
                reply(400, json!({"msg": insufficient})),
                Sent::Unknown,
            ),
            (
                "array body",
                reply(400, json!([{"code": -2010, "msg": insufficient}])),
                Sent::Unknown,
            ),
            ("empty 4xx body", raw(400, b""), Sent::Unknown),
            (
                "-2014 key format",
                reply(
                    401,
                    json!({"code": -2014, "msg": "API-key format invalid."}),
                ),
                rejected("-2014"),
            ),
            (
                "-1022 signature",
                err(-1022, "Signature for this request is not valid."),
                rejected("-1022"),
            ),
            (
                "-1121 symbol",
                err(-1121, "Invalid symbol."),
                rejected("-1121"),
            ),
            // 9715300: any -2010 mentioning a duplicate, however worded, is Unknown (the order may
            // be live); other -2010 texts stay definite.
            (
                "duplicate, lower case",
                err(-2010, "duplicate order sent."),
                Sent::Unknown,
            ),
            (
                "duplicate, reworded",
                err(-2010, "Order rejected: DUPLICATE newClientOrderId"),
                Sent::Unknown,
            ),
            (
                "duplicate after control characters",
                err(-2010, "\n\tDuplicate order sent."),
                Sent::Unknown,
            ),
            (
                "-2010 market closed",
                err(-2010, "Market is closed."),
                rejected("-2010"),
            ),
            (
                "orderId as a string",
                reply(
                    200,
                    json!({"symbol": "BTCUSDT", "orderId": "8389765", "clientOrderId": CID}),
                ),
                Sent::Accepted {
                    exchange_order_id: "8389765".into(),
                },
            ),
            (
                "orderId above i64",
                reply(200, json!({"orderId": 18_446_744_073_709_551_615u64})),
                Sent::Accepted {
                    exchange_order_id: "18446744073709551615".into(),
                },
            ),
            (
                "orderId empty",
                reply(200, json!({"orderId": ""})),
                Sent::Unknown,
            ),
            (
                "orderId null",
                reply(200, json!({"orderId": null})),
                Sent::Unknown,
            ),
            (
                "orderId object",
                reply(200, json!({"orderId": {}})),
                Sent::Unknown,
            ),
            (
                "error body under 200",
                reply(200, json!({"code": -2010, "msg": insufficient})),
                Sent::Unknown,
            ),
            ("200 not JSON", raw(200, b"OK"), Sent::Unknown),
        ];
        for (why, resp, want) in cases {
            assert_eq!(sent_of(resp), want, "{why}");
        }
    }

    /// FORMATS §57.3: codes whose outcome is unknown (timeouts, rate limits, server errors, codes that
    /// point at an existing order) are never on the definite-refusal list; no duplicates.
    #[test]
    fn unknown_outcome_codes_are_never_definite_refusals() {
        for c in [
            0,
            -1000,
            -1001,
            -1003,
            -1006,
            -1007,
            -1008,
            -1015,
            -1099,
            -2011,
            NO_SUCH_ORDER,
            -2026,
        ] {
            assert!(!DEFINITE_REFUSALS.contains(&c), "{c}");
        }
        let mut sorted = DEFINITE_REFUSALS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), DEFINITE_REFUSALS.len(), "no duplicates");
    }

    /// FORMATS §23.4, §52.6: every Binance order status maps to a state.
    #[tokio::test]
    async fn order_status_maps_every_binance_status() {
        let cases = [
            ("NEW", OrderState::Open),
            ("PARTIALLY_FILLED", OrderState::Open),
            ("PENDING_NEW", OrderState::Open),
            ("PENDING_CANCEL", OrderState::Open),
            ("FILLED", OrderState::Filled),
            ("CANCELED", OrderState::Closed),
            ("EXPIRED", OrderState::Closed),
            ("EXPIRED_IN_MATCH", OrderState::Closed),
            (
                "REJECTED",
                OrderState::Rejected {
                    code: "REJECTED".into(),
                },
            ),
        ];
        let http = Script::new(
            cases
                .iter()
                .map(|(s, _)| {
                    reply(
                        200,
                        json!({"symbol": "BTCUSDT", "orderId": 5, "clientOrderId": CID, "status": s}),
                    )
                })
                .collect(),
        );
        let kms = FakeKms::default();
        let a = adapter(&kms, &http);
        for (s, want) in cases {
            assert_eq!(
                a.order_status(&account(KeyKind::Hmac), "spot:BTCUSDT", CID, &mut vec![])
                    .await,
                Ok(OrderStatus::Found {
                    exchange_order_id: "5".into(),
                    state: want
                }),
                "{s}"
            );
        }
    }

    /// FORMATS §23.4: only Binance's own -2013 under a plain 4xx is NotFound. Other codes, rate limits,
    /// WAF, 5xx, unparsable codes and answers about another order are errors, never NotFound; bad
    /// inputs are refused before anything is signed or sent.
    #[tokio::test]
    async fn order_status_answer_shapes() {
        let found = |extra: Value| {
            let mut v = json!({"symbol": "BTCUSDT", "orderId": 5, "clientOrderId": CID, "status": "FILLED"});
            for (k, x) in extra.as_object().unwrap() {
                if x.is_null() {
                    v.as_object_mut().unwrap().remove(k);
                } else {
                    v[k] = x.clone();
                }
            }
            reply(200, v)
        };
        let dne = json!({"code": NO_SUCH_ORDER, "msg": "Order does not exist."});
        let cases: Vec<(&str, Reply, StatusCheck)> = vec![
            (
                "-2013 under 400",
                err(NO_SUCH_ORDER, "Order does not exist."),
                |r| *r == Ok(OrderStatus::NotFound),
            ),
            (
                "-2011 is not NotFound",
                err(-2011, "Unknown order sent."),
                |r| matches!(r, Err(AdapterError::Exchange { code, .. }) if code == "-2011"),
            ),
            ("-2013 under 429", reply(429, dne.clone()), |r| {
                matches!(r, Err(AdapterError::ExchangeUnavailable(_)))
            }),
            ("-2013 under 418", reply(418, dne.clone()), |r| {
                matches!(r, Err(AdapterError::ExchangeUnavailable(_)))
            }),
            ("-2013 under 403", reply(403, dne.clone()), |r| {
                matches!(r, Err(AdapterError::ExchangeUnavailable(_)))
            }),
            ("-2013 under 503", reply(503, dne.clone()), |r| {
                matches!(r, Err(AdapterError::ExchangeUnavailable(_)))
            }),
            (
                "code as a string",
                reply(
                    400,
                    json!({"code": "-2013", "msg": "Order does not exist."}),
                ),
                |r| matches!(r, Err(AdapterError::ExchangeUnavailable(_))),
            ),
            ("4xx HTML", raw(400, b"<html>"), |r| {
                matches!(r, Err(AdapterError::ExchangeUnavailable(_)))
            }),
            ("200 HTML", raw(200, b"<html>"), |r| {
                matches!(r, Err(AdapterError::Protocol(_)))
            }),
            (
                "no clientOrderId",
                found(json!({"clientOrderId": null})),
                |r| matches!(r, Err(AdapterError::Protocol(_))),
            ),
            (
                "clientOrderId in capitals",
                found(json!({"clientOrderId": CID.to_uppercase()})),
                |r| matches!(r, Err(AdapterError::Protocol(_))),
            ),
            ("no orderId", found(json!({"orderId": null})), |r| {
                matches!(r, Err(AdapterError::Protocol(_)))
            }),
            ("no status", found(json!({"status": null})), |r| {
                matches!(r, Err(AdapterError::Protocol(_)))
            }),
            (
                "status in lower case",
                found(json!({"status": "filled"})),
                |r| matches!(r, Err(AdapterError::Protocol(_))),
            ),
            ("not sent", Err(HttpError::NotSent("dns".into())), |r| {
                matches!(r, Err(AdapterError::ExchangeUnavailable(_)))
            }),
        ];
        // The first case is asked twice: on spot and on cross margin.
        let n = cases.len() + 1;
        let (mut replies, checks): (Vec<_>, Vec<_>) =
            cases.into_iter().map(|(w, r, c)| (r, (w, c))).unzip();
        replies.insert(1, err(NO_SUCH_ORDER, "Order does not exist."));
        let (kms, http) = (FakeKms::default(), Script::new(replies));
        let a = adapter(&kms, &http);
        let mut receipts = vec![];
        for (why, ok) in checks {
            let r = a
                .order_status(&account(KeyKind::Hmac), "spot:BTCUSDT", CID, &mut receipts)
                .await;
            assert!(ok(&r), "{why}: {r:?}");
        }
        for (sym, cid) in [
            ("spot:BTCUSDT", CID.to_uppercase()),
            ("spot:BTCUSDT", CID[..31].to_string()),
            ("spot:BTCUSDT", format!("{CID}0")),
            ("spot:BTCUSDT", format!("{}&x=1", &CID[..28])),
            ("usdm:BTCUSDT", CID.to_string()),
            ("BTCUSDT", CID.to_string()),
            ("spot:BTC/USDT", CID.to_string()),
        ] {
            assert!(
                matches!(
                    a.order_status(&account(KeyKind::Hmac), sym, &cid, &mut receipts)
                        .await,
                    Err(AdapterError::Malformed(_))
                ),
                "{sym} {cid}"
            );
        }
        assert_eq!(http.sent().len(), n, "refused inputs send nothing");
        assert_eq!(receipts.len(), n, "one KMS receipt per signed query");
    }

    /// FORMATS §52.7: apiRestrictions shapes. Required flags that are not booleans are errors; any other
    /// enable*/permits* flag that is not `false` (null, 0, "false", objects) is not trade-only.
    #[test]
    fn key_verification_shapes() {
        let base = json!({
            "ipRestrict": true, "enableReading": true, "enableWithdrawals": false,
            "enableInternalTransfer": false, "enableMargin": false, "enableFutures": false,
            "permitsUniversalTransfer": false, "enableVanillaOptions": false,
            "enableSpotAndMarginTrading": true, "enablePortfolioMarginTrading": false,
            "createTime": 1, "tradingAuthorityExpirationTime": 2
        });
        let set = |k: &str, v: Value| {
            let mut x = base.clone();
            x[k] = v;
            key_verification(&x, 1)
        };
        let ok = key_verification(&base, 1).unwrap();
        assert!(ok.trade_only && ok.withdrawals_disabled && ok.ip_restricted == Some(true));
        for (k, v) in [
            ("enableWithdrawals", json!("false")),
            ("enableWithdrawals", json!(0)),
            ("enableWithdrawals", Value::Null),
            ("enableSpotAndMarginTrading", json!("true")),
            ("enableSpotAndMarginTrading", json!(1)),
            ("ipRestrict", json!(1)),
            ("ipRestrict", json!("true")),
        ] {
            assert!(
                matches!(set(k, v.clone()), Err(AdapterError::Protocol(_))),
                "{k} = {v}"
            );
        }
        for k in [
            "enableMargin",
            "permitsUniversalTransfer",
            "enablePortfolioMarginTrading",
            "enableVanillaOptions",
        ] {
            for v in [
                Value::Null,
                json!(0),
                json!("false"),
                json!({}),
                json!([]),
                json!(true),
            ] {
                assert!(!set(k, v.clone()).unwrap().trade_only, "{k} = {v}");
            }
        }
        // Withdrawals on, trading off: neither trade-only nor withdrawals off.
        let mut w = base.clone();
        w["enableWithdrawals"] = json!(true);
        w["enableSpotAndMarginTrading"] = json!(false);
        let v = key_verification(&w, 1).unwrap();
        assert!(!v.trade_only && !v.withdrawals_disabled);
        for bad in [json!([]), Value::Null, json!("ok"), json!({})] {
            assert!(
                matches!(key_verification(&bad, 1), Err(AdapterError::Protocol(_))),
                "{bad}"
            );
        }
    }

    /// FORMATS §52.7, §55.2: a key check that cannot be read is an error, never a verification; a
    /// pasted secret makes no KMS call; every attempt is a signed GET with the API key header.
    #[tokio::test]
    async fn check_key_errors_are_never_a_verification() {
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![
                reply(
                    401,
                    json!({"code": -2015, "msg": "Invalid API-key, IP, or permissions for action."}),
                ),
                err(
                    -1022,
                    &format!(
                        "Signature for this request is not valid.\r\n\u{1b}[0m{}",
                        "x".repeat(300)
                    ),
                ),
                reply(503, json!({})),
                reply(429, json!({"code": -1003, "msg": "Too many requests."})),
                reply(418, json!({"code": -1003, "msg": "IP banned."})),
                raw(403, b"<html>WAF</html>"),
                Err(HttpError::NotSent("dns".into())),
                Err(HttpError::MaybeSent("timeout".into())),
                raw(200, b"<html>"),
                reply(200, json!([])),
            ]),
        );
        let a = adapter(&kms, &http);
        let mut r = vec![];
        let mut ask = Vec::new();
        for _ in 0..10 {
            ask.push(a.check_key(&plain_account(), 1, &mut r).await);
        }
        assert!(matches!(&ask[0], Err(AdapterError::Exchange { code, .. }) if code == "-2015"));
        match &ask[1] {
            // 9715300: control characters dropped, then capped at 200 characters.
            Err(AdapterError::Exchange { code, message }) => {
                assert_eq!(code, "-1022");
                assert!(!message.chars().any(char::is_control), "{message:?}");
                assert!(
                    message.starts_with("Signature for this request is not valid.[0mxxx"),
                    "{message:?}"
                );
                assert_eq!(message.chars().count(), 200);
            }
            other => panic!("{other:?}"),
        }
        for (i, x) in ask[2..8].iter().enumerate() {
            assert!(
                matches!(x, Err(AdapterError::ExchangeUnavailable(_))),
                "{i}: {x:?}"
            );
        }
        for x in &ask[8..] {
            assert!(matches!(x, Err(AdapterError::Protocol(_))), "{x:?}");
        }
        assert!(r.is_empty() && *kms.0.lock().unwrap() == 0);
        for req in http.sent() {
            assert_eq!((req.method.as_str(), req.body.len()), ("GET", 0));
            assert_eq!(
                req.headers,
                vec![("X-MBX-APIKEY".to_string(), "test-api-key".to_string())]
            );
        }
    }

    /// FORMATS §57.5: exchangeInfo shapes that must refuse rather than switch a check off.
    #[tokio::test]
    async fn more_bad_exchange_info_is_refused() {
        let base = json!({
            "symbol": "BTCUSDT", "status": "TRADING", "quoteAsset": "USDT",
            "filters": [
                {"filterType": "PRICE_FILTER", "tickSize": "0.01000000"},
                {"filterType": "LOT_SIZE", "minQty": "0.00001000", "stepSize": "0.00001000"},
            ],
        });
        let with = |path: &[&str], v: Value| {
            let mut s = base.clone();
            let mut at = &mut s;
            for p in &path[..path.len() - 1] {
                at = match p.parse::<usize>() {
                    Ok(i) => &mut at[i],
                    Err(_) => &mut at[*p],
                };
            }
            let last = path[path.len() - 1];
            if v.is_null() {
                at.as_object_mut().unwrap().remove(last);
            } else {
                at[last] = v;
            }
            reply(200, json!({"symbols": [s]}))
        };
        let refusals: Vec<(&str, Reply)> = vec![
            ("no filters", with(&["filters"], Value::Null)),
            ("filters not a list", with(&["filters"], json!({}))),
            (
                "no PRICE_FILTER",
                with(&["filters", "0", "filterType"], json!("PERCENT_PRICE")),
            ),
            (
                "no LOT_SIZE",
                with(&["filters", "1", "filterType"], json!("MARKET_LOT_SIZE")),
            ),
            (
                "numeric tickSize",
                with(&["filters", "0", "tickSize"], json!(0.01)),
            ),
            (
                "no stepSize",
                with(&["filters", "1", "stepSize"], Value::Null),
            ),
            ("no minQty", with(&["filters", "1", "minQty"], Value::Null)),
            (
                "minQty disabled (0)",
                with(&["filters", "1", "minQty"], json!("0.00000000")),
            ),
            (
                "negative tick",
                with(&["filters", "0", "tickSize"], json!("-0.01")),
            ),
            (
                "exponent tick",
                with(&["filters", "0", "tickSize"], json!("1e-2")),
            ),
            ("no status", with(&["status"], Value::Null)),
            ("status in lower case", with(&["status"], json!("trading"))),
            ("symbol in lower case", with(&["symbol"], json!("btcusdt"))),
            ("another symbol only", with(&["symbol"], json!("ETHUSDT"))),
            ("no symbols", reply(200, json!({}))),
            ("symbols not a list", reply(200, json!({"symbols": {}}))),
            ("not JSON", raw(200, b"<html>")),
        ];
        for (why, r) in refusals {
            let (kms, http) = (FakeKms::default(), Script::new(vec![r]));
            let got = adapter(&kms, &http).rules(&spot()).await;
            assert!(
                matches!(
                    got,
                    Err(AdapterError::Protocol(_)) | Err(AdapterError::Malformed(_))
                ),
                "{why}: {got:?}"
            );
        }
        for r in [reply(503, json!({})), reply(429, json!({"code": -1003}))] {
            let (kms, http) = (FakeKms::default(), Script::new(vec![r]));
            assert!(matches!(
                adapter(&kms, &http).rules(&spot()).await,
                Err(AdapterError::ExchangeUnavailable(_))
            ));
        }
    }

    /// FORMATS §57.5: rules are read once per symbol and cached; failed or refused reads are not
    /// cached; the read is a public GET (no API key); the right symbol is picked from a list.
    #[tokio::test]
    async fn rules_cache_and_failed_reads() {
        let both = reply(
            200,
            json!({"symbols": [
                {"symbol": "ETHUSDT", "status": "TRADING", "quoteAsset": "USDT", "filters": [
                    {"filterType": "PRICE_FILTER", "tickSize": "0.10000000"},
                    {"filterType": "LOT_SIZE", "minQty": "0.00100000", "stepSize": "0.00100000"}]},
                {"symbol": "BTCUSDT", "status": "TRADING", "quoteAsset": "USDC", "filters": [
                    {"filterType": "NOTIONAL", "minNotional": "5.00000000"},
                    {"filterType": "LOT_SIZE", "minQty": "0.00002000", "stepSize": "0.00001000", "maxQty": "9000"},
                    {"filterType": "PRICE_FILTER", "minPrice": "0.01000000", "tickSize": "0.01000000"}]},
            ]}),
        );
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![
                Err(HttpError::NotSent("down".into())),
                reply(503, json!({})),
                exchange_info("0.01", "0.00001", "0.00001", "USDT", "HALT"),
                both,
                exchange_info("0.01", "0.00001", "0.00001", "USDT", "TRADING"),
            ]),
        );
        let a = adapter(&kms, &http);
        assert!(matches!(
            a.rules(&spot()).await,
            Err(AdapterError::ExchangeUnavailable(_))
        ));
        assert!(matches!(
            a.rules(&spot()).await,
            Err(AdapterError::ExchangeUnavailable(_))
        ));
        assert!(matches!(
            a.rules(&spot()).await,
            Err(AdapterError::Malformed(_))
        ));
        let want = box_ex_core::InstrumentRules {
            tick: dd("0.01"),
            lot_step: dd("0.00001"),
            min_qty: dd("0.00002"),
            kind: box_ex_core::ContractKind::Linear {
                quote: "USDC".into(),
            },
            leverage: box_ex_core::LeverageMode::Spot,
        };
        assert_eq!(a.rules(&spot()).await.unwrap(), want);
        assert_eq!(a.rules(&spot()).await.unwrap(), want, "cached");
        assert!(a.plan(&market_buy(), D::from(64000), None).await.is_ok());
        assert_eq!(http.sent().len(), 4, "one successful read, then the cache");
        // Another symbol is its own read (the 5th reply lists only BTCUSDT: ETHUSDT is unknown).
        let eth = Instrument::parse("spot:ETHUSDT", &["spot"]).unwrap();
        assert!(matches!(
            a.rules(&eth).await,
            Err(AdapterError::Malformed(_))
        ));
        let sent = http.sent();
        assert_eq!(sent.len(), 5);
        for (i, r) in sent.iter().enumerate() {
            let sym = if i == 4 { "ETHUSDT" } else { "BTCUSDT" };
            assert_eq!(
                r.url,
                format!("https://binance.test/api/v3/exchangeInfo?symbol={sym}")
            );
            assert!(r.method == "GET" && r.headers.is_empty() && r.body.is_empty());
        }
    }

    /// FORMATS §56.6: reference-price answers that are not one positive plain decimal for our symbol
    /// are errors (never a made-up price); categories other than spot are refused before any request.
    #[tokio::test]
    async fn reference_price_errors() {
        let t = |v: Value| reply(200, v);
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![
                t(json!({"symbol": "ETHUSDT", "price": "1.00000000"})),
                t(json!({"symbol": "BTCUSDT"})),
                t(json!({"symbol": "BTCUSDT", "price": 64000})),
                t(json!({"symbol": "BTCUSDT", "price": "0.00000000"})),
                t(json!({"symbol": "BTCUSDT", "price": "-1"})),
                t(json!({"symbol": "BTCUSDT", "price": "6.4e4"})),
                t(json!([{"symbol": "BTCUSDT", "price": "64000"}])),
                raw(200, b"<html>"),
                err(-1121, "Invalid symbol."),
                reply(429, json!({"code": -1003, "msg": "Too many requests."})),
                reply(418, json!({"code": -1003, "msg": "IP banned."})),
            ]),
        );
        let a = adapter(&kms, &http);
        for i in 0..8 {
            let r = a.reference_price("spot:BTCUSDT").await;
            assert!(matches!(r, Err(AdapterError::Protocol(_))), "{i}: {r:?}");
        }
        assert!(
            matches!(a.reference_price("spot:BTCUSDT").await, Err(AdapterError::Exchange { code, .. }) if code == "-1121")
        );
        for _ in 0..2 {
            assert!(matches!(
                a.reference_price("spot:BTCUSDT").await,
                Err(AdapterError::ExchangeUnavailable(_))
            ));
        }
        for sym in ["usdm:BTCUSDT", "BTCUSDT", "spot:BTC/USDT", "spot:"] {
            assert!(
                matches!(
                    a.reference_price(sym).await,
                    Err(AdapterError::Malformed(_))
                ),
                "{sym}"
            );
        }
        let sent = http.sent();
        assert_eq!(sent.len(), 11, "refused symbols send nothing");
        assert!(sent
            .iter()
            .all(|r| r.headers.is_empty() && r.method == "GET"));
    }

    /// FORMATS §57.3 (Go reference H1 analogue): a plan built elsewhere with leverage, reduce-only or a
    /// non-spot category, or with a symbol / client order id that would inject parameters into the
    /// signed query string (9715300), is refused by prepare before anything is signed.
    #[tokio::test]
    async fn prepare_refuses_leverage_reduce_only_and_other_categories() {
        let (kms, http) = (FakeKms::default(), Script::new(vec![good_info()]));
        let a = adapter(&kms, &http);
        let plan = plan_with(&a).await;
        let mut lev = plan.clone();
        lev.set_leverage = Some(D::ONE);
        let mut ro = plan.clone();
        ro.reduce_only = true;
        let mut usdm = plan.clone();
        usdm.instrument.category = "usdm".into();
        let mut sym = plan.clone();
        sym.instrument.native = "BTCUSDT&side=SELL".into();
        let mut empty_sym = plan.clone();
        empty_sym.instrument.native = String::new();
        let mut cid_inject = plan.clone();
        cid_inject.client_order_id = format!("{}&price=1", &CID[..24]);
        assert_eq!(cid_inject.client_order_id.len(), 32);
        let mut cid_upper = plan.clone();
        cid_upper.client_order_id = CID.to_uppercase();
        let mut cid_short = plan.clone();
        cid_short.client_order_id = CID[..31].into();
        let mut receipts = vec![];
        for (p, why) in [
            (lev, "leverage"),
            (ro, "reduce-only"),
            (usdm, "usdm"),
            (sym, "symbol with '&'"),
            (empty_sym, "empty symbol"),
            (cid_inject, "client order id with '&'"),
            (cid_upper, "client order id in capitals"),
            (cid_short, "client order id of 31"),
        ] {
            assert!(
                matches!(
                    a.prepare(&account(KeyKind::Hmac), &p, &mut receipts).await,
                    Err(AdapterError::Malformed(_))
                ),
                "{why}"
            );
        }
        assert!(
            receipts.is_empty() && *kms.0.lock().unwrap() == 0,
            "nothing signed"
        );
        assert!(a
            .prepare(&account(KeyKind::Hmac), &plan, &mut receipts)
            .await
            .is_ok());
    }

    /// send takes exactly one request: none or two are refused and nothing leaves.
    #[tokio::test]
    async fn send_takes_exactly_one_request() {
        let (kms, http) = (FakeKms::default(), Script::new(vec![good_info()]));
        let a = adapter(&kms, &http);
        let p = a
            .prepare(&account(KeyKind::Hmac), &plan_with(&a).await, &mut vec![])
            .await
            .unwrap();
        let bad = Sent::Rejected {
            code: "unexpected_request_count".into(),
        };
        for n in [0, 2] {
            let prepared = Prepared {
                client_order_id: CID.into(),
                requests: vec![p.requests[0].clone(); n],
            };
            assert_eq!(a.send(&prepared).await, bad, "{n} requests");
        }
        assert_eq!(http.sent().len(), 1, "only the exchangeInfo read left");
    }

    /// An order for another exchange, or with a request id that is not a UUIDv7, is refused before
    /// the rules are read.
    #[tokio::test]
    async fn plan_refuses_other_exchanges_and_bad_request_ids() {
        let (kms, http) = (FakeKms::default(), Script::new(vec![]));
        let a = adapter(&kms, &http);
        let mut other = market_buy();
        other.exchange = pb_formats::Exchange::Bybit;
        let mut bad_id = market_buy();
        bad_id.request_id = "not-a-uuid".into();
        for o in [other, bad_id] {
            assert!(matches!(
                a.plan(&o, D::from(64000), None).await,
                Err(AdapterError::Malformed(_))
            ));
        }
        assert!(http.sent().is_empty());
    }

    /// FORMATS §57 signing: KMS is asked to sign exactly the query string that goes out (recvWindow and
    /// timestamp last), with PKCS#1 v1.5 SHA-256 for RSA and Ed25519 for Ed25519 keys; HMAC keys use
    /// GenerateMac. One receipt per signed request.
    #[tokio::test]
    async fn kms_signs_exactly_the_query_with_the_kinds_algorithm() {
        let (fk, http) = (FakeKms::default(), Script::new(vec![good_info()]));
        let plan = plan_with(&adapter(&fk, &http)).await;
        for (kind, alg) in [
            (KeyKind::Hmac, None),
            (KeyKind::Rsa, Some(SignAlg::RsaPkcs1Sha256)),
            (KeyKind::Ed25519, Some(SignAlg::Ed25519)),
        ] {
            let kms = RecKms::default();
            let http = Script::new(vec![reply(
                200,
                json!({"symbol": "BTCUSDT", "orderId": 1, "clientOrderId": CID, "status": "NEW"}),
            )]);
            let a = Binance::new(&kms, &http, "https://binance.test")
                .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)));
            let mut receipts = vec![];
            let p = a
                .prepare(&account(kind), &plan, &mut receipts)
                .await
                .unwrap();
            a.order_status(&account(kind), "spot:BTCUSDT", CID, &mut receipts)
                .await
                .unwrap();
            let urls = [p.requests[0].url.clone(), http.sent()[0].url.clone()];
            let calls = kms.0.lock().unwrap().clone();
            assert_eq!((calls.len(), receipts.len()), (2, 2), "{kind:?}");
            for (url, (got_alg, msg)) in urls.iter().zip(calls) {
                let (query, sig) = split_signed(url);
                assert_eq!(got_alg, alg, "{kind:?}");
                assert_eq!(std::str::from_utf8(&msg).unwrap(), query, "{kind:?}");
                assert!(
                    query.ends_with(&format!("&recvWindow=5000&timestamp={NOW}")),
                    "{query}"
                );
                if kind == KeyKind::Hmac {
                    assert_eq!(sig, hmac_hex(query));
                }
            }
        }
    }

    /// FORMATS §52.2, §57: pasted RSA and Ed25519 keys sign in memory (no KMS call, no receipt); the
    /// base64 signature, percent-encoded in the URL, verifies with the public key over exactly the
    /// query string. A pasted ECDSA key is refused before anything leaves.
    #[tokio::test]
    async fn pasted_asymmetric_keys_sign_the_query_verifiably() {
        use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
        let (fk, http) = (FakeKms::default(), Script::new(vec![good_info()]));
        let plan = plan_with(&adapter(&fk, &http)).await;
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let ed_doc = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed = signature::Ed25519KeyPair::from_pkcs8(ed_doc.as_ref()).unwrap();
        let rsa = signature::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let rsa_der: Pkcs8V1Der = rsa.as_der().unwrap();
        let keys: [PastedKey; 2] = [
            (
                KeyKind::Ed25519,
                ed_doc.as_ref().to_vec(),
                ed.public_key().as_ref().to_vec(),
                &signature::ED25519,
            ),
            (
                KeyKind::Rsa,
                rsa_der.as_ref().to_vec(),
                rsa.public_key().as_ref().to_vec(),
                &signature::RSA_PKCS1_2048_8192_SHA256,
            ),
        ];
        for (kind, pkcs8, public, alg) in keys {
            let acct = Account {
                api_key: "test-api-key".into(),
                key: SigningKey::Plaintext(PlainKey::Private {
                    kind,
                    pkcs8: Zeroizing::new(pkcs8),
                }),
                passphrase: None,
            };
            let http = Script::new(vec![]);
            let a = Binance::new(&NoKms, &http, "https://binance.test")
                .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)));
            let mut receipts = vec![];
            let p = a.prepare(&acct, &plan, &mut receipts).await.unwrap();
            assert!(receipts.is_empty(), "{kind:?}");
            let (query, enc) = split_signed(&p.requests[0].url);
            assert!(
                !enc.contains(&['+', '/', '='][..]),
                "{kind:?}: percent-encoded: {enc}"
            );
            let sig = B64
                .decode(
                    enc.replace("%2B", "+")
                        .replace("%2F", "/")
                        .replace("%3D", "="),
                )
                .unwrap();
            UnparsedPublicKey::new(alg, &public)
                .verify(query.as_bytes(), &sig)
                .unwrap_or_else(|_| panic!("{kind:?}: signature over the query"));
        }
        let ecdsa = Account {
            api_key: "test-api-key".into(),
            key: SigningKey::Plaintext(PlainKey::Private {
                kind: KeyKind::EcdsaP256,
                pkcs8: Zeroizing::new(vec![0; 8]),
            }),
            passphrase: None,
        };
        let http = Script::new(vec![]);
        let a = Binance::new(&NoKms, &http, "https://binance.test")
            .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)));
        assert!(matches!(
            a.prepare(&ecdsa, &plan, &mut vec![]).await,
            Err(AdapterError::Malformed(_))
        ));
        assert!(matches!(
            a.check_key(&ecdsa, 1, &mut vec![]).await,
            Err(AdapterError::Malformed(_))
        ));
        assert!(matches!(
            a.order_status(&ecdsa, "spot:BTCUSDT", CID, &mut vec![])
                .await,
            Err(AdapterError::Malformed(_))
        ));
        assert!(http.sent().is_empty());
    }

    /// FORMATS §61.1: a KMS call whose answer was lost (or that AWS refused) stops the request and its
    /// receipt is kept; a call that never reached AWS leaves none. Nothing is sent.
    #[tokio::test]
    async fn kms_failures_stop_and_keep_the_receipt() {
        let (fk, http) = (FakeKms::default(), Script::new(vec![good_info()]));
        let plan = plan_with(&adapter(&fk, &http)).await;
        for kind in [KeyKind::Hmac, KeyKind::Ed25519] {
            let lost = KmsError::MaybeReached {
                receipt: receipt(7, false),
                reason: "timeout".into(),
            };
            let refused = KmsError::Failed {
                receipt: receipt(8, true),
                code: "AccessDeniedException".into(),
            };
            let unreached = KmsError::NotReached("connect".into());
            let kms = FailKms(Mutex::new(
                vec![lost.clone(), refused.clone(), unreached.clone()].into(),
            ));
            let http = Script::new(vec![]);
            let a = Binance::new(&kms, &http, "https://binance.test")
                .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)));
            let mut receipts = vec![];
            assert_eq!(
                a.prepare(&account(kind), &plan, &mut receipts).await,
                Err(AdapterError::Kms(lost)),
                "{kind:?}"
            );
            assert_eq!(
                a.check_key(&account(kind), 1, &mut receipts).await,
                Err(AdapterError::Kms(refused)),
                "{kind:?}"
            );
            assert_eq!(
                a.order_status(&account(kind), "spot:BTCUSDT", CID, &mut receipts)
                    .await,
                Err(AdapterError::Kms(unreached)),
                "{kind:?}"
            );
            assert_eq!(
                receipts,
                vec![receipt(7, false), receipt(8, true)],
                "{kind:?}"
            );
            assert!(http.sent().is_empty(), "{kind:?}");
        }
    }
}

/// Rules are read again, once, when an order does not fit the kept tick, lot step or minimum.
mod rules_reread {
    use super::*;
    use pb_formats::order::OrderRequest;

    const SYMBOL: &str = "spot:BTCUSDT";

    fn rules(tick: &str, step: &str, min: &str) -> Reply {
        exchange_info(tick, step, min, "USDT", "TRADING")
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
}

// What an exchange's integration makes stricter.

/// Settles in 60 s, a 3 s receive window, one code off the list of definite refusals, one more refused permission.
fn tighten() -> box_ex_core::host::Tighten {
    box_ex_core::host::Tighten::of(
        &serde_json::from_value(json!({
            "exchange": "binance",
            "hosts": [{ "api": "api.exchange.example", "private_stream": null, "tls_roots": ["MAA"] }],
            "settle_window_ms": 60000,
            "recv_window_ms": 3000,
            "not_definite": ["-2010"],
            "refuse_permissions": ["enableFixApiTrade"]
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
async fn an_integration_tightens_binance() {
    let kms = FakeKms::default();
    // The code taken off the list leaves the outcome unknown; another definite one stays a refusal.
    let http = Script::new(vec![
        err(-2010, "insufficient balance"),
        err(-2010, "insufficient balance"),
        err(-1013, "filter"),
    ]);
    let p = signed(
        "POST",
        "https://binance.test/api/v3/order?symbol=BTCUSDT",
        json!({}),
    );
    let kept = adapter(&kms, &http).send(&p).await;
    assert_eq!(
        kept,
        Sent::Rejected {
            code: "-2010".into()
        }
    );
    let a = adapter(&kms, &http).with_tighten(tighten());
    assert_eq!(a.send(&p).await, Sent::Unknown);
    assert_eq!(
        a.send(&p).await,
        Sent::Rejected {
            code: "-1013".into()
        }
    );
    assert_eq!(a.settle_window(), std::time::Duration::from_secs(60));

    let key = || {
        reply(
            200,
            json!({
                "ipRestrict": true, "enableReading": true, "enableWithdrawals": false,
                "enableSpotAndMarginTrading": true, "enableFixApiTrade": true
            }),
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
    let sent = http.sent();
    assert!(sent[0].url.contains("?recvWindow=5000&timestamp="));
    assert!(sent[1].url.contains("?recvWindow=3000&timestamp="));
}
