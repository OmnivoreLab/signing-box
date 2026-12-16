//! box-ex-okx against scripted HTTP answers: the exact prehash and headers, the send mapping
//! (FORMATS §23.4, §57.3), order status, key checks (§52.7), instrument rules (§57.5).

use aws_lc_rs::hmac;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use box_ex_core::adapter::{OrderState, OrderStatus, Sent};
use box_ex_core::ports::{
    Account, ExchangeHttp, HttpError, HttpRequest, HttpResponse, KeyKind, KmsError, KmsReceipt,
    KmsSigner, MacAlg, SignAlg, SigningKey,
};
use box_ex_core::{AdapterError, ExchangeAdapter};
use box_ex_okx::{iso_ms, key_verification, sent_of, Okx};
use pb_formats::record::KmsOp;
use rust_decimal::Decimal as D;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::Mutex;
use zeroize::Zeroizing;

const NOW: i64 = 1_765_000_000_123;
const NOW_ISO: &str = "2025-12-06T05:46:40.123Z";
const SECRET: &[u8] = b"test-secret-not-real";
/// A minute before NOW: the ids start with their time.
const REQ_ID: &str = "019af231-c81b-7e5f-8a9b-0c1d2e3f4a5b";
const CID: &str = "019af231c81b7e5f8a9b0c1d2e3f4a5b";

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
fn ok(data: Value) -> Reply {
    reply(200, json!({"code": "0", "msg": "", "data": data}))
}

fn missing() -> Reply {
    reply(
        200,
        json!({"code": "51603", "msg": "Order does not exist", "data": []}),
    )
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
        Err(KmsError::NotReached("OKX keys are HMAC".into()))
    }
}

fn account(kind: KeyKind, passphrase: Option<&str>) -> Account {
    Account {
        api_key: "test-api-key".into(),
        key: SigningKey::Kms {
            key_arn: "arn:aws:kms:eu-central-1:111122223333:key/k".into(),
            kind,
        },
        passphrase: passphrase.map(|p| Zeroizing::new(p.to_string())),
    }
}

fn adapter<'a>(kms: &'a FakeKms, http: &'a Script) -> Okx<&'a FakeKms, &'a Script> {
    Okx::new(kms, http, "https://okx.test")
        .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)))
}

fn order(
    symbol: &str,
    side: &str,
    t: &str,
    qty: &str,
    price: Option<&str>,
    leverage: Option<&str>,
    ro: bool,
) -> pb_formats::order::OrderRequest {
    serde_json::from_value(json!({
        "v": 1, "request_id": REQ_ID, "tenant": "a".repeat(64), "key_ref": "b".repeat(64),
        "rulebook_version_seen": 1, "exchange": "okx", "symbol": symbol, "side": side, "order_type": t,
        "qty": qty, "price": price, "leverage": leverage, "reduce_only": ro,
        "margin_mode": if symbol.starts_with("spot:") { "cash" } else { "cross" }
    }))
    .unwrap()
}

fn instruments(tick: &str, lot: &str, min: &str, quote: &str, state: &str) -> Reply {
    ok(
        json!([{"instType": "SPOT", "instId": "BTC-USDT", "quoteCcy": quote, "tickSz": tick, "lotSz": lot, "minSz": min, "state": state}]),
    )
}

fn header<'a>(r: &'a HttpRequest, name: &str) -> &'a str {
    r.headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("no {name}"))
}

fn expected_sign(prehash: &str) -> String {
    STANDARD.encode(hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, SECRET),
        prehash.as_bytes(),
    ))
}

#[test]
fn iso_timestamps() {
    assert_eq!(iso_ms(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(iso_ms(NOW), NOW_ISO);
    assert_eq!(iso_ms(951_782_400_000), "2000-02-29T00:00:00.000Z");
    assert_eq!(iso_ms(1_798_761_599_999), "2026-12-31T23:59:59.999Z");
}

/// FORMATS §35.5, §57.5: in cash mode a limit buy is `ordType: limit` at its own price and a market buy
/// `ordType: market` with no price; the signature covers timestamp + method + path + the exact body.
#[tokio::test]
async fn limit_and_market_buys_are_signed_in_cash_mode() {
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
    let plan = a
        .plan(
            &order(
                "spot:BTC-USDT",
                "buy",
                "limit",
                "0.00123",
                Some("64960.3"),
                None,
                false,
            ),
            D::new(6400037, 2),
            Some(150),
        )
        .await
        .unwrap();
    assert_eq!(
        (plan.limit_price.unwrap(), plan.set_leverage),
        (D::new(649603, 1), None)
    );
    let mut receipts = vec![];
    let p = a
        .prepare(&account(KeyKind::Hmac, Some("pp")), &plan, &mut receipts)
        .await
        .unwrap();
    assert_eq!(receipts.len(), 1);
    let [r] = &p.requests[..] else {
        panic!("one request")
    };
    assert_eq!(
        (r.method.as_str(), r.url.as_str()),
        ("POST", "https://okx.test/api/v5/trade/order")
    );
    let body = std::str::from_utf8(&r.body).unwrap();
    let b: Value = serde_json::from_str(body).unwrap();
    assert_eq!(
        b,
        json!({"instId": "BTC-USDT", "tdMode": "cash", "side": "buy", "ordType": "limit",
        "px": "64960.3", "sz": "0.00123", "clOrdId": CID})
    );
    // FORMATS §71.151: no band → OKX's own market order; tgtCcy keeps sz in the base currency.
    let native = a
        .plan(
            &order(
                "spot:BTC-USDT",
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
        .prepare(&account(KeyKind::Hmac, Some("pp")), &native, &mut vec![])
        .await
        .unwrap();
    let nb: Value = serde_json::from_slice(&n.requests[0].body).unwrap();
    assert_eq!(
        nb,
        json!({"instId": "BTC-USDT", "tdMode": "cash", "side": "buy", "ordType": "market",
        "tgtCcy": "base_ccy", "sz": "0.00123", "clOrdId": CID})
    );
    assert_eq!(
        header(r, "OK-ACCESS-SIGN"),
        expected_sign(&format!("{NOW_ISO}POST/api/v5/trade/order{body}"))
    );
    assert_eq!(header(r, "OK-ACCESS-TIMESTAMP"), NOW_ISO);
    assert_eq!(header(r, "OK-ACCESS-PASSPHRASE"), "pp");
    assert_eq!(header(r, "OK-ACCESS-KEY"), "test-api-key");
    assert!(
        !format!("{r:?}").contains("pp\""),
        "passphrase never in Debug"
    );
    // No passphrase, or a non-HMAC key: refused before anything is signed.
    assert!(matches!(
        a.prepare(&account(KeyKind::Hmac, None), &plan, &mut receipts)
            .await,
        Err(AdapterError::Malformed(_))
    ));
    assert!(matches!(
        a.prepare(&account(KeyKind::Rsa, Some("pp")), &plan, &mut receipts)
            .await,
        Err(AdapterError::Malformed(_))
    ));
    assert_eq!(receipts.len(), 1);
}

/// A limit sell rests as `ordType: limit`; spot in cash refuses leverage and reduce-only.
#[tokio::test]
async fn limit_and_refusals() {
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
    let plan = a
        .plan(
            &order(
                "spot:BTC-USDT",
                "sell",
                "limit",
                "0.001",
                Some("70000.1"),
                None,
                false,
            ),
            D::from(64000),
            Some(150),
        )
        .await
        .unwrap();
    let p = a
        .prepare(&account(KeyKind::Hmac, Some("pp")), &plan, &mut vec![])
        .await
        .unwrap();
    let b: Value = serde_json::from_slice(&p.requests[0].body).unwrap();
    assert_eq!(
        (b["ordType"].as_str(), b["side"].as_str(), b["px"].as_str()),
        (Some("limit"), Some("sell"), Some("70000.1"))
    );
    for (o, why) in [
        (
            order(
                "spot:BTC-USDT",
                "buy",
                "market",
                "0.001",
                None,
                Some("2"),
                false,
            ),
            "leverage",
        ),
        (
            order("spot:BTC-USDT", "sell", "market", "0.001", None, None, true),
            "reduce-only",
        ),
        (
            order(
                "spot:BTC-USDT",
                "sell",
                "market",
                "0.000001",
                None,
                None,
                false,
            ),
            "below minimum",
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

fn place(s_code: &str, ord_id: &str, code: &str) -> Result<HttpResponse, HttpError> {
    reply(
        200,
        json!({"code": code, "msg": "", "data": [{"clOrdId": CID, "ordId": ord_id, "sCode": s_code, "sMsg": ""}]}),
    )
}

/// FORMATS §23.4, §57.3: Rejected only for listed codes; duplicates, timeouts, busy, 5xx and unclear
/// answers are Unknown; nothing sent is NotSent.
#[test]
fn send_mapping() {
    let cases: Vec<(Result<HttpResponse, HttpError>, Sent)> = vec![
        (
            place("0", "312269865356374016", "0"),
            Sent::Accepted {
                exchange_order_id: "312269865356374016".into(),
            },
        ),
        (place("0", "", "0"), Sent::Unknown),
        (
            place("51008", "", "1"),
            Sent::Rejected {
                code: "51008".into(),
            },
        ),
        (
            place("51121", "", "1"),
            Sent::Rejected {
                code: "51121".into(),
            },
        ),
        (place("51016", "", "1"), Sent::Unknown),
        (place("51149", "", "1"), Sent::Unknown),
        (place("50071", "", "1"), Sent::Unknown),
        (
            reply(
                200,
                json!({"code": "1", "msg": "Operation failed.", "data": []}),
            ),
            Sent::Unknown,
        ),
        (
            reply(401, json!({"code": "50113", "msg": "Invalid signature."})),
            Sent::Rejected {
                code: "50113".into(),
            },
        ),
        (
            reply(
                401,
                json!({"code": "50102", "msg": "Timestamp request expired."}),
            ),
            Sent::Rejected {
                code: "50102".into(),
            },
        ),
        (
            reply(
                400,
                json!({"code": "51000", "msg": "Parameter sz error", "data": []}),
            ),
            Sent::Rejected {
                code: "51000".into(),
            },
        ),
        (
            reply(
                400,
                json!({"code": "50004", "msg": "API endpoint request timeout."}),
            ),
            Sent::Unknown,
        ),
        (
            reply(200, json!({"code": "50011", "msg": "Rate limit reached."})),
            Sent::Unknown,
        ),
        (
            reply(429, json!({"code": "50011", "msg": "Too Many Requests"})),
            Sent::Unknown,
        ),
        (
            reply(
                503,
                json!({"code": "50001", "msg": "Service temporarily unavailable."}),
            ),
            Sent::Unknown,
        ),
        (
            Ok(HttpResponse {
                status: 200,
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

/// FORMATS §23.4, §52.6: status by instId + clOrdId, then as a waiting order; only 51603 for both is NotFound.
#[tokio::test]
async fn order_status_mapping() {
    let found = |state: &str| {
        ok(json!([{"instId": "BTC-USDT", "ordId": "77", "clOrdId": CID, "state": state}]))
    };
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![
            found("filled"),
            found("canceled"),
            found("live"),
            found("partially_filled"),
            missing(),
            missing(),
            found("weird"),
            ok(json!([{"ordId": "77", "clOrdId": "other", "state": "filled"}])),
            reply(
                401,
                json!({"code": "50111", "msg": "Invalid OK-ACCESS-KEY."}),
            ),
            reply(503, json!({})),
        ]),
    );
    let a = adapter(&kms, &http);
    let acct = account(KeyKind::Hmac, Some("pp"));
    let mut r = vec![];
    let st = |s: OrderState| {
        Ok(OrderStatus::Found {
            exchange_order_id: "77".into(),
            state: s,
        })
    };
    assert_eq!(
        a.order_status(&acct, "spot:BTC-USDT", CID, &mut r).await,
        st(OrderState::Filled)
    );
    assert_eq!(
        a.order_status(&acct, "spot:BTC-USDT", CID, &mut r).await,
        st(OrderState::Closed)
    );
    assert_eq!(
        a.order_status(&acct, "spot:BTC-USDT", CID, &mut r).await,
        st(OrderState::Open)
    );
    assert_eq!(
        a.order_status(&acct, "spot:BTC-USDT", CID, &mut r).await,
        st(OrderState::Open)
    );
    assert_eq!(
        a.order_status(&acct, "spot:BTC-USDT", CID, &mut r).await,
        Ok(OrderStatus::NotFound)
    );
    assert!(matches!(
        a.order_status(&acct, "spot:BTC-USDT", CID, &mut r).await,
        Err(AdapterError::Protocol(_))
    ));
    assert!(matches!(
        a.order_status(&acct, "spot:BTC-USDT", CID, &mut r).await,
        Err(AdapterError::Protocol(_))
    ));
    assert!(matches!(
        a.order_status(&acct, "spot:BTC-USDT", CID, &mut r).await,
        Err(AdapterError::Exchange { .. })
    ));
    assert!(matches!(
        a.order_status(&acct, "spot:BTC-USDT", CID, &mut r).await,
        Err(AdapterError::ExchangeUnavailable(_))
    ));
    assert!(matches!(
        a.order_status(&acct, "spot:BTC-USDT", "x", &mut r).await,
        Err(AdapterError::Malformed(_))
    ));
    let q = &http.sent()[0];
    assert_eq!(
        q.url,
        format!("https://okx.test/api/v5/trade/order?instId=BTC-USDT&clOrdId={CID}")
    );
    assert_eq!(
        header(q, "OK-ACCESS-SIGN"),
        expected_sign(&format!(
            "{NOW_ISO}GET/api/v5/trade/order?instId=BTC-USDT&clOrdId={CID}"
        ))
    );
    assert_eq!(r.len(), 10);
}

/// FORMATS §52.7: trade-only = `trade` and nothing beyond read/trade; the bound IP list as reported.
#[test]
fn key_verification_rules() {
    let v = |perm: &str, ip: &str| key_verification(&json!([{"perm": perm, "ip": ip}]), 3).unwrap();
    let good = v("read_only,trade", "10.0.0.1,10.0.0.2");
    assert!(good.trade_only && good.withdrawals_disabled);
    assert_eq!(
        (good.ip_restricted, good.ip_locked_to.len()),
        (Some(true), 2)
    );
    let w = v("read_only,trade,withdraw", "");
    assert!(!w.trade_only && !w.withdrawals_disabled && w.ip_restricted == Some(false));
    assert!(!v("read_only", "").trade_only);
    assert!(
        !v("trade,transfer", "").trade_only,
        "an unknown permission fails closed"
    );
    assert!(key_verification(&json!([{"ip": ""}]), 3).is_err());
    assert!(key_verification(&json!([]), 3).is_err());
}

/// FORMATS §56.6, §57.5: last trade as reference; bad instrument data refused; unreachable → unavailable.
#[tokio::test]
async fn reference_and_instruments() {
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![
            ok(json!([{"instId": "BTC-USDT", "last": "64000.1"}])),
            Err(HttpError::NotSent("down".into())),
        ]),
    );
    let a = adapter(&kms, &http);
    assert_eq!(
        a.reference_price("spot:BTC-USDT").await.unwrap(),
        D::new(640001, 1)
    );
    assert!(matches!(
        a.reference_price("spot:BTC-USDT").await,
        Err(AdapterError::ExchangeUnavailable(_))
    ));
    assert_eq!(
        http.sent()[0].url,
        "https://okx.test/api/v5/market/ticker?instId=BTC-USDT"
    );
    for (r, why) in [
        (
            instruments("0", "0.00000001", "0.00001", "USDT", "live"),
            "zero tick",
        ),
        (
            instruments("0.1", "0.00000001", "0.00001", "USDT", "suspend"),
            "not live",
        ),
        (
            reply(
                200,
                json!({"code": "51001", "msg": "Instrument ID doesn't exist.", "data": []}),
            ),
            "unknown",
        ),
        (ok(json!([])), "empty"),
    ] {
        let (kms, http) = (FakeKms::default(), Script::new(vec![r]));
        let res = adapter(&kms, &http)
            .plan(
                &order("spot:BTC-USDT", "buy", "market", "0.001", None, None, false),
                D::from(64000),
                None,
            )
            .await;
        assert!(res.is_err(), "{why}: {res:?}");
    }
}

/// Test review of 4dcbf8d (OKX spot): every listed and unlisted send code and the HTTP statuses
/// around them, ordId shapes, order status per state and answer shape, account/config shapes,
/// instruments parsing and the rules cache, ISO timestamps, key kinds and the passphrase, the pasted
/// secret (no KMS), KMS failures, the prepare-time guards.
mod review_gaps {
    use super::*;
    use box_ex_core::ports::PlainKey;
    use box_ex_core::{
        ContractKind, Instrument, InstrumentRules, LeverageMode, OrderPlan, Prepared,
    };
    use box_ex_okx::{CATEGORIES, DEFINITE_REFUSALS, NO_SUCH_ORDER};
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

    fn good_rules() -> Reply {
        instruments("0.1", "0.00000001", "0.00001", "USDT", "live")
    }

    fn acct() -> Account {
        account(KeyKind::Hmac, Some("pp"))
    }

    type MacReplies = Arc<Mutex<VecDeque<Result<Vec<u8>, KmsError>>>>;

    /// KMS answering MAC calls from a script; records each call's exact message. Cloneable so the
    /// test keeps a handle after the adapter takes one.
    #[derive(Clone, Default)]
    struct ScriptKms {
        replies: MacReplies,
        calls: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl ScriptKms {
        fn new(replies: Vec<Result<Vec<u8>, KmsError>>) -> Self {
            ScriptKms {
                replies: Arc::new(Mutex::new(replies.into())),
                calls: Arc::default(),
            }
        }
        fn calls(&self) -> Vec<Vec<u8>> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl KmsSigner for ScriptKms {
        async fn generate_mac(
            &self,
            _: &str,
            alg: MacAlg,
            m: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            assert_eq!(alg, MacAlg::HmacSha256);
            let n = {
                let mut c = self.calls.lock().unwrap();
                c.push(m.to_vec());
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
                        op: KmsOp::GenerateMac,
                        aws_request_id: format!("rid-{n}"),
                        client_nonce: format!("{n:032x}"),
                    },
                )
            })
        }
        async fn sign(
            &self,
            _: &str,
            _: SignAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            panic!("OKX never asks KMS for an asymmetric signature")
        }
    }

    fn script_adapter<'a>(kms: &ScriptKms, http: &'a Script) -> Okx<ScriptKms, &'a Script> {
        Okx::new(kms.clone(), http, "https://okx.test")
            .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)))
    }

    /// A market buy's plan (0.001 BTC-USDT, reference 64000, no band), made with its own adapter.
    async fn buy_plan() -> OrderPlan {
        let (kms, http) = (FakeKms::default(), Script::new(vec![good_rules()]));
        adapter(&kms, &http)
            .plan(
                &order("spot:BTC-USDT", "buy", "market", "0.001", None, None, false),
                D::from(64000),
                None,
            )
            .await
            .unwrap()
    }

    /// FORMATS §23.4, §57.3: every listed code is a definite refusal, as the order's `sCode` under
    /// code "1" and as the top-level code with or without an empty `data`, at the statuses OKX
    /// answers them with (200 business, 400 parameter, 401 authentication). The same bodies behind
    /// 403, 429 or a 5xx are Unknown: the status is read first.
    #[test]
    fn every_listed_code_is_a_definite_refusal() {
        for c in DEFINITE_REFUSALS {
            let rejected = Sent::Rejected {
                code: c.to_string(),
            };
            assert_eq!(sent_of(place(c, "", "1")), rejected, "sCode {c}");
            for status in [200, 400, 401] {
                for body in [
                    json!({"code": c, "msg": "m", "data": []}),
                    json!({"code": c, "msg": "m"}),
                ] {
                    assert_eq!(
                        sent_of(reply(status, body.clone())),
                        rejected,
                        "{status} {body}"
                    );
                }
            }
            for status in [403, 429, 500, 502, 503, 504] {
                assert_eq!(
                    sent_of(reply(status, json!({"code": c, "msg": "m", "data": []}))),
                    Sent::Unknown,
                    "{status} code {c}"
                );
                assert_eq!(
                    sent_of(reply(
                        status,
                        json!({"code": "1", "msg": "", "data": [{"ordId": "", "sCode": c}]})
                    )),
                    Sent::Unknown,
                    "{status} sCode {c}"
                );
            }
        }
    }

    /// The codes the crate documents as deliberately unknown (endpoint timeout 50004, service
    /// unavailable 50001, rate limits / busy 50011 50013 50040 50061, system error 50026, repeated
    /// request 50042, duplicate clOrdId 50071 51016, order timed out 51149), the generic "0" / "1" /
    /// "2", and the lookup-only 51603 are never on the list: Unknown as sCode and as top-level code at
    /// 200 / 400 / 401. The list holds five-digit codes only, without duplicates.
    #[test]
    fn unknown_outcome_codes_are_never_definite_refusals() {
        for c in [
            "0",
            "1",
            "2",
            "50001",
            "50004",
            "50005",
            "50011",
            "50013",
            "50026",
            "50040",
            "50042",
            "50061",
            "50071",
            "51016",
            "51149",
            NO_SUCH_ORDER,
        ] {
            assert!(!DEFINITE_REFUSALS.contains(&c), "{c}");
            assert_eq!(sent_of(place(c, "", "1")), Sent::Unknown, "sCode {c}");
            for status in [200, 400, 401] {
                assert_eq!(
                    sent_of(reply(status, json!({"code": c, "msg": "", "data": []}))),
                    Sent::Unknown,
                    "{status} code {c}"
                );
            }
        }
        let mut sorted = DEFINITE_REFUSALS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), DEFINITE_REFUSALS.len(), "no duplicates");
        assert!(DEFINITE_REFUSALS
            .iter()
            .all(|c| c.len() == 5 && c.bytes().all(|b| b.is_ascii_digit())));
    }

    /// Accepted needs code "0", the order's sCode "0" and a non-empty string ordId (kept exactly);
    /// every other shape, including code "1" with or without data and contradictory answers, is
    /// Unknown.
    #[test]
    fn send_answer_and_ord_id_shapes() {
        let item = |v: Value| reply(200, json!({"code": "0", "msg": "", "data": [v]}));
        assert_eq!(
            sent_of(item(
                json!({"clOrdId": CID, "ordId": "312269865356374016", "sCode": "0", "sMsg": "Order placed", "tag": "", "ts": "1"})
            )),
            Sent::Accepted {
                exchange_order_id: "312269865356374016".into()
            }
        );
        let cases: Vec<(Reply, &str)> = vec![
            (
                item(json!({"ordId": 312269865356374016_u64, "sCode": "0"})),
                "numeric ordId",
            ),
            (item(json!({"sCode": "0"})), "no ordId"),
            (item(json!({"ordId": null, "sCode": "0"})), "null ordId"),
            (item(json!({"ordId": "7"})), "no sCode"),
            (item(json!({"ordId": "7", "sCode": 0})), "numeric sCode"),
            (
                item(json!({"ordId": "7", "sCode": "51008"})),
                "code 0 with a refusal sCode",
            ),
            (
                reply(200, json!({"code": "0", "msg": "", "data": []})),
                "code 0, no order item",
            ),
            (
                reply(
                    200,
                    json!({"code": "0", "msg": "", "data": {"ordId": "7", "sCode": "0"}}),
                ),
                "data not a list",
            ),
            (reply(200, json!({"code": "0", "msg": ""})), "no data"),
            (
                reply(
                    200,
                    json!({"code": 0, "data": [{"ordId": "7", "sCode": "0"}]}),
                ),
                "numeric code",
            ),
            (
                reply(200, json!({"data": [{"ordId": "", "sCode": "51008"}]})),
                "no code",
            ),
            (
                reply(200, json!({"code": "1", "msg": "Operation failed."})),
                "code 1 without data",
            ),
            (
                reply(
                    200,
                    json!({"code": "1", "data": [{"ordId": "", "sCode": 51008}]}),
                ),
                "code 1, numeric sCode",
            ),
            (
                reply(
                    200,
                    json!({"code": "1", "data": [{"ordId": "7", "sCode": "0"}]}),
                ),
                "code 1 with sCode 0",
            ),
            (
                reply(
                    200,
                    json!({"code": "2", "data": [{"ordId": "", "sCode": "51008"}]}),
                ),
                "batch code 2 never answers a single order",
            ),
            (reply(200, json!(null)), "null"),
            (raw(200, b""), "empty body"),
            (raw(401, b"Unauthorized"), "401 page"),
            (reply(401, json!({})), "401 without code"),
            (raw(404, b"<html>"), "404 page"),
        ];
        for (r, why) in cases {
            assert_eq!(sent_of(r), Sent::Unknown, "{why}");
        }
    }

    /// send sends exactly the one prepared request, byte for byte; any other count is refused and
    /// nothing leaves.
    #[tokio::test]
    async fn send_sends_exactly_the_one_prepared_request() {
        let plan = buy_plan().await;
        let (kms, http) = (FakeKms::default(), Script::new(vec![place("0", "9", "0")]));
        let a = adapter(&kms, &http);
        let p = a.prepare(&acct(), &plan, &mut vec![]).await.unwrap();
        for requests in [vec![], vec![p.requests[0].clone(), p.requests[0].clone()]] {
            assert_eq!(
                a.send(&Prepared {
                    client_order_id: CID.into(),
                    requests,
                })
                .await,
                Sent::Rejected {
                    code: "unexpected_request_count".into()
                }
            );
        }
        assert!(http.sent().is_empty());
        assert_eq!(
            a.send(&p).await,
            Sent::Accepted {
                exchange_order_id: "9".into()
            }
        );
        let sent = http.sent();
        assert_eq!(sent.len(), 1);
        assert!(
            sent[0] == p.requests[0],
            "the prepared bytes go out unchanged"
        );
    }

    /// FORMATS §23.4, §52.6: every state OKX documents for an order maps; anything else (another
    /// spelling, another case, missing) is Protocol, never a guess.
    #[tokio::test]
    async fn order_status_maps_every_okx_state() {
        let table = [
            ("live", OrderState::Open),
            ("partially_filled", OrderState::Open),
            ("filled", OrderState::Filled),
            ("canceled", OrderState::Closed),
            ("mmp_canceled", OrderState::Closed),
        ];
        let unknown = ["cancelled", "LIVE", "", "effective", "partially_canceled"];
        let found = |s: &str| {
            ok(json!([{"instId": "BTC-USDT", "ordId": "77", "clOrdId": CID, "state": s}]))
        };
        let mut replies: Vec<Reply> = table.iter().map(|(s, _)| found(s)).collect();
        replies.extend(unknown.iter().map(|s| found(s)));
        replies.push(ok(
            json!([{"instId": "BTC-USDT", "ordId": "77", "clOrdId": CID}]),
        ));
        let (kms, http) = (FakeKms::default(), Script::new(replies));
        let a = adapter(&kms, &http);
        for (s, want) in table {
            assert_eq!(
                a.order_status(&acct(), "spot:BTC-USDT", CID, &mut vec![])
                    .await,
                Ok(OrderStatus::Found {
                    exchange_order_id: "77".into(),
                    state: want
                }),
                "{s}"
            );
        }
        for s in unknown.iter().chain(&["<missing>"]) {
            assert!(
                matches!(
                    a.order_status(&acct(), "spot:BTC-USDT", CID, &mut vec![])
                        .await,
                    Err(AdapterError::Protocol(_))
                ),
                "{s}"
            );
        }
    }

    /// FORMATS §23.4: only the string code 51603 is NotFound. Every answer the adapter cannot read,
    /// another order, another code (51001 "instrument does not exist" included), code "0" behind a
    /// non-200 status, and every transport failure is an error, never NotFound. One KMS receipt per
    /// signed query.
    #[tokio::test]
    async fn order_status_answer_shapes_are_errors_never_not_found() {
        type Check = fn(&Result<OrderStatus, AdapterError>) -> bool;
        let protocol: Check = |r| matches!(r, Err(AdapterError::Protocol(_)));
        let unavailable: Check = |r| matches!(r, Err(AdapterError::ExchangeUnavailable(_)));
        let o = |v: Value| ok(json!([v]));
        let mine = json!({"ordId": "77", "clOrdId": CID, "state": "filled"});
        let cases: Vec<(Reply, Check, &str)> = vec![
            (
                o(json!({"clOrdId": CID, "state": "filled"})),
                protocol,
                "no ordId",
            ),
            (
                o(json!({"ordId": "", "clOrdId": CID, "state": "filled"})),
                protocol,
                "empty ordId",
            ),
            (
                o(json!({"ordId": 77, "clOrdId": CID, "state": "filled"})),
                protocol,
                "numeric ordId",
            ),
            (
                o(json!({"ordId": "77", "state": "filled"})),
                protocol,
                "no clOrdId",
            ),
            (
                o(json!({"ordId": "77", "clOrdId": CID.to_uppercase(), "state": "filled"})),
                protocol,
                "clOrdId in another case",
            ),
            (
                ok(
                    json!([{"ordId": "8", "clOrdId": "f".repeat(32), "state": "filled"}, mine.clone()]),
                ),
                protocol,
                "another order first",
            ),
            (ok(json!([])), protocol, "code 0, no order"),
            (ok(json!({})), protocol, "data not a list"),
            (
                reply(200, json!({"code": "0", "msg": ""})),
                protocol,
                "no data",
            ),
            (raw(200, b"<html>"), protocol, "not JSON"),
            (
                reply(200, json!({"msg": "", "data": []})),
                protocol,
                "no code",
            ),
            (
                reply(200, json!({"code": 51603, "msg": "", "data": []})),
                protocol,
                "numeric 51603",
            ),
            (
                reply(
                    200,
                    json!({"code": "51001", "msg": "Instrument ID doesn't exist.", "data": []}),
                ),
                |r| matches!(r, Err(AdapterError::Exchange { code, .. }) if code == "51001"),
                "51001 is not 'no such order'",
            ),
            (
                reply(
                    200,
                    json!({"code": "50001", "msg": "Service temporarily unavailable.", "data": []}),
                ),
                |r| matches!(r, Err(AdapterError::Exchange { code, .. }) if code == "50001"),
                "50001 at 200",
            ),
            (
                reply(400, json!({"code": "0", "msg": "", "data": [mine.clone()]})),
                unavailable,
                "code 0 behind HTTP 400",
            ),
            (reply(429, json!({"code": "50011"})), unavailable, "429"),
            (reply(502, json!({})), unavailable, "502"),
            (
                Err(HttpError::MaybeSent("timeout".into())),
                unavailable,
                "MaybeSent",
            ),
            (
                Err(HttpError::NotSent("dns".into())),
                unavailable,
                "NotSent",
            ),
            (
                reply(
                    200,
                    json!({"code": NO_SUCH_ORDER, "msg": "Order does not exist", "data": []}),
                ),
                |r| *r == Ok(OrderStatus::NotFound),
                "51603",
            ),
        ];
        let n = cases.len();
        let (checks, mut replies): (Vec<_>, Vec<_>) =
            cases.into_iter().map(|(r, c, why)| ((c, why), r)).unzip();
        // The last case: there is no waiting order of that id either.
        replies.push(missing());
        let (kms, http) = (FakeKms::default(), Script::new(replies));
        let a = adapter(&kms, &http);
        let mut receipts = vec![];
        for (check, why) in checks {
            let r = a
                .order_status(&acct(), "spot:BTC-USDT", CID, &mut receipts)
                .await;
            assert!(check(&r), "{why}: {r:?}");
        }
        assert_eq!((receipts.len(), http.sent().len()), (n + 1, n + 1));
    }

    /// Bad client order ids and symbols are Malformed before anything is signed or sent (the query
    /// string is built from them); so are an order for another exchange and a bad request id.
    #[tokio::test]
    async fn bad_inputs_never_leave_the_box() {
        let (kms, http) = (ScriptKms::new(vec![]), Script::new(vec![]));
        let a = script_adapter(&kms, &http);
        let mut r = vec![];
        for cid in [
            CID.to_uppercase(),
            CID[..31].to_string(),
            format!("{CID}0"),
            REQ_ID.to_string(),
            format!("g{}", &CID[1..]),
            String::new(),
            format!("{}&ordId=1234567", &CID[..16]),
        ] {
            assert!(
                matches!(
                    a.order_status(&acct(), "spot:BTC-USDT", &cid, &mut r).await,
                    Err(AdapterError::Malformed(_))
                ),
                "{cid:?}"
            );
        }
        for sym in [
            "perp:BTC-USDT-SWAP",
            "margin:BTC-USDT",
            "BTC-USDT",
            "spot:BTC/USDT",
            "spot:BTC-USDT&instId=ETH-USDT",
            "spot:BTC-USDT?x=1",
            "SPOT:BTC-USDT",
            "spot:",
        ] {
            assert!(
                matches!(
                    a.order_status(&acct(), sym, CID, &mut r).await,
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
        let mut other = order("spot:BTC-USDT", "buy", "market", "0.001", None, None, false);
        other.exchange = pb_formats::Exchange::Bybit;
        assert!(matches!(
            a.plan(&other, D::from(64000), None).await,
            Err(AdapterError::Malformed(_))
        ));
        let mut bad_id = order("spot:BTC-USDT", "buy", "market", "0.001", None, None, false);
        bad_id.request_id = REQ_ID.to_uppercase();
        assert!(matches!(
            a.plan(&bad_id, D::from(64000), None).await,
            Err(AdapterError::Malformed(_))
        ));
        assert!(r.is_empty() && kms.calls().is_empty() && http.sent().is_empty());
    }

    /// OKX keys are HMAC keys with a passphrase: a key without its passphrase, any asymmetric kind
    /// (KMS or pasted) is Malformed for the key check, prepare and order status, before any KMS call
    /// or request.
    #[tokio::test]
    async fn key_kinds_and_the_passphrase_are_checked_before_anything_leaves() {
        let plan = buy_plan().await;
        let (kms, http) = (ScriptKms::new(vec![]), Script::new(vec![]));
        let a = script_adapter(&kms, &http);
        let pp = || Some(Zeroizing::new("pp".to_string()));
        let mut accounts = vec![
            account(KeyKind::Hmac, None),
            Account {
                api_key: "k".into(),
                key: SigningKey::Plaintext(PlainKey::Hmac(Zeroizing::new(SECRET.to_vec()))),
                passphrase: None,
            },
        ];
        for kind in [KeyKind::Rsa, KeyKind::Ed25519, KeyKind::EcdsaP256] {
            accounts.push(account(kind, Some("pp")));
            accounts.push(Account {
                api_key: "k".into(),
                key: SigningKey::Plaintext(PlainKey::Private {
                    kind,
                    pkcs8: Zeroizing::new(vec![0x30, 0x00]),
                }),
                passphrase: pp(),
            });
        }
        let mut r = vec![];
        for acct in &accounts {
            let what = format!("{:?}, passphrase {}", acct.key, acct.passphrase.is_some());
            assert!(
                matches!(
                    a.check_key(acct, 1, &mut r).await,
                    Err(AdapterError::Malformed(_))
                ),
                "check_key {what}"
            );
            assert!(
                matches!(
                    a.prepare(acct, &plan, &mut r).await,
                    Err(AdapterError::Malformed(_))
                ),
                "prepare {what}"
            );
            assert!(
                matches!(
                    a.order_status(acct, "spot:BTC-USDT", CID, &mut r).await,
                    Err(AdapterError::Malformed(_))
                ),
                "order_status {what}"
            );
        }
        assert!(r.is_empty() && kms.calls().is_empty() && http.sent().is_empty());
    }

    /// FORMATS §52.2: a pasted secret (plaintext HMAC in enclave memory, before any KMS key exists)
    /// signs the key check, an order and a status query locally: no KMS call, no receipt. Each
    /// signature is base64 HMAC-SHA256 with the pasted secret over timestamp + METHOD + path(+query) +
    /// body; the passphrase header is the account's and never shows in Debug. GETs carry no body and
    /// no Content-Type.
    #[tokio::test]
    async fn pasted_secret_signs_without_kms() {
        const PASTED: &[u8] = b"pasted-test-secret-not-real";
        let acct = Account {
            api_key: "pasted-key".into(),
            key: SigningKey::Plaintext(PlainKey::Hmac(Zeroizing::new(PASTED.to_vec()))),
            passphrase: Some(Zeroizing::new("pasted-pp-9f3".to_string())),
        };
        let plan = buy_plan().await;
        let kms = ScriptKms::new(vec![]);
        let http = Script::new(vec![
            ok(json!([{"perm": "read_only,trade", "ip": "10.0.0.1"}])),
            ok(json!([{"ordId": "5", "clOrdId": CID, "state": "filled"}])),
        ]);
        let a = script_adapter(&kms, &http);
        let mut receipts = vec![];
        let v = a.check_key(&acct, 4, &mut receipts).await.unwrap();
        assert!(v.trade_only && v.withdrawals_disabled && v.checked_at == 4);
        let p = a.prepare(&acct, &plan, &mut receipts).await.unwrap();
        assert_eq!(
            a.order_status(&acct, "spot:BTC-USDT", CID, &mut receipts)
                .await,
            Ok(OrderStatus::Found {
                exchange_order_id: "5".into(),
                state: OrderState::Filled
            })
        );
        assert!(receipts.is_empty() && kms.calls().is_empty());
        let sign = |m: &str| {
            STANDARD.encode(hmac::sign(
                &hmac::Key::new(hmac::HMAC_SHA256, PASTED),
                m.as_bytes(),
            ))
        };
        let sent = http.sent();
        let post = &p.requests[0];
        let body = std::str::from_utf8(&post.body).unwrap();
        for (r, prehash) in [
            (&sent[0], format!("{NOW_ISO}GET/api/v5/account/config")),
            (post, format!("{NOW_ISO}POST/api/v5/trade/order{body}")),
            (
                &sent[1],
                format!("{NOW_ISO}GET/api/v5/trade/order?instId=BTC-USDT&clOrdId={CID}"),
            ),
        ] {
            assert_eq!(header(r, "OK-ACCESS-SIGN"), sign(&prehash), "{prehash}");
            assert_eq!(header(r, "OK-ACCESS-PASSPHRASE"), "pasted-pp-9f3");
            assert_eq!(header(r, "OK-ACCESS-KEY"), "pasted-key");
            assert_eq!(header(r, "OK-ACCESS-TIMESTAMP"), NOW_ISO);
            let dbg = format!("{r:?} {:?}", acct.key);
            assert!(
                !dbg.contains("pasted-pp") && !dbg.contains(header(r, "OK-ACCESS-SIGN")),
                "{dbg}"
            );
        }
        assert_eq!(sent[0].url, "https://okx.test/api/v5/account/config");
        for g in &sent {
            assert_eq!(g.method, "GET");
            assert!(g.body.is_empty() && g.headers.iter().all(|(k, _)| k != "Content-Type"));
        }
        assert_eq!(header(post, "Content-Type"), "application/json");
    }

    /// FORMATS §57.1, §61.1: a KMS failure stops prepare, the status query and the key check before
    /// anything is sent. A call that may have reached AWS (answer lost, or refused) keeps its receipt;
    /// one that never left records nothing. The KMS message is exactly the prehash.
    #[tokio::test]
    async fn kms_failures_stop_and_keep_every_receipt() {
        let plan = buy_plan().await;
        let lost_receipt = KmsReceipt {
            op: KmsOp::GenerateMac,
            aws_request_id: String::new(),
            client_nonce: "ab".repeat(16),
        };
        let denied_receipt = KmsReceipt {
            op: KmsOp::GenerateMac,
            aws_request_id: "rid-denied".into(),
            client_nonce: "cd".repeat(16),
        };
        let cases = [
            (
                KmsError::MaybeReached {
                    receipt: lost_receipt.clone(),
                    reason: "timeout after write".into(),
                },
                vec![lost_receipt],
            ),
            (
                KmsError::Failed {
                    receipt: denied_receipt.clone(),
                    code: "AccessDeniedException".into(),
                },
                vec![denied_receipt],
            ),
            (KmsError::NotReached("connect".into()), vec![]),
        ];
        for (e, want_receipts) in cases {
            for call in ["prepare", "order_status", "check_key"] {
                let (kms, http) = (ScriptKms::new(vec![Err(e.clone())]), Script::new(vec![]));
                let a = script_adapter(&kms, &http);
                let mut receipts = vec![];
                let (got, prehash) = match call {
                    "prepare" => (
                        a.prepare(&acct(), &plan, &mut receipts).await.map(|_| ()),
                        None,
                    ),
                    "order_status" => (
                        a.order_status(&acct(), "spot:BTC-USDT", CID, &mut receipts)
                            .await
                            .map(|_| ()),
                        Some(format!(
                            "{NOW_ISO}GET/api/v5/trade/order?instId=BTC-USDT&clOrdId={CID}"
                        )),
                    ),
                    _ => (
                        a.check_key(&acct(), 1, &mut receipts).await.map(|_| ()),
                        Some(format!("{NOW_ISO}GET/api/v5/account/config")),
                    ),
                };
                assert_eq!(got, Err(AdapterError::Kms(e.clone())), "{call} {e:?}");
                assert_eq!(receipts, want_receipts, "{call} {e:?}");
                let calls = kms.calls();
                assert_eq!(calls.len(), 1, "{call}");
                if let Some(ph) = prehash {
                    assert_eq!(calls[0], ph.into_bytes(), "{call}");
                }
                assert!(http.sent().is_empty(), "{call}");
            }
        }
    }

    /// FORMATS §52.7: account/config shapes the first test leaves out. Items are trimmed and empty
    /// items dropped; trade-only is exact and case-sensitive (anything unrecognised fails closed);
    /// withdrawals are detected in any case; unreadable shapes are Protocol, never a verification.
    #[test]
    fn account_config_shapes() {
        let v = |perm: &str, ip: &str| {
            key_verification(&json!([{"perm": perm, "ip": ip}]), 11).unwrap()
        };
        let k = v(" read_only , trade ,", " 10.0.0.1 , ,10.0.0.2 ");
        assert!(k.trade_only && k.withdrawals_disabled && k.checked_at == 11);
        assert_eq!(
            (k.ip_restricted, k.ip_locked_to),
            (Some(true), vec!["10.0.0.1".to_string(), "10.0.0.2".into()])
        );
        assert!(v("trade", "").trade_only, "trade alone");
        assert!(v("trade,trade,read_only", "").trade_only, "repeated");
        for ip in ["", " ", " , ,"] {
            let k = v("read_only,trade", ip);
            assert_eq!(
                (k.ip_restricted, k.ip_locked_to.len()),
                (Some(false), 0),
                "{ip:?}"
            );
        }
        for perm in [
            "",
            "read_only",
            "Trade",
            "TRADE,read_only",
            "read_only,trade,transfer",
            "trade,read-only",
        ] {
            assert!(!v(perm, "").trade_only, "{perm:?}");
        }
        for perm in [
            "read_only,trade,withdraw",
            "read_only,trade,Withdraw",
            "trade,WITHDRAW_ALL",
        ] {
            let k = v(perm, "");
            assert!(!k.trade_only && !k.withdrawals_disabled, "{perm:?}");
        }
        for bad in [
            json!([{"perm": 1, "ip": ""}]),
            json!([{"perm": ["trade"], "ip": ""}]),
            json!([{"perm": "trade"}]),
            json!([{"perm": "trade", "ip": ["10.0.0.1"]}]),
            json!([{"perm": "trade", "ip": null}]),
            json!({"perm": "trade", "ip": ""}),
            json!(null),
            json!([1]),
        ] {
            assert!(
                matches!(key_verification(&bad, 1), Err(AdapterError::Protocol(_))),
                "{bad}"
            );
        }
    }

    /// FORMATS §52.7, §55.2: the key check is a signed GET of /api/v5/account/config (one receipt);
    /// an exchange refusal is Exchange, an unreachable or overloaded exchange ExchangeUnavailable, an
    /// unreadable answer Protocol: never a verification.
    #[tokio::test]
    async fn check_key_errors_are_never_a_verification() {
        type Check = fn(&Result<pb_formats::keys::KeyVerification, AdapterError>) -> bool;
        let unavailable: Check = |r| matches!(r, Err(AdapterError::ExchangeUnavailable(_)));
        let protocol: Check = |r| matches!(r, Err(AdapterError::Protocol(_)));
        let cases: Vec<(Reply, Check, &str)> = vec![
            (
                reply(
                    401,
                    json!({"code": "50111", "msg": "Invalid OK-ACCESS-KEY."}),
                ),
                |r| matches!(r, Err(AdapterError::Exchange { code, .. }) if code == "50111"),
                "50111",
            ),
            (
                reply(
                    200,
                    json!({"code": "50120", "msg": "no permission", "data": []}),
                ),
                |r| matches!(r, Err(AdapterError::Exchange { code, .. }) if code == "50120"),
                "50120",
            ),
            (reply(503, json!({"code": "50001"})), unavailable, "503"),
            (reply(429, json!({"code": "50011"})), unavailable, "429"),
            (
                Err(HttpError::NotSent("dns".into())),
                unavailable,
                "NotSent",
            ),
            (
                Err(HttpError::MaybeSent("reset".into())),
                unavailable,
                "MaybeSent",
            ),
            (raw(200, b"<html>"), protocol, "not JSON"),
            (ok(json!([])), protocol, "no config"),
            (ok(json!([{"perm": "read_only,trade"}])), protocol, "no ip"),
        ];
        let n = cases.len();
        let (checks, replies): (Vec<_>, Vec<_>) =
            cases.into_iter().map(|(r, c, why)| ((c, why), r)).unzip();
        let (kms, http) = (FakeKms::default(), Script::new(replies));
        let a = adapter(&kms, &http);
        let mut receipts = vec![];
        for (check, why) in checks {
            let r = a.check_key(&acct(), 1, &mut receipts).await;
            assert!(check(&r), "{why}: {r:?}");
        }
        assert_eq!(receipts.len(), n);
        let q = &http.sent()[0];
        assert_eq!(
            (q.method.as_str(), q.url.as_str()),
            ("GET", "https://okx.test/api/v5/account/config")
        );
        assert_eq!(
            header(q, "OK-ACCESS-SIGN"),
            expected_sign(&format!("{NOW_ISO}GET/api/v5/account/config"))
        );
    }

    /// FORMATS 71.138: code 50110 (the call came from an IP not in the key's list) is a verification flagged
    /// `source_ip_refused` with worst-case placeholders, never an error; a later good answer is ordinary.
    #[tokio::test]
    async fn check_key_source_ip_refused_is_a_verification() {
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![
                reply(
                    401,
                    json!({"code": "50110", "msg": "Your IP 203.0.113.184 is not included in your API key's IP whitelist."}),
                ),
                ok(json!([{"perm": "read_only,trade", "ip": "203.0.113.184"}])),
            ]),
        );
        let a = adapter(&kms, &http);
        let mut receipts = vec![];
        let v = a.check_key(&acct(), 3, &mut receipts).await.unwrap();
        assert_eq!(v, pb_formats::keys::KeyVerification::source_ip_refused(3));
        let v = a.check_key(&acct(), 4, &mut receipts).await.unwrap();
        assert!(
            !v.source_ip_refused && v.trade_only && v.ip_locked_to == ["203.0.113.184"],
            "{v:?}"
        );
    }

    /// FORMATS §57.5: instruments answers that must refuse rather than switch a check off. The
    /// instrument's own refusal (51001, not live, another instId only) is Malformed; another exchange
    /// code is that Exchange error; anything unreadable is Protocol / Malformed.
    #[tokio::test]
    async fn instruments_shapes_are_refused() {
        let item = |f: &dyn Fn(&mut Value)| {
            let mut v = json!({"instType": "SPOT", "instId": "BTC-USDT", "quoteCcy": "USDT", "tickSz": "0.1",
                               "lotSz": "0.00000001", "minSz": "0.00001", "state": "live"});
            f(&mut v);
            ok(json!([v]))
        };
        let set = |k: &'static str, x: Value| move |v: &mut Value| v[k] = x.clone();
        let without = |k: &'static str| {
            move |v: &mut Value| {
                v.as_object_mut().unwrap().remove(k);
            }
        };
        type Check = fn(&Result<InstrumentRules, AdapterError>) -> bool;
        let malformed: Check = |r| matches!(r, Err(AdapterError::Malformed(_)));
        let refused: Check = |r| {
            matches!(
                r,
                Err(AdapterError::Malformed(_) | AdapterError::Protocol(_))
            )
        };
        let mut cases: Vec<(Reply, Check, String)> = vec![];
        for s in ["suspend", "preopen", "test", "expired", "LIVE", ""] {
            cases.push((
                item(&set("state", json!(s))),
                malformed,
                format!("state {s:?}"),
            ));
        }
        cases.push((item(&without("state")), malformed, "no state".into()));
        for f in ["tickSz", "lotSz", "minSz"] {
            for (x, what) in [
                (json!("0"), "zero"),
                (json!("-0.1"), "negative"),
                (json!("1e-1"), "exponent"),
                (json!(0.1), "number"),
                (json!(""), "empty"),
                (json!("0.1 "), "padded"),
            ] {
                cases.push((item(&set(f, x)), refused, format!("{f} {what}")));
            }
            cases.push((item(&without(f)), refused, format!("no {f}")));
        }
        cases.push((
            ok(json!([{"instType": "SPOT", "instId": "ETH-USDT", "quoteCcy": "USDT", "tickSz": "0.01",
                       "lotSz": "0.0001", "minSz": "0.001", "state": "live"}])),
            malformed,
            "another instId only".into(),
        ));
        cases.push((
            item(&set("instId", json!("btc-usdt"))),
            malformed,
            "instId in another case".into(),
        ));
        cases.push((ok(json!([])), malformed, "empty list".into()));
        cases.push((ok(json!({})), refused, "data not a list".into()));
        cases.push((
            reply(200, json!({"code": "0", "msg": ""})),
            refused,
            "no data".into(),
        ));
        cases.push((
            reply(
                200,
                json!({"code": "51001", "msg": "Instrument ID doesn't exist.", "data": []}),
            ),
            malformed,
            "51001".into(),
        ));
        cases.push((
            reply(
                200,
                json!({"code": "50011", "msg": "Rate limit reached.", "data": []}),
            ),
            |r| matches!(r, Err(AdapterError::Exchange { code, .. }) if code == "50011"),
            "50011".into(),
        ));
        cases.push((
            reply(503, json!({})),
            |r| matches!(r, Err(AdapterError::ExchangeUnavailable(_))),
            "503".into(),
        ));
        cases.push((
            raw(200, b"<html>"),
            |r| matches!(r, Err(AdapterError::Protocol(_))),
            "not JSON".into(),
        ));
        for (reply, check, why) in cases {
            let (kms, http) = (FakeKms::default(), Script::new(vec![reply]));
            let r = adapter(&kms, &http).rules(&inst("spot:BTC-USDT")).await;
            assert!(check(&r), "{why}: {r:?}");
        }
    }

    /// FORMATS §57.5: the rules as read (our instrument found among others, USD-like quotes accepted,
    /// spot leverage mode), from one unsigned GET per instrument, then cached per boot. A failed or
    /// refused read is not cached: the next plan reads again.
    #[tokio::test]
    async fn rules_values_cache_and_failed_reads() {
        let row = |id: &str, quote: &str, tick: &str| {
            json!({"instType": "SPOT", "instId": id, "quoteCcy": quote, "tickSz": tick,
                   "lotSz": "0.0001", "minSz": "0.001", "state": "live"})
        };
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![
                ok(json!([
                    row("ETH-USDT", "USDT", "0.01"),
                    row("BTC-USDT", "USDT", "0.1")
                ])),
                ok(json!([row("ETH-USDC", "USDC", "0.01")])),
                ok(json!([row("BTC-USD", "USD", "0.5")])),
            ]),
        );
        let a = adapter(&kms, &http);
        let rules = |tick: &str, quote: &str| InstrumentRules {
            tick: dd(tick),
            lot_step: dd("0.0001"),
            min_qty: dd("0.001"),
            kind: ContractKind::Linear {
                quote: quote.into(),
            },
            leverage: LeverageMode::Spot,
        };
        assert_eq!(
            a.rules(&inst("spot:BTC-USDT")).await.unwrap(),
            rules("0.1", "USDT")
        );
        assert_eq!(
            a.rules(&inst("spot:ETH-USDC")).await.unwrap(),
            rules("0.01", "USDC")
        );
        assert_eq!(
            a.rules(&inst("spot:BTC-USD")).await.unwrap(),
            rules("0.5", "USD")
        );
        for s in ["spot:BTC-USDT", "spot:ETH-USDC", "spot:BTC-USD"] {
            a.rules(&inst(s)).await.unwrap();
        }
        a.plan(
            &order("spot:BTC-USDT", "buy", "market", "0.001", None, None, false),
            D::from(64000),
            None,
        )
        .await
        .unwrap();
        let sent = http.sent();
        let urls: Vec<&str> = sent.iter().map(|r| r.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                "https://okx.test/api/v5/public/instruments?instType=SPOT&instId=BTC-USDT",
                "https://okx.test/api/v5/public/instruments?instType=SPOT&instId=ETH-USDC",
                "https://okx.test/api/v5/public/instruments?instType=SPOT&instId=BTC-USD",
            ],
            "one read per instrument, then cached"
        );
        assert!(sent
            .iter()
            .all(|r| r.method == "GET" && r.headers.is_empty() && r.body.is_empty()));

        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![
                Err(HttpError::NotSent("down".into())),
                reply(200, json!({"code": "50011", "msg": "", "data": []})),
                instruments("0.1", "0.00000001", "0.00001", "USDT", "suspend"),
                reply(200, json!({"code": "51001", "msg": "", "data": []})),
                instruments("0", "0.00000001", "0.00001", "USDT", "live"),
                good_rules(),
            ]),
        );
        let a = adapter(&kms, &http);
        let i = inst("spot:BTC-USDT");
        for _ in 0..5 {
            assert!(a.rules(&i).await.is_err());
        }
        assert_eq!(a.rules(&i).await.unwrap().tick, dd("0.1"));
        assert_eq!(a.rules(&i).await.unwrap().tick, dd("0.1"));
        assert_eq!(http.sent().len(), 6, "failed reads are not cached");
    }

    /// FORMATS §56.6: the reference is the ticker's `last` for our instId (found among others), as a
    /// plain positive decimal string; anything else is refused. An exchange error keeps its code with
    /// the message capped at 200 characters and stripped of control characters. Unsigned GET.
    #[tokio::test]
    async fn reference_price_errors() {
        let t = |v: Value| ok(json!([v]));
        let msg = format!("bad\n\r\u{1b}[31m{}", "x".repeat(500));
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![
                ok(
                    json!([{"instId": "ETH-USDT", "last": "1"}, {"instId": "BTC-USDT", "last": "64000.10"}]),
                ),
                ok(json!([{"instId": "ETH-USDT", "last": "1"}])),
                ok(json!([])),
                ok(json!({})),
                t(json!({"instId": "BTC-USDT"})),
                t(json!({"instId": "BTC-USDT", "last": ""})),
                t(json!({"instId": "BTC-USDT", "last": "0"})),
                t(json!({"instId": "BTC-USDT", "last": "-1"})),
                t(json!({"instId": "BTC-USDT", "last": "6.4e4"})),
                t(json!({"instId": "BTC-USDT", "last": 64000})),
                reply(200, json!({"code": "51001", "msg": msg, "data": []})),
                reply(429, json!({"code": "50011"})),
                reply(503, json!({})),
                raw(200, b"<html>"),
            ]),
        );
        let a = adapter(&kms, &http);
        assert_eq!(
            a.reference_price("spot:BTC-USDT").await.unwrap(),
            dd("64000.1")
        );
        for what in [
            "another instrument only",
            "empty list",
            "data not a list",
            "no last",
            "empty last",
            "zero",
            "negative",
            "exponent",
            "number, not string",
        ] {
            assert!(
                matches!(
                    a.reference_price("spot:BTC-USDT").await,
                    Err(AdapterError::Protocol(_))
                ),
                "{what}"
            );
        }
        match a.reference_price("spot:BTC-USDT").await {
            Err(AdapterError::Exchange { code, message }) => {
                assert_eq!(code, "51001");
                assert_eq!(message.chars().count(), 200, "{message:?}");
                assert!(!message.chars().any(char::is_control), "{message:?}");
                assert!(message.starts_with("bad[31mxxx"), "{message:?}");
            }
            other => panic!("{other:?}"),
        }
        for what in ["429", "503"] {
            assert!(
                matches!(
                    a.reference_price("spot:BTC-USDT").await,
                    Err(AdapterError::ExchangeUnavailable(_))
                ),
                "{what}"
            );
        }
        assert!(matches!(
            a.reference_price("spot:BTC-USDT").await,
            Err(AdapterError::Protocol(_))
        ));
        let sent = http.sent();
        assert_eq!(sent.len(), 14);
        assert!(sent.iter().all(|r| r.url
            == "https://okx.test/api/v5/market/ticker?instId=BTC-USDT"
            && r.method == "GET"
            && r.headers.is_empty()));
    }

    /// `OK-ACCESS-TIMESTAMP` is ISO 8601 UTC with milliseconds. Anchors cross-checked with GNU
    /// `date -u` (pre-epoch, century leap rules, end of range, millisecond padding), then every day
    /// from 1900 to 2400 against an independent calendar walk.
    #[test]
    fn iso_timestamps_edge_cases() {
        for (ms, want) in [
            (-1, "1969-12-31T23:59:59.999Z"),
            (-86_400_000, "1969-12-31T00:00:00.000Z"),
            (-2_208_988_800_000, "1900-01-01T00:00:00.000Z"),
            (946_684_799_999, "1999-12-31T23:59:59.999Z"),
            (951_868_800_000, "2000-03-01T00:00:00.000Z"),
            (1_709_164_800_005, "2024-02-29T00:00:00.005Z"),
            (1_709_251_199_050, "2024-02-29T23:59:59.050Z"),
            (4_107_542_399_999, "2100-02-28T23:59:59.999Z"),
            (4_107_542_400_000, "2100-03-01T00:00:00.000Z"),
            (253_402_300_799_999, "9999-12-31T23:59:59.999Z"),
        ] {
            assert_eq!(iso_ms(ms), want, "{ms}");
        }
        let leap = |y: i64| (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let days_in = |y: i64, m: i64| match m {
            2 if leap(y) => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        const T: i64 = 45_296_789; // 12:34:56.789
                                   // Forward from 1970-01-01 to 2400.
        let (mut y, mut m, mut d) = (1970_i64, 1_i64, 1_i64);
        for day in 0..156_000_i64 {
            assert_eq!(
                iso_ms(day * 86_400_000 + T),
                format!("{y:04}-{m:02}-{d:02}T12:34:56.789Z"),
                "day {day}"
            );
            d += 1;
            if d > days_in(y, m) {
                (d, m) = (1, m + 1);
                if m > 12 {
                    (m, y) = (1, y + 1);
                }
            }
        }
        // Backward from 1969-12-31 to 1900-01-01.
        let (mut y, mut m, mut d) = (1969_i64, 12_i64, 31_i64);
        for day in 1..=25_567_i64 {
            assert_eq!(
                iso_ms(-day * 86_400_000 + T),
                format!("{y:04}-{m:02}-{d:02}T12:34:56.789Z"),
                "day -{day}"
            );
            d -= 1;
            if d == 0 {
                m -= 1;
                if m == 0 {
                    (m, y) = (12, y - 1);
                }
                d = days_in(y, m);
            }
        }
    }

    /// FORMATS §35.5, §57.5: a market sell is OKX's own market order, with no price and its size in the base
    /// currency; the quantity goes out normalised but unchanged. prepare refuses a plan
    /// carrying leverage or reduce-only, or another category, before any KMS call.
    #[tokio::test]
    async fn market_sell_and_prepare_guards() {
        let (kms, http) = (FakeKms::default(), Script::new(vec![good_rules()]));
        let a = adapter(&kms, &http);
        let plan = a
            .plan(
                &order(
                    "spot:BTC-USDT",
                    "sell",
                    "market",
                    "0.00100",
                    None,
                    Some("1"),
                    false,
                ),
                D::new(6400037, 2),
                None,
            )
            .await
            .unwrap();
        assert_eq!((plan.limit_price, plan.set_leverage), (None, None));
        let mut receipts = vec![];
        let p = a.prepare(&acct(), &plan, &mut receipts).await.unwrap();
        let r = &p.requests[0];
        let body = std::str::from_utf8(&r.body).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(body).unwrap(),
            json!({"instId": "BTC-USDT", "tdMode": "cash", "side": "sell", "ordType": "market",
                   "tgtCcy": "base_ccy", "sz": "0.001", "clOrdId": CID})
        );
        assert!(!body.contains(char::is_whitespace), "{body}");
        assert_eq!(
            header(r, "OK-ACCESS-SIGN"),
            expected_sign(&format!("{NOW_ISO}POST/api/v5/trade/order{body}"))
        );
        assert_eq!(p.client_order_id, CID);
        assert_eq!(receipts.len(), 1);

        let mut leverage = plan.clone();
        leverage.set_leverage = Some(D::ONE);
        let mut ro = plan.clone();
        ro.reduce_only = true;
        let mut swap = plan.clone();
        swap.instrument = Instrument {
            category: "perp".into(),
            native: "BTC-USDT-SWAP".into(),
        };
        for (bad, why) in [
            (leverage, "leverage"),
            (ro, "reduce-only"),
            (swap, "unknown category"),
        ] {
            assert!(
                matches!(
                    a.prepare(&acct(), &bad, &mut receipts).await,
                    Err(AdapterError::Malformed(_))
                ),
                "{why}"
            );
        }
        assert_eq!(receipts.len(), 1, "no KMS call for a refused plan");
        assert_eq!(*kms.0.lock().unwrap(), 1);
    }
}

/// Rules are read again, once, when an order does not fit the kept tick, lot step or minimum.
mod rules_reread {
    use super::*;
    use pb_formats::order::OrderRequest;

    const SYMBOL: &str = "spot:BTC-USDT";

    fn rules(tick: &str, step: &str, min: &str) -> Reply {
        instruments(tick, step, min, "USDT", "live")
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

#[path = "unit/products.rs"]
mod products;

// What an exchange's integration makes stricter.

/// Settles in 60 s, a 3 s receive window, one code off the list of definite refusals, one more refused permission.
fn tighten() -> box_ex_core::host::Tighten {
    box_ex_core::host::Tighten::of(
        &serde_json::from_value(json!({
            "exchange": "okx",
            "hosts": [{ "api": "api.exchange.example", "private_stream": null, "tls_roots": ["MAA"] }],
            "settle_window_ms": 60000,
            "recv_window_ms": 3000,
            "not_definite": ["51008"],
            "refuse_permissions": ["read_only"]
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

/// OKX has no receive window to send: the integration's has no effect.
#[tokio::test]
async fn an_integration_tightens_okx() {
    let kms = FakeKms::default();
    // The code taken off the list leaves the outcome unknown; another definite one stays a refusal.
    let http = Script::new(vec![
        place("51008", "", "1"),
        place("51008", "", "1"),
        place("51020", "", "1"),
    ]);
    let p = signed("POST", "https://okx.test/api/v5/trade/order", json!({}));
    let kept = adapter(&kms, &http).send(&p).await;
    assert_eq!(
        kept,
        Sent::Rejected {
            code: "51008".into()
        }
    );
    let a = adapter(&kms, &http).with_tighten(tighten());
    assert_eq!(a.send(&p).await, Sent::Unknown);
    assert_eq!(
        a.send(&p).await,
        Sent::Rejected {
            code: "51020".into()
        }
    );
    assert_eq!(a.settle_window(), std::time::Duration::from_secs(60));

    let key = || ok(json!([{"perm": "read_only,trade", "ip": "10.0.0.1"}]));
    let account = account(KeyKind::Hmac, Some("passphrase"));
    // A key that passes by the code alone is refused for the permission the integration refuses.
    let http = Script::new(vec![key(), key()]);
    let plain = adapter(&kms, &http)
        .check_key(&account, 1, &mut vec![])
        .await;
    assert!(plain.unwrap().trade_only);
    let a = adapter(&kms, &http).with_tighten(tighten());
    let v = a.check_key(&account, 1, &mut vec![]).await.unwrap();
    assert!(!v.trade_only);
}
