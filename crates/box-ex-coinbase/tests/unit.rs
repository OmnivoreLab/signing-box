//! box-ex-coinbase against scripted HTTP answers: JWTs that verify (ES256 raw r‖s, EdDSA), the exact
//! order body, the send mapping (FORMATS §23.4, §57.3), status paging, key permissions (§52.7), rules.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use box_ex_coinbase::{der_to_raw_p256, key_verification, sent_of, Coinbase};
use box_ex_core::adapter::{OrderState, OrderStatus, Sent};
use box_ex_core::ports::{
    Account, ExchangeHttp, HttpError, HttpRequest, HttpResponse, KeyKind, KmsError, KmsReceipt,
    KmsSigner, MacAlg, PlainKey, SignAlg, SigningKey,
};
use box_ex_core::{AdapterError, ExchangeAdapter};
use rust_decimal::Decimal as D;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::Mutex;
use zeroize::Zeroizing;

const NOW: i64 = 1_765_000_000_000;
const REQ_ID: &str = "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
const KEY_NAME: &str = "organizations/test-org/apiKeys/test-key";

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

struct NoKms;
impl KmsSigner for NoKms {
    async fn generate_mac(
        &self,
        _: &str,
        _: MacAlg,
        _: &[u8],
    ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        Err(KmsError::NotReached("unused".into()))
    }
    async fn sign(&self, _: &str, _: SignAlg, _: &[u8]) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        Err(KmsError::NotReached("unused".into()))
    }
}

/// A pasted key (signs locally, FORMATS §52.2) and its public key.
fn ec_account() -> (Account, Vec<u8>) {
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &SystemRandom::new(),
    )
    .unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
        .unwrap();
    let key = SigningKey::Plaintext(PlainKey::Private {
        kind: KeyKind::EcdsaP256,
        pkcs8: Zeroizing::new(pkcs8.as_ref().to_vec()),
    });
    (
        Account {
            api_key: KEY_NAME.into(),
            key,
            passphrase: None,
        },
        kp.public_key().as_ref().to_vec(),
    )
}

fn ed_account() -> (Account, Vec<u8>) {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let key = SigningKey::Plaintext(PlainKey::Private {
        kind: KeyKind::Ed25519,
        pkcs8: Zeroizing::new(pkcs8.as_ref().to_vec()),
    });
    (
        Account {
            api_key: KEY_NAME.into(),
            key,
            passphrase: None,
        },
        kp.public_key().as_ref().to_vec(),
    )
}

fn adapter(http: &Script) -> Coinbase<NoKms, &Script> {
    Coinbase::new(NoKms, http, "https://api.coinbase.test:443/")
        .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)))
}

fn order(
    symbol: &str,
    side: &str,
    t: &str,
    qty: &str,
    price: Option<&str>,
    ro: bool,
) -> pb_formats::order::OrderRequest {
    serde_json::from_value(json!({
        "v": 1, "request_id": REQ_ID, "tenant": "a".repeat(64), "key_ref": "b".repeat(64),
        "rulebook_version_seen": 1, "exchange": "coinbase", "symbol": symbol, "side": side, "order_type": t,
        "qty": qty, "price": price, "leverage": null, "reduce_only": ro,
        "time_in_force": (t == "limit").then_some("gtc")
    }))
    .unwrap()
}

fn product(tick: &str, lot: &str, min: &str, quote: &str, status: &str) -> Reply {
    reply(
        200,
        json!({"product_id": "BTC-USD", "price": "64000.12", "price_increment": tick, "base_increment": lot,
        "base_min_size": min, "quote_currency_id": quote, "status": status, "trading_disabled": false,
        "is_disabled": false, "cancel_only": false, "product_type": "SPOT"}),
    )
}

/// Splits `Bearer <jwt>`, checks header and claims, and verifies the signature with `verify`.
fn check_jwt(r: &HttpRequest, method: &str, path: &str, verify: impl Fn(&[u8], &[u8]) -> bool) {
    let auth = r
        .headers
        .iter()
        .find(|(k, _)| k == "Authorization")
        .unwrap()
        .1
        .clone();
    let jwt = auth.strip_prefix("Bearer ").unwrap();
    let parts: Vec<&str> = jwt.split('.').collect();
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(
        (header["kid"].as_str(), header["typ"].as_str()),
        (Some(KEY_NAME), Some("JWT"))
    );
    assert_eq!(header["nonce"].as_str().unwrap().len(), 32);
    assert_eq!(
        (claims["iss"].as_str(), claims["sub"].as_str()),
        (Some("cdp"), Some(KEY_NAME))
    );
    assert_eq!(
        (claims["nbf"].as_i64(), claims["exp"].as_i64()),
        (Some(NOW / 1000), Some(NOW / 1000 + 30))
    );
    assert_eq!(claims["uri"], format!("{method} api.coinbase.test{path}"));
    let sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    assert!(
        verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig),
        "JWT signature verifies"
    );
}

/// FORMATS §35.5, §57.5: a limit buy is `limit_limit_gtc` at its own price, a market buy `market_market_ioc` with no
/// price; the client id the canonical request UUID, signed with an ES256 JWT (raw r‖s) that verifies.
#[tokio::test]
async fn limit_and_market_buys_es256() {
    let http = Script::new(vec![product(
        "0.01",
        "0.00000001",
        "0.00000001",
        "USD",
        "online",
    )]);
    let a = adapter(&http);
    let plan = a
        .plan(
            &order(
                "spot:BTC-USD",
                "buy",
                "limit",
                "0.00123",
                Some("64960.37"),
                false,
            ),
            D::new(6400037, 2),
            Some(150),
        )
        .await
        .unwrap();
    assert_eq!(
        (plan.limit_price.unwrap(), plan.client_order_id.as_str()),
        (D::new(6496037, 2), REQ_ID)
    );
    let (acct, pk) = ec_account();
    let mut receipts = vec![];
    let p = a.prepare(&acct, &plan, &mut receipts).await.unwrap();
    assert!(receipts.is_empty(), "pasted key: no KMS");
    let r = &p.requests[0];
    assert_eq!(
        (r.method.as_str(), r.url.as_str()),
        (
            "POST",
            "https://api.coinbase.test:443/api/v3/brokerage/orders"
        )
    );
    let b: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(
        b,
        json!({"client_order_id": REQ_ID, "product_id": "BTC-USD", "side": "BUY",
        "order_configuration": {"limit_limit_gtc": {"base_size": "0.00123", "limit_price": "64960.37", "post_only": false}}})
    );
    // FORMATS §71.151: no band → Coinbase's own market order, sized in the base asset.
    let native = a
        .plan(
            &order("spot:BTC-USD", "buy", "market", "0.00123", None, false),
            D::new(6400037, 2),
            None,
        )
        .await
        .unwrap();
    assert_eq!(native.limit_price, None);
    let n = a.prepare(&acct, &native, &mut vec![]).await.unwrap();
    let nb: Value = serde_json::from_slice(&n.requests[0].body).unwrap();
    assert_eq!(
        nb,
        json!({"client_order_id": REQ_ID, "product_id": "BTC-USD", "side": "BUY",
        "order_configuration": {"market_market_ioc": {"base_size": "0.00123"}}})
    );
    check_jwt(r, "POST", "/api/v3/brokerage/orders", |msg, sig| {
        sig.len() == 64
            && UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &pk)
                .verify(msg, sig)
                .is_ok()
    });
}

/// EdDSA keys; limit orders are `limit_limit_gtc`; spot refuses reduce-only; only spot exists.
#[tokio::test]
async fn limit_sell_eddsa_and_refusals() {
    let http = Script::new(vec![product(
        "0.01",
        "0.00000001",
        "0.00000001",
        "USD",
        "online",
    )]);
    let a = adapter(&http);
    let plan = a
        .plan(
            &order(
                "spot:BTC-USD",
                "sell",
                "limit",
                "0.001",
                Some("70000.01"),
                false,
            ),
            D::from(64000),
            Some(150),
        )
        .await
        .unwrap();
    let (acct, pk) = ed_account();
    let p = a.prepare(&acct, &plan, &mut vec![]).await.unwrap();
    let b: Value = serde_json::from_slice(&p.requests[0].body).unwrap();
    assert_eq!(
        b["order_configuration"],
        json!({"limit_limit_gtc": {"base_size": "0.001", "limit_price": "70000.01", "post_only": false}})
    );
    assert_eq!(b["side"], "SELL");
    check_jwt(
        &p.requests[0],
        "POST",
        "/api/v3/brokerage/orders",
        |msg, sig| {
            UnparsedPublicKey::new(&signature::ED25519, &pk)
                .verify(msg, sig)
                .is_ok()
        },
    );
    for (o, why) in [
        (
            order("linear:BTC-USD", "buy", "market", "0.001", None, false),
            "not spot",
        ),
        (
            order("spot:BTC-USD", "sell", "market", "0.001", None, true),
            "reduce-only",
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
    let hmac = Account {
        api_key: KEY_NAME.into(),
        key: SigningKey::Plaintext(PlainKey::Hmac(Zeroizing::new(b"s".to_vec()))),
        passphrase: None,
    };
    assert!(matches!(
        a.prepare(&hmac, &plan, &mut vec![]).await,
        Err(AdapterError::Malformed(_))
    ));
}

#[test]
fn der_signatures_become_raw() {
    // r with a leading 0x00 (high bit set), s short (leading zero bytes dropped by DER).
    let mut der = vec![0x30, 0x00, 0x02, 0x21, 0x00];
    der.extend([0x80; 32]);
    der.extend([0x02, 0x1f]);
    der.extend([0x11; 31]);
    der[1] = (der.len() - 2) as u8;
    let raw = der_to_raw_p256(&der).unwrap();
    assert_eq!(&raw[..32], &[0x80; 32]);
    assert_eq!(raw[32], 0);
    assert_eq!(&raw[33..], &[0x11; 31]);
    for bad in [
        vec![],
        vec![0x30, 0x02, 0x02, 0x00],
        vec![0x31, 0x00],
        der[..der.len() - 1].to_vec(),
    ] {
        assert!(der_to_raw_p256(&bad).is_err());
    }
}

/// FORMATS §23.4, §57.3: only listed failures are Rejected; unspecific failures, 403 WAF pages, 429,
/// 5xx and unclear answers are Unknown.
#[test]
fn send_mapping() {
    let fail = |e: &str| {
        reply(
            200,
            json!({"success": false, "error_response": {"error": e, "message": "x"}}),
        )
    };
    let cases = vec![
        (
            reply(
                200,
                json!({"success": true, "success_response": {"order_id": "11111-00000-000000", "client_order_id": REQ_ID}}),
            ),
            Sent::Accepted {
                exchange_order_id: "11111-00000-000000".into(),
            },
        ),
        (
            reply(
                200,
                json!({"success": true, "success_response": {"order_id": ""}}),
            ),
            Sent::Unknown,
        ),
        (
            fail("INSUFFICIENT_FUND"),
            Sent::Rejected {
                code: "INSUFFICIENT_FUND".into(),
            },
        ),
        (
            fail("INVALID_PRICE_PRECISION"),
            Sent::Rejected {
                code: "INVALID_PRICE_PRECISION".into(),
            },
        ),
        (fail("UNKNOWN_FAILURE_REASON"), Sent::Unknown),
        (fail("COMMANDER_REJECTED_NEW_ORDER"), Sent::Unknown),
        (
            reply(
                400,
                json!({"error": "INVALID_ARGUMENT", "message": "size is zero"}),
            ),
            Sent::Rejected {
                code: "INVALID_ARGUMENT".into(),
            },
        ),
        (
            Ok(HttpResponse {
                status: 401,
                headers: vec![],
                body: b"Unauthorized\n".to_vec(),
            }),
            Sent::Rejected {
                code: "UNAUTHENTICATED".into(),
            },
        ),
        (
            reply(
                403,
                json!({"error": "PERMISSION_DENIED", "message": "Missing required scopes"}),
            ),
            Sent::Rejected {
                code: "PERMISSION_DENIED".into(),
            },
        ),
        (
            Ok(HttpResponse {
                status: 403,
                headers: vec![],
                body: b"<html>blocked</html>".to_vec(),
            }),
            Sent::Unknown,
        ),
        (reply(404, json!({"error": "NOT_FOUND"})), Sent::Unknown),
        (
            reply(429, json!({"error": "RESOURCE_EXHAUSTED"})),
            Sent::Unknown,
        ),
        (reply(503, json!({"error": "UNAVAILABLE"})), Sent::Unknown),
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

/// FORMATS §23.4, §52.6: List Orders has no client-id filter: pages are read until the order is found
/// or no page is left; only then NotFound. Errors are never NotFound.
#[tokio::test]
async fn order_status_pages() {
    let o = |cid: &str, status: &str| json!({"order_id": "oid-1", "client_order_id": cid, "status": status});
    let other = "0190a1b2-c3d4-7e5f-8a9b-000000000000";
    let http = Script::new(vec![
        reply(
            200,
            json!({"orders": [o(other, "FILLED")], "has_next": true, "cursor": "1000"}),
        ),
        reply(
            200,
            json!({"orders": [o(REQ_ID, "FILLED")], "has_next": false, "cursor": ""}),
        ),
        reply(
            200,
            json!({"orders": [o(other, "FILLED")], "has_next": false}),
        ),
        reply(
            200,
            json!({"orders": [o(REQ_ID, "CANCELLED")], "has_next": false}),
        ),
        reply(
            200,
            json!({"orders": [o(REQ_ID, "WEIRD")], "has_next": false}),
        ),
        reply(200, json!({"orders": [], "has_next": true})),
        reply(
            200,
            json!({"orders": [], "has_next": true, "cursor": "a&b=c"}),
        ),
        Ok(HttpResponse {
            status: 401,
            headers: vec![],
            body: b"Unauthorized\n".to_vec(),
        }),
        reply(503, json!({})),
    ]);
    let a = adapter(&http);
    let (acct, _) = ec_account();
    let mut r = vec![];
    let found = |s: OrderState| {
        Ok(OrderStatus::Found {
            exchange_order_id: "oid-1".into(),
            state: s,
        })
    };
    assert_eq!(
        a.order_status(&acct, "spot:BTC-USD", REQ_ID, &mut r).await,
        found(OrderState::Filled)
    );
    assert_eq!(
        a.order_status(&acct, "spot:BTC-USD", REQ_ID, &mut r).await,
        Ok(OrderStatus::NotFound)
    );
    assert_eq!(
        a.order_status(&acct, "spot:BTC-USD", REQ_ID, &mut r).await,
        found(OrderState::Closed)
    );
    assert!(matches!(
        a.order_status(&acct, "spot:BTC-USD", REQ_ID, &mut r).await,
        Err(AdapterError::Protocol(_))
    ));
    assert!(
        matches!(
            a.order_status(&acct, "spot:BTC-USD", REQ_ID, &mut r).await,
            Err(AdapterError::Protocol(_))
        ),
        "has_next without cursor"
    );
    assert!(
        matches!(
            a.order_status(&acct, "spot:BTC-USD", REQ_ID, &mut r).await,
            Err(AdapterError::Protocol(_))
        ),
        "unsafe cursor"
    );
    assert!(matches!(
        a.order_status(&acct, "spot:BTC-USD", REQ_ID, &mut r).await,
        Err(AdapterError::Exchange { .. })
    ));
    assert!(matches!(
        a.order_status(&acct, "spot:BTC-USD", REQ_ID, &mut r).await,
        Err(AdapterError::ExchangeUnavailable(_))
    ));
    assert!(matches!(
        a.order_status(
            &acct,
            "spot:BTC-USD",
            "0190A1B2-C3D4-7E5F-8A9B-0C1D2E3F4A5B",
            &mut r
        )
        .await,
        Err(AdapterError::Malformed(_))
    ));
    let sent = http.sent();
    assert_eq!(sent[0].url, "https://api.coinbase.test:443/api/v3/brokerage/orders/historical/batch?product_ids=BTC-USD&limit=1000");
    assert_eq!(sent[1].url, "https://api.coinbase.test:443/api/v3/brokerage/orders/historical/batch?product_ids=BTC-USD&limit=1000&cursor=1000");
}

/// FORMATS §52.7: trade-only = can_trade and not can_transfer; no IP data.
#[test]
fn key_permissions() {
    let v = |t: bool, x: bool| {
        key_verification(
            &json!({"can_view": true, "can_trade": t, "can_transfer": x}),
            4,
        )
        .unwrap()
    };
    let ok = v(true, false);
    assert!(
        ok.trade_only
            && ok.withdrawals_disabled
            && ok.ip_restricted.is_none()
            && ok.ip_locked_to.is_empty()
    );
    assert!(!v(true, true).trade_only && !v(true, true).withdrawals_disabled);
    assert!(!v(false, false).trade_only);
    assert!(key_verification(&json!({"can_trade": true}), 4).is_err());
}

/// FORMATS §56.6, §57.5: public product price; bad product data refused.
#[tokio::test]
async fn reference_and_rules() {
    let http = Script::new(vec![
        product("0.01", "0.00000001", "0.00000001", "USD", "online"),
        Err(HttpError::NotSent("down".into())),
    ]);
    let a = adapter(&http);
    assert_eq!(
        a.reference_price("spot:BTC-USD").await.unwrap(),
        D::new(6400012, 2)
    );
    assert!(matches!(
        a.reference_price("spot:BTC-USD").await,
        Err(AdapterError::ExchangeUnavailable(_))
    ));
    assert_eq!(
        http.sent()[0].url,
        "https://api.coinbase.test:443/api/v3/brokerage/market/products/BTC-USD"
    );
    assert!(http.sent()[0].headers.is_empty());
    for (r, why) in [
        (
            product("0", "0.00000001", "0.00000001", "USD", "online"),
            "zero tick",
        ),
        (
            product("0.01", "0.00000001", "0.00000001", "USD", "delisted"),
            "not online",
        ),
        (
            reply(
                404,
                json!({"error": "NOT_FOUND", "message": "Product BTC-USD not supported"}),
            ),
            "unknown",
        ),
    ] {
        let http = Script::new(vec![r]);
        let res = adapter(&http)
            .plan(
                &order("spot:BTC-USD", "buy", "market", "0.001", None, false),
                D::from(64000),
                None,
            )
            .await;
        assert!(res.is_err(), "{why}: {res:?}");
    }
}

/// Test review pass on ab5b2ae (and the FORMATS §47 clock): the JWT, DER, send / status /
/// key-check / product / prepare edges the first tests leave out, to box-ex-binance's depth.
mod review_gaps {
    use super::*;
    use box_ex_coinbase::{
        CATEGORIES, DEFINITE_FAILURES, DEFINITE_HTTP_ERRORS, JWT_LIFETIME_S, SETTLE_WINDOW,
    };
    use box_ex_core::adapter::OrderPlan;
    use box_ex_core::{Clock, Prepared, TRUSTED_SLACK_MS};
    use pb_formats::order::OrderRequest;
    use pb_formats::record::KmsOp;
    use pb_formats::Exchange;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::time::Duration;

    const BASE: &str = "https://api.coinbase.test:443";
    const HOST: &str = "api.coinbase.test";
    const ARN: &str = "arn:aws:kms:eu-central-1:111122223333:key/k";
    const ORDERS: &str = "/api/v3/brokerage/orders";
    const LIST: &str = "/api/v3/brokerage/orders/historical/batch";
    const PERMS: &str = "/api/v3/brokerage/key_permissions";
    const OTHER_CID: &str = "0190a1b2-c3d4-7e5f-8a9b-000000000000";
    const FIRST_PAGE: &str = "https://api.coinbase.test:443/api/v3/brokerage/orders/historical/batch?product_ids=BTC-USD&limit=1000";

    /// A change to a plan built elsewhere.
    type PlanEdit = fn(&mut OrderPlan);

    /// The error an answer must give.
    #[derive(Clone, Copy, Debug)]
    enum Want {
        Protocol,
        Unavailable,
        Malformed,
        Exchange(&'static str),
    }

    fn err_is<T>(r: &Result<T, AdapterError>, w: Want) -> bool {
        match (r, w) {
            (Err(AdapterError::Protocol(_)), Want::Protocol)
            | (Err(AdapterError::ExchangeUnavailable(_)), Want::Unavailable)
            | (Err(AdapterError::Malformed(_)), Want::Malformed) => true,
            (Err(AdapterError::Exchange { code, .. }), Want::Exchange(c)) => code == c,
            _ => false,
        }
    }

    fn raw(status: u16, b: &[u8]) -> Reply {
        Ok(HttpResponse {
            status,
            headers: vec![],
            body: b.to_vec(),
        })
    }

    fn product_json() -> Value {
        json!({"product_id": "BTC-USD", "price": "64000.12", "price_increment": "0.01",
               "quote_increment": "0.01", "base_increment": "0.00000001", "base_min_size": "0.00000001",
               "quote_currency_id": "USD", "base_currency_id": "BTC", "status": "online",
               "trading_disabled": false, "is_disabled": false, "cancel_only": false,
               "limit_only": false, "post_only": false, "product_type": "SPOT", "alias": "", "alias_to": []})
    }

    /// The good product with `f` applied to its JSON.
    fn product_with(f: impl FnOnce(&mut Value)) -> Reply {
        let mut v = product_json();
        f(&mut v);
        reply(200, v)
    }

    fn good_product() -> Reply {
        product_with(|_| {})
    }

    fn order_with(f: impl FnOnce(&mut Value)) -> OrderRequest {
        let mut v = json!({
            "v": 1, "request_id": REQ_ID, "tenant": "a".repeat(64), "key_ref": "b".repeat(64),
            "rulebook_version_seen": 1, "exchange": "coinbase", "symbol": "spot:BTC-USD", "side": "buy",
            "order_type": "market", "qty": "0.001", "price": null, "leverage": null, "reduce_only": false
        });
        f(&mut v);
        serde_json::from_value(v).unwrap()
    }

    fn market_buy() -> OrderRequest {
        order_with(|_| {})
    }

    /// A market plan for 0.001 BTC-USD (one scripted product answer).
    async fn a_plan() -> OrderPlan {
        let http = Script::new(vec![good_product()]);
        adapter(&http)
            .plan(&market_buy(), D::from(64000), None)
            .await
            .unwrap()
    }

    /// The plan for `o` read against `product` (fresh adapter, so nothing cached), and the number
    /// of requests it took.
    async fn plan_against(
        product: Reply,
        o: &OrderRequest,
    ) -> (Result<OrderPlan, AdapterError>, usize) {
        let http = Script::new(vec![product]);
        let res = adapter(&http).plan(o, D::from(64000), None).await;
        (res, http.sent().len())
    }

    fn perms_ok() -> Reply {
        reply(
            200,
            json!({"can_view": true, "can_trade": true, "can_transfer": false}),
        )
    }

    fn page(orders: Vec<Value>, has_next: bool, cursor: &str) -> Reply {
        reply(
            200,
            json!({"orders": orders, "sequence": "0", "has_next": has_next, "cursor": cursor}),
        )
    }

    fn entry(cid: &str, status: &str) -> Value {
        json!({"order_id": "oid-1", "product_id": "BTC-USD", "client_order_id": cid, "status": status})
    }

    fn receipt(n: usize, answered: bool) -> KmsReceipt {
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

    fn kms_account(kind: KeyKind) -> Account {
        Account {
            api_key: KEY_NAME.into(),
            key: SigningKey::Kms {
                key_arn: ARN.into(),
                kind,
            },
            passphrase: None,
        }
    }

    /// A decoded `Authorization: Bearer <JWT>`.
    struct Jwt {
        header: Value,
        claims: Value,
        input: String,
        sig: Vec<u8>,
    }

    fn jwt_of(r: &HttpRequest) -> Jwt {
        let auth: Vec<&str> = r
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(auth.len(), 1, "exactly one Authorization header: {r:?}");
        let token = auth[0].strip_prefix("Bearer ").expect("Bearer <JWT>");
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "header.claims.signature");
        for p in &parts {
            assert!(
                !p.is_empty()
                    && p.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "base64url without padding: {p}"
            );
        }
        let dec = |p: &str| URL_SAFE_NO_PAD.decode(p).unwrap();
        Jwt {
            header: serde_json::from_slice(&dec(parts[0])).unwrap(),
            claims: serde_json::from_slice(&dec(parts[1])).unwrap(),
            input: format!("{}.{}", parts[0], parts[1]),
            sig: dec(parts[2]),
        }
    }

    fn names(v: &Value) -> BTreeSet<String> {
        v.as_object().unwrap().keys().cloned().collect()
    }

    fn set(a: &[&str]) -> BTreeSet<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    /// The JWT's signature verifies over its input with `pk`, by its `alg` (ES256: raw r‖s).
    fn verifies(j: &Jwt, pk: &[u8]) -> bool {
        match j.header["alg"].as_str() {
            Some("ES256") => {
                j.sig.len() == 64
                    && UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, pk)
                        .verify(j.input.as_bytes(), &j.sig)
                        .is_ok()
            }
            Some("EdDSA") => UnparsedPublicKey::new(&signature::ED25519, pk)
                .verify(j.input.as_bytes(), &j.sig)
                .is_ok(),
            _ => false,
        }
    }

    /// KMS `Sign` as AWS answers it: a DER `ECDSA-Sig-Value` for P-256, the raw 64 bytes for
    /// Ed25519. Records every call (key ARN, algorithm, message).
    struct RecKms {
        ec: EcdsaKeyPair,
        ed: Ed25519KeyPair,
        calls: Mutex<Vec<(String, SignAlg, Vec<u8>)>>,
    }

    impl RecKms {
        fn new() -> Self {
            let rng = SystemRandom::new();
            let alg = &signature::ECDSA_P256_SHA256_ASN1_SIGNING;
            let ec_doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
            let ed_doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            RecKms {
                ec: EcdsaKeyPair::from_pkcs8(alg, ec_doc.as_ref()).unwrap(),
                ed: Ed25519KeyPair::from_pkcs8(ed_doc.as_ref()).unwrap(),
                calls: Mutex::new(vec![]),
            }
        }
        fn public(&self, kind: KeyKind) -> Vec<u8> {
            match kind {
                KeyKind::EcdsaP256 => self.ec.public_key().as_ref().to_vec(),
                _ => self.ed.public_key().as_ref().to_vec(),
            }
        }
        fn calls(&self) -> Vec<(String, SignAlg, Vec<u8>)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl KmsSigner for &RecKms {
        async fn generate_mac(
            &self,
            _: &str,
            _: MacAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            panic!("Coinbase never asks KMS for a MAC")
        }
        async fn sign(
            &self,
            key_arn: &str,
            alg: SignAlg,
            m: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            let n = {
                let mut c = self.calls.lock().unwrap();
                c.push((key_arn.to_string(), alg, m.to_vec()));
                c.len()
            };
            let sig = match alg {
                SignAlg::EcdsaSha256 => self
                    .ec
                    .sign(&SystemRandom::new(), m)
                    .unwrap()
                    .as_ref()
                    .to_vec(),
                SignAlg::Ed25519 => self.ed.sign(m).as_ref().to_vec(),
                SignAlg::RsaPkcs1Sha256 => vec![0; 256],
            };
            Ok((sig, receipt(n, true)))
        }
    }

    /// Answers every Sign with the same bytes (and an answered receipt).
    struct FixedKms(Vec<u8>);
    impl KmsSigner for &FixedKms {
        async fn generate_mac(
            &self,
            _: &str,
            _: MacAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            panic!("Coinbase never asks KMS for a MAC")
        }
        async fn sign(
            &self,
            _: &str,
            _: SignAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            Ok((self.0.clone(), receipt(9, true)))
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
            panic!("Coinbase never asks KMS for a MAC")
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

    /// A trusted clock and an enclave clock that disagree (FORMATS §47).
    struct Split(Option<i64>, i64);
    impl Clock for Split {
        fn trusted_now_ms(&self) -> Option<i64> {
            self.0
        }
        fn local_now_ms(&self) -> i64 {
            self.1
        }
    }

    /// A DER SEQUENCE of two INTEGERs with exactly these contents (no normalisation).
    fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut body = vec![0x02, r.len() as u8];
        body.extend(r);
        body.extend([0x02, s.len() as u8]);
        body.extend(s);
        [vec![0x30, body.len() as u8], body].concat()
    }

    // ---- JWT ----

    /// Coinbase "JWT authentication": every private request (Create Order, List Orders, Get API Key
    /// Permissions) carries exactly one `Bearer` JWT with header {alg, kid, nonce, typ} and claims
    /// {iss: cdp, sub, nbf, exp, uri: "<METHOD> <host><path>"} (no scheme, port or query), a fresh
    /// nonce each, signed verifiably (ES256 raw r‖s, EdDSA). Only POST carries a body and a
    /// Content-Type.
    #[tokio::test]
    async fn jwt_header_and_claims_for_every_request_type() {
        let plan = a_plan().await;
        let (ec, ec_pk) = ec_account();
        let (ed, ed_pk) = ed_account();
        let mut nonces = BTreeSet::new();
        for (acct, alg, pk) in [(ec, "ES256", ec_pk), (ed, "EdDSA", ed_pk)] {
            let http = Script::new(vec![perms_ok(), page(vec![], false, "")]);
            let a = adapter(&http);
            let p = a.prepare(&acct, &plan, &mut vec![]).await.unwrap();
            a.check_key(&acct, 1, &mut vec![]).await.unwrap();
            assert_eq!(
                a.order_status(&acct, "spot:BTC-USD", REQ_ID, &mut vec![])
                    .await,
                Ok(OrderStatus::NotFound)
            );
            let sent = http.sent();
            let reqs = [
                (&p.requests[0], "POST", ORDERS, ""),
                (&sent[0], "GET", PERMS, ""),
                (&sent[1], "GET", LIST, "?product_ids=BTC-USD&limit=1000"),
            ];
            for (r, method, path, query) in reqs {
                let ctx = format!("{alg} {method} {path}");
                assert_eq!(r.method, method, "{ctx}");
                assert_eq!(r.url, format!("{BASE}{path}{query}"), "{ctx}");
                let j = jwt_of(r);
                assert_eq!(
                    names(&j.header),
                    set(&["alg", "kid", "nonce", "typ"]),
                    "{ctx}"
                );
                assert_eq!(
                    names(&j.claims),
                    set(&["exp", "iss", "nbf", "sub", "uri"]),
                    "{ctx}"
                );
                assert_eq!(
                    (
                        j.header["alg"].as_str(),
                        j.header["kid"].as_str(),
                        j.header["typ"].as_str()
                    ),
                    (Some(alg), Some(KEY_NAME), Some("JWT")),
                    "{ctx}"
                );
                let nonce = j.header["nonce"].as_str().unwrap().to_string();
                assert!(
                    nonce.len() == 32
                        && nonce
                            .bytes()
                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                    "{ctx}: nonce {nonce}"
                );
                assert!(nonces.insert(nonce), "{ctx}: a fresh nonce per JWT");
                assert_eq!(
                    (j.claims["iss"].as_str(), j.claims["sub"].as_str()),
                    (Some("cdp"), Some(KEY_NAME)),
                    "{ctx}"
                );
                assert_eq!(
                    (j.claims["nbf"].as_i64(), j.claims["exp"].as_i64()),
                    (Some(NOW / 1000), Some(NOW / 1000 + JWT_LIFETIME_S)),
                    "{ctx}"
                );
                assert_eq!(j.claims["uri"], format!("{method} {HOST}{path}"), "{ctx}");
                assert!(verifies(&j, &pk), "{ctx}: signature");
                let hdrs: Vec<&str> = r.headers.iter().map(|(k, _)| k.as_str()).collect();
                if method == "POST" {
                    assert_eq!(hdrs, ["Authorization", "Content-Type"], "{ctx}");
                    assert_eq!(r.headers[1].1, "application/json", "{ctx}");
                    assert!(!r.body.is_empty(), "{ctx}");
                } else {
                    assert_eq!(hdrs, ["Authorization"], "{ctx}");
                    assert!(r.body.is_empty(), "{ctx}");
                }
            }
        }
    }

    /// The `uri` claim names the host without scheme or port, whatever form `base_url` takes (a
    /// trailing slash, a port, plain http). `base_url` is an origin: a path in it stays in the
    /// request URL but is not part of the claimed host (the convention of every box-ex adapter).
    #[tokio::test]
    async fn uri_claim_names_the_host_without_scheme_or_port() {
        let plan = a_plan().await;
        let (acct, pk) = ec_account();
        for (base, origin) in [
            ("https://api.coinbase.test", "https://api.coinbase.test"),
            ("https://api.coinbase.test/", "https://api.coinbase.test"),
            (
                "https://api.coinbase.test:443",
                "https://api.coinbase.test:443",
            ),
            (
                "https://api.coinbase.test:8443///",
                "https://api.coinbase.test:8443",
            ),
            (
                "http://api.coinbase.test:8080/",
                "http://api.coinbase.test:8080",
            ),
            (
                "https://api.coinbase.test/prefix",
                "https://api.coinbase.test/prefix",
            ),
            (
                "https://api.coinbase.test:8443/prefix/",
                "https://api.coinbase.test:8443/prefix",
            ),
        ] {
            let http = Script::new(vec![perms_ok()]);
            let a = Coinbase::new(NoKms, &http, base)
                .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)));
            let p = a.prepare(&acct, &plan, &mut vec![]).await.unwrap();
            a.check_key(&acct, 1, &mut vec![]).await.unwrap();
            let sent = http.sent();
            for (r, method, path) in [(&p.requests[0], "POST", ORDERS), (&sent[0], "GET", PERMS)] {
                assert_eq!(r.url, format!("{origin}{path}"), "{base}");
                let j = jwt_of(r);
                assert_eq!(j.claims["uri"], format!("{method} {HOST}{path}"), "{base}");
                assert!(verifies(&j, &pk), "{base}");
            }
        }
    }

    /// FORMATS §47: request time is min(enclave clock, trusted now + slack); nbf is its whole
    /// seconds (floored, never rounded up into the future) and exp = nbf + JWT_LIFETIME_S.
    #[tokio::test]
    async fn nbf_is_the_floored_request_time_and_exp_its_lifetime() {
        let plan = a_plan().await;
        let (acct, _) = ed_account();
        let s = NOW / 1000;
        let fixed: [(fn() -> i64, i64); 4] = [
            (|| NOW, s),
            (|| NOW + 999, s),
            (|| NOW + 1000, s + 1),
            (|| NOW - 1, s - 1),
        ];
        let mut clocks: Vec<(Arc<dyn Clock>, i64, String)> = fixed
            .into_iter()
            .map(|(f, nbf)| {
                (
                    Arc::new(box_ex_core::FnClock(f)) as Arc<dyn Clock>,
                    nbf,
                    format!("fixed {}", f()),
                )
            })
            .collect();
        // An enclave clock set an hour fast is held to the trusted now + slack; a slow one stands.
        clocks.push((
            Arc::new(Split(Some(NOW), NOW + 3_600_000)) as Arc<dyn Clock>,
            (NOW + TRUSTED_SLACK_MS) / 1000,
            "enclave fast".into(),
        ));
        clocks.push((
            Arc::new(Split(Some(NOW), NOW - 60_000)) as Arc<dyn Clock>,
            (NOW - 60_000) / 1000,
            "enclave slow".into(),
        ));
        for (clock, nbf, why) in clocks {
            let http = Script::new(vec![]);
            let a = Coinbase::new(NoKms, &http, BASE).with_trusted_clock(clock);
            let p = a.prepare(&acct, &plan, &mut vec![]).await.unwrap();
            let j = jwt_of(&p.requests[0]);
            assert_eq!(
                (j.claims["nbf"].as_i64(), j.claims["exp"].as_i64()),
                (Some(nbf), Some(nbf + JWT_LIFETIME_S)),
                "{why}"
            );
        }
    }

    /// FORMATS §47: no trusted time → no request. `new()` alone (NoClock) or a clock that has no
    /// trusted time yet refuses every signed request with NoTrustedTime before any KMS call or send;
    /// the public product (reference price, rules) needs no request time.
    #[tokio::test]
    async fn no_trusted_time_means_no_signed_request() {
        let plan = a_plan().await;
        let kms = RecKms::new();
        let acct = kms_account(KeyKind::EcdsaP256);
        for clock in [None, Some(Arc::new(Split(None, NOW)) as Arc<dyn Clock>)] {
            let http = Script::new(vec![good_product(), good_product()]);
            let mut a = Coinbase::new(&kms, &http, BASE);
            if let Some(c) = clock {
                a = a.with_trusted_clock(c);
            }
            let mut receipts = vec![];
            assert_eq!(
                a.prepare(&acct, &plan, &mut receipts).await,
                Err(AdapterError::NoTrustedTime)
            );
            assert_eq!(
                a.check_key(&acct, 1, &mut receipts).await,
                Err(AdapterError::NoTrustedTime)
            );
            assert_eq!(
                a.order_status(&acct, "spot:BTC-USD", REQ_ID, &mut receipts)
                    .await,
                Err(AdapterError::NoTrustedTime)
            );
            assert!(receipts.is_empty());
            assert!(http.sent().is_empty(), "nothing signed is sent");
            assert_eq!(
                a.reference_price("spot:BTC-USD").await.unwrap(),
                D::new(6400012, 2)
            );
            a.plan(&market_buy(), D::from(64000), None).await.unwrap();
            assert_eq!(http.sent().len(), 2);
        }
        assert!(kms.calls().is_empty());
    }

    /// Each JWT has its own nonce: the same plan signed again gives the same body but a new JWT
    /// (Ed25519 is deterministic, so only the nonce can tell two of them apart).
    #[tokio::test]
    async fn every_signature_draws_a_fresh_nonce() {
        let plan = a_plan().await;
        let (acct, _) = ed_account();
        let http = Script::new(vec![]);
        let a = adapter(&http);
        let (mut nonces, mut jwts, mut bodies) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        for _ in 0..32 {
            let p = a.prepare(&acct, &plan, &mut vec![]).await.unwrap();
            let r = &p.requests[0];
            let j = jwt_of(r);
            nonces.insert(j.header["nonce"].as_str().unwrap().to_string());
            jwts.insert(r.headers[0].1.clone());
            bodies.insert(r.body.clone());
        }
        assert_eq!((nonces.len(), jwts.len(), bodies.len()), (32, 32, 1));
    }

    // ---- KMS ----

    /// FORMATS §57.1: KMS Sign is asked for exactly the JWT signing input with the key's algorithm
    /// (ECDSA_SHA_256 / ED25519) and ARN, once per request, and each receipt is returned. KMS's DER
    /// ECDSA signature goes out as the JWS raw r‖s and verifies with the key's public key.
    #[tokio::test]
    async fn kms_signs_the_jwt_input_and_returns_receipts() {
        let plan = a_plan().await;
        let kms = RecKms::new();
        for (kind, alg, sign_alg) in [
            (KeyKind::EcdsaP256, "ES256", SignAlg::EcdsaSha256),
            (KeyKind::Ed25519, "EdDSA", SignAlg::Ed25519),
        ] {
            kms.calls.lock().unwrap().clear();
            let http = Script::new(vec![
                perms_ok(),
                page(vec![entry(REQ_ID, "FILLED")], false, ""),
            ]);
            let a = Coinbase::new(&kms, &http, BASE)
                .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)));
            let acct = kms_account(kind);
            let mut receipts = vec![];
            let p = a.prepare(&acct, &plan, &mut receipts).await.unwrap();
            a.check_key(&acct, 1, &mut receipts).await.unwrap();
            a.order_status(&acct, "spot:BTC-USD", REQ_ID, &mut receipts)
                .await
                .unwrap();
            let calls = kms.calls();
            assert_eq!(
                receipts,
                vec![receipt(1, true), receipt(2, true), receipt(3, true)],
                "{kind:?}"
            );
            let sent = http.sent();
            let reqs = [&p.requests[0], &sent[0], &sent[1]];
            assert_eq!(calls.len(), reqs.len(), "{kind:?}");
            for (r, (arn, got_alg, msg)) in reqs.into_iter().zip(calls) {
                let j = jwt_of(r);
                assert_eq!((arn.as_str(), got_alg), (ARN, sign_alg), "{kind:?}");
                assert_eq!(j.header["alg"], alg, "{kind:?}");
                assert_eq!(msg, j.input.as_bytes(), "{kind:?}: KMS signs the JWT input");
                assert!(verifies(&j, &kms.public(kind)), "{kind:?}");
            }
        }
    }

    /// A KMS signature of the wrong shape (an ECDSA answer that is not one DER P-256 signature, an
    /// Ed25519 answer that is not 64 bytes) stops the request; the receipt of the answered call is
    /// kept and nothing is sent.
    #[tokio::test]
    async fn kms_signatures_of_the_wrong_shape_are_refused_and_recorded() {
        let plan = a_plan().await;
        let good_der = der(&[0x11; 32], &[0x22; 32]);
        let cases: Vec<(KeyKind, Vec<u8>)> = vec![
            (KeyKind::EcdsaP256, vec![0x11; 64]),
            (KeyKind::EcdsaP256, vec![]),
            (KeyKind::EcdsaP256, [good_der.clone(), vec![0]].concat()),
            (KeyKind::Ed25519, vec![]),
            (KeyKind::Ed25519, vec![0; 63]),
            (KeyKind::Ed25519, vec![0; 65]),
            (KeyKind::Ed25519, good_der),
        ];
        for (kind, sig) in cases {
            let ctx = format!("{kind:?} {} bytes", sig.len());
            let kms = FixedKms(sig);
            let http = Script::new(vec![perms_ok(), page(vec![], false, "")]);
            let a = Coinbase::new(&kms, &http, BASE)
                .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)));
            let acct = kms_account(kind);
            let mut receipts = vec![];
            assert!(
                err_is(
                    &a.prepare(&acct, &plan, &mut receipts).await,
                    Want::Protocol
                ),
                "{ctx}"
            );
            assert!(
                err_is(&a.check_key(&acct, 1, &mut receipts).await, Want::Protocol),
                "{ctx}"
            );
            assert!(
                err_is(
                    &a.order_status(&acct, "spot:BTC-USD", REQ_ID, &mut receipts)
                        .await,
                    Want::Protocol
                ),
                "{ctx}"
            );
            assert_eq!(receipts, vec![receipt(9, true); 3], "{ctx}");
            assert!(http.sent().is_empty(), "{ctx}");
        }
    }

    /// FORMATS §61.1: a KMS call whose answer was lost (or that AWS refused) stops the request and
    /// its receipt is kept; a call that never reached AWS leaves none. Nothing is sent.
    #[tokio::test]
    async fn kms_failures_stop_and_keep_the_receipt() {
        let plan = a_plan().await;
        for kind in [KeyKind::EcdsaP256, KeyKind::Ed25519] {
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
            let a = Coinbase::new(&kms, &http, BASE)
                .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)));
            let acct = kms_account(kind);
            let mut receipts = vec![];
            assert_eq!(
                a.prepare(&acct, &plan, &mut receipts).await,
                Err(AdapterError::Kms(lost)),
                "{kind:?}"
            );
            assert_eq!(
                a.check_key(&acct, 1, &mut receipts).await,
                Err(AdapterError::Kms(refused)),
                "{kind:?}"
            );
            assert_eq!(
                a.order_status(&acct, "spot:BTC-USD", REQ_ID, &mut receipts)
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

    /// Coinbase takes ECDSA P-256 and Ed25519 keys only: HMAC and RSA keys (KMS or pasted) are
    /// Malformed before anything is signed or sent. A pasted key whose PKCS#8 is not its kind fails
    /// locally, before anything leaves.
    #[tokio::test]
    async fn hmac_and_rsa_keys_are_refused_before_signing() {
        let plan = a_plan().await;
        let kms = RecKms::new();
        let pasted = |key: PlainKey| Account {
            api_key: KEY_NAME.into(),
            key: SigningKey::Plaintext(key),
            passphrase: None,
        };
        let accounts = [
            kms_account(KeyKind::Hmac),
            kms_account(KeyKind::Rsa),
            pasted(PlainKey::Hmac(Zeroizing::new(b"secret".to_vec()))),
            pasted(PlainKey::Private {
                kind: KeyKind::Rsa,
                pkcs8: Zeroizing::new(vec![0x30, 0x00]),
            }),
        ];
        for acct in accounts {
            let http = Script::new(vec![perms_ok(), page(vec![], false, "")]);
            let a = Coinbase::new(&kms, &http, BASE)
                .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)));
            let mut receipts = vec![];
            assert!(
                err_is(
                    &a.prepare(&acct, &plan, &mut receipts).await,
                    Want::Malformed
                ),
                "{acct:?}"
            );
            assert!(
                err_is(&a.check_key(&acct, 1, &mut receipts).await, Want::Malformed),
                "{acct:?}"
            );
            assert!(
                err_is(
                    &a.order_status(&acct, "spot:BTC-USD", REQ_ID, &mut receipts)
                        .await,
                    Want::Malformed
                ),
                "{acct:?}"
            );
            assert!(receipts.is_empty() && http.sent().is_empty(), "{acct:?}");
        }
        assert!(kms.calls().is_empty(), "no KMS call");
        let ed_doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let wrong = pasted(PlainKey::Private {
            kind: KeyKind::EcdsaP256,
            pkcs8: Zeroizing::new(ed_doc.as_ref().to_vec()),
        });
        let http = Script::new(vec![perms_ok()]);
        let a = adapter(&http);
        assert!(matches!(
            a.prepare(&wrong, &plan, &mut vec![]).await,
            Err(AdapterError::Kms(KmsError::Local(_)))
        ));
        assert!(matches!(
            a.check_key(&wrong, 1, &mut vec![]).await,
            Err(AdapterError::Kms(KmsError::Local(_)))
        ));
        assert!(http.sent().is_empty());
    }

    // ---- DER → raw r‖s ----

    /// Random P-256 signatures from aws-lc's ASN.1 signer become r‖s that the FIXED verifier
    /// accepts, each half the DER INTEGER without its sign pad, left-padded to 32 bytes. Runs until
    /// the rare shapes have been seen too: 33-byte (padded), 32-byte with a leading zero, and
    /// shorter integers.
    #[test]
    fn der_to_raw_p256_converts_aws_lc_signatures() {
        let rng = SystemRandom::new();
        let alg = &signature::ECDSA_P256_SHA256_ASN1_SIGNING;
        let (mut padded, mut zero_led, mut short) = (0, 0, 0);
        let mut key: Option<(EcdsaKeyPair, Vec<u8>)> = None;
        let mut i = 0;
        while i < 1000 || short < 2 || zero_led < 2 {
            assert!(i < 100_000, "rare DER shapes never seen");
            if i % 200 == 0 {
                let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
                let kp = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref()).unwrap();
                let pk = kp.public_key().as_ref().to_vec();
                key = Some((kp, pk));
            }
            let (kp, pk) = key.as_ref().unwrap();
            let mut msg = [0u8; 40];
            aws_lc_rs::rand::fill(&mut msg).unwrap();
            let sig = kp.sign(&rng, &msg).unwrap();
            let d = sig.as_ref();
            let raw = der_to_raw_p256(d).unwrap_or_else(|e| panic!("{d:02x?}: {e}"));
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, pk)
                .verify(&msg, &raw)
                .unwrap_or_else(|_| panic!("FIXED verifier refuses the conversion of {d:02x?}"));
            let rl = d[3] as usize;
            let sl = d[4 + rl + 1] as usize;
            let (r, s) = (&d[4..4 + rl], &d[4 + rl + 2..4 + rl + 2 + sl]);
            for (x, half) in [(r, &raw[..32]), (s, &raw[32..])] {
                match x.len() {
                    33 => padded += 1,
                    32 if x[0] == 0 => zero_led += 1,
                    l if l < 32 => short += 1,
                    _ => {}
                }
                let v = if x.len() == 33 { &x[1..] } else { x };
                assert_eq!(&half[32 - v.len()..], v);
                assert!(half[..32 - v.len()].iter().all(|b| *b == 0));
            }
            if i == 0 {
                let mut flipped = raw;
                flipped[63] ^= 1;
                assert!(
                    UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, pk)
                        .verify(&msg, &flipped)
                        .is_err(),
                    "the verifier check is meaningful"
                );
            }
            i += 1;
        }
        assert!(padded > 0);
    }

    /// Valid edge shapes convert exactly; everything that is not one DER SEQUENCE of exactly two
    /// INTEGERs of 1..=32 bytes (33 with a zero pad) is a Protocol error.
    #[test]
    fn der_to_raw_p256_edges_and_malformed_inputs() {
        let (r, s) = ([0x11u8; 32], [0x22u8; 32]);
        let good = der(&r, &s);
        assert_eq!(der_to_raw_p256(&good).unwrap().to_vec(), [r, s].concat());
        let pad = |x: &[u8]| {
            let x = if x.len() == 33 { &x[1..] } else { x };
            [vec![0u8; 32 - x.len()], x.to_vec()].concat()
        };
        for (rr, ss) in [
            (vec![1u8], vec![2u8]),
            (vec![0x7f; 31], [vec![0], vec![0x80; 32]].concat()),
            ([vec![0], vec![0x90; 31]].concat(), vec![0x01; 32]),
        ] {
            assert_eq!(
                der_to_raw_p256(&der(&rr, &ss)).unwrap().to_vec(),
                [pad(&rr), pad(&ss)].concat(),
                "{rr:02x?} {ss:02x?}"
            );
        }
        let edit = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut d = good.clone();
            f(&mut d);
            d
        };
        let mut long_form = vec![0x30, 0x81, 0x44];
        long_form.extend(&good[2..]);
        let mut one_int = vec![0x30, 34, 0x02, 32];
        one_int.extend(r);
        let bad: Vec<(Vec<u8>, &str)> = vec![
            (vec![], "empty"),
            (vec![0x30], "tag only"),
            (vec![0x30, 0x00], "empty SEQUENCE"),
            (edit(&|d| d[0] = 0x31), "SET, not SEQUENCE"),
            (edit(&|d| d[1] += 1), "length past the end"),
            (edit(&|d| d[1] -= 1), "length short of the end"),
            (edit(&|d| d.push(0)), "a byte after the SEQUENCE"),
            (
                edit(&|d| {
                    d.push(0);
                    d[1] += 1
                }),
                "a byte after s inside the SEQUENCE",
            ),
            (long_form, "long-form length"),
            (edit(&|d| d[2] = 0x03), "r is not an INTEGER"),
            (edit(&|d| d[36] = 0x04), "s is not an INTEGER"),
            (der(&[], &s), "empty r"),
            (der(&r, &[]), "empty s"),
            (der(&[0x11; 33], &s), "33-byte r without the zero pad"),
            (der(&r, &[0x22; 33]), "33-byte s without the zero pad"),
            (der(&[[0u8, 0].as_slice(), &r].concat(), &s), "34-byte r"),
            (der(&[0x11; 40], &s), "40-byte r"),
            (one_int, "one INTEGER"),
            (
                edit(&|d| {
                    d.extend([0x02, 0x01, 0x05]);
                    d[1] += 3
                }),
                "three INTEGERs",
            ),
            (
                edit(&|d| {
                    d.pop();
                    d[1] -= 1
                }),
                "s shorter than its length",
            ),
            (
                [vec![0x30, 64], vec![0x11; 64]].concat(),
                "raw r‖s in a SEQUENCE",
            ),
            (vec![0x11; 64], "raw r‖s"),
        ];
        for (b, why) in bad {
            assert!(
                matches!(der_to_raw_p256(&b), Err(AdapterError::Protocol(_))),
                "{why}: {b:02x?}"
            );
        }
    }

    // ---- send ----

    /// FORMATS §23.4, §57.3: every listed failure (success: false) is Rejected with its code; the
    /// list has no duplicates and none of the unspecific values. Unlisted, misspelt, non-string and
    /// missing errors are Unknown, as are specific reasons given only in the preview / new-order
    /// fields, and anything mentioning a duplicate (the order may exist).
    #[test]
    fn every_definite_failure_is_rejected_and_nothing_else() {
        let fail = |e: Value| {
            reply(
                200,
                json!({"success": false, "error_response": {"error": e, "message": "m", "error_details": "d"}}),
            )
        };
        let mut seen = BTreeSet::new();
        for code in DEFINITE_FAILURES {
            assert!(seen.insert(*code), "duplicate {code}");
            assert_eq!(
                sent_of(fail(json!(code))),
                Sent::Rejected {
                    code: code.to_string()
                },
                "{code}"
            );
        }
        for unknown in [
            "UNKNOWN_FAILURE_REASON",
            "COMMANDER_REJECTED_NEW_ORDER",
            "PREVIEW_INSUFFICIENT_FUND",
            "insufficient_fund",
            " INSUFFICIENT_FUND",
            "INSUFFICIENT_FUND ",
            "",
            "SOMETHING_NEW",
        ] {
            assert!(!DEFINITE_FAILURES.contains(&unknown), "{unknown:?} listed");
            assert_eq!(sent_of(fail(json!(unknown))), Sent::Unknown, "{unknown:?}");
        }
        for e in [
            Value::Null,
            json!(1),
            json!(["INSUFFICIENT_FUND"]),
            json!({"code": "INSUFFICIENT_FUND"}),
        ] {
            assert_eq!(sent_of(fail(e.clone())), Sent::Unknown, "{e}");
        }
        for body in [
            json!({"success": false, "error_response": {"error": "UNKNOWN_FAILURE_REASON",
                   "preview_failure_reason": "PREVIEW_INSUFFICIENT_FUND", "new_order_failure_reason": "INSUFFICIENT_FUND"}}),
            json!({"success": false, "error_response": {}}),
            json!({"success": false, "failure_reason": "INSUFFICIENT_FUND"}),
            json!({"success": false}),
        ] {
            assert_eq!(sent_of(reply(200, body.clone())), Sent::Unknown, "{body}");
        }
    }

    /// A definite-looking refusal that mentions a duplicate in any field (the client order id was
    /// already used: the first order may be live), or that still names an order id, is Unknown.
    #[test]
    fn duplicates_and_contradictory_failures_are_unknown() {
        for (field, text) in [
            ("error", "DUPLICATE_CLIENT_ORDER_ID"),
            ("message", "duplicate client_order_id"),
            ("message", "Duplicate client order id"),
            (
                "error_details",
                "order with this client_order_id is a duplicate",
            ),
            ("new_order_failure_reason", "DUPLICATE_ORDER"),
            ("preview_failure_reason", "PREVIEW_DUPLICATE_ORDER"),
        ] {
            let mut er = json!({"error": "INVALID_REQUEST", "message": "m", "error_details": "d"});
            er[field] = json!(text);
            assert_eq!(
                sent_of(reply(200, json!({"success": false, "error_response": er}))),
                Sent::Unknown,
                "{field}: {text}"
            );
            if matches!(field, "error" | "message" | "error_details") {
                let mut http =
                    json!({"error": "INVALID_ARGUMENT", "message": "m", "error_details": "d"});
                http[field] = json!(text);
                for status in [400, 403] {
                    assert_eq!(
                        sent_of(reply(status, http.clone())),
                        Sent::Unknown,
                        "HTTP {status} {field}: {text}"
                    );
                }
            }
        }
        assert_eq!(
            sent_of(reply(
                200,
                json!({"success": false, "success_response": {"order_id": "oid-1"},
                       "error_response": {"error": "INSUFFICIENT_FUND"}})
            )),
            Sent::Unknown,
            "success: false with an order id"
        );
        assert_eq!(
            sent_of(reply(
                200,
                json!({"success": false, "success_response": {"order_id": ""},
                       "error_response": {"error": "INSUFFICIENT_FUND"}})
            )),
            Sent::Rejected {
                code: "INSUFFICIENT_FUND".into()
            },
            "an empty order id names no order"
        );
    }

    /// FORMATS §23.4, §57.3: the mapping per status, body shape and order id shape. Accepted only
    /// for 200 + success true + a non-empty string order id (verbatim); Rejected only for a listed
    /// failure under 200, a listed HTTP code under 400/403, or 401; everything else is Unknown.
    #[test]
    fn send_mapping_by_status_and_body_shape() {
        let accepted = |id: &str| Sent::Accepted {
            exchange_order_id: id.into(),
        };
        let ok_body = |id: Value| json!({"success": true, "success_response": {"order_id": id, "client_order_id": REQ_ID}});
        let uuid = "a8f1c1c2-3b6d-4f0e-9a51-2d6f0c0b9e77";
        let mut cases: Vec<(Reply, Sent, String)> = vec![
            (
                reply(200, ok_body(json!(uuid))),
                accepted(uuid),
                "UUID order id".into(),
            ),
            (
                reply(200, ok_body(json!("11111-00000-000000"))),
                accepted("11111-00000-000000"),
                "any non-empty string, verbatim".into(),
            ),
            (
                reply(200, ok_body(json!(""))),
                Sent::Unknown,
                "empty".into(),
            ),
            (
                reply(200, ok_body(Value::Null)),
                Sent::Unknown,
                "null".into(),
            ),
            (
                reply(200, ok_body(json!(12345))),
                Sent::Unknown,
                "number".into(),
            ),
            (
                reply(200, ok_body(json!(["x"]))),
                Sent::Unknown,
                "array".into(),
            ),
            (
                reply(200, json!({"success": true, "success_response": {}})),
                Sent::Unknown,
                "no order id".into(),
            ),
            (
                reply(200, json!({"success": true, "order_id": "x"})),
                Sent::Unknown,
                "order id outside success_response".into(),
            ),
            (
                reply(
                    200,
                    json!({"success": "true", "success_response": {"order_id": "x"}}),
                ),
                Sent::Unknown,
                "success as a string".into(),
            ),
            (
                reply(
                    200,
                    json!({"success": 1, "success_response": {"order_id": "x"}}),
                ),
                Sent::Unknown,
                "success as a number".into(),
            ),
            (
                reply(200, json!({"success_response": {"order_id": "x"}})),
                Sent::Unknown,
                "no success flag".into(),
            ),
            (
                reply(
                    200,
                    json!({"error_response": {"error": "INSUFFICIENT_FUND"}}),
                ),
                Sent::Unknown,
                "a listed failure without success: false".into(),
            ),
            (
                reply(
                    200,
                    json!({"success": "false", "error_response": {"error": "INSUFFICIENT_FUND"}}),
                ),
                Sent::Unknown,
                "success false as a string".into(),
            ),
            (
                reply(200, json!({"error": "INVALID_ARGUMENT"})),
                Sent::Unknown,
                "an HTTP error code under 200".into(),
            ),
            (reply(200, json!([])), Sent::Unknown, "array".into()),
            (reply(200, json!("ok")), Sent::Unknown, "string".into()),
            (reply(200, Value::Null), Sent::Unknown, "null".into()),
            (raw(200, b""), Sent::Unknown, "empty body".into()),
            (raw(200, b"<html>ok</html>"), Sent::Unknown, "HTML".into()),
            (
                Err(HttpError::MaybeSent("reset".into())),
                Sent::Unknown,
                "maybe sent".into(),
            ),
            (
                Err(HttpError::NotSent("refused".into())),
                Sent::NotSent {
                    reason: "refused".into(),
                },
                "not sent".into(),
            ),
        ];
        for st in [201, 202, 204, 301, 302, 307] {
            cases.push((
                reply(st, ok_body(json!("x"))),
                Sent::Unknown,
                format!("{st} with an order id"),
            ));
        }
        let unlisted = [
            "RESOURCE_EXHAUSTED",
            "UNAVAILABLE",
            "INTERNAL",
            "DEADLINE_EXCEEDED",
            "ABORTED",
            "ALREADY_EXISTS",
            "UNKNOWN",
            "NOT_FOUND",
            "CANCELLED",
            "invalid_argument",
        ];
        for st in [400, 403] {
            for e in DEFINITE_HTTP_ERRORS {
                cases.push((
                    reply(st, json!({"error": e, "message": "m"})),
                    Sent::Rejected {
                        code: e.to_string(),
                    },
                    format!("{st} {e}"),
                ));
            }
            for e in unlisted {
                assert!(!DEFINITE_HTTP_ERRORS.contains(&e), "{e} listed");
                cases.push((
                    reply(st, json!({"error": e})),
                    Sent::Unknown,
                    format!("{st} {e}"),
                ));
            }
            for (b, why) in [
                (raw(st, b"<html>blocked</html>"), "HTML"),
                (raw(st, b""), "empty"),
                (reply(st, json!({"message": "m"})), "no error"),
                (reply(st, json!({"error": 3})), "numeric error"),
                (
                    reply(
                        st,
                        json!({"success": false, "error_response": {"error": "INSUFFICIENT_FUND"}}),
                    ),
                    "a Create Order failure outside 200",
                ),
            ] {
                cases.push((b, Sent::Unknown, format!("{st} {why}")));
            }
        }
        for b in [
            &b""[..],
            b"Unauthorized\n",
            br#"{"error":"UNAUTHENTICATED"}"#,
            br#"{"error":"INTERNAL"}"#,
        ] {
            cases.push((
                raw(401, b),
                Sent::Rejected {
                    code: "UNAUTHENTICATED".into(),
                },
                format!("401 {}", String::from_utf8_lossy(b)),
            ));
        }
        for st in [404, 405, 408, 409, 418, 422, 429, 500, 502, 503, 504] {
            for b in [
                json!({"error": "INVALID_ARGUMENT"}),
                json!({"error": "PERMISSION_DENIED"}),
                json!({"success": false, "error_response": {"error": "INSUFFICIENT_FUND"}}),
                ok_body(json!("x")),
            ] {
                cases.push((reply(st, b.clone()), Sent::Unknown, format!("{st} {b}")));
            }
        }
        for (resp, want, why) in cases {
            assert_eq!(sent_of(resp), want, "{why}");
        }
    }

    /// send takes exactly one request: none or two are refused and nothing leaves; one is sent
    /// once, byte for byte as prepared.
    #[tokio::test]
    async fn send_takes_exactly_one_request() {
        let plan = a_plan().await;
        let (acct, _) = ec_account();
        let http = Script::new(vec![reply(
            200,
            json!({"success": true, "success_response": {"order_id": "oid-9"}}),
        )]);
        let a = adapter(&http);
        let p = a.prepare(&acct, &plan, &mut vec![]).await.unwrap();
        for n in [0usize, 2] {
            let bad = Prepared {
                client_order_id: p.client_order_id.clone(),
                requests: vec![p.requests[0].clone(); n],
            };
            assert_eq!(
                a.send(&bad).await,
                Sent::Rejected {
                    code: "unexpected_request_count".into()
                },
                "{n}"
            );
        }
        assert!(http.sent().is_empty());
        assert_eq!(
            a.send(&p).await,
            Sent::Accepted {
                exchange_order_id: "oid-9".into()
            }
        );
        assert_eq!(http.sent(), vec![p.requests[0].clone()]);
    }

    // ---- order status ----

    /// FORMATS §23.4, §52.6: pages are read in order until the order turns up; each page is its own
    /// signed GET (fresh nonce, uri without the query) with the previous cursor verbatim. Found on
    /// the last allowed page (10) still counts; ten pages without it and more to come is an error
    /// and an eleventh is never read; NotFound only on has_next false.
    #[tokio::test]
    async fn order_status_pages_until_found() {
        let (acct, pk) = ec_account();
        let long = "Zz9-_".repeat(60);
        let http = Script::new(vec![
            page(vec![entry(OTHER_CID, "FILLED")], true, "AbC-_09"),
            page(vec![entry(OTHER_CID, "OPEN")], true, &long),
            page(
                vec![entry(OTHER_CID, "FILLED"), entry(REQ_ID, "OPEN")],
                false,
                "",
            ),
        ]);
        let a = adapter(&http);
        assert_eq!(
            a.order_status(&acct, "spot:BTC-USD", REQ_ID, &mut vec![])
                .await,
            Ok(OrderStatus::Found {
                exchange_order_id: "oid-1".into(),
                state: OrderState::Open
            })
        );
        let sent = http.sent();
        let urls: Vec<&str> = sent.iter().map(|r| r.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                FIRST_PAGE.to_string(),
                format!("{FIRST_PAGE}&cursor=AbC-_09"),
                format!("{FIRST_PAGE}&cursor={long}")
            ]
        );
        let mut nonces = BTreeSet::new();
        for r in &sent {
            let j = jwt_of(r);
            assert_eq!(j.claims["uri"], format!("GET {HOST}{LIST}"));
            assert!(nonces.insert(j.header["nonce"].to_string()));
            assert!(verifies(&j, &pk));
            assert!(r.method == "GET" && r.body.is_empty());
        }

        let mut pages: Vec<Reply> = (1..10)
            .map(|i| page(vec![entry(OTHER_CID, "FILLED")], true, &format!("c{i}")))
            .collect();
        pages.push(page(vec![entry(REQ_ID, "FILLED")], true, "c10"));
        let http = Script::new(pages);
        assert_eq!(
            adapter(&http)
                .order_status(&acct, "spot:BTC-USD", REQ_ID, &mut vec![])
                .await,
            Ok(OrderStatus::Found {
                exchange_order_id: "oid-1".into(),
                state: OrderState::Filled
            }),
            "found on page 10"
        );
        assert_eq!(http.sent().len(), 10);

        let mut pages: Vec<Reply> = (1..=10)
            .map(|i| page(vec![], true, &format!("c{i}")))
            .collect();
        pages.push(page(vec![entry(REQ_ID, "FILLED")], false, ""));
        let http = Script::new(pages);
        assert!(err_is(
            &adapter(&http)
                .order_status(&acct, "spot:BTC-USD", REQ_ID, &mut vec![])
                .await,
            Want::Protocol
        ));
        assert_eq!(http.sent().len(), 10, "no eleventh page");

        let http = Script::new(vec![
            page(vec![entry(OTHER_CID, "FILLED")], true, "c1"),
            page(vec![], false, ""),
        ]);
        assert_eq!(
            adapter(&http)
                .order_status(&acct, "spot:BTC-USD", REQ_ID, &mut vec![])
                .await,
            Ok(OrderStatus::NotFound)
        );
        assert_eq!(http.sent().len(), 2);
    }

    /// The client order id is matched exactly: other strings (case, dashes, whitespace, Coinbase's
    /// empty id for orders placed elsewhere) are other orders; an order whose client_order_id is not
    /// a string cannot be ruled out, so it is an error, never NotFound.
    #[tokio::test]
    async fn order_status_matches_the_client_order_id_exactly() {
        let (acct, _) = ec_account();
        let others = vec![
            entry(&REQ_ID.to_uppercase(), "FILLED"),
            entry(&REQ_ID.replace('-', ""), "FILLED"),
            entry(&format!("{REQ_ID} "), "FILLED"),
            entry(&format!(" {REQ_ID}"), "FILLED"),
            entry("", "FILLED"),
        ];
        let http = Script::new(vec![page(others, false, "")]);
        assert_eq!(
            adapter(&http)
                .order_status(&acct, "spot:BTC-USD", REQ_ID, &mut vec![])
                .await,
            Ok(OrderStatus::NotFound)
        );
        let unreadable: Vec<Value> = vec![
            json!({"order_id": "x", "status": "FILLED"}),
            json!({"order_id": "x", "client_order_id": null, "status": "FILLED"}),
            json!({"order_id": "x", "client_order_id": 7, "status": "FILLED"}),
            json!({"order_id": "x", "client_order_id": [REQ_ID], "status": "FILLED"}),
            json!("an order"),
            Value::Null,
        ];
        for o in unreadable {
            let http = Script::new(vec![page(
                vec![entry(OTHER_CID, "FILLED"), o.clone()],
                false,
                "",
            )]);
            let res = adapter(&http)
                .order_status(&acct, "spot:BTC-USD", REQ_ID, &mut vec![])
                .await;
            assert!(err_is(&res, Want::Protocol), "{o}: {res:?}");
        }
    }

    /// FORMATS §23.4, §52.6: every Coinbase order status maps to a state; unknown, miscased,
    /// missing or non-string statuses are errors (never a guess).
    #[tokio::test]
    async fn order_status_maps_every_coinbase_status() {
        let (acct, _) = ec_account();
        let cases: Vec<(Value, Option<OrderState>)> = vec![
            (json!("OPEN"), Some(OrderState::Open)),
            (json!("PENDING"), Some(OrderState::Open)),
            (json!("QUEUED"), Some(OrderState::Open)),
            (json!("CANCEL_QUEUED"), Some(OrderState::Open)),
            (json!("EDIT_QUEUED"), Some(OrderState::Open)),
            (json!("FILLED"), Some(OrderState::Filled)),
            (json!("CANCELLED"), Some(OrderState::Closed)),
            (json!("EXPIRED"), Some(OrderState::Closed)),
            (
                json!("FAILED"),
                Some(OrderState::Rejected {
                    code: "FAILED".into(),
                }),
            ),
            (json!("UNKNOWN_ORDER_STATUS"), None),
            (json!("open"), None),
            (json!("Filled"), None),
            (json!("CANCELED"), None),
            (json!(""), None),
            (Value::Null, None),
            (json!(7), None),
            (json!(["FILLED"]), None),
        ];
        for (st, want) in cases {
            let http = Script::new(vec![page(
                vec![json!({"order_id": "oid-7", "client_order_id": REQ_ID, "status": st})],
                false,
                "",
            )]);
            let got = adapter(&http)
                .order_status(&acct, "spot:BTC-USD", REQ_ID, &mut vec![])
                .await;
            match want {
                Some(state) => assert_eq!(
                    got,
                    Ok(OrderStatus::Found {
                        exchange_order_id: "oid-7".into(),
                        state
                    }),
                    "{st}"
                ),
                None => assert!(err_is(&got, Want::Protocol), "{st}: {got:?}"),
            }
        }
        let http = Script::new(vec![page(
            vec![json!({"order_id": "oid-7", "client_order_id": REQ_ID})],
            false,
            "",
        )]);
        assert!(err_is(
            &adapter(&http)
                .order_status(&acct, "spot:BTC-USD", REQ_ID, &mut vec![])
                .await,
            Want::Protocol
        ));
    }

    /// FORMATS §23.4: errors are never NotFound. Answers the adapter cannot read (no orders array, a
    /// found order without an order id, has_next that is not a boolean, a cursor missing or not
    /// URL-safe), HTTP errors (a 404 included), rate limits, 5xx and transport failures are errors,
    /// on the first page or a later one; nothing more is read after one.
    #[tokio::test]
    async fn order_status_errors_are_never_not_found() {
        let (acct, _) = ec_account();
        let next = || page(vec![], true, "c1");
        let found = |o: Value| reply(200, json!({"orders": [o], "has_next": false, "cursor": ""}));
        let mut cases: Vec<(Vec<Reply>, Want, String)> = vec![
            (
                vec![found(
                    json!({"client_order_id": REQ_ID, "status": "FILLED"}),
                )],
                Want::Protocol,
                "no order id".into(),
            ),
            (
                vec![found(
                    json!({"order_id": "", "client_order_id": REQ_ID, "status": "FILLED"}),
                )],
                Want::Protocol,
                "empty order id".into(),
            ),
            (
                vec![found(
                    json!({"order_id": 7, "client_order_id": REQ_ID, "status": "FILLED"}),
                )],
                Want::Protocol,
                "numeric order id".into(),
            ),
            (
                vec![reply(200, json!({"has_next": false}))],
                Want::Protocol,
                "no orders".into(),
            ),
            (
                vec![reply(200, json!({"orders": null, "has_next": false}))],
                Want::Protocol,
                "null orders".into(),
            ),
            (
                vec![reply(200, json!({"orders": {}, "has_next": false}))],
                Want::Protocol,
                "orders object".into(),
            ),
            (vec![reply(200, json!([]))], Want::Protocol, "array".into()),
            (vec![raw(200, b"<html>")], Want::Protocol, "HTML".into()),
            (vec![raw(200, b"")], Want::Protocol, "empty".into()),
            (
                vec![reply(200, json!({"orders": []}))],
                Want::Protocol,
                "no has_next".into(),
            ),
            (
                vec![reply(200, json!({"orders": [], "has_next": null}))],
                Want::Protocol,
                "null has_next".into(),
            ),
            (
                vec![reply(200, json!({"orders": [], "has_next": "false"}))],
                Want::Protocol,
                "has_next \"false\"".into(),
            ),
            (
                vec![reply(
                    200,
                    json!({"orders": [], "has_next": "true", "cursor": "c1"}),
                )],
                Want::Protocol,
                "has_next \"true\"".into(),
            ),
            (
                vec![reply(200, json!({"orders": [], "has_next": 0}))],
                Want::Protocol,
                "has_next 0".into(),
            ),
            (
                vec![reply(200, json!({"orders": [], "has_next": true}))],
                Want::Protocol,
                "no cursor".into(),
            ),
            (
                vec![reply(
                    200,
                    json!({"orders": [], "has_next": true, "cursor": null}),
                )],
                Want::Protocol,
                "null cursor".into(),
            ),
            (
                vec![reply(
                    200,
                    json!({"orders": [], "has_next": true, "cursor": 1000}),
                )],
                Want::Protocol,
                "numeric cursor".into(),
            ),
            (
                vec![reply(404, json!({"error": "NOT_FOUND", "message": "x"}))],
                Want::Exchange("NOT_FOUND"),
                "a 404 is not NotFound".into(),
            ),
            (
                vec![reply(400, json!({"error": "INVALID_ARGUMENT"}))],
                Want::Exchange("INVALID_ARGUMENT"),
                "400".into(),
            ),
            (
                vec![reply(403, json!({"error": "PERMISSION_DENIED"}))],
                Want::Exchange("PERMISSION_DENIED"),
                "403".into(),
            ),
            (
                vec![raw(401, b"Unauthorized\n")],
                Want::Exchange("UNAUTHENTICATED"),
                "401".into(),
            ),
            (
                vec![raw(418, b"teapot")],
                Want::Exchange("http_418"),
                "418 text".into(),
            ),
            (
                vec![raw(302, b"")],
                Want::Exchange("http_302"),
                "redirect".into(),
            ),
            (
                vec![Err(HttpError::NotSent("refused".into()))],
                Want::Unavailable,
                "not sent".into(),
            ),
            (
                vec![Err(HttpError::MaybeSent("reset".into()))],
                Want::Unavailable,
                "maybe sent".into(),
            ),
            (
                vec![next(), reply(503, json!({}))],
                Want::Unavailable,
                "503 on page 2".into(),
            ),
            (
                vec![next(), raw(401, b"Unauthorized\n")],
                Want::Exchange("UNAUTHENTICATED"),
                "401 on page 2".into(),
            ),
            (
                vec![next(), raw(200, b"x")],
                Want::Protocol,
                "unreadable page 2".into(),
            ),
            (
                vec![next(), reply(200, json!({"orders": []}))],
                Want::Protocol,
                "page 2 without has_next".into(),
            ),
        ];
        for st in [429, 500, 502, 503, 504] {
            cases.push((
                vec![reply(st, json!({"error": "UNAVAILABLE"}))],
                Want::Unavailable,
                format!("{st}"),
            ));
        }
        for c in [
            "", "a b", "a/b", "a+b", "a%2Fb", "a=b", "a&b", "a#b", "a?b", "\u{e9}", "a\n", "a\u{0}",
        ] {
            cases.push((
                vec![reply(
                    200,
                    json!({"orders": [], "has_next": true, "cursor": c}),
                )],
                Want::Protocol,
                format!("cursor {c:?}"),
            ));
        }
        for (replies, want, why) in cases {
            let n = replies.len();
            let http = Script::new(replies);
            let res = adapter(&http)
                .order_status(&acct, "spot:BTC-USD", REQ_ID, &mut vec![])
                .await;
            assert!(err_is(&res, want), "{why}: {res:?}");
            assert_eq!(http.sent().len(), n, "{why}");
        }
    }

    /// A symbol other than spot, one that would change the query or path, and a client order id
    /// that is not a lowercase canonical UUID are Malformed before anything is signed or sent.
    #[tokio::test]
    async fn order_status_refuses_bad_inputs_before_signing() {
        let kms = RecKms::new();
        let acct = kms_account(KeyKind::EcdsaP256);
        let http = Script::new(vec![]);
        let a = Coinbase::new(&kms, &http, BASE)
            .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)));
        let mut receipts = vec![];
        for sym in [
            "linear:BTC-USD",
            "BTC-USD",
            "spot:",
            "spot:BTC/USD",
            "spot:BTC-USD&limit=1",
            "spot:BTC-USD#",
            "spot:../key_permissions",
        ] {
            assert!(
                err_is(
                    &a.order_status(&acct, sym, REQ_ID, &mut receipts).await,
                    Want::Malformed
                ),
                "{sym}"
            );
        }
        for cid in [
            REQ_ID.to_uppercase(),
            REQ_ID.replace('-', ""),
            String::new(),
            format!("{REQ_ID}&cursor=x"),
            format!("{REQ_ID}\n"),
            format!("{{{REQ_ID}}}"),
        ] {
            assert!(
                err_is(
                    &a.order_status(&acct, "spot:BTC-USD", &cid, &mut receipts)
                        .await,
                    Want::Malformed
                ),
                "{cid:?}"
            );
        }
        assert!(receipts.is_empty() && http.sent().is_empty() && kms.calls().is_empty());
    }

    // ---- key check ----

    /// FORMATS §52.7: Get API Key Permissions shapes. can_view is not needed; can_trade and
    /// can_transfer must be booleans; any other can_* flag that is true means not trade-only; IP data
    /// is never claimed.
    #[test]
    fn key_permissions_shapes() {
        let ok = |v: Value| key_verification(&v, 42).unwrap();
        let v = ok(json!({"can_trade": true, "can_transfer": false}));
        assert_eq!(
            (
                v.trade_only,
                v.withdrawals_disabled,
                v.ip_restricted,
                v.ip_locked_to.len(),
                v.checked_at
            ),
            (true, true, None, 0, 42)
        );
        let v = ok(
            json!({"can_view": true, "can_trade": true, "can_transfer": false,
                          "portfolio_uuid": "p", "portfolio_type": "DEFAULT", "can_other": false}),
        );
        assert!(v.trade_only && v.withdrawals_disabled);
        let v = ok(json!({"can_view": true, "can_trade": false, "can_transfer": true}));
        assert!(!v.trade_only && !v.withdrawals_disabled);
        for extra in ["can_withdraw", "can_borrow", "can_manage", "can_other"] {
            for val in [
                json!(true),
                Value::Null,
                json!("false"),
                json!(0),
                json!({}),
            ] {
                let mut p = json!({"can_view": true, "can_trade": true, "can_transfer": false});
                p[extra] = val.clone();
                let v = ok(p);
                assert!(!v.trade_only && v.withdrawals_disabled, "{extra}: {val}");
            }
        }
        for bad in [
            Value::Null,
            json!([]),
            json!("x"),
            json!({}),
            json!({"can_trade": true}),
            json!({"can_transfer": false}),
            json!({"can_trade": "true", "can_transfer": false}),
            json!({"can_trade": true, "can_transfer": "false"}),
            json!({"can_trade": 1, "can_transfer": 0}),
            json!({"can_trade": true, "can_transfer": null}),
            json!({"can_trade": null, "can_transfer": false}),
            json!({"permissions": {"can_trade": true, "can_transfer": false}}),
        ] {
            assert!(
                matches!(key_verification(&bad, 1), Err(AdapterError::Protocol(_))),
                "{bad}"
            );
        }
    }

    /// FORMATS §52.7, §55.2: a key check that cannot be read is an error, never a verification.
    /// Every attempt is one signed GET of key_permissions (no query, no body); a pasted key makes no
    /// KMS call.
    #[tokio::test]
    async fn check_key_errors_are_never_a_verification() {
        let cases: Vec<(Reply, Want)> = vec![
            (
                raw(401, b"Unauthorized\n"),
                Want::Exchange("UNAUTHENTICATED"),
            ),
            (
                reply(
                    403,
                    json!({"error": "PERMISSION_DENIED", "message": "Missing required scopes"}),
                ),
                Want::Exchange("PERMISSION_DENIED"),
            ),
            (
                reply(404, json!({"error": "NOT_FOUND"})),
                Want::Exchange("NOT_FOUND"),
            ),
            (raw(404, b"Not Found"), Want::Exchange("http_404")),
            (
                reply(429, json!({"error": "RESOURCE_EXHAUSTED"})),
                Want::Unavailable,
            ),
            (reply(500, json!({})), Want::Unavailable),
            (raw(502, b"<html>"), Want::Unavailable),
            (
                reply(503, json!({"error": "UNAVAILABLE"})),
                Want::Unavailable,
            ),
            (raw(200, b"not json"), Want::Protocol),
            (reply(200, json!({})), Want::Protocol),
            (
                reply(200, json!({"can_trade": "true", "can_transfer": false})),
                Want::Protocol,
            ),
            (Err(HttpError::NotSent("refused".into())), Want::Unavailable),
            (Err(HttpError::MaybeSent("reset".into())), Want::Unavailable),
        ];
        let kms = RecKms::new();
        let (acct, pk) = ed_account();
        for (r, want) in cases {
            let http = Script::new(vec![r]);
            let a = Coinbase::new(&kms, &http, BASE)
                .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)));
            let mut receipts = vec![];
            let res = a.check_key(&acct, 1, &mut receipts).await;
            assert!(err_is(&res, want), "{want:?}: {res:?}");
            let sent = http.sent();
            assert_eq!(sent.len(), 1);
            let s = &sent[0];
            assert_eq!(
                (s.method.as_str(), s.url.clone()),
                ("GET", format!("{BASE}{PERMS}"))
            );
            assert!(s.body.is_empty());
            let j = jwt_of(s);
            assert_eq!(j.claims["uri"], format!("GET {HOST}{PERMS}"));
            assert!(verifies(&j, &pk));
            assert!(receipts.is_empty());
        }
        assert!(kms.calls().is_empty(), "a pasted key signs in memory");
    }

    /// Exchange error codes and messages end up in logs and records: a code that is not
    /// `[A-Z0-9_]{1,64}` becomes `http_<status>`; the message loses control characters and is cut
    /// to 200 characters; a missing or non-string message is empty.
    #[tokio::test]
    async fn exchange_errors_are_bounded_and_printable() {
        let (acct, _) = ec_account();
        let long = format!("a\nb\u{7}c\r\t{}", "x".repeat(300));
        let http = Script::new(vec![
            reply(400, json!({"error": "INVALID_ARGUMENT", "message": long})),
            reply(400, json!({"error": "INVALID_ARGUMENT", "message": 5})),
            reply(400, json!({"error": "INVALID_ARGUMENT"})),
        ]);
        let a = adapter(&http);
        match a.check_key(&acct, 1, &mut vec![]).await {
            Err(AdapterError::Exchange { code, message }) => {
                assert_eq!(code, "INVALID_ARGUMENT");
                assert_eq!(message, format!("abc{}", "x".repeat(197)));
            }
            other => panic!("{other:?}"),
        }
        for _ in 0..2 {
            assert_eq!(
                a.check_key(&acct, 1, &mut vec![]).await,
                Err(AdapterError::Exchange {
                    code: "INVALID_ARGUMENT".into(),
                    message: String::new()
                })
            );
        }
        for (st, code) in [
            (400, json!("invalid_argument")),
            (400, json!("A".repeat(65))),
            (403, json!("PERMISSION DENIED")),
            (403, json!("A\nB")),
            (400, json!("")),
            (400, json!("ÉRROR")),
            (404, json!("NOT-FOUND")),
        ] {
            let http = Script::new(vec![reply(st, json!({"error": code, "message": "m"}))]);
            let res = adapter(&http).check_key(&acct, 1, &mut vec![]).await;
            let want = format!("http_{st}");
            assert!(
                matches!(&res, Err(AdapterError::Exchange { code: c, .. }) if *c == want),
                "{code}: {res:?}"
            );
        }
        let at_limit = "A_9".repeat(22)[..64].to_string();
        let http = Script::new(vec![reply(400, json!({"error": at_limit}))]);
        assert_eq!(
            adapter(&http).check_key(&acct, 1, &mut vec![]).await,
            Err(AdapterError::Exchange {
                code: at_limit,
                message: String::new()
            })
        );
    }

    // ---- product: rules and reference ----

    /// FORMATS §57.5: a product is tradable only if online, not trading-disabled, not disabled, not
    /// cancel-only, SPOT, and not an alias of another product; every flag must be exactly right
    /// (missing or another type refuses). A refused product is not cached.
    #[tokio::test]
    async fn product_usability_flags() {
        let mut refusals: Vec<(&str, Option<Value>)> = vec![
            ("status", Some(json!("offline"))),
            ("status", Some(json!("delisted"))),
            ("status", Some(json!("ONLINE"))),
            ("status", Some(json!(""))),
            ("trading_disabled", Some(json!(true))),
            ("trading_disabled", Some(json!("false"))),
            ("is_disabled", Some(json!(true))),
            ("is_disabled", Some(json!(0))),
            ("cancel_only", Some(json!(true))),
            ("product_type", Some(json!("FUTURE"))),
            ("product_type", Some(json!("spot"))),
            ("alias", Some(json!("BTC-USDC"))),
        ];
        for field in [
            "status",
            "trading_disabled",
            "is_disabled",
            "cancel_only",
            "product_type",
        ] {
            refusals.push((field, Some(Value::Null)));
            refusals.push((field, None));
        }
        for (field, val) in refusals {
            let why = format!("{field} {val:?}");
            let http = Script::new(vec![
                product_with(|p| match val {
                    Some(v) => p[field] = v,
                    None => {
                        p.as_object_mut().unwrap().remove(field);
                    }
                }),
                good_product(),
            ]);
            let a = adapter(&http);
            let res = a.plan(&market_buy(), D::from(64000), None).await;
            assert!(err_is(&res, Want::Malformed), "{why}: {res:?}");
            a.plan(&market_buy(), D::from(64000), None)
                .await
                .unwrap_or_else(|e| panic!("{why}: not cached: {e}"));
            assert_eq!(http.sent().len(), 2, "{why}");
        }
        for (field, v) in [("limit_only", json!(true)), ("alias", json!(""))] {
            let (res, _) =
                plan_against(product_with(|p| p[field] = v.clone()), &market_buy()).await;
            assert!(res.is_ok(), "{field} {v}: {res:?}");
        }
    }

    /// FORMATS §57.5: price_increment is the tick (not quote_increment), base_increment the lot step
    /// and base_min_size the minimum: a limit price must be on the tick, and a market order is counted
    /// at the reference. Increments that are zero or negative refuse (Malformed);
    /// ones that are not plain decimal strings are unreadable (Protocol); trailing zeros are fine.
    #[tokio::test]
    async fn product_increments() {
        let odd = || {
            product_with(|p| {
                p["price_increment"] = json!("0.03");
                p["quote_increment"] = json!("0.01");
                p["base_increment"] = json!("0.00001");
                p["base_min_size"] = json!("0.00003");
            })
        };
        let (buy, _) = plan_against(odd(), &order_with(|o| o["qty"] = json!("0.00003"))).await;
        let buy = buy.unwrap();
        assert_eq!(
            (buy.limit_price, buy.notional_usd),
            (None, "1.92".parse::<D>().unwrap()),
            "counted at 64000"
        );
        let sell = order_with(|o| {
            o["side"] = json!("sell");
            o["qty"] = json!("0.00004");
        });
        let (sell, _) = plan_against(odd(), &sell).await;
        let sell = sell.unwrap();
        assert_eq!(
            (sell.limit_price, sell.notional_usd),
            (None, "2.56".parse::<D>().unwrap()),
            "counted at 64000"
        );
        for (price, ok) in [("64000.02", true), ("64000.01", false)] {
            let limit = order_with(|o| {
                o["order_type"] = json!("limit");
                o["time_in_force"] = json!("gtc");
                o["qty"] = json!("0.00003");
                o["price"] = json!(price);
            });
            let (res, _) = plan_against(odd(), &limit).await;
            if ok {
                assert_eq!(res.unwrap().limit_price, Some(price.parse().unwrap()));
            } else {
                assert!(err_is(&res, Want::Malformed), "price {price}: {res:?}");
            }
        }
        for (qty, ok) in [
            ("0.00003", true),
            ("0.00011", true),
            ("0.000035", false),
            ("0.00002", false),
        ] {
            let (res, _) = plan_against(odd(), &order_with(|o| o["qty"] = json!(qty))).await;
            assert_eq!(res.is_ok(), ok, "qty {qty}: {res:?}");
            if !ok {
                assert!(err_is(&res, Want::Malformed), "qty {qty}");
            }
        }
        let (res, _) = plan_against(
            product_with(|p| p["price_increment"] = json!("0.0100")),
            &market_buy(),
        )
        .await;
        assert_eq!(res.unwrap().notional_usd, D::from(64), "trailing zeros");
        for field in ["price_increment", "base_increment", "base_min_size"] {
            let cases: Vec<(Option<Value>, Want)> = vec![
                (Some(json!("0")), Want::Malformed),
                (Some(json!("0.000")), Want::Malformed),
                (Some(json!("-0.01")), Want::Malformed),
                (Some(json!("1e-2")), Want::Protocol),
                (Some(json!(".01")), Want::Protocol),
                (Some(json!("+0.01")), Want::Protocol),
                (Some(json!("0.01 ")), Want::Protocol),
                (Some(json!("")), Want::Protocol),
                (Some(json!(0.01)), Want::Protocol),
                (Some(Value::Null), Want::Protocol),
                (None, Want::Protocol),
            ];
            for (v, want) in cases {
                let r = product_with(|p| match v.clone() {
                    Some(v) => p[field] = v,
                    None => {
                        p.as_object_mut().unwrap().remove(field);
                    }
                });
                let (res, n) = plan_against(r, &market_buy()).await;
                assert!(err_is(&res, want), "{field} {v:?}: {res:?}");
                assert_eq!(n, 1);
            }
        }
    }

    /// Every quote currency is read as USD: it refuses nothing and the value is the plain product.
    #[tokio::test]
    async fn product_quote_currency() {
        for q in ["USD", "USDC", "USDT", "EUR", "BTC"] {
            let r = product_with(|p| p["quote_currency_id"] = json!(q));
            let (res, _) = plan_against(r, &market_buy()).await;
            assert_eq!(res.unwrap().notional_usd, D::from(64), "{q}");
        }
    }

    /// A product answer for another product is unreadable (rules and reference); Coinbase's "no such
    /// product" (404 NOT_FOUND, 400 INVALID_ARGUMENT) refuses the order; other failures are errors
    /// of their kind.
    #[tokio::test]
    async fn product_answers_for_other_products_and_errors() {
        let mut others: Vec<Option<Value>> = [
            json!("ETH-USD"),
            json!("btc-usd"),
            json!("BTC-USD "),
            Value::Null,
            json!(1),
        ]
        .into_iter()
        .map(Some)
        .collect();
        others.push(None);
        for pid in others {
            let r = || {
                product_with(|p| match pid.clone() {
                    Some(v) => p["product_id"] = v,
                    None => {
                        p.as_object_mut().unwrap().remove("product_id");
                    }
                })
            };
            let (res, _) = plan_against(r(), &market_buy()).await;
            assert!(err_is(&res, Want::Protocol), "rules {pid:?}: {res:?}");
            let http = Script::new(vec![r()]);
            let res = adapter(&http).reference_price("spot:BTC-USD").await;
            assert!(err_is(&res, Want::Protocol), "reference {pid:?}: {res:?}");
        }
        for (r, want) in [
            (
                reply(
                    404,
                    json!({"error": "NOT_FOUND", "message": "Product BTC-USD not supported"}),
                ),
                Want::Malformed,
            ),
            (
                reply(400, json!({"error": "INVALID_ARGUMENT"})),
                Want::Malformed,
            ),
            (
                reply(400, json!({"error": "UNKNOWN"})),
                Want::Exchange("UNKNOWN"),
            ),
            (raw(404, b"Not Found"), Want::Exchange("http_404")),
            (
                raw(401, b"Unauthorized\n"),
                Want::Exchange("UNAUTHENTICATED"),
            ),
            (reply(429, json!({})), Want::Unavailable),
            (reply(500, json!({})), Want::Unavailable),
            (reply(503, json!({})), Want::Unavailable),
            (Err(HttpError::NotSent("down".into())), Want::Unavailable),
            (Err(HttpError::MaybeSent("reset".into())), Want::Unavailable),
            (raw(200, b"x"), Want::Protocol),
            (reply(200, json!([])), Want::Protocol),
        ] {
            let (res, n) = plan_against(r, &market_buy()).await;
            assert!(err_is(&res, want), "{want:?}: {res:?}");
            assert_eq!(n, 1);
        }
    }

    /// FORMATS §57.5: rules are read once per symbol and cached for the boot; failed or refused reads
    /// are not cached; each read is a public GET (no JWT, no body). The reference price is never
    /// cached.
    #[tokio::test]
    async fn rules_cache_and_failed_reads() {
        let http = Script::new(vec![
            reply(503, json!({})),
            product_with(|p| p["status"] = json!("offline")),
            good_product(),
            product_with(|p| p["product_id"] = json!("ETH-USD")),
        ]);
        let a = adapter(&http);
        let o = market_buy();
        let plan = || a.plan(&o, D::from(64000), None);
        assert!(err_is(&plan().await, Want::Unavailable));
        assert!(err_is(&plan().await, Want::Malformed));
        for _ in 0..3 {
            plan().await.unwrap();
        }
        assert_eq!(http.sent().len(), 3, "cached after the first good read");
        a.plan(
            &order_with(|o| o["symbol"] = json!("spot:ETH-USD")),
            D::from(3000),
            None,
        )
        .await
        .unwrap();
        let sent = http.sent();
        assert_eq!(sent.len(), 4);
        for (i, r) in sent.iter().enumerate() {
            let id = if i == 3 { "ETH-USD" } else { "BTC-USD" };
            assert_eq!(
                r.url,
                format!("{BASE}/api/v3/brokerage/market/products/{id}")
            );
            assert!(r.method == "GET" && r.headers.is_empty() && r.body.is_empty());
        }

        let http = Script::new(vec![
            good_product(),
            good_product(),
            product_with(|p| p["price"] = json!("65000.50")),
        ]);
        let a = adapter(&http);
        a.plan(&market_buy(), D::from(64000), None).await.unwrap();
        assert_eq!(
            a.reference_price("spot:BTC-USD").await.unwrap(),
            D::new(6400012, 2)
        );
        assert_eq!(
            a.reference_price("spot:BTC-USD").await.unwrap(),
            D::new(650005, 1)
        );
        assert_eq!(http.sent().len(), 3);
    }

    /// FORMATS §56.6: the reference is the product's own positive plain-decimal price, never a
    /// made-up one; symbols outside spot or with URL-significant characters are refused before any
    /// request.
    #[tokio::test]
    async fn reference_price_errors() {
        let mut bad: Vec<Option<Value>> = [
            json!("0"),
            json!("0.000"),
            json!("-1"),
            json!(""),
            Value::Null,
            json!(64000),
            json!("6.4e4"),
            json!("64,000"),
            json!(" 64000"),
        ]
        .into_iter()
        .map(Some)
        .collect();
        bad.push(None);
        for price in bad {
            let http = Script::new(vec![product_with(|p| match price.clone() {
                Some(v) => p["price"] = v,
                None => {
                    p.as_object_mut().unwrap().remove("price");
                }
            })]);
            let res = adapter(&http).reference_price("spot:BTC-USD").await;
            assert!(err_is(&res, Want::Protocol), "{price:?}: {res:?}");
        }
        let http = Script::new(vec![product_with(|p| p["price"] = json!("64000.10"))]);
        assert_eq!(
            adapter(&http)
                .reference_price("spot:BTC-USD")
                .await
                .unwrap(),
            D::new(640001, 1)
        );
        let http = Script::new(vec![]);
        let a = adapter(&http);
        for sym in [
            "linear:BTC-USD",
            "BTC-USD",
            "spot:",
            "spot:BTC/USD",
            "spot:BTC-USD?x=1",
            "spot:../orders",
            "option:BTC-27DEC24-100000-C",
        ] {
            assert!(
                err_is(&a.reference_price(sym).await, Want::Malformed),
                "{sym}"
            );
        }
        assert!(http.sent().is_empty());
    }

    // ---- plan and prepare ----

    /// A plan built elsewhere that Coinbase spot cannot express (leverage, reduce-only, another
    /// category, a symbol that would change the path or body, a client order id that is not the
    /// lowercase canonical UUID) is refused by prepare before anything is signed.
    #[tokio::test]
    async fn prepare_refuses_plans_it_cannot_express() {
        let plan = a_plan().await;
        let kms = RecKms::new();
        let acct = kms_account(KeyKind::EcdsaP256);
        let http = Script::new(vec![]);
        let a = Coinbase::new(&kms, &http, BASE)
            .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)));
        let edits: Vec<(PlanEdit, &str)> = vec![
            (|p| p.set_leverage = Some(D::ONE), "leverage 1"),
            (|p| p.set_leverage = Some(D::from(3)), "leverage 3"),
            (|p| p.reduce_only = true, "reduce-only"),
            (|p| p.instrument.category = "linear".into(), "linear"),
            (|p| p.instrument.category = "future".into(), "future"),
            (
                |p| p.instrument.native = "BTC-USD/../../key_permissions".into(),
                "path",
            ),
            (
                |p| p.instrument.native = "BTC-USD\",\"side\":\"SELL".into(),
                "JSON",
            ),
            (|p| p.instrument.native = String::new(), "empty symbol"),
            (
                |p| p.client_order_id = REQ_ID.to_uppercase(),
                "uppercase id",
            ),
            (|p| p.client_order_id = REQ_ID.replace('-', ""), "32 hex id"),
            (|p| p.client_order_id = String::new(), "empty id"),
            (
                |p| p.client_order_id = format!("{REQ_ID}\",\"side\":\"SELL"),
                "JSON id",
            ),
            (|p| p.client_order_id = format!("{{{REQ_ID}}}"), "braced id"),
        ];
        let mut receipts = vec![];
        for (edit, why) in edits {
            let mut p = plan.clone();
            edit(&mut p);
            assert!(
                err_is(&a.prepare(&acct, &p, &mut receipts).await, Want::Malformed),
                "{why}"
            );
        }
        assert!(receipts.is_empty() && kms.calls().is_empty() && http.sent().is_empty());
    }

    /// FORMATS §35.5, §57.5: the exact body for each side and type: market → market_market_ioc with no
    /// price, limit → limit_limit_gtc at its own price with post_only false; quantities and prices as
    /// plain decimals (no exponent, no trailing zeros).
    #[tokio::test]
    async fn prepare_builds_the_exact_body() {
        let (acct, _) = ec_account();
        let cases = [
            (
                order_with(|o| {
                    o["side"] = json!("sell");
                    o["qty"] = json!("0.00100");
                }),
                D::new(6400037, 2),
                "SELL",
                json!({"market_market_ioc": {"base_size": "0.001"}}),
            ),
            (
                order_with(|o| {
                    o["order_type"] = json!("limit");
                    o["time_in_force"] = json!("gtc");
                    o["qty"] = json!("0.00000001");
                    o["price"] = json!("64000.10");
                }),
                D::from(64000),
                "BUY",
                json!({"limit_limit_gtc": {"base_size": "0.00000001", "limit_price": "64000.1", "post_only": false}}),
            ),
            (
                order_with(|o| o["qty"] = json!("1")),
                D::from(64000),
                "BUY",
                json!({"market_market_ioc": {"base_size": "1"}}),
            ),
        ];
        for (o, reference, side, config) in cases {
            let http = Script::new(vec![good_product()]);
            let a = adapter(&http);
            let band = o.price.as_ref().map(|_| 150);
            let plan = a.plan(&o, reference, band).await.unwrap();
            let p = a.prepare(&acct, &plan, &mut vec![]).await.unwrap();
            assert_eq!(p.client_order_id, REQ_ID);
            let b: Value = serde_json::from_slice(&p.requests[0].body).unwrap();
            assert_eq!(
                b,
                json!({"client_order_id": REQ_ID, "product_id": "BTC-USD", "side": side,
                       "order_configuration": config}),
                "{side} {config}"
            );
        }
    }

    /// An order for another exchange or with a request id that is not a lowercase canonical UUID is
    /// refused before the product is read; leverage above 1 is refused on spot, 1 sets nothing.
    #[tokio::test]
    async fn plan_refuses_before_reading_the_product() {
        let http = Script::new(vec![]);
        let a = adapter(&http);
        for o in [
            order_with(|o| o["exchange"] = json!("binance")),
            order_with(|o| o["request_id"] = json!(REQ_ID.to_uppercase())),
            order_with(|o| o["request_id"] = json!(REQ_ID.replace('-', ""))),
            order_with(|o| o["symbol"] = json!("linear:BTC-USD")),
            order_with(|o| o["symbol"] = json!("spot:BTC/USD")),
        ] {
            assert!(
                err_is(&a.plan(&o, D::from(64000), None).await, Want::Malformed),
                "{} {} {:?}",
                o.symbol,
                o.request_id,
                o.exchange
            );
        }
        assert!(http.sent().is_empty());
        let (res, _) =
            plan_against(good_product(), &order_with(|o| o["leverage"] = json!("2"))).await;
        assert!(err_is(&res, Want::Malformed));
        let (res, _) =
            plan_against(good_product(), &order_with(|o| o["leverage"] = json!("1"))).await;
        assert_eq!(res.unwrap().set_leverage, None);
        let (res, _) =
            plan_against(good_product(), &order_with(|o| o["price"] = json!("64000"))).await;
        assert!(err_is(&res, Want::Malformed), "a market order with a price");
    }

    /// The adapter's identity and windows: Coinbase, spot only, the canonical UUID as client order
    /// id; the settle window outlasts any JWT the box signed (its lifetime plus the trusted-time
    /// slack), and the lifetime is within Coinbase's 120 s.
    #[test]
    fn identity_and_windows() {
        let http = Script::new(vec![]);
        let a = adapter(&http);
        assert_eq!(a.exchange(), Exchange::Coinbase);
        assert_eq!(a.categories().to_vec(), vec!["spot"]);
        assert_eq!(CATEGORIES.to_vec(), vec!["spot"]);
        assert_eq!(a.settle_window(), SETTLE_WINDOW);
        const { assert!(JWT_LIFETIME_S > 0 && JWT_LIFETIME_S <= 120) };
        // The last moment Coinbase may accept a signed request: exp ≤ trusted now + slack + lifetime,
        // plus the 60 s leeway common JWT validators allow (Coinbase documents none).
        let last_acceptance = Duration::from_secs(JWT_LIFETIME_S as u64 + 60)
            + Duration::from_millis(TRUSTED_SLACK_MS as u64);
        assert!(SETTLE_WINDOW > last_acceptance, "{SETTLE_WINDOW:?}");
        assert_eq!(a.client_order_id(REQ_ID).unwrap(), REQ_ID);
        for bad in [
            REQ_ID.to_uppercase(),
            REQ_ID.replace('-', ""),
            String::new(),
            "x".into(),
        ] {
            assert!(err_is(&a.client_order_id(&bad), Want::Malformed), "{bad}");
        }
    }
}

/// Rules are read again, once, when an order does not fit the kept tick, lot step or minimum.
mod rules_reread {
    use super::*;
    use pb_formats::order::OrderRequest;

    const SYMBOL: &str = "spot:BTC-USD";

    fn rules(tick: &str, step: &str, min: &str) -> Reply {
        product(tick, step, min, "USD", "online")
    }

    fn make(kind: &str, qty: &str, price: Option<&str>) -> OrderRequest {
        order(SYMBOL, "buy", kind, qty, price, false)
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
            let http = Script::new(vec![
                rules("0.5", "0.001", "0.01"),
                rules("0.1", "0.0001", "0.0001"),
            ]);
            let a = adapter(&http);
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
        let http = Script::new(vec![
            rules("0.5", "0.001", "0.001"),
            rules("0.1", "0.001", "0.001"),
            rules("0.01", "0.001", "0.001"),
        ]);
        let a = adapter(&http);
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

/// Every order PB can describe, cancel and amend, whether they are in force, and fills.
mod orders_and_changes {
    use super::*;
    use box_ex_coinbase::{
        cancel_sent_of, edit_sent_of, rfc3339, rfc3339_ms, CANCEL_NO_ORDER, CANCEL_OTHER,
        CANCEL_UNREAD, DEFINITE_CANCEL_FAILURES, DEFINITE_EDIT_FAILURES, ENDPOINTS, PUBLIC_PRODUCT,
    };
    use box_ex_core::adapter::{plan_cancel, Fill, OrderPlan};
    use box_ex_core::{Instrument, Prepared};
    use pb_formats::order::OrderRequest;

    const BASE: &str = "https://api.coinbase.test:443";
    const ORDERS: &str = "/api/v3/brokerage/orders";
    const LIST: &str = "/api/v3/brokerage/orders/historical/batch";
    const FILLS: &str = "/api/v3/brokerage/orders/historical/fills";
    const OID: &str = "a8f1c1c2-3b6d-4f0e-9a51-2d6f0c0b9e77";
    const SINCE: i64 = 1_764_999_600_500; // 2025-12-06T05:40:00.500Z
    const FIRST_FILLS: &str =
        "product_types=SPOT&start_sequence_timestamp=2025-12-06T05:39:59Z&limit=100";

    fn good_product() -> Reply {
        product("0.01", "0.00000001", "0.00000001", "USD", "online")
    }

    /// A spot BTC-USD order of 0.5 with these fields on top.
    fn request(fields: Value) -> OrderRequest {
        let mut v = json!({
            "v": 1, "request_id": REQ_ID, "tenant": "a".repeat(64), "key_ref": "b".repeat(64),
            "rulebook_version_seen": 1, "exchange": "coinbase", "symbol": "spot:BTC-USD",
            "side": "buy", "order_type": "limit", "qty": "0.5", "price": "64000.1",
            "leverage": null, "reduce_only": false
        });
        for (k, x) in fields.as_object().unwrap() {
            v[k] = x.clone();
        }
        serde_json::from_value(v).unwrap()
    }

    fn amend_request(kind: &str) -> OrderRequest {
        request(json!({"change": {"action": "amend", "exchange_order_id": OID, "kind": kind}}))
    }

    fn cancel_plan(id: &str, kind: &str) -> Result<OrderPlan, AdapterError> {
        let o = request(json!({
            "order_type": "market", "qty": "0", "price": null,
            "change": {"action": "cancel", "exchange_order_id": id, "kind": kind}
        }));
        plan_cancel(
            &o,
            Instrument::parse("spot:BTC-USD", &["spot"]).unwrap(),
            REQ_ID.into(),
        )
    }

    async fn plan_of(o: &OrderRequest) -> Result<OrderPlan, AdapterError> {
        let http = Script::new(vec![good_product()]);
        adapter(&http).plan(o, D::from(64000), None).await
    }

    async fn prepared(plan: &OrderPlan) -> Result<Prepared, AdapterError> {
        let http = Script::new(vec![]);
        let (acct, _) = ec_account();
        adapter(&http).prepare(&acct, plan, &mut vec![]).await
    }

    fn body(p: &Prepared) -> Value {
        assert_eq!(p.requests.len(), 1);
        assert_eq!(p.requests[0].method, "POST");
        serde_json::from_slice(&p.requests[0].body).unwrap()
    }

    /// The whole body for every order Coinbase has an exact match for, for both sides.
    #[tokio::test]
    async fn every_order_kind_has_its_exact_body() {
        let lim = |post_only: bool| {
            json!({"limit_limit_gtc":
                {"base_size": "0.5", "limit_price": "64000.1", "post_only": post_only}})
        };
        let stop = |direction: &str| {
            json!({"stop_limit_stop_limit_gtc": {"base_size": "0.5", "limit_price": "64000.1",
                "stop_price": "63999.5", "stop_direction": direction}})
        };
        let cases = [
            (json!({"time_in_force": "gtc"}), lim(false)),
            (
                json!({"time_in_force": "gtc", "margin_mode": "cash"}),
                lim(false),
            ),
            (json!({"time_in_force": "gtc", "leverage": "1"}), lim(false)),
            (json!({"time_in_force": "post_only"}), lim(true)),
            (
                json!({"time_in_force": "ioc"}),
                json!({"sor_limit_ioc": {"base_size": "0.5", "limit_price": "64000.1"}}),
            ),
            (
                json!({"time_in_force": "fok"}),
                json!({"limit_limit_fok": {"base_size": "0.5", "limit_price": "64000.1"}}),
            ),
            (
                json!({"order_type": "market", "price": null}),
                json!({"market_market_ioc": {"base_size": "0.5"}}),
            ),
            (
                json!({"order_type": "market", "price": null, "time_in_force": "ioc"}),
                json!({"market_market_ioc": {"base_size": "0.5"}}),
            ),
            (
                json!({"time_in_force": "gtc", "trigger": {"price": "63999.50", "direction": "up"}}),
                stop("STOP_DIRECTION_STOP_UP"),
            ),
            (
                json!({"time_in_force": "gtc", "trigger": {"price": "63999.50", "direction": "down"}}),
                stop("STOP_DIRECTION_STOP_DOWN"),
            ),
        ];
        for (fields, config) in cases {
            for (side, sent_side) in [("buy", "BUY"), ("sell", "SELL")] {
                let mut fields = fields.clone();
                fields["side"] = json!(side);
                let plan = plan_of(&request(fields.clone())).await.unwrap();
                let p = prepared(&plan).await.unwrap();
                assert_eq!(p.requests[0].url, format!("{BASE}{ORDERS}"), "{fields}");
                assert_eq!(
                    body(&p),
                    json!({"client_order_id": REQ_ID, "product_id": "BTC-USD", "side": sent_side,
                           "order_configuration": config}),
                    "{fields}"
                );
            }
        }
    }

    /// Every order without an exact match is refused with its reason, when planned and when signed: nothing is
    /// filled in, dropped or turned into another order.
    #[tokio::test]
    async fn orders_without_an_exact_match_are_refused() {
        let up = json!({"price": "63999.5", "direction": "up"});
        let no_tif = "time_in_force: a Coinbase limit order needs one: gtc, ioc, fok or post_only";
        let ioc_only = "time_in_force: a Coinbase spot market order is ioc only";
        let gtc_only = "time_in_force: a Coinbase stop-limit order is gtc only";
        let no_direction = "trigger.direction: a Coinbase stop-limit order needs one";
        let stop_market = "trigger: Coinbase has no stop order without a limit price";
        let tp = "take_profit: Coinbase has no take-profit that closes at the market";
        let sl = "stop_loss: Coinbase has no stop-loss that closes at the market";
        let cash = "margin_mode: Coinbase spot orders are cash only";
        let market = |more: Value| {
            let mut v = json!({"order_type": "market", "price": null});
            for (k, x) in more.as_object().unwrap() {
                v[k] = x.clone();
            }
            v
        };
        let cases = [
            (json!({}), no_tif),
            (json!({"trigger": up}), no_tif),
            (market(json!({"time_in_force": "gtc"})), ioc_only),
            (market(json!({"time_in_force": "fok"})), ioc_only),
            (market(json!({"time_in_force": "post_only"})), ioc_only),
            (market(json!({"trigger": up})), stop_market),
            (
                market(json!({"trigger": up, "time_in_force": "ioc"})),
                stop_market,
            ),
            (
                market(json!({"trigger": up, "time_in_force": "gtc"})),
                stop_market,
            ),
            (json!({"trigger": up, "time_in_force": "ioc"}), gtc_only),
            (json!({"trigger": up, "time_in_force": "fok"}), gtc_only),
            (
                json!({"trigger": up, "time_in_force": "post_only"}),
                gtc_only,
            ),
            (
                json!({"trigger": {"price": "63999.5", "direction": null}, "time_in_force": "gtc"}),
                no_direction,
            ),
            (json!({"time_in_force": "gtc", "take_profit": "70000"}), tp),
            (json!({"time_in_force": "gtc", "stop_loss": "60000"}), sl),
            (
                json!({"time_in_force": "gtc", "take_profit": "70000", "stop_loss": "60000"}),
                tp,
            ),
            (market(json!({"take_profit": "70000"})), tp),
            (market(json!({"stop_loss": "60000"})), sl),
            (
                json!({"time_in_force": "gtc", "margin_mode": "cross"}),
                cash,
            ),
            (
                json!({"time_in_force": "gtc", "margin_mode": "isolated"}),
                cash,
            ),
            (market(json!({"margin_mode": "cross"})), cash),
        ];
        let good = plan_of(&request(json!({"time_in_force": "gtc"})))
            .await
            .unwrap();
        for (fields, why) in cases {
            let o = request(fields.clone());
            let want = AdapterError::Malformed(why.into());
            assert_eq!(plan_of(&o).await, Err(want.clone()), "{fields}");
            // The same plan made elsewhere is refused before it is signed.
            let mut plan = good.clone();
            if o.price.is_none() {
                plan.limit_price = None;
            }
            plan.terms.time_in_force = o.time_in_force;
            plan.terms.margin_mode = o.margin_mode;
            plan.terms.trigger = o
                .trigger
                .as_ref()
                .map(|t| (t.price.0.parse().unwrap(), t.direction));
            plan.terms.take_profit = o.take_profit.as_ref().map(|p| p.0.parse().unwrap());
            plan.terms.stop_loss = o.stop_loss.as_ref().map(|p| p.0.parse().unwrap());
            assert_eq!(prepared(&plan).await, Err(want), "{fields}");
        }
    }

    /// The read before a cancel of [`OID`] on BTC-USD.
    fn cancel_look() -> String {
        format!("{BASE}{LIST}?product_ids=BTC-USD&order_ids={OID}&limit=50")
    }

    /// A cancel names exactly one order, whatever its kind, after a read of it; an amend carries the whole new size and price.
    #[tokio::test]
    async fn cancel_and_amend_bodies() {
        for kind in ["order", "trigger"] {
            let p = prepared(&cancel_plan(OID, kind).unwrap()).await.unwrap();
            assert_eq!(p.client_order_id, REQ_ID);
            let [look, cancel] = &p.requests[..] else {
                panic!("{p:?}");
            };
            assert_eq!(
                (look.method.as_str(), look.url.as_str(), &look.body[..]),
                ("GET", cancel_look().as_str(), &b""[..])
            );
            assert_eq!(
                (cancel.method.as_str(), cancel.url.clone()),
                ("POST", format!("{BASE}{ORDERS}/batch_cancel"))
            );
            let body: Value = serde_json::from_slice(&cancel.body).unwrap();
            assert_eq!(body, json!({"order_ids": [OID]}), "{kind}");
        }
        let plan = plan_of(&amend_request("order")).await.unwrap();
        let p = prepared(&plan).await.unwrap();
        assert_eq!(p.client_order_id, REQ_ID);
        assert_eq!(p.requests[0].url, format!("{BASE}{ORDERS}/edit"));
        assert_eq!(
            body(&p),
            json!({"order_id": OID, "size": "0.5", "price": "64000.1"})
        );
    }

    /// An amend is planned like a new limit order of its size and price: on the tick and lot step, valued the same,
    /// without a time in force. A cancel is never planned here.
    #[tokio::test]
    async fn an_amend_is_planned_like_a_new_order() {
        let new = plan_of(&request(json!({"time_in_force": "gtc"})))
            .await
            .unwrap();
        let mut amend = plan_of(&amend_request("order")).await.unwrap();
        // 0.5 at its own price of 64000.1.
        assert_eq!(amend.notional_usd, D::new(3_200_005, 2));
        assert_eq!(
            amend.change.take().map(|c| c.exchange_order_id),
            Some(OID.to_string())
        );
        amend.terms.time_in_force = new.terms.time_in_force;
        assert_eq!(amend, new);
        for (field, v, why) in [
            (
                "price",
                "64000.001",
                "price 64000.001 is not on the tick 0.01",
            ),
            (
                "qty",
                "0.500000001",
                "quantity 0.500000001 is not a multiple of the lot step 0.00000001",
            ),
        ] {
            let mut o = serde_json::to_value(amend_request("order")).unwrap();
            o[field] = json!(v);
            let o: OrderRequest = serde_json::from_value(o).unwrap();
            assert_eq!(plan_of(&o).await, Err(AdapterError::Malformed(why.into())));
        }
        let http = Script::new(vec![]);
        let cancel = request(json!({
            "order_type": "market", "qty": "0", "price": null,
            "change": {"action": "cancel", "exchange_order_id": OID, "kind": "order"}
        }));
        assert!(matches!(
            adapter(&http).plan(&cancel, D::from(64000), None).await,
            Err(AdapterError::Malformed(_))
        ));
        assert!(http.sent().is_empty());
    }

    async fn size(plan: &OrderPlan, r: Reply) -> Result<D, AdapterError> {
        let http = Script::new(vec![r]);
        let (acct, _) = ec_account();
        let s = adapter(&http).order_size(&acct, plan, &mut vec![]).await;
        let sent = http.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            (sent[0].method.as_str(), sent[0].url.clone()),
            ("GET", format!("{BASE}{LIST}?order_ids={OID}&limit=50"))
        );
        s
    }

    /// The whole size the order has now, filled part included: its latest edit's, else its own.
    #[tokio::test]
    async fn the_size_of_an_open_order() {
        let plan = plan_of(&amend_request("order")).await.unwrap();
        let edits = json!([
            {"replace_accept_timestamp": "2025-12-06T05:41:00Z", "size": "0.7", "price": "1"},
            {"replace_accept_timestamp": "2025-12-06T05:40:00Z", "size": "2", "price": "1"}
        ]);
        for (fields, want) in [
            (json!({}), "1"),
            (json!({"filled_size": "0.4"}), "1"),
            (
                json!({"size_in_quote": false, "current_pending_replace": null}),
                "1",
            ),
            (json!({"edit_history": edits}), "0.7"),
        ] {
            assert_eq!(
                size(&plan, listed(fields.clone())).await,
                Ok(want.parse::<D>().unwrap()),
                "{fields}"
            );
        }
    }

    /// Without a certain size there is no amend: the order is missing, finished, changing, of another product or kind
    /// (a stop-limit order named as a plain one), or the answer is unclear.
    #[tokio::test]
    async fn an_uncertain_size_is_an_error() {
        let plan = plan_of(&amend_request("order")).await.unwrap();
        let mut replies = vec![
            reply(200, json!({"orders": [], "has_next": false})),
            reply(
                200,
                json!({"orders": [], "has_next": false, "proof_token_required": true}),
            ),
            reply(200, json!({"orders": []})),
            reply(503, json!({})),
        ];
        for st in [
            "PENDING",
            "QUEUED",
            "FILLED",
            "CANCELLED",
            "EXPIRED",
            "FAILED",
            "CANCEL_QUEUED",
            "EDIT_QUEUED",
            "UNKNOWN_ORDER_STATUS",
            "",
        ] {
            replies.push(listed(json!({"status": st})));
        }
        for fields in [
            json!({"order_id": "other"}),
            json!({"product_id": "ETH-USD"}),
            json!({"pending_cancel": true}),
            json!({"size_in_quote": true}),
            json!({"current_pending_replace": {"size": "0.5", "price": "64000.1"}}),
            json!({"edit_history": [{"size": "0.5", "price": "64000.1"}]}),
            json!({"order_configuration": {}}),
            json!({"order_configuration": {"limit_limit_gtc": {"base_size": "0", "limit_price": "1"}}}),
            json!({"order_configuration": {"limit_limit_gtc": {"quote_size": "5", "limit_price": "1"}}}),
            json!({"order_configuration": {"limit_limit_gtd": {"base_size": "1", "limit_price": "1"}}}),
        ] {
            replies.push(listed(fields));
        }
        for r in replies {
            let why = format!("{r:?}");
            let s = size(&plan, r).await;
            assert!(s.is_err(), "{why}: {s:?}");
        }
        // Edited or not, and whatever the request calls it.
        let stop = json!({"stop_limit_stop_limit_gtc": {"base_size": "1", "limit_price": "63000",
            "stop_price": "62999", "stop_direction": "STOP_DIRECTION_STOP_UP"}});
        let edit = json!([
            {"replace_accept_timestamp": "2025-12-06T05:41:00Z", "size": "0.7", "price": "1"}
        ]);
        for fields in [
            json!({"order_configuration": stop}),
            json!({"order_configuration": stop, "edit_history": edit}),
        ] {
            assert_eq!(
                size(&plan, listed(fields)).await,
                Err(AdapterError::Malformed(
                    "kind: Coinbase amends gtc limit orders, not waiting stop-limit orders".into()
                ))
            );
        }
        // Only an amend has a size to ask for.
        let http = Script::new(vec![]);
        let (acct, _) = ec_account();
        let new = plan_of(&request(json!({"time_in_force": "gtc"})))
            .await
            .unwrap();
        for p in [new, cancel_plan(OID, "order").unwrap()] {
            assert!(adapter(&http)
                .order_size(&acct, &p, &mut vec![])
                .await
                .is_err());
        }
        assert!(http.sent().is_empty());
    }

    /// A change that is not whole, names anything but one plain order id, or carries a new order's terms is refused.
    #[tokio::test]
    async fn changes_that_cannot_be_sent_are_refused() {
        assert_eq!(
            plan_of(&amend_request("trigger")).await,
            Err(AdapterError::Malformed(
                "kind: Coinbase amends gtc limit orders, not waiting stop-limit orders".into()
            ))
        );
        for (field, v) in [
            ("leverage", json!("1")),
            ("reduce_only", json!(true)),
            ("time_in_force", json!("gtc")),
            ("margin_mode", json!("cash")),
            ("trigger", json!({"price": "1", "direction": "up"})),
            ("take_profit", json!("1")),
            ("stop_loss", json!("1")),
        ] {
            let mut o = serde_json::to_value(amend_request("order")).unwrap();
            o[field] = v;
            let o: OrderRequest = serde_json::from_value(o).unwrap();
            assert_eq!(
                plan_of(&o).await,
                Err(AdapterError::Malformed(
                    "a cancel or an amend carries only the order's id, size and price".into()
                )),
                "{field}"
            );
        }
        let mut no_price = amend_request("order");
        no_price.price = None;
        let mut no_size = amend_request("order");
        no_size.qty = pb_formats::Decimal("0".into());
        for o in [no_price, no_size] {
            assert!(matches!(plan_of(&o).await, Err(AdapterError::Malformed(_))));
        }
        let cancel = cancel_plan(OID, "order").unwrap();
        let amend = plan_of(&amend_request("order")).await.unwrap();
        type Edit = fn(&mut OrderPlan);
        let edits: Vec<(&OrderPlan, Edit, &str)> = vec![
            (&cancel, |p| p.qty = D::ONE, "cancel with a size"),
            (
                &cancel,
                |p| p.limit_price = Some(D::ONE),
                "cancel with a price",
            ),
            (&cancel, |p| p.reduce_only = true, "cancel, reduce-only"),
            (
                &cancel,
                |p| p.set_leverage = Some(D::ONE),
                "cancel with leverage",
            ),
            (&amend, |p| p.limit_price = None, "amend without a price"),
            (&amend, |p| p.qty = D::ZERO, "amend without a size"),
            (
                &amend,
                |p| p.terms.take_profit = Some(D::ONE),
                "amend with a take-profit",
            ),
            (
                &amend,
                |p| p.terms.trigger = Some((D::ONE, None)),
                "amend with a trigger",
            ),
        ];
        for (plan, edit, why) in edits {
            let mut p = plan.clone();
            edit(&mut p);
            assert!(
                matches!(prepared(&p).await, Err(AdapterError::Malformed(_))),
                "{why}"
            );
        }
        for id in ["", "a b", "a,b", "a\",\"b", "a&order_ids=b", "../edit"] {
            assert!(cancel_plan(id, "order").is_err(), "{id:?}");
            for plan in [&cancel, &amend] {
                let mut p = plan.clone();
                p.change.as_mut().unwrap().exchange_order_id = id.into();
                assert!(
                    matches!(prepared(&p).await, Err(AdapterError::Malformed(_))),
                    "{id:?}"
                );
            }
        }
    }

    fn rejected(code: &str) -> Sent {
        Sent::Rejected { code: code.into() }
    }

    fn taken() -> Sent {
        Sent::Accepted {
            exchange_order_id: OID.into(),
        }
    }

    /// A cancel counts as taken on only by the one result for the one order it named.
    #[test]
    fn cancel_answers() {
        let one = |ok: Value, why: Value, id: &str| json!({"results": [{"success": ok, "failure_reason": why, "order_id": id}]});
        let nil = json!("UNKNOWN_CANCEL_FAILURE_REASON");
        let good = one(json!(true), nil.clone(), OID);
        let row = good["results"][0].clone();
        let mut cases = vec![
            (good, taken()),
            (one(json!(true), Value::Null, OID), taken()),
            (one(json!(true), nil.clone(), "other"), Sent::Unknown),
            (
                one(json!(true), json!("ORDER_IS_FULLY_FILLED"), OID),
                Sent::Unknown,
            ),
            (one(json!("true"), nil.clone(), OID), Sent::Unknown),
            (
                one(json!(false), json!("NOT_ALLOWED_TO_CANCEL"), "other"),
                Sent::Unknown,
            ),
            (one(json!(false), Value::Null, OID), Sent::Unknown),
            (json!({"results": []}), Sent::Unknown),
            (json!({"results": [row, row]}), Sent::Unknown),
            (json!({"success": true}), Sent::Unknown),
            (json!([]), Sent::Unknown),
        ];
        for code in DEFINITE_CANCEL_FAILURES {
            cases.push((one(json!(false), json!(code), OID), rejected(code)));
        }
        for code in [
            "UNKNOWN_CANCEL_FAILURE_REASON",
            "INVALID_CANCEL_REQUEST",
            "UNKNOWN_CANCEL_ORDER",
            "COMMANDER_REJECTED_CANCEL_ORDER",
            "DUPLICATE_CANCEL_REQUEST",
            "ORDER_IS_FULLY_FILLED",
            "ORDER_IS_BEING_REPLACED",
            "SOMETHING_NEW",
        ] {
            cases.push((one(json!(false), json!(code), OID), Sent::Unknown));
        }
        for (v, want) in cases {
            assert_eq!(cancel_sent_of(reply(200, v.clone()), OID), want, "{v}");
        }
    }

    /// An edit is refused only if every reason given is a definite one.
    #[test]
    fn edit_answers() {
        let errors = |codes: &[&str]| -> Value {
            codes
                .iter()
                .map(|c| json!({"edit_failure_reason": c}))
                .collect()
        };
        let mut cases = vec![
            (json!({"success": true}), taken()),
            (json!({"success": true, "errors": []}), taken()),
            (
                json!({"success": true, "errors": errors(&["ORDER_NOT_FOUND"])}),
                Sent::Unknown,
            ),
            (json!({"success": false}), Sent::Unknown),
            (json!({"success": false, "errors": []}), Sent::Unknown),
            (json!({"success": false, "errors": {}}), Sent::Unknown),
            (
                json!({"success": false, "errors": [{"preview_failure_reason": "PREVIEW_INVALID_SIZE"}]}),
                Sent::Unknown,
            ),
            (
                json!({"success": false, "errors": errors(&["ORDER_NOT_FOUND", "SOMETHING_NEW"])}),
                Sent::Unknown,
            ),
            (
                json!({"success": false, "errors": errors(&["INVALID_EDITED_SIZE", "INVALID_EDITED_PRICE"])}),
                rejected("INVALID_EDITED_SIZE"),
            ),
            (
                json!({"errors": errors(&["ORDER_NOT_FOUND"])}),
                Sent::Unknown,
            ),
        ];
        for code in DEFINITE_EDIT_FAILURES {
            cases.push((
                json!({"success": false, "errors": errors(&[*code])}),
                rejected(code),
            ));
        }
        for code in [
            "UNKNOWN_EDIT_ORDER_FAILURE_REASON",
            "COMMANDER_REJECTED_EDIT_ORDER",
            "ORDER_IS_ALREADY_BEING_REPLACED",
            "EDIT_REQUEST_EQUAL_TO_ORIGINAL_REQUEST",
        ] {
            cases.push((
                json!({"success": false, "errors": errors(&[code])}),
                Sent::Unknown,
            ));
        }
        for (v, want) in cases {
            assert_eq!(edit_sent_of(reply(200, v.clone()), OID), want, "{v}");
        }
    }

    /// Outside 200 both changes follow the order's mapping.
    #[test]
    fn change_answers_outside_200() {
        for f in [cancel_sent_of, edit_sent_of] {
            let invalid = json!({"error": "INVALID_ARGUMENT"});
            assert_eq!(
                f(reply(400, invalid.clone()), OID),
                rejected("INVALID_ARGUMENT")
            );
            assert_eq!(f(reply(401, json!({})), OID), rejected("UNAUTHENTICATED"));
            for status in [201, 404, 429, 500, 503] {
                assert_eq!(
                    f(reply(status, invalid.clone()), OID),
                    Sent::Unknown,
                    "{status}"
                );
            }
            assert_eq!(f(Err(HttpError::MaybeSent("t".into())), OID), Sent::Unknown);
            assert_eq!(
                f(Err(HttpError::NotSent("down".into())), OID),
                Sent::NotSent {
                    reason: "down".into()
                }
            );
        }
    }

    /// `send` reads each answer by the request it sent, and sends nothing but orders, cancels and edits.
    #[tokio::test]
    async fn send_reads_the_answer_to_its_own_request() {
        let cancel = prepared(&cancel_plan(OID, "order").unwrap()).await.unwrap();
        let amend = plan_of(&amend_request("order")).await.unwrap();
        let amend = prepared(&amend).await.unwrap();
        let http = Script::new(vec![
            listed(json!({})),
            reply(
                200,
                json!({"results": [{"success": true, "failure_reason": "UNKNOWN_CANCEL_FAILURE_REASON",
                                    "order_id": OID}]}),
            ),
            reply(200, json!({"success": true, "errors": []})),
        ]);
        let a = adapter(&http);
        assert_eq!(a.send(&cancel).await, taken());
        assert_eq!(a.send(&amend).await, taken());
        let all = [&cancel.requests[..], &amend.requests[..]].concat();
        assert_eq!(http.sent(), all);
        for (method, url, b) in [
            ("GET", format!("{BASE}{ORDERS}"), "{}"),
            (
                "POST",
                format!("{BASE}/api/v3/brokerage/portfolios/move_funds"),
                "{}",
            ),
            ("POST", format!("https://other.test{ORDERS}"), "{}"),
            ("POST", format!("{BASE}{ORDERS}/batch_cancel"), "{}"),
            (
                "POST",
                format!("{BASE}{ORDERS}/batch_cancel"),
                r#"{"order_ids": ["a-cancel-without-its-read"]}"#,
            ),
            ("POST", format!("{BASE}{ORDERS}/edit"), "{}"),
        ] {
            let mut p = amend.clone();
            p.requests[0].method = method.into();
            p.requests[0].url = url.clone();
            p.requests[0].body = b.as_bytes().to_vec();
            assert_eq!(
                a.send(&p).await,
                rejected("unexpected_request"),
                "{method} {url}"
            );
        }
        // A read that is not the one of this cancel's order.
        for url in [
            format!("{BASE}{LIST}?product_ids=BTC-USD&order_ids=other&limit=50"),
            format!("{BASE}{LIST}?order_ids={OID}&limit=50"),
            format!("{BASE}{ORDERS}"),
        ] {
            let mut p = cancel.clone();
            p.requests[0].url = url.clone();
            assert_eq!(a.send(&p).await, rejected("unexpected_request"), "{url}");
        }
        assert_eq!(http.sent().len(), 3, "nothing else was sent");
    }

    /// No cancel leaves unless its order was read and is on the product the plan names.
    #[tokio::test]
    async fn a_cancel_stops_at_the_read() {
        let p = prepared(&cancel_plan(OID, "order").unwrap()).await.unwrap();
        let empty = json!({"orders": [], "has_next": false});
        for (r, code) in [
            (listed(json!({"product_id": "ETH-USD"})), CANCEL_OTHER),
            (reply(200, empty), CANCEL_NO_ORDER),
            (listed(json!({"product_id": null})), CANCEL_UNREAD),
            (listed(json!({"order_id": "other"})), CANCEL_UNREAD),
            (
                reply(200, json!({"orders": [], "has_next": true, "cursor": "1"})),
                CANCEL_UNREAD,
            ),
            (
                reply(
                    200,
                    json!({"orders": [], "has_next": false, "proof_token_required": true}),
                ),
                CANCEL_UNREAD,
            ),
            (reply(200, json!({})), CANCEL_UNREAD),
            (reply(401, json!({})), CANCEL_UNREAD),
            (reply(503, json!({})), CANCEL_UNREAD),
            (Err(HttpError::NotSent("down".into())), CANCEL_UNREAD),
            (Err(HttpError::MaybeSent("reset".into())), CANCEL_UNREAD),
        ] {
            let why = format!("{r:?}");
            let http = Script::new(vec![r]);
            assert_eq!(adapter(&http).send(&p).await, rejected(code), "{why}");
            assert_eq!(http.sent(), p.requests[..1], "{why}: no cancel was sent");
        }
    }

    /// The one order in a List Orders answer, with these fields on top.
    fn listed(fields: Value) -> Reply {
        let mut o = json!({
            "order_id": OID, "product_id": "BTC-USD", "client_order_id": REQ_ID, "status": "OPEN",
            "pending_cancel": false, "edit_history": [],
            "order_configuration": {"limit_limit_gtc":
                {"base_size": "1", "limit_price": "63000", "post_only": false}}
        });
        for (k, x) in fields.as_object().unwrap() {
            o[k] = x.clone();
        }
        reply(200, json!({"orders": [o], "has_next": false, "cursor": ""}))
    }

    async fn status(plan: &OrderPlan, r: Reply) -> Result<OrderStatus, AdapterError> {
        let http = Script::new(vec![r]);
        let (acct, _) = ec_account();
        let s = adapter(&http).change_status(&acct, plan, &mut vec![]).await;
        let sent = http.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            (sent[0].method.as_str(), sent[0].url.clone()),
            ("GET", format!("{BASE}{LIST}?order_ids={OID}&limit=50"))
        );
        s
    }

    fn found(state: OrderState) -> Result<OrderStatus, AdapterError> {
        Ok(OrderStatus::Found {
            exchange_order_id: OID.into(),
            state,
        })
    }

    /// A cancel is in force once the order is finished, however it ended; while Coinbase works on it, it is neither
    /// done nor refused.
    #[tokio::test]
    async fn whether_a_cancel_is_in_force() {
        let plan = cancel_plan(OID, "order").unwrap();
        for (st, want) in [
            ("CANCELLED", found(OrderState::Closed)),
            ("EXPIRED", found(OrderState::Closed)),
            ("FAILED", found(OrderState::Closed)),
            ("FILLED", found(OrderState::Filled)),
            ("OPEN", Ok(OrderStatus::NotFound)),
            ("PENDING", Ok(OrderStatus::NotFound)),
            ("QUEUED", Ok(OrderStatus::NotFound)),
            ("EDIT_QUEUED", Ok(OrderStatus::NotFound)),
        ] {
            assert_eq!(
                status(&plan, listed(json!({"status": st}))).await,
                want,
                "{st}"
            );
        }
        for fields in [
            json!({"status": "CANCEL_QUEUED"}),
            json!({"pending_cancel": true}),
        ] {
            assert!(matches!(
                status(&plan, listed(fields)).await,
                Err(AdapterError::ExchangeUnavailable(_))
            ));
        }
        let none = reply(200, json!({"orders": [], "has_next": false}));
        assert_eq!(status(&plan, none).await, Ok(OrderStatus::NotFound));
    }

    /// An amend is in force only with exactly its size and price, from the latest accepted edit if there is one.
    #[tokio::test]
    async fn whether_an_amend_is_in_force() {
        let plan = plan_of(&amend_request("order")).await.unwrap();
        let edit = |at: &str, size: &str, price: &str| json!({"replace_accept_timestamp": at, "size": size, "price": price});
        let (early, late) = ("2025-12-06T05:40:00Z", "2025-12-06T05:40:00.250Z");
        let config = |size: &str, price: &str| json!({"limit_limit_gtc": {"base_size": size, "limit_price": price}});
        for (fields, want, why) in [
            (json!({}), false, "unchanged"),
            (
                json!({"order_configuration": config("0.50", "64000.10")}),
                true,
                "both, no edit",
            ),
            (
                json!({"order_configuration": config("0.5", "63000")}),
                false,
                "size only",
            ),
            (
                json!({"order_configuration": config("1", "64000.1")}),
                false,
                "price only",
            ),
            (
                json!({"edit_history": [edit(early, "0.5", "64000.1")]}),
                true,
                "edited to it",
            ),
            (
                json!({"edit_history": [edit(late, "0.5", "64000.1"), edit(early, "2", "1")]}),
                true,
                "latest first",
            ),
            (
                json!({"edit_history": [edit(early, "0.5", "64000.1"), edit(late, "2", "1")],
                       "order_configuration": config("0.5", "64000.1")}),
                false,
                "edited away again",
            ),
            (
                json!({"order_configuration": {"sor_limit_ioc": {}}}),
                false,
                "another kind",
            ),
        ] {
            let want = if want {
                found(OrderState::Open)
            } else {
                Ok(OrderStatus::NotFound)
            };
            assert_eq!(status(&plan, listed(fields)).await, want, "{why}");
        }
        let mut done = json!({"edit_history": [edit(early, "0.5", "64000.1")], "status": "FILLED"});
        assert_eq!(
            status(&plan, listed(done.clone())).await,
            found(OrderState::Filled)
        );
        done["edit_history"] = json!([edit(early, "0.4", "64000.1")]);
        assert_eq!(status(&plan, listed(done)).await, Ok(OrderStatus::NotFound));
        for fields in [
            json!({"status": "EDIT_QUEUED"}),
            json!({"current_pending_replace": {"size": "0.5", "price": "64000.1"}}),
        ] {
            assert!(matches!(
                status(&plan, listed(fields)).await,
                Err(AdapterError::ExchangeUnavailable(_))
            ));
        }
        for fields in [
            json!({"edit_history": {}}),
            json!({"edit_history": [{"size": "0.5", "price": "64000.1"}]}),
            json!({"edit_history": [edit(early, "", "64000.1")]}),
            json!({"order_configuration": {"limit_limit_gtc": {}}}),
        ] {
            assert!(
                matches!(
                    status(&plan, listed(fields.clone())).await,
                    Err(AdapterError::Protocol(_))
                ),
                "{fields}"
            );
        }
    }

    /// An answer that is unreadable, withheld, cut off or about another order says nothing about a change.
    #[tokio::test]
    async fn unclear_answers_decide_no_change() {
        let cancel = cancel_plan(OID, "order").unwrap();
        let amend = plan_of(&amend_request("order")).await.unwrap();
        for plan in [&cancel, &amend] {
            for r in [
                listed(json!({"order_id": "other"})),
                listed(json!({"product_id": "ETH-USD"})),
                listed(json!({"status": "WEIRD"})),
                reply(200, json!({"orders": [], "has_next": true, "cursor": "1"})),
                reply(200, json!({"orders": []})),
                reply(200, json!({"has_next": false})),
                reply(
                    200,
                    json!({"orders": [], "has_next": false, "proof_token_required": true}),
                ),
                reply(404, json!({"error": "NOT_FOUND"})),
                reply(503, json!({})),
            ] {
                let s = status(plan, r).await;
                assert!(s.is_err(), "{s:?}");
            }
        }
        // A plain order is no change: nothing is asked.
        let http = Script::new(vec![]);
        let (acct, _) = ec_account();
        let plain = plan_of(&request(json!({"time_in_force": "gtc"})))
            .await
            .unwrap();
        assert!(matches!(
            adapter(&http)
                .change_status(&acct, &plain, &mut vec![])
                .await,
            Err(AdapterError::Malformed(_))
        ));
        assert!(http.sent().is_empty());
    }

    /// A withheld order list never proves that an order does not exist.
    #[tokio::test]
    async fn a_withheld_list_is_not_not_found() {
        let http = Script::new(vec![reply(
            200,
            json!({"orders": [], "has_next": false, "proof_token_required": true}),
        )]);
        let (acct, _) = ec_account();
        assert!(matches!(
            adapter(&http)
                .order_status(&acct, "spot:BTC-USD", REQ_ID, &mut vec![])
                .await,
            Err(AdapterError::Protocol(_))
        ));
    }

    fn fill(order_id: &str, at: &str) -> Value {
        json!({"order_id": order_id, "trade_time": at, "trade_type": "FILL", "product_id": "BTC-USD"})
    }

    fn fills(list: Vec<Value>, cursor: &str) -> Reply {
        reply(200, json!({"fills": list, "cursor": cursor}))
    }

    fn orders(list: &[(&str, &str)]) -> Reply {
        let list: Vec<Value> = list
            .iter()
            .map(|(id, cid)| json!({"order_id": id, "client_order_id": cid}))
            .collect();
        reply(200, json!({"orders": list, "has_next": false}))
    }

    async fn fills_of(replies: Vec<Reply>) -> (Result<Vec<Fill>, AdapterError>, Vec<String>) {
        let http = Script::new(replies);
        let (acct, _) = ec_account();
        let r = adapter(&http).fills_since(&acct, SINCE, &mut vec![]).await;
        let urls = http
            .sent()
            .iter()
            .map(|r| {
                assert_eq!(r.method, "GET");
                r.url.strip_prefix(BASE).unwrap().to_string()
            })
            .collect();
        (r, urls)
    }

    /// All pages are read; each order is looked up once however many fills it has; fills before `since` are dropped;
    /// an order without a client id gives an empty one.
    #[tokio::test]
    async fn fills_of_every_page_with_their_client_order_ids() {
        let (r, urls) = fills_of(vec![
            fills(
                vec![
                    fill("o2", "2025-12-06T05:41:00Z"),
                    fill("o1", "2025-12-06T05:40:00.500Z"),
                ],
                "100",
            ),
            fills(
                vec![
                    fill("o1", "2025-12-06T05:40:01.123456Z"),
                    fill("o3", "2025-12-06T05:40:00.499Z"),
                ],
                "",
            ),
            orders(&[("o2", ""), ("o1", REQ_ID)]),
        ])
        .await;
        let f = |cid: &str, at: i64| Fill {
            client_order_id: cid.into(),
            at,
        };
        assert_eq!(
            r.unwrap(),
            vec![
                f("", SINCE + 59_500),
                f(REQ_ID, SINCE),
                f(REQ_ID, SINCE + 623),
            ]
        );
        assert_eq!(
            urls,
            vec![
                format!("{FILLS}?{FIRST_FILLS}"),
                format!("{FILLS}?{FIRST_FILLS}&cursor=100"),
                format!("{LIST}?order_ids=o1&order_ids=o2&limit=50"),
            ]
        );
        // A page with nothing on it ends the list too; without fills no order is looked up.
        let (r, urls) = fills_of(vec![fills(vec![], "100")]).await;
        assert_eq!((r, urls.len()), (Ok(vec![]), 1));
    }

    /// The orders are looked up 50 at a time.
    #[tokio::test]
    async fn filled_orders_are_looked_up_in_batches() {
        let ids: Vec<String> = (0..60).map(|n| format!("o{n:03}")).collect();
        let list = ids
            .iter()
            .map(|id| fill(id, "2025-12-06T05:41:00Z"))
            .collect();
        let rows: Vec<(&str, &str)> = ids.iter().map(|id| (id.as_str(), id.as_str())).collect();
        let (r, urls) = fills_of(vec![
            fills(list, ""),
            orders(&rows[..50]),
            orders(&rows[50..]),
        ])
        .await;
        let got: Vec<String> = r.unwrap().into_iter().map(|f| f.client_order_id).collect();
        assert_eq!(got, ids);
        assert_eq!(urls.len(), 3);
        assert_eq!(urls[1].matches("order_ids=").count(), 50);
        assert_eq!(urls[2].matches("order_ids=").count(), 10);
    }

    /// Whatever leaves the list incomplete is an error, never a shorter list.
    #[tokio::test]
    async fn an_incomplete_list_of_fills_is_an_error() {
        let at = "2025-12-06T05:41:00Z";
        let one = || fills(vec![fill("o1", at)], "");
        for (replies, why) in [
            (vec![reply(503, json!({}))], "unreachable"),
            (
                vec![fills(vec![fill("o1", at)], "100")],
                "second page unreachable",
            ),
            (vec![reply(200, json!({"cursor": ""}))], "no fills"),
            (vec![reply(200, json!({"fills": []}))], "no cursor"),
            (vec![fills(vec![fill("o1", at)], "a&b=c")], "unsafe cursor"),
            (
                vec![
                    fills(vec![fill("o1", at)], "100"),
                    fills(vec![fill("o1", at)], "100"),
                ],
                "the same cursor again",
            ),
            (
                vec![reply(
                    200,
                    json!({"fills": [], "cursor": "", "proof_token_required": true}),
                )],
                "withheld",
            ),
            (vec![fills(vec![fill("", at)], "")], "no order id"),
            (vec![fills(vec![fill("a&b", at)], "")], "unsafe order id"),
            (vec![fills(vec![fill("o1", "yesterday")], "")], "no time"),
            (vec![one(), orders(&[])], "order not listed"),
            (vec![one(), orders(&[("o2", REQ_ID)])], "another order"),
            (
                vec![one(), orders(&[("o1", REQ_ID), ("o1", REQ_ID)])],
                "the order twice",
            ),
            (
                vec![
                    one(),
                    reply(
                        200,
                        json!({"orders": [{"order_id": "o1"}], "has_next": false}),
                    ),
                ],
                "no client order id field",
            ),
            (vec![one(), reply(503, json!({}))], "orders unreachable"),
        ] {
            let (r, _) = fills_of(replies).await;
            assert!(r.is_err(), "{why}: {r:?}");
        }
    }

    /// The number of requests is bounded: 50 pages of fills, then 1000 orders.
    #[tokio::test]
    async fn fill_requests_are_bounded() {
        let at = "2025-12-06T05:41:00Z";
        let pages = (1..=60)
            .map(|n| fills(vec![fill("o1", at)], &n.to_string()))
            .collect();
        let (r, urls) = fills_of(pages).await;
        assert!(matches!(r, Err(AdapterError::Protocol(_))));
        assert_eq!(urls.len(), 50);
        let many = (0..1001).map(|n| fill(&format!("o{n}"), at)).collect();
        let (r, urls) = fills_of(vec![fills(many, "")]).await;
        assert!(matches!(r, Err(AdapterError::Protocol(_))));
        assert_eq!(urls.len(), 1, "no order is looked up");
    }

    /// Times as Coinbase writes them, both ways; anything else is not a time.
    #[test]
    fn times() {
        for (s, secs) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2000-02-29T23:59:59Z", 951_868_799),
            ("2021-05-31T09:59:59Z", 1_622_455_199),
            ("2024-12-31T00:00:00Z", 1_735_603_200),
            ("2025-12-06T05:46:40Z", NOW / 1000),
        ] {
            assert_eq!(rfc3339(secs), s);
            assert_eq!(rfc3339_ms(s), Some(secs * 1000), "{s}");
        }
        assert_eq!(rfc3339_ms("1970-01-01T00:00:00.5Z"), Some(500));
        assert_eq!(rfc3339_ms("1970-01-01T00:00:00.123999Z"), Some(123));
        for bad in [
            "",
            "2021-05-31",
            "2021-05-31T09:59:59",
            "2021-05-31 09:59:59Z",
            "2021-05-31T09:59:59+00:00",
            "2021-02-29T00:00:00Z",
            "2021-13-01T00:00:00Z",
            "2021-00-01T00:00:00Z",
            "2021-01-01T24:00:00Z",
            "2021-01-01T00:60:00Z",
            "2021-01-01T00:00:60Z",
            "2021-01-01T00:00:00.Z",
            "2021-01-01T00:00:00.xZ",
            "2021-01-01T00:00:00xxZ",
            "+021-01-01T00:00:00Z",
        ] {
            assert_eq!(rfc3339_ms(bad), None, "{bad}");
        }
    }

    /// The adapter's whole reach: these signed requests and the public product, and nothing that moves money,
    /// borrows, converts or changes an account. Every request any call builds is one of them.
    #[tokio::test]
    async fn every_request_is_on_the_list() {
        assert_eq!(
            ENDPOINTS.to_vec(),
            vec![
                ("POST", "/api/v3/brokerage/orders"),
                ("POST", "/api/v3/brokerage/orders/batch_cancel"),
                ("POST", "/api/v3/brokerage/orders/edit"),
                ("GET", "/api/v3/brokerage/orders/historical/batch"),
                ("GET", "/api/v3/brokerage/orders/historical/fills"),
                ("GET", "/api/v3/brokerage/key_permissions"),
            ]
        );
        assert_eq!(PUBLIC_PRODUCT, "/api/v3/brokerage/market/products/");

        let http = Script::new(vec![
            good_product(),
            good_product(),
            fills(vec![fill("o1", "2025-12-06T05:41:00Z")], ""),
            orders(&[("o1", REQ_ID)]),
            listed(json!({})),
            listed(json!({})),
            listed(json!({})),
            reply(
                200,
                json!({"can_view": true, "can_trade": true, "can_transfer": false}),
            ),
        ]);
        let a = adapter(&http);
        let (acct, _) = ec_account();
        let mut built = vec![];
        a.reference_price("spot:BTC-USD").await.unwrap();
        for o in [
            request(json!({"time_in_force": "gtc"})),
            request(json!({"order_type": "market", "price": null})),
            request(json!({"time_in_force": "gtc",
                           "trigger": {"price": "63999.5", "direction": "up"}})),
            amend_request("order"),
        ] {
            let plan = a.plan(&o, D::from(64000), None).await.unwrap();
            built.extend(a.prepare(&acct, &plan, &mut vec![]).await.unwrap().requests);
        }
        let cancel = cancel_plan(OID, "trigger").unwrap();
        built.extend(
            a.prepare(&acct, &cancel, &mut vec![])
                .await
                .unwrap()
                .requests,
        );
        a.fills_since(&acct, SINCE, &mut vec![]).await.unwrap();
        a.change_status(&acct, &cancel, &mut vec![]).await.unwrap();
        let amend = plan_of(&amend_request("order")).await.unwrap();
        a.order_size(&acct, &amend, &mut vec![]).await.unwrap();
        a.order_status(&acct, "spot:BTC-USD", REQ_ID, &mut vec![])
            .await
            .unwrap();
        a.check_key(&acct, NOW, &mut vec![]).await.unwrap();
        built.extend(http.sent());
        assert_eq!(built.len(), 14);
        for r in &built {
            let target = r.url.strip_prefix(BASE).unwrap();
            let path = target.split('?').next().unwrap();
            let product = path.strip_prefix(PUBLIC_PRODUCT) == Some("BTC-USD");
            if product {
                assert!(r.method == "GET" && r.headers.is_empty() && r.body.is_empty());
            } else {
                assert!(
                    ENDPOINTS.contains(&(r.method.as_str(), path)),
                    "{} {path}",
                    r.method
                );
            }
        }
    }
}

// What an exchange's integration makes stricter.

/// Settles in 60 s, a 3 s receive window, one code off the list of definite refusals, one more refused permission.
fn tighten() -> box_ex_core::host::Tighten {
    box_ex_core::host::Tighten::of(
        &serde_json::from_value(json!({
            "exchange": "coinbase",
            "hosts": [{ "api": "api.exchange.example", "private_stream": null, "tls_roots": ["MAA"] }],
            "settle_window_ms": 60000,
            "recv_window_ms": 3000,
            "not_definite": ["INSUFFICIENT_FUND", "INVALID_EDITED_PRICE"],
            "refuse_permissions": ["can_view"]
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
async fn an_integration_tightens_coinbase() {
    let failed = |e: &str| {
        reply(
            200,
            json!({"success": false, "error_response": {"error": e}}),
        )
    };
    // The code taken off the list leaves the outcome unknown; another definite one stays a refusal.
    let http = Script::new(vec![
        failed("INSUFFICIENT_FUND"),
        failed("INSUFFICIENT_FUND"),
        failed("INVALID_PRODUCT_ID"),
    ]);
    let p = signed(
        "POST",
        "https://api.coinbase.test:443/api/v3/brokerage/orders",
        json!({}),
    );
    let kept = adapter(&http).send(&p).await;
    assert_eq!(
        kept,
        Sent::Rejected {
            code: "INSUFFICIENT_FUND".into()
        }
    );
    let a = adapter(&http).with_tighten(tighten());
    assert_eq!(a.send(&p).await, Sent::Unknown);
    assert_eq!(
        a.send(&p).await,
        Sent::Rejected {
            code: "INVALID_PRODUCT_ID".into()
        }
    );
    // Coinbase's own 100 s is the longer one.
    assert_eq!(a.settle_window(), std::time::Duration::from_secs(100));

    // An edit is refused only if every error it names is definite, also the second one.
    let edit = || {
        reply(
            200,
            json!({"success": false, "errors": [
                {"edit_failure_reason": "INVALID_EDITED_SIZE"},
                {"edit_failure_reason": "INVALID_EDITED_PRICE"}
            ]}),
        )
    };
    let http = Script::new(vec![edit(), edit()]);
    let url = "https://api.coinbase.test:443/api/v3/brokerage/orders/edit";
    let p = signed("POST", url, json!({"order_id": "o-1"}));
    let kept = adapter(&http).send(&p).await;
    assert_eq!(
        kept,
        Sent::Rejected {
            code: "INVALID_EDITED_SIZE".into()
        }
    );
    let sent = adapter(&http).with_tighten(tighten()).send(&p).await;
    assert_eq!(sent, Sent::Unknown);

    let key = || {
        reply(
            200,
            json!({"can_view": true, "can_trade": true, "can_transfer": false}),
        )
    };
    let (account, _) = ec_account();
    // A key that passes by the code alone is refused for the permission the integration refuses.
    let http = Script::new(vec![key(), key()]);
    let plain = adapter(&http).check_key(&account, 1, &mut vec![]).await;
    assert!(plain.unwrap().trade_only);
    let a = adapter(&http).with_tighten(tighten());
    let v = a.check_key(&account, 1, &mut vec![]).await.unwrap();
    assert!(!v.trade_only);

    // Coinbase takes a request until its token ends: 3 s, not 30.
    let lifetimes: Vec<i64> = http
        .sent()
        .iter()
        .map(|r| {
            let (_, auth) = r
                .headers
                .iter()
                .find(|(k, _)| k == "Authorization")
                .unwrap();
            let claims = URL_SAFE_NO_PAD
                .decode(auth.split('.').nth(1).unwrap())
                .unwrap();
            let claims: Value = serde_json::from_slice(&claims).unwrap();
            claims["exp"].as_i64().unwrap() - claims["nbf"].as_i64().unwrap()
        })
        .collect();
    assert_eq!(lifetimes, [30, 3]);
}
