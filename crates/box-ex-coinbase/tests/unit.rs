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
        "qty": qty, "price": price, "leverage": null, "reduce_only": ro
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

/// FORMATS §35.5, §57.5: a market buy is `sor_limit_ioc` at the band edge on the tick, the client id the
/// canonical request UUID, signed with an ES256 JWT (raw r‖s) that verifies.
#[tokio::test]
async fn market_buy_es256() {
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
            &order("spot:BTC-USD", "buy", "market", "0.00123", None, false),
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
        "order_configuration": {"sor_limit_ioc": {"base_size": "0.00123", "limit_price": "64960.37"}}})
    );
    // FORMATS §71.151: no band → Coinbase's own market order, sized in the base asset.
    let mut native = plan.clone();
    native.limit_price = None;
    let n = a.prepare(&acct, &native, &mut vec![]).await.unwrap();
    let nb: Value = serde_json::from_slice(&n.requests[0].body).unwrap();
    assert_eq!(
        nb["order_configuration"],
        json!({"market_market_ioc": {"base_size": "0.00123"}})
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
                a.plan(&o, D::from(64000), Some(150)).await,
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
            product("0.01", "0.00000001", "0.00000001", "EUR", "online"),
            "EUR quote",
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
                Some(150),
            )
            .await;
        assert!(res.is_err(), "{why}: {res:?}");
    }
}

/// Test-engineer pass on ab5b2ae (and the FORMATS §47 clock): the JWT, DER, send / status /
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

    /// A plan for 0.001 BTC-USD at the band edge (one scripted product answer).
    async fn a_plan() -> OrderPlan {
        let http = Script::new(vec![good_product()]);
        adapter(&http)
            .plan(&market_buy(), D::from(64000), Some(150))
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
        let res = adapter(&http).plan(o, D::from(64000), Some(150)).await;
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
            a.plan(&market_buy(), D::from(64000), Some(150))
                .await
                .unwrap();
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
            let res = a.plan(&market_buy(), D::from(64000), Some(150)).await;
            assert!(err_is(&res, Want::Malformed), "{why}: {res:?}");
            a.plan(&market_buy(), D::from(64000), Some(150))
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
    /// and base_min_size the minimum. Increments that are zero or negative refuse (Malformed); ones
    /// that are not plain decimal strings are unreadable (Protocol); trailing zeros are fine.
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
        assert_eq!(
            buy.unwrap().limit_price.unwrap(),
            "64959.99".parse::<D>().unwrap(),
            "buy edge 64960 down onto 0.03"
        );
        let sell = order_with(|o| {
            o["side"] = json!("sell");
            o["qty"] = json!("0.00004");
        });
        let (sell, _) = plan_against(odd(), &sell).await;
        assert_eq!(
            sell.unwrap().limit_price.unwrap(),
            "63040.02".parse::<D>().unwrap(),
            "sell edge 63040 up onto 0.03"
        );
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
        assert_eq!(
            res.unwrap().limit_price.unwrap(),
            D::from(64960),
            "trailing zeros"
        );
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

    /// FORMATS §52.8: the notional is counted only in USD or a USD stablecoin; any other (or a
    /// missing) quote currency refuses.
    #[tokio::test]
    async fn product_quote_currency() {
        for (q, ok) in [
            (Some(json!("USD")), true),
            (Some(json!("USDC")), true),
            (Some(json!("USDT")), true),
            (Some(json!("EUR")), false),
            (Some(json!("usd")), false),
            (Some(json!("BTC")), false),
            (Some(json!("")), false),
            (Some(Value::Null), false),
            (Some(json!(840)), false),
            (None, false),
        ] {
            let r = product_with(|p| match q.clone() {
                Some(v) => p["quote_currency_id"] = v,
                None => {
                    p.as_object_mut().unwrap().remove("quote_currency_id");
                }
            });
            let (res, _) = plan_against(r, &market_buy()).await;
            if ok {
                assert!(res.is_ok(), "{q:?}: {res:?}");
            } else {
                assert!(err_is(&res, Want::Malformed), "{q:?}: {res:?}");
            }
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
        let plan = || a.plan(&o, D::from(64000), Some(150));
        assert!(err_is(&plan().await, Want::Unavailable));
        assert!(err_is(&plan().await, Want::Malformed));
        for _ in 0..3 {
            plan().await.unwrap();
        }
        assert_eq!(http.sent().len(), 3, "cached after the first good read");
        a.plan(
            &order_with(|o| o["symbol"] = json!("spot:ETH-USD")),
            D::from(3000),
            Some(150),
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
        a.plan(&market_buy(), D::from(64000), Some(150))
            .await
            .unwrap();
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

    /// FORMATS §35.5, §57.5: the exact body for each side and type: market → sor_limit_ioc at the
    /// band edge on the tick (buy down, sell up), limit → limit_limit_gtc with post_only false;
    /// quantities and prices as plain decimals (no exponent, no trailing zeros).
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
                json!({"sor_limit_ioc": {"base_size": "0.001", "limit_price": "63040.37"}}),
            ),
            (
                order_with(|o| {
                    o["order_type"] = json!("limit");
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
                json!({"sor_limit_ioc": {"base_size": "1", "limit_price": "64960"}}),
            ),
        ];
        for (o, reference, side, config) in cases {
            let http = Script::new(vec![good_product()]);
            let a = adapter(&http);
            let plan = a.plan(&o, reference, Some(150)).await.unwrap();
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
                err_is(
                    &a.plan(&o, D::from(64000), Some(150)).await,
                    Want::Malformed
                ),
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
