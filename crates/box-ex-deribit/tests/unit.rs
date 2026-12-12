//! box-ex-deribit against scripted HTTP answers: the signed header and exact JSON-RPC body, the send
//! mapping (FORMATS §23.4, §57.3), order status incl. the history fallback, key scopes (§52.7),
//! instrument rules (§57.5) and exact numbers.

use aws_lc_rs::hmac;
use box_ex_core::adapter::{OrderState, OrderStatus, Sent};
use box_ex_core::ports::{
    Account, ExchangeHttp, HttpError, HttpRequest, HttpResponse, KeyKind, KmsError, KmsReceipt,
    KmsSigner, MacAlg, SignAlg, SigningKey,
};
use box_ex_core::{AdapterError, ExchangeAdapter};
use box_ex_deribit::{key_verification, sent_of, Deribit};
use pb_formats::record::KmsOp;
use rust_decimal::Decimal as D;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::Mutex;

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

fn raw(status: u16, body: &str) -> Reply {
    Ok(HttpResponse {
        status,
        headers: vec![],
        body: body.as_bytes().to_vec(),
    })
}
fn result(r: &str) -> Reply {
    raw(200, &format!(r#"{{"jsonrpc":"2.0","id":1,"result":{r}}}"#))
}
fn error(status: u16, code: i64, msg: &str) -> Reply {
    raw(
        status,
        &format!(r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":{code},"message":"{msg}"}}}}"#),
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
        Err(KmsError::NotReached("Deribit keys are HMAC".into()))
    }
}

fn account(kind: KeyKind) -> Account {
    Account {
        api_key: "client-id".into(),
        key: SigningKey::Kms {
            key_arn: "arn:aws:kms:eu-central-1:111122223333:key/k".into(),
            kind,
        },
        passphrase: None,
    }
}

fn adapter<'a>(kms: &'a FakeKms, http: &'a Script) -> Deribit<&'a FakeKms, &'a Script> {
    Deribit::new(kms, http, "https://deribit.test")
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
    serde_json::from_value(json!({
        "v": 1, "request_id": REQ_ID, "tenant": "a".repeat(64), "key_ref": "b".repeat(64),
        "rulebook_version_seen": 1, "exchange": "deribit", "symbol": symbol, "side": side, "order_type": t,
        "qty": qty, "price": price, "leverage": lev, "reduce_only": ro
    }))
    .unwrap()
}

const PERP: &str = r#"{"instrument_name":"BTC-PERPETUAL","kind":"future","instrument_type":"reversed","is_active":true,
    "settlement_currency":"BTC","quote_currency":"USD","base_currency":"BTC","tick_size":0.5,"contract_size":10,"min_trade_amount":10}"#;
const LINEAR: &str = r#"{"instrument_name":"BTC_USDC-PERPETUAL","kind":"future","instrument_type":"linear","is_active":true,
    "settlement_currency":"USDC","quote_currency":"USDC","base_currency":"BTC","tick_size":1,"contract_size":0.0001,"min_trade_amount":0.0001}"#;

fn header<'a>(r: &'a HttpRequest, name: &str) -> &'a str {
    r.headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("no {name}"))
}

/// Parses `deri-hmac-sha256 id=..,ts=..,sig=..,nonce=..` and checks the signature over the request.
fn check_signature(r: &HttpRequest) {
    let auth = header(r, "Authorization");
    let fields: Vec<(&str, &str)> = auth
        .strip_prefix("deri-hmac-sha256 ")
        .unwrap()
        .split(',')
        .map(|kv| kv.split_once('=').unwrap())
        .collect();
    let get = |k: &str| fields.iter().find(|(a, _)| *a == k).unwrap().1;
    assert_eq!(
        (get("id"), get("ts")),
        ("client-id", NOW.to_string().as_str())
    );
    let uri = r.url.strip_prefix("https://deribit.test").unwrap();
    let body = std::str::from_utf8(&r.body).unwrap();
    let msg = format!(
        "{}\n{}\n{}\n{uri}\n{body}\n",
        get("ts"),
        get("nonce"),
        r.method
    );
    assert_eq!(
        get("sig"),
        hex::encode(hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, SECRET),
            msg.as_bytes()
        ))
    );
    assert_eq!(get("nonce").len(), 32);
}

/// FORMATS §35.5, §52.8, §61.2: an inverse market buy is an IOC limit at the band edge on the 0.5 tick,
/// amount in USD (= the notional), valid_until = now + 5 s, no set-leverage (cross margin), exact JSON
/// numbers, signed over the exact body.
#[tokio::test]
async fn inverse_market_buy() {
    let (kms, http) = (FakeKms::default(), Script::new(vec![result(PERP)]));
    let a = adapter(&kms, &http);
    let plan = a
        .plan(
            &order(
                "future:BTC-PERPETUAL",
                "buy",
                "market",
                "20",
                None,
                Some("3"),
                true,
            ),
            D::new(6400037, 2),
            Some(150),
        )
        .await
        .unwrap();
    assert_eq!(
        (
            plan.limit_price.unwrap(),
            plan.notional_usd,
            plan.set_leverage
        ),
        (D::from(64960), D::from(20), None)
    );
    let mut receipts = vec![];
    let p = a
        .prepare(&account(KeyKind::Hmac), &plan, &mut receipts)
        .await
        .unwrap();
    assert_eq!(receipts.len(), 1);
    let [r] = &p.requests[..] else {
        panic!("one request")
    };
    assert_eq!(
        (r.method.as_str(), r.url.as_str()),
        ("POST", "https://deribit.test/api/v2/private/buy")
    );
    let body = std::str::from_utf8(&r.body).unwrap();
    assert_eq!(
        body,
        format!(
            r#"{{"jsonrpc":"2.0","id":{NOW},"method":"private/buy","params":{{"instrument_name":"BTC-PERPETUAL","amount":20,"type":"limit","price":64960,"time_in_force":"immediate_or_cancel","label":"{CID}","valid_until":{},"reduce_only":true}}}}"#,
            NOW + 5000
        )
    );
    serde_json::from_str::<Value>(body).expect("valid JSON");
    check_signature(r);
    // FORMATS §71.151: no band → Deribit's own market order, no price.
    let mut native = plan.clone();
    native.limit_price = None;
    let n = a
        .prepare(&account(KeyKind::Hmac), &native, &mut vec![])
        .await
        .unwrap();
    assert_eq!(
        std::str::from_utf8(&n.requests[0].body).unwrap(),
        format!(
            r#"{{"jsonrpc":"2.0","id":{NOW},"method":"private/buy","params":{{"instrument_name":"BTC-PERPETUAL","amount":20,"type":"market","time_in_force":"immediate_or_cancel","label":"{CID}","valid_until":{},"reduce_only":true}}}}"#,
            NOW + 5000
        )
    );
}

/// Linear futures count qty × the upper edge; sells go to private/sell; limits are GTC.
#[tokio::test]
async fn linear_limit_sell() {
    let (kms, http) = (FakeKms::default(), Script::new(vec![result(LINEAR)]));
    let a = adapter(&kms, &http);
    let plan = a
        .plan(
            &order(
                "future:BTC_USDC-PERPETUAL",
                "sell",
                "limit",
                "0.0003",
                Some("70001"),
                None,
                false,
            ),
            D::from(64000),
            Some(150),
        )
        .await
        .unwrap();
    assert_eq!(plan.notional_usd, D::new(194880, 4)); // 0.0003 × 64960
    let p = a
        .prepare(&account(KeyKind::Hmac), &plan, &mut vec![])
        .await
        .unwrap();
    let r = &p.requests[0];
    assert!(r.url.ends_with("/api/v2/private/sell"));
    let b: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(
        (
            b["params"]["time_in_force"].as_str(),
            b["params"]["price"].to_string(),
            b["params"]["amount"].to_string()
        ),
        (Some("good_til_cancelled"), "70001".into(), "0.0003".into())
    );
    assert!(b["params"].get("reduce_only").is_none());
}

/// Refusals: unsupported categories, off-lot amounts, RSA keys, plans carrying leverage.
#[tokio::test]
async fn refusals() {
    let (kms, http) = (FakeKms::default(), Script::new(vec![result(PERP)]));
    let a = adapter(&kms, &http);
    for (o, why) in [
        (
            order(
                "option:BTC-27DEC26-60000-C",
                "buy",
                "market",
                "1",
                None,
                None,
                false,
            ),
            "options",
        ),
        (
            order("spot:BTC_USDC", "buy", "market", "1", None, None, false),
            "spot",
        ),
        (
            order(
                "future:BTC-PERPETUAL",
                "buy",
                "market",
                "15",
                None,
                None,
                false,
            ),
            "off the 10 USD contract",
        ),
        (
            order(
                "future:BTC-PERPETUAL",
                "buy",
                "limit",
                "10",
                Some("64000.25"),
                None,
                false,
            ),
            "off the 0.5 tick",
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
    let mut plan = a
        .plan(
            &order(
                "future:BTC-PERPETUAL",
                "buy",
                "market",
                "10",
                None,
                None,
                false,
            ),
            D::from(64000),
            Some(150),
        )
        .await
        .unwrap();
    assert!(matches!(
        a.prepare(&account(KeyKind::Rsa), &plan, &mut vec![]).await,
        Err(AdapterError::Malformed(_))
    ));
    plan.set_leverage = Some(D::ONE);
    assert!(matches!(
        a.prepare(&account(KeyKind::Hmac), &plan, &mut vec![]).await,
        Err(AdapterError::Malformed(_))
    ));
    plan.set_leverage = None;
    plan.client_order_id = "x\",\"amount\":1".into();
    assert!(matches!(
        a.prepare(&account(KeyKind::Hmac), &plan, &mut vec![]).await,
        Err(AdapterError::Malformed(_))
    ));
}

/// FORMATS §23.4, §57.3: only listed codes are Rejected; duplicates, timeouts, rate limits, 5xx and
/// unclear answers are Unknown.
#[test]
fn send_mapping() {
    let ok = result(
        r#"{"order":{"order_id":"BTC-312","order_state":"filled","label":"x"},"trades":[]}"#,
    );
    let cases = vec![
        (
            ok,
            Sent::Accepted {
                exchange_order_id: "BTC-312".into(),
            },
        ),
        (result(r#"{"order":{"order_id":""}}"#), Sent::Unknown),
        (
            error(400, 10009, "not_enough_funds"),
            Sent::Rejected {
                code: "10009".into(),
            },
        ),
        (
            error(400, -32602, "Invalid params"),
            Sent::Rejected {
                code: "-32602".into(),
            },
        ),
        (
            error(400, 13009, "unauthorized"),
            Sent::Rejected {
                code: "13009".into(),
            },
        ),
        (
            error(400, 10043, "price_wrong_tick"),
            Sent::Rejected {
                code: "10043".into(),
            },
        ),
        (error(400, 13888, "timed_out"), Sent::Unknown),
        (error(400, 13032, "non_unique_order_label"), Sent::Unknown),
        (error(400, 10028, "too_many_requests"), Sent::Unknown),
        (error(400, 11094, "internal_server_error"), Sent::Unknown),
        (error(400, 10004, "order_not_found"), Sent::Unknown),
        (raw(502, "<html>"), Sent::Unknown),
        (raw(200, "not json"), Sent::Unknown),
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

/// FORMATS §23.4, §52.6: the recent label lookup first, then the indexed history; only both lacking
/// the label is NotFound, and a full history page proves nothing.
#[tokio::test]
async fn order_status_with_history_fallback() {
    let o = |label: &str, state: &str| json!({"order_id": "BTC-9", "label": label, "order_state": state});
    let full: Vec<Value> = (0..1000).map(|_| o("other", "filled")).collect();
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![
            result(PERP), // instrument info first
            // by label: found
            result(&json!([o(CID, "open")]).to_string()),
            // by label empty, recent by instrument empty, history has it
            result("[]"),
            result("[]"),
            result(&json!([o("other", "filled"), o(CID, "filled")]).to_string()),
            // all three empty: NotFound
            result("[]"),
            result("[]"),
            result("[]"),
            // label and recent empty, a full history page: absence not proven
            result("[]"),
            result("[]"),
            result(&Value::Array(full).to_string()),
            result(&json!([o(CID, "weird")]).to_string()),
            error(400, 13009, "unauthorized"),
        ]),
    );
    let a = adapter(&kms, &http);
    let acct = account(KeyKind::Hmac);
    let mut r = vec![];
    let st = |s: OrderState| {
        Ok(OrderStatus::Found {
            exchange_order_id: "BTC-9".into(),
            state: s,
        })
    };
    assert_eq!(
        a.order_status(&acct, "future:BTC-PERPETUAL", CID, &mut r)
            .await,
        st(OrderState::Open)
    );
    assert_eq!(
        a.order_status(&acct, "future:BTC-PERPETUAL", CID, &mut r)
            .await,
        st(OrderState::Filled)
    );
    assert_eq!(
        a.order_status(&acct, "future:BTC-PERPETUAL", CID, &mut r)
            .await,
        Ok(OrderStatus::NotFound)
    );
    assert!(
        matches!(
            a.order_status(&acct, "future:BTC-PERPETUAL", CID, &mut r)
                .await,
            Err(AdapterError::Protocol(_))
        ),
        "full page"
    );
    assert!(
        matches!(
            a.order_status(&acct, "future:BTC-PERPETUAL", CID, &mut r)
                .await,
            Err(AdapterError::Protocol(_))
        ),
        "unknown state"
    );
    assert!(matches!(
        a.order_status(&acct, "future:BTC-PERPETUAL", CID, &mut r)
            .await,
        Err(AdapterError::Exchange { .. })
    ));
    let sent = http.sent();
    assert_eq!(
        sent[1].url,
        format!(
            "https://deribit.test/api/v2/private/get_order_state_by_label?currency=BTC&label={CID}"
        )
    );
    assert!(sent[3].url.contains("/api/v2/private/get_order_history_by_instrument?instrument_name=BTC-PERPETUAL&count=1000&include_old=true&include_unfilled=true&historical=false"));
    assert!(sent[4].url.contains("/api/v2/private/get_order_history_by_instrument?instrument_name=BTC-PERPETUAL&count=1000&include_old=true&include_unfilled=true&historical=true"));
    for s in &sent[1..] {
        check_signature(s);
    }
}

/// FORMATS §52.7: trade-only scopes; withdrawals need wallet:read_write; no IP data (allowed).
#[test]
fn key_scopes() {
    let v = |s: &str| key_verification(s, 5).unwrap();
    let good =
        v("account:read trade:read_write wallet:none connection session:abc expires:1 ip:1.2.3.4");
    assert!(good.trade_only && good.withdrawals_disabled);
    assert_eq!((good.ip_restricted, good.ip_locked_to.len()), (None, 0));
    let w = v("trade:read_write wallet:read_write");
    assert!(!w.trade_only && !w.withdrawals_disabled);
    assert!(
        !v("trade:read_write account:read_write").trade_only,
        "manages sub-accounts"
    );
    // `mainaccount` is informational.
    let main = v("trade:read_write mainaccount");
    assert!(
        main.trade_only && main.withdrawals_disabled,
        "main account: informational, no withdrawal grant"
    );
    // block_trade, block_rfq and custody must be `:none`: any access is outside trading.
    for area in ["block_trade", "block_rfq", "custody"] {
        let r = v(&format!("trade:read_write {area}:read"));
        assert!(!r.trade_only && r.withdrawals_disabled, "{area}:read");
        assert!(
            v(&format!("trade:read_write {area}:none")).trade_only,
            "{area}:none"
        );
    }
    let odd = v("trade:read_write custody:everything");
    assert!(
        !odd.trade_only && !odd.withdrawals_disabled,
        "unknown entries fail closed"
    );
    assert!(!v("trade:read").trade_only);
    assert!(key_verification("connection session:x", 5).is_err());
}

/// FORMATS §52.2, §52.7: the key check signs public/auth client_signature over ts\nnonce\n (one MAC)
/// and reads only the scope.
#[tokio::test]
async fn check_key_reads_the_scope() {
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![
            result(
                r#"{"access_token":"tok-not-kept","token_type":"bearer","expires_in":900,"scope":"trade:read_write wallet:none"}"#,
            ),
            error(400, 13004, "invalid_credentials"),
            Err(HttpError::NotSent("dns".into())),
        ]),
    );
    let a = adapter(&kms, &http);
    let mut r = vec![];
    let v = a
        .check_key(&account(KeyKind::Hmac), 9, &mut r)
        .await
        .unwrap();
    assert!(v.trade_only && v.withdrawals_disabled && v.checked_at == 9);
    assert_eq!(r.len(), 1);
    let b: Value = serde_json::from_slice(&http.sent()[0].body).unwrap();
    let p = &b["params"];
    assert_eq!(
        (
            p["grant_type"].as_str(),
            p["client_id"].as_str(),
            p["data"].as_str()
        ),
        (Some("client_signature"), Some("client-id"), Some(""))
    );
    let msg = format!("{}\n{}\n", p["timestamp"], p["nonce"].as_str().unwrap());
    assert_eq!(
        p["signature"].as_str().unwrap(),
        hex::encode(hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, SECRET),
            msg.as_bytes()
        ))
    );
    assert!(matches!(
        a.check_key(&account(KeyKind::Hmac), 9, &mut r).await,
        Err(AdapterError::Exchange { .. })
    ));
    assert!(matches!(
        a.check_key(&account(KeyKind::Hmac), 9, &mut r).await,
        Err(AdapterError::ExchangeUnavailable(_))
    ));
    assert!(matches!(
        a.check_key(&account(KeyKind::Ed25519), 9, &mut r).await,
        Err(AdapterError::Malformed(_))
    ));
}

/// FORMATS §56.6, §57.5: the mark price read exactly; bad instrument data refused.
#[tokio::test]
async fn reference_and_instrument_data() {
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![
            result(
                r#"{"instrument_name":"BTC-PERPETUAL","mark_price":64010.123456789012345,"last_price":64000}"#,
            ),
            result(r#"{"instrument_name":"BTC-PERPETUAL","mark_price":6.4e4}"#),
        ]),
    );
    let a = adapter(&kms, &http);
    assert_eq!(
        a.reference_price("future:BTC-PERPETUAL")
            .await
            .unwrap()
            .to_string(),
        "64010.123456789012345",
        "exact digits, no f64"
    );
    assert!(
        matches!(
            a.reference_price("future:BTC-PERPETUAL").await,
            Err(AdapterError::Protocol(_))
        ),
        "exponent form refused"
    );
    for (info, why) in [
        (
            PERP.replace("\"tick_size\":0.5", "\"tick_size\":0"),
            "zero tick",
        ),
        (
            PERP.replace("\"is_active\":true", "\"is_active\":false"),
            "inactive",
        ),
        (
            PERP.replace("\"kind\":\"future\"", "\"kind\":\"option\""),
            "not a future",
        ),
        (
            PERP.replace("\"quote_currency\":\"USD\"", "\"quote_currency\":\"EUR\""),
            "inverse not in USD",
        ),
        (
            PERP.replace(
                "\"instrument_type\":\"reversed\"",
                "\"instrument_type\":\"weird\"",
            ),
            "unknown type",
        ),
        (
            PERP.replace("BTC-PERPETUAL", "ETH-PERPETUAL"),
            "another instrument",
        ),
    ] {
        let (kms, http) = (FakeKms::default(), Script::new(vec![result(&info)]));
        let r = adapter(&kms, &http)
            .plan(
                &order(
                    "future:BTC-PERPETUAL",
                    "buy",
                    "market",
                    "10",
                    None,
                    None,
                    false,
                ),
                D::from(64000),
                Some(150),
            )
            .await;
        assert!(r.is_err(), "{why}: {r:?}");
    }
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![error(400, -32602, "Invalid params")]),
    );
    let r = adapter(&kms, &http)
        .plan(
            &order(
                "future:NOPE-PERPETUAL",
                "buy",
                "market",
                "10",
                None,
                None,
                false,
            ),
            D::from(64000),
            Some(150),
        )
        .await;
    assert!(matches!(r, Err(AdapterError::Malformed(_))));
}

/// Test review of ff75ba8 (Deribit futures): the signed header for POST and GET (query in the URI),
/// exact bodies, the prepare-time re-checks, every definite / unknown / cancel-only code, status
/// fallback paths (never an error turned into NotFound), every order state, exact numbers, instrument
/// shapes and the cache, key scopes,the key check, the pasted secret
/// (no KMS), KMS failures.
mod review_gaps {
    use super::*;
    use box_ex_core::ports::PlainKey;
    use box_ex_core::{
        ContractKind, Instrument, InstrumentRules, LeverageMode, OrderPlan, Prepared,
    };
    use box_ex_deribit::{CATEGORIES, DEFINITE_REFUSALS, SETTLE_WINDOW, VALID_FOR_MS};
    use std::sync::Arc;
    use std::time::Duration;
    use zeroize::Zeroizing;

    type StatusCheck = fn(&Result<OrderStatus, AdapterError>) -> bool;

    fn dd(s: &str) -> D {
        s.parse().unwrap()
    }

    fn inst(s: &str) -> Instrument {
        Instrument::parse(s, CATEGORIES).unwrap()
    }

    fn acct() -> Account {
        account(KeyKind::Hmac)
    }

    fn is_hex32(s: &str) -> bool {
        s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    type MacReplies = Arc<Mutex<VecDeque<Result<Vec<u8>, KmsError>>>>;

    /// KMS answering MAC calls from a script; records each call's exact message.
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
            panic!("Deribit never asks KMS for an asymmetric signature")
        }
    }

    fn script_adapter<'a>(kms: &ScriptKms, http: &'a Script) -> Deribit<ScriptKms, &'a Script> {
        Deribit::new(kms.clone(), http, "https://deribit.test")
            .with_trusted_clock(std::sync::Arc::new(box_ex_core::FnClock(|| NOW)))
    }

    /// The `Authorization` fields in order.
    fn auth_fields(r: &HttpRequest) -> Vec<(String, String)> {
        header(r, "Authorization")
            .strip_prefix("deri-hmac-sha256 ")
            .expect("deri-hmac-sha256 scheme")
            .split(',')
            .map(|kv| {
                let (k, v) = kv.split_once('=').unwrap();
                (k.to_string(), v.to_string())
            })
            .collect()
    }

    /// A plan made with its own adapter from `info`.
    #[allow(clippy::too_many_arguments)]
    async fn plan_with(
        info: &str,
        symbol: &str,
        side: &str,
        t: &str,
        qty: &str,
        price: Option<&str>,
        ro: bool,
        reference: D,
    ) -> OrderPlan {
        let (kms, http) = (FakeKms::default(), Script::new(vec![result(info)]));
        adapter(&kms, &http)
            .plan(
                &order(symbol, side, t, qty, price, None, ro),
                reference,
                Some(150),
            )
            .await
            .unwrap()
    }

    async fn perp_buy() -> OrderPlan {
        plan_with(
            PERP,
            "future:BTC-PERPETUAL",
            "buy",
            "market",
            "10",
            None,
            false,
            D::from(64000),
        )
        .await
    }

    /// The `deri-hmac-sha256` header on POST and GET: fields `id,ts,sig,nonce` in that order; sig is
    /// the lowercase hex of what KMS returned for exactly `ts\nnonce\nMETHOD\nURI\nbody\n` (URI = path
    /// with its query, body = the bytes sent, empty for GET); a fresh 32-hex nonce per request. POST
    /// carries Content-Type JSON; GETs carry no body and no Content-Type; the public instrument read
    /// is unsigned. The body's id and valid_until come from the same clock reading as ts, and the
    /// settle window outlasts valid_until. (Status lookups between the label lookup and the
    /// historical one, if any, are checked the same way.)
    #[tokio::test]
    async fn signed_requests_sign_exactly_method_uri_and_body() {
        let plan = perp_buy().await;
        let mac = vec![0xab, 0x01, 0xff];
        let kms = ScriptKms::new((0..6).map(|_| Ok(mac.clone())).collect());
        let mut replies = vec![result(PERP)];
        replies.extend((0..5).map(|_| result("[]")));
        let http = Script::new(replies);
        let a = script_adapter(&kms, &http);
        let mut receipts = vec![];
        let p = a.prepare(&acct(), &plan, &mut receipts).await.unwrap();
        assert_eq!(
            a.order_status(&acct(), "future:BTC-PERPETUAL", CID, &mut receipts)
                .await,
            Ok(OrderStatus::NotFound)
        );
        let sent = http.sent();
        assert!(
            sent.len() >= 3,
            "instrument, label, history: {}",
            sent.len()
        );
        assert_eq!(receipts.len(), sent.len(), "one receipt per signed request");
        let calls = kms.calls();
        assert_eq!(calls.len(), sent.len());
        let signed: Vec<&HttpRequest> = std::iter::once(&p.requests[0]).chain(&sent[1..]).collect();
        let mut nonces = vec![];
        for (r, msg) in signed.into_iter().zip(&calls) {
            let f = auth_fields(r);
            let names: Vec<&str> = f.iter().map(|(k, _)| k.as_str()).collect();
            assert_eq!(names, ["id", "ts", "sig", "nonce"]);
            assert_eq!(
                (f[0].1.as_str(), f[1].1.as_str(), f[2].1.as_str()),
                ("client-id", NOW.to_string().as_str(), "ab01ff")
            );
            let nonce = f[3].1.clone();
            assert!(is_hex32(&nonce), "{nonce}");
            let uri = r.url.strip_prefix("https://deribit.test").unwrap();
            let body = std::str::from_utf8(&r.body).unwrap();
            assert_eq!(
                std::str::from_utf8(msg).unwrap(),
                format!("{NOW}\n{nonce}\n{}\n{uri}\n{body}\n", r.method)
            );
            nonces.push(nonce);
        }
        let n = nonces.len();
        nonces.sort();
        nonces.dedup();
        assert_eq!(nonces.len(), n, "a fresh nonce per request");
        let post = &p.requests[0];
        assert_eq!(
            (post.method.as_str(), header(post, "Content-Type")),
            ("POST", "application/json")
        );
        let b: Value = serde_json::from_slice(&post.body).unwrap();
        assert_eq!(
            (b["id"].as_i64(), b["params"]["valid_until"].as_i64()),
            (Some(NOW), Some(NOW + VALID_FOR_MS))
        );
        assert_eq!(
            sent[1].url,
            format!("https://deribit.test/api/v2/private/get_order_state_by_label?currency=BTC&label={CID}")
        );
        assert!(sent[2..].iter().all(|r| r.url.starts_with(
            "https://deribit.test/api/v2/private/get_order_history_by_instrument?instrument_name=BTC-PERPETUAL&"
        )));
        assert_eq!(
            sent.last().unwrap().url,
            "https://deribit.test/api/v2/private/get_order_history_by_instrument?instrument_name=BTC-PERPETUAL&count=1000&include_old=true&include_unfilled=true&historical=true",
            "NotFound only after the historical index"
        );
        for g in &sent[1..] {
            assert_eq!(g.method, "GET");
            assert!(g.body.is_empty() && g.headers.iter().all(|(k, _)| k != "Content-Type"));
        }
        assert!(sent[0].headers.is_empty(), "public read unsigned");
        assert!(SETTLE_WINDOW > Duration::from_millis(VALID_FOR_MS as u64));
    }

    /// The exact JSON-RPC text for sells, reduce-only, linear, dated futures and GTC limits: exact
    /// decimals as JSON numbers (normalised, never exponent), reduce_only only when set, valid_until =
    /// signing time + 5 s, sent to private/buy or private/sell and signed over those bytes.
    #[tokio::test]
    async fn exact_bodies() {
        let body = |method: &str, inst: &str, amount: &str, price: &str, tif: &str, tail: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":{NOW},"method":"private/{method}","params":{{"instrument_name":"{inst}","amount":{amount},"type":"limit","price":{price},"time_in_force":"{tif}","label":"{CID}","valid_until":{}{tail}}}}}"#,
                NOW + 5000
            )
        };
        let ro = r#","reduce_only":true"#;
        let dated = PERP.replace("BTC-PERPETUAL", "BTC-27DEC26");
        let cases = [
            // Inverse market sell, reduce-only: 64000.37 × 0.985 = 63040.36445, up onto the 0.5 tick.
            (
                PERP,
                "future:BTC-PERPETUAL",
                "sell",
                "market",
                "30",
                None,
                true,
                D::new(6400037, 2),
                body(
                    "sell",
                    "BTC-PERPETUAL",
                    "30",
                    "63040.5",
                    "immediate_or_cancel",
                    ro,
                ),
            ),
            (
                PERP,
                "future:BTC-PERPETUAL",
                "buy",
                "limit",
                "10",
                Some("63000.5"),
                false,
                D::from(64000),
                body(
                    "buy",
                    "BTC-PERPETUAL",
                    "10",
                    "63000.5",
                    "good_til_cancelled",
                    "",
                ),
            ),
            (
                LINEAR,
                "future:BTC_USDC-PERPETUAL",
                "buy",
                "market",
                "0.0012",
                None,
                false,
                D::from(64000),
                body(
                    "buy",
                    "BTC_USDC-PERPETUAL",
                    "0.0012",
                    "64960",
                    "immediate_or_cancel",
                    "",
                ),
            ),
            (
                LINEAR,
                "future:BTC_USDC-PERPETUAL",
                "sell",
                "limit",
                "0.0001",
                Some("70001"),
                true,
                D::from(64000),
                body(
                    "sell",
                    "BTC_USDC-PERPETUAL",
                    "0.0001",
                    "70001",
                    "good_til_cancelled",
                    ro,
                ),
            ),
            (
                dated.as_str(),
                "future:BTC-27DEC26",
                "buy",
                "limit",
                "20.0",
                Some("65000.50"),
                false,
                D::from(64000),
                body(
                    "buy",
                    "BTC-27DEC26",
                    "20",
                    "65000.5",
                    "good_til_cancelled",
                    "",
                ),
            ),
        ];
        for (info, sym, side, t, qty, price, reduce, reference, want) in cases {
            let plan = plan_with(info, sym, side, t, qty, price, reduce, reference).await;
            let (kms, http) = (FakeKms::default(), Script::new(vec![]));
            let p = adapter(&kms, &http)
                .prepare(&acct(), &plan, &mut vec![])
                .await
                .unwrap();
            let r = &p.requests[0];
            assert_eq!(
                std::str::from_utf8(&r.body).unwrap(),
                want,
                "{sym} {side} {t}"
            );
            assert_eq!(r.url, format!("https://deribit.test/api/v2/private/{side}"));
            serde_json::from_slice::<Value>(&r.body).expect("valid JSON");
            check_signature(r);
            assert!(http.sent().is_empty(), "prepare sends nothing");
        }
    }

    /// prepare builds the body as text, so it re-checks what goes into it: an instrument that is not a
    /// valid `future:` symbol, a client order id that is not 32 lowercase hex, a plan carrying
    /// leverage, and any key that is not HMAC are Malformed before any KMS call.
    #[tokio::test]
    async fn prepare_rechecks_what_goes_into_the_body() {
        let plan = perp_buy().await;
        let mut bad = vec![];
        for native in [
            "BTC-PERPETUAL\",\"amount\":1000",
            "BTC PERPETUAL",
            "",
            "BTC-PERPETUAL\n",
        ] {
            let mut p = plan.clone();
            p.instrument.native = native.into();
            bad.push((p, format!("native {native:?}")));
        }
        for category in ["option", "spot", "inverse", "linear"] {
            let mut p = plan.clone();
            p.instrument.category = category.into();
            bad.push((p, format!("category {category}")));
        }
        for cid in [
            CID.to_uppercase(),
            CID[..31].to_string(),
            format!("{CID}0"),
            REQ_ID.to_string(),
            String::new(),
            format!("{}\\u0022", &CID[..26]),
        ] {
            let mut p = plan.clone();
            p.client_order_id = cid.clone();
            bad.push((p, format!("cid {cid:?}")));
        }
        let mut lev = plan.clone();
        lev.set_leverage = Some(D::ONE);
        bad.push((lev, "leverage".into()));
        let (kms, http) = (ScriptKms::new(vec![]), Script::new(vec![]));
        let a = script_adapter(&kms, &http);
        let mut r = vec![];
        for (p, why) in &bad {
            assert!(
                matches!(
                    a.prepare(&acct(), p, &mut r).await,
                    Err(AdapterError::Malformed(_))
                ),
                "{why}"
            );
        }
        let mut others: Vec<Account> = [KeyKind::Rsa, KeyKind::Ed25519, KeyKind::EcdsaP256]
            .into_iter()
            .map(account)
            .collect();
        others.push(Account {
            api_key: "client-id".into(),
            key: SigningKey::Plaintext(PlainKey::Private {
                kind: KeyKind::Ed25519,
                pkcs8: Zeroizing::new(vec![0x30, 0x00]),
            }),
            passphrase: None,
        });
        for acct in &others {
            assert!(
                matches!(
                    a.prepare(acct, &plan, &mut r).await,
                    Err(AdapterError::Malformed(_))
                ),
                "{:?}",
                acct.key
            );
            assert!(
                matches!(
                    a.check_key(acct, 1, &mut r).await,
                    Err(AdapterError::Malformed(_))
                ),
                "{:?}",
                acct.key
            );
        }
        assert!(r.is_empty() && kms.calls().is_empty() && http.sent().is_empty());
    }

    /// A non-HMAC key asking for order status is refused before anything is signed; only the public
    /// instrument read (for the currency) may have left.
    #[tokio::test]
    async fn order_status_with_another_key_kind_signs_nothing() {
        let (kms, http) = (ScriptKms::new(vec![]), Script::new(vec![result(PERP)]));
        let a = script_adapter(&kms, &http);
        let mut r = vec![];
        for kind in [KeyKind::Rsa, KeyKind::Ed25519, KeyKind::EcdsaP256] {
            assert!(
                matches!(
                    a.order_status(&account(kind), "future:BTC-PERPETUAL", CID, &mut r)
                        .await,
                    Err(AdapterError::Malformed(_))
                ),
                "{kind:?}"
            );
        }
        assert!(r.is_empty() && kms.calls().is_empty());
        let sent = http.sent();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].url.contains("/public/get_instrument?") && sent[0].headers.is_empty());
    }

    /// FORMATS §23.4, §57.3: every listed code is a definite refusal at the statuses Deribit uses
    /// (200, 400), also when a result rides along; behind 429 or a 5xx it is Unknown.
    #[test]
    fn every_listed_code_is_a_definite_refusal() {
        for c in DEFINITE_REFUSALS {
            let rejected = Sent::Rejected {
                code: c.to_string(),
            };
            for status in [200, 400] {
                assert_eq!(sent_of(error(status, *c, "x")), rejected, "{status} {c}");
            }
            assert_eq!(
                sent_of(raw(
                    400,
                    &format!(
                        r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":{c}}},"result":{{"order":{{"order_id":"BTC-1"}}}}}}"#
                    )
                )),
                rejected,
                "error wins over a result: {c}"
            );
            for status in [429, 500, 502, 503] {
                assert_eq!(
                    sent_of(error(status, *c, "x")),
                    Sent::Unknown,
                    "{status} {c}"
                );
            }
        }
        let mut sorted = DEFINITE_REFUSALS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), DEFINITE_REFUSALS.len(), "no duplicates");
    }

    /// The codes the crate documents as unknown (generic, rate limits, retry, settlement, queue full,
    /// unspecific, internal error, temporarily unavailable, non-unique label, unavailable, timed out,
    /// system maintenance) and the cancel-only codes (order not found / already closed / invalid
    /// order id / not owner / already filled / not open: on a create they would point at an existing
    /// order) are never on the list and are Unknown.
    #[test]
    fn unknown_and_cancel_only_codes_are_unknown_on_a_create() {
        for c in [
            10001, 10028, 10040, 10041, 10047, 11030, 11031, 11051, 11094, 13028, 13032, 13503,
            13888, // documented unknowns
            10004, 10010, 10025, 10029, 11008, 11044, // cancel-only
        ] {
            assert!(!DEFINITE_REFUSALS.contains(&c), "{c}");
            for status in [200, 400] {
                assert_eq!(
                    sent_of(error(status, c, "x")),
                    Sent::Unknown,
                    "{status} {c}"
                );
            }
        }
    }

    /// Accepted needs HTTP 200, no error and a non-empty string order_id; every other answer is
    /// Unknown. send sends exactly the one prepared request, byte for byte.
    #[tokio::test]
    async fn send_answer_shapes_and_request_count() {
        let env = |inner: &str| format!(r#"{{"jsonrpc":"2.0","id":1,{inner}}}"#);
        let good = r#""result":{"order":{"order_id":"ETH-77","order_state":"open"},"trades":[]}"#;
        assert_eq!(
            sent_of(raw(200, &env(good))),
            Sent::Accepted {
                exchange_order_id: "ETH-77".into()
            }
        );
        for (r, why) in [
            (raw(200, &env(r#""error":{"code":"10009"}"#)), "string code"),
            (raw(400, &env(r#""error":{"message":"x"}"#)), "no code"),
            (raw(400, &env(r#""error":{"code":10009.0}"#)), "float code"),
            (raw(400, &env(r#""error":{"code":null}"#)), "null code"),
            (
                raw(400, &env(r#""error":"not_enough_funds""#)),
                "error as text",
            ),
            (
                raw(200, &env(r#""result":{"order":{"order_id":312}}"#)),
                "numeric order_id",
            ),
            (
                raw(200, &env(r#""result":{"order":{"order_state":"open"}}"#)),
                "no order_id",
            ),
            (raw(200, &env(r#""result":{"trades":[]}"#)), "no order"),
            (raw(200, &env(r#""result":null"#)), "null result"),
            (raw(201, &env(good)), "201"),
            (raw(400, &env(good)), "400 without error"),
            (raw(200, ""), "empty body"),
            (raw(200, "null"), "null"),
            (raw(403, "<html>"), "403 page"),
        ] {
            assert_eq!(sent_of(r), Sent::Unknown, "{why}");
        }

        let plan = perp_buy().await;
        let (kms, http) = (FakeKms::default(), Script::new(vec![raw(200, &env(good))]));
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
                exchange_order_id: "ETH-77".into()
            }
        );
        let sent = http.sent();
        assert!(sent.len() == 1 && sent[0] == p.requests[0]);
    }

    /// FORMATS §23.4: the label lookup first, then the by-instrument history. A label hit asks
    /// nothing more; NotFound only when every lookup lacks the label, the last one was the historical
    /// index, and its page was not full; an error, an unreadable answer or a transport failure at any
    /// step is an error, never NotFound. One receipt per signed query; the instrument read is public.
    /// Every lookup after the label one gets the same scripted answer, so the table holds however
    /// many by-instrument steps the adapter takes.
    #[tokio::test]
    async fn status_fallback_never_turns_an_error_into_not_found() {
        fn o(label: &str, state: &str) -> Value {
            json!({"order_id": "BTC-9", "label": label, "order_state": state})
        }
        fn list(v: Vec<Value>) -> Reply {
            result(&Value::Array(v).to_string())
        }
        fn others(n: usize) -> Vec<Value> {
            (0..n)
                .map(|i| json!({"order_id": format!("BTC-{i}"), "label": format!("{i:032x}"), "order_state": "filled"}))
                .collect()
        }
        type Later = Option<fn() -> Reply>;
        let found: StatusCheck = |r| {
            *r == Ok(OrderStatus::Found {
                exchange_order_id: "BTC-9".into(),
                state: OrderState::Filled,
            })
        };
        let not_found: StatusCheck = |r| *r == Ok(OrderStatus::NotFound);
        let protocol: StatusCheck = |r| matches!(r, Err(AdapterError::Protocol(_)));
        let unavailable: StatusCheck = |r| matches!(r, Err(AdapterError::ExchangeUnavailable(_)));
        let empty: fn() -> Reply = || result("[]");
        let cases: Vec<(&str, Reply, Later, StatusCheck)> = vec![
            ("label hit", list(vec![o(CID, "filled")]), None, found),
            (
                "label answers another label only",
                list(vec![o(&"e".repeat(32), "filled")]),
                Some(empty),
                not_found,
            ),
            (
                "history hit among others",
                empty(),
                Some(|| list(vec![o(&"f".repeat(32), "open"), o(CID, "filled")])),
                found,
            ),
            ("all empty", empty(), Some(empty), not_found),
            (
                "999 other orders",
                empty(),
                Some(|| list(others(999))),
                not_found,
            ),
            (
                "a full page of others",
                empty(),
                Some(|| list(others(1000))),
                protocol,
            ),
            (
                "a full page with ours",
                empty(),
                Some(|| {
                    let mut v = others(999);
                    v.push(o(CID, "filled"));
                    list(v)
                }),
                found,
            ),
            ("label 503", raw(503, "{}"), None, unavailable),
            ("label 429", raw(429, ""), None, unavailable),
            (
                "label not sent",
                Err(HttpError::NotSent("dns".into())),
                None,
                unavailable,
            ),
            (
                "label error",
                error(400, 13009, "unauthorized"),
                None,
                |r| matches!(r, Err(AdapterError::Exchange { code, .. }) if code == "13009"),
            ),
            ("label result not a list", result("{}"), None, protocol),
            (
                "label without result",
                raw(200, r#"{"jsonrpc":"2.0","id":1}"#),
                None,
                protocol,
            ),
            ("label not JSON", raw(200, "<html>"), None, protocol),
            (
                "label hit without order_id",
                list(vec![json!({"label": CID, "order_state": "filled"})]),
                None,
                protocol,
            ),
            ("history 503", empty(), Some(|| raw(503, "{}")), unavailable),
            (
                "history lost",
                empty(),
                Some(|| Err(HttpError::MaybeSent("reset".into()))),
                unavailable,
            ),
            (
                "history error",
                empty(),
                Some(|| error(400, 10028, "too_many_requests")),
                |r| matches!(r, Err(AdapterError::Exchange { code, .. }) if code == "10028"),
            ),
            (
                "history not a list",
                empty(),
                Some(|| result("{}")),
                protocol,
            ),
            (
                "history not JSON",
                empty(),
                Some(|| raw(200, "<html>")),
                protocol,
            ),
            (
                "history hit, unknown state",
                empty(),
                Some(|| list(vec![o(CID, "archived")])),
                protocol,
            ),
        ];
        for (why, label, later, check) in cases {
            let mut all = vec![result(PERP), label];
            if let Some(f) = later {
                all.extend((0..4).map(|_| f()));
            }
            let (kms, http) = (FakeKms::default(), Script::new(all));
            let mut receipts = vec![];
            let r = adapter(&kms, &http)
                .order_status(&acct(), "future:BTC-PERPETUAL", CID, &mut receipts)
                .await;
            assert!(check(&r), "{why}: {r:?}");
            let sent = http.sent();
            assert_eq!(receipts.len(), sent.len() - 1, "{why}");
            assert!(
                sent[1]
                    .url
                    .contains("/private/get_order_state_by_label?currency=BTC&"),
                "{why}"
            );
            if later.is_none() {
                assert_eq!(sent.len(), 2, "{why}: nothing after the label lookup");
            } else {
                assert!(sent.len() >= 3, "{why}");
                assert!(
                    sent[2..].iter().all(|s| s.url.contains(
                        "/private/get_order_history_by_instrument?instrument_name=BTC-PERPETUAL&"
                    )),
                    "{why}"
                );
            }
            if r == Ok(OrderStatus::NotFound) {
                assert!(
                    sent.last().unwrap().url.ends_with("&historical=true"),
                    "{why}: NotFound only after the historical index"
                );
            }
            for s in &sent[1..] {
                check_signature(s);
            }
        }
    }

    /// FORMATS §23.4, §52.6: every order_state Deribit documents maps; anything else is Protocol.
    #[tokio::test]
    async fn order_status_maps_every_deribit_state() {
        let table = [
            ("open", OrderState::Open),
            ("untriggered", OrderState::Open),
            ("filled", OrderState::Filled),
            ("cancelled", OrderState::Closed),
            (
                "rejected",
                OrderState::Rejected {
                    code: "rejected".into(),
                },
            ),
        ];
        let unknown = ["canceled", "archive", "Open", ""];
        let hit = |s: &str| {
            result(&json!([{"order_id": "BTC-9", "label": CID, "order_state": s}]).to_string())
        };
        let mut replies = vec![result(PERP)];
        replies.extend(table.iter().map(|(s, _)| hit(s)));
        replies.extend(unknown.iter().map(|s| hit(s)));
        let (kms, http) = (FakeKms::default(), Script::new(replies));
        let a = adapter(&kms, &http);
        for (s, want) in table {
            assert_eq!(
                a.order_status(&acct(), "future:BTC-PERPETUAL", CID, &mut vec![])
                    .await,
                Ok(OrderStatus::Found {
                    exchange_order_id: "BTC-9".into(),
                    state: want
                }),
                "{s}"
            );
        }
        for s in unknown {
            assert!(
                matches!(
                    a.order_status(&acct(), "future:BTC-PERPETUAL", CID, &mut vec![])
                        .await,
                    Err(AdapterError::Protocol(_))
                ),
                "{s:?}"
            );
        }
        assert_eq!(
            http.sent().len(),
            1 + 5 + unknown.len(),
            "instrument read once"
        );
    }

    /// order_status validates its inputs before anything leaves, reads the instrument (public, cached)
    /// for the settlement currency, and asks by that currency (USDC for linear). An instrument read
    /// that fails is an error with nothing signed.
    #[tokio::test]
    async fn order_status_reads_the_instrument_first_and_caches_it() {
        let (kms, http) = (
            ScriptKms::new(vec![Ok(vec![1]), Ok(vec![2])]),
            Script::new(vec![
                result(LINEAR),
                result(
                    &json!([{"order_id": "USDC-1", "label": CID, "order_state": "open"}])
                        .to_string(),
                ),
                result(
                    &json!([{"order_id": "USDC-1", "label": CID, "order_state": "filled"}])
                        .to_string(),
                ),
            ]),
        );
        let a = script_adapter(&kms, &http);
        let mut r = vec![];
        for cid in [
            CID.to_uppercase(),
            CID[..31].to_string(),
            REQ_ID.to_string(),
            String::new(),
        ] {
            assert!(matches!(
                a.order_status(&acct(), "future:BTC_USDC-PERPETUAL", &cid, &mut r)
                    .await,
                Err(AdapterError::Malformed(_))
            ));
        }
        for sym in [
            "option:BTC-27DEC26-60000-C",
            "BTC-PERPETUAL",
            "future:BTC/USD",
            "future:BTC-PERPETUAL&currency=ETH",
            "future:",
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
        assert!(http.sent().is_empty() && r.is_empty());
        for want in [OrderState::Open, OrderState::Filled] {
            assert_eq!(
                a.order_status(&acct(), "future:BTC_USDC-PERPETUAL", CID, &mut r)
                    .await,
                Ok(OrderStatus::Found {
                    exchange_order_id: "USDC-1".into(),
                    state: want
                })
            );
        }
        let sent = http.sent();
        assert_eq!(sent.len(), 3, "instrument read once");
        assert_eq!(
            sent[0].url,
            "https://deribit.test/api/v2/public/get_instrument?instrument_name=BTC_USDC-PERPETUAL"
        );
        assert!(sent[1].url.ends_with(&format!(
            "get_order_state_by_label?currency=USDC&label={CID}"
        )));
        assert_eq!(r.len(), 2);

        for (info, check, why) in [
            (
                raw(503, "{}"),
                (|r| matches!(r, Err(AdapterError::ExchangeUnavailable(_)))) as StatusCheck,
                "503",
            ),
            (
                error(400, -32602, "Invalid params"),
                |r| matches!(r, Err(AdapterError::Malformed(_))),
                "unknown instrument",
            ),
            (
                result(&PERP.replace("\"kind\":\"future\"", "\"kind\":\"option\"")),
                |r| matches!(r, Err(AdapterError::Malformed(_))),
                "not a future",
            ),
        ] {
            let (kms, http) = (ScriptKms::new(vec![]), Script::new(vec![info]));
            let mut r = vec![];
            let got = script_adapter(&kms, &http)
                .order_status(&acct(), "future:BTC-PERPETUAL", CID, &mut r)
                .await;
            assert!(check(&got), "{why}: {got:?}");
            assert!(
                r.is_empty() && kms.calls().is_empty() && http.sent().len() == 1,
                "{why}"
            );
        }
    }

    /// Deribit numbers are read from their exact JSON text: long decimals kept digit for digit,
    /// trailing zeros harmless; exponent forms, strings, null, negative or zero marks, and decimals
    /// beyond what can be held exactly are refused, never rounded.
    #[tokio::test]
    async fn numbers_are_read_exactly() {
        let tick = |text: &str| {
            result(&format!(
                r#"{{"instrument_name":"BTC-PERPETUAL","mark_price":{text}}}"#
            ))
        };
        let good = [
            ("64000.50", "64000.5"),
            ("64010.123456789012345", "64010.123456789012345"),
            ("0.00000001", "0.00000001"),
        ];
        let bad = [
            "-1",
            "0",
            "0.0",
            "-0",
            "\"64000\"",
            "null",
            "6.4E4",
            "1e3",
            "64000.1234567890123456789012345678901",
            "[64000]",
        ];
        let mut replies: Vec<Reply> = good.iter().map(|(t, _)| tick(t)).collect();
        replies.extend(bad.iter().map(|t| tick(t)));
        replies.push(result(
            r#"{"instrument_name":"BTC-PERPETUAL","last_price":64000}"#,
        ));
        let (kms, http) = (FakeKms::default(), Script::new(replies));
        let a = adapter(&kms, &http);
        for (t, want) in good {
            let got = a.reference_price("future:BTC-PERPETUAL").await.unwrap();
            assert_eq!(got, dd(want), "{t}");
            assert_eq!(got.normalize().to_string(), want, "digit for digit");
        }
        for t in bad.iter().chain(&["<no mark_price>"]) {
            assert!(
                matches!(
                    a.reference_price("future:BTC-PERPETUAL").await,
                    Err(AdapterError::Protocol(_))
                ),
                "{t}"
            );
        }

        // Rule numbers: exact, with trailing zeros, at 20 decimal places; refused in any other form.
        let rules = |info: String| async move {
            let (kms, http) = (FakeKms::default(), Script::new(vec![result(&info)]));
            adapter(&kms, &http)
                .rules(&inst("future:BTC-PERPETUAL"))
                .await
        };
        let r = rules(PERP.replace("\"tick_size\":0.5", "\"tick_size\":0.50"))
            .await
            .unwrap();
        assert_eq!(r.tick, dd("0.5"));
        let r = rules(PERP.replace("\"tick_size\":0.5", "\"tick_size\":0.00000000000000000001"))
            .await
            .unwrap();
        assert_eq!(r.tick.to_string(), "0.00000000000000000001");
        for (field, text) in [
            ("tick_size\":0.5", "tick_size\":5e-1"),
            ("tick_size\":0.5", "tick_size\":\"0.5\""),
            ("tick_size\":0.5", "tick_size\":-0.5"),
            ("contract_size\":10", "contract_size\":1E1"),
            ("contract_size\":10", "contract_size\":-10"),
            ("contract_size\":10", "contract_size\":null"),
            ("min_trade_amount\":10", "min_trade_amount\":0"),
            ("min_trade_amount\":10", "min_trade_amount\":1.0e1"),
        ] {
            let got = rules(PERP.replace(field, text)).await;
            assert!(
                matches!(
                    got,
                    Err(AdapterError::Protocol(_) | AdapterError::Malformed(_))
                ),
                "{text}: {got:?}"
            );
        }
    }

    /// FORMATS §57.5, §52.8, §61.2: get_instrument as read — inverse (`reversed`, USD-quoted) is
    /// USD-amount contracts on the contract size, linear is base-coin on a USD-like quote, both with
    /// account-wide (cross) leverage. One unsigned GET per instrument, cached; failed reads are not.
    #[tokio::test]
    async fn get_instrument_values_and_the_cache() {
        let usdt = LINEAR
            .replace("BTC_USDC-PERPETUAL", "BTC_USDT-PERPETUAL")
            .replace("\"USDC\"", "\"USDT\"");
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![result(PERP), result(LINEAR), result(&usdt)]),
        );
        let a = adapter(&kms, &http);
        assert_eq!(
            a.rules(&inst("future:BTC-PERPETUAL")).await.unwrap(),
            InstrumentRules {
                tick: dd("0.5"),
                lot_step: D::TEN,
                min_qty: D::TEN,
                kind: ContractKind::Inverse {
                    contract_usd: D::ONE
                },
                leverage: LeverageMode::Account,
            }
        );
        let linear = |quote: &str| InstrumentRules {
            tick: D::ONE,
            lot_step: dd("0.0001"),
            min_qty: dd("0.0001"),
            kind: ContractKind::Linear {
                quote: quote.into(),
            },
            leverage: LeverageMode::Account,
        };
        assert_eq!(
            a.rules(&inst("future:BTC_USDC-PERPETUAL")).await.unwrap(),
            linear("USDC")
        );
        assert_eq!(
            a.rules(&inst("future:BTC_USDT-PERPETUAL")).await.unwrap(),
            linear("USDT")
        );
        a.plan(
            &order(
                "future:BTC-PERPETUAL",
                "buy",
                "market",
                "10",
                None,
                None,
                false,
            ),
            D::from(64000),
            Some(150),
        )
        .await
        .unwrap();
        a.rules(&inst("future:BTC_USDC-PERPETUAL")).await.unwrap();
        let sent = http.sent();
        let urls: Vec<&str> = sent.iter().map(|r| r.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                "https://deribit.test/api/v2/public/get_instrument?instrument_name=BTC-PERPETUAL",
                "https://deribit.test/api/v2/public/get_instrument?instrument_name=BTC_USDC-PERPETUAL",
                "https://deribit.test/api/v2/public/get_instrument?instrument_name=BTC_USDT-PERPETUAL",
            ]
        );
        assert!(sent
            .iter()
            .all(|r| r.method == "GET" && r.headers.is_empty() && r.body.is_empty()));

        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![
                Err(HttpError::NotSent("down".into())),
                error(400, 10028, "too_many_requests"),
                error(400, 13020, "not_found"),
                result(&PERP.replace("\"kind\":\"future\"", "\"kind\":\"option\"")),
                result(PERP),
            ]),
        );
        let a = adapter(&kms, &http);
        let i = inst("future:BTC-PERPETUAL");
        assert!(matches!(
            a.rules(&i).await,
            Err(AdapterError::ExchangeUnavailable(_))
        ));
        assert!(
            matches!(a.rules(&i).await, Err(AdapterError::Exchange { code, .. }) if code == "10028")
        );
        assert!(
            matches!(a.rules(&i).await, Err(AdapterError::Malformed(_))),
            "13020 lists no instrument"
        );
        assert!(matches!(a.rules(&i).await, Err(AdapterError::Malformed(_))));
        assert_eq!(a.rules(&i).await.unwrap().tick, dd("0.5"));
        assert_eq!(a.rules(&i).await.unwrap().tick, dd("0.5"));
        assert_eq!(http.sent().len(), 5, "failed reads are not cached");
    }

    /// get_instrument answers that must refuse rather than switch a check off.
    #[tokio::test]
    async fn more_bad_instrument_data_is_refused() {
        let protocol =
            |r: &Result<InstrumentRules, AdapterError>| matches!(r, Err(AdapterError::Protocol(_)));
        let malformed = |r: &Result<InstrumentRules, AdapterError>| {
            matches!(r, Err(AdapterError::Malformed(_)))
        };
        let without = |field: &str| {
            let mut v: Value = serde_json::from_str(PERP).unwrap();
            v.as_object_mut().unwrap().remove(field);
            result(&v.to_string())
        };
        type Check = fn(&Result<InstrumentRules, AdapterError>) -> bool;
        let mut cases: Vec<(Reply, Check, String)> = vec![];
        for f in [
            "instrument_type",
            "tick_size",
            "contract_size",
            "min_trade_amount",
            "settlement_currency",
            "quote_currency",
            "is_active",
            "kind",
            "instrument_name",
        ] {
            cases.push((without(f), protocol, format!("no {f}")));
        }
        for (from, to, check, why) in [
            (
                "\"instrument_type\":\"reversed\"",
                "\"instrument_type\":null",
                protocol as Check,
                "null type",
            ),
            (
                "\"instrument_type\":\"reversed\"",
                "\"instrument_type\":\"inverse\"",
                protocol,
                "type named otherwise",
            ),
            (
                "\"quote_currency\":\"USD\"",
                "\"quote_currency\":\"USDC\"",
                protocol,
                "reversed but not USD",
            ),
            (
                "\"kind\":\"future\"",
                "\"kind\":\"spot\"",
                malformed,
                "spot",
            ),
            (
                "\"kind\":\"future\"",
                "\"kind\":\"future_combo\"",
                malformed,
                "combo",
            ),
            (
                "\"kind\":\"future\"",
                "\"kind\":\"Future\"",
                malformed,
                "kind in another case",
            ),
            (
                "\"is_active\":true",
                "\"is_active\":\"true\"",
                protocol,
                "is_active as text",
            ),
        ] {
            cases.push((result(&PERP.replace(from, to)), check, why.into()));
        }
        cases.push((result("[]"), protocol, "a list".into()));
        cases.push((result("null"), protocol, "null result".into()));
        cases.push((raw(200, "<html>"), protocol, "not JSON".into()));
        cases.push((
            raw(429, ""),
            |r| matches!(r, Err(AdapterError::ExchangeUnavailable(_))),
            "429".into(),
        ));
        cases.push((
            error(400, 11094, "internal_server_error"),
            |r| matches!(r, Err(AdapterError::Exchange { code, .. }) if code == "11094"),
            "11094".into(),
        ));
        for (reply, check, why) in cases {
            let (kms, http) = (FakeKms::default(), Script::new(vec![reply]));
            let r = adapter(&kms, &http)
                .rules(&inst("future:BTC-PERPETUAL"))
                .await;
            assert!(check(&r), "{why}: {r:?}");
        }
        // A linear instrument whose quote is not USD-like cannot have its notional counted.
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![result(&LINEAR.replace(
                "\"quote_currency\":\"USDC\"",
                "\"quote_currency\":\"BTC\"",
            ))]),
        );
        let r = adapter(&kms, &http)
            .rules(&inst("future:BTC_USDC-PERPETUAL"))
            .await;
        assert!(malformed(&r), "linear quoted in BTC: {r:?}");
    }

    /// FORMATS §52.7:scope shapes `key_scopes` leaves out.
    #[test]
    fn key_scope_shapes() {
        let v = |s: &str| key_verification(s, 5).unwrap();
        // The mock's scope for a trade key, as Deribit spells it.
        let k = v("session:rest-1a2b account:read trade:read_write wallet:read block_trade:none mainaccount");
        assert!(k.trade_only && k.withdrawals_disabled && k.checked_at == 5);
        // Ignored entries, however many, and any whitespace.
        let k =
            v("  connection\tsession:x expires:900 ip:10.0.0.1 ip:10.0.0.2\ntrade:read_write  ");
        assert!(k.trade_only && k.withdrawals_disabled);
        assert_eq!(
            (k.ip_restricted, k.ip_locked_to.len()),
            (None, 0),
            "ip: entries are not IP data"
        );
        for none_only in ["block_trade", "block_rfq", "custody"] {
            for level in ["read", "read_write"] {
                let k = v(&format!("trade:read_write {none_only}:{level}"));
                assert!(!k.trade_only, "{none_only}:{level}");
            }
            assert!(
                v(&format!(
                    "trade:read_write wallet:none {none_only}:none mainaccount"
                ))
                .trade_only
            );
        }
        for ok in [
            "wallet:read",
            "wallet:none",
            "account:read",
            "account:none",
            "trade:read",
        ] {
            let k = v(&format!("trade:read_write {ok}"));
            assert!(k.trade_only && k.withdrawals_disabled, "{ok}");
        }
        let k = v("trade:read_write account:read_write");
        assert!(
            !k.trade_only && k.withdrawals_disabled,
            "account:read_write manages sub-accounts"
        );
        let k = v("trade:read_write wallet:read_write mainaccount");
        assert!(!k.trade_only && !k.withdrawals_disabled);
        for no_trade in [
            "trade:read",
            "trade:none",
            "account:read wallet:none",
            "mainaccount",
            "trade:read mainaccount",
        ] {
            let k = v(no_trade);
            assert!(!k.trade_only && k.withdrawals_disabled, "{no_trade}");
        }
        // Unknown entries may grant anything: not trade-only, withdrawals assumed on.
        for unknown in [
            "Trade:read_write",
            "trade:READ_WRITE",
            "trade:write",
            "trade:read_write:x",
            "foo",
            ":read",
            "custody",
            "wallet-2:read",
            "MAINACCOUNT",
        ] {
            let k = v(&format!("trade:read_write {unknown}"));
            assert!(!k.trade_only && !k.withdrawals_disabled, "{unknown}");
        }
        for empty in ["", "   ", "connection", "session:a expires:1 ip:1.2.3.4"] {
            assert!(
                matches!(key_verification(empty, 1), Err(AdapterError::Protocol(_))),
                "{empty:?}"
            );
        }
    }

    /// FORMATS §52.2, §52.7: the key check is a POST of public/auth client_signature: no
    /// Authorization header, no secret in the body, the signature over exactly `ts\nnonce\n` (empty
    /// data) with a fresh 32-hex nonce, timestamp and id from the clock. Every failure is an error
    /// with one receipt, never a verification.
    #[tokio::test]
    async fn check_key_requests_and_errors() {
        let auth = |scope: Value| {
            result(&json!({"access_token": "t", "expires_in": 900, "token_type": "bearer", "scope": scope}).to_string())
        };
        type Check = fn(&Result<pb_formats::keys::KeyVerification, AdapterError>) -> bool;
        let unavailable: Check = |r| matches!(r, Err(AdapterError::ExchangeUnavailable(_)));
        let protocol: Check = |r| matches!(r, Err(AdapterError::Protocol(_)));
        let cases: Vec<(Reply, Check, &str)> = vec![
            (
                auth(json!("trade:read_write wallet:none")),
                |r| r.as_ref().is_ok_and(|v| v.trade_only),
                "good",
            ),
            (
                raw(
                    503,
                    &json!({"error": {"code": 11051, "message": "system_maintenance"}}).to_string(),
                ),
                unavailable,
                "503",
            ),
            (raw(429, ""), unavailable, "429"),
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
            (raw(200, "<html>"), protocol, "not JSON"),
            (result(r#"{"access_token":"t"}"#), protocol, "no scope"),
            (auth(json!(7)), protocol, "numeric scope"),
            (auth(json!("")), protocol, "empty scope"),
            (
                auth(json!("connection session:x")),
                protocol,
                "only ignored entries",
            ),
            (result("null"), protocol, "null result"),
            (
                error(400, 13004, "invalid_credentials"),
                |r| matches!(r, Err(AdapterError::Exchange { code, .. }) if code == "13004"),
                "13004",
            ),
            (
                error(400, 13009, "unauthorized"),
                |r| matches!(r, Err(AdapterError::Exchange { code, .. }) if code == "13009"),
                "13009",
            ),
        ];
        let n = cases.len();
        let (checks, replies): (Vec<_>, Vec<_>) =
            cases.into_iter().map(|(r, c, why)| ((c, why), r)).unzip();
        let kms = ScriptKms::new((0..n).map(|i| Ok(vec![i as u8])).collect());
        let http = Script::new(replies);
        let a = script_adapter(&kms, &http);
        let mut receipts = vec![];
        for (check, why) in checks {
            let r = a.check_key(&acct(), 9, &mut receipts).await;
            assert!(check(&r), "{why}: {r:?}");
        }
        assert_eq!(receipts.len(), n);
        let calls = kms.calls();
        let mut nonces = vec![];
        for (i, (r, msg)) in http.sent().iter().zip(&calls).enumerate() {
            assert_eq!(
                (r.method.as_str(), r.url.as_str()),
                ("POST", "https://deribit.test/api/v2/public/auth")
            );
            assert_eq!(
                r.headers,
                vec![("Content-Type".to_string(), "application/json".to_string())]
            );
            let text = std::str::from_utf8(&r.body).unwrap();
            assert!(
                !text.contains("secret") && !text.contains("client_credentials"),
                "{text}"
            );
            let b: Value = serde_json::from_str(text).unwrap();
            let p = b["params"].as_object().unwrap();
            let mut keys: Vec<&str> = p.keys().map(String::as_str).collect();
            keys.sort_unstable();
            assert_eq!(
                keys,
                [
                    "client_id",
                    "data",
                    "grant_type",
                    "nonce",
                    "signature",
                    "timestamp"
                ]
            );
            assert_eq!(
                (
                    b["jsonrpc"].as_str(),
                    b["id"].as_i64(),
                    b["method"].as_str(),
                    p["timestamp"].as_i64()
                ),
                (Some("2.0"), Some(NOW), Some("public/auth"), Some(NOW))
            );
            let nonce = p["nonce"].as_str().unwrap();
            assert!(is_hex32(nonce));
            assert_eq!(
                std::str::from_utf8(msg).unwrap(),
                format!("{NOW}\n{nonce}\n")
            );
            assert_eq!(p["signature"].as_str().unwrap(), hex::encode([i as u8]));
            nonces.push(nonce.to_string());
        }
        nonces.sort();
        nonces.dedup();
        assert_eq!(nonces.len(), n, "a fresh nonce per key check");
    }

    /// FORMATS §52.2: a pasted secret signs the key check, an order and a status query locally — no
    /// KMS call, no receipt — and each signature verifies with that secret.
    #[tokio::test]
    async fn pasted_secret_signs_without_kms() {
        const PASTED: &[u8] = b"pasted-test-secret-not-real";
        let acct = Account {
            api_key: "client-id".into(),
            key: SigningKey::Plaintext(PlainKey::Hmac(Zeroizing::new(PASTED.to_vec()))),
            passphrase: None,
        };
        let mac = |m: &str| {
            hex::encode(hmac::sign(
                &hmac::Key::new(hmac::HMAC_SHA256, PASTED),
                m.as_bytes(),
            ))
        };
        let plan = perp_buy().await;
        let kms = ScriptKms::new(vec![]);
        let http = Script::new(vec![
            result(r#"{"access_token":"t","scope":"trade:read_write wallet:none mainaccount"}"#),
            result(PERP),
            result(
                &json!([{"order_id": "BTC-9", "label": CID, "order_state": "filled"}]).to_string(),
            ),
        ]);
        let a = script_adapter(&kms, &http);
        let mut receipts = vec![];
        let v = a.check_key(&acct, 3, &mut receipts).await.unwrap();
        assert!(v.trade_only && v.withdrawals_disabled);
        let p = a.prepare(&acct, &plan, &mut receipts).await.unwrap();
        assert!(matches!(
            a.order_status(&acct, "future:BTC-PERPETUAL", CID, &mut receipts)
                .await,
            Ok(OrderStatus::Found {
                state: OrderState::Filled,
                ..
            })
        ));
        assert!(receipts.is_empty() && kms.calls().is_empty());
        let sent = http.sent();
        let b: Value = serde_json::from_slice(&sent[0].body).unwrap();
        let nonce = b["params"]["nonce"].as_str().unwrap();
        assert_eq!(
            b["params"]["signature"].as_str().unwrap(),
            mac(&format!("{NOW}\n{nonce}\n"))
        );
        for r in [&p.requests[0], &sent[2]] {
            let f = auth_fields(r);
            let uri = r.url.strip_prefix("https://deribit.test").unwrap();
            let body = std::str::from_utf8(&r.body).unwrap();
            assert_eq!(
                f[2].1,
                mac(&format!("{NOW}\n{}\n{}\n{uri}\n{body}\n", f[3].1, r.method))
            );
            assert!(!format!("{r:?} {:?}", acct.key).contains(&f[2].1));
        }
    }

    /// FORMATS §57.1, §61.1: a KMS failure stops prepare, the status query and the key check with
    /// nothing signed sent; a call that may have reached AWS keeps its receipt, one that never left
    /// records nothing.
    #[tokio::test]
    async fn kms_failures_stop_and_keep_every_receipt() {
        let plan = perp_buy().await;
        let lost = KmsReceipt {
            op: KmsOp::GenerateMac,
            aws_request_id: String::new(),
            client_nonce: "ab".repeat(16),
        };
        let denied = KmsReceipt {
            op: KmsOp::GenerateMac,
            aws_request_id: "rid-denied".into(),
            client_nonce: "cd".repeat(16),
        };
        for (e, want) in [
            (
                KmsError::MaybeReached {
                    receipt: lost.clone(),
                    reason: "timeout after write".into(),
                },
                vec![lost],
            ),
            (
                KmsError::Failed {
                    receipt: denied.clone(),
                    code: "AccessDeniedException".into(),
                },
                vec![denied],
            ),
            (KmsError::NotReached("connect".into()), vec![]),
        ] {
            for call in ["prepare", "order_status", "check_key"] {
                let (kms, http) = (
                    ScriptKms::new(vec![Err(e.clone())]),
                    Script::new(vec![result(PERP)]),
                );
                let a = script_adapter(&kms, &http);
                let mut receipts = vec![];
                let got = match call {
                    "prepare" => a.prepare(&acct(), &plan, &mut receipts).await.map(|_| ()),
                    "order_status" => a
                        .order_status(&acct(), "future:BTC-PERPETUAL", CID, &mut receipts)
                        .await
                        .map(|_| ()),
                    _ => a.check_key(&acct(), 1, &mut receipts).await.map(|_| ()),
                };
                assert_eq!(got, Err(AdapterError::Kms(e.clone())), "{call} {e:?}");
                assert_eq!(receipts, want, "{call} {e:?}");
                assert_eq!(kms.calls().len(), 1, "{call}");
                assert!(
                    http.sent().iter().all(|r| r.headers.is_empty()),
                    "{call}: only the public instrument read may leave"
                );
            }
        }
    }

    /// FORMATS §56.6: the mark of our instrument only; errors keep their code with the message capped
    /// at 200 characters and stripped of control characters. Unsigned GET.
    #[tokio::test]
    async fn reference_price_errors() {
        let msg = format!("bad\n\r\u{1b}[31m{}", "x".repeat(500));
        let (kms, http) = (
            FakeKms::default(),
            Script::new(vec![
                result(r#"{"instrument_name":"ETH-PERPETUAL","mark_price":3000}"#),
                result(r#"[{"instrument_name":"BTC-PERPETUAL","mark_price":64000}]"#),
                raw(
                    400,
                    &json!({"jsonrpc": "2.0", "error": {"code": 10028, "message": msg}})
                        .to_string(),
                ),
                raw(503, "{}"),
                Err(HttpError::MaybeSent("reset".into())),
                raw(200, "<html>"),
            ]),
        );
        let a = adapter(&kms, &http);
        for what in ["another instrument", "a list"] {
            assert!(
                matches!(
                    a.reference_price("future:BTC-PERPETUAL").await,
                    Err(AdapterError::Protocol(_))
                ),
                "{what}"
            );
        }
        match a.reference_price("future:BTC-PERPETUAL").await {
            Err(AdapterError::Exchange { code, message }) => {
                assert_eq!(code, "10028");
                assert!(
                    (1..=200).contains(&message.chars().count()),
                    "bounded: {message:?}"
                );
                assert!(!message.chars().any(char::is_control), "{message:?}");
            }
            other => panic!("{other:?}"),
        }
        for what in ["503", "MaybeSent"] {
            assert!(
                matches!(
                    a.reference_price("future:BTC-PERPETUAL").await,
                    Err(AdapterError::ExchangeUnavailable(_))
                ),
                "{what}"
            );
        }
        assert!(matches!(
            a.reference_price("future:BTC-PERPETUAL").await,
            Err(AdapterError::Protocol(_))
        ));
        let sent = http.sent();
        assert_eq!(sent.len(), 6);
        assert!(sent.iter().all(|r| r.url
            == "https://deribit.test/api/v2/public/ticker?instrument_name=BTC-PERPETUAL"
            && r.method == "GET"
            && r.headers.is_empty()));
    }
}

/// FORMATS §23.5: an expired (inactive) dated future takes no new order, but orders already sent on it
/// can still be resolved.
#[tokio::test]
async fn inactive_instruments_refuse_new_orders_but_resolve_old_ones() {
    let inactive = PERP.replace("\"is_active\":true", "\"is_active\":false");
    let o = json!([{"order_id": "BTC-9", "label": CID, "order_state": "filled"}]).to_string();
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![result(&inactive), result(&o)]),
    );
    let a = adapter(&kms, &http);
    let plan = a
        .plan(
            &order(
                "future:BTC-PERPETUAL",
                "buy",
                "market",
                "10",
                None,
                None,
                false,
            ),
            D::from(64000),
            Some(150),
        )
        .await;
    assert!(matches!(plan, Err(AdapterError::Malformed(_))), "{plan:?}");
    let st = a
        .order_status(
            &account(KeyKind::Hmac),
            "future:BTC-PERPETUAL",
            CID,
            &mut vec![],
        )
        .await;
    assert!(
        matches!(
            st,
            Ok(OrderStatus::Found {
                state: OrderState::Filled,
                ..
            })
        ),
        "{st:?}"
    );
    assert_eq!(
        http.sent().len(),
        2,
        "the instrument is read once and cached"
    );
}

/// A `result` only counts under HTTP 200.
#[tokio::test]
async fn results_only_count_under_200() {
    let (kms, http) = (
        FakeKms::default(),
        Script::new(vec![raw(
            404,
            &format!(r#"{{"jsonrpc":"2.0","result":{PERP}}}"#),
        )]),
    );
    let r = adapter(&kms, &http)
        .rules(&box_ex_core::Instrument::parse("future:BTC-PERPETUAL", &["future"]).unwrap())
        .await;
    assert!(matches!(r, Err(AdapterError::Protocol(_))), "{r:?}");
}
