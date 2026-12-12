//! FORMATS §47: request time = min(enclave clock, trusted now + 2 s); no
//! trusted clock → nothing is signed or sent.

use box_ex_core::ports::{
    Account, ExchangeHttp, HttpError, HttpRequest, HttpResponse, KeyKind, KmsError, KmsReceipt,
    KmsSigner, MacAlg, SignAlg, SigningKey,
};
use box_ex_core::{AdapterError, Clock, ExchangeAdapter};
use pb_formats::record::KmsOp;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const T: i64 = 1_765_000_000_000;

#[derive(Default)]
struct Script {
    replies: Mutex<VecDeque<Result<HttpResponse, HttpError>>>,
    sent: Mutex<Vec<HttpRequest>>,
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

fn reply(body: &str) -> Result<HttpResponse, HttpError> {
    Ok(HttpResponse {
        status: 200,
        headers: vec![],
        body: body.as_bytes().to_vec(),
    })
}

#[derive(Default)]
struct CountingKms(Mutex<usize>);
impl KmsSigner for &CountingKms {
    async fn generate_mac(
        &self,
        _: &str,
        _: MacAlg,
        _: &[u8],
    ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        *self.0.lock().unwrap() += 1;
        Ok((
            vec![1; 32],
            KmsReceipt {
                op: KmsOp::GenerateMac,
                aws_request_id: "r".into(),
                client_nonce: "0".repeat(32),
            },
        ))
    }
    async fn sign(&self, _: &str, _: SignAlg, _: &[u8]) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        *self.0.lock().unwrap() += 1;
        Ok((
            vec![1; 64],
            KmsReceipt {
                op: KmsOp::Sign,
                aws_request_id: "r".into(),
                client_nonce: "0".repeat(32),
            },
        ))
    }
}

/// Trusted now T, enclave clock an hour fast.
struct FastEnclave;
impl Clock for FastEnclave {
    fn trusted_now_ms(&self) -> Option<i64> {
        Some(T)
    }
    fn local_now_ms(&self) -> i64 {
        T + 3_600_000
    }
}

fn account() -> Account {
    Account {
        api_key: "test-api-key".into(),
        key: SigningKey::Kms {
            key_arn: "arn:aws:kms:eu-central-1:111122223333:key/k".into(),
            kind: KeyKind::Hmac,
        },
        passphrase: Some(Zeroizing::new("pp".into())),
    }
}

use box_ex_deribit::Deribit;
use rust_decimal::Decimal as D;

const PERP: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"instrument_name":"BTC-PERPETUAL","kind":"future","instrument_type":"reversed","is_active":true,
    "settlement_currency":"BTC","quote_currency":"USD","tick_size":0.5,"contract_size":10,"min_trade_amount":10}}"#;

#[tokio::test]
async fn no_trusted_clock_sends_nothing() {
    let (kms, http) = (CountingKms::default(), Script::default());
    let a = Deribit::new(&kms, &http, "https://deribit.test");
    assert_eq!(
        a.check_key(&account(), 1, &mut vec![]).await,
        Err(AdapterError::NoTrustedTime)
    );
    assert_eq!(*kms.0.lock().unwrap(), 0);
    assert!(http.sent.lock().unwrap().is_empty());
}

/// The header `ts`, the JSON-RPC body and `valid_until` all come from the capped request time.
#[tokio::test]
async fn a_fast_enclave_clock_is_capped_at_trusted_now() {
    let (kms, http) = (CountingKms::default(), Script::default());
    http.replies.lock().unwrap().push_back(reply(PERP));
    let a =
        Deribit::new(&kms, &http, "https://deribit.test").with_trusted_clock(Arc::new(FastEnclave));
    let order: pb_formats::order::OrderRequest = serde_json::from_value(serde_json::json!({
        "v": 1, "request_id": "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", "tenant": "a".repeat(64), "key_ref": "b".repeat(64),
        "rulebook_version_seen": 1, "exchange": "deribit", "symbol": "future:BTC-PERPETUAL", "side": "buy",
        "order_type": "market", "qty": "10", "price": null, "leverage": null, "reduce_only": false
    }))
    .unwrap();
    let plan = a.plan(&order, D::from(64000), Some(150)).await.unwrap();
    let p = a.prepare(&account(), &plan, &mut vec![]).await.unwrap();
    let body = String::from_utf8(p.requests[0].body.clone()).unwrap();
    assert!(body.contains(&format!("\"id\":{}", T + 2_000)), "{body}");
    assert!(
        body.contains(&format!("\"valid_until\":{}", T + 7_000)),
        "{body}"
    );
    let auth = p.requests[0]
        .headers
        .iter()
        .find(|(k, _)| k == "Authorization")
        .unwrap()
        .1
        .clone();
    assert!(auth.contains(&format!(",ts={},", T + 2_000)), "{auth}");
}
