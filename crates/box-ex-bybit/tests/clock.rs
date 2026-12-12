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

use box_ex_bybit::Bybit;

#[tokio::test]
async fn no_trusted_clock_sends_nothing() {
    let (kms, http) = (CountingKms::default(), Script::default());
    let a = Bybit::new(&kms, &http, "https://bybit.test");
    assert_eq!(
        a.check_key(&account(), 1, &mut vec![]).await,
        Err(AdapterError::NoTrustedTime)
    );
    assert_eq!(*kms.0.lock().unwrap(), 0);
    assert!(http.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_fast_enclave_clock_is_capped_at_trusted_now() {
    let (kms, http) = (CountingKms::default(), Script::default());
    let a = Bybit::new(&kms, &http, "https://bybit.test").with_trusted_clock(Arc::new(FastEnclave));
    let _ = a.check_key(&account(), 1, &mut vec![]).await;
    let sent = http.sent.lock().unwrap();
    let ts = sent[0]
        .headers
        .iter()
        .find(|(k, _)| k == "X-BAPI-TIMESTAMP")
        .unwrap()
        .1
        .clone();
    assert_eq!(ts, (T + 2_000).to_string());
}
