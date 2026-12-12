//! LOCAL STAND-INS (feature `local-standin`, never in a release build: scripts/check-no-standin.sh).
//! - [`GateKms`]: KMS `GenerateMac` / `Sign` against the local stack's aws-gate (`http://aws:4566`),
//!   which takes the access key id from the credential scope and checks no signature.
//! - [`PlainHttp`]: plain-HTTP [`ExchangeHttp`] for the session's mock exchange.

use crate::ports::{
    new_client_nonce, ExchangeHttp, HttpError, HttpRequest, HttpResponse, KmsError, KmsReceipt,
    KmsSigner, MacAlg, SignAlg,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pb_formats::record::KmsOp;
use serde_json::{json, Value};
use std::time::Duration;

pub struct GateKms {
    endpoint: String,
    access_key_id: String,
    http: reqwest::Client,
}

impl GateKms {
    /// `endpoint` e.g. `http://aws:4566`; `access_key_id` = the session's 12-digit account (stack.sh env).
    pub fn new(endpoint: &str, access_key_id: &str) -> Self {
        GateKms {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            access_key_id: access_key_id.to_string(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("http client"),
        }
    }

    async fn call(
        &self,
        op: KmsOp,
        target: &str,
        body: Value,
    ) -> Result<(Value, KmsReceipt), KmsError> {
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/20261207/eu-central-1/kms/aws4_request, SignedHeaders=host, Signature=00",
            self.access_key_id
        );
        let client_nonce = new_client_nonce();
        let lost = |e: String| KmsError::MaybeReached {
            receipt: KmsReceipt {
                op,
                aws_request_id: String::new(),
                client_nonce: client_nonce.clone(),
            },
            reason: e,
        };
        let r = self
            .http
            .post(format!("{}/", self.endpoint))
            .header("user-agent", format!("box-ex-standin nonce/{client_nonce}"))
            .header("x-amz-target", format!("TrentService.{target}"))
            .header("content-type", "application/x-amz-json-1.1")
            .header("authorization", auth)
            .body(body.to_string())
            .send()
            .await
            .map_err(|e| {
                if e.is_connect() || e.is_builder() {
                    KmsError::NotReached(e.to_string())
                } else {
                    lost(e.to_string())
                }
            })?;
        let rid = r
            .headers()
            .get("x-amzn-requestid")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let status = r.status();
        let v: Value = r.json().await.unwrap_or(Value::Null);
        let Some(rid) = rid else {
            return Err(lost(format!("no request id in the answer (HTTP {status})")));
        };
        let receipt = KmsReceipt {
            op,
            aws_request_id: rid,
            client_nonce,
        };
        if !status.is_success() {
            let code = v["__type"].as_str().unwrap_or("UnknownError");
            let code = code.rsplit('#').next().unwrap_or(code).to_string();
            return Err(KmsError::Failed { receipt, code });
        }
        Ok((v, receipt))
    }
}

fn b64_field(v: &Value, name: &str, receipt: &KmsReceipt) -> Result<Vec<u8>, KmsError> {
    v[name]
        .as_str()
        .and_then(|s| STANDARD.decode(s).ok())
        .ok_or_else(|| KmsError::Failed {
            receipt: receipt.clone(),
            code: format!("answer without {name}"),
        })
}

impl KmsSigner for GateKms {
    async fn generate_mac(
        &self,
        key_arn: &str,
        alg: MacAlg,
        message: &[u8],
    ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        let (v, receipt) = self
            .call(
                KmsOp::GenerateMac,
                "GenerateMac",
                json!({"KeyId": key_arn, "Message": STANDARD.encode(message), "MacAlgorithm": alg.kms_name()}),
            )
            .await?;
        Ok((b64_field(&v, "Mac", &receipt)?, receipt))
    }

    async fn sign(
        &self,
        key_arn: &str,
        alg: SignAlg,
        message: &[u8],
    ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
        let (v, receipt) = self
            .call(
                KmsOp::Sign,
                "Sign",
                json!({"KeyId": key_arn, "Message": STANDARD.encode(message), "MessageType": "RAW",
                       "SigningAlgorithm": alg.kms_name()}),
            )
            .await?;
        Ok((b64_field(&v, "Signature", &receipt)?, receipt))
    }
}

/// Plain HTTP for the mock exchange. A connection that could not be made is `NotSent`; anything after
/// that (timeout, reset, unreadable answer) is `MaybeSent`.
pub struct PlainHttp {
    http: reqwest::Client,
}

impl PlainHttp {
    pub fn new(timeout: Duration) -> Self {
        PlainHttp {
            http: reqwest::Client::builder()
                .timeout(timeout)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("http client"),
        }
    }
}

impl ExchangeHttp for PlainHttp {
    async fn send(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
        let method = reqwest::Method::from_bytes(req.method.as_bytes())
            .map_err(|e| HttpError::NotSent(e.to_string()))?;
        let mut b = self.http.request(method, &req.url).body(req.body.clone());
        for (k, v) in &req.headers {
            b = b.header(k, v);
        }
        let r = b.send().await.map_err(|e| {
            if e.is_connect() || e.is_builder() {
                HttpError::NotSent(e.without_url().to_string())
            } else {
                HttpError::MaybeSent(e.without_url().to_string())
            }
        })?;
        let status = r.status().as_u16();
        let headers = r
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|v| (k.as_str().to_string(), v.to_string()))
            })
            .collect();
        let body = r
            .bytes()
            .await
            .map_err(|e| HttpError::MaybeSent(e.without_url().to_string()))?
            .to_vec();
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

/// The system clock as both trusted and local time. Local stand-in tests only: the box must never
/// trust the enclave clock (FORMATS §47); box-main backs `Clock` with its `TrustedClock`.
pub struct LocalClock;

impl crate::clock::Clock for LocalClock {
    fn trusted_now_ms(&self) -> Option<i64> {
        Some(self.local_now_ms())
    }
}
