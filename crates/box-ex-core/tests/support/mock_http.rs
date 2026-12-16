//! Test-only HTTP and clock for the box-ex-* mock-exchange tests. Not part of any library: each adapter's
//! `tests/mock.rs` includes this file with `#[path]` (FORMATS §71.192: no stand-in code in a component crate).
//! - [`PlainHttp`]: plain-HTTP [`ExchangeHttp`] for the test's mock exchange.
//! - [`LocalClock`]: the host clock as trusted time (never in the box, FORMATS §47).

#![allow(dead_code)]

use box_ex_core::{ExchangeHttp, HttpError, HttpRequest, HttpResponse};
use std::time::Duration;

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

/// The system clock as both trusted and local time. Tests only: the box never trusts the enclave clock
/// (FORMATS §47); box-main backs `Clock` with its `TrustedClock`.
pub struct LocalClock;

impl box_ex_core::Clock for LocalClock {
    fn trusted_now_ms(&self) -> Option<i64> {
        Some(self.local_now_ms())
    }
}
