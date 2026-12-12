//! Admin client for this session's mock exchange (local-stack `stack.sh mock-up caphub-spec-tests`):
//! `http://mock.<session>.pb-local:8080/_mock/…` with `x-mock-admin-token`. Exchanges are served at
//! `http://<exchange>.mock.<session>.pb-local:8080`.

use crate::http::parse_http;
use pb_formats::Exchange;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub struct MockExchange {
    suffix: String,
    token: String,
}

impl std::fmt::Debug for MockExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MockExchange(mock.{}, <token redacted>)", self.suffix)
    }
}

pub fn exchange_name(e: Exchange) -> &'static str {
    match e {
        Exchange::Bybit => "bybit",
        Exchange::Okx => "okx",
        Exchange::Binance => "binance",
        Exchange::Deribit => "deribit",
        Exchange::Coinbase => "coinbase",
    }
}

impl MockExchange {
    /// From `PB_DNS_SUFFIX` and `MOCK_ADMIN_TOKEN` (`local/stack.sh env caphub-spec-tests`).
    pub fn from_env() -> Option<Self> {
        Some(MockExchange {
            suffix: std::env::var("PB_DNS_SUFFIX").ok()?,
            token: std::env::var("MOCK_ADMIN_TOKEN").ok()?,
        })
    }

    /// Base URL of one exchange's API on this mock.
    pub fn exchange_url(&self, e: Exchange) -> String {
        format!("http://{}.mock.{}:8080", exchange_name(e), self.suffix)
    }

    fn admin(&self, method: &str, path_and_query: &str, body: Option<&Value>) -> (u16, Value) {
        let host = format!("mock.{}", self.suffix);
        let body = body
            .map(|b| serde_json::to_vec(b).expect("json"))
            .unwrap_or_default();
        let req = format!(
            "{method} {path_and_query} HTTP/1.1\r\nhost: {host}:8080\r\nx-mock-admin-token: {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            self.token,
            body.len()
        );
        let mut s = TcpStream::connect((host.as_str(), 8080)).unwrap_or_else(|e| {
            panic!("connect {host}:8080: {e} (stack.sh mock-up caphub-spec-tests?)")
        });
        s.set_read_timeout(Some(Duration::from_secs(30))).ok();
        s.write_all(req.as_bytes()).expect("send");
        s.write_all(&body).expect("send body");
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).expect("read");
        let r = parse_http(&raw);
        (
            r.status,
            serde_json::from_slice(&r.body).unwrap_or(Value::Null),
        )
    }

    /// Registers an API key (`/_mock/keys`); see mock-exchange README for the fields.
    #[track_caller]
    pub fn register_key(&self, spec: Value) {
        let (status, body) = self.admin("POST", "/_mock/keys", Some(&spec));
        assert_eq!(status, 200, "mock key registration refused: {body}");
        // Read the key back (`GET /_mock/keys`) and check the mock holds the setup the test asked for.
        let setup = self.key_setup(
            spec["exchange"].as_str().unwrap_or_default(),
            spec["api_key"].as_str().unwrap_or_default(),
        );
        for field in [
            "scenario",
            "latency_ms",
            "status_delay_ms",
            "ip_whitelist",
            "enforce_ip",
        ] {
            if let Some(want) = spec.get(field) {
                assert_eq!(
                    &setup[field], want,
                    "mock key setup `{field}` differs from the registration"
                );
            }
        }
    }

    /// A key's current setup as the mock holds it (`GET /_mock/keys`; never secrets).
    #[track_caller]
    pub fn key_setup(&self, exchange: &str, api_key: &str) -> Value {
        let (status, body) = self.admin(
            "GET",
            &format!("/_mock/keys?exchange={exchange}&api_key={api_key}"),
            None,
        );
        assert_eq!(status, 200, "mock key setup unreadable: {body}");
        body
    }

    #[track_caller]
    pub fn set_price(&self, e: Exchange, symbol: &str, price: &str) {
        let (status, body) = self.admin(
            "POST",
            "/_mock/prices",
            Some(&json!({ "exchange": exchange_name(e), "prices": { symbol: price } })),
        );
        assert_eq!(status, 200, "mock price refused: {body}");
    }

    /// Sets `symbol`'s last trade price and, separately, its mark price (derivatives read the mark,
    /// spot the last trade; F§56.6).
    #[track_caller]
    pub fn set_price_and_mark(&self, e: Exchange, symbol: &str, last: &str, mark: &str) {
        let (status, body) = self.admin(
            "POST",
            "/_mock/prices",
            Some(&json!({
                "exchange": exchange_name(e),
                "prices": { symbol: last },
                "marks": { symbol: mark },
            })),
        );
        assert_eq!(status, 200, "mock price/mark refused: {body}");
    }

    /// Sets `symbol`'s instrument rules (`tick`, `lot_step`, `min_qty`, optional `contract_usd`), which
    /// the exchange's public instrument endpoint then reports and its order engine enforces.
    #[track_caller]
    pub fn set_instrument(&self, e: Exchange, symbol: &str, rules: Value) {
        let (status, body) = self.admin(
            "POST",
            "/_mock/instruments",
            Some(&json!({ "exchange": exchange_name(e), "instruments": { symbol: rules } })),
        );
        assert_eq!(status, 200, "mock instrument rules refused: {body}");
    }

    /// Requests the mock received for `api_key` on `e`, oldest first (method, path, body, …).
    pub fn requests(&self, e: Exchange, api_key: &str) -> Vec<Value> {
        let (_, body) = self.admin(
            "GET",
            &format!(
                "/_mock/requests?exchange={}&api_key={}",
                exchange_name(e),
                api_key
            ),
            None,
        );
        body["requests"].as_array().cloned().unwrap_or_default()
    }
}

/// local-stack's mock slices 3 + 3b (order status by client order id, IOC semantics, `drop_after_send`,
/// `GET /_mock/keys`) are on integration since signing-box master 977fc15. Tests that need them run.
pub const SLICE_3_ON_INTEGRATION: bool = true;

/// Holds a test that needs mock slice 3.
#[track_caller]
pub fn needs_slice_3() {
    if !SLICE_3_ON_INTEGRATION {
        crate::sut::pending(
            "mock",
            "local-stack mock slice 3 (order status, IOC, drop_after_send) not on integration yet",
        );
    }
}
