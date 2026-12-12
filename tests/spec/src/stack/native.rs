//! Minimal native clients for the mock exchange's five APIs: just enough of each exchange's own
//! request format and signing to place a limit order and look it up by client order id. They let the
//! suite check the mock itself, with no box-ex adapter involved, so a later adapter failure can only be
//! the adapter's own. Test-only: not a reference for adapters (no retries, no error mapping).

use super::mock_exchange::{exchange_name, MockExchange};
use super::s3::{hmac, parse_http};
use crate::fixtures::{now_ms, seed32, unique};
use base64::Engine;
use pb_formats::{Exchange, Hash32};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// An HTTP answer; `status` 0 = the connection closed with no answer at all.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Value,
}

/// A registered test key on this session's mock, with the native client for its exchange.
pub struct Native {
    pub exchange: Exchange,
    host: String,
    api_key: String,
    /// HMAC secret (Bybit, OKX, Binance, Deribit) or hex Ed25519 seed (Coinbase). Test-only.
    secret: String,
    passphrase: Option<String>,
}

impl std::fmt::Debug for Native {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Native({:?}, {}, <secret redacted>)",
            self.exchange, self.api_key
        )
    }
}

/// The instrument each check trades.
pub fn symbol(e: Exchange) -> &'static str {
    match e {
        Exchange::Bybit | Exchange::Binance => "BTCUSDT",
        Exchange::Okx => "BTC-USDT",
        Exchange::Deribit => "BTC-PERPETUAL",
        Exchange::Coinbase => "BTC-USD",
    }
}

/// A quantity each exchange accepts for `symbol(e)`.
pub fn qty(e: Exchange) -> &'static str {
    if e == Exchange::Deribit {
        "10"
    } else {
        "0.001"
    }
}

/// A fresh client order id in the exchange's form (32 hex; Coinbase: canonical UUID).
pub fn client_id(e: Exchange, label: &str) -> String {
    let id = crate::fixtures::uuid_v7(now_ms(), &unique(label));
    if e == Exchange::Coinbase {
        id
    } else {
        id.replace('-', "")
    }
}

fn spki_ed25519_pem(seed: &[u8; 32]) -> String {
    let pk = ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes();
    let mut der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    der.extend(pk);
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(der)
    )
}

/// ISO 8601 UTC with milliseconds (OKX's `OK-ACCESS-TIMESTAMP`).
fn iso_ms(ms: i64) -> String {
    let (secs, milli) = (ms.div_euclid(1000), ms.rem_euclid(1000));
    let (days, sod) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{milli:03}Z",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    )
}

impl Native {
    /// Registers a funded, trade-only key (no IP lock) for `e` with `scenario`, and sets the reference
    /// price. `extra` is merged into the key spec (e.g. `latency_ms`).
    pub fn register(
        mock: &MockExchange,
        e: Exchange,
        scenario: &str,
        reference: &str,
        extra: Value,
    ) -> Native {
        let label = unique(&format!("native-{}", exchange_name(e)));
        let secret = hex::encode(seed32(&format!("{label} secret")));
        let api_key = format!("SPEC-N-{}", &Hash32::of(label.as_bytes()).0[..20]);
        let auth = if e == Exchange::Coinbase {
            let seed: [u8; 32] = hex::decode(&secret).unwrap().try_into().unwrap();
            json!({ "kind": "ed25519", "public_key_pem": spki_ed25519_pem(&seed) })
        } else {
            json!({ "kind": "hmac", "secret": secret })
        };
        let passphrase = (e == Exchange::Okx).then(|| "spec-passphrase".to_string());
        let mut spec = json!({
            "exchange": exchange_name(e), "api_key": api_key, "auth": auth, "passphrase": passphrase,
            "permissions": { "read": true, "trade": true, "withdraw": false },
            "ip_whitelist": [], "enforce_ip": false, "scenario": scenario,
            "balances": { "USDT": "1000000", "USD": "1000000", "BTC": "100" },
        });
        if let (Some(s), Some(x)) = (spec.as_object_mut(), extra.as_object()) {
            s.extend(x.clone());
        }
        mock.register_key(spec);
        mock.set_price(e, symbol(e), reference);
        let url = mock.exchange_url(e);
        let host = url
            .trim_start_matches("http://")
            .trim_end_matches(":8080")
            .to_string();
        Native {
            exchange: e,
            host,
            api_key,
            secret,
            passphrase,
        }
    }

    fn send(
        &self,
        method: &str,
        path_and_query: &str,
        headers: &[(String, String)],
        body: &str,
    ) -> Reply {
        let mut req = format!(
            "{method} {path_and_query} HTTP/1.1\r\nhost: {}:8080\r\ncontent-length: {}\r\nconnection: close\r\n",
            self.host,
            body.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        let mut s = TcpStream::connect((self.host.as_str(), 8080))
            .unwrap_or_else(|e| panic!("connect {}:8080: {e}", self.host));
        s.set_read_timeout(Some(Duration::from_secs(60))).ok();
        s.write_all(req.as_bytes()).expect("send");
        s.write_all(body.as_bytes()).expect("send body");
        let mut raw = Vec::new();
        // A connection reset after the request also means "no answer".
        let _ = s.read_to_end(&mut raw);
        if raw.is_empty() {
            return Reply {
                status: 0,
                body: Value::Null,
            };
        }
        let r = parse_http(&raw);
        Reply {
            status: r.status,
            body: serde_json::from_slice(&r.body).unwrap_or(Value::Null),
        }
    }

    /// Signs and sends one private call in the exchange's own scheme. `query` excludes the `?`.
    fn private(&self, method: &str, path: &str, query: &str, body: &str) -> Reply {
        let ts = now_ms();
        let pq = if query.is_empty() {
            path.to_string()
        } else {
            format!("{path}?{query}")
        };
        let json_ct = ("content-type".to_string(), "application/json".to_string());
        match self.exchange {
            Exchange::Bybit => {
                let payload = if method == "GET" { query } else { body };
                let sig = hmac(
                    self.secret.as_bytes(),
                    format!("{ts}{}5000{payload}", self.api_key).as_bytes(),
                );
                let h = vec![
                    ("X-BAPI-API-KEY".into(), self.api_key.clone()),
                    ("X-BAPI-TIMESTAMP".into(), ts.to_string()),
                    ("X-BAPI-RECV-WINDOW".into(), "5000".into()),
                    ("X-BAPI-SIGN".into(), hex::encode(sig)),
                    json_ct,
                ];
                self.send(method, &pq, &h, body)
            }
            Exchange::Okx => {
                let iso = iso_ms(ts);
                let sig = hmac(
                    self.secret.as_bytes(),
                    format!("{iso}{method}{pq}{body}").as_bytes(),
                );
                let h = vec![
                    ("OK-ACCESS-KEY".into(), self.api_key.clone()),
                    (
                        "OK-ACCESS-SIGN".into(),
                        base64::engine::general_purpose::STANDARD.encode(sig),
                    ),
                    ("OK-ACCESS-TIMESTAMP".into(), iso),
                    (
                        "OK-ACCESS-PASSPHRASE".into(),
                        self.passphrase.clone().unwrap_or_default(),
                    ),
                    json_ct,
                ];
                self.send(method, &pq, &h, body)
            }
            Exchange::Binance => {
                let q = format!("{query}&timestamp={ts}&recvWindow=5000");
                let sig = hmac(self.secret.as_bytes(), format!("{q}{body}").as_bytes());
                let h = vec![("X-MBX-APIKEY".into(), self.api_key.clone())];
                self.send(
                    method,
                    &format!("{path}?{q}&signature={}", hex::encode(sig)),
                    &h,
                    body,
                )
            }
            Exchange::Deribit => {
                // Basic auth is accepted for HMAC keys.
                let basic = base64::engine::general_purpose::STANDARD
                    .encode(format!("{}:{}", self.api_key, self.secret));
                let h = vec![("Authorization".into(), format!("Basic {basic}"))];
                self.send(method, &pq, &h, body)
            }
            Exchange::Coinbase => {
                let seed: [u8; 32] = hex::decode(&self.secret).unwrap().try_into().unwrap();
                let b64 = |v: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
                let now = ts / 1000;
                let header = json!({ "alg": "EdDSA", "kid": self.api_key, "nonce": hex::encode(seed32(&unique("jwt nonce"))), "typ": "JWT" });
                let claims = json!({ "sub": self.api_key, "iss": "cdp", "nbf": now, "exp": now + 60, "uri": format!("{method} {}{path}", self.host) });
                let input = format!(
                    "{}.{}",
                    b64(header.to_string().as_bytes()),
                    b64(claims.to_string().as_bytes())
                );
                use ed25519_dalek::Signer;
                let sig = ed25519_dalek::SigningKey::from_bytes(&seed).sign(input.as_bytes());
                let h = vec![
                    (
                        "Authorization".into(),
                        format!("Bearer {input}.{}", b64(&sig.to_bytes())),
                    ),
                    json_ct,
                ];
                self.send(method, &pq, &h, body)
            }
        }
    }

    /// Places a limit order (IOC or GTC) for `qty(e)` of `symbol(e)` at `price`.
    pub fn place_limit(&self, buy: bool, price: &str, client_id: &str, ioc: bool) -> Reply {
        let (e, sym, q) = (self.exchange, symbol(self.exchange), qty(self.exchange));
        match e {
            Exchange::Bybit => {
                let body = json!({ "category": "spot", "symbol": sym, "side": if buy { "Buy" } else { "Sell" }, "orderType": "Limit", "qty": q, "price": price, "timeInForce": if ioc { "IOC" } else { "GTC" }, "orderLinkId": client_id });
                self.private("POST", "/v5/order/create", "", &body.to_string())
            }
            Exchange::Okx => {
                let body = json!({ "instId": sym, "tdMode": "cash", "side": if buy { "buy" } else { "sell" }, "ordType": if ioc { "ioc" } else { "limit" }, "sz": q, "px": price, "clOrdId": client_id });
                self.private("POST", "/api/v5/trade/order", "", &body.to_string())
            }
            Exchange::Binance => {
                let query = format!(
                    "symbol={sym}&side={}&type=LIMIT&timeInForce={}&quantity={q}&price={price}&newClientOrderId={client_id}",
                    if buy { "BUY" } else { "SELL" },
                    if ioc { "IOC" } else { "GTC" }
                );
                self.private("POST", "/api/v3/order", &query, "")
            }
            Exchange::Deribit => {
                let query = format!(
                    "instrument_name={sym}&amount={q}&type=limit&price={price}&time_in_force={}&label={client_id}",
                    if ioc { "immediate_or_cancel" } else { "good_til_cancelled" }
                );
                let path = if buy {
                    "/api/v2/private/buy"
                } else {
                    "/api/v2/private/sell"
                };
                self.private("GET", path, &query, "")
            }
            Exchange::Coinbase => {
                let kind = if ioc {
                    "sor_limit_ioc"
                } else {
                    "limit_limit_gtc"
                };
                let body = json!({ "client_order_id": client_id, "product_id": sym, "side": if buy { "BUY" } else { "SELL" }, "order_configuration": { kind: { "base_size": q, "limit_price": price } } });
                self.private("POST", "/api/v3/brokerage/orders", "", &body.to_string())
            }
        }
    }

    /// Looks an order up by client order id on the exchange's own status endpoint (F§23.4).
    pub fn status_by_client_id(&self, client_id: &str) -> Reply {
        let sym = symbol(self.exchange);
        match self.exchange {
            Exchange::Bybit => self.private(
                "GET",
                "/v5/order/realtime",
                &format!("category=spot&symbol={sym}&orderLinkId={client_id}"),
                "",
            ),
            Exchange::Okx => self.private(
                "GET",
                "/api/v5/trade/order",
                &format!("instId={sym}&clOrdId={client_id}"),
                "",
            ),
            Exchange::Binance => self.private(
                "GET",
                "/api/v3/order",
                &format!("symbol={sym}&origClientOrderId={client_id}"),
                "",
            ),
            Exchange::Deribit => self.private(
                "GET",
                "/api/v2/private/get_order_state_by_label",
                &format!("currency=BTC&label={client_id}"),
                "",
            ),
            Exchange::Coinbase => {
                // List Orders has no client_order_id filter: list the product's orders and match the
                // id here (the reply keeps only matches, so `lookup` reads it like the others).
                let mut r = self.private(
                    "GET",
                    "/api/v3/brokerage/orders/historical/batch",
                    &format!("product_ids={sym}&limit=1000"),
                    "",
                );
                if let Some(orders) = r.body.get_mut("orders").and_then(Value::as_array_mut) {
                    orders.retain(|o| o["client_order_id"] == client_id);
                }
                r
            }
        }
    }

    pub fn api_key(&self) -> &str {
        &self.api_key
    }
}

/// The mock's request-log note on the last order call this key made (`drop_after_send` writes
/// "scenario drop_after_send: order recorded, no answer" for an accepted, unanswered order).
pub fn last_order_note(mock: &MockExchange, e: Exchange, api_key: &str) -> Option<String> {
    mock.requests(e, api_key)
        .iter()
        .rev()
        .find(|r| {
            is_order_call(
                e,
                r["method"].as_str().unwrap_or(""),
                r["path"].as_str().unwrap_or(""),
            )
        })
        .and_then(|r| r["note"].as_str().map(String::from))
}

/// The exchange's order-placing endpoint (mock README), so a status or other POST never counts.
fn is_order_call(e: Exchange, method: &str, path: &str) -> bool {
    let route = path.split('?').next().unwrap_or("");
    match e {
        Exchange::Bybit => method == "POST" && route == "/v5/order/create",
        Exchange::Okx => method == "POST" && route == "/api/v5/trade/order",
        Exchange::Binance => method == "POST" && route == "/api/v3/order",
        // GET with params, or POST with a JSON-RPC body naming the method in the path.
        Exchange::Deribit => route == "/api/v2/private/buy" || route == "/api/v2/private/sell",
        Exchange::Coinbase => method == "POST" && route == "/api/v3/brokerage/orders",
    }
}

/// The exchange's own answer under the mock's `unavailable` scenario: HTTP 503 with its native error
/// (Bybit retCode 10016, OKX 50001, Binance -1001, Deribit 11051, Coinbase UNAVAILABLE).
pub fn is_native_unavailable(e: Exchange, r: &Reply) -> bool {
    r.status == 503
        && match e {
            Exchange::Bybit => r.body["retCode"] == 10016,
            Exchange::Okx => r.body["code"] == "50001",
            Exchange::Binance => r.body["code"] == -1001,
            Exchange::Deribit => r.body["error"]["code"] == 11051,
            Exchange::Coinbase => r.body["error"] == "UNAVAILABLE",
        }
}

/// The note `drop_after_send` leaves for an order it recorded and never answered.
pub const DROP_RECORDED_NOTE: &str = "scenario drop_after_send: order recorded, no answer";

/// What a status reply says, in the exchange's own words.
#[derive(Debug, PartialEq, Eq)]
pub enum Lookup {
    /// The order's native status word.
    Found(String),
    /// The exchange's own not-found answer.
    NotFound,
    /// Anything else (including 5xx), with the HTTP status.
    Other(u16),
}

pub fn lookup(e: Exchange, r: &Reply) -> Lookup {
    let word = |v: &Value| v.as_str().map(|s| Lookup::Found(s.to_string()));
    let found = match e {
        Exchange::Bybit if r.status == 200 && r.body["retCode"] == 0 => {
            match r.body["result"]["list"].as_array() {
                Some(l) if l.is_empty() => Some(Lookup::NotFound),
                Some(l) => word(&l[0]["orderStatus"]),
                None => None,
            }
        }
        Exchange::Okx if r.status == 200 && r.body["code"] == "51603" => Some(Lookup::NotFound),
        Exchange::Okx if r.status == 200 && r.body["code"] == "0" => {
            word(&r.body["data"][0]["state"])
        }
        Exchange::Binance if r.status == 400 && r.body["code"] == -2013 => Some(Lookup::NotFound),
        Exchange::Binance if r.status == 200 => word(&r.body["status"]),
        Exchange::Deribit if r.status == 200 => match r.body["result"].as_array() {
            Some(l) if l.is_empty() => Some(Lookup::NotFound),
            Some(l) => word(&l[0]["order_state"]),
            None => None,
        },
        Exchange::Coinbase if r.status == 200 => match r.body["orders"].as_array() {
            Some(l) if l.is_empty() => Some(Lookup::NotFound),
            Some(l) => word(&l[0]["status"]),
            None => None,
        },
        _ => None,
    };
    found.unwrap_or(Lookup::Other(r.status))
}

/// The status words for a filled order (each exchange's documented value) and for an IOC that ended
/// with no fill. Of the latter only Binance's `EXPIRED` is documented upstream; the others are the
/// mock's choices (its README, "Order status" deviations), so real adapters should accept alternatives.
pub fn filled_word(e: Exchange) -> &'static str {
    match e {
        Exchange::Bybit => "Filled",
        Exchange::Okx | Exchange::Deribit => "filled",
        Exchange::Binance | Exchange::Coinbase => "FILLED",
    }
}

pub fn ioc_unfilled_word(e: Exchange) -> &'static str {
    match e {
        Exchange::Bybit => "Cancelled",
        Exchange::Okx => "canceled",
        Exchange::Binance => "EXPIRED",
        Exchange::Deribit => "cancelled",
        Exchange::Coinbase => "CANCELLED",
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn iso_timestamps() {
        assert_eq!(super::iso_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(super::iso_ms(1_796_601_600_000), "2026-12-07T00:00:00.000Z");
        assert_eq!(super::iso_ms(951_825_600_123), "2000-02-29T12:00:00.123Z");
    }
}
