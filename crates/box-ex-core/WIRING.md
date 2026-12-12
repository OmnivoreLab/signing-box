# Wiring an exchange adapter (box-main, keys-intake, spec-tests)

The adapters (`box-ex-bybit`, `box-ex-binance`, …) implement `box_ex_core::ExchangeAdapter`. Each is built
from two ports and a base URL:

```rust
let bybit = box_ex_bybit::Bybit::new(kms, http, "https://api.bybit.com");
let binance = box_ex_binance::Binance::new(kms, http, "https://api.binance.com");
let okx = box_ex_okx::Okx::new(kms, http, "https://www.okx.com");
let deribit = box_ex_deribit::Deribit::new(kms, http, "https://www.deribit.com");
let coinbase = box_ex_coinbase::Coinbase::new(kms, http, "https://api.coinbase.com");
```

- `kms: impl KmsSigner`. Production: box-attest-seal's AWS client (FORMATS §57.2). Every KMS call carries a
  fresh `new_client_nonce()` in its User-Agent and yields a `KmsReceipt` (FORMATS §61.1).
- `http: impl ExchangeHttp`. Production: box-main over box-transport's public PQ streams (§57.3). Its error
  must say whether the request may have left (`MaybeSent`) or certainly did not (`NotSent`).
- **The clock (required):** `.with_trusted_clock(Arc<dyn Clock>)`, backed by box-main's `TrustedClock` (FORMATS
  §47). Every request time is `min(enclave clock, trusted now + 2 s)`, so a host that sets the enclave
  clock fast cannot stretch an exchange's acceptance window past the settle window. Without a clock
  (the default `NoClock`) every call fails with `AdapterError::NoTrustedTime`: refuse (fail closed).

Supported categories (§61.7): Bybit `spot:` `linear:` `inverse:`; Binance, OKX and Coinbase `spot:`;
Deribit `future:`. Anything else is `Malformed`.

Key kinds: Bybit HMAC or RSA; Binance HMAC, RSA or Ed25519; OKX HMAC (with the passphrase in
`Account.passphrase`); Deribit HMAC; Coinbase ECDSA P-256 or Ed25519. Settle windows: Bybit 15 s, Binance
22 s, OKX 40 s, Deribit 15 s, Coinbase 100 s (JWT leeway unknown; shortened once measured) (each documented with its source in its crate).

## Order path (box-main `OrderPorts`, FORMATS §23)

| Step | Call | Outcome → box-main |
|---|---|---|
| band reference | `reference_price(symbol)` | `Err(ExchangeUnavailable)` → 503 `ExchangeUnavailable` (§55.2) |
| plan | `plan(order, reference, band_bps)` → `OrderPlan` | `Err(Malformed(d))` → refused `Malformed`; `Err(ExchangeUnavailable)` / `Err(Protocol)` (instrument rules unreadable) → `ExchangeUnavailable`, nothing was sent; `Err(Exchange{code})` (the exchange refused the instrument read) → refused `ExchangeRejected{code}` |
| limits | `plan.notional_usd` is the counted notional (§61.5: qty × upper band edge on the tick; inverse: contract USD) | box-limits uses it; `counted_notional(rules, qty, upper_edge)` gives the same number from an upper edge box-limits computed itself |
| sign | `prepare(account, &plan, &mut receipts)` → `Prepared` (one or more requests: set-leverage first for derivatives, §61.2) | record every receipt as a `KmsCall` before sending (§23 step 2); `Err(Kms(_))` → `KmsUnavailable` |
| send | `send(&prepared)` → `Sent` | `Accepted{id}` → sent; `Rejected{code}` → refused `ExchangeRejected{code}` (definitely not placed); `NotSent{reason}` → `ExchangeUnavailable` (nothing left the box); `Unknown` → resolve through `order_status` within `settle_window()`, **never** refuse |
| resolve | `order_status(account, symbol, client_order_id, &mut receipts)` | `Found{state}` → sent; `NotFound` repeated for the whole `settle_window()` → refused; `Err` → keep asking (never NotFound) |

Rules the adapters guarantee:
- `prepare` builds the signed bytes from the plan alone; the limit price, IOC, leverage and reduce-only in
  the plan are exactly what goes out.
- `Rejected` only for an answer the adapter parsed and whose code is on its documented list of definite
  refusals (or a failed set-leverage, so the order itself never left). A duplicate client order id, rate
  limits, timeouts, 5xx, gateway pages and unparsable answers are `Unknown`.
- `NotFound` only for the exchange's own "no such order" answer (Bybit: empty realtime **and** history
  lists; Binance: `-2013`; OKX: `51603`; Deribit: neither the recent label lookup nor the history has the
  label; Coinbase: every List Orders page read without it).
- Callers must drive the futures to completion: a dropped future loses the receipts collected so far.

Rules the caller keeps:
- **The settle window starts when `send()` returns**, not when the request was signed, and is timed on
  the trusted now (FORMATS §47), never the enclave clock: each adapter's
  window covers how long the exchange may still accept a request that was in flight (recv window,
  `valid_until`, API timeout) plus its query delay.
- **Never resend a prepared order**, at any layer (box-main, box-transport, the door). Binance accepts a
  `newClientOrderId` again once the earlier order is closed, Deribit labels are not unique: a resend is
  a second live order. An `Unknown` send is resolved through `order_status` only.
- **The `ExchangeHttp` implementation follows no redirects** (a signed request must not reach another
  host) and its error reasons never contain the URL, query string or header values (Binance signs in
  the query string).

## Key checks (keys-intake, FORMATS §52)

`check_key(account, checked_at, &mut receipts)` → `KeyVerification` exactly as the exchange reports it.
For the pasted-secret check (§52.2) build the account with `SigningKey::Plaintext(PlainKey::Hmac(..))` or
`PlainKey::Private { kind, pkcs8 }`: no KMS call is made. Then apply
`pb_formats::keys::ip_lock_acceptable` (§55.3). `Err(ExchangeUnavailable)` → `ExchangeUnavailable`;
`Err(Exchange{..})` → the key is not usable.

## A synchronous harness (spec-tests)

`tests/spec` is synchronous and does not use the async test HTTP client of the adapters' mock tests
(`crates/box-ex-core/tests/support/mock_http.rs`, outside the library). It doesn't need it: with a blocking `ExchangeHttp` and a
`Plaintext` key, every adapter future completes on its first poll, so a no-waker `block_on` is enough.

```rust
use box_ex_core::{ExchangeHttp, HttpError, HttpRequest, HttpResponse};

/// Blocking HTTP over the harness's own client (plain HTTP to the session mock).
struct BlockingHttp;
impl ExchangeHttp for BlockingHttp {
    async fn send(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
        // connect fails → HttpError::NotSent(..); anything after the first byte was written → MaybeSent(..)
        my_blocking_http(&req.method, &req.url, &req.headers, &req.body)
    }
}

/// Polls once: the futures never wait on anything but the blocking ports above.
fn block_on<F: std::future::Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("adapter future waited on something other than the ports"),
    }
}
```

A KMS port that is never called (pasted-secret path) can return `KmsError::NotReached`. Map the results as
in the order-path table: `plan` `Malformed(d)` → `Rejected(Malformed{detail: d})`, `ExchangeUnavailable` /
`Protocol` → `NotSent`, `Exchange{code}` → `Rejected(ExchangeRejected{code})`; `send`'s
`Accepted` / `Rejected` / `NotSent` / `Unknown` one to one; `OrderState::Rejected` → the harness's `Closed`.
For `notional_usd(order, price)` use the adapter's public `rules(&instrument)` and
`box_ex_core::counted_notional(&rules, qty, price)`.
