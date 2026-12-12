//! level: stack
//! The mock exchange itself, driven by minimal native clients with no box-ex adapter: what the adapter
//! tests in exchanges.rs assume of it (F§23.4 order status, F§35.5 IOC limits, unknown send outcomes).
//! Passing here means a later adapter failure is the adapter's own. Needs local-stack mock slice 3.

use pb_formats::Exchange;
use pb_spec_tests::stack::mock_exchange::{needs_slice_3, MockExchange};
use pb_spec_tests::stack::native::{
    client_id, filled_word, ioc_unfilled_word, is_native_unavailable, last_order_note, lookup,
    Lookup, Native, DROP_RECORDED_NOTE,
};
use pb_spec_tests::sut::{pending, stack_enabled};
use serde_json::json;

const REFERENCE: &str = "64000";

fn mock() -> MockExchange {
    needs_slice_3();
    if !stack_enabled() {
        pending("local-stack", "mock checks run with spec-test.sh --stack");
    }
    MockExchange::from_env().unwrap_or_else(|| {
        pending(
            "local-stack",
            "PB_DNS_SUFFIX / MOCK_ADMIN_TOKEN not set (stack.sh mock-up + env caphub-spec-tests)",
        )
    })
}

#[track_caller]
fn accepted(e: Exchange, r: &pb_spec_tests::stack::native::Reply, what: &str) {
    let ok = match e {
        Exchange::Bybit => r.status == 200 && r.body["retCode"] == 0,
        Exchange::Okx => r.status == 200 && r.body["code"] == "0",
        Exchange::Binance => r.status == 200,
        Exchange::Deribit => r.status == 200 && r.body.get("error").is_none(),
        Exchange::Coinbase => r.status == 200 && r.body["success"] == true,
    };
    assert!(ok, "{e:?}: {what} not accepted by the mock: {r:?}");
}

fn status_lookup_answers_found_native_not_found_and_unavailable(e: Exchange) {
    let m = mock();
    let n = Native::register(&m, e, "success", REFERENCE, json!({}));
    let cid = client_id(e, "found");
    // A crossing IOC buy (64 960 ≥ 64 000) fills.
    accepted(
        e,
        &n.place_limit(true, "64960", &cid, true),
        "crossing IOC buy",
    );
    assert_eq!(
        lookup(e, &n.status_by_client_id(&cid)),
        Lookup::Found(filled_word(e).into()),
        "{e:?}: found by client order id, filled"
    );
    assert_eq!(
        lookup(e, &n.status_by_client_id(&client_id(e, "never sent"))),
        Lookup::NotFound,
        "{e:?}: an unknown client order id gets the exchange's own not-found"
    );
    let down = Native::register(&m, e, "unavailable", REFERENCE, json!({}));
    let r = down.status_by_client_id(&cid);
    assert!(
        is_native_unavailable(e, &r),
        "{e:?}: `unavailable` answers 503 with the exchange's own error, never not-found: {r:?}"
    );
}

fn a_non_crossing_ioc_ends_cancelled(e: Exchange) {
    let m = mock();
    let n = Native::register(&m, e, "success", REFERENCE, json!({}));
    let cid = client_id(e, "ioc no cross");
    // A buy limit below the reference cannot cross: an IOC ends with no fill instead of resting.
    let r = n.place_limit(true, "60000", &cid, true);
    accepted(e, &r, "non-crossing IOC (accepted, then ended unfilled)");
    assert_eq!(
        lookup(e, &n.status_by_client_id(&cid)),
        Lookup::Found(ioc_unfilled_word(e).into()),
        "{e:?}: a non-crossing IOC ends cancelled, in the exchange's own word"
    );
}

fn a_dropped_send_is_recorded_and_then_found_filled(e: Exchange) {
    let m = mock();
    let n = Native::register(
        &m,
        e,
        "drop_after_send",
        REFERENCE,
        json!({ "latency_ms": 200 }),
    );
    let cid = client_id(e, "dropped");
    let started = std::time::Instant::now();
    let r = n.place_limit(true, "64960", &cid, true);
    let took = started.elapsed();
    assert!(
        took < std::time::Duration::from_secs(10),
        "{e:?}: the mock closed the dropped order call itself (after {took:?}), not the client's 60 s timeout"
    );
    assert_eq!(
        r.status, 0,
        "{e:?}: drop_after_send closes the connection with no answer, got {r:?}"
    );
    assert_eq!(
        last_order_note(&m, e, n.api_key()).as_deref(),
        Some(DROP_RECORDED_NOTE),
        "{e:?}: the mock recorded the order (a business refusal is dropped too, but never recorded)"
    );
    assert_eq!(
        lookup(e, &n.status_by_client_id(&cid)),
        Lookup::Found(filled_word(e).into()),
        "{e:?}: the order behind the dropped send was recorded and filled"
    );
}

// ---- Bybit ----

// covers: SUITE
#[test]
#[ignore = "spec gate"]
fn mock_bybit_status_lookup_answers_found_native_not_found_and_unavailable() {
    status_lookup_answers_found_native_not_found_and_unavailable(Exchange::Bybit)
}

// covers: SUITE
#[test]
#[ignore = "spec gate"]
fn mock_bybit_a_non_crossing_ioc_ends_cancelled() {
    a_non_crossing_ioc_ends_cancelled(Exchange::Bybit)
}

// covers: SUITE
#[test]
#[ignore = "spec gate"]
fn mock_bybit_a_dropped_send_is_recorded_and_then_found_filled() {
    a_dropped_send_is_recorded_and_then_found_filled(Exchange::Bybit)
}

// ---- OKX ----

// covers: SUITE
#[test]
#[ignore = "spec gate"]
fn mock_okx_status_lookup_answers_found_native_not_found_and_unavailable() {
    status_lookup_answers_found_native_not_found_and_unavailable(Exchange::Okx)
}

// covers: SUITE
#[test]
#[ignore = "spec gate"]
fn mock_okx_a_non_crossing_ioc_ends_cancelled() {
    a_non_crossing_ioc_ends_cancelled(Exchange::Okx)
}

// covers: SUITE
#[test]
#[ignore = "spec gate"]
fn mock_okx_a_dropped_send_is_recorded_and_then_found_filled() {
    a_dropped_send_is_recorded_and_then_found_filled(Exchange::Okx)
}

// ---- Binance ----

// covers: SUITE
#[test]
#[ignore = "spec gate"]
fn mock_binance_status_lookup_answers_found_native_not_found_and_unavailable() {
    status_lookup_answers_found_native_not_found_and_unavailable(Exchange::Binance)
}

// covers: SUITE
#[test]
#[ignore = "spec gate"]
fn mock_binance_a_non_crossing_ioc_ends_cancelled() {
    a_non_crossing_ioc_ends_cancelled(Exchange::Binance)
}

// covers: SUITE
#[test]
#[ignore = "spec gate"]
fn mock_binance_a_dropped_send_is_recorded_and_then_found_filled() {
    a_dropped_send_is_recorded_and_then_found_filled(Exchange::Binance)
}

// ---- Deribit ----

// covers: SUITE
#[test]
#[ignore = "spec gate"]
fn mock_deribit_status_lookup_answers_found_native_not_found_and_unavailable() {
    status_lookup_answers_found_native_not_found_and_unavailable(Exchange::Deribit)
}

// covers: SUITE
#[test]
#[ignore = "spec gate"]
fn mock_deribit_a_non_crossing_ioc_ends_cancelled() {
    a_non_crossing_ioc_ends_cancelled(Exchange::Deribit)
}

// covers: SUITE
#[test]
#[ignore = "spec gate"]
fn mock_deribit_a_dropped_send_is_recorded_and_then_found_filled() {
    a_dropped_send_is_recorded_and_then_found_filled(Exchange::Deribit)
}

// ---- Coinbase ----

// covers: SUITE
#[test]
#[ignore = "spec gate"]
fn mock_coinbase_status_lookup_answers_found_native_not_found_and_unavailable() {
    status_lookup_answers_found_native_not_found_and_unavailable(Exchange::Coinbase)
}

// covers: SUITE
#[test]
#[ignore = "spec gate"]
fn mock_coinbase_a_non_crossing_ioc_ends_cancelled() {
    a_non_crossing_ioc_ends_cancelled(Exchange::Coinbase)
}

// covers: SUITE
#[test]
#[ignore = "spec gate"]
fn mock_coinbase_a_dropped_send_is_recorded_and_then_found_filled() {
    a_dropped_send_is_recorded_and_then_found_filled(Exchange::Coinbase)
}
