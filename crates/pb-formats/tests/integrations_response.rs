//! The answer of GET /v1/integrations: one encoding, and what every reader refuses.

use pb_formats::api::{IntegrationNow, IntegrationsResponse};
use pb_formats::canonical::from_slice_checked;
use pb_formats::Exchange;

fn now(exchange: Exchange, hosts: &[&str]) -> IntegrationNow {
    IntegrationNow {
        exchange,
        hosts: hosts.iter().map(|h| h.to_string()).collect(),
    }
}

#[test]
fn integrations_are_sorted_by_name() {
    let r = IntegrationsResponse::new(vec![
        now(Exchange::Okx, &["www.okx.example"]),
        now(
            Exchange::Bybit,
            &["api.bybit.example", "api.eu.bybit.example"],
        ),
        now(Exchange::Binance, &["api.binance.example"]),
    ]);
    assert_eq!(r.check(), Ok(()));
    let body = r#"{"v":1,"integrations":[{"exchange":"binance","hosts":["api.binance.example"]},{"exchange":"bybit","hosts":["api.bybit.example","api.eu.bybit.example"]},{"exchange":"okx","hosts":["www.okx.example"]}]}"#;
    assert_eq!(serde_json::to_string(&r).unwrap(), body);
    assert_eq!(
        from_slice_checked::<IntegrationsResponse>(body.as_bytes()).unwrap(),
        r
    );
    assert_eq!(IntegrationsResponse::new(vec![]).check(), Ok(()));
}

#[test]
fn broken_rules_are_refused() {
    let bybit = || now(Exchange::Bybit, &["api.bybit.example"]);
    let of = |v, integrations| IntegrationsResponse { v, integrations };
    let order = "integrations repeated or out of order";
    for (r, want) in [
        (of(2, vec![]), "unsupported v"),
        (of(1, vec![bybit(), bybit()]), order),
        (
            of(1, vec![now(Exchange::Okx, &["www.okx.example"]), bybit()]),
            order,
        ),
        (
            of(1, vec![now(Exchange::Bybit, &[])]),
            "an integration has no hosts, or too many",
        ),
        (
            of(
                1,
                vec![now(Exchange::Bybit, &["https://api.bybit.example"])],
            ),
            "a host is not a bare host name",
        ),
        (
            of(1, vec![now(Exchange::Bybit, &["b.example", "a.example"])]),
            "hosts repeated or out of order",
        ),
        (
            of(1, vec![now(Exchange::Bybit, &["a.example", "a.example"])]),
            "hosts repeated or out of order",
        ),
    ] {
        assert_eq!(r.check(), Err(want));
    }
}

#[test]
fn unknown_and_missing_fields_are_refused() {
    for body in [
        r#"{"v":1,"integrations":[],"extra":1}"#,
        r#"{"v":1,"integrations":[{"exchange":"bybit","hosts":["a.example"],"extra":1}]}"#,
        r#"{"v":1,"integrations":[{"exchange":"bybit"}]}"#,
        r#"{"v":1,"integrations":[{"exchange":"nobody","hosts":["a.example"]}]}"#,
        r#"{"integrations":[]}"#,
        r#"{"v":1}"#,
    ] {
        assert!(
            from_slice_checked::<IntegrationsResponse>(body.as_bytes()).is_err(),
            "{body}"
        );
    }
}
