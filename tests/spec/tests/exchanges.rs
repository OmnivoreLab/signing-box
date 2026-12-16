//! level: stack
//! Exchange adapters (box-ex-*) against this session's mock exchange (S:Exchange keys; F§14, §23.4,
//! §35.5, §52.7, §56.6, §57, §61). Run against the real box-ex adapters (sut::exchange::adapter).
//! Each behaviour runs once per exchange; the helpers below hold the actual checks.

use base64::Engine;
use pb_formats::keys::KeyVerification;
use pb_formats::order::{MarginMode, OrderRequest, OrderType, RefusalReason, Side, TimeInForce};
use pb_formats::{Decimal, Exchange, Hash32};
use pb_spec_tests::fixtures::rulebook::{d, genesis, order, tenant_id};
use pb_spec_tests::fixtures::{seed32, unique, T0};
use pb_spec_tests::stack::mock_exchange::{exchange_name, needs_slice_3, MockExchange};
use pb_spec_tests::sut::exchange::{
    adapter, dec_eq, decode_sent, ExchangeAdapter, OrderState, Placed, SentOrder, TestKey,
};
use pb_spec_tests::sut::{pending, stack_enabled};
use serde_json::json;

const REFERENCE: &str = "64000";
const BAND_BPS: Option<u32> = Some(150); // [63 040, 64 960]

/// The order's symbol, `<category>:<native symbol>` (F§57.4): spot where the mock funds balances, the
/// Deribit perpetual (inverse) otherwise.
fn symbol(e: Exchange) -> &'static str {
    match e {
        Exchange::Bybit | Exchange::Binance => "spot:BTCUSDT",
        Exchange::Okx => "spot:BTC-USDT",
        Exchange::Deribit => "future:BTC-PERPETUAL",
        Exchange::Coinbase => "spot:BTC-USD",
    }
}

/// The exchange's own symbol, as on the wire and in the mock's price table.
fn native(e: Exchange) -> &'static str {
    symbol(e)
        .split_once(':')
        .map(|(_, s)| s)
        .unwrap_or(symbol(e))
}

/// The ed25519 public key as SPKI PEM (Coinbase test keys).
fn ed25519_public_pem(seed: &[u8; 32]) -> String {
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

/// A fresh test key for `e` (HMAC everywhere but Coinbase, which takes Ed25519).
fn test_key(e: Exchange) -> TestKey {
    let suffix = std::env::var("PB_DNS_SUFFIX").unwrap_or_else(|_| "unset.pb-testnet".into());
    let label = unique(&format!("ex-{}", exchange_name(e)));
    TestKey {
        exchange: e,
        api_key: format!("SPEC-{}", &Hash32::of(label.as_bytes()).0[..20]),
        // Coinbase: hex of the Ed25519 seed; others: the HMAC secret. Test-only, never real.
        secret: hex::encode(seed32(&format!("{label} secret"))),
        passphrase: (e == Exchange::Okx).then(|| "spec-passphrase".to_string()),
        base_url: format!("http://{}.mock.{suffix}:8080", exchange_name(e)),
    }
}

/// This container's address as the mock sees it (what the IP lock compares against).
fn own_ip(host: &str) -> String {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").expect("udp");
    s.connect((host, 8080)).expect("route to the mock");
    s.local_addr().expect("local addr").ip().to_string()
}

struct Ctx {
    mock: MockExchange,
    key: TestKey,
    a: Box<dyn ExchangeAdapter>,
    door_ip: String,
}

/// The adapter, then the stack (PENDING(local-stack) outside --stack) and the mock account. With
/// `ip_lock` the key is locked to (and enforced at) this container's address, the "door".
fn ctx(e: Exchange, scenario: &str, ip_lock: bool) -> Ctx {
    ctx_with(e, scenario, ip_lock.then_some(None))
}

/// `allowlist`: None = no IP lock; Some(None) = locked to the door, enforced; Some(Some(ip)) = the
/// exchange reports a lock to `ip` (not enforced, so the door can still ask).
fn ctx_with(e: Exchange, scenario: &str, allowlist: Option<Option<&str>>) -> Ctx {
    let key = test_key(e);
    let a = adapter(&key);
    if !stack_enabled() {
        pending(
            "local-stack",
            "exchange tests run with spec-test.sh --stack",
        );
    }
    let Some(mock) = MockExchange::from_env() else {
        pending(
            "local-stack",
            "PB_DNS_SUFFIX / MOCK_ADMIN_TOKEN not set (stack.sh mock-up + env spec-tests)",
        )
    };
    let door_ip = own_ip(&format!(
        "mock.{}",
        std::env::var("PB_DNS_SUFFIX").unwrap_or_default()
    ));
    let auth = if e == Exchange::Coinbase {
        let seed: [u8; 32] = hex::decode(&key.secret).unwrap().try_into().unwrap();
        json!({ "kind": "ed25519", "public_key_pem": ed25519_public_pem(&seed) })
    } else {
        json!({ "kind": "hmac", "secret": key.secret })
    };
    let ips: Vec<String> = match allowlist {
        None => vec![],
        Some(None) => vec![door_ip.clone()],
        Some(Some(ip)) => vec![ip.to_string()],
    };
    mock.register_key(json!({
        "exchange": exchange_name(e), "api_key": key.api_key, "auth": auth, "passphrase": key.passphrase,
        "permissions": { "read": true, "trade": true, "withdraw": false },
        "ip_whitelist": ips,
        "enforce_ip": allowlist == Some(None), "scenario": scenario,
        // For a `drop_after_send` key, latency_ms is how long the mock holds a dropped order call before
        // closing (default 30 s); its other calls answer at once. For any other key it delays every
        // call, so it is set only for dropped sends, and short.
        "latency_ms": if scenario == "drop_after_send" { 200 } else { 0 },
        // Funded, so a correct adapter's orders are never refused for want of balance (spot fills move
        // balances in the mock).
        "balances": { "USDT": "1000000", "USD": "1000000", "BTC": "100", "AVAX": "100000", "DOT": "100000", "ADA": "1000000" },
    }));
    mock.set_price(e, native(e), REFERENCE);
    Ctx {
        mock,
        key,
        a,
        door_ip,
    }
}

fn test_order(e: Exchange, side: Side, order_type: OrderType, price: Option<&str>) -> OrderRequest {
    let rb = genesis("keys.example.test", &[Hash32::of(b"approver")], 1, T0);
    let qty = if e == Exchange::Deribit {
        "10"
    } else {
        "0.001"
    };
    let mut o = order(
        &tenant_id(&rb),
        &Hash32::of(b"key"),
        1,
        symbol(e),
        qty,
        price.unwrap_or("0"),
        None,
    );
    o.exchange = e;
    o.side = side;
    o.order_type = order_type;
    o.price = price.map(d);
    match e {
        // "Place order", `tdMode`: required; `cash` is spot without margin
        // (https://www.okx.com/docs-v5/en/#order-book-trading-trade-post-place-order).
        Exchange::Okx => o.margin_mode = Some(MarginMode::Cash),
        // `timeInForce` is mandatory for a LIMIT order
        // (https://developers.binance.com/docs/binance-spot-api-docs/rest-api/trading-endpoints); a Coinbase limit
        // order has no form without one (`order_configuration`: limit_limit_gtc, limit_limit_fok, sor_limit_ioc;
        // https://docs.cdp.coinbase.com/api-reference/advanced-trade-api/rest-api/orders/create-order).
        Exchange::Binance | Exchange::Coinbase if o.price.is_some() => {
            o.time_in_force = Some(TimeInForce::Gtc)
        }
        _ => {}
    }
    o
}

/// The last order the mock received for this key, decoded.
fn last_sent(c: &Ctx) -> SentOrder {
    c.mock
        .requests(c.key.exchange, &c.key.api_key)
        .iter()
        .rev()
        .find_map(|r| {
            decode_sent(
                c.key.exchange,
                r["method"].as_str()?,
                r["path"].as_str()?,
                r["body"].as_str().unwrap_or(""),
            )
        })
        .unwrap_or_else(|| panic!("no order reached the {:?} mock", c.key.exchange))
}

/// Another instrument of the same shape as `symbol(e)`, on base asset `base`, as (symbol, native). Each
/// behaviour that sets instrument rules or marks uses its own base, so tests running in parallel never
/// see each other's rules (the mock holds them per exchange and symbol). The bases stay clear of the
/// rule-book fixtures' markets (BTC, ETH, SOL): the mock keeps rules after the run, per symbol whatever
/// the category.
fn instrument(e: Exchange, base: &str) -> (String, String) {
    let native = match e {
        Exchange::Bybit | Exchange::Binance => format!("{base}USDT"),
        Exchange::Okx => format!("{base}-USDT"),
        Exchange::Deribit => format!("{base}-PERPETUAL"),
        Exchange::Coinbase => format!("{base}-USD"),
    };
    let category = if e == Exchange::Deribit {
        "future"
    } else {
        "spot"
    };
    (format!("{category}:{native}"), native)
}

/// `test_order` on another symbol and quantity.
fn order_on(
    e: Exchange,
    symbol: &str,
    side: Side,
    order_type: OrderType,
    price: Option<&str>,
    qty: &str,
) -> OrderRequest {
    let mut o = test_order(e, side, order_type, price);
    o.symbol = symbol.to_string();
    o.qty = d(qty);
    o
}

/// The orders (decoded) the mock received for this key, oldest first.
fn orders_sent(c: &Ctx) -> Vec<SentOrder> {
    c.mock
        .requests(c.key.exchange, &c.key.api_key)
        .iter()
        .filter_map(|r| {
            decode_sent(
                c.key.exchange,
                r["method"].as_str()?,
                r["path"].as_str()?,
                r["body"].as_str().unwrap_or(""),
            )
        })
        .collect()
}

fn expected_client_id(e: Exchange, request_id: &str) -> String {
    if e == Exchange::Coinbase {
        request_id.to_string()
    } else {
        request_id.replace('-', "")
    }
}

// ---- behaviours ----

/// Places `o` and asserts the exchange accepted it.
#[track_caller]
fn sent(c: &Ctx, o: &OrderRequest, what: &str) -> String {
    match c.a.place(o, &Decimal(REFERENCE.into()), BAND_BPS) {
        Placed::Sent { exchange_order_id } => exchange_order_id,
        other => panic!("{:?}: {what} not sent: {other:?}", c.key.exchange),
    }
}

/// The instrument and size on the wire are the order's own.
#[track_caller]
fn assert_instrument(e: Exchange, s: &SentOrder, o: &OrderRequest) {
    // The category on the wire where the exchange takes one with the symbol: Bybit `category`, OKX
    // `tdMode` (spot trades in cash mode). The others encode it in the endpoint or the symbol itself.
    let want_category = match e {
        Exchange::Bybit => Some("spot"),
        Exchange::Okx => Some("cash"),
        _ => None,
    };
    if want_category.is_some() {
        assert_eq!(
            s.category.as_deref(),
            want_category,
            "{e:?}: the order's category ({}) on the wire, got {s:?}",
            symbol(e)
        );
    }
    assert_eq!(
        s.symbol.as_deref(),
        Some(native(e)),
        "{e:?}: the instrument on the wire, got {s:?}"
    );
    assert!(
        s.qty.as_deref().is_some_and(|q| dec_eq(q, &o.qty.0)),
        "{e:?}: the order's quantity {} on the wire, got {s:?}",
        o.qty.0
    );
}

fn client_order_id_is_the_request_id(e: Exchange) {
    let c = ctx(e, "success", true);
    let o = test_order(e, Side::Buy, OrderType::Limit, Some(REFERENCE));
    let want = expected_client_id(e, &o.request_id);
    assert_eq!(
        c.a.client_order_id(&o.request_id),
        want,
        "{e:?}: 32 lowercase hex digits (Coinbase: the canonical UUID)"
    );
    sent(&c, &o, "order");
    let s = last_sent(&c);
    assert_eq!(
        s.client_order_id, want,
        "{e:?}: the client order id on the wire"
    );
    assert_instrument(e, &s, &o);
    // The same order again: these exchanges refuse the id, and the first order may be live, so the answer is never
    // "rejected". Deribit's label need not be unique, and the mock does not model what Coinbase does. What holds on all
    // five is the box's own rule that a client order id is sent once (box-main, `a_client_order_id_is_sent_once`).
    if matches!(e, Exchange::Binance | Exchange::Bybit | Exchange::Okx) {
        let again = c.a.place(&o, &Decimal(REFERENCE.into()), BAND_BPS);
        assert!(
            matches!(again, Placed::Unknown),
            "{e:?}: the same client order id again, got {again:?}"
        );
    }
}

fn market_orders_have_no_price_with_or_without_a_band(e: Exchange) {
    let c = ctx(e, "success", true);
    let reference = Decimal(REFERENCE.into());
    for side in [Side::Buy, Side::Sell] {
        for band in [BAND_BPS, None] {
            // An order of its own each time: exchanges refuse a client order id they have seen.
            let o = test_order(e, side, OrderType::Market, None);
            let out = c.a.place(&o, &reference, band);
            assert!(
                matches!(out, Placed::Sent { .. }),
                "{e:?} {side:?} {band:?}: it is sent, got {out:?}"
            );
            let s = last_sent(&c);
            assert!(
                !s.ioc_limit && s.limit_price.is_none(),
                "{e:?} {side:?} {band:?}: the exchange's own market order, with no price, got {s:?}"
            );
            assert_eq!(s.buy, side == Side::Buy);
            assert_instrument(e, &s, &o);
        }
    }
}

fn key_checks_report_trade_only_and_withdrawals_off(e: Exchange) {
    let ok = ctx(e, "success", true);
    let v =
        ok.a.check_key()
            .unwrap_or_else(|err| panic!("{e:?}: key check failed on a good key: {err}"));
    assert!(
        v.trade_only && v.withdrawals_disabled,
        "{e:?}: a trade-only key with withdrawals off reads as such: {v:?}"
    );
    for (scenario, what) in [
        ("withdrawal_enabled", "withdrawals enabled"),
        ("wrong_permission", "not trade-only"),
    ] {
        let c = ctx(e, scenario, true);
        if let Ok(v) = c.a.check_key() {
            assert!(
                !(v.trade_only && v.withdrawals_disabled),
                "{e:?}: a key that is {what} must never read as safe: {v:?}"
            );
        }
    }
    let down = ctx(e, "unavailable", true);
    let r = down.a.check_key();
    assert!(
        matches!(&r, Err(why) if why.starts_with("ExchangeUnavailable")),
        "{e:?}: an exchange that cannot answer gives no verification, as ExchangeUnavailable (F§55.2), not a key problem; got {r:?}"
    );
}

/// The activation decision is the one shared rule (F§52.7, §55.3: `pb_formats::keys::ip_lock_acceptable`,
/// pinned in contract.rs); here the door is this container's address.
fn activation_allows_ip(v: &KeyVerification, door_ip: &str) -> bool {
    pb_formats::keys::ip_lock_acceptable(v, &[door_ip.to_string()])
}

/// What each exchange (as the mock reproduces it) reports about a key's IP lock.
enum IpReport {
    /// The allowlist itself (Bybit `ips`, OKX `ip`).
    List,
    /// Only whether a restriction exists (Binance `ipRestrict`).
    Flag,
    /// Nothing the key itself may read: Coinbase key_permissions has no IP data; Deribit's allowlist is
    /// readable only with the `account:read_write` scope, which a trade-only key must not have (the
    /// reference signer's deribit adapter: ErrIPLockUnverifiable).
    Nothing,
}

fn ip_report(e: Exchange) -> IpReport {
    match e {
        Exchange::Bybit | Exchange::Okx => IpReport::List,
        Exchange::Binance => IpReport::Flag,
        Exchange::Deribit | Exchange::Coinbase => IpReport::Nothing,
    }
}

fn key_checks_report_the_ip_lock_as_the_exchange_reports_it(e: Exchange) {
    const ELSEWHERE: &str = "203.0.113.7";
    let locked = ctx(e, "success", true);
    let v = locked
        .a
        .check_key()
        .unwrap_or_else(|err| panic!("{e:?}: key check failed on a good key: {err}"));
    assert!(
        activation_allows_ip(&v, &locked.door_ip),
        "{e:?}: a key locked to the door is allowed: {v:?}"
    );
    let open = ctx(e, "success", false);
    let open_v = open.a.check_key();
    match ip_report(e) {
        IpReport::List | IpReport::Flag => {
            assert!(
                v.ip_restricted == Some(true) || v.ip_locked_to == [locked.door_ip.clone()],
                "{e:?}: the lock the exchange reports is reported: {v:?}"
            );
            if let Ok(v) = &open_v {
                assert!(
                    !activation_allows_ip(v, &open.door_ip),
                    "{e:?}: a key with no IP lock is refused: {v:?}"
                );
            }
        }
        IpReport::Nothing => {
            // The adapter must not invent a lock the exchange never reported (the keys page then
            // shows "IP lock not verifiable on this exchange").
            for v in [Ok(v), open_v] {
                let v = v.unwrap_or_else(|err| panic!("{e:?}: key check failed: {err}"));
                assert!(
                    v.ip_restricted.is_none() && v.ip_locked_to.is_empty(),
                    "{e:?}: no IP data reported, none claimed: {v:?}"
                );
            }
        }
    }
    if let IpReport::List = ip_report(e) {
        let elsewhere = ctx_with(e, "success", Some(Some(ELSEWHERE)));
        if let Ok(v) = elsewhere.a.check_key() {
            assert!(
                !activation_allows_ip(&v, &elsewhere.door_ip),
                "{e:?}: a key locked to another address is refused: {v:?}"
            );
        }
    }
}

fn notional_is_instrument_aware(e: Exchange) {
    // The adapter computes it from the order at the price given. It may read instrument data first, so it runs
    // against the mock.
    let c = ctx(e, "success", true);
    let a = &c.a;
    let orders = [
        test_order(e, Side::Buy, OrderType::Market, None),
        test_order(e, Side::Sell, OrderType::Market, None),
        test_order(e, Side::Sell, OrderType::Limit, Some("64500")),
    ];
    for o in &orders {
        let n = a
            .notional_usd(o, &Decimal("64960".into()))
            .unwrap_or_else(|err| panic!("{e:?} {:?}: notional failed: {err}", o.side));
        // Linear: 0.001 × 64 960; inverse perpetual: `amount` is already USD.
        let want = if e == Exchange::Deribit {
            o.qty.0.clone()
        } else {
            "64.96".to_string()
        };
        assert!(
            dec_eq(&n.0, &want),
            "{e:?} {:?} {:?}: notional {} at 64 960 (want {want})",
            o.side,
            o.order_type,
            n.0
        );
    }
    // A price off the tick is taken as it is: 0.001 × 64 960.375 = 64.960375.
    let o = test_order(e, Side::Sell, OrderType::Market, None);
    let n = a
        .notional_usd(&o, &Decimal("64960.375".into()))
        .unwrap_or_else(|err| panic!("{e:?}: notional failed: {err}"));
    let want = if e == Exchange::Deribit {
        o.qty.0.clone()
    } else {
        "64.960375".to_string()
    };
    assert!(
        dec_eq(&n.0, &want),
        "{e:?}: off-tick price, notional {} (want {want})",
        n.0
    );
}

/// A category the exchange doesn't support (F§61.3, §61.7), with that exchange's native
/// symbol shape.
fn unsupported_symbol(e: Exchange) -> &'static str {
    match e {
        Exchange::Bybit => "future:BTC-27DEC26",
        Exchange::Okx => "linear:BTC-USDT-SWAP",
        Exchange::Binance => "option:BTC-261227-60000-C",
        Exchange::Deribit => "linear:BTCUSDT",
        Exchange::Coinbase => "linear:BTC-USD",
    }
}

fn an_unsupported_category_is_malformed_and_never_sent(e: Exchange) {
    // Anything outside the supported list is Malformed: refused before anything reaches the exchange, never NotSent
    // (that would read as an outage).
    let c = ctx(e, "success", true);
    let mut o = test_order(e, Side::Buy, OrderType::Limit, Some(REFERENCE));
    o.symbol = unsupported_symbol(e).to_string();
    let out = c.a.place(&o, &Decimal(REFERENCE.into()), BAND_BPS);
    assert!(
        matches!(&out, Placed::Rejected(RefusalReason::Malformed { .. })),
        "{e:?}: {} is Malformed, got {out:?}",
        o.symbol
    );
    // Nothing signed with the key left the box: no order, and no set-leverage or other private call.
    let keyed = c.mock.requests(e, &c.key.api_key);
    assert!(
        keyed.is_empty(),
        "{e:?}: nothing reached the exchange with this key, got {} request(s)",
        keyed.len()
    );
}

fn the_band_reference_is_the_exchanges_own_price(e: Exchange) {
    // The adapter supplies one reference (F§56.6): mark for derivatives, last trade for spot. No mark is
    // set for this symbol, so both read as REFERENCE here (mark != last: see
    // the_reference_is_the_mark_for_derivatives_and_the_last_trade_for_spot).
    let c = ctx(e, "success", true);
    let r =
        c.a.reference_price(symbol(e))
            .unwrap_or_else(|err| panic!("{e:?}: reference price failed: {err}"));
    assert!(
        dec_eq(&r.0, REFERENCE),
        "{e:?}: reference {} (want {REFERENCE})",
        r.0
    );
    // The reference comes from public endpoints (tickers), where the mock's per-key scenarios don't
    // apply; an exchange that can't be reached at all is the case that must give no price.
    let mut far = test_key(e);
    far.base_url = format!("http://{}.unreachable.invalid:8080", exchange_name(e));
    assert!(
        adapter(&far).reference_price(symbol(e)).is_err(),
        "{e:?}: no reference when the exchange can't answer (never a stale or made-up price)"
    );
}

fn limit_prices_are_kept_and_must_be_on_the_tick(e: Exchange) {
    // F§57.5: a price is never changed: on the instrument's tick it goes out as given, as a plain limit;
    // off it the order is Malformed and nothing is sent. Reference 3000.3, tick 0.5.
    let c = ctx(e, "success", true);
    let (sym, native) = instrument(e, "AVAX");
    let reference = Decimal("3000.3".into());
    c.mock.set_price(e, &native, &reference.0);
    let (rules, qty) = if e == Exchange::Deribit {
        (
            json!({"tick": "0.5", "lot_step": "1", "min_qty": "1", "contract_usd": "1"}),
            "10",
        )
    } else {
        (
            json!({"tick": "0.5", "lot_step": "0.001", "min_qty": "0.001"}),
            "0.002",
        )
    };
    c.mock.set_instrument(e, &native, rules);
    for (side, on_tick, off_tick) in [
        (Side::Buy, "3045", "3045.3"),
        (Side::Sell, "2955.5", "2955.3"),
    ] {
        let before = orders_sent(&c).len();
        let o = order_on(e, &sym, side, OrderType::Limit, Some(off_tick), qty);
        let out = c.a.place(&o, &reference, BAND_BPS);
        assert!(
            matches!(&out, Placed::Rejected(RefusalReason::Malformed { .. })),
            "{e:?} {side:?}: {off_tick} is off the tick, got {out:?}"
        );
        assert_eq!(
            orders_sent(&c).len(),
            before,
            "{e:?} {side:?}: nothing sent"
        );
        let o = order_on(e, &sym, side, OrderType::Limit, Some(on_tick), qty);
        let out = c.a.place(&o, &reference, BAND_BPS);
        assert!(
            matches!(out, Placed::Sent { .. }),
            "{e:?} {side:?}: a limit order on {sym} is sent, got {out:?}"
        );
        let s = last_sent(&c);
        assert!(
            !s.ioc_limit && s.limit_price.as_deref().is_some_and(|p| dec_eq(p, on_tick)),
            "{e:?} {side:?}: a plain limit at its own price {on_tick}, got {s:?}"
        );
        assert!(
            s.qty.as_deref().is_some_and(|q| dec_eq(q, qty)),
            "{e:?} {side:?}: the quantity is the order's own ({qty}), got {s:?}"
        );
    }
}

fn quantities_off_the_lot_or_below_the_minimum_are_malformed_and_never_sent(e: Exchange) {
    // F§57.5: quantity is never changed; off the lot step or below the minimum is Malformed, refused
    // before any order reaches the exchange.
    let c = ctx(e, "success", true);
    let (sym, native) = instrument(e, "DOT");
    c.mock.set_price(e, &native, "150");
    let (rules, off_lot, below_min, ok) = if e == Exchange::Deribit {
        (
            json!({"tick": "0.05", "lot_step": "10", "min_qty": "20", "contract_usd": "10"}),
            "25",
            "10",
            "30",
        )
    } else {
        (
            json!({"tick": "0.01", "lot_step": "0.01", "min_qty": "0.1"}),
            "0.105",
            "0.05",
            "0.11",
        )
    };
    c.mock.set_instrument(e, &native, rules);
    for (qty, what) in [
        (off_lot, "off the lot step"),
        (below_min, "below the minimum"),
    ] {
        let o = order_on(e, &sym, Side::Buy, OrderType::Limit, Some("150"), qty);
        let out = c.a.place(&o, &Decimal("150".into()), BAND_BPS);
        assert!(
            matches!(&out, Placed::Rejected(RefusalReason::Malformed { .. })),
            "{e:?}: quantity {qty} ({what}) is Malformed, got {out:?}"
        );
    }
    assert!(
        orders_sent(&c).is_empty(),
        "{e:?}: no order reached the exchange, got {:?}",
        orders_sent(&c)
    );
    // On the lot and above the minimum: sent, the quantity unchanged.
    let o = order_on(e, &sym, Side::Buy, OrderType::Limit, Some("150"), ok);
    let out = c.a.place(&o, &Decimal("150".into()), BAND_BPS);
    assert!(
        matches!(out, Placed::Sent { .. }),
        "{e:?}: quantity {ok} is sent, got {out:?}"
    );
    let s = last_sent(&c);
    assert!(
        s.qty.as_deref().is_some_and(|q| dec_eq(q, ok)),
        "{e:?}: the quantity on the wire is {ok}, got {s:?}"
    );
}

fn the_reference_is_the_mark_for_derivatives_and_the_last_trade_for_spot(e: Exchange) {
    // F§56.6: one reference per instrument: the exchange's mark price where it has one (derivatives),
    // otherwise the last trade (spot). Last 100, mark 101.
    let c = ctx(e, "success", true);
    let (sym, native) = instrument(e, "ADA");
    c.mock.set_price_and_mark(e, &native, "100", "101");
    let mut cases = vec![(sym, if e == Exchange::Deribit { "101" } else { "100" })];
    if e == Exchange::Bybit {
        // The same native symbol as a linear perpetual reads its mark.
        cases.push((format!("linear:{native}"), "101"));
    }
    for (s, want) in cases {
        let r =
            c.a.reference_price(&s)
                .unwrap_or_else(|err| panic!("{e:?}: reference price for {s} failed: {err}"));
        assert!(
            dec_eq(&r.0, want),
            "{e:?}: the reference for {s} is {want} (last 100, mark 101), got {}",
            r.0
        );
    }
}

/// Bybit's keyed POSTs for this key, as (path, body JSON), oldest first.
fn bybit_posts(c: &Ctx) -> Vec<(String, serde_json::Value)> {
    c.mock
        .requests(Exchange::Bybit, &c.key.api_key)
        .iter()
        .filter(|r| r["method"] == "POST")
        .map(|r| {
            (
                r["path"].as_str().unwrap_or("").to_string(),
                serde_json::from_str(r["body"].as_str().unwrap_or("null")).unwrap_or_default(),
            )
        })
        .collect()
}

fn an_unreachable_exchange_is_not_sent(e: Exchange) {
    // Nothing can leave the box when the exchange can't be reached at all (F§57.3): NotSent, which
    // the caller answers as ExchangeUnavailable, never Unknown (no order can be live) nor Rejected.
    let mut key = test_key(e);
    key.base_url = format!("http://{}.unreachable.invalid:8080", exchange_name(e));
    let a = adapter(&key);
    let o = test_order(e, Side::Buy, OrderType::Limit, Some(REFERENCE));
    let out = a.place(&o, &Decimal(REFERENCE.into()), BAND_BPS);
    assert!(
        matches!(out, Placed::NotSent(_)),
        "{e:?}: an unreachable exchange is NotSent, got {out:?}"
    );
}

fn order_status_finds_orders_by_client_order_id(e: Exchange) {
    needs_slice_3();
    let c = ctx(e, "success", true);
    let o = test_order(e, Side::Buy, OrderType::Limit, Some("64960"));
    sent(&c, &o, "order");
    let cid = c.a.client_order_id(&o.request_id);
    let st =
        c.a.order_status(symbol(e), &cid)
            .unwrap_or_else(|err| panic!("{e:?}: order_status failed: {err}"));
    assert_eq!(
        st,
        OrderState::Filled,
        "{e:?}: a placed order (a limit crossing the reference) is found by its client order id, filled"
    );
    let unknown = expected_client_id(
        e,
        &pb_spec_tests::fixtures::uuid_v7(pb_spec_tests::fixtures::now_ms(), "never sent"),
    );
    assert_eq!(
        c.a.order_status(symbol(e), &unknown),
        Ok(OrderState::NotFound),
        "{e:?}: an unknown client order id, as the exchange reports it"
    );
    let down = ctx(e, "unavailable", true);
    assert!(
        down.a.order_status(symbol(e), &cid).is_err(),
        "{e:?}: an exchange that cannot answer is an error, never NotFound (F§23.4)"
    );
}

fn a_dropped_send_is_unknown_and_resolves_through_order_status(e: Exchange) {
    needs_slice_3();
    // The mock records (and fills) the order, then closes the connection with no answer (F§23.4).
    let c = ctx(e, "drop_after_send", true);
    let o = test_order(e, Side::Buy, OrderType::Limit, Some("64960"));
    let out = c.a.place(&o, &Decimal(REFERENCE.into()), BAND_BPS);
    assert_eq!(
        out,
        Placed::Unknown,
        "{e:?}: a send with no answer is unknown, never rejected (the order may be live)"
    );
    assert_eq!(
        pb_spec_tests::stack::native::last_order_note(&c.mock, e, &c.key.api_key).as_deref(),
        Some(pb_spec_tests::stack::native::DROP_RECORDED_NOTE),
        "{e:?}: the mock recorded the order (a business refusal is dropped too, but never recorded)"
    );
    let cid = c.a.client_order_id(&o.request_id);
    let st =
        c.a.order_status(symbol(e), &cid)
            .unwrap_or_else(|err| panic!("{e:?}: order_status failed: {err}"));
    assert_eq!(
        st,
        OrderState::Filled,
        "{e:?}: the order behind an unknown outcome is found by its client order id, filled"
    );
}

// ---- Bybit ----

// covers: SPEC-ORD-3, SPEC-KEY-9, SPEC-ORD-21
#[test]
#[ignore = "spec gate"]
fn bybit_client_order_id_is_the_request_id() {
    client_order_id_is_the_request_id(Exchange::Bybit)
}

// covers: SPEC-ORD-12
#[test]
#[ignore = "spec gate"]
fn bybit_market_orders_have_no_price_with_or_without_a_band() {
    market_orders_have_no_price_with_or_without_a_band(Exchange::Bybit)
}

// covers: SPEC-ORD-16
#[test]
#[ignore = "spec gate"]
fn bybit_notional_is_instrument_aware() {
    notional_is_instrument_aware(Exchange::Bybit)
}

// covers: SPEC-KEY-6
#[test]
#[ignore = "spec gate"]
fn bybit_key_checks_report_trade_only_and_withdrawals_off() {
    key_checks_report_trade_only_and_withdrawals_off(Exchange::Bybit)
}

// covers: SPEC-KEY-6, SPEC-KEY-20
#[test]
#[ignore = "spec gate"]
fn bybit_key_checks_report_the_ip_lock_as_the_exchange_reports_it() {
    key_checks_report_the_ip_lock_as_the_exchange_reports_it(Exchange::Bybit)
}

// covers: SPEC-ORD-10, SPEC-ORD-17
#[test]
#[ignore = "spec gate"]
fn bybit_order_status_finds_orders_by_client_order_id() {
    order_status_finds_orders_by_client_order_id(Exchange::Bybit)
}

// covers: SPEC-ORD-10
#[test]
#[ignore = "spec gate"]
fn bybit_a_dropped_send_is_unknown_and_resolves_through_order_status() {
    a_dropped_send_is_unknown_and_resolves_through_order_status(Exchange::Bybit)
}

// ---- OKX ----

// covers: SPEC-ORD-3, SPEC-KEY-9, SPEC-ORD-21
#[test]
#[ignore = "spec gate"]
fn okx_client_order_id_is_the_request_id() {
    client_order_id_is_the_request_id(Exchange::Okx)
}

// covers: SPEC-ORD-12
#[test]
#[ignore = "spec gate"]
fn okx_market_orders_have_no_price_with_or_without_a_band() {
    market_orders_have_no_price_with_or_without_a_band(Exchange::Okx)
}

// covers: SPEC-ORD-16
#[test]
#[ignore = "spec gate"]
fn okx_notional_is_instrument_aware() {
    notional_is_instrument_aware(Exchange::Okx)
}

// covers: SPEC-KEY-6
#[test]
#[ignore = "spec gate"]
fn okx_key_checks_report_trade_only_and_withdrawals_off() {
    key_checks_report_trade_only_and_withdrawals_off(Exchange::Okx)
}

// covers: SPEC-KEY-6, SPEC-KEY-20
#[test]
#[ignore = "spec gate"]
fn okx_key_checks_report_the_ip_lock_as_the_exchange_reports_it() {
    key_checks_report_the_ip_lock_as_the_exchange_reports_it(Exchange::Okx)
}

// covers: SPEC-ORD-10, SPEC-ORD-17
#[test]
#[ignore = "spec gate"]
fn okx_order_status_finds_orders_by_client_order_id() {
    order_status_finds_orders_by_client_order_id(Exchange::Okx)
}

// covers: SPEC-ORD-10
#[test]
#[ignore = "spec gate"]
fn okx_a_dropped_send_is_unknown_and_resolves_through_order_status() {
    a_dropped_send_is_unknown_and_resolves_through_order_status(Exchange::Okx)
}

// ---- Binance ----

// covers: SPEC-ORD-3, SPEC-KEY-9, SPEC-ORD-21
#[test]
#[ignore = "spec gate"]
fn binance_client_order_id_is_the_request_id() {
    client_order_id_is_the_request_id(Exchange::Binance)
}

// covers: SPEC-ORD-12
#[test]
#[ignore = "spec gate"]
fn binance_market_orders_have_no_price_with_or_without_a_band() {
    market_orders_have_no_price_with_or_without_a_band(Exchange::Binance)
}

// covers: SPEC-ORD-16
#[test]
#[ignore = "spec gate"]
fn binance_notional_is_instrument_aware() {
    notional_is_instrument_aware(Exchange::Binance)
}

// covers: SPEC-KEY-6
#[test]
#[ignore = "spec gate"]
fn binance_key_checks_report_trade_only_and_withdrawals_off() {
    key_checks_report_trade_only_and_withdrawals_off(Exchange::Binance)
}

// covers: SPEC-KEY-6, SPEC-KEY-20
#[test]
#[ignore = "spec gate"]
fn binance_key_checks_report_the_ip_lock_as_the_exchange_reports_it() {
    key_checks_report_the_ip_lock_as_the_exchange_reports_it(Exchange::Binance)
}

// covers: SPEC-ORD-10, SPEC-ORD-17
#[test]
#[ignore = "spec gate"]
fn binance_order_status_finds_orders_by_client_order_id() {
    order_status_finds_orders_by_client_order_id(Exchange::Binance)
}

// covers: SPEC-ORD-10
#[test]
#[ignore = "spec gate"]
fn binance_a_dropped_send_is_unknown_and_resolves_through_order_status() {
    a_dropped_send_is_unknown_and_resolves_through_order_status(Exchange::Binance)
}

// ---- Deribit ----

// covers: SPEC-ORD-3, SPEC-KEY-9, SPEC-ORD-21
#[test]
#[ignore = "spec gate"]
fn deribit_client_order_id_is_the_request_id() {
    client_order_id_is_the_request_id(Exchange::Deribit)
}

// covers: SPEC-ORD-12
#[test]
#[ignore = "spec gate"]
fn deribit_market_orders_have_no_price_with_or_without_a_band() {
    market_orders_have_no_price_with_or_without_a_band(Exchange::Deribit)
}

// covers: SPEC-ORD-16
#[test]
#[ignore = "spec gate"]
fn deribit_notional_is_instrument_aware() {
    notional_is_instrument_aware(Exchange::Deribit)
}

// covers: SPEC-KEY-6
#[test]
#[ignore = "spec gate"]
fn deribit_key_checks_report_trade_only_and_withdrawals_off() {
    key_checks_report_trade_only_and_withdrawals_off(Exchange::Deribit)
}

// covers: SPEC-KEY-6, SPEC-KEY-20
#[test]
#[ignore = "spec gate"]
fn deribit_key_checks_report_the_ip_lock_as_the_exchange_reports_it() {
    key_checks_report_the_ip_lock_as_the_exchange_reports_it(Exchange::Deribit)
}

// covers: SPEC-ORD-10, SPEC-ORD-17
#[test]
#[ignore = "spec gate"]
fn deribit_order_status_finds_orders_by_client_order_id() {
    order_status_finds_orders_by_client_order_id(Exchange::Deribit)
}

// covers: SPEC-ORD-10
#[test]
#[ignore = "spec gate"]
fn deribit_a_dropped_send_is_unknown_and_resolves_through_order_status() {
    a_dropped_send_is_unknown_and_resolves_through_order_status(Exchange::Deribit)
}

// ---- Coinbase ----

// covers: SPEC-ORD-3, SPEC-KEY-9, SPEC-ORD-21
#[test]
#[ignore = "spec gate"]
fn coinbase_client_order_id_is_the_request_id() {
    client_order_id_is_the_request_id(Exchange::Coinbase)
}

// covers: SPEC-ORD-12
#[test]
#[ignore = "spec gate"]
fn coinbase_market_orders_have_no_price_with_or_without_a_band() {
    market_orders_have_no_price_with_or_without_a_band(Exchange::Coinbase)
}

// covers: SPEC-ORD-16
#[test]
#[ignore = "spec gate"]
fn coinbase_notional_is_instrument_aware() {
    notional_is_instrument_aware(Exchange::Coinbase)
}

// covers: SPEC-KEY-6
#[test]
#[ignore = "spec gate"]
fn coinbase_key_checks_report_trade_only_and_withdrawals_off() {
    key_checks_report_trade_only_and_withdrawals_off(Exchange::Coinbase)
}

// covers: SPEC-KEY-6, SPEC-KEY-20
#[test]
#[ignore = "spec gate"]
fn coinbase_key_checks_report_the_ip_lock_as_the_exchange_reports_it() {
    key_checks_report_the_ip_lock_as_the_exchange_reports_it(Exchange::Coinbase)
}

// covers: SPEC-ORD-10, SPEC-ORD-17
#[test]
#[ignore = "spec gate"]
fn coinbase_order_status_finds_orders_by_client_order_id() {
    order_status_finds_orders_by_client_order_id(Exchange::Coinbase)
}

// covers: SPEC-ORD-10
#[test]
#[ignore = "spec gate"]
fn coinbase_a_dropped_send_is_unknown_and_resolves_through_order_status() {
    a_dropped_send_is_unknown_and_resolves_through_order_status(Exchange::Coinbase)
}

// covers: SPEC-RB-34
#[test]
#[ignore = "spec gate"]
fn bybit_the_band_reference_is_the_exchanges_own_price() {
    the_band_reference_is_the_exchanges_own_price(Exchange::Bybit)
}

// covers: SPEC-ORD-20
#[test]
#[ignore = "spec gate"]
fn bybit_an_unreachable_exchange_is_not_sent() {
    an_unreachable_exchange_is_not_sent(Exchange::Bybit)
}

// covers: SPEC-RB-34
#[test]
#[ignore = "spec gate"]
fn okx_the_band_reference_is_the_exchanges_own_price() {
    the_band_reference_is_the_exchanges_own_price(Exchange::Okx)
}

// covers: SPEC-ORD-20
#[test]
#[ignore = "spec gate"]
fn okx_an_unreachable_exchange_is_not_sent() {
    an_unreachable_exchange_is_not_sent(Exchange::Okx)
}

// covers: SPEC-RB-34
#[test]
#[ignore = "spec gate"]
fn binance_the_band_reference_is_the_exchanges_own_price() {
    the_band_reference_is_the_exchanges_own_price(Exchange::Binance)
}

// covers: SPEC-ORD-20
#[test]
#[ignore = "spec gate"]
fn binance_an_unreachable_exchange_is_not_sent() {
    an_unreachable_exchange_is_not_sent(Exchange::Binance)
}

// covers: SPEC-RB-34
#[test]
#[ignore = "spec gate"]
fn deribit_the_band_reference_is_the_exchanges_own_price() {
    the_band_reference_is_the_exchanges_own_price(Exchange::Deribit)
}

// covers: SPEC-ORD-20
#[test]
#[ignore = "spec gate"]
fn deribit_an_unreachable_exchange_is_not_sent() {
    an_unreachable_exchange_is_not_sent(Exchange::Deribit)
}

// covers: SPEC-RB-34
#[test]
#[ignore = "spec gate"]
fn coinbase_the_band_reference_is_the_exchanges_own_price() {
    the_band_reference_is_the_exchanges_own_price(Exchange::Coinbase)
}

// covers: SPEC-ORD-20
#[test]
#[ignore = "spec gate"]
fn coinbase_an_unreachable_exchange_is_not_sent() {
    an_unreachable_exchange_is_not_sent(Exchange::Coinbase)
}

// covers: SPEC-ORD-21, SPEC-ORD-27
#[test]
#[ignore = "spec gate"]
fn bybit_an_unsupported_category_is_malformed_and_never_sent() {
    an_unsupported_category_is_malformed_and_never_sent(Exchange::Bybit)
}

// covers: SPEC-ORD-21, SPEC-ORD-27
#[test]
#[ignore = "spec gate"]
fn okx_an_unsupported_category_is_malformed_and_never_sent() {
    an_unsupported_category_is_malformed_and_never_sent(Exchange::Okx)
}

// covers: SPEC-ORD-21, SPEC-ORD-27
#[test]
#[ignore = "spec gate"]
fn binance_an_unsupported_category_is_malformed_and_never_sent() {
    an_unsupported_category_is_malformed_and_never_sent(Exchange::Binance)
}

// covers: SPEC-ORD-21, SPEC-ORD-27
#[test]
#[ignore = "spec gate"]
fn deribit_an_unsupported_category_is_malformed_and_never_sent() {
    an_unsupported_category_is_malformed_and_never_sent(Exchange::Deribit)
}

// covers: SPEC-ORD-21, SPEC-ORD-27
#[test]
#[ignore = "spec gate"]
fn coinbase_an_unsupported_category_is_malformed_and_never_sent() {
    an_unsupported_category_is_malformed_and_never_sent(Exchange::Coinbase)
}

// covers: SPEC-ORD-22
#[test]
#[ignore = "spec gate"]
fn bybit_limit_prices_are_kept_and_must_be_on_the_tick() {
    limit_prices_are_kept_and_must_be_on_the_tick(Exchange::Bybit)
}

// covers: SPEC-ORD-22
#[test]
#[ignore = "spec gate"]
fn bybit_quantities_off_the_lot_or_below_the_minimum_are_malformed_and_never_sent() {
    quantities_off_the_lot_or_below_the_minimum_are_malformed_and_never_sent(Exchange::Bybit)
}

// covers: SPEC-RB-34
#[test]
#[ignore = "spec gate"]
fn bybit_the_reference_is_the_mark_for_derivatives_and_the_last_trade_for_spot() {
    the_reference_is_the_mark_for_derivatives_and_the_last_trade_for_spot(Exchange::Bybit)
}

// covers: SPEC-ORD-22
#[test]
#[ignore = "spec gate"]
fn okx_limit_prices_are_kept_and_must_be_on_the_tick() {
    limit_prices_are_kept_and_must_be_on_the_tick(Exchange::Okx)
}

// covers: SPEC-ORD-22
#[test]
#[ignore = "spec gate"]
fn okx_quantities_off_the_lot_or_below_the_minimum_are_malformed_and_never_sent() {
    quantities_off_the_lot_or_below_the_minimum_are_malformed_and_never_sent(Exchange::Okx)
}

// covers: SPEC-RB-34
#[test]
#[ignore = "spec gate"]
fn okx_the_reference_is_the_mark_for_derivatives_and_the_last_trade_for_spot() {
    the_reference_is_the_mark_for_derivatives_and_the_last_trade_for_spot(Exchange::Okx)
}

// covers: SPEC-ORD-22
#[test]
#[ignore = "spec gate"]
fn binance_limit_prices_are_kept_and_must_be_on_the_tick() {
    limit_prices_are_kept_and_must_be_on_the_tick(Exchange::Binance)
}

// covers: SPEC-ORD-22
#[test]
#[ignore = "spec gate"]
fn binance_quantities_off_the_lot_or_below_the_minimum_are_malformed_and_never_sent() {
    quantities_off_the_lot_or_below_the_minimum_are_malformed_and_never_sent(Exchange::Binance)
}

// covers: SPEC-RB-34
#[test]
#[ignore = "spec gate"]
fn binance_the_reference_is_the_mark_for_derivatives_and_the_last_trade_for_spot() {
    the_reference_is_the_mark_for_derivatives_and_the_last_trade_for_spot(Exchange::Binance)
}

// covers: SPEC-ORD-22
#[test]
#[ignore = "spec gate"]
fn deribit_limit_prices_are_kept_and_must_be_on_the_tick() {
    limit_prices_are_kept_and_must_be_on_the_tick(Exchange::Deribit)
}

// covers: SPEC-ORD-22
#[test]
#[ignore = "spec gate"]
fn deribit_quantities_off_the_lot_or_below_the_minimum_are_malformed_and_never_sent() {
    quantities_off_the_lot_or_below_the_minimum_are_malformed_and_never_sent(Exchange::Deribit)
}

// covers: SPEC-RB-34
#[test]
#[ignore = "spec gate"]
fn deribit_the_reference_is_the_mark_for_derivatives_and_the_last_trade_for_spot() {
    the_reference_is_the_mark_for_derivatives_and_the_last_trade_for_spot(Exchange::Deribit)
}

// covers: SPEC-ORD-22
#[test]
#[ignore = "spec gate"]
fn coinbase_limit_prices_are_kept_and_must_be_on_the_tick() {
    limit_prices_are_kept_and_must_be_on_the_tick(Exchange::Coinbase)
}

// covers: SPEC-ORD-22
#[test]
#[ignore = "spec gate"]
fn coinbase_quantities_off_the_lot_or_below_the_minimum_are_malformed_and_never_sent() {
    quantities_off_the_lot_or_below_the_minimum_are_malformed_and_never_sent(Exchange::Coinbase)
}

// covers: SPEC-RB-34
#[test]
#[ignore = "spec gate"]
fn coinbase_the_reference_is_the_mark_for_derivatives_and_the_last_trade_for_spot() {
    the_reference_is_the_mark_for_derivatives_and_the_last_trade_for_spot(Exchange::Coinbase)
}

// covers: SPEC-ORD-28
#[test]
#[ignore = "spec gate"]
fn bybit_sets_leverage_before_a_derivatives_order_and_skips_it_when_reducing() {
    // F§61.2 on Bybit (one-way mode): a linear order is [set-leverage(order.leverage), order], and the order
    // alone when it names no leverage (F§71.152).
    // "Not modified" (110043) is success; any other set-leverage failure means the order is never sent
    // (Rejected{code}). Reduce-only orders and spot orders send no set-leverage.
    const SET: &str = "/v5/position/set-leverage";
    const CREATE: &str = "/v5/order/create";
    let e = Exchange::Bybit;
    let c = ctx(e, "success", true);
    c.mock.set_price(e, "LINKUSDT", "20");
    let linear = |leverage: Option<&str>, reduce_only: bool, side: Side| {
        let mut o = order_on(
            e,
            "linear:LINKUSDT",
            side,
            OrderType::Limit,
            Some("20"),
            "1",
        );
        o.leverage = leverage.map(d);
        o.reduce_only = reduce_only;
        o
    };
    let place = |o: &OrderRequest| c.a.place(o, &Decimal("20".into()), BAND_BPS);
    let posts_since = |n: usize| bybit_posts(&c).split_off(n);
    let lev = |b: &serde_json::Value| {
        (
            b["category"].as_str().map(str::to_string),
            b["symbol"].as_str().map(str::to_string),
            b["buyLeverage"].as_str().map(str::to_string),
            b["sellLeverage"].as_str().map(str::to_string),
        )
    };
    let want = |l: &str| {
        (
            Some("linear".to_string()),
            Some("LINKUSDT".to_string()),
            Some(l.to_string()),
            Some(l.to_string()),
        )
    };

    // Leverage 3: set-leverage(3), then the order. Then again: the mock answers 110043 (already 3),
    // which is success, and the order still goes out.
    for round in ["first", "again (110043 not modified)"] {
        let n = bybit_posts(&c).len();
        let out = place(&linear(Some("3"), false, Side::Buy));
        assert!(
            matches!(out, Placed::Sent { .. }),
            "leverage 3, {round}: sent, got {out:?}"
        );
        let posts = posts_since(n);
        let paths: Vec<&str> = posts.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            [SET, CREATE],
            "leverage 3, {round}: set-leverage, then the order"
        );
        assert_eq!(lev(&posts[0].1), want("3"), "leverage 3, {round}");
    }
    // No leverage on the order: no set-leverage, the exchange's own setting stands (F§71.152 amends F§61.2).
    let n = bybit_posts(&c).len();
    let out = place(&linear(None, false, Side::Buy));
    assert!(
        matches!(out, Placed::Sent { .. }),
        "no leverage: sent, got {out:?}"
    );
    let posts = posts_since(n);
    assert_eq!(
        posts.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
        [CREATE],
        "no leverage: the order alone"
    );
    // A set-leverage the exchange refuses (outside 1..=100): Rejected with its code, the order never sent.
    let n = bybit_posts(&c).len();
    let out = place(&linear(Some("1000"), false, Side::Buy));
    assert!(
        matches!(
            &out,
            Placed::Rejected(RefusalReason::ExchangeRejected { code }) if code.ends_with(":10001")
        ),
        "a refused set-leverage is Rejected{{code}} with Bybit's parameter error 10001, got {out:?}"
    );
    let posts = posts_since(n);
    assert_eq!(
        posts.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
        [SET],
        "after a refused set-leverage the order is never sent"
    );
    // Reduce-only (closing part of the long opened above): no set-leverage, the native flag on the order.
    let n = bybit_posts(&c).len();
    let out = place(&linear(Some("3"), true, Side::Sell));
    let posts = posts_since(n);
    assert_eq!(
        posts.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
        [CREATE],
        "reduce-only: the order alone, no set-leverage (got {out:?})"
    );
    assert_eq!(
        posts[0].1["reduceOnly"],
        json!(true),
        "reduce-only: Bybit's native reduceOnly flag"
    );
    assert!(
        matches!(out, Placed::Sent { .. }),
        "reduce-only: sent (the mock models no positions), got {out:?}"
    );
    // Inverse is a derivative too: set-leverage with category inverse, then the order.
    c.mock.set_price(e, "LINKUSD", "20");
    let n = bybit_posts(&c).len();
    let mut inv = order_on(
        e,
        "inverse:LINKUSD",
        Side::Buy,
        OrderType::Limit,
        Some("20"),
        "10",
    );
    inv.leverage = Some(d("2"));
    let out = place(&inv);
    assert!(
        matches!(out, Placed::Sent { .. }),
        "inverse, leverage 2: sent, got {out:?}"
    );
    let posts = posts_since(n);
    assert_eq!(
        posts.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
        [SET, CREATE],
        "inverse: set-leverage, then the order"
    );
    assert_eq!(
        lev(&posts[0].1),
        (
            Some("inverse".to_string()),
            Some("LINKUSD".to_string()),
            Some("2".to_string()),
            Some("2".to_string())
        ),
        "inverse, leverage 2"
    );
    // Spot has no leverage setting: the order alone.
    let n = bybit_posts(&c).len();
    let o = test_order(e, Side::Buy, OrderType::Limit, Some(REFERENCE));
    sent(&c, &o, "spot order");
    assert_eq!(
        posts_since(n)
            .iter()
            .map(|(p, _)| p.as_str())
            .collect::<Vec<_>>(),
        [CREATE],
        "spot: the order alone"
    );
}

// covers: SPEC-ORD-28
#[test]
#[ignore = "spec gate"]
fn deribit_sends_no_set_leverage_on_its_cross_margin_account() {
    // F§61.2: Deribit's cross margin has no per-instrument leverage setting, so a futures order with
    // leverage goes out alone (box-limits still checks the leverage against the rule book).
    let e = Exchange::Deribit;
    let c = ctx(e, "success", true);
    let mut o = test_order(e, Side::Buy, OrderType::Limit, Some(REFERENCE));
    o.leverage = Some(d("3"));
    sent(&c, &o, "futures order with leverage 3");
    let orders = orders_sent(&c);
    assert!(
        orders.len() == 1 && orders[0].buy,
        "the order itself (private/buy) reached the mock under this key, got {orders:?}"
    );
    let keyed = c.mock.requests(e, &c.key.api_key);
    for r in &keyed {
        let text = format!("{} {}", r["path"], r["body"]).to_lowercase();
        assert!(
            !text.contains("leverage"),
            "no leverage call on Deribit, got {text}"
        );
    }
}
