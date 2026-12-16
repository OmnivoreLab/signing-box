//! Unit tests: the spec-tests limits scenarios in the v0.26/v0.27 forms (qualified symbols,
//! §57.4/§61.7; the value as the adapter computes it), plus §61.4, §61.6 and the index.

use crate::check::{daily_cap_for, risk_price};
use crate::index::{Account, ExchangeOrder, IndexEntry, Lookup, PageVerifier, VerifiedPage};
use crate::*;
use pb_formats::api::BoxOrdersResponse;
use pb_formats::canonical::canonical_hash;
use pb_formats::order::{OrderRequest, OrderType, RefusalReason, Side};
use pb_formats::record::{BoxRecord, Decision, RecordBody};
use pb_formats::rulebook::{AccountRules, Approvers, RuleBook};
use pb_formats::{B64u, Decimal, Exchange, Hash32, UnixMillis, FORMAT_VERSION};
use rust_decimal::Decimal as D;
use std::rc::Rc;

const DAY: i64 = 86_400_000;
const MINUTE: i64 = 60_000;
/// 2026-01-01T00:00:00Z.
const T0: i64 = 1_767_225_600_000;
const NOON: i64 = T0 + DAY / 2;

fn d(s: &str) -> Decimal {
    Decimal(s.into())
}
fn x(s: &str) -> D {
    D::from_str_exact(s).unwrap()
}

fn uuid_v7(at: UnixMillis, n: u64) -> String {
    let h = format!("{:012x}", at);
    format!(
        "{}-{}-7{:03x}-8{:03x}-{:012x}",
        &h[0..8],
        &h[8..12],
        n & 0xfff,
        (n >> 12) & 0xfff,
        n
    )
}

fn rules() -> AccountRules {
    AccountRules {
        markets: Some(vec!["linear:BTCUSDT".into(), "linear:ETHUSDT".into()]),
        max_order_notional_usd: Some(d("50000")),
        max_leverage: Some(d("3")),
        daily_turnover_usd: Some(d("500000")),
        price_band_bps: Some(150),
    }
}

struct Case {
    rb: RuleBook,
    account: Account,
}

fn case() -> Case {
    Case {
        rb: RuleBook {
            v: FORMAT_VERSION,
            tenant: None,
            version: 1,
            prev_hash: None,
            tenant_name: "Unit Test Fund".into(),
            keys_host: "keys.example.test".into(),
            rulebook_kms_key_arn: None,
            approvers: Approvers {
                threshold: 1,
                identities: vec![Hash32::of(b"approver")],
            },
            accept_fast_lane: false,
            defaults: rules(),
            accounts: Default::default(),
            issued_at: T0,
        },
        account: Account {
            tenant: Hash32::of(b"tenant"),
            key_ref: Hash32::of(b"key"),
        },
    }
}

fn order(
    c: &Case,
    symbol: &str,
    qty: &str,
    price: Option<&str>,
    lev: Option<&str>,
) -> OrderRequest {
    OrderRequest {
        v: FORMAT_VERSION,
        request_id: uuid_v7(NOON, 1),
        tenant: c.account.tenant.clone(),
        key_ref: c.account.key_ref.clone(),
        rulebook_version_seen: 1,
        exchange: Exchange::Bybit,
        symbol: symbol.into(),
        side: Side::Buy,
        order_type: if price.is_some() {
            OrderType::Limit
        } else {
            OrderType::Market
        },
        qty: d(qty),
        price: price.map(d),
        leverage: lev.map(d),
        reduce_only: false,
        time_in_force: None,
        margin_mode: None,
        trigger: None,
        take_profit: None,
        stop_loss: None,
        change: None,
    }
}

/// An index for the case's account holding `turnover` already approved today.
fn index_with(c: &Case, turnover: &str) -> AccountIndex {
    let mut idx = rebuild_v(&[page(vec![], None)], active, &c.account, &[], NOON).unwrap();
    if x(turnover) > D::ZERO {
        let mut o = order(c, "linear:BTCUSDT", "0.1", Some("64000"), None);
        o.request_id = uuid_v7(NOON - 1000, 777);
        let e = IndexEntry {
            decision: approved(turnover),
            order_hash: canonical_hash(&o).unwrap(),
            rulebook_version: 1,
            symbol: o.symbol.clone(),
        };
        idx.apply(&o.request_id, e, "pcr0", NOON).unwrap();
    }
    idx
}

fn run(
    c: &Case,
    o: &OrderRequest,
    px: &str,
    notional: &str,
    turnover: &str,
) -> Result<D, RefusalReason> {
    let band = band_for(&c.rb, o, &d(px))?;
    let index = index_with(c, turnover);
    check(&Input {
        rulebook: &c.rb,
        order: o,
        reference_price: &d(px),
        band: &band,
        notional_usd: &d(notional),
        size_usd: &d(notional),
        index: &index,
        switches: Some(&NoHistory(active)),
        now: NOON,
    })
}

/// A linear limit buy, its value given as qty × 64 960. `check` takes the value as it is and never computes its own.
fn decide(
    c: &Case,
    symbol: &str,
    qty: &str,
    price: &str,
    lev: Option<&str>,
    turnover: &str,
) -> Result<D, RefusalReason> {
    let n = exact::mul(x(qty), x("64960")).unwrap();
    run(
        c,
        &order(c, symbol, qty, Some(price), lev),
        "64000",
        &n.to_string(),
        turnover,
    )
}

fn is_malformed(r: &Result<D, RefusalReason>) -> bool {
    matches!(r, Err(RefusalReason::Malformed { .. }))
}

#[test]
fn spec_market_must_be_allowed() {
    // SPEC-RB-14; rule-book market lists use the qualified form (§57.4)
    let mut c = case();
    assert!(decide(&c, "linear:BTCUSDT", "0.1", "64000", None, "0").is_ok());
    assert_eq!(
        decide(&c, "linear:SOLUSDT", "0.1", "64000", None, "0"),
        Err(RefusalReason::MarketNotAllowed)
    );
    assert_eq!(
        decide(&c, "spot:BTCUSDT", "0.1", "64000", None, "0"),
        Err(RefusalReason::MarketNotAllowed),
        "spot and linear are different markets"
    );
    c.rb.defaults.markets = None;
    assert!(
        decide(&c, "linear:SOLUSDT", "0.1", "64000", None, "0").is_ok(),
        "None allows every market"
    );
}

#[test]
fn spec_symbols_must_name_a_supported_category() {
    // §57.4, §61.7
    let mut c = case();
    c.rb.defaults.markets = None;
    for bad in [
        "BTCUSDT",
        "future:BTC-27DEC26",
        "usdm:BTCUSDT",
        "linear:",
        "linear:BTC:USDT",
        ":BTCUSDT",
    ] {
        assert!(
            is_malformed(&decide(&c, bad, "0.1", "64000", None, "0")),
            "{bad}"
        );
    }
    // Each exchange has its own categories: what OKX trades as a swap is linear at Bybit, and neither takes the other's name.
    let mut o = order(&c, "linear:BTC-USDT-SWAP", "0.1", Some("64000"), None);
    o.exchange = Exchange::Okx;
    assert!(is_malformed(&run(&c, &o, "64000", "6496", "0")));
    o.symbol = "swap:BTC-USDT-SWAP".into();
    assert!(run(&c, &o, "64000", "6496", "0").is_ok());
    o.symbol = "spot:BTC-USDT".into();
    assert!(run(&c, &o, "64000", "6496", "0").is_ok());
    o.exchange = Exchange::Deribit;
    o.symbol = "future:BTC-PERPETUAL".into();
    assert!(run(&c, &o, "64000", "10", "0").is_ok());
}

#[test]
fn spec_order_size_limit_is_inclusive() {
    // SPEC-RB-15: 50 000 exactly passes
    let c = case();
    let o = order(&c, "linear:BTCUSDT", "0.1", Some("64000"), None);
    assert_eq!(run(&c, &o, "64000", "50000", "0"), Ok(x("50000")));
    assert_eq!(
        run(&c, &o, "64000", "50000.0000001", "0"),
        Err(RefusalReason::OrderTooLarge)
    );
}

#[test]
fn spec_leverage_limit_and_none_is_one() {
    // SPEC-RB-16, §56.3
    let mut c = case();
    assert!(decide(&c, "linear:BTCUSDT", "0.1", "64000", Some("3"), "0").is_ok());
    assert_eq!(
        decide(&c, "linear:BTCUSDT", "0.1", "64000", Some("3.01"), "0"),
        Err(RefusalReason::LeverageTooHigh)
    );
    c.rb.defaults.max_leverage = Some(d("0.5"));
    // FORMATS §71.152: no leverage in the order is no leverage check (formerly "None = 1×").
    assert!(
        decide(&c, "linear:BTCUSDT", "0.1", "64000", None, "0").is_ok(),
        "no leverage: unchecked"
    );
    assert!(is_malformed(&decide(
        &c,
        "linear:BTCUSDT",
        "0.1",
        "64000",
        Some("0"),
        "0"
    )));
}

#[test]
fn spec_price_must_be_inside_the_band() {
    // SPEC-RB-17: [63 040, 64 960] inclusive
    let c = case();
    for p in ["63040", "64960", "64000"] {
        assert!(
            decide(&c, "linear:BTCUSDT", "0.1", p, None, "0").is_ok(),
            "{p}"
        );
    }
    for p in ["63039.99", "64960.01", "1"] {
        assert_eq!(
            decide(&c, "linear:BTCUSDT", "0.1", p, None, "0"),
            Err(RefusalReason::PriceOutsideBand),
            "{p}"
        );
    }
    let mut sell = order(&c, "linear:BTCUSDT", "0.1", Some("63039"), None);
    sell.side = Side::Sell;
    assert_eq!(
        run(&c, &sell, "64000", "6496", "0"),
        Err(RefusalReason::PriceOutsideBand),
        "the band is two-sided"
    );
}

#[test]
fn spec_daily_turnover_is_a_subtraction() {
    // SPEC-RB-18, §61.6: notional ≤ cap − turnover; a negative remainder refuses
    let c = case();
    let o = order(&c, "linear:BTCUSDT", "0.1", Some("64000"), None);
    assert!(
        run(&c, &o, "64000", "6496", "493504").is_ok(),
        "reaching the cap exactly"
    );
    assert_eq!(
        run(&c, &o, "64000", "6496", "493504.01"),
        Err(RefusalReason::DailyTurnoverExceeded)
    );
    assert_eq!(
        run(&c, &o, "64000", "6496", "600000"),
        Err(RefusalReason::DailyTurnoverExceeded),
        "already over"
    );
    // Near the top of the range: `turnover + notional` would overflow, the subtraction cannot.
    let mut c2 = case();
    c2.rb.defaults.daily_turnover_usd = Some(d("79228162514264337593543950335"));
    c2.rb.defaults.max_order_notional_usd = Some(d("79228162514264337593543950335"));
    let big = "79228162514264337593543950000";
    assert_eq!(
        run(&c2, &o, "64000", big, big),
        Err(RefusalReason::DailyTurnoverExceeded)
    );
    assert!(run(&c2, &o, "64000", "335", big).is_ok());
}

/// A reduce-only order passes the market list and the size and turnover limits, not the band. Without the flag
/// the same order is refused by each.
#[test]
fn a_reduce_only_order_meets_the_band_only() {
    let c = case();
    for (symbol, leverage, notional, used, refusal) in [
        (
            "linear:SOLUSDT",
            None,
            "6400",
            "0",
            RefusalReason::MarketNotAllowed,
        ),
        (
            "linear:BTCUSDT",
            None,
            "50000.01",
            "0",
            RefusalReason::OrderTooLarge,
        ),
        (
            "linear:BTCUSDT",
            None,
            "6400",
            "493600.01",
            RefusalReason::DailyTurnoverExceeded,
        ),
    ] {
        let mut o = order(&c, symbol, "0.1", Some("64000"), leverage);
        assert_eq!(run(&c, &o, "64000", notional, used), Err(refusal.clone()));
        o.reduce_only = true;
        assert_eq!(
            run(&c, &o, "64000", notional, used),
            Ok(x(notional)),
            "{refusal:?}"
        );
        for price in ["63039.99", "64960.01"] {
            o.price = Some(d(price));
            assert_eq!(
                run(&c, &o, "64000", notional, used),
                Err(RefusalReason::PriceOutsideBand),
                "{refusal:?}"
            );
        }
    }
    // Nothing needs to be known about today's turnover.
    let mut o = order(&c, "linear:BTCUSDT", "0.1", Some("64000"), None);
    assert_eq!(daily_cap_for(&c.rb, &o), Ok(Some(x("500000"))));
    assert_eq!(
        run_uncounted(&c, &o, "6400"),
        Err(RefusalReason::TurnoverNotYetCounted)
    );
    o.reduce_only = true;
    assert_eq!(daily_cap_for(&c.rb, &o), Ok(None));
    assert_eq!(run_uncounted(&c, &o, "6400"), Ok(x("6400")));
}

/// Naming a leverage sets it at the exchange, and it stays there: no order may name one above the limit, reduce-only or
/// not, in any category whose adapter sets it.
#[test]
fn no_order_names_a_leverage_above_the_limit() {
    let mut c = case();
    c.rb.defaults.markets = None;
    for (exchange, symbol) in [
        (Exchange::Bybit, "linear:BTCUSDT"),
        (Exchange::Bybit, "inverse:BTCUSD"),
        (Exchange::Binance, "usdm:BTCUSDT"),
        (Exchange::Okx, "swap:BTC-USDT-SWAP"),
        (Exchange::Okx, "future:BTC-USDT-270326"),
    ] {
        for reduce_only in [false, true] {
            let mut o = order(&c, symbol, "0.1", Some("64000"), Some("100"));
            o.exchange = exchange;
            o.reduce_only = reduce_only;
            assert_eq!(
                run(&c, &o, "64000", "6400", "0"),
                Err(RefusalReason::LeverageTooHigh),
                "{symbol}, reduce-only {reduce_only}"
            );
            o.leverage = Some(d("3"));
            assert_eq!(run(&c, &o, "64000", "6400", "0"), Ok(x("6400")), "{symbol}");
        }
    }
}

/// Spot has no reduce-only flag at any exchange: there it lifts no limit.
#[test]
fn reduce_only_lifts_nothing_on_spot() {
    let mut c = case();
    c.rb.defaults.markets = Some(vec!["spot:BTCUSDT".into()]);
    let mut o = order(&c, "spot:BTCUSDT", "0.1", Some("64000"), None);
    o.reduce_only = true;
    assert_eq!(daily_cap_for(&c.rb, &o), Ok(Some(x("500000"))));
    assert_eq!(
        run(&c, &o, "64000", "50000.01", "0"),
        Err(RefusalReason::OrderTooLarge)
    );
    assert_eq!(
        run(&c, &o, "64000", "6400", "493600.01"),
        Err(RefusalReason::DailyTurnoverExceeded)
    );
    o.symbol = "spot:ETHUSDT".into();
    assert_eq!(
        run(&c, &o, "64000", "6400", "0"),
        Err(RefusalReason::MarketNotAllowed)
    );
}

/// The leverage limit is for futures: a spot order that names one is not held against it.
#[test]
fn the_leverage_limit_is_not_for_spot() {
    let mut c = case();
    c.rb.defaults.markets = None;
    let o = |symbol| order(&case(), symbol, "0.1", Some("64000"), Some("5"));
    assert_eq!(
        run(&c, &o("spot:BTCUSDT"), "64000", "6400", "0"),
        Ok(x("6400"))
    );
    for symbol in ["linear:BTCUSDT", "inverse:BTCUSD"] {
        assert_eq!(
            run(&c, &o(symbol), "64000", "6400", "0"),
            Err(RefusalReason::LeverageTooHigh),
            "{symbol}"
        );
    }
}

/// The one price an order is judged at, by kind, and what the band does with it.
#[test]
fn the_risk_price_of_each_order_kind() {
    let c = case(); // the band at 64 000 is [63 040, 64 960]
    let with = |price: Option<&str>, trigger: Option<&str>| {
        let mut o = order(&c, "linear:BTCUSDT", "0.1", price, None);
        o.trigger = trigger.map(|p| pb_formats::order::Trigger {
            price: d(p),
            direction: None,
        });
        // Far outside the band, and never looked at.
        o.take_profit = Some(d("90000"));
        o.stop_loss = Some(d("10000"));
        o
    };
    let outside = Err(RefusalReason::PriceOutsideBand);
    let ok = Ok(x("6400"));
    for (why, price, trigger, risk, want) in [
        ("market", None, None, None, &ok),
        ("limit inside", Some("64960"), None, Some("64960"), &ok),
        (
            "limit outside",
            Some("64961"),
            None,
            Some("64961"),
            &outside,
        ),
        (
            "stop-market inside",
            None,
            Some("63040"),
            Some("63040"),
            &ok,
        ),
        (
            "stop-market below",
            None,
            Some("63039"),
            Some("63039"),
            &outside,
        ),
        (
            "stop-market above",
            None,
            Some("64961"),
            Some("64961"),
            &outside,
        ),
        (
            "stop-limit, only its trigger outside",
            Some("64000"),
            Some("70000"),
            Some("64000"),
            &ok,
        ),
        (
            "stop-limit, only its limit outside",
            Some("70000"),
            Some("64000"),
            Some("70000"),
            &outside,
        ),
    ] {
        let mut o = with(price, trigger);
        assert_eq!(risk_price(&o), risk.map(d).as_ref(), "{why}");
        for reduce_only in [false, true] {
            o.reduce_only = reduce_only;
            assert_eq!(
                &run(&c, &o, "64000", "6400", "0"),
                want,
                "{why}, reduce-only {reduce_only}"
            );
        }
    }
    for bad in ["0", "-1", "6.4e4"] {
        assert!(
            is_malformed(&run(&c, &with(None, Some(bad)), "64000", "6400", "0")),
            "trigger {bad}"
        );
    }
}

/// An amended order is checked like a new limit order: its whole value against what is left of the daily cap.
#[test]
fn an_amended_order_counts_in_full_at_the_edge_of_the_daily_cap() {
    let c = case();
    let mut a = order(&c, "linear:BTCUSDT", "0.1", Some("64000"), None);
    a.change = Some(pb_formats::order::OrderChange {
        action: pb_formats::order::ChangeAction::Amend,
        exchange_order_id: "ex-1".into(),
        kind: pb_formats::order::OrderIdKind::Order,
    });
    assert_eq!(run(&c, &a, "64000", "6400", "493600"), Ok(x("6400")));
    assert_eq!(
        run(&c, &a, "64000", "6400", "493600.01"),
        Err(RefusalReason::DailyTurnoverExceeded)
    );
    a.price = Some(d("64961"));
    assert_eq!(
        run(&c, &a, "64000", "6400", "0"),
        Err(RefusalReason::PriceOutsideBand)
    );
}

#[test]
fn spec_per_account_rules_replace_the_defaults() {
    // SPEC-RB-19
    let mut c = case();
    let mut strict = rules();
    strict.max_order_notional_usd = Some(d("1000"));
    strict.markets = Some(vec!["linear:ETHUSDT".into()]);
    c.rb.accounts.insert(c.account.key_ref.0.clone(), strict);
    assert_eq!(
        decide(&c, "linear:BTCUSDT", "0.01", "64000", None, "0"),
        Err(RefusalReason::MarketNotAllowed)
    );
    let eth = order(&c, "linear:ETHUSDT", "1", Some("3000"), None);
    assert_eq!(
        run(&c, &eth, "3000", "3045", "0"),
        Err(RefusalReason::OrderTooLarge)
    );
    let mut loose = rules();
    loose.max_leverage = Some(d("10"));
    c.rb.accounts.insert(c.account.key_ref.0.clone(), loose);
    assert!(
        decide(&c, "linear:BTCUSDT", "0.1", "64000", Some("5"), "0").is_ok(),
        "looser account rule wins"
    );
}

#[test]
fn band_edges_are_exact_and_the_size_limit_takes_the_value_given() {
    // SPEC-ORD-12/16, §57.5, §61.5
    let b = band(x("64000"), 150).unwrap();
    assert_eq!((b.lower, b.upper), (x("63040"), x("64960")));
    let b = band(x("64000.3"), 150).unwrap(); // [63 040.2955, 64 960.3045]
    assert_eq!((b.lower, b.upper), (x("63040.2955"), x("64960.3045")));
    let c = case();
    let mut sell = order(&c, "linear:BTCUSDT", "0.77", Some("64000"), None);
    sell.side = Side::Sell;
    assert_eq!(
        run(&c, &sell, "64000", "50019.2", "0"),
        Err(RefusalReason::OrderTooLarge)
    );
    sell.qty = d("0.76");
    assert!(run(&c, &sell, "64000", "49369.6", "0").is_ok());
    // A market sell, with no band, is checked with the notional at the reference: 0.79 and 0.78 × 64 000.
    let mut c = case();
    c.rb.defaults.price_band_bps = None;
    let mut sell = order(&c, "linear:BTCUSDT", "0.79", None, None);
    sell.side = Side::Sell;
    assert_eq!(
        run(&c, &sell, "64000", "50560", "0"),
        Err(RefusalReason::OrderTooLarge)
    );
    sell.qty = d("0.78");
    assert!(run(&c, &sell, "64000", "49920", "0").is_ok());
}

#[test]
fn spec_box_limits_uses_the_adapters_notional() {
    // SPEC-ORD-16: an inverse perpetual's 10 USD is what counts
    let c = case();
    let mut c2 = case();
    c2.rb.defaults.markets = Some(vec!["inverse:BTCUSD".into()]);
    c2.rb.defaults.price_band_bps = None;
    let o = order(&c, "inverse:BTCUSD", "10", None, None);
    assert_eq!(run(&c2, &o, "64000", "10", "0"), Ok(x("10")));
    assert_eq!(
        run(&c2, &o, "64000", "50001", "0"),
        Err(RefusalReason::OrderTooLarge)
    );
}

#[test]
fn spec_malformed_inputs_are_refused() {
    // SPEC-RB-15, §56.1, §40.2
    let c = case();
    for (qty, price) in [
        ("0", "64000"),
        ("-0.1", "64000"),
        ("0.1", "0"),
        ("0.1", "-64000"),
        ("1e3", "64000"),
        ("0.1", "6.4e4"),
    ] {
        assert!(
            is_malformed(&run(
                &c,
                &order(&c, "linear:BTCUSDT", qty, Some(price), None),
                "64000",
                "6496",
                "0"
            )),
            "{qty} at {price}"
        );
    }
    let o = order(&c, "linear:BTCUSDT", "0.1", Some("64000"), None);
    for n in ["0", "-1", "1.5.2", ""] {
        assert!(is_malformed(&run(&c, &o, "64000", n, "0")), "notional {n}");
    }
    assert!(is_malformed(&run(&c, &o, "0", "6496", "0")), "reference 0");
    let mut m = o.clone();
    m.order_type = OrderType::Market;
    assert!(
        is_malformed(&run(&c, &m, "64000", "6496", "0")),
        "market with a price"
    );
    let mut l = o.clone();
    l.price = None;
    assert!(
        is_malformed(&run(&c, &l, "64000", "6496", "0")),
        "limit without a price"
    );
    for rid in [
        uuid_v7(T0 - DAY - 1, 1),          // before 00:00 UTC yesterday
        uuid_v7(NOON + 5 * MINUTE + 1, 1), // beyond now + 5 min
        uuid_v7(NOON, 1).to_uppercase(),
        uuid_v7(NOON, 1).replace('-', ""),
        uuid_v7(NOON, 1).replacen("-7", "-4", 1),
    ] {
        let mut r = o.clone();
        r.request_id = rid.clone();
        assert!(is_malformed(&run(&c, &r, "64000", "6496", "0")), "{rid}");
    }
    let mut r = o.clone();
    r.request_id = uuid_v7(T0 - DAY, 1);
    assert!(
        run(&c, &r, "64000", "6496", "0").is_ok(),
        "00:00 UTC yesterday is inside"
    );
}

// ---------------------------------------------------------------- the index

fn record(c: &Case, o: &OrderRequest, at: UnixMillis, seq: u64, decision: Decision) -> BoxRecord {
    BoxRecord {
        v: FORMAT_VERSION,
        at,
        // In these tests records with seq >= 100 are signed by a switched-off version.
        box_pcr0: if seq >= 100 { "off-pcr0" } else { "pcr0" }.into(),
        boot_id: B64u::encode(&[7; 16]),
        seq,
        record_key_id: Hash32::of(b"rk"),
        tenant: Some(c.account.tenant.clone()),
        identity: None,
        body: RecordBody::OrderDecision {
            request_id: o.request_id.clone(),
            tenant: o.tenant.clone(),
            key_ref: o.key_ref.clone(),
            symbol: o.symbol.clone(),
            rulebook_version: o.rulebook_version_seen,
            order_hash: canonical_hash(o).unwrap(),
            decision,
            change: None,
        },
        sig: B64u(String::new()),
    }
}

fn approved(n: &str) -> Decision {
    Decision::Approved { notional_usd: d(n) }
}
fn refused() -> Decision {
    Decision::Refused {
        refusal: RefusalReason::KmsUnavailable,
    }
}

/// A sent, B approved then refused, C approved twice, D refused by the checks, E approved
/// yesterday, F approved at 00:00.
fn day(c: &Case) -> (Vec<BoxRecord>, Vec<OrderRequest>) {
    let at = [
        T0 + 3_600_000,
        T0 + 3_700_000,
        T0 + 3_800_000,
        T0 + 3_900_000,
        T0 - MINUTE,
        T0,
    ];
    let o: Vec<_> = at
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let mut o = order(c, "linear:BTCUSDT", "0.01", Some("64000"), None);
            o.request_id = uuid_v7(*t, i as u64);
            o
        })
        .collect();
    let r = vec![
        record(c, &o[0], at[0], 1, approved("1000")),
        record(
            c,
            &o[0],
            at[0] + 1000,
            2,
            Decision::Sent {
                exchange_order_id: "X-A".into(),
            },
        ),
        record(c, &o[1], at[1], 3, approved("2000")),
        record(c, &o[1], at[1] + 1000, 4, refused()),
        record(c, &o[2], at[2], 5, approved("500")),
        record(c, &o[2], at[2] + 500, 6, approved("500")),
        record(
            c,
            &o[3],
            at[3],
            7,
            Decision::Refused {
                refusal: RefusalReason::MarketNotAllowed,
            },
        ),
        record(c, &o[4], at[4], 8, approved("300")),
        record(c, &o[5], at[5], 9, approved("400")),
    ];
    (r, o)
}

fn page(
    records: Vec<BoxRecord>,
    cursor: Option<&str>,
) -> Result<VerifiedPage<Rc<BoxRecord>>, String> {
    Ok(VerifiedPage {
        records: records.into_iter().map(Rc::new).collect(),
        next_cursor: cursor.map(String::from),
    })
}

fn active(_: &str) -> bool {
    false
}

/// The switch state in these tests: the version that signed seq >= 100 records is switched off.
fn off_pcr0(p: &str) -> bool {
    p == "off-pcr0"
}

/// (pages, switch state, account, fills, now).
fn rebuild_v(
    pages: &[Result<VerifiedPage<Rc<BoxRecord>>, String>],
    off: impl Fn(&str) -> bool,
    account: &Account,
    fills: &[ExchangeOrder],
    now: UnixMillis,
) -> Result<AccountIndex, RefusalReason> {
    rebuild_verified(pages, account, fills, &NoHistory(off), now)
}

fn turnover_v(
    records: &[Rc<BoxRecord>],
    off: impl Fn(&str) -> bool,
    account: &Account,
    now: UnixMillis,
) -> Result<D, RefusalReason> {
    turnover_today(records, &NoHistory(off), account, now)
}

#[test]
fn spec_turnover_is_approved_minus_later_refusals_once_per_request_in_the_utc_day() {
    // SPEC-ORD-7, SPEC-RB-18: A 1000 + C 500 + F 400
    let c = case();
    let (records, _) = day(&c);
    let boxed: Vec<_> = records.iter().cloned().map(Rc::new).collect();
    assert_eq!(turnover_v(&boxed, active, &c.account, NOON), Ok(x("1900")));
    let mut rev = boxed.clone();
    rev.reverse();
    assert_eq!(
        turnover_v(&rev, active, &c.account, NOON),
        Ok(x("1900")),
        "ledger order doesn't matter"
    );
    assert_eq!(
        turnover_v(&boxed, active, &c.account, T0 + DAY),
        Ok(x("0")),
        "next UTC day"
    );
}

#[test]
fn spec_the_index_needs_every_page() {
    // SPEC-ORD-15/6/17, §40.3–40.4
    let c = case();
    let (records, orders) = day(&c);
    let (first, rest) = records.split_at(4);
    let pages = vec![page(first.to_vec(), Some("p2")), page(rest.to_vec(), None)];
    let idx = rebuild_v(&pages, active, &c.account, &[], NOON).unwrap();
    assert_eq!(
        idx.turnover_today(NOON, &NoHistory(off_pcr0)),
        Ok(x("1900"))
    );
    assert_eq!(idx.request_ids().count(), 6);
    let e = |i: usize| {
        idx.get(&orders[i].request_id, &NoHistory(off_pcr0))
            .unwrap()
    };
    assert!(matches!(e(0).decision, Decision::Sent { .. }));
    assert!(
        matches!(e(1).decision, Decision::Refused { .. }),
        "newest wins"
    );
    assert!(matches!(e(2).decision, Decision::Approved { .. }));
    assert!(matches!(e(3).decision, Decision::Refused { .. }));
    assert!(
        matches!(e(4).decision, Decision::Approved { .. }),
        "yesterday is in the window"
    );
    for (i, o) in orders.iter().enumerate() {
        assert_eq!(e(i).order_hash, canonical_hash(o).unwrap());
        assert_eq!(e(i).symbol, o.symbol);
        assert_eq!(e(i).rulebook_version, 1);
    }
    let nc = Err(RefusalReason::TurnoverNotYetCounted);
    assert_eq!(
        rebuild_v(
            &[page(first.to_vec(), Some("p2"))],
            active,
            &c.account,
            &[],
            NOON
        ),
        nc,
        "truncated"
    );
    assert_eq!(
        rebuild_v(
            &[page(first.to_vec(), Some("p2")), Err("timeout".into())],
            active,
            &c.account,
            &[],
            NOON
        ),
        nc,
        "failed page"
    );
    assert_eq!(
        rebuild_v(
            &[page(first.to_vec(), None), page(rest.to_vec(), None)],
            active,
            &c.account,
            &[],
            NOON
        ),
        nc,
        "a page after the last"
    );
    assert_eq!(
        rebuild_v(&[], active, &c.account, &[], NOON),
        nc,
        "no page at all"
    );
    assert!(
        rebuild_v(&[page(vec![], None)], active, &c.account, &[], NOON).is_ok(),
        "an empty account"
    );
}

#[test]
fn spec_records_of_another_account_or_kind_fail_closed() {
    let c = case();
    let (mut records, orders) = day(&c);
    let nc = Err(RefusalReason::TurnoverNotYetCounted);
    let mut other = case();
    other.account.key_ref = Hash32::of(b"other key");
    let mut o = orders[0].clone();
    o.key_ref = other.account.key_ref.clone();
    records.push(record(&c, &o, NOON - 1, 10, approved("1")));
    assert_eq!(
        rebuild_v(
            &[page(records.clone(), None)],
            active,
            &c.account,
            &[],
            NOON
        ),
        nc
    );
    // The same request_id under another order.
    let (mut records, orders) = day(&c);
    let mut o = orders[0].clone();
    o.qty = d("5");
    records.push(record(&c, &o, NOON - 1, 10, approved("1")));
    assert_eq!(
        rebuild_v(&[page(records, None)], active, &c.account, &[], NOON),
        nc
    );
    // A non-UUIDv7 request_id, or a negative approved notional.
    let (mut records, orders) = day(&c);
    let mut o = orders[0].clone();
    o.request_id = "not-a-uuid".into();
    records.push(record(&c, &o, NOON - 1, 10, approved("1")));
    assert_eq!(
        rebuild_v(&[page(records, None)], active, &c.account, &[], NOON),
        nc
    );
    let (mut records, orders) = day(&c);
    records.push(record(&c, &orders[3], NOON - 1, 10, approved("-1")));
    assert_eq!(
        rebuild_v(&[page(records, None)], active, &c.account, &[], NOON),
        nc
    );
}

#[test]
fn spec_a_box_tagged_exchange_order_without_a_record_stops_the_account() {
    // SPEC-BOX-12, §13.12
    let c = case();
    let (records, orders) = day(&c);
    let pages = vec![page(records, None)];
    let hex = |r: &str| r.replace('-', "");
    let ok = [
        ExchangeOrder {
            client_order_id: hex(&orders[0].request_id),
        },
        ExchangeOrder {
            client_order_id: "my-manual-trade-17".into(),
        },
    ];
    assert!(rebuild_v(&pages, active, &c.account, &ok, NOON).is_ok());
    let ghost = uuid_v7(NOON - MINUTE, 99);
    for id in [hex(&ghost), ghost.clone(), hex(&ghost).to_uppercase()] {
        assert_eq!(
            rebuild_v(
                &pages,
                active,
                &c.account,
                &[ExchangeOrder {
                    client_order_id: id.clone()
                }],
                NOON
            ),
            Err(RefusalReason::TurnoverNotYetCounted),
            "{id}"
        );
    }
}

#[test]
fn unrecorded_fills_names_each_box_id_without_a_standing_approval() {
    let c = case();
    let (records, orders) = day(&c);
    let idx = rebuild_v(&[page(records, None)], active, &c.account, &[], NOON).unwrap();
    let off = NoHistory(active);
    let fill = |id: String| ExchangeOrder {
        client_order_id: id.replace('-', ""),
    };
    let (ghost, old) = (uuid_v7(NOON - MINUTE, 99), uuid_v7(T0 - 2 * DAY, 5));
    let fills = [
        fill(orders[0].request_id.clone()), // approved and sent
        fill(orders[1].request_id.clone()), // approved, then refused
        fill(ghost.clone()),
        fill(ghost.clone()),
        fill(old),
        fill(String::new()),
        fill("by hand 17".into()),
    ];
    let want = [orders[1].request_id.clone(), ghost].into();
    assert_eq!(idx.unrecorded_fills(&fills, &off, NOON), want);
    assert!(idx.stands(&orders[0].request_id, &off));
}

#[test]
fn the_symbols_of_an_index_are_those_of_its_valued_approvals() {
    let c = case();
    let o = |symbol: &str, n: u64| {
        let mut o = order(&c, symbol, "0.01", Some("64000"), None);
        o.request_id = uuid_v7(NOON - MINUTE, n);
        o
    };
    let sent = o("linear:BTCUSDT", 1);
    let taken_back = o("linear:ETHUSDT", 2);
    let cancel = o("linear:SOLUSDT", 3);
    let never = o("linear:XRPUSDT", 4);
    let t = NOON - MINUTE;
    let records = vec![
        record(&c, &sent, t, 1, approved("100")),
        record(&c, &taken_back, t, 2, approved("100")),
        record(&c, &taken_back, t + 1, 3, refused()),
        record(&c, &cancel, t, 4, approved("0")),
        record(&c, &never, t, 5, refused()),
    ];
    let idx = rebuild_v(&[page(records, None)], active, &c.account, &[], NOON).unwrap();
    let want = ["linear:BTCUSDT", "linear:ETHUSDT"].map(String::from);
    assert_eq!(idx.symbols(), want.into());
}

#[test]
fn an_index_covers_another_only_with_all_its_approvals_in_the_window() {
    let c = case();
    let (records, _) = day(&c);
    let off = NoHistory(active);
    let read = |r: Vec<BoxRecord>| rebuild_v(&[page(r, None)], active, &c.account, &[], NOON);
    let all = read(records).unwrap();
    let none = read(vec![]).unwrap();
    assert!(all.covers(&all, &off, NOON));
    assert!(all.covers(&none, &off, NOON));
    assert!(!none.covers(&all, &off, NOON), "approvals are missing");
    assert!(none.covers(&all, &off, NOON + 2 * DAY), "all have aged out");
}

#[test]
fn spec_switched_off_versions_records_only_restrict() {
    // §61.4: their approvals count, their request_ids stay, their refusals never reduce
    let c = case();
    let (records, orders) = day(&c);
    let off = off_pcr0;
    let mut extra = records.clone();
    // A: an approved-then-sent order "refused" by a switched-off version.
    extra.push(record(&c, &orders[0], NOON - 2, 100, refused()));
    // G: approved only by a switched-off version, then refused by an active one.
    let mut g = orders[0].clone();
    g.request_id = uuid_v7(T0 + 5_000_000, 50);
    extra.push(record(&c, &g, T0 + 5_000_000, 101, approved("700")));
    extra.push(record(&c, &g, T0 + 5_000_001, 11, refused()));
    // H: only a switched-off refusal: still in the duplicate index.
    let mut h = orders[0].clone();
    h.request_id = uuid_v7(T0 + 6_000_000, 51);
    extra.push(record(&c, &h, T0 + 6_000_000, 102, refused()));
    let idx = rebuild_v(&[page(extra, None)], off, &c.account, &[], NOON).unwrap();
    assert_eq!(
        idx.turnover_today(NOON, &NoHistory(off_pcr0)),
        Ok(x("2600")),
        "1900 + A kept + G's 700"
    );
    assert!(
        matches!(
            idx.get(&orders[0].request_id, &NoHistory(off_pcr0))
                .unwrap()
                .decision,
            Decision::Sent { .. }
        ),
        "A's answer unchanged"
    );
    assert!(idx.get(&h.request_id, &NoHistory(off_pcr0)).is_some());
    // The same records from active versions: A's refusal would subtract.
    let all_active = rebuild_v(&[page(records, None)], active, &c.account, &[], NOON).unwrap();
    assert_eq!(
        all_active.turnover_today(NOON, &NoHistory(off_pcr0)),
        Ok(x("1900"))
    );
}

#[test]
fn spec_lookup_apply_and_prune() {
    // §40.1, §23.5
    let c = case();
    let (records, orders) = day(&c);
    let mut idx = rebuild_v(&[page(records, None)], active, &c.account, &[], NOON).unwrap();
    let h = canonical_hash(&orders[0]).unwrap();
    assert!(matches!(
        idx.lookup(&orders[0].request_id, &h, &NoHistory(off_pcr0)),
        Lookup::Repeat(_)
    ));
    assert_eq!(
        idx.lookup(
            &orders[0].request_id,
            &Hash32::of(b"x"),
            &NoHistory(off_pcr0)
        ),
        Lookup::Conflict
    );
    let new = order(&c, "linear:BTCUSDT", "0.1", Some("64000"), None);
    let nh = canonical_hash(&new).unwrap();
    assert_eq!(
        idx.lookup(&new.request_id, &nh, &NoHistory(off_pcr0)),
        Lookup::New
    );
    let entry = |dec| IndexEntry {
        decision: dec,
        order_hash: nh.clone(),
        rulebook_version: 1,
        symbol: new.symbol.clone(),
    };
    idx.apply(&new.request_id, entry(approved("6496")), "pcr0", NOON)
        .unwrap();
    assert_eq!(
        idx.turnover_today(NOON, &NoHistory(off_pcr0)),
        Ok(x("8396"))
    );
    idx.apply(&new.request_id, entry(refused()), "pcr0", NOON)
        .unwrap();
    assert_eq!(
        idx.turnover_today(NOON, &NoHistory(off_pcr0)),
        Ok(x("1900")),
        "KMS down after approval: no longer counted"
    );
    // An approved request stays through the day it was loaded (it may turn out to be a
    // switched-off one, §67.10); then it goes with everything else older than yesterday.
    idx.prune(T0 + DAY + 1);
    assert!(
        idx.get(&orders[4].request_id, &NoHistory(off_pcr0))
            .is_some(),
        "E was loaded today"
    );
    assert!(idx
        .get(&orders[0].request_id, &NoHistory(off_pcr0))
        .is_some());
    idx.prune(T0 + 2 * DAY + 1);
    assert!(
        idx.get(&orders[4].request_id, &NoHistory(off_pcr0))
            .is_none(),
        "E is gone once its load day leaves the window"
    );
}

/// Fails every page when `fail`; marks records with seq >= 100 as switched off.
#[derive(Default)]
struct FakeVerifier {
    fail: bool,
    /// The switch-state generation; bumped after the first page when `flip_mid_read`.
    generation: u64,
    flip_mid_read: bool,
    snapshots: Vec<u64>,
}
impl PageVerifier for FakeVerifier {
    fn signer_pcr0(&self, r: &Rc<BoxRecord>) -> String {
        r.box_pcr0.clone()
    }
    type Verified = Rc<BoxRecord>;
    type Snapshot = u64;
    fn snapshot(&mut self) -> Result<u64, String> {
        Ok(self.generation)
    }
    fn unchanged(&self, s: &u64) -> bool {
        *s == self.generation
    }
    fn verify(
        &mut self,
        snapshot: &u64,
        page: &BoxOrdersResponse,
    ) -> Result<Vec<Rc<BoxRecord>>, String> {
        self.snapshots.push(*snapshot);
        if self.flip_mid_read {
            self.generation += 1;
        }
        if self.fail {
            return Err("signer not activated".into());
        }
        Ok(page
            .records
            .iter()
            .map(|o| Rc::new(o.record.clone()))
            .collect())
    }
}

#[test]
fn spec_rebuild_goes_through_the_page_verifier() {
    // §56.2: only verified records count; an unverifiable page → TurnoverNotYetCounted
    let c = case();
    let (records, orders) = day(&c);
    let mut refusal = records.clone();
    refusal.push(record(&c, &orders[0], NOON - 2, 100, refused()));
    let mk = |records: Vec<BoxRecord>| BoxOrdersResponse {
        v: FORMAT_VERSION,
        signers: vec![],
        records: rows(records),
        next_cursor: None,
    };
    let idx = rebuild(
        &mut FakeVerifier::default(),
        &c.account,
        &[Ok(mk(refusal))],
        &[],
        &NoHistory(off_pcr0),
        NOON,
    )
    .unwrap();
    assert_eq!(
        idx.turnover_today(NOON, &NoHistory(off_pcr0)),
        Ok(x("1900")),
        "the port's switched-off flag is honoured"
    );
    assert_eq!(
        rebuild(
            &mut FakeVerifier {
                fail: true,
                ..Default::default()
            },
            &c.account,
            &[Ok(mk(records))],
            &[],
            &NoHistory(off_pcr0),
            NOON
        ),
        Err(RefusalReason::TurnoverNotYetCounted)
    );
    assert_eq!(
        rebuild(
            &mut FakeVerifier::default(),
            &c.account,
            &[Err("unreachable".into())],
            &[],
            &NoHistory(off_pcr0),
            NOON
        ),
        Err(RefusalReason::TurnoverNotYetCounted)
    );
}

#[test]
fn spec_all_pages_use_one_snapshot() {
    // §61.9: one freshness snapshot across an account's pages; a change mid-read fails the load
    let c = case();
    let (records, _) = day(&c);
    let (first, rest) = records.split_at(4);
    let mk = |r: &[BoxRecord], cur: Option<&str>| {
        Ok(BoxOrdersResponse {
            v: FORMAT_VERSION,
            signers: vec![],
            records: rows(r.to_vec()),
            next_cursor: cur.map(String::from),
        })
    };
    let pages = [mk(first, Some("p2")), mk(rest, None)];
    let mut v = FakeVerifier {
        generation: 7,
        ..Default::default()
    };
    assert!(rebuild(&mut v, &c.account, &pages, &[], &NoHistory(off_pcr0), NOON).is_ok());
    assert_eq!(
        v.snapshots,
        vec![7, 7],
        "both pages under the same snapshot"
    );
    let mut v = FakeVerifier {
        flip_mid_read: true,
        ..Default::default()
    };
    assert_eq!(
        rebuild(&mut v, &c.account, &pages, &[], &NoHistory(off_pcr0), NOON),
        Err(RefusalReason::TurnoverNotYetCounted)
    );
}

#[test]
fn spec_repeated_records_count_once() {
    // §61.9: a ledger may repeat a valid record within or across pages
    let c = case();
    let (records, orders) = day(&c);
    let mut twice = records.clone();
    twice.extend(records.iter().cloned());
    let idx = rebuild_v(
        &[page(records.clone(), Some("p2")), page(twice, None)],
        active,
        &c.account,
        &[],
        NOON,
    )
    .unwrap();
    assert_eq!(
        idx.turnover_today(NOON, &NoHistory(off_pcr0)),
        Ok(x("1900"))
    );
    assert!(matches!(
        idx.get(&orders[1].request_id, &NoHistory(off_pcr0))
            .unwrap()
            .decision,
        Decision::Refused { .. }
    ));
    // Two different records in one (boot, seq) slot: not a box's ledger.
    let mut forked = records.clone();
    forked.push(record(&c, &orders[3], NOON - 5, 1, approved("1")));
    assert_eq!(
        rebuild_v(&[page(forked, None)], active, &c.account, &[], NOON),
        Err(RefusalReason::TurnoverNotYetCounted)
    );
}

// ---------------------------------------------------------------- review regressions

#[test]
fn spec_turnover_counts_in_the_day_of_the_decision_not_the_request_id() {
    // §13.12/§40.2: a request_id may be timed back to 00:00 UTC yesterday; turnover still counts
    // on the day the box approved it (trusted now), so yesterday-timed ids cannot skip the cap.
    let c = case();
    let mut idx = AccountIndex::new(c.account.clone());
    for i in 0..10u64 {
        let mut o = order(&c, "linear:BTCUSDT", "0.1", Some("64000"), None);
        o.request_id = uuid_v7(T0 - DAY + i as i64, i);
        let e = IndexEntry {
            decision: approved("50000"),
            order_hash: canonical_hash(&o).unwrap(),
            rulebook_version: 1,
            symbol: o.symbol.clone(),
        };
        idx.apply(&o.request_id, e, "pcr0", NOON).unwrap();
    }
    assert_eq!(
        idx.turnover_today(NOON, &NoHistory(off_pcr0)),
        Ok(x("500000"))
    );
    let o = order(&c, "linear:BTCUSDT", "0.1", Some("64000"), None);
    assert_eq!(
        run(
            &c,
            &o,
            "64000",
            "6496",
            &idx.turnover_today(NOON, &NoHistory(off_pcr0))
                .unwrap()
                .to_string()
        ),
        Err(RefusalReason::DailyTurnoverExceeded)
    );
    // The same through a rebuild: the record's `at` decides.
    let (_, orders) = day(&c);
    let mut y = orders[4].clone(); // request_id timed yesterday
    y.request_id = uuid_v7(T0 - MINUTE, 77);
    let recs = vec![record(&c, &y, NOON - 1000, 1, approved("1000"))];
    let idx = rebuild_v(&[page(recs.clone(), None)], active, &c.account, &[], NOON).unwrap();
    assert_eq!(
        idx.turnover_today(NOON, &NoHistory(off_pcr0)),
        Ok(x("1000"))
    );
    // A switched-off version may backdate its `at`: it counts in either day (§61.4).
    let mut z = orders[4].clone();
    z.request_id = uuid_v7(NOON - 5000, 78);
    let recs = vec![record(&c, &z, T0 - DAY / 2, 100, approved("700"))];
    let idx = rebuild_v(&[page(recs, None)], off_pcr0, &c.account, &[], NOON).unwrap();
    assert_eq!(idx.turnover_today(NOON, &NoHistory(off_pcr0)), Ok(x("700")));
}

#[test]
fn spec_a_placed_order_always_counts() {
    // A ledger withholding `approved` but returning `sent` (or the exchange showing an order the
    // records say was refused) fails closed; approved → refused → sent counts again.
    let c = case();
    let (_, orders) = day(&c);
    let o = &orders[0];
    let nc = Err(RefusalReason::TurnoverNotYetCounted);
    let sent = Decision::Sent {
        exchange_order_id: "X".into(),
    };
    let only_sent = vec![record(&c, o, T0 + 3_600_000, 1, sent.clone())];
    assert_eq!(
        rebuild_v(&[page(only_sent, None)], active, &c.account, &[], NOON),
        nc
    );
    let back = vec![
        record(&c, o, T0 + 3_600_000, 1, approved("640")),
        record(&c, o, T0 + 3_600_001, 2, refused()),
        record(&c, o, T0 + 3_600_002, 3, sent),
    ];
    let idx = rebuild_v(&[page(back, None)], active, &c.account, &[], NOON).unwrap();
    assert_eq!(idx.turnover_today(NOON, &NoHistory(off_pcr0)), Ok(x("640")));
    // B approved then refused (KMS down), yet the exchange has it.
    let (records, orders) = day(&c);
    let placed = [ExchangeOrder {
        client_order_id: orders[1].request_id.replace('-', ""),
    }];
    assert_eq!(
        rebuild_v(
            &[page(records.clone(), None)],
            active,
            &c.account,
            &placed,
            NOON
        ),
        nc
    );
    let refused_only = [ExchangeOrder {
        client_order_id: orders[3].request_id.replace('-', ""),
    }];
    assert_eq!(
        rebuild_v(
            &[page(records, None)],
            active,
            &c.account,
            &refused_only,
            NOON
        ),
        nc
    );
    // A live `sent` without `approved` is refused and leaves no entry.
    let mut idx = AccountIndex::new(c.account.clone());
    let e = IndexEntry {
        decision: Decision::Sent {
            exchange_order_id: "X".into(),
        },
        order_hash: canonical_hash(o).unwrap(),
        rulebook_version: 1,
        symbol: o.symbol.clone(),
    };
    assert_eq!(
        idx.apply(&o.request_id, e, "pcr0", NOON),
        Err(RefusalReason::TurnoverNotYetCounted)
    );
    assert!(idx.get(&o.request_id, &NoHistory(off_pcr0)).is_none());
}

#[test]
fn spec_old_resting_orders_and_rule_book_updates_do_not_stop_the_account() {
    let c = case();
    let (records, orders) = day(&c);
    // A GTC order placed two days ago, still open: outside the window, nothing to match.
    let old = [ExchangeOrder {
        client_order_id: uuid_v7(T0 - 2 * DAY, 5).replace('-', ""),
    }];
    assert!(rebuild_v(
        &[page(records.clone(), None)],
        active,
        &c.account,
        &old,
        NOON
    )
    .is_ok());
    // The box's rule-book version moved between two decisions of one request.
    let mut more = records;
    let mut r = record(&c, &orders[2], T0 + 3_800_900, 20, refused());
    if let RecordBody::OrderDecision {
        rulebook_version, ..
    } = &mut r.body
    {
        *rulebook_version = 2;
    }
    more.push(r);
    let idx = rebuild_v(&[page(more, None)], active, &c.account, &[], NOON).unwrap();
    assert_eq!(
        idx.turnover_today(NOON, &NoHistory(off_pcr0)),
        Ok(x("1400")),
        "C refused after its approval"
    );
}

#[test]
fn spec_61_4_switched_off_approvals_count_and_refusals_never_subtract() {
    // FORMATS §61.4, exactly: via switched_off(&rec), approved entries count and refused entries
    // never subtract; an active refusal does subtract.
    let c = case();
    let (_, orders) = day(&c);
    let o = &orders[0];
    let off = off_pcr0;
    let turnover = |recs: Vec<BoxRecord>| {
        rebuild_v(&[page(recs, None)], off, &c.account, &[], NOON)
            .unwrap()
            .turnover_today(NOON, &NoHistory(off_pcr0))
            .unwrap()
    };
    let t = T0 + 3_600_000;
    assert_eq!(
        turnover(vec![record(&c, o, t, 100, approved("700"))]),
        x("700"),
        "off approval counts"
    );
    assert_eq!(
        turnover(vec![
            record(&c, o, t, 1, approved("1000")),
            record(&c, o, t + 1, 100, refused())
        ]),
        x("1000"),
        "off refusal never subtracts"
    );
    assert_eq!(
        turnover(vec![
            record(&c, o, t, 1, approved("1000")),
            record(&c, o, t + 1, 2, refused())
        ]),
        x("0"),
        "an active refusal subtracts"
    );
    assert_eq!(
        turnover(vec![
            record(&c, o, t, 1, approved("1000")),
            record(&c, o, t + 1, 100, approved("700")),
            record(&c, o, t + 2, 2, refused()),
        ]),
        x("700"),
        "the active refusal removes the active amount only"
    );
    // An off approval after an active refusal counts but does not change the answer.
    let idx = rebuild_v(
        &[page(
            vec![
                record(
                    &c,
                    o,
                    t,
                    1,
                    Decision::Refused {
                        refusal: RefusalReason::OrderTooLarge,
                    },
                ),
                record(&c, o, t + 1, 100, approved("700")),
            ],
            None,
        )],
        off,
        &c.account,
        &[],
        NOON,
    )
    .unwrap();
    assert_eq!(idx.turnover_today(NOON, &NoHistory(off_pcr0)), Ok(x("700")));
    assert!(matches!(
        idx.get(&o.request_id, &NoHistory(off_pcr0))
            .unwrap()
            .decision,
        Decision::Refused { .. }
    ));
}

#[test]
fn spec_review_input_hardening() {
    // A reduce-only spot order is counted against the cap like any other.
    let mut c2 = case();
    c2.rb.defaults.markets = None;
    let mut s = order(&c2, "spot:BTCUSDT", "0.1", Some("64000"), None);
    s.reduce_only = true;
    assert_eq!(
        run(&c2, &s, "64000", "6496", "500000"),
        Err(RefusalReason::DailyTurnoverExceeded)
    );
    assert_eq!(run(&c2, &s, "64000", "6496", "0"), Ok(x("6496")));
    // Native symbols are plain.
    for bad in [
        "spot:BTCUSDT&category=option",
        "spot:BTC USDT",
        "spot:BTC%2FUSDT",
        "spot:BTC?x",
        &format!("spot:{}", "A".repeat(65)),
    ] {
        let o = order(&c2, bad, "0.1", Some("64000"), None);
        assert!(is_malformed(&run(&c2, &o, "64000", "6496", "0")), "{bad}");
    }
    // A band reaching zero has no lower price.
    let b = band(x("64000"), 10_000).unwrap();
    assert_eq!((b.lower, b.upper), (D::ZERO, x("128000")));
    let b = band(x("64000"), 9_999).unwrap();
    assert_eq!((b.lower, b.upper), (x("6.4"), x("127993.6")));
    // Exact products with trailing zeros are not refused for scale; negatives are not rounded.
    assert_eq!(
        exact::mul(x("0.10000000000000"), x("0.100000000000000")).unwrap(),
        x("0.01")
    );
    assert!(band(x("64.0000000000000000000000000"), 150).is_ok());
    assert!(exact::floor_to(x("-0.5"), x("1")).is_err());
}

#[test]
fn spec_switched_off_approvals_count_today_whatever_their_dates() {
    // Review advisory: a switched-off version backdating both its `at` and its request_id to
    // yesterday still counts in today's turnover (§61.4: only restrict).
    let c = case();
    let (_, orders) = day(&c);
    let mut o = orders[4].clone();
    o.request_id = uuid_v7(T0 - DAY / 2, 90);
    let recs = vec![record(&c, &o, T0 - DAY / 2, 100, approved("700"))];
    let off = off_pcr0;
    let idx = rebuild_v(&[page(recs.clone(), None)], off, &c.account, &[], NOON).unwrap();
    assert_eq!(idx.turnover_today(NOON, &NoHistory(off_pcr0)), Ok(x("700")));
    // The same record from an active version is yesterday's.
    let idx = rebuild_v(&[page(recs, None)], active, &c.account, &[], NOON).unwrap();
    assert_eq!(idx.turnover_today(NOON, &NoHistory(active)), Ok(x("0")));
}

// ---------------------------------------------------------------- v0.28 cases

#[test]
fn spec_switched_off_approval_backdated_before_the_window_still_counts() {
    // Coverage audit rank 11, §61.4/§67.10: the ledger returned it (its query is by arrival time
    // too, §67.11), so it counts today whatever its dates claim.
    let c = case();
    let (_, orders) = day(&c);
    let mut o = orders[4].clone();
    o.request_id = uuid_v7(T0 - 3 * DAY, 91);
    let recs = vec![record(&c, &o, T0 - 3 * DAY, 100, approved("700"))];
    let idx = rebuild_v(&[page(recs, None)], off_pcr0, &c.account, &[], NOON).unwrap();
    assert_eq!(idx.turnover_today(NOON, &NoHistory(off_pcr0)), Ok(x("700")));
}

#[test]
fn spec_prune_keeps_a_switched_off_approval_while_either_date_is_in_the_window() {
    // §67.10: an old request_id with today's record time stays counted after prune.
    let c = case();
    let (_, orders) = day(&c);
    let mut o = orders[4].clone();
    o.request_id = uuid_v7(T0 - 3 * DAY, 92);
    let recs = vec![record(&c, &o, NOON - 1000, 100, approved("700"))];
    let mut idx = rebuild_v(&[page(recs, None)], off_pcr0, &c.account, &[], NOON).unwrap();
    idx.prune(NOON);
    assert_eq!(
        idx.turnover_today(NOON, &NoHistory(off_pcr0)),
        Ok(x("700")),
        "not pruned the same day"
    );
    // Two days later both its dates and its load day are out of the window.
    idx.prune(NOON + 2 * DAY);
    assert_eq!(idx.request_ids().count(), 0);
}

#[test]
fn spec_an_off_switch_after_the_rebuild_applies_at_once() {
    // §67.12: switched-off status is asked at each use, never frozen at rebuild.
    let c = case();
    let (_, orders) = day(&c);
    let o = &orders[0];
    let t = T0 + 3_600_000;
    // An active approval, then a refusal by a version that is still active at rebuild time.
    let recs = vec![
        record(&c, o, t, 1, approved("1000")),
        record(&c, o, t + 1, 100, refused()),
    ];
    let switched = std::cell::Cell::new(false);
    let now_off = |p: &str| switched.get() && p == "off-pcr0";
    let idx = rebuild_v(&[page(recs, None)], now_off, &c.account, &[], NOON).unwrap();
    assert_eq!(
        idx.turnover_today(NOON, &NoHistory(now_off)),
        Ok(x("0")),
        "an active refusal subtracts"
    );
    assert!(matches!(
        idx.get(&o.request_id, &NoHistory(now_off))
            .unwrap()
            .decision,
        Decision::Refused { .. }
    ));
    // The refusing version is switched off later in this boot: its refusal stops counting at once.
    switched.set(true);
    assert_eq!(idx.turnover_today(NOON, &NoHistory(now_off)), Ok(x("1000")));
    assert!(
        matches!(
            idx.get(&o.request_id, &NoHistory(now_off))
                .unwrap()
                .decision,
            Decision::Approved { .. }
        ),
        "nor does it answer"
    );
}

#[test]
fn spec_the_restart_query_starts_five_minutes_before_the_window() {
    // §64.6: a request_id may run 5 minutes ahead of its record.
    assert_eq!(crate::query_since(NOON), T0 - DAY - 5 * MINUTE);
    assert_eq!(crate::query_since(T0), T0 - DAY - 5 * MINUTE);
    // A request timed just after the window start, recorded 4 minutes before it, is indexed.
    let c = case();
    let (_, orders) = day(&c);
    let mut o = orders[0].clone();
    o.request_id = uuid_v7(T0 - DAY + MINUTE, 93);
    let recs = vec![record(&c, &o, T0 - DAY - 4 * MINUTE, 1, approved("10"))];
    let idx = rebuild_v(&[page(recs, None)], active, &c.account, &[], NOON).unwrap();
    assert!(matches!(
        idx.lookup(
            &o.request_id,
            &canonical_hash(&o).unwrap(),
            &NoHistory(active)
        ),
        Lookup::Repeat(_)
    ));
}

#[test]
fn a_reduce_only_approval_counts_toward_turnover() {
    let c = case();
    let mut o = order(&c, "linear:BTCUSDT", "0.1", Some("64000"), Some("2"));
    o.reduce_only = true;
    // Its approval counts toward turnover like any other.
    let mut idx = index_with(&c, "493504");
    let e = IndexEntry {
        decision: approved("6496"),
        order_hash: canonical_hash(&o).unwrap(),
        rulebook_version: 1,
        symbol: o.symbol.clone(),
    };
    idx.apply(&o.request_id, e, "pcr0", NOON).unwrap();
    assert_eq!(
        idx.turnover_today(NOON, &NoHistory(active)),
        Ok(x("500000"))
    );
}

#[test]
fn check_inputs_are_tied_to_the_account_index_and_its_band() {
    // Review F7a: never another account's turnover, never a notional priced on another band.
    let c = case();
    let o = order(&c, "linear:BTCUSDT", "0.1", Some("64000"), None);
    let band = band_for(&c.rb, &o, &d("64000")).unwrap();
    let mut other = case();
    other.account.key_ref = Hash32::of(b"another key");
    let foreign = rebuild_v(&[page(vec![], None)], active, &other.account, &[], NOON).unwrap();
    let base = |index: &AccountIndex, band: &Band| {
        check(&Input {
            rulebook: &c.rb,
            order: &o,
            reference_price: &d("64000"),
            band,
            notional_usd: &d("6496"),
            size_usd: &d("6496"),
            index,
            switches: Some(&NoHistory(active)),
            now: NOON,
        })
    };
    assert_eq!(
        base(
            &rebuild_v(&[page(vec![], None)], active, &c.account, &[], NOON).unwrap(),
            &band
        ),
        Ok(x("6496"))
    );
    assert_eq!(base(&foreign, &band), Err(RefusalReason::Internal));
    let wrong = band_for(&c.rb, &o, &d("70000")).unwrap();
    assert_eq!(
        base(
            &rebuild_v(&[page(vec![], None)], active, &c.account, &[], NOON).unwrap(),
            &wrong
        ),
        Err(RefusalReason::Internal)
    );
}

/// A port whose verified signer for every record is "signer-x" (whatever the record claims).
struct SignerX;
impl PageVerifier for SignerX {
    type Verified = Rc<BoxRecord>;
    type Snapshot = ();
    fn snapshot(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn verify(&mut self, _: &(), page: &BoxOrdersResponse) -> Result<Vec<Rc<BoxRecord>>, String> {
        Ok(page
            .records
            .iter()
            .map(|o| Rc::new(o.record.clone()))
            .collect())
    }
    fn unchanged(&self, _: &()) -> bool {
        true
    }
    fn signer_pcr0(&self, _: &Rc<BoxRecord>) -> String {
        "signer-x".into()
    }
}

#[test]
fn spec_an_off_switch_after_the_rebuild_reaches_the_next_order_through_the_port() {
    // §67.12 end to end: the index keeps the VERIFIED signer's PCR0 and
    // the next order asks the switch state now, never a bool frozen at rebuild.
    let c = case();
    let (_, orders) = day(&c);
    let o = &orders[0];
    let t = T0 + 3_600_000;
    // Signer X approved 460 000, then refused it (an order the exchange never got).
    let recs = vec![
        record(&c, o, t, 1, approved("460000")),
        record(&c, o, t + 1, 2, refused()),
    ];
    let resp = BoxOrdersResponse {
        v: FORMAT_VERSION,
        signers: vec![],
        records: rows(recs),
        next_cursor: None,
    };
    let x_off = std::cell::Cell::new(false);
    let now_off = |p: &str| x_off.get() && p == "signer-x";
    let idx = rebuild(
        &mut SignerX,
        &c.account,
        &[Ok(resp)],
        &[],
        &NoHistory(now_off),
        NOON,
    )
    .unwrap();
    let order_now = |notional: &str| {
        let mut n = order(&c, "linear:BTCUSDT", "1", Some("64000"), None);
        n.request_id = uuid_v7(NOON - 10, 555);
        let band = band_for(&c.rb, &n, &d("64000")).unwrap();
        check(&Input {
            rulebook: &c.rb,
            order: &n,
            reference_price: &d("64000"),
            band: &band,
            notional_usd: &d(notional),
            size_usd: &d(notional),
            index: &idx,
            switches: Some(&NoHistory(now_off)),
            now: NOON,
        })
    };
    assert_eq!(
        order_now("45000"),
        Ok(x("45000")),
        "X active: its refusal subtracts, turnover 0"
    );
    // X is switched off after the rebuild: at once its approval counts and its refusal doesn't.
    x_off.set(true);
    assert_eq!(
        idx.turnover_today(NOON, &NoHistory(now_off)),
        Ok(x("460000"))
    );
    assert_eq!(
        order_now("45000"),
        Err(RefusalReason::DailyTurnoverExceeded),
        "only 40 000 left"
    );
    // The record's own box_pcr0 ("pcr0") is not what is asked about: the port's signer is.
    assert_eq!(
        idx.turnover_today(NOON, &NoHistory(|p: &str| p == "pcr0")),
        Ok(x("0"))
    );
}

// ---------------------------------------------------------------- v0.28 regressions (2)

#[test]
fn prune_while_the_signer_is_on_then_an_off_switch_still_counts_it() {
    // Prune never freezes the switch state.
    let c = case();
    let (_, orders) = day(&c);
    let mut o = orders[4].clone();
    o.request_id = uuid_v7(T0 - 3 * DAY, 94);
    let recs = vec![record(&c, &o, T0 - 3 * DAY, 100, approved("700"))];
    let switched = std::cell::Cell::new(false);
    let now_off = |p: &str| switched.get() && p == "off-pcr0";
    let mut idx = rebuild_v(&[page(recs, None)], now_off, &c.account, &[], NOON).unwrap();
    idx.prune(NOON);
    switched.set(true);
    assert_eq!(idx.turnover_today(NOON, &NoHistory(now_off)), Ok(x("700")));
    // It still counts the next day (load day in the window), and no longer once out of it.
    assert_eq!(
        idx.turnover_today(NOON + DAY, &NoHistory(now_off)),
        Ok(x("700"))
    );
    assert_eq!(
        idx.turnover_today(NOON + 2 * DAY, &NoHistory(now_off)),
        Ok(x("0")),
        "test review P4: bounded by §67.10"
    );
}

#[test]
fn a_switched_off_only_request_answers_the_most_restrictive_decision() {
    // V back-dates its refusal ahead of its approval and send.
    let c = case();
    let (_, orders) = day(&c);
    let o = &orders[0];
    let t = T0 + 3_600_000;
    let recs = vec![
        record(&c, o, t - 10, 100, refused()),
        record(&c, o, t, 101, approved("900")),
        record(
            &c,
            o,
            t + 1,
            102,
            Decision::Sent {
                exchange_order_id: "X".into(),
            },
        ),
    ];
    let idx = rebuild_v(&[page(recs, None)], off_pcr0, &c.account, &[], NOON).unwrap();
    assert!(matches!(
        idx.get(&o.request_id, &NoHistory(off_pcr0))
            .unwrap()
            .decision,
        Decision::Sent { .. }
    ));
    assert_eq!(idx.turnover_today(NOON, &NoHistory(off_pcr0)), Ok(x("900")));
}

#[test]
fn check_refuses_an_index_not_rebuilt_another_tenant_and_the_defaults_band() {
    // Review F7a, P7, P8.
    let mut c = case();
    let o = order(&c, "linear:BTCUSDT", "0.1", Some("64000"), None);
    let mut own = rules();
    own.price_band_bps = Some(50);
    let defaults_band = band_for(&c.rb, &o, &d("64000")).unwrap();
    c.rb.accounts.insert(c.account.key_ref.0.clone(), own);
    let own_band = band_for(&c.rb, &o, &d("64000")).unwrap();
    assert_ne!(own_band, defaults_band);
    let rebuilt = rebuild_v(&[page(vec![], None)], active, &c.account, &[], NOON).unwrap();
    let go = |index: &AccountIndex, band: &Band| {
        check(&Input {
            rulebook: &c.rb,
            order: &o,
            reference_price: &d("64000"),
            band,
            notional_usd: &d("6496"),
            size_usd: &d("6496"),
            index,
            switches: Some(&NoHistory(active)),
            now: NOON,
        })
    };
    assert!(go(&rebuilt, &own_band).is_ok());
    assert_eq!(
        go(&rebuilt, &defaults_band),
        Err(RefusalReason::Internal),
        "a notional priced on the defaults' band"
    );
    assert_eq!(
        go(&AccountIndex::new(c.account.clone()), &own_band),
        Err(RefusalReason::TurnoverNotYetCounted),
        "never read"
    );
    let mut other_tenant = c.account.clone();
    other_tenant.tenant = Hash32::of(b"another tenant");
    let foreign = rebuild_v(&[page(vec![], None)], active, &other_tenant, &[], NOON).unwrap();
    assert_eq!(go(&foreign, &own_band), Err(RefusalReason::Internal));
}

/// Switch state with history: V ("off-pcr0") was switched off during `off_from..off_to`, and
/// whether it is off now is `now_off`.
struct History {
    now_off: bool,
    off_from: UnixMillis,
    off_to: UnixMillis,
}
impl Switches for History {
    fn switched_off(&self, pcr0: &str) -> bool {
        self.now_off && pcr0 == "off-pcr0"
    }
    fn off_at(&self, pcr0: &str, at: UnixMillis) -> bool {
        pcr0 == "off-pcr0" && (self.off_from..self.off_to).contains(&at)
    }
    fn off_during(&self, pcr0: &str, from: UnixMillis, to: UnixMillis) -> bool {
        pcr0 == "off-pcr0" && from < self.off_to && self.off_from < to
    }
    fn covered_until(&self) -> UnixMillis {
        UnixMillis::MAX
    }
}

#[test]
fn spec_records_written_while_switched_off_stay_restrict_only_after_an_on_switch() {
    // FORMATS §71.7: V off, V writes a refusal for R, V switched on again → R's approval still
    // counts. A refusal V writes after it is back on counts normally.
    let c = case();
    let (_, orders) = day(&c);
    let o = &orders[0];
    let t = T0 + 3_600_000;
    let back_on = History {
        now_off: false,
        off_from: t,
        off_to: t + 10_000,
    };
    let during = vec![
        record(&c, o, t, 1, approved("1000")),
        record(&c, o, t + 1, 100, refused()),
    ];
    let idx = rebuild_v(&[page(during, None)], active, &c.account, &[], NOON).unwrap();
    assert_eq!(
        idx.turnover_today(NOON, &back_on),
        Ok(x("1000")),
        "its refusal never un-counts"
    );
    assert!(
        matches!(
            idx.get(&o.request_id, &back_on).unwrap().decision,
            Decision::Approved { .. }
        ),
        "nor answers"
    );
    let after = vec![
        record(&c, o, t, 1, approved("1000")),
        record(&c, o, t + 20_000, 100, refused()),
    ];
    let idx = rebuild_v(&[page(after, None)], active, &c.account, &[], NOON).unwrap();
    assert_eq!(
        idx.turnover_today(NOON, &back_on),
        Ok(x("0")),
        "written while on: counts normally"
    );
}

#[test]
fn a_restrict_only_sent_after_an_active_refusal_still_counts_and_answers_sent() {
    // QA of §71.7, finding 1: a placed order never counts 0 nor answers `refused`.
    let c = case();
    let (_, orders) = day(&c);
    let o = &orders[0];
    let t = T0 + 3_600_000;
    let recs = vec![
        record(&c, o, t, 1, approved("1000")),
        record(&c, o, t + 1, 2, refused()),
        record(
            &c,
            o,
            t + 2,
            100,
            Decision::Sent {
                exchange_order_id: "X".into(),
            },
        ),
    ];
    let idx = rebuild_v(&[page(recs, None)], active, &c.account, &[], NOON).unwrap();
    for sw in [
        &History {
            now_off: false,
            off_from: t,
            off_to: t + 10,
        } as &dyn Switches,
        &NoHistory(off_pcr0),
        &NoHistory(active),
    ] {
        assert_eq!(idx.turnover_today(NOON, sw), Ok(x("1000")));
        assert!(matches!(
            idx.get(&o.request_id, sw).unwrap().decision,
            Decision::Sent { .. }
        ));
    }
}

#[test]
fn off_periods_are_half_open_and_per_signer() {
    // §71.7: [from, to) as box_version_periods gives them; another signer is unaffected.
    let c = case();
    let (_, orders) = day(&c);
    let o = &orders[0];
    let t = T0 + 3_600_000;
    let h = History {
        now_off: false,
        off_from: t + 10,
        off_to: t + 20,
    };
    for (at, counted) in [
        (t + 9, "0"),
        (t + 10, "1000"),
        (t + 19, "1000"),
        (t + 20, "0"),
    ] {
        let recs = vec![
            record(&c, o, t, 1, approved("1000")),
            record(&c, o, at, 100, refused()),
        ];
        let idx = rebuild_v(&[page(recs, None)], active, &c.account, &[], NOON).unwrap();
        assert_eq!(
            idx.turnover_today(NOON, &h),
            Ok(x(counted)),
            "refusal at +{}",
            at - t
        );
    }
    // The active signer's own refusal inside V's off period still counts normally.
    let recs = vec![
        record(&c, o, t, 1, approved("1000")),
        record(&c, o, t + 15, 2, refused()),
    ];
    let idx = rebuild_v(&[page(recs, None)], active, &c.account, &[], NOON).unwrap();
    assert_eq!(idx.turnover_today(NOON, &h), Ok(x("0")));
}

#[test]
fn the_fills_cross_check_uses_the_switch_history() {
    // §13.12 with §71.7: V's refusal written while off cannot make a filled order look uncounted.
    let c = case();
    let (_, orders) = day(&c);
    let o = &orders[0];
    let t = T0 + 3_600_000;
    let recs = vec![
        record(&c, o, t, 1, approved("1000")),
        record(&c, o, t + 1, 100, refused()),
    ];
    let fills = [ExchangeOrder {
        client_order_id: o.request_id.replace('-', ""),
    }];
    let h = History {
        now_off: false,
        off_from: t,
        off_to: t + 10,
    };
    assert!(rebuild_verified(&[page(recs.clone(), None)], &c.account, &fills, &h, NOON).is_ok());
    assert_eq!(
        rebuild_verified(
            &[page(recs, None)],
            &c.account,
            &fills,
            &NoHistory(active),
            NOON
        ),
        Err(RefusalReason::TurnoverNotYetCounted),
        "without the history the refusal un-counts it and the cross-check fails closed"
    );
}

#[test]
fn an_active_refusal_after_an_active_sent_never_undercounts() {
    // A dishonest all-active ledger writing refused-after-sent cannot zero an open order.
    let c = case();
    let (_, orders) = day(&c);
    let o = &orders[0];
    let t = T0 + 3_600_000;
    let recs = vec![
        record(&c, o, t, 1, approved("1000")),
        record(
            &c,
            o,
            t + 1,
            2,
            Decision::Sent {
                exchange_order_id: "X".into(),
            },
        ),
        record(&c, o, t + 2, 3, refused()),
    ];
    let idx = rebuild_v(&[page(recs, None)], active, &c.account, &[], NOON).unwrap();
    assert_eq!(idx.turnover_today(NOON, &NoHistory(active)), Ok(x("1000")));
    assert!(matches!(
        idx.get(&o.request_id, &NoHistory(active)).unwrap().decision,
        Decision::Sent { .. }
    ));
    // A genuine active refusal with no `sent` still un-counts (the §68.10 compensating case).
    let recs = vec![
        record(&c, o, t, 1, approved("1000")),
        record(&c, o, t + 1, 2, refused()),
    ];
    let idx = rebuild_v(&[page(recs, None)], active, &c.account, &[], NOON).unwrap();
    assert_eq!(idx.turnover_today(NOON, &NoHistory(active)), Ok(x("0")));
}

/// Ledger rows for `records`, each arriving on its own record day (an honest ledger).
fn rows(records: Vec<BoxRecord>) -> Vec<pb_formats::api::OrderRecord> {
    records
        .into_iter()
        .map(|record| pb_formats::api::OrderRecord {
            arrived_day_ms: crate::request_id::day_start(record.at),
            record,
        })
        .collect()
}

fn page_of(rows: Vec<pb_formats::api::OrderRecord>) -> BoxOrdersResponse {
    BoxOrdersResponse {
        v: FORMAT_VERSION,
        signers: vec![],
        records: rows,
        next_cursor: None,
    }
}

fn row(record: BoxRecord, arrived_day_ms: UnixMillis) -> pb_formats::api::OrderRecord {
    pb_formats::api::OrderRecord {
        record,
        arrived_day_ms,
    }
}

#[test]
fn spec_a_record_arriving_on_a_day_its_signer_was_off_stays_restrict_only() {
    // FORMATS §71.7 (v0.29): V back-dates its refusal to before its off period, but the ledger
    // received it on a day V was off: the refusal never un-counts the approval. Arriving on a day V
    // was on, it counts normally.
    let c = case();
    let (_, orders) = day(&c);
    let o = &orders[0];
    let t = T0 + 3_600_000;
    let h = History {
        now_off: false,
        off_from: t + 3_600_000,
        off_to: t + 7_200_000,
    };
    let recs = || {
        vec![
            record(&c, o, t, 1, approved("1000")),
            record(&c, o, t + 1, 100, refused()),
        ]
    };
    for (arrived, counted) in [(T0, "1000"), (T0 - DAY, "0")] {
        let [a, r]: [BoxRecord; 2] = recs().try_into().unwrap();
        let p = page_of(vec![row(a, T0), row(r, arrived)]);
        let idx = rebuild(
            &mut FakeVerifier::default(),
            &c.account,
            &[Ok(p)],
            &[],
            &h,
            NOON,
        )
        .unwrap();
        assert_eq!(
            idx.turnover_today(NOON, &h),
            Ok(x(counted)),
            "arrived {arrived}"
        );
    }
    // A repeated row with another arrival day: every day counts (an OR).
    let [a, r]: [BoxRecord; 2] = recs().try_into().unwrap();
    let p = page_of(vec![row(a, T0), row(r.clone(), T0 - DAY), row(r, T0)]);
    let idx = rebuild(
        &mut FakeVerifier::default(),
        &c.account,
        &[Ok(p)],
        &[],
        &h,
        NOON,
    )
    .unwrap();
    assert_eq!(idx.turnover_today(NOON, &h), Ok(x("1000")));
    // Without switch history the arrival day changes nothing.
    let [a, r]: [BoxRecord; 2] = recs().try_into().unwrap();
    let p = page_of(vec![row(a, T0), row(r, T0)]);
    let idx = rebuild(
        &mut FakeVerifier::default(),
        &c.account,
        &[Ok(p)],
        &[],
        &NoHistory(active),
        NOON,
    )
    .unwrap();
    assert_eq!(idx.turnover_today(NOON, &NoHistory(active)), Ok(x("0")));
}

/// A port that returns the page's records in reverse order.
struct Reversed;
impl PageVerifier for Reversed {
    type Verified = Rc<BoxRecord>;
    type Snapshot = ();
    fn snapshot(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn verify(&mut self, _: &(), page: &BoxOrdersResponse) -> Result<Vec<Rc<BoxRecord>>, String> {
        Ok(page
            .records
            .iter()
            .rev()
            .map(|o| Rc::new(o.record.clone()))
            .collect())
    }
    fn unchanged(&self, _: &()) -> bool {
        true
    }
    fn signer_pcr0(&self, r: &Rc<BoxRecord>) -> String {
        r.box_pcr0.clone()
    }
}

#[test]
fn spec_arrival_days_bind_to_their_own_records() {
    // §71.7: a port that does not return the page's records in order would attach arrival days to
    // the wrong records: fail closed.
    let c = case();
    let (_, orders) = day(&c);
    let o = &orders[0];
    let t = T0 + 3_600_000;
    let p = page_of(vec![
        row(record(&c, o, t, 1, approved("1000")), T0),
        row(record(&c, o, t + 1, 2, refused()), T0),
    ]);
    assert_eq!(
        rebuild(
            &mut Reversed,
            &c.account,
            &[Ok(p)],
            &[],
            &NoHistory(active),
            NOON
        )
        .err(),
        Some(RefusalReason::TurnoverNotYetCounted)
    );
}

#[test]
fn spec_an_arrival_day_that_is_not_a_utc_midnight_fails_closed() {
    // QA of e2502ad, finding 1: the ledger's unsigned arrival day is never computed on unless it is
    // a UTC midnight ≥ 0 (i64::MIN used to overflow day_start).
    let c = case();
    let (_, orders) = day(&c);
    let t = T0 + 3_600_000;
    for bad in [
        i64::MIN,
        -1,
        -DAY,
        T0 + 5 * 3_600_000,
        T0 + DAY - 1,
        T0 + DAY,
        T0 + 1000 * DAY,
        i64::MAX,
    ] {
        let p = page_of(vec![row(
            record(&c, &orders[0], t, 1, approved("1000")),
            bad,
        )]);
        assert_eq!(
            rebuild(
                &mut FakeVerifier::default(),
                &c.account,
                &[Ok(p)],
                &[],
                &NoHistory(active),
                NOON
            )
            .err(),
            Some(RefusalReason::TurnoverNotYetCounted),
            "arrived {bad}"
        );
    }
    let p = page_of(vec![row(record(&c, &orders[0], t, 1, approved("1000")), 0)]);
    assert!(rebuild(
        &mut FakeVerifier::default(),
        &c.account,
        &[Ok(p)],
        &[],
        &NoHistory(active),
        NOON
    )
    .is_ok());
}

#[test]
fn spec_a_record_turning_restrict_only_never_lowers_the_count_or_the_answer() {
    // QA of e2502ad, finding 2: A1 approved 2000 (active), R1 refused (active), A2 approved 1000 by
    // V. Whether V's A2 is active or restrict-only (arriving on a day V was off), today counts 2000
    // (never less). The answer may only move toward `refused` (§61.4): `approved` when A2 is
    // active, `refused` when it is restrict-only.
    let c = case();
    let (_, orders) = day(&c);
    let o = &orders[0];
    let t = T0 + 3_600_000;
    let h = History {
        now_off: false,
        off_from: T0 + 20 * 3_600_000,
        off_to: T0 + 21 * 3_600_000,
    };
    for (a2_arrived, answer_approved) in [(T0 - DAY, true), (T0, false)] {
        let p = page_of(vec![
            row(record(&c, o, t, 1, approved("2000")), T0),
            row(record(&c, o, t + 1, 2, refused()), T0),
            row(record(&c, o, t + 2, 100, approved("1000")), a2_arrived),
        ]);
        let idx = rebuild(
            &mut FakeVerifier::default(),
            &c.account,
            &[Ok(p)],
            &[],
            &h,
            NOON,
        )
        .unwrap();
        assert_eq!(
            idx.turnover_today(NOON, &h),
            Ok(x("2000")),
            "A2 arrived {a2_arrived}"
        );
        assert_eq!(
            matches!(
                idx.get(&o.request_id, &h).unwrap().decision,
                Decision::Approved { .. }
            ),
            answer_approved,
            "A2 arrived {a2_arrived}"
        );
    }
}

#[test]
fn spec_arrival_days_on_a_later_page_and_a_short_port() {
    // §71.7: arrival days line up with their own page; a port returning fewer records fails closed.
    let c = case();
    let (_, orders) = day(&c);
    let o = &orders[0];
    let t = T0 + 3_600_000;
    let h = History {
        now_off: false,
        off_from: t + 3_600_000,
        off_to: t + 7_200_000,
    };
    let mut p1 = page_of(vec![row(record(&c, o, t, 1, approved("1000")), T0)]);
    p1.next_cursor = Some("p2".into());
    let p2 = page_of(vec![row(record(&c, o, t + 1, 100, refused()), T0)]);
    let idx = rebuild(
        &mut FakeVerifier::default(),
        &c.account,
        &[Ok(p1), Ok(p2)],
        &[],
        &h,
        NOON,
    )
    .unwrap();
    assert_eq!(
        idx.turnover_today(NOON, &h),
        Ok(x("1000")),
        "page 2's arrival day applies"
    );
    let p = page_of(vec![
        row(record(&c, o, t, 1, approved("1000")), T0),
        row(record(&c, o, t + 1, 2, refused()), T0),
    ]);
    assert_eq!(
        rebuild(
            &mut Short,
            &c.account,
            &[Ok(p)],
            &[],
            &NoHistory(active),
            NOON
        )
        .err(),
        Some(RefusalReason::TurnoverNotYetCounted)
    );
}

/// A port that drops the page's last record.
struct Short;
impl PageVerifier for Short {
    type Verified = Rc<BoxRecord>;
    type Snapshot = ();
    fn snapshot(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn verify(&mut self, _: &(), page: &BoxOrdersResponse) -> Result<Vec<Rc<BoxRecord>>, String> {
        let n = page.records.len().saturating_sub(1);
        Ok(page.records[..n]
            .iter()
            .map(|o| Rc::new(o.record.clone()))
            .collect())
    }
    fn unchanged(&self, _: &()) -> bool {
        true
    }
    fn signer_pcr0(&self, r: &Rc<BoxRecord>) -> String {
        r.box_pcr0.clone()
    }
}

#[test]
fn spec_a_sent_restrict_only_by_its_arrival_day_keeps_the_count_and_the_approval_answer() {
    // QA of f427d38: [approved (active), sent by V arriving on a day V was off]: the approval stays
    // counted and the answer is the newest active decision, `approved` (box-main then resolves the
    // order through order_status, §40.3).
    let c = case();
    let (_, orders) = day(&c);
    let o = &orders[0];
    let t = T0 + 3_600_000;
    let h = History {
        now_off: false,
        off_from: T0 + 20 * 3_600_000,
        off_to: T0 + 21 * 3_600_000,
    };
    let p = page_of(vec![
        row(record(&c, o, t, 1, approved("1000")), T0),
        row(
            record(
                &c,
                o,
                t + 1,
                100,
                Decision::Sent {
                    exchange_order_id: "X".into(),
                },
            ),
            T0,
        ),
    ]);
    let idx = rebuild(
        &mut FakeVerifier::default(),
        &c.account,
        &[Ok(p)],
        &[],
        &h,
        NOON,
    )
    .unwrap();
    assert_eq!(idx.turnover_today(NOON, &h), Ok(x("1000")));
    assert!(matches!(
        idx.get(&o.request_id, &h).unwrap().decision,
        Decision::Approved { .. }
    ));
}

/// Switch history as box-main keeps it (QA 3b-2b): the signer was always on, the history is known
/// up to `covered`, and anything later counts as off.
struct Covered(UnixMillis);
impl Switches for Covered {
    fn switched_off(&self, _: &str) -> bool {
        false
    }
    fn off_at(&self, _: &str, at: UnixMillis) -> bool {
        at >= self.0
    }
    fn off_during(&self, _: &str, _from: UnixMillis, to: UnixMillis) -> bool {
        to > self.0
    }
    fn covered_until(&self) -> UnixMillis {
        self.0
    }
}

#[test]
fn spec_today_s_arrivals_are_judged_up_to_the_covered_history() {
    // QA 3b-2b: a record that arrived today, by a signer that was never off, is NOT restrict-only
    // just because the rest of today lies ahead: its refusal un-counts the approval. If the history
    // does not even reach the arrival day, the day is unknown and the refusal restricts.
    let c = case();
    let (_, orders) = day(&c);
    let o = &orders[0];
    let t = T0 + 3_600_000;
    for (covered, counted) in [(NOON, "0"), (T0, "1000"), (T0 - 1, "1000")] {
        let sw = Covered(covered);
        let p = page_of(vec![
            row(record(&c, o, t, 1, approved("1000")), T0),
            row(record(&c, o, t + 1, 100, refused()), T0),
        ]);
        let idx = rebuild(
            &mut FakeVerifier::default(),
            &c.account,
            &[Ok(p)],
            &[],
            &NoHistory(active),
            NOON,
        )
        .unwrap();
        assert_eq!(
            idx.turnover_today(NOON, &sw),
            Ok(x(counted)),
            "covered until {covered}"
        );
    }
}

/// §71.121: the silent v1's rules: no cap of any kind.
fn unbounded(c: &mut Case) {
    c.rb.defaults = AccountRules {
        markets: None,
        max_order_notional_usd: None,
        max_leverage: None,
        daily_turnover_usd: None,
        price_band_bps: None,
    };
}

#[test]
fn spec_71_121_none_caps_are_no_cap() {
    let mut c = case();
    // Each over the test rule book's caps: 1 BTC (64 960 > 50 000), 20× (> 3×), turnover 499 999 + 6 496.
    assert_eq!(
        decide(&c, "linear:BTCUSDT", "1", "64000", None, "0"),
        Err(RefusalReason::OrderTooLarge)
    );
    assert_eq!(
        decide(&c, "linear:BTCUSDT", "0.1", "64000", Some("20"), "0"),
        Err(RefusalReason::LeverageTooHigh)
    );
    assert_eq!(
        decide(&c, "linear:BTCUSDT", "0.1", "64000", None, "499999"),
        Err(RefusalReason::DailyTurnoverExceeded)
    );
    // The same orders, one cap at a time set to None.
    let mut n = case();
    n.rb.defaults.max_order_notional_usd = None;
    assert!(decide(&n, "linear:BTCUSDT", "1", "64000", None, "0").is_ok());
    let mut l = case();
    l.rb.defaults.max_leverage = None;
    assert!(decide(&l, "linear:BTCUSDT", "0.1", "64000", Some("20"), "0").is_ok());
    let mut t = case();
    t.rb.defaults.daily_turnover_usd = None;
    assert!(decide(&t, "linear:BTCUSDT", "0.1", "64000", None, "499999").is_ok());
    // Every cap None, markets None: any symbol, size, leverage and turnover (the band is always set, §71.150).
    unbounded(&mut c);
    c.rb.defaults.price_band_bps = Some(30);
    let o = order(&c, "linear:SOLUSDT", "1000", Some("64000"), Some("100"));
    assert!(run(&c, &o, "64000", "64000000", "99999999").is_ok());
}

#[test]
fn formats_71_151_no_band_is_no_band_check_and_counts_at_the_reference() {
    // No `price_band_bps`: nothing is refused for its price, and the counting band is zero-width at the reference.
    let mut c = case();
    unbounded(&mut c);
    for p in ["1", "64000", "1000000"] {
        let l = order(&c, "linear:BTCUSDT", "0.1", Some(p), None);
        assert_eq!(band_bps_for(&c.rb, &l), None);
        assert!(run(&c, &l, "64000", "6400", "0").is_ok(), "limit {p}");
    }
    let m = order(&c, "spot:BTCUSDT", "0.1", None, None);
    let b = band_for(&c.rb, &m, &d("64000")).unwrap();
    assert_eq!((b.lower, b.upper), (x("64000"), x("64000")));
    // A cap that is set counts the market order at the reference price (0.1 × 64 000), never a box constant.
    c.rb.defaults.max_order_notional_usd = Some(d("6400"));
    assert_eq!(run(&c, &m, "64000", "6400", "0"), Ok(x("6400")));
    c.rb.defaults.max_order_notional_usd = Some(d("6399.99"));
    assert_eq!(
        run(&c, &m, "64000", "6400", "0"),
        Err(RefusalReason::OrderTooLarge)
    );
    // With a band set, a limit outside it is PriceOutsideBand.
    c.rb.defaults.max_order_notional_usd = None;
    c.rb.defaults.price_band_bps = Some(30);
    let inside = order(&c, "linear:BTCUSDT", "0.1", Some("64100"), None);
    assert!(run(&c, &inside, "64000", "6420", "0").is_ok());
    let outside = order(&c, "linear:BTCUSDT", "0.1", Some("64300"), None);
    assert_eq!(
        run(&c, &outside, "64000", "6420", "0"),
        Err(RefusalReason::PriceOutsideBand)
    );
}

#[test]
fn formats_71_151_band_30_bounds_a_limit_order_only() {
    let mut c = case();
    unbounded(&mut c);
    c.rb.defaults.price_band_bps = Some(30);
    let m = order(&c, "spot:BTCUSDT", "0.1", None, None);
    assert_eq!(band_bps_for(&c.rb, &m), Some(30));
    assert_eq!(run(&c, &m, "64123.45", "6431.583", "0"), Ok(x("6431.583")));
    // 64 123.45 ± 30 bps = [63 931.07965, 64 315.82035].
    for (price, inside) in [
        ("64315.82", true),
        ("64315.83", false),
        ("63931.08", true),
        ("63931.07", false),
    ] {
        let l = order(&c, "spot:BTCUSDT", "0.1", Some(price), None);
        let want = if inside {
            Ok(x("6431.583"))
        } else {
            Err(RefusalReason::PriceOutsideBand)
        };
        assert_eq!(run(&c, &l, "64123.45", "6431.583", "0"), want, "{price}");
    }
}

/// A market order has no price of its own: no band refuses it, whatever its width.
#[test]
fn a_price_band_lets_market_orders_of_either_side_pass() {
    let mut c = case();
    for side in [Side::Buy, Side::Sell] {
        let mut m = order(&c, "linear:BTCUSDT", "0.1", None, None);
        m.side = side;
        for bps in [
            None,
            Some(0),
            Some(1),
            Some(150),
            Some(10_000),
            Some(1_000_000),
        ] {
            c.rb.defaults.price_band_bps = bps;
            assert_eq!(
                run(&c, &m, "64000", "6400", "0"),
                Ok(x("6400")),
                "{side:?} {bps:?}"
            );
        }
    }
}

#[test]
fn a_band_of_100_percent_or_more_checks_the_upper_price_only() {
    let mut c = case();
    unbounded(&mut c);
    for (bps, upper, above) in [
        (10_000, "128000", "128000.01"),
        (15_000, "160000", "160000.01"),
        (999_999, "6463993.6", "6463993.61"),
    ] {
        c.rb.defaults.price_band_bps = Some(bps);
        for side in [Side::Buy, Side::Sell] {
            let at = |price: &str| {
                let mut l = order(&c, "linear:BTCUSDT", "0.1", Some(price), None);
                l.side = side;
                run(&c, &l, "64000", "12800", "0")
            };
            for price in ["0.01", "64000", upper] {
                assert_eq!(at(price), Ok(x("12800")), "{side:?} {bps}: {price}");
            }
            assert_eq!(
                at(above),
                Err(RefusalReason::PriceOutsideBand),
                "{side:?} {bps}: {above}"
            );
        }
    }
    // The old "no limit" value checks no price at all.
    c.rb.defaults.price_band_bps = Some(1_000_000);
    let l = order(&c, "linear:BTCUSDT", "0.1", Some("99999999"), None);
    assert!(run(&c, &l, "64000", "6400", "0").is_ok());
}

/// `check` with an index never rebuilt and no switches known: it passes only where turnover isn't counted.
fn run_uncounted(c: &Case, o: &OrderRequest, notional: &str) -> Result<D, RefusalReason> {
    check(&Input {
        rulebook: &c.rb,
        order: o,
        reference_price: &d("64000"),
        band: &band_for(&c.rb, o, &d("64000")).unwrap(),
        notional_usd: &d(notional),
        size_usd: &d(notional),
        index: &AccountIndex::new(c.account.clone()),
        switches: None,
        now: NOON,
    })
}

#[test]
fn a_daily_cap_of_exactly_10_to_the_15_is_no_cap_and_counts_nothing() {
    let mut c = case();
    let o = order(&c, "linear:BTCUSDT", "0.1", Some("64000"), None);
    c.rb.defaults.daily_turnover_usd = Some(d("1000000000000000"));
    assert_eq!(daily_cap(&c.rb.defaults), Ok(None));
    assert_eq!(run_uncounted(&c, &o, "6496"), Ok(x("6496")));
    assert_eq!(
        run(&c, &o, "64000", "6496", "1000000000000000"),
        Ok(x("6496")),
        "whatever was traded today"
    );
    for cap in ["999999999999999", "1000000000000001"] {
        c.rb.defaults.daily_turnover_usd = Some(d(cap));
        assert_eq!(daily_cap(&c.rb.defaults), Ok(Some(x(cap))));
        assert_eq!(
            run_uncounted(&c, &o, "6496"),
            Err(RefusalReason::TurnoverNotYetCounted),
            "{cap}"
        );
        assert_eq!(
            run(&c, &o, "64000", "6496", cap),
            Err(RefusalReason::DailyTurnoverExceeded),
            "{cap}"
        );
    }
    c.rb.defaults.daily_turnover_usd = None;
    assert_eq!(daily_cap(&c.rb.defaults), Ok(None));
}

#[test]
fn an_order_cap_of_exactly_10_to_the_15_is_no_cap() {
    let mut c = case();
    unbounded(&mut c);
    let o = order(&c, "linear:BTCUSDT", "0.1", Some("64000"), None);
    let over = "1000000000000002";
    c.rb.defaults.max_order_notional_usd = Some(d("1000000000000000"));
    assert_eq!(run_uncounted(&c, &o, over), Ok(x(over)));
    for cap in ["999999999999999", "1000000000000001"] {
        c.rb.defaults.max_order_notional_usd = Some(d(cap));
        assert_eq!(run_uncounted(&c, &o, cap), Ok(x(cap)), "inclusive");
        assert_eq!(
            run_uncounted(&c, &o, over),
            Err(RefusalReason::OrderTooLarge),
            "{cap}"
        );
    }
}

#[test]
fn a_leverage_cap_of_exactly_1000_is_no_cap() {
    let mut c = case();
    for (cap, leverage, ok) in [
        ("1000", "1001", true),
        ("999", "999", true),
        ("999", "1000", false),
        ("1001", "1001", true),
        ("1001", "1002", false),
    ] {
        c.rb.defaults.max_leverage = Some(d(cap));
        let r = decide(&c, "linear:BTCUSDT", "0.1", "64000", Some(leverage), "0");
        if ok {
            assert_eq!(r, Ok(x("6496")), "cap {cap}, leverage {leverage}");
        } else {
            assert_eq!(
                r,
                Err(RefusalReason::LeverageTooHigh),
                "cap {cap}, leverage {leverage}"
            );
        }
    }
}

/// FORMATS §71.152: turnover is counted only for a cap the rule book sets. Unset: an index not yet rebuilt (and no
/// switches known) never refuses. Set: the same order is TurnoverNotYetCounted until it can be counted.
#[test]
fn formats_71_152_turnover_is_counted_only_for_a_set_cap() {
    let mut c = case();
    let o = order(&c, "linear:BTCUSDT", "0.1", Some("64000"), None);
    let band = band_for(&c.rb, &o, &d("64000")).unwrap();
    let not_rebuilt = index::AccountIndex::new(index_with(&c, "0").account().clone());
    assert!(!not_rebuilt.is_rebuilt());
    let active_switches = NoHistory(active);
    let run_with = |c: &Case, sw: Option<&dyn index::Switches>| {
        check(&Input {
            rulebook: &c.rb,
            order: &o,
            reference_price: &d("64000"),
            band: &band,
            notional_usd: &d("6496"),
            size_usd: &d("6496"),
            index: &not_rebuilt,
            switches: sw,
            now: NOON,
        })
    };
    let nc = Err(RefusalReason::TurnoverNotYetCounted);
    c.rb.defaults.daily_turnover_usd = Some(d("500000"));
    assert_eq!(
        run_with(&c, Some(&active_switches)),
        nc,
        "cap set, not rebuilt"
    );
    assert_eq!(run_with(&c, None), nc, "cap set, switches unknown");
    c.rb.defaults.daily_turnover_usd = None;
    assert_eq!(
        run_with(&c, None),
        Ok(x("6496")),
        "cap unset: never counted"
    );
    assert_eq!(run_with(&c, Some(&active_switches)), Ok(x("6496")));
}

/// The size limit is held against the size, the daily cap against the value, and the value is what is approved.
#[test]
fn the_size_limit_takes_the_size_and_the_daily_cap_the_value() {
    let c = case(); // at most 50 000 an order and 500 000 a day
    let o = order(&c, "linear:BTCUSDT", "0.1", Some("64000"), None);
    let band = band_for(&c.rb, &o, &d("64000")).unwrap();
    let go = |size: &str, value: &str, used: &str| {
        check(&Input {
            rulebook: &c.rb,
            order: &o,
            reference_price: &d("64000"),
            band: &band,
            notional_usd: &d(value),
            size_usd: &d(size),
            index: &index_with(&c, used),
            switches: Some(&NoHistory(active)),
            now: NOON,
        })
    };
    assert_eq!(go("3000", "320000", "0"), Ok(x("320000")));
    assert_eq!(go("50000", "320000", "180000"), Ok(x("320000")));
    assert_eq!(
        go("50000.01", "320000", "0"),
        Err(RefusalReason::OrderTooLarge)
    );
    assert_eq!(
        go("3000", "320000", "180000.01"),
        Err(RefusalReason::DailyTurnoverExceeded)
    );
    for bad in ["0", "-1", "", "1e3"] {
        assert!(is_malformed(&go(bad, "6400", "0")), "size {bad:?}");
    }
}

/// Every kind of reduce-only order at every exchange: only those whose exchange documents that it enforces the flag for
/// them pass a limit. All others are checked like the same order without the flag.
#[test]
fn reduce_only_lifts_limits_only_where_the_exchange_enforces_it() {
    use pb_formats::order::{ChangeAction, MarginMode, OrderChange, OrderIdKind, Trigger};
    const ALL: [Exchange; 5] = [
        Exchange::Bybit,
        Exchange::Okx,
        Exchange::Binance,
        Exchange::Deribit,
        Exchange::Coinbase,
    ];
    let exempt = [
        (Exchange::Bybit, "linear"),
        (Exchange::Bybit, "inverse"),
        (Exchange::Deribit, "future"),
    ];
    let limit: fn(&mut OrderRequest) = |_| {};
    let market: fn(&mut OrderRequest) = |o| {
        o.order_type = OrderType::Market;
        o.price = None;
    };
    let stop_market: fn(&mut OrderRequest) = |o| {
        o.order_type = OrderType::Market;
        o.price = None;
        o.trigger = Some(Trigger {
            price: Decimal("64000".into()),
            direction: None,
        });
    };
    let stop_limit: fn(&mut OrderRequest) = |o| {
        o.trigger = Some(Trigger {
            price: Decimal("64000".into()),
            direction: None,
        });
    };
    let take_profit: fn(&mut OrderRequest) = |o| o.take_profit = Some(Decimal("65000".into()));
    let stop_loss: fn(&mut OrderRequest) = |o| o.stop_loss = Some(Decimal("63000".into()));
    let cash: fn(&mut OrderRequest) = |o| o.margin_mode = Some(MarginMode::Cash);
    let cross: fn(&mut OrderRequest) = |o| o.margin_mode = Some(MarginMode::Cross);
    let isolated: fn(&mut OrderRequest) = |o| o.margin_mode = Some(MarginMode::Isolated);
    let amend: fn(&mut OrderRequest) = |o| {
        o.change = Some(OrderChange {
            action: ChangeAction::Amend,
            exchange_order_id: "ex-1".into(),
            kind: OrderIdKind::Order,
        })
    };
    let mut c = case(); // at most 50 000 an order and 500 000 a day
    let mut lifted = 0;
    for exchange in ALL {
        for category in symbol::supported_categories(exchange) {
            let listed = exempt.contains(&(exchange, *category));
            let deribit = exchange == Exchange::Deribit;
            for (kind, edit, documented) in [
                ("limit", limit, true),
                ("market", market, true),
                ("stop-market", stop_market, false),
                ("stop-limit", stop_limit, false),
                ("take-profit attached", take_profit, false),
                ("stop-loss attached", stop_loss, false),
                ("cash", cash, false),
                ("cross", cross, deribit),
                ("isolated", isolated, false),
                ("amend", amend, false),
            ] {
                let why = format!("{exchange:?} {category} {kind}");
                let mut o = order(&c, &format!("{category}:X"), "0.1", Some("64000"), None);
                o.exchange = exchange;
                edit(&mut o);
                for flag in [false, true] {
                    o.reduce_only = flag;
                    let free = flag && listed && documented;
                    lifted += usize::from(free);
                    let want = |refusal| if free { Ok(()) } else { Err(refusal) };
                    let go = |c: &Case, notional: &str, used: &str| {
                        run(c, &o, "64000", notional, used).map(|_| ())
                    };
                    c.rb.defaults.markets = None;
                    assert_eq!(
                        go(&c, "50000.01", "0"),
                        want(RefusalReason::OrderTooLarge),
                        "{why}, size"
                    );
                    assert_eq!(
                        go(&c, "6400", "493600.01"),
                        want(RefusalReason::DailyTurnoverExceeded),
                        "{why}, turnover"
                    );
                    assert_eq!(go(&c, "6400", "0"), Ok(()), "{why}: within every limit");
                    let cap = if free { None } else { Some(x("500000")) };
                    assert_eq!(daily_cap_for(&c.rb, &o), Ok(cap), "{why}, cap");
                    c.rb.defaults.markets = Some(vec!["linear:BTCUSDT".into()]);
                    assert_eq!(
                        go(&c, "6400", "0"),
                        want(RefusalReason::MarketNotAllowed),
                        "{why}, market list"
                    );
                }
            }
        }
    }
    assert_eq!(
        lifted,
        3 * 2 + 1,
        "limit and market in each, cross on Deribit"
    );
}
