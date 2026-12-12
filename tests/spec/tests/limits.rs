//! level: component
//! Order limits (S:Rule books; F§13.12, §40, §56, §61) through the port in sut/limits.rs, wired to the
//! box-limits crate (master 3304939 onwards), and box-records' ledger verifier (sut::ledger_port).

use pb_formats::order::RefusalReason;
use pb_formats::rulebook::RuleBook;
use pb_formats::{Decimal, Hash32, KeyRef, TenantId};
use pb_spec_tests::fixtures::rulebook::*;
use pb_spec_tests::fixtures::T0;
use pb_spec_tests::sut::limits::{check, Input};

struct Case {
    rb: RuleBook,
    tenant: TenantId,
    key: KeyRef,
}

fn case() -> Case {
    let rb = genesis("keys.example.test", &[Hash32::of(b"approver")], 1, T0);
    let tenant = tenant_id(&rb);
    Case {
        rb,
        tenant,
        key: Hash32::of(b"arn:aws:kms:eu-central-1:111122223333:key/SPEC"),
    }
}

/// Decision for a limit order of `qty` at `price`, reference `px`, turnover so far `turnover`. The
/// adapter's notional is counted at the upper band edge, px × (1 + 150 bps), for both sides (F§61.5).
fn decide(
    c: &Case,
    symbol: &str,
    qty: &str,
    price: &str,
    lev: Option<&str>,
    px: &str,
    turnover: &str,
) -> Result<(), RefusalReason> {
    let o = order(&c.tenant, &c.key, c.rb.version, symbol, qty, price, lev);
    check(&Input {
        rulebook: &c.rb,
        order: &o,
        reference_price: &Decimal(px.into()),
        notional_usd: &linear_notional(qty, &upper_edge(px)),
        turnover_today_usd: &Decimal(turnover.into()),
        now: pb_spec_tests::fixtures::now_ms(),
    })
}

/// The default rule book's upper band edge, `px` × 1.015, exactly.
fn upper_edge(px: &str) -> String {
    linear_notional(px, "1.015").0
}

/// What a linear-instrument adapter computes (F§52.8): qty × price, exactly (decimal strings).
fn linear_notional(qty: &str, price: &str) -> Decimal {
    fn parse(s: &str) -> (i128, u32) {
        let (int, frac) = s.split_once('.').unwrap_or((s, ""));
        let digits = format!("{int}{frac}");
        (digits.parse().expect("decimal"), frac.len() as u32)
    }
    let ((a, sa), (b, sb)) = (parse(qty), parse(price));
    let (m, scale) = (a * b, sa + sb);
    let neg = m < 0;
    let s = format!("{:0>width$}", m.unsigned_abs(), width = scale as usize + 1);
    let (i, f) = s.split_at(s.len() - scale as usize);
    let f = f.trim_end_matches('0');
    let body = if f.is_empty() {
        i.to_string()
    } else {
        format!("{i}.{f}")
    };
    Decimal(if neg { format!("-{body}") } else { body })
}

// covers: SPEC-RB-14
#[test]
#[ignore = "spec gate"]
fn market_must_be_allowed() {
    let mut c = case();
    assert_eq!(
        decide(&c, "linear:BTCUSDT", "0.1", "64000", None, "64000", "0"),
        Ok(())
    );
    assert_eq!(
        decide(&c, "linear:SOLUSDT", "1", "150", None, "150", "0"),
        Err(RefusalReason::MarketNotAllowed)
    );
    c.rb.defaults.markets = None;
    assert_eq!(
        decide(&c, "linear:SOLUSDT", "1", "150", None, "150", "0"),
        Ok(()),
        "markets: None allows every market"
    );
}

// covers: SPEC-RB-15
#[test]
#[ignore = "spec gate"]
fn order_size_limit_is_inclusive() {
    let c = case();
    // The limit applies to the counted notional (qty × the upper edge 64 960, F§61.5); 50 000 is
    // max_order_notional_usd exactly.
    let o = order(
        &c.tenant,
        &c.key,
        c.rb.version,
        "linear:BTCUSDT",
        "0.77",
        "64000",
        None,
    );
    assert_eq!(
        check_order(&c, &o, "64000", &d("50000"), "0"),
        Ok(()),
        "the limit is inclusive"
    );
    assert_eq!(
        check_order(&c, &o, "64000", &d("50000.0001"), "0"),
        Err(RefusalReason::OrderTooLarge)
    );
    // 0.77 × 64 960 = 50 019.2: over, though 0.77 × 64 000 = 49 280 would not be.
    assert_eq!(
        decide(&c, "linear:BTCUSDT", "0.77", "64000", None, "64000", "0"),
        Err(RefusalReason::OrderTooLarge)
    );
}

// covers: SPEC-RB-16
#[test]
#[ignore = "spec gate"]
fn leverage_limit() {
    let c = case();
    assert_eq!(
        decide(
            &c,
            "linear:BTCUSDT",
            "0.1",
            "64000",
            Some("3"),
            "64000",
            "0"
        ),
        Ok(())
    );
    assert_eq!(
        decide(
            &c,
            "linear:BTCUSDT",
            "0.1",
            "64000",
            Some("3.01"),
            "64000",
            "0"
        ),
        Err(RefusalReason::LeverageTooHigh)
    );
}

// covers: SPEC-RB-17
#[test]
#[ignore = "spec gate"]
fn price_must_be_inside_the_band_around_the_exchange_price() {
    let c = case();
    // 150 bps of 64 000 = 960: [63 040, 64 960] is inside.
    for p in ["63040", "64960", "64000"] {
        assert_eq!(
            decide(&c, "linear:BTCUSDT", "0.1", p, None, "64000", "0"),
            Ok(()),
            "price {p}"
        );
    }
    for p in ["63039", "64961", "1"] {
        assert_eq!(
            decide(&c, "linear:BTCUSDT", "0.1", p, None, "64000", "0"),
            Err(RefusalReason::PriceOutsideBand),
            "price {p}"
        );
    }
}

// covers: SPEC-RB-18
#[test]
#[ignore = "spec gate"]
fn daily_turnover_limit() {
    let c = case();
    // daily_turnover_usd = 500 000; order notional 0.1 × 64 960 = 6 496 (upper edge, F§61.5).
    assert_eq!(
        decide(
            &c,
            "linear:BTCUSDT",
            "0.1",
            "64000",
            None,
            "64000",
            "493504"
        ),
        Ok(()),
        "reaching the limit exactly"
    );
    assert_eq!(
        decide(
            &c,
            "linear:BTCUSDT",
            "0.1",
            "64000",
            None,
            "64000",
            "493505"
        ),
        Err(RefusalReason::DailyTurnoverExceeded)
    );
}

// covers: SPEC-RB-19
#[test]
#[ignore = "spec gate"]
fn per_account_rules_replace_the_defaults() {
    let mut c = case();
    let mut strict = default_rules();
    strict.max_order_notional_usd = Some(d("1000"));
    strict.markets = Some(vec!["linear:ETHUSDT".into()]);
    c.rb.accounts.insert(c.key.0.clone(), strict);
    assert_eq!(
        decide(&c, "linear:BTCUSDT", "0.01", "64000", None, "64000", "0"),
        Err(RefusalReason::MarketNotAllowed),
        "account's own market list"
    );
    assert_eq!(
        decide(&c, "linear:ETHUSDT", "1", "3000", None, "3000", "0"),
        Err(RefusalReason::OrderTooLarge),
        "account's own size limit"
    );
    assert_eq!(
        decide(&c, "linear:ETHUSDT", "0.3", "3000", None, "3000", "0"),
        Ok(())
    );
    // A looser account rule wins over a stricter default: the account entry replaces the defaults
    // instead of taking the stricter of both.
    let mut loose = default_rules();
    loose.max_leverage = Some(d("10"));
    c.rb.accounts.insert(c.key.0.clone(), loose);
    assert_eq!(
        decide(
            &c,
            "linear:BTCUSDT",
            "0.1",
            "64000",
            Some("5"),
            "64000",
            "0"
        ),
        Ok(()),
        "leverage 5 is above the default (3) but inside the account's own limit (10)"
    );
}

// covers: SPEC-ORD-12, SPEC-ORD-16, SPEC-RB-15, SPEC-RB-17
#[test]
#[ignore = "spec gate"]
fn market_orders_are_band_protected_and_counted_at_the_band_edge() {
    let c = case();
    // A market buy is sent as IOC limit at ref × (1 + 150 bps) = 64 960; notional = qty × 64 960.
    let market = |qty: &str| {
        let mut o = order(
            &c.tenant,
            &c.key,
            c.rb.version,
            "linear:BTCUSDT",
            qty,
            "0",
            None,
        );
        o.order_type = pb_formats::order::OrderType::Market;
        o.price = None;
        check(&Input {
            rulebook: &c.rb,
            order: &o,
            reference_price: &Decimal("64000".into()),
            notional_usd: &linear_notional(qty, "64960"),
            turnover_today_usd: &Decimal("0".into()),
            now: pb_spec_tests::fixtures::now_ms(),
        })
    };
    // 0.77 × 64 960 = 50 019.2 > 50 000 (at the reference price it would be 49 280, inside the limit).
    assert_eq!(
        market("0.77"),
        Err(RefusalReason::OrderTooLarge),
        "notional counts at the band edge, not the reference"
    );
    // 0.76 × 64 960 = 49 369.6.
    assert_eq!(market("0.76"), Ok(()));
}

// covers: SPEC-RB-17, SPEC-ORD-12, SPEC-ORD-16
#[test]
#[ignore = "spec gate"]
fn the_band_applies_to_sells_and_every_order_counts_at_the_upper_edge() {
    // A sell's IOC limit sits at the lower edge but may fill above it, so the counted notional is
    // qty × the upper edge for every order, either side (F§61.5): 0.1 × 64 960 = 6 496.
    let c = case();
    let sell = |order_type: pb_formats::order::OrderType, price: Option<&str>| {
        let mut o = order(
            &c.tenant,
            &c.key,
            c.rb.version,
            "linear:BTCUSDT",
            "0.1",
            price.unwrap_or("0"),
            None,
        );
        o.side = pb_formats::order::Side::Sell;
        o.order_type = order_type;
        o.price = price.map(d);
        check(&Input {
            rulebook: &c.rb,
            order: &o,
            reference_price: &Decimal("64000".into()),
            notional_usd: &linear_notional("0.1", "64960"),
            turnover_today_usd: &Decimal("0".into()),
            now: pb_spec_tests::fixtures::now_ms(),
        })
    };
    use pb_formats::order::OrderType::{Limit, Market};
    assert_eq!(
        sell(Limit, Some("63040")),
        Ok(()),
        "sell at the lower band edge"
    );
    assert_eq!(
        sell(Limit, Some("63039")),
        Err(RefusalReason::PriceOutsideBand),
        "dumping below the band (into an attacker's bids)"
    );
    assert_eq!(
        sell(Limit, Some("64961")),
        Err(RefusalReason::PriceOutsideBand),
        "the band is two-sided"
    );
    assert_eq!(
        sell(Market, None),
        Ok(()),
        "a market sell goes out as IOC limit at the lower edge, counted at the upper"
    );
}

// covers: SPEC-ORD-16
#[test]
#[ignore = "spec gate"]
fn box_limits_uses_the_adapters_notional_never_its_own() {
    // An inverse perpetual: qty is the contract's USD amount, so the adapter reports 10 USD (F§52.8).
    // A box-limits that recomputed qty × band edge (10 × 64 960 = 649 600) would refuse it.
    let mut c = case();
    c.rb.defaults.markets = Some(vec!["future:BTC-PERPETUAL".into()]);
    let mut o = order(
        &c.tenant,
        &c.key,
        c.rb.version,
        "future:BTC-PERPETUAL",
        "10",
        "0",
        None,
    );
    // `future:` is a Deribit category (F§61.7); on Bybit it would be Malformed.
    o.exchange = pb_formats::Exchange::Deribit;
    o.order_type = pb_formats::order::OrderType::Market;
    o.price = None;
    let decide = |notional: &str| {
        check(&Input {
            rulebook: &c.rb,
            order: &o,
            reference_price: &Decimal("64000".into()),
            notional_usd: &Decimal(notional.into()),
            turnover_today_usd: &Decimal("0".into()),
            now: pb_spec_tests::fixtures::now_ms(),
        })
    };
    assert_eq!(
        decide("10"),
        Ok(()),
        "10 USD of inverse contracts is far inside the 50 000 limit"
    );
    assert_eq!(
        decide("50001"),
        Err(RefusalReason::OrderTooLarge),
        "and the adapter's notional is what the size limit applies to"
    );
}

// covers: SPEC-RB-15
#[test]
#[ignore = "spec gate"]
fn non_positive_quantities_and_prices_are_refused() {
    let c = case();
    for (qty, price) in [
        ("0", "64000"),
        ("-0.1", "64000"),
        ("0.1", "0"),
        ("0.1", "-64000"),
    ] {
        let o = order(
            &c.tenant,
            &c.key,
            c.rb.version,
            "linear:BTCUSDT",
            qty,
            price,
            None,
        );
        let r = check(&Input {
            rulebook: &c.rb,
            order: &o,
            reference_price: &Decimal("64000".into()),
            notional_usd: &linear_notional(qty, "64960"),
            turnover_today_usd: &Decimal("0".into()),
            now: pb_spec_tests::fixtures::now_ms(),
        });
        assert!(r.is_err(), "qty {qty} at {price} must be refused (a negative notional would pass every max check), got {r:?}");
    }
}

/// box-limits' decision for an already-built order, with the adapter's notional (F§56.5).
fn check_order(
    c: &Case,
    o: &pb_formats::order::OrderRequest,
    px: &str,
    notional: &Decimal,
    turnover: &str,
) -> Result<(), RefusalReason> {
    check(&Input {
        rulebook: &c.rb,
        order: o,
        reference_price: &Decimal(px.into()),
        notional_usd: notional,
        turnover_today_usd: &Decimal(turnover.into()),
        now: pb_spec_tests::fixtures::now_ms(),
    })
}

// covers: SPEC-ORD-21
#[test]
#[ignore = "spec gate"]
fn markets_match_with_their_category() {
    // Rule-book market lists use `<category>:<native symbol>` (F§57.4); the category is part of the
    // name. The defaults list linear:BTCUSDT and linear:ETHUSDT.
    let c = case();
    assert_eq!(
        decide(&c, "spot:BTCUSDT", "0.1", "64000", None, "64000", "0"),
        Err(RefusalReason::MarketNotAllowed),
        "spot BTCUSDT is not the listed linear BTCUSDT"
    );
    for bare in ["BTCUSDT", ":BTCUSDT", "linear:"] {
        let r = decide(&c, bare, "0.1", "64000", None, "64000", "0");
        assert!(
            r.is_err(),
            "a symbol without its category ({bare}) is refused (Malformed at the adapter, F§57.4), got {r:?}"
        );
    }
    assert_eq!(
        decide(&c, "linear:BTCUSDT", "0.1", "64000", None, "64000", "0"),
        Ok(())
    );
}

// covers: SPEC-RB-32
#[test]
#[ignore = "spec gate"]
fn leverage_none_is_not_checked() {
    let mut c = case();
    let mut tight = default_rules();
    tight.max_leverage = Some(d("0.5"));
    c.rb.accounts.insert(c.key.0.clone(), tight);
    assert_eq!(
        decide(&c, "linear:BTCUSDT", "0.1", "64000", None, "64000", "0"),
        Ok(()),
        "no leverage given is no leverage check, even under a 0.5× limit (F§71.152)"
    );
    // A given leverage is still checked against a set limit.
    assert_eq!(
        decide(
            &c,
            "linear:BTCUSDT",
            "0.1",
            "64000",
            Some("1"),
            "64000",
            "0"
        ),
        Err(RefusalReason::LeverageTooHigh)
    );
    assert_eq!(
        decide(
            &c,
            "linear:BTCUSDT",
            "0.1",
            "64000",
            Some("0.5"),
            "64000",
            "0"
        ),
        Ok(())
    );
}

// covers: SPEC-RB-33
#[test]
#[ignore = "spec gate"]
fn reduce_only_is_exempt_from_the_turnover_cap_only() {
    let c = case();
    let order_of = |symbol: &str, qty: &str, price: &str, reduce_only: bool| {
        let mut o = order(&c.tenant, &c.key, c.rb.version, symbol, qty, price, None);
        o.reduce_only = reduce_only;
        o
    };
    // 499 999 of 500 000 used; 0.1 × 64 960 = 6 496 more (counted at the upper edge, F§61.5).
    let at_cap = "499999";
    let plain = order_of("linear:BTCUSDT", "0.1", "64000", false);
    assert_eq!(
        check_order(
            &c,
            &plain,
            "64000",
            &linear_notional("0.1", "64960"),
            at_cap
        ),
        Err(RefusalReason::DailyTurnoverExceeded)
    );
    let closing = order_of("linear:BTCUSDT", "0.1", "64000", true);
    assert_eq!(
        check_order(
            &c,
            &closing,
            "64000",
            &linear_notional("0.1", "64960"),
            at_cap
        ),
        Ok(()),
        "a tenant at its cap can always reduce a position (F§56.4)"
    );
    let big = order_of("linear:BTCUSDT", "0.79", "64000", true);
    assert_eq!(
        check_order(&c, &big, "64000", &linear_notional("0.79", "64960"), "0"),
        Err(RefusalReason::OrderTooLarge),
        "max order notional still applies to reduce-only"
    );
    let dumping = order_of("linear:BTCUSDT", "0.1", "63000", true);
    assert_eq!(
        check_order(&c, &dumping, "64000", &linear_notional("0.1", "64960"), "0"),
        Err(RefusalReason::PriceOutsideBand),
        "the band still applies: it is what stops dumping at bad prices"
    );
    let elsewhere = order_of("linear:SOLUSDT", "1", "150", true);
    assert_eq!(
        check_order(&c, &elsewhere, "150", &linear_notional("1", "152.25"), "0"),
        Err(RefusalReason::MarketNotAllowed),
        "and so does the market list"
    );
}

// covers: SPEC-RB-31
#[test]
#[ignore = "spec gate"]
fn limits_arithmetic_is_exact_or_malformed() {
    let c = case();
    let o = order(
        &c.tenant,
        &c.key,
        c.rb.version,
        "linear:BTCUSDT",
        "0.1",
        "64000",
        None,
    );
    // Today's turnover at the top of the decimal range: adding the order would overflow.
    let r = check_order(
        &c,
        &o,
        "64000",
        &linear_notional("0.1", "64960"),
        "79228162514264337593543950335",
    );
    // The check is written notional <= cap - turnover (F§61.6): it can't overflow, and a negative
    // remainder refuses on the cap.
    assert_eq!(
        r,
        Err(RefusalReason::DailyTurnoverExceeded),
        "turnover past the cap is DailyTurnoverExceeded, never an overflow"
    );
    // A reference whose band edge (× 1.015) has more digits than an exact decimal can hold.
    let r = check_order(
        &c,
        &o,
        "64000.000000000000000000000001",
        &linear_notional("0.1", "64960"),
        "0",
    );
    assert!(
        matches!(r, Err(RefusalReason::Malformed { .. })),
        "a band edge that would need rounding is Malformed, never rounded (F§56.1), got {r:?}"
    );
}

// ---------- turnover recount and the per-account index (F§13.12, §14.7, §40.3–40.4) ----------

mod index_fixtures {
    use pb_formats::api::{BoxOrdersResponse, RecordSigner};
    use pb_formats::canonical::canonical_hash;
    use pb_formats::order::OrderRequest;
    use pb_formats::record::{BoxRecord, Decision, PinnedRecordKey, RecordBody};
    use pb_formats::{B64u, Hash32, UnixMillis, FORMAT_VERSION};
    use pb_spec_tests::fixtures::mldsa::MlDsaKey;
    use pb_spec_tests::fixtures::releaselog::pcrs;
    use pb_spec_tests::sut::limits::PageVerifier;

    pub struct Signer {
        pub key: MlDsaKey,
        pub pcr0: String,
        pub boot: B64u,
        pub seq: std::cell::Cell<u64>,
    }

    impl Signer {
        pub fn new() -> Self {
            Signer {
                key: MlDsaKey::from_label("limits record key"),
                pcr0: pcrs("limits box").pcr0,
                boot: B64u::encode(&[3u8; 16]),
                seq: std::cell::Cell::new(0),
            }
        }
        /// The pin the box holds for this key (made from a verified attestation; BOX-19).
        pub fn pinned(&self) -> PinnedRecordKey {
            let pk = self.key.public_key();
            PinnedRecordKey {
                pcr0: self.pcr0.clone(),
                record_key_id: Hash32::of(&pk),
                record_public_key: B64u::encode(&pk),
                attestation_sha256: Hash32::of(b"attestation"),
                pinned_at: 0,
            }
        }
        /// How a ledger page lists the key, with the attestation document b"attestation". box-records'
        /// verifier (`sut::ledger_port`) accepts it only where the test's `Attestations` stand-in says
        /// that document binds this PCR0 and key; box-limits' own tests verify through the `PinVerifier`
        /// double, which accepts listed, pinned keys (F§56.2).
        pub fn pin(&self) -> RecordSigner {
            RecordSigner {
                pinned: self.pinned(),
                attestation_document: B64u::encode(b"attestation"),
            }
        }
        /// A signed `order_decision` record for `order` at `at`.
        pub fn decision(
            &self,
            order: &OrderRequest,
            at: UnixMillis,
            decision: Decision,
        ) -> BoxRecord {
            self.seq.set(self.seq.get() + 1);
            let mut r = BoxRecord {
                v: FORMAT_VERSION,
                at,
                box_pcr0: self.pcr0.clone(),
                boot_id: self.boot.clone(),
                seq: self.seq.get(),
                record_key_id: Hash32::of(&self.key.public_key()),
                tenant: Some(order.tenant.clone()),
                identity: None,
                body: RecordBody::OrderDecision {
                    request_id: order.request_id.clone(),
                    tenant: order.tenant.clone(),
                    key_ref: order.key_ref.clone(),
                    rulebook_version: order.rulebook_version_seen,
                    symbol: order.symbol.clone(),
                    order_hash: canonical_hash(order).unwrap(),
                    decision,
                },
                sig: B64u(String::new()),
            };
            r.sig = B64u::encode(&self.key.sign(&r.signing_bytes().unwrap()));
            r
        }
        pub fn page(
            &self,
            records: Vec<BoxRecord>,
            next_cursor: Option<&str>,
        ) -> BoxOrdersResponse {
            BoxOrdersResponse {
                v: FORMAT_VERSION,
                signers: vec![self.pin()],
                // Each record reached the ledger on its own UTC day.
                records: records
                    .into_iter()
                    .map(|record| pb_formats::api::OrderRecord {
                        arrived_day_ms: record.at
                            - record.at.rem_euclid(pb_spec_tests::fixtures::DAY),
                        record,
                    })
                    .collect(),
                next_cursor: next_cursor.map(String::from),
            }
        }
    }

    /// A stand-in for the verifier box-main wires into box-limits (F§56.2, §61.4, §61.9). It accepts a
    /// page only if every record's key is listed on the page and pinned here and its signature
    /// verifies (box-records' `verify_record`); a record's signer PCR0 is its pin's. `moves` makes freshness change once the first page has been verified (an off switch
    /// landing mid-read), so only a check after the pages notices; `stale` makes taking a snapshot fail.
    #[derive(Default)]
    pub struct PinVerifier {
        pub pins: Vec<PinnedRecordKey>,
        pub moves: bool,
        pub stale: bool,
        taken: u64,
        /// The freshness that is current now.
        current: u64,
        /// The snapshot each `verify` call was made under, in order.
        pub verified_under: Vec<u64>,
    }

    impl PinVerifier {
        pub fn new(pins: Vec<PinnedRecordKey>) -> Self {
            PinVerifier {
                pins,
                ..Default::default()
            }
        }
        /// How many snapshots have been taken.
        pub fn snapshots_taken(&self) -> u64 {
            self.taken
        }
    }

    impl PageVerifier for PinVerifier {
        fn snapshot(&mut self) -> Result<u64, String> {
            if self.stale {
                return Err("release log not fresh".into());
            }
            self.taken += 1;
            self.current = self.taken;
            Ok(self.current)
        }
        fn verify(
            &mut self,
            snapshot: u64,
            page: &BoxOrdersResponse,
        ) -> Result<Vec<BoxRecord>, String> {
            self.verified_under.push(snapshot);
            if self.moves && self.verified_under.len() == 1 {
                self.current += 1_000; // freshness moved after the first page
            }
            page.records
                .iter()
                .map(|o| {
                    let record = &o.record;
                    // Like the real verifier, only a key the record's own page lists can vouch for it.
                    if !page
                        .signers
                        .iter()
                        .any(|s| s.pinned.record_key_id == record.record_key_id)
                    {
                        return Err("record key not among the page's signers".to_string());
                    }
                    let pin = self
                        .pins
                        .iter()
                        .find(|p| p.record_key_id == record.record_key_id)
                        .ok_or("unknown record key")?;
                    box_records::verify_record(record, pin).map_err(|e| format!("{e:?}"))?;
                    Ok(record.clone())
                })
                .collect()
        }
        fn unchanged(&self, snapshot: u64) -> bool {
            snapshot == self.current
        }
        fn signer_pcr0(&self, record: &BoxRecord) -> String {
            self.pins
                .iter()
                .find(|p| p.record_key_id == record.record_key_id)
                .map(|p| p.pcr0.clone())
                .unwrap_or_else(|| record.box_pcr0.clone())
        }
    }
}

use index_fixtures::{PinVerifier, Signer};
use pb_formats::record::Decision;
use pb_spec_tests::fixtures::{DAY, MINUTE};
use pb_spec_tests::sut::limits::{rebuild_account, turnover_today, Account, ExchangeOrder};

const NOON: i64 = T0 + DAY / 2;

fn approved(n: &str) -> Decision {
    Decision::Approved { notional_usd: d(n) }
}

fn account(c: &Case) -> Account {
    Account {
        tenant: c.tenant.clone(),
        key_ref: c.key.clone(),
    }
}

/// The scenario every recount test uses: A sent, B approved then refused (KMS down), C approved
/// twice (a retried write), D refused by the checks, E approved yesterday, F approved at 00:00.
fn day_of_records(
    c: &Case,
    s: &Signer,
) -> (
    Vec<pb_formats::record::BoxRecord>,
    Vec<pb_formats::order::OrderRequest>,
) {
    // Each request_id carries its own arrival time (UUIDv7, F§40.2): the time of its first record.
    let first_at = [
        T0 + 3_600_000,
        T0 + 3_700_000,
        T0 + 3_800_000,
        T0 + 3_900_000,
        T0 - MINUTE,
        T0,
    ];
    let o: Vec<_> = first_at
        .iter()
        .enumerate()
        .map(|(i, at)| {
            let mut o = order(
                &c.tenant,
                &c.key,
                1,
                "linear:BTCUSDT",
                "0.01",
                "64000",
                None,
            );
            o.request_id = pb_spec_tests::fixtures::uuid_v7(*at, &format!("limits order {i}"));
            o
        })
        .collect();
    let r = vec![
        s.decision(&o[0], T0 + 3_600_000, approved("1000")),
        s.decision(
            &o[0],
            T0 + 3_601_000,
            Decision::Sent {
                exchange_order_id: "X-A".into(),
            },
        ),
        s.decision(&o[1], T0 + 3_700_000, approved("2000")),
        s.decision(
            &o[1],
            T0 + 3_701_000,
            Decision::Refused {
                refusal: RefusalReason::KmsUnavailable,
            },
        ),
        s.decision(&o[2], T0 + 3_800_000, approved("500")),
        s.decision(&o[2], T0 + 3_800_500, approved("500")),
        s.decision(
            &o[3],
            T0 + 3_900_000,
            Decision::Refused {
                refusal: RefusalReason::MarketNotAllowed,
            },
        ),
        s.decision(&o[4], T0 - MINUTE, approved("300")),
        s.decision(&o[5], T0, approved("400")),
    ];
    (r, o)
}

// covers: SPEC-ORD-7, SPEC-RB-18, SPEC-BOX-11
#[test]
#[ignore = "spec gate"]
fn turnover_is_approved_notional_minus_later_refusals_once_per_request_in_the_utc_day() {
    let c = case();
    let s = Signer::new();
    let (records, _) = day_of_records(&c, &s);
    // A 1000 + C 500 (once) + F 400 (00:00 UTC counts) ; B nets to 0 ; D never approved ; E yesterday.
    assert_eq!(turnover_today(&records, &account(&c), NOON), d("1900"));
    let mut shuffled = records.clone();
    shuffled.reverse();
    assert_eq!(
        turnover_today(&shuffled, &account(&c), NOON),
        d("1900"),
        "ledger order does not change the count"
    );
    assert_eq!(
        turnover_today(&records, &account(&c), T0 + DAY),
        d("0"),
        "the next UTC day starts from zero"
    );
}

// covers: SPEC-ORD-15, SPEC-ORD-6, SPEC-ORD-17
#[test]
#[ignore = "spec gate"]
fn the_index_is_used_only_after_every_page_has_been_read() {
    let c = case();
    let s = Signer::new();
    let (records, orders) = day_of_records(&c, &s);
    let (first, rest) = records.split_at(4);
    let pages = vec![
        Ok(s.page(first.to_vec(), Some("p2"))),
        Ok(s.page(rest.to_vec(), None)),
    ];
    let mut v = PinVerifier::new(vec![s.pinned()]);
    let idx =
        rebuild_account(&mut v, &account(&c), &pages, &[], &[], NOON).expect("all pages read");
    assert_eq!(
        (v.snapshots_taken(), v.verified_under.clone()),
        (1, vec![1, 1]),
        "one freshness snapshot, taken before the first page, for every page of the read (F§61.9)"
    );
    assert_eq!(idx.turnover_today_usd, d("1900"));
    let entry = |i: usize| {
        idx.requests
            .get(&orders[i].request_id)
            .unwrap_or_else(|| panic!("request {i} missing from the index"))
    };
    type Expect = (usize, fn(&Decision) -> bool, &'static str);
    let expected: [Expect; 6] = [
        (
            0,
            |d| matches!(d, Decision::Sent { .. }),
            "A: repeats are answered `sent`",
        ),
        (
            1,
            |d| matches!(d, Decision::Refused { .. }),
            "B: the newest decision wins",
        ),
        (2, |d| matches!(d, Decision::Approved { .. }), "C: approved"),
        (
            3,
            |d| matches!(d, Decision::Refused { .. }),
            "D: refusals are indexed too",
        ),
        (
            4,
            |d| matches!(d, Decision::Approved { .. }),
            "E: yesterday is in the window, though not in today's turnover",
        ),
        (
            5,
            |d| matches!(d, Decision::Approved { .. }),
            "F: approved at 00:00",
        ),
    ];
    for (i, ok, what) in expected {
        let e = entry(i);
        assert!(ok(&e.decision), "{what}: got {:?}", e.decision);
        assert_eq!(
            e.order_hash,
            pb_formats::canonical::canonical_hash(&orders[i]).unwrap(),
            "request {i}: the order hash a retry must match (F§40.1)"
        );
        assert_eq!(
            e.rulebook_version, orders[i].rulebook_version_seen,
            "request {i}"
        );
        assert_eq!(
            e.symbol, orders[i].symbol,
            "request {i}: the instrument, for order_status after a restart (F§52.6)"
        );
    }
    assert_eq!(idx.requests.len(), 6, "one entry per request_id");
    let truncated = vec![Ok(s.page(first.to_vec(), Some("p2")))];
    assert_eq!(
        rebuild_account(&mut v, &account(&c), &truncated, &[], &[], NOON),
        Err(RefusalReason::TurnoverNotYetCounted),
        "a page with next_cursor and nothing after it is truncated"
    );
    let failed = vec![
        Ok(s.page(first.to_vec(), Some("p2"))),
        Err("ledger timeout".into()),
    ];
    assert_eq!(
        rebuild_account(&mut v, &account(&c), &failed, &[], &[], NOON),
        Err(RefusalReason::TurnoverNotYetCounted),
        "any failed page"
    );
}

// covers: SPEC-ORD-18, SPEC-ORD-15, SPEC-LED-6
#[test]
#[ignore = "spec gate"]
fn box_limits_counts_only_what_its_page_verifier_accepts() {
    // box-limits verifies through its PageVerifier port (F§56.2): a page the verifier refuses stops
    // the account's count, never silently dropped.
    let c = case();
    let s = Signer::new();
    let (records, _) = day_of_records(&c, &s);
    let mut shrunk = records.clone();
    if let pb_formats::record::RecordBody::OrderDecision { decision, .. } = &mut shrunk[4].body {
        *decision = approved("1");
    }
    let page = |r: Vec<pb_formats::record::BoxRecord>| vec![Ok(s.page(r, None))];
    assert_eq!(
        rebuild_account(
            &mut PinVerifier::new(vec![s.pinned()]),
            &account(&c),
            &page(shrunk),
            &[],
            &[],
            NOON
        ),
        Err(RefusalReason::TurnoverNotYetCounted),
        "a record the verifier refuses (a shrunk approval)"
    );
    assert_eq!(
        rebuild_account(
            &mut PinVerifier::new(vec![]),
            &account(&c),
            &page(records.clone()),
            &[],
            &[],
            NOON
        ),
        Err(RefusalReason::TurnoverNotYetCounted),
        "records whose signer the verifier doesn't accept"
    );
    assert!(
        rebuild_account(
            &mut PinVerifier::new(vec![s.pinned()]),
            &account(&c),
            &page(records),
            &[],
            &[],
            NOON
        )
        .is_ok(),
        "the same records, verified, count"
    );
}

// covers: SPEC-ORD-25
#[test]
#[ignore = "spec gate"]
fn records_from_a_switched_off_version_may_only_restrict() {
    // F§61.4: a version switched off later may have been compromised before, and it signs its own
    // times. Its approvals still count, and every approval it signed inside the duplicate window (00:00
    // UTC yesterday onwards) counts toward today whatever date it claims; its request_ids stay
    // indexed; its refusals never reduce.
    let c = case();
    let s = Signer::new();
    let (records, orders) = day_of_records(&c, &s);
    let mut v = PinVerifier::new(vec![s.pinned()]);
    let idx = rebuild_account(
        &mut v,
        &account(&c),
        &[Ok(s.page(records, None))],
        &[],
        std::slice::from_ref(&s.pcr0),
        NOON,
    )
    .expect("switched-off records are still read");
    // A 1000 + B 2000 (its later refusal doesn't reduce) + C 500 + E 300 (dated yesterday, inside the
    // window: counted today) + F 400.
    assert_eq!(idx.turnover_today_usd, d("4200"));
    for o in &orders {
        assert!(
            idx.requests.contains_key(&o.request_id),
            "{}: stays in the duplicate index",
            o.request_id
        );
    }
}

// covers: SPEC-ORD-26
#[test]
#[ignore = "spec gate"]
fn a_read_is_one_freshness_snapshot_and_repeats_count_once() {
    // F§61.9: every page is verified under one freshness snapshot; if it changed by the end (an off
    // switch landing mid-read), nothing is counted and box-main starts over. A ledger repeating a
    // valid record changes nothing.
    let c = case();
    let s = Signer::new();
    let (records, _) = day_of_records(&c, &s);
    let (first, rest) = records.split_at(4);
    let pages = vec![
        Ok(s.page(first.to_vec(), Some("p2"))),
        Ok(s.page(rest.to_vec(), None)),
    ];
    let mut moving = PinVerifier::new(vec![s.pinned()]);
    moving.moves = true;
    assert_eq!(
        rebuild_account(&mut moving, &account(&c), &pages, &[], &[], NOON),
        Err(RefusalReason::TurnoverNotYetCounted),
        "the switch state changed during the read"
    );
    let mut stale = PinVerifier::new(vec![s.pinned()]);
    stale.stale = true;
    assert_eq!(
        rebuild_account(&mut stale, &account(&c), &pages, &[], &[], NOON),
        Err(RefusalReason::TurnoverNotYetCounted),
        "no fresh snapshot to read under"
    );
    // A (approved 1000) repeated on its own page and again on the next.
    let mut repeated = records.clone();
    repeated.insert(1, records[0].clone());
    let (p1, p2) = repeated.split_at(5);
    let mut p2 = p2.to_vec();
    p2.push(records[0].clone());
    let pages = vec![Ok(s.page(p1.to_vec(), Some("p2"))), Ok(s.page(p2, None))];
    let idx = rebuild_account(
        &mut PinVerifier::new(vec![s.pinned()]),
        &account(&c),
        &pages,
        &[],
        &[],
        NOON,
    )
    .expect("repeats are not an error");
    assert_eq!(
        idx.turnover_today_usd,
        d("1900"),
        "a repeated record counts once"
    );
}

// covers: SPEC-LED-28, SPEC-LED-11, SPEC-ORD-25
#[test]
#[ignore = "spec gate"]
fn the_ledger_verifier_accepts_attested_signers_and_refuses_the_rest() {
    // box-records' verify_page (what box-main runs on every ledger page, F§52.9) with an attestation
    // stand-in: the harness's root "signed" one document binding the limits box's PCR0 to its record
    // key, and that PCR0 is activated.
    use pb_formats::api::HeadOwner;
    use pb_spec_tests::sut::ledger_port::{verify_page, Attestations};
    let c = case();
    let s = Signer::new();
    let owner = HeadOwner::Tenant(c.tenant.clone());
    let attested = |activated: &[String]| Attestations {
        attested: vec![(
            b"attestation".to_vec(),
            s.pcr0.clone(),
            s.pinned().record_key_id,
        )],
        activated: activated.to_vec(),
    };
    let ok = attested(std::slice::from_ref(&s.pcr0));
    let (records, _) = day_of_records(&c, &s);
    // Accepted: every record, in order, from an active version.
    let page = s.page(records.clone(), None);
    let verified =
        verify_page(&page, &ok, &[], &owner).expect("an attested, activated signer's page");
    assert_eq!(
        verified.iter().map(|(r, _)| r.clone()).collect::<Vec<_>>(),
        records,
        "every record, in order"
    );
    assert!(
        verified.iter().all(|(_, off)| !off),
        "from an active version"
    );
    // The same page after the version was switched off: still read, each record marked (F§61.4).
    let off = verify_page(&page, &ok, std::slice::from_ref(&s.pcr0), &owner)
        .expect("switched-off records are read");
    assert_eq!(
        off.iter().map(|(r, _)| r.clone()).collect::<Vec<_>>(),
        records,
        "every record still read"
    );
    assert!(
        off.iter().all(|(_, off)| *off),
        "each marked as from a switched-off version"
    );
    let other_off = verify_page(&page, &ok, &[pcrs_of("another version")], &owner)
        .expect("another version switched off");
    assert!(
        other_off.len() == records.len() && other_off.iter().all(|(_, off)| !off),
        "switching off another version marks none of these"
    );
    // A ledger that vouches for its own key: its page lists it with a document the root never signed
    // for that key.
    let ledger_key = Signer {
        key: pb_spec_tests::fixtures::mldsa::MlDsaKey::from_label("ledger's own key"),
        ..Signer::new()
    };
    let (vouched, _) = day_of_records(&c, &ledger_key);
    assert!(
        matches!(verify_page(&ledger_key.page(vouched, None), &ok, &[], &owner), Err(e) if e.starts_with("BadSigner")),
        "a signer only the ledger's page vouches for never counts"
    );
    // Records signed by a key the page does not list.
    let unlisted = Signer {
        key: pb_spec_tests::fixtures::mldsa::MlDsaKey::from_label("not listed"),
        ..Signer::new()
    };
    let (foreign, _) = day_of_records(&c, &unlisted);
    let mut page_foreign = s.page(foreign, None);
    page_foreign.signers = vec![s.pin()];
    assert!(
        matches!(verify_page(&page_foreign, &ok, &[], &owner), Err(e) if e.starts_with("UnknownSigner")),
        "records signed by a key the page does not list"
    );
    // The signer's PCR0 was never activated.
    assert!(
        matches!(verify_page(&page, &attested(&[pcrs_of("another version")]), &[], &owner), Err(e) if e.starts_with("BadSigner")),
        "a signer whose PCR0 is not activated"
    );
    // A shrunk approval (the record no longer matches its signature).
    let mut shrunk = records;
    if let pb_formats::record::RecordBody::OrderDecision { decision, .. } = &mut shrunk[4].body {
        *decision = approved("1");
    }
    assert!(
        matches!(verify_page(&s.page(shrunk, None), &ok, &[], &owner), Err(e) if e.starts_with("BadRecord")),
        "a record that fails its signature"
    );
    // Another tenant's stream: these records are not its.
    let other = HeadOwner::Tenant(Hash32::of(b"another tenant"));
    assert!(
        matches!(verify_page(&page, &ok, &[], &other), Err(e) if e.starts_with("WrongStream")),
        "records from a stream other than the one queried"
    );
}

fn pcrs_of(label: &str) -> String {
    pb_spec_tests::fixtures::releaselog::pcrs(label).pcr0
}

// covers: SPEC-BOX-12
#[test]
#[ignore = "spec gate"]
fn an_exchange_order_with_the_boxs_client_id_but_no_record_stops_the_account() {
    let c = case();
    let s = Signer::new();
    let (records, orders) = day_of_records(&c, &s);
    let pages = vec![Ok(s.page(records, None))];
    let hex = |rid: &str| rid.replace('-', "");
    // The box's own order (recorded) and the client's manual trades are fine.
    let ok = [
        ExchangeOrder {
            client_order_id: hex(&orders[0].request_id),
        },
        ExchangeOrder {
            client_order_id: "my-manual-trade-17".into(),
        },
    ];
    let mut v = PinVerifier::new(vec![s.pinned()]);
    assert!(
        rebuild_account(&mut v, &account(&c), &pages, &ok, &[], NOON).is_ok(),
        "box records are authoritative; manual trades are ignored"
    );
    // A box-tagged order (a UUIDv7 client id) the box has no record of.
    let ghost = pb_spec_tests::fixtures::uuid_v7(NOON - MINUTE, "ghost");
    for id in [hex(&ghost), ghost.clone()] {
        let with_ghost = [ExchangeOrder {
            client_order_id: id.clone(),
        }];
        assert_eq!(
            rebuild_account(&mut v, &account(&c), &pages, &with_ghost, &[], NOON),
            Err(RefusalReason::TurnoverNotYetCounted),
            "box-tagged order {id} without a record"
        );
    }
}

// covers: SPEC-ORD-25
#[test]
#[ignore = "spec gate"]
fn switched_off_records_mixed_with_active_ones_only_restrict() {
    // One version still active (s), one switched off since (old). Each owns its own boot, so their
    // (boot, seq) slots never collide.
    let c = case();
    let s = Signer::new();
    let old = Signer {
        key: pb_spec_tests::fixtures::mldsa::MlDsaKey::from_label("switched-off version key"),
        pcr0: pcrs_of("an older box"),
        boot: pb_formats::B64u::encode(&[9u8; 16]),
        ..Signer::new()
    };
    let verifier = || PinVerifier::new(vec![s.pinned(), old.pinned()]);
    let off = [old.pcr0.clone()];
    let both = |records: Vec<pb_formats::record::BoxRecord>| {
        let mut p = s.page(records, None);
        p.signers.push(old.pin());
        vec![Ok(p)]
    };
    let (records, orders) = day_of_records(&c, &s);
    let refused = Decision::Refused {
        refusal: RefusalReason::KmsUnavailable,
    };
    // B approved by the active version, its refusal signed by the switched-off one: still counts.
    let mut r1 = records.clone();
    r1[3] = old.decision(&orders[1], T0 + 3_701_000, refused.clone());
    let idx =
        rebuild_account(&mut verifier(), &account(&c), &both(r1), &[], &off, NOON).expect("read");
    assert_eq!(
        idx.turnover_today_usd,
        d("3900"),
        "a switched-off refusal never reduces an active approval (1 900 + B 2 000)"
    );
    // B approved by the switched-off version, then refused by the active one: the switched-off
    // approval still counts (F§61.4: its approved entries count toward turnover and can't drop out),
    // the restrictive reading.
    let mut r2 = records.clone();
    r2[2] = old.decision(&orders[1], T0 + 3_700_000, approved("2000"));
    let idx =
        rebuild_account(&mut verifier(), &account(&c), &both(r2), &[], &off, NOON).expect("read");
    assert_eq!(
        idx.turnover_today_usd,
        d("3900"),
        "a switched-off approval is not cancelled by a later refusal (1 900 + B 2 000)"
    );
    // A back-dated approval from the switched-off version (it claims yesterday morning) still counts
    // today; the same record from an active version would not.
    let mut back = order(
        &c.tenant,
        &c.key,
        1,
        "linear:BTCUSDT",
        "0.01",
        "64000",
        None,
    );
    let yesterday_8am = T0 - DAY + 8 * 3_600_000;
    back.request_id = pb_spec_tests::fixtures::uuid_v7(yesterday_8am, "back-dated");
    let mut r3 = records.clone();
    r3.push(old.decision(&back, yesterday_8am, approved("700")));
    let idx =
        rebuild_account(&mut verifier(), &account(&c), &both(r3), &[], &off, NOON).expect("read");
    assert_eq!(
        idx.turnover_today_usd,
        d("2600"),
        "1 900 + the back-dated 700, inside the window (F§61.4)"
    );
}

// covers: SPEC-ORD-16, SPEC-ORD-12, SPEC-ORD-22
#[test]
#[ignore = "spec gate"]
fn every_order_is_counted_at_the_upper_edge_rounded_away_from_the_reference() {
    use pb_formats::order::Side;
    use pb_spec_tests::sut::limits::{band, counted_price, market_limit_price};
    let same = |a: &Decimal, b: &str| {
        let t = |s: &str| {
            if s.contains('.') {
                s.trim_end_matches('0').trim_end_matches('.').to_string()
            } else {
                s.to_string()
            }
        };
        t(&a.0) == t(b)
    };
    // An off-tick reference: 64 000.37 ± 150 bps = [63 040.36445, 64 960.37555], tick 0.01.
    let b = band(&d("64000.37"), 150).expect("band");
    assert!(
        same(&b.lower, "63040.36445") && same(&b.upper, "64960.37555"),
        "exact: {b:?}"
    );
    let tick = d("0.01");
    // The orders go out at their own edge, rounded inside the band (F§57.5)...
    let buy = market_limit_price(&b, Side::Buy, &tick).unwrap();
    let sell = market_limit_price(&b, Side::Sell, &tick).unwrap();
    assert!(
        same(&buy, "64960.37"),
        "buy: the upper edge rounded down, got {buy:?}"
    );
    assert!(
        same(&sell, "63040.37"),
        "sell: the lower edge rounded up, got {sell:?}"
    );
    // ...but both are counted at the upper edge rounded up (F§61.5): a sell may fill above its limit.
    let counted = counted_price(&b, &tick).unwrap();
    assert!(
        same(&counted, "64960.38"),
        "counted: the upper edge rounded away from the reference, for either side, got {counted:?}"
    );
    // A band narrower than one tick has no market limit inside it.
    let narrow = band(&d("1.005"), 1).expect("band");
    for side in [Side::Buy, Side::Sell] {
        assert!(
            matches!(
                market_limit_price(&narrow, side, &tick),
                Err(RefusalReason::Malformed { .. })
            ),
            "{side:?}: no tick inside [1.0048995, 1.0051005]"
        );
    }
    assert!(
        matches!(band(&d("0"), 150), Err(RefusalReason::Malformed { .. })),
        "a non-positive reference"
    );
}

// covers: SPEC-ORD-27, SPEC-ORD-21
#[test]
#[ignore = "spec gate"]
fn categories_outside_the_supported_list_are_malformed_in_box_limits() {
    use pb_formats::Exchange;
    let mut c = case();
    c.rb.defaults.markets = None; // every market allowed, so only the category can refuse
    let check_symbol = |exchange: Exchange, symbol: &str| {
        let mut o = order(&c.tenant, &c.key, c.rb.version, symbol, "1", "64000", None);
        o.exchange = exchange;
        check_order(&c, &o, "64000", &d("10"), "0")
    };
    for (exchange, symbol) in [
        (Exchange::Bybit, "option:BTC-27DEC26-60000-C"),
        (Exchange::Deribit, "linear:BTCUSDT"),
        (Exchange::Deribit, "option:BTC-27DEC26-60000-C"),
        (Exchange::Okx, "swap:BTC-USDT-SWAP"),
        (Exchange::Binance, "usdm:BTCUSDT"),
        (Exchange::Coinbase, "linear:BTC-USD"),
    ] {
        let r = check_symbol(exchange, symbol);
        assert!(
            matches!(r, Err(RefusalReason::Malformed { .. })),
            "{exchange:?} {symbol}: outside the supported list (F§61.7), got {r:?}"
        );
    }
    for (exchange, symbol) in [
        (Exchange::Bybit, "inverse:BTCUSD"),
        (Exchange::Deribit, "future:BTC-PERPETUAL"),
        (Exchange::Okx, "spot:BTC-USDT"),
        (Exchange::Binance, "spot:BTCUSDT"),
        (Exchange::Coinbase, "spot:BTC-USD"),
    ] {
        assert_eq!(
            check_symbol(exchange, symbol),
            Ok(()),
            "{exchange:?} {symbol}: a supported category"
        );
    }
}

// covers: SPEC-ORD-33
#[test]
#[ignore = "spec gate"]
fn a_version_switched_off_after_the_rebuild_restricts_at_once() {
    // F§67.12: whether a record's signer is switched off is asked at each use, never frozen when the
    // account's index was rebuilt. Rebuilt while s's version was active (1 900), the same index read
    // after s's version is switched off counts as records_from_a_switched_off_version_may_only_restrict
    // does (4 200: B's later refusal no longer reduces, E's back-dated approval counts today).
    let c = case();
    let s = Signer::new();
    let (records, _) = day_of_records(&c, &s);
    let idx = rebuild_account(
        &mut PinVerifier::new(vec![s.pinned()]),
        &account(&c),
        &[Ok(s.page(records, None))],
        &[],
        &[],
        NOON,
    )
    .expect("read while active");
    assert_eq!(
        idx.turnover_today_usd,
        d("1900"),
        "while the version is active"
    );
    assert_eq!(
        idx.turnover_at(NOON, std::slice::from_ref(&s.pcr0)),
        Ok(d("4200")),
        "switched off after the rebuild: restrictive at once, without a new rebuild"
    );
    assert_eq!(
        idx.turnover_at(NOON, &[pcrs_of("another version")]),
        Ok(d("1900")),
        "another version switched off changes nothing"
    );
}
