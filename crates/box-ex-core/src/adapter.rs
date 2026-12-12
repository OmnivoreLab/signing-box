//! The adapter contract and the order planning every adapter shares.

use crate::decimal::{self, check_lot, mul_exact, on_tick, round_into_band};
use crate::error::{malformed, AdapterError};
use crate::ports::{Account, HttpRequest, KmsReceipt};
use crate::symbol::Instrument;
use pb_formats::keys::KeyVerification;
use pb_formats::order::{OrderRequest, OrderType, Side};
use pb_formats::{Exchange, UnixMillis};
use rust_decimal::Decimal as D;
use std::future::Future;
use std::time::Duration;

/// Everything the signed request is built from (FORMATS §35.5, §52.8, §56, §57.5, §61): `prepare`
/// sees only the plan, never the raw order, so the band and tick decisions made here are what goes out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderPlan {
    pub instrument: Instrument,
    pub client_order_id: String,
    pub buy: bool,
    /// Exactly the requested quantity (never changed).
    pub qty: D,
    /// The price sent: a market order's band edge rounded inside the band onto the tick, or the
    /// limit order's own price (which must already be on the tick). `None`: a market order with no band in the rule
    /// book, sent as the exchange's own market order with no box-chosen price (FORMATS §71.151).
    pub limit_price: Option<D>,
    /// Market orders go out as immediate-or-cancel limits.
    pub ioc: bool,
    /// Sent with the exchange's native reduce-only flag (FORMATS §56.4).
    pub reduce_only: bool,
    /// The leverage set on the instrument before the order (FORMATS §61.2): the order's, or 1 when it
    /// has none. `None` where the exchange has no per-instrument setting (spot, cross-margin accounts)
    /// and for reduce-only orders, which can only shrink a position.
    pub set_leverage: Option<D>,
    /// The counted notional (FORMATS §52.8, §56.5, §61.5): for USD-quoted linear instruments qty × the
    /// UPPER band edge rounded onto the tick away from the reference, for buys and sells and limit
    /// orders alike (a sell can fill above its limit); for inverse ones the contracts' USD value.
    /// Always positive.
    pub notional_usd: D,
}

/// The exact requests, signed, ready to send in order: preconditions first (set-leverage, FORMATS §61),
/// the order last.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prepared {
    pub client_order_id: String,
    pub requests: Vec<HttpRequest>,
}

/// How a send ended (FORMATS §23.4, §57.3, §61). Adapters map answers by one rule:
/// - `Rejected` only for an answer the adapter parsed and whose code is on its documented list of
///   definite refusals (or a precondition that failed, so the order itself was never sent);
/// - `NotSent` when nothing of the order request left the box (`HttpError::NotSent`);
/// - everything else once the order's bytes may have left (5xx, gateway pages, unparsable answers,
///   timeouts, a duplicate client order id) is `Unknown`: resolve through `order_status`, never refuse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sent {
    Accepted {
        exchange_order_id: String,
    },
    /// The exchange definitely did not take the order.
    Rejected {
        code: String,
    },
    /// Nothing left the box: the exchange is unreachable (`ExchangeUnavailable`, FORMATS §55.2, §57.3).
    NotSent {
        reason: String,
    },
    /// The order may be live.
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrderState {
    /// Resting or partly filled.
    Open,
    Filled,
    /// Cancelled or expired (e.g. an IOC limit that did not cross), possibly partly filled.
    Closed,
    /// The exchange rejected the order after accepting the request.
    Rejected {
        code: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrderStatus {
    Found {
        exchange_order_id: String,
        state: OrderState,
    },
    /// The exchange's own, specific "no such order" answer for this client order id (yet: see
    /// `settle_window`). Any other failure is an `Err`, never `NotFound`.
    NotFound,
}

/// Contract kind of an instrument, for the notional (FORMATS §52.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContractKind {
    /// Quantity in the base asset (spot, linear perpetuals and futures): qty × price, in the quote
    /// currency, which must be USD or a USD stablecoin ([`USD_QUOTES`]).
    Linear { quote: String },
    /// Quantity in contracts worth a fixed USD amount each (inverse): qty × contract_usd.
    Inverse { contract_usd: D },
}

/// Quote currencies counted as USD for the notional. Anything else (BTC-quoted pairs, …) is refused
/// rather than converted.
pub const USD_QUOTES: &[&str] = &["USD", "USDT", "USDC"];

/// Whether the exchange holds a leverage setting the order would trade at (FORMATS §61).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeverageMode {
    /// Spot: no leverage; an order asking for more than 1× is `Malformed`.
    Spot,
    /// A per-instrument setting: set to the order's leverage (or 1) before every order.
    PerInstrument,
    /// The exchange has no per-instrument setting (cross margin): nothing to set.
    Account,
}

/// The exchange's own trading rules for an instrument (read from its public endpoint, cached per boot).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstrumentRules {
    pub tick: D,
    pub lot_step: D,
    pub min_qty: D,
    pub kind: ContractKind,
    pub leverage: LeverageMode,
}

impl InstrumentRules {
    /// Rules that are not all positive (or a linear instrument not quoted in USD) are refused: a misread
    /// field must never switch a check off.
    pub fn validate(&self) -> Result<(), AdapterError> {
        if self.tick <= D::ZERO || self.lot_step <= D::ZERO || self.min_qty <= D::ZERO {
            return Err(malformed(format!(
                "instrument rules invalid: tick {}, lot step {}, minimum {}",
                self.tick, self.lot_step, self.min_qty
            )));
        }
        match &self.kind {
            ContractKind::Linear { quote } if !USD_QUOTES.contains(&quote.as_str()) => {
                Err(malformed(format!(
                    "quote currency {quote:?} is not USD: the notional cannot be counted"
                )))
            }
            ContractKind::Inverse { contract_usd } if *contract_usd <= D::ZERO => Err(malformed(
                format!("contract value {contract_usd} is not positive"),
            )),
            _ => Ok(()),
        }
    }
}

/// The USD notional of `qty` at `price` (FORMATS §52.8), exact and positive, or refused.
pub fn notional(rules: &InstrumentRules, qty: D, price: D) -> Result<D, AdapterError> {
    rules.validate()?;
    let n = match &rules.kind {
        ContractKind::Linear { .. } => mul_exact(qty, price)?,
        ContractKind::Inverse { contract_usd } => mul_exact(qty, *contract_usd)?,
    };
    if n <= D::ZERO {
        return Err(malformed(format!("notional {n} is not positive")));
    }
    Ok(n)
}

/// The counted notional (FORMATS §61.5): `upper_edge` (reference × (1 + band), as box-limits computes
/// it) rounded onto the tick away from the reference, then [`notional`]. `plan_order` uses it too.
pub fn counted_notional(rules: &InstrumentRules, qty: D, upper_edge: D) -> Result<D, AdapterError> {
    rules.validate()?;
    notional(rules, qty, round_into_band(upper_edge, rules.tick, false)?)
}

/// Plans an order with the instrument's rules: market → IOC limit at the band edge rounded inside the
/// band; limit → its own price, which must be on the tick (whether it lies inside the band is
/// box-limits' `PriceOutsideBand` check, FORMATS §35.5); quantity on the lot step and at least the
/// minimum, never changed; leverage per [`LeverageMode`] (reduce-only orders set none, §61.2); the
/// notional counted at the upper band edge (§61.5).
pub fn plan_order(
    order: &OrderRequest,
    instrument: Instrument,
    client_order_id: String,
    rules: &InstrumentRules,
    reference: D,
    band_bps: Option<u32>,
) -> Result<OrderPlan, AdapterError> {
    rules.validate()?;
    let buy = order.side == Side::Buy;
    let qty = decimal::positive(&order.qty, "quantity")?;
    check_lot(qty, rules.lot_step, rules.min_qty)?;
    let (limit_price, ioc) = match order.order_type {
        OrderType::Market => {
            if order.price.is_some() {
                return Err(malformed("a market order carries no price"));
            }
            // §71.151: no band in the rule book → the exchange's own market order, no box-chosen price.
            let price = match band_bps {
                Some(bps) => Some(round_into_band(
                    decimal::band_edge(reference, bps, buy)?,
                    rules.tick,
                    buy,
                )?),
                None => None,
            };
            (price, true)
        }
        OrderType::Limit => {
            let p = order
                .price
                .as_ref()
                .ok_or_else(|| malformed("a limit order needs a price"))?;
            let p = decimal::positive(p, "price")?;
            if !on_tick(p, rules.tick) {
                return Err(malformed(format!(
                    "price {p} is not on the tick {}",
                    rules.tick
                )));
            }
            (Some(p), false)
        }
    };
    let leverage = match &order.leverage {
        Some(l) => Some(decimal::positive(l, "leverage")?),
        None => None,
    };
    let set_leverage = match rules.leverage {
        LeverageMode::Spot => {
            if leverage.is_some_and(|l| l != D::ONE) {
                return Err(malformed("leverage on a spot order"));
            }
            if order.reduce_only {
                return Err(malformed("reduce-only is not available on spot"));
            }
            None
        }
        LeverageMode::PerInstrument if order.reduce_only => None,
        // FORMATS §71.152: only the order's own leverage is set; none in the order → no set-leverage (the
        // exchange's current setting stands).
        LeverageMode::PerInstrument => leverage,
        LeverageMode::Account => None,
    };
    let notional_usd =
        // §71.151: with no band the notional is counted at the reference itself (a zero-width edge), never a constant.
        counted_notional(rules, qty, decimal::band_edge(reference, band_bps.unwrap_or(0), true)?)?;
    Ok(OrderPlan {
        instrument,
        client_order_id,
        buy,
        qty,
        limit_price,
        ioc,
        reduce_only: order.reduce_only,
        set_leverage,
        notional_usd,
    })
}

/// One exchange. Generic over its ports (held by the implementation). `receipts` collects every KMS
/// call that reached (or may have reached) AWS, for the caller to record (FORMATS §57.1, §61); callers
/// must drive these futures to completion, since a dropped future loses the receipts gathered so far.
pub trait ExchangeAdapter: Send + Sync {
    fn exchange(&self) -> Exchange;

    /// The categories this adapter trades (FORMATS §57.4); any other symbol is `Malformed`.
    fn categories(&self) -> &'static [&'static str];

    /// How long "not found" must repeat before an unknown send counts as refused (FORMATS §23.4, §57.6).
    fn settle_window(&self) -> Duration;

    /// The client order id sent for `request_id` (FORMATS §23.4).
    fn client_order_id(&self, request_id: &str) -> Result<String, AdapterError>;

    /// The band reference: the mark price where the instrument has one, else the last trade (FORMATS §56.6).
    fn reference_price(&self, symbol: &str)
        -> impl Future<Output = Result<D, AdapterError>> + Send;

    /// Limit price, time in force, leverage and notional for `order` (FORMATS §35.5, §52.8, §57.5, §61).
    fn plan(
        &self,
        order: &OrderRequest,
        reference: D,
        band_bps: Option<u32>,
    ) -> impl Future<Output = Result<OrderPlan, AdapterError>> + Send;

    /// Builds and signs the exact requests from the plan alone (OrderPorts::sign).
    fn prepare(
        &self,
        account: &Account,
        plan: &OrderPlan,
        receipts: &mut Vec<KmsReceipt>,
    ) -> impl Future<Output = Result<Prepared, AdapterError>> + Send;

    /// Sends the prepared requests once, in order, stopping at the first failed precondition (no retry:
    /// a retry is a new decision for box-main).
    fn send(&self, prepared: &Prepared) -> impl Future<Output = Sent> + Send;

    /// Looks the order up by instrument and client order id (FORMATS §23.4, §52.6). Err = could not ask.
    fn order_status(
        &self,
        account: &Account,
        symbol: &str,
        client_order_id: &str,
        receipts: &mut Vec<KmsReceipt>,
    ) -> impl Future<Output = Result<OrderStatus, AdapterError>> + Send;

    /// What the exchange reports about the key (FORMATS §52.7, §55.3): trade-only, withdrawals off, and
    /// the IP lock exactly as reported. With `SigningKey::Plaintext`, no KMS call is made (§52.2).
    fn check_key(
        &self,
        account: &Account,
        checked_at: UnixMillis,
        receipts: &mut Vec<KmsReceipt>,
    ) -> impl Future<Output = Result<KeyVerification, AdapterError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_formats::{Decimal, Exchange};

    fn order(side: Side, t: OrderType, qty: &str, price: Option<&str>) -> OrderRequest {
        serde_json::from_value(serde_json::json!({
            "v": 1, "request_id": "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
            "tenant": "a".repeat(64), "key_ref": "b".repeat(64), "rulebook_version_seen": 1,
            "exchange": "bybit", "symbol": "linear:BTCUSDT", "side": side, "order_type": t,
            "qty": qty, "price": price, "leverage": null, "reduce_only": false
        }))
        .unwrap_or_else(|e| panic!("test order: {e}"))
    }

    fn rules(kind: ContractKind) -> InstrumentRules {
        InstrumentRules {
            tick: D::new(1, 1),
            lot_step: D::new(1, 3),
            min_qty: D::new(1, 3),
            kind,
            leverage: LeverageMode::PerInstrument,
        }
    }

    const CID: &str = "0190a1b2c3d47e5f8a9b0c1d2e3f4a5b";

    /// The planner with the tests' client order id.
    fn plan_order(
        o: &OrderRequest,
        i: Instrument,
        r: &InstrumentRules,
        reference: D,
        band: Option<u32>,
    ) -> Result<OrderPlan, AdapterError> {
        super::plan_order(o, i, CID.into(), r, reference, band)
    }

    fn inst() -> Instrument {
        Instrument {
            category: "linear".into(),
            native: "BTCUSDT".into(),
        }
    }

    /// FORMATS §71.151: with no band a market order carries no price (the exchange's own market order) and is counted
    /// at the reference; a limit order keeps its own price.
    #[test]
    fn formats_71_151_no_band_market_has_no_price_and_counts_at_the_reference() {
        let lin = rules(ContractKind::Linear {
            quote: "USDT".into(),
        });
        let r = D::from(64_000);
        let m = plan_order(
            &order(Side::Buy, OrderType::Market, "0.001", None),
            inst(),
            &lin,
            r,
            None,
        )
        .unwrap();
        assert_eq!(
            (m.limit_price, m.ioc, m.notional_usd),
            (None, true, D::from(64))
        );
        let l = plan_order(
            &order(Side::Sell, OrderType::Limit, "0.001", Some("70000")),
            inst(),
            &lin,
            r,
            None,
        )
        .unwrap();
        assert_eq!((l.limit_price, l.ioc), (Some(D::from(70_000)), false));
    }

    /// FORMATS §35.5 + §52.8 (spec-tests' numbers): a market order is an IOC limit at the band edge,
    /// its notional qty × that price; a limit order counts at its own price.
    #[test]
    fn market_and_limit_plans() {
        let r = D::from(64_000);
        let p = plan_order(
            &order(Side::Buy, OrderType::Market, "0.001", None),
            inst(),
            &rules(ContractKind::Linear {
                quote: "USDT".into(),
            }),
            r,
            Some(150),
        )
        .unwrap();
        assert!(p.ioc && p.buy);
        assert_eq!(
            (p.limit_price.unwrap(), p.notional_usd),
            (D::from(64_960), D::new(6496, 2))
        );
        let p = plan_order(
            &order(Side::Sell, OrderType::Market, "0.001", None),
            inst(),
            &rules(ContractKind::Linear {
                quote: "USDT".into(),
            }),
            r,
            Some(150),
        )
        .unwrap();
        assert_eq!(
            (p.limit_price.unwrap(), p.notional_usd),
            (D::from(63_040), D::new(6496, 2))
        );
        let p = plan_order(
            &order(Side::Sell, OrderType::Limit, "0.001", Some("64500")),
            inst(),
            &rules(ContractKind::Linear {
                quote: "USDT".into(),
            }),
            r,
            Some(150),
        )
        .unwrap();
        assert!(!p.ioc);
        assert_eq!(
            p.notional_usd,
            D::new(6496, 2),
            "§61.5: every order counts at the upper edge"
        );
    }

    /// FORMATS §52.8: inverse contracts count their USD amount, not qty × price.
    #[test]
    fn inverse_notional_is_the_usd_amount() {
        let o = order(Side::Buy, OrderType::Market, "10", None);
        let p = plan_order(
            &o,
            inst(),
            &rules(ContractKind::Inverse {
                contract_usd: D::ONE,
            }),
            D::from(64_000),
            Some(150),
        )
        .unwrap();
        assert_eq!(p.notional_usd, D::from(10));
    }

    /// FORMATS §57.5: limit prices are never rounded; quantities never changed; malformed shapes refused.
    #[test]
    fn refusals_are_malformed() {
        let r = D::from(64_000);
        let lin = rules(ContractKind::Linear {
            quote: "USDT".into(),
        });
        for o in [
            order(Side::Sell, OrderType::Limit, "0.001", Some("64500.05")), // off tick
            order(Side::Buy, OrderType::Market, "0.0015", None),            // off lot
            order(Side::Buy, OrderType::Market, "0.0001", None), // below minimum (and off lot)
            order(Side::Buy, OrderType::Market, "0.001", Some("64000")), // market with a price
            order(Side::Buy, OrderType::Limit, "0.001", None),   // limit without a price
            order(Side::Buy, OrderType::Market, "-0.001", None),
        ] {
            assert!(
                matches!(
                    plan_order(&o, inst(), &lin, r, Some(150)),
                    Err(AdapterError::Malformed(_))
                ),
                "{o:?}"
            );
        }
        let _ = (Decimal("1".into()), Exchange::Bybit);
    }

    fn dd(s: &str) -> D {
        crate::decimal::parse_str(s).unwrap()
    }

    fn with_tick(tick: D) -> InstrumentRules {
        InstrumentRules {
            tick,
            ..rules(ContractKind::Linear {
                quote: "USDT".into(),
            })
        }
    }

    /// FORMATS §57.5, §61.5: an off-tick band edge is rounded inside the band (buy down, sell up); the
    /// counted notional is qty × the upper edge rounded up onto the tick, for both sides.
    #[test]
    fn market_price_is_rounded_inside_the_band_and_notional_follows() {
        let plan = |side, rules: &InstrumentRules, reference: D| {
            plan_order(
                &order(side, OrderType::Market, "0.001", None),
                inst(),
                rules,
                reference,
                Some(150),
            )
            .unwrap()
        };
        // 64 000 ± 150 bps = 64 960 / 63 040, on a tick of 25 → 64 950 / 63 050.
        let coarse = with_tick(D::from(25));
        let b = plan(Side::Buy, &coarse, D::from(64_000));
        assert_eq!(
            (b.limit_price.unwrap(), b.notional_usd),
            (dd("64950"), dd("64.975"))
        );
        let s = plan(Side::Sell, &coarse, D::from(64_000));
        assert_eq!(
            (s.limit_price.unwrap(), s.notional_usd),
            (dd("63050"), dd("64.975"))
        );
        // 64 000.3 ± 150 bps = 64 960.3045 / 63 040.2955, on a tick of 0.5 → 64 960 / 63 040.5.
        let half = with_tick(dd("0.5"));
        let b = plan(Side::Buy, &half, dd("64000.3"));
        assert_eq!(
            (b.limit_price.unwrap(), b.notional_usd),
            (dd("64960"), dd("64.9605"))
        );
        let s = plan(Side::Sell, &half, dd("64000.3"));
        assert_eq!(
            (s.limit_price.unwrap(), s.notional_usd),
            (dd("63040.5"), dd("64.9605"))
        );
        assert!(b.ioc && s.ioc && b.buy && !s.buy);
    }

    /// A buy limit keeps its own price as given (never rounded) and counts at the upper edge (§61.5);
    /// reduce_only and the instrument pass through untouched, and reduce-only sets no leverage (§61.2), for limits and for band-limited market orders (FORMATS §56.4).
    #[test]
    fn limit_buys_and_flags_pass_through() {
        let eth = Instrument {
            category: "linear".into(),
            native: "ETHUSDT".into(),
        };
        let lin = rules(ContractKind::Linear {
            quote: "USDT".into(),
        });
        let mut o = order(Side::Buy, OrderType::Limit, "0.002", Some("64500.10"));
        o.reduce_only = true;
        let p = plan_order(&o, eth.clone(), &lin, D::from(64_000), Some(150)).unwrap();
        assert!(p.buy && !p.ioc && p.reduce_only);
        assert_eq!(p.set_leverage, None);
        assert_eq!(p.instrument, eth);
        assert_eq!(
            (p.qty, p.limit_price.unwrap(), p.notional_usd),
            (dd("0.002"), dd("64500.1"), dd("129.92"))
        );
        let mut o = order(Side::Sell, OrderType::Market, "0.001", None);
        o.reduce_only = true;
        let p = plan_order(&o, inst(), &lin, D::from(64_000), Some(150)).unwrap();
        assert!(p.reduce_only && p.ioc && !p.buy);
        assert_eq!(p.limit_price.unwrap(), dd("63040"));
        let o = order(Side::Sell, OrderType::Market, "0.001", None);
        assert!(
            !plan_order(&o, inst(), &lin, D::from(64_000), Some(150))
                .unwrap()
                .reduce_only
        );
    }

    /// FORMATS §52.8: inverse notional is qty × the contract's USD size for every side and order type,
    /// independent of the price; the price sent is still the band edge (market) or the own limit price.
    #[test]
    fn inverse_notional_scales_with_the_contract_size_not_the_price() {
        let ten = rules(ContractKind::Inverse {
            contract_usd: D::from(10),
        });
        for o in [
            order(Side::Buy, OrderType::Market, "7", None),
            order(Side::Sell, OrderType::Market, "7", None),
            order(Side::Sell, OrderType::Limit, "7", Some("64500")),
            order(Side::Buy, OrderType::Limit, "7", Some("1")),
        ] {
            let p = plan_order(&o, inst(), &ten, D::from(64_000), Some(150)).unwrap();
            assert_eq!(p.notional_usd, D::from(70), "{o:?}");
        }
        let p = plan_order(
            &order(Side::Buy, OrderType::Market, "7", None),
            inst(),
            &ten,
            D::from(64_000),
            Some(150),
        )
        .unwrap();
        assert_eq!((p.limit_price.unwrap(), p.ioc), (dd("64960"), true));
        let tenth = rules(ContractKind::Inverse {
            contract_usd: dd("0.1"),
        });
        let p = plan_order(
            &order(Side::Sell, OrderType::Market, "3", None),
            inst(),
            &tenth,
            D::from(64_000),
            Some(150),
        )
        .unwrap();
        assert_eq!(p.notional_usd, dd("0.3"));
    }

    /// Zero and non-plain quantities, non-positive or non-plain limit prices, a 100 % band, a
    /// non-positive reference and a buy edge below one tick are Malformed; a sell edge below one tick
    /// rounds up to one tick.
    #[test]
    fn more_refusals_are_malformed() {
        let r = D::from(64_000);
        let lin = rules(ContractKind::Linear {
            quote: "USDT".into(),
        });
        let malformed =
            |res: Result<OrderPlan, AdapterError>| matches!(res, Err(AdapterError::Malformed(_)));
        for o in [
            order(Side::Buy, OrderType::Market, "0", None),
            order(Side::Buy, OrderType::Market, "0.000", None),
            order(Side::Buy, OrderType::Market, "1e-3", None),
            order(Side::Buy, OrderType::Limit, "0.001", Some("0")),
            order(Side::Buy, OrderType::Limit, "0.001", Some("-64000")),
            order(Side::Buy, OrderType::Limit, "0.001", Some("6.4e4")),
        ] {
            assert!(
                malformed(plan_order(&o, inst(), &lin, r, Some(150))),
                "{o:?}"
            );
        }
        let sell = order(Side::Sell, OrderType::Market, "0.001", None);
        let buy = order(Side::Buy, OrderType::Market, "0.001", None);
        assert!(malformed(plan_order(&sell, inst(), &lin, r, Some(10_000))));
        assert!(malformed(plan_order(
            &buy,
            inst(),
            &lin,
            D::ZERO,
            Some(150)
        )));
        assert!(malformed(plan_order(
            &sell,
            inst(),
            &lin,
            D::from(-1),
            Some(150)
        )));
        // 0.05 ± 150 bps on a tick of 0.1: buy 0.05075 → 0 (refused), sell 0.04925 → 0.1.
        assert!(malformed(plan_order(
            &buy,
            inst(),
            &lin,
            dd("0.05"),
            Some(150)
        )));
        let p = plan_order(&sell, inst(), &lin, dd("0.05"), Some(150)).unwrap();
        assert_eq!(
            (p.limit_price.unwrap(), p.notional_usd),
            (dd("0.1"), dd("0.0001"))
        );
    }

    /// Security review: rules that are not positive, or a linear instrument not quoted in USD, refuse
    /// the order instead of switching a check off or counting a BTC amount as dollars.
    #[test]
    fn invalid_rules_and_non_usd_quotes_are_refused() {
        let o = order(Side::Buy, OrderType::Market, "0.001", None);
        let base = rules(ContractKind::Linear {
            quote: "USDT".into(),
        });
        let bad = [
            InstrumentRules {
                tick: D::ZERO,
                ..base.clone()
            },
            InstrumentRules {
                lot_step: D::ZERO,
                ..base.clone()
            },
            InstrumentRules {
                min_qty: D::ZERO,
                ..base.clone()
            },
            InstrumentRules {
                min_qty: D::from(-1),
                ..base.clone()
            },
            rules(ContractKind::Linear {
                quote: "BTC".into(),
            }),
            rules(ContractKind::Inverse {
                contract_usd: D::ZERO,
            }),
            rules(ContractKind::Inverse {
                contract_usd: D::from(-1),
            }),
        ];
        for r in bad {
            assert!(
                matches!(
                    plan_order(&o, inst(), &r, D::from(64_000), Some(150)),
                    Err(AdapterError::Malformed(_))
                ),
                "{r:?}"
            );
        }
        for q in USD_QUOTES {
            let r = rules(ContractKind::Linear { quote: (*q).into() });
            assert!(
                plan_order(&o, inst(), &r, D::from(64_000), Some(150)).is_ok(),
                "{q}"
            );
        }
    }

    /// FORMATS §61.5 (contracts 9f93b3a, amends §35.5, §52.8, §56.5, §57.5): a sell IOC limit at the
    /// lower edge fills at or above it, so the notional counted for limits and turnover is qty × the
    /// UPPER band edge, rounded onto the tick away from the reference, for both sides. The price sent
    /// is unchanged (buy: upper edge rounded down, sell: lower edge rounded up). Inverse notional is
    /// the contracts' USD value either way.
    #[test]
    fn counted_notional_is_the_upper_band_edge_for_both_sides() {
        let half = with_tick(dd("0.5"));
        // 64 000.3 × 1.015 = 64 960.3045 → up onto 0.5 → 64 960.5; × 0.985 = 63 040.2955.
        let plan = |side| {
            plan_order(
                &order(side, OrderType::Market, "0.001", None),
                inst(),
                &half,
                dd("64000.3"),
                Some(150),
            )
            .unwrap()
        };
        let sell = plan(Side::Sell);
        assert_eq!(
            sell.limit_price.unwrap(),
            dd("63040.5"),
            "the sell still goes out at the lower edge"
        );
        assert_eq!(
            sell.notional_usd,
            dd("64.9605"),
            "counted at the upper edge 64 960.5"
        );
        let buy = plan(Side::Buy);
        assert_eq!(
            buy.limit_price.unwrap(),
            dd("64960"),
            "the buy still goes out inside the band"
        );
        assert_eq!(
            buy.notional_usd,
            dd("64.9605"),
            "counted at the upper edge 64 960.5"
        );
    }

    /// FORMATS §61, §71.152: per-instrument leverage is set to the order's (none in the order: no set-leverage); spot refuses leverage > 1 and
    /// reduce-only; cross-margin exchanges set nothing.
    #[test]
    fn leverage_modes() {
        let mut o = order(Side::Buy, OrderType::Market, "0.001", None);
        let lin = rules(ContractKind::Linear {
            quote: "USDT".into(),
        });
        let p = plan_order(&o, inst(), &lin, D::from(64_000), Some(150)).unwrap();
        assert_eq!((p.set_leverage, p.client_order_id.as_str()), (None, CID));
        o.leverage = Some(Decimal("3".into()));
        assert_eq!(
            plan_order(&o, inst(), &lin, D::from(64_000), Some(150))
                .unwrap()
                .set_leverage,
            Some(D::from(3))
        );
        let account = InstrumentRules {
            leverage: LeverageMode::Account,
            ..lin.clone()
        };
        assert_eq!(
            plan_order(&o, inst(), &account, D::from(64_000), Some(150))
                .unwrap()
                .set_leverage,
            None
        );
        let spot = InstrumentRules {
            leverage: LeverageMode::Spot,
            ..lin.clone()
        };
        assert!(matches!(
            plan_order(&o, inst(), &spot, D::from(64_000), Some(150)),
            Err(AdapterError::Malformed(_))
        ));
        o.leverage = Some(Decimal("1".into()));
        assert_eq!(
            plan_order(&o, inst(), &spot, D::from(64_000), Some(150))
                .unwrap()
                .set_leverage,
            None
        );
        o.leverage = None;
        o.reduce_only = true;
        assert!(matches!(
            plan_order(&o, inst(), &spot, D::from(64_000), Some(150)),
            Err(AdapterError::Malformed(_))
        ));
        o.leverage = Some(Decimal("0".into()));
        o.reduce_only = false;
        assert!(matches!(
            plan_order(&o, inst(), &lin, D::from(64_000), Some(150)),
            Err(AdapterError::Malformed(_))
        ));
    }

    /// FORMATS §61.5 (563c9bb): `counted_notional`, which box-limits calls with the upper edge it
    /// computed itself, rounds that edge UP onto the tick (away from the reference, never down), applies
    /// the instrument's notional rule, refuses inputs that would switch the count off, and is exactly
    /// what `plan_order` counts for every side and order type (one function, no drift).
    #[test]
    fn counted_notional_is_the_shared_upper_edge_count() {
        let half = with_tick(dd("0.5"));
        let q = dd("0.001");
        for (edge, why) in [
            ("64960.3045", "off the tick: up"),
            ("64960.0001", "just above a tick: up, never down"),
            ("64960.5", "on the tick: unchanged"),
        ] {
            assert_eq!(
                counted_notional(&half, q, dd(edge)).unwrap(),
                dd("64.9605"),
                "{why}"
            );
        }
        let reference = dd("64000.3");
        let edge = crate::decimal::band_edge(reference, 150, true).unwrap();
        for side in [Side::Buy, Side::Sell] {
            for (t, price) in [(OrderType::Market, None), (OrderType::Limit, Some("64000"))] {
                let p = plan_order(
                    &order(side, t, "0.001", price),
                    inst(),
                    &half,
                    reference,
                    Some(150),
                )
                .unwrap();
                assert_eq!(
                    p.notional_usd,
                    counted_notional(&half, q, edge).unwrap(),
                    "{side:?} {t:?}"
                );
            }
        }
        let inverse = rules(ContractKind::Inverse {
            contract_usd: D::from(10),
        });
        assert_eq!(
            counted_notional(&inverse, D::from(25), dd("64960.3")).unwrap(),
            D::from(250),
            "inverse: the contracts' USD value"
        );
        let btc = rules(ContractKind::Linear {
            quote: "BTC".into(),
        });
        for (r, qty, edge) in [
            (with_tick(D::ZERO), q, dd("64960")),
            (btc, q, dd("64960")),
            (half.clone(), q, D::ZERO),
            (half.clone(), q, dd("-64960")),
            (half.clone(), D::ZERO, dd("64960")),
        ] {
            assert!(
                matches!(
                    counted_notional(&r, qty, edge),
                    Err(AdapterError::Malformed(_))
                ),
                "{r:?} {qty} {edge}"
            );
        }
    }
}
