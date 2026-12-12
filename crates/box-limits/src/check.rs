//! The per-order checks against the tenant's rule book (SPEC "Rule books"; FORMATS §13, §35.5,
//! §56, §57.4–57.5, §61.5–61.7). Pure: every input, including trusted now (§47), is a parameter.

use crate::exact::{self, malformed, parse};
use crate::index::{AccountIndex, Switches};
use crate::{request_id, symbol};
use pb_formats::order::{OrderRequest, OrderType, RefusalReason, Side};
use pb_formats::rulebook::{AccountRules, RuleBook};
use pb_formats::{KeyRef, UnixMillis};
use rust_decimal::Decimal as D;

/// The rules for one attached key: its own entry replaces the defaults entirely (never merged).
pub fn rules_for<'a>(rulebook: &'a RuleBook, key_ref: &KeyRef) -> &'a AccountRules {
    rulebook
        .accounts
        .get(&key_ref.0)
        .unwrap_or(&rulebook.defaults)
}

/// The band around the reference price (§56.6: the exchange's mark price, else its last price):
/// `[reference × (1 − bps/10 000), reference × (1 + bps/10 000)]`, exact and inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Band {
    pub lower: D,
    pub upper: D,
}

pub fn band(reference: D, price_band_bps: u32) -> Result<Band, RefusalReason> {
    if reference <= D::ZERO {
        return Err(malformed("reference price must be positive"));
    }
    let delta = exact::mul(reference, D::new(i64::from(price_band_bps), 4))?;
    let lower = exact::sub(reference, delta)?;
    // A band reaching zero would let a sell at any positive price through.
    if lower <= D::ZERO {
        return Err(malformed("price band reaches zero"));
    }
    Ok(Band {
        lower,
        upper: exact::add(reference, delta)?,
    })
}

impl Band {
    pub fn contains(&self, price: D) -> bool {
        self.lower <= price && price <= self.upper
    }

    /// The limit price a market order is sent with, as an IOC limit (§57.5): the band edge on the
    /// order's side, rounded to the tick INSIDE the band (buy: upper edge down; sell: lower edge up).
    pub fn market_limit_price(&self, side: Side, tick: D) -> Result<D, RefusalReason> {
        let p = match side {
            Side::Buy => exact::floor_to(self.upper, tick)?,
            Side::Sell => exact::ceil_to(self.lower, tick)?,
        };
        if !self.contains(p) || p <= D::ZERO {
            return Err(malformed("the band is narrower than one tick"));
        }
        Ok(p)
    }

    /// The price the adapter computes the COUNTED notional at, for every order whichever side
    /// (§61.5): the upper edge, rounded to the tick away from the reference (up). An IOC sell at the
    /// lower edge may fill above it; qty × upper edge stays an upper bound.
    pub fn counted_price(&self, tick: D) -> Result<D, RefusalReason> {
        exact::ceil_to(self.upper, tick)
    }
}

/// FORMATS §71.150/§71.151: the box holds no rule values, and a rule the rule book doesn't set is not applied. The
/// band width for `order` is its account's `price_band_bps`; `None`: no band (a market order goes out as the
/// exchange's own market order, a limit order at its own price unchecked).
pub fn band_bps_for(rulebook: &RuleBook, order: &OrderRequest) -> Option<u32> {
    rules_for(rulebook, &order.key_ref).price_band_bps
}

/// The band for `order` at `reference` under its account's rules: price the counted notional on its
/// [`Band::counted_price`] and pass it to [`check`] (§56.5, §61.5). With no band in the rule book (§71.151) it is
/// zero-width at the reference: notional is counted at the exchange's reference price, never a box constant.
pub fn band_for(
    rulebook: &RuleBook,
    order: &OrderRequest,
    reference: &pb_formats::Decimal,
) -> Result<Band, RefusalReason> {
    band(
        parse("reference price", reference)?,
        band_bps_for(rulebook, order).unwrap_or(0),
    )
}

/// A cap, parsed; `None`: no box cap (§71.121).
fn cap(field: &str, value: &Option<pb_formats::Decimal>) -> Result<Option<D>, RefusalReason> {
    value.as_ref().map(|v| parse(field, v)).transpose()
}

/// One order to check.
pub struct Input<'a> {
    pub rulebook: &'a RuleBook,
    pub order: &'a OrderRequest,
    /// The adapter's single reference price (§56.6).
    pub reference_price: &'a pb_formats::Decimal,
    /// The band from [`band_for`] that the adapter priced the notional on: the same band this check
    /// uses, or the order is refused `Internal` (F7: never a notional from another band).
    pub band: &'a Band,
    /// The adapter's USD notional for the order at [`Band::counted_price`] of `band` (§56.5, §61.5).
    pub notional_usd: &'a pb_formats::Decimal,
    /// The order's account index, rebuilt from every page this boot (§40.4); turnover comes from it,
    /// never from a number the caller supplies.
    pub index: &'a AccountIndex,
    /// Who is switched off now (§67.12). Needed only to count turnover against a set cap (§71.152); `None`: not
    /// known now.
    pub switches: Option<&'a dyn Switches>,
    /// Trusted now, taken after the request arrived (§47).
    pub now: UnixMillis,
}

/// Every check, in this order: well-formedness (`Malformed`), market, band, size, leverage,
/// daily turnover. `Ok` means the order may be approved with `notional_usd`.
pub fn check(input: &Input) -> Result<D, RefusalReason> {
    let o = input.order;
    request_id::check(&o.request_id, input.now)?;
    let (category, _) = symbol::parse(o.exchange, &o.symbol)?;
    // §56.4 rests on the exchange enforcing its reduce-only flag; cash spot has none, so a
    // "reduce-only" spot order would skip the cap with nothing to hold it to.
    if o.reduce_only && category == "spot" {
        return Err(malformed("reduce_only is not available for spot"));
    }
    let qty = parse("qty", &o.qty)?;
    if qty <= D::ZERO {
        return Err(malformed("qty must be positive"));
    }
    let price = match (o.order_type, &o.price) {
        (OrderType::Limit, Some(p)) => {
            let p = parse("price", p)?;
            if p <= D::ZERO {
                return Err(malformed("price must be positive"));
            }
            Some(p)
        }
        (OrderType::Limit, None) => return Err(malformed("a limit order needs a price")),
        (OrderType::Market, None) => None,
        (OrderType::Market, Some(_)) => return Err(malformed("a market order has no price")),
    };
    let reference = parse("reference price", input.reference_price)?;
    let notional = parse("notional_usd", input.notional_usd)?;
    if notional <= D::ZERO {
        return Err(malformed("notional must be positive"));
    }
    // FORMATS §71.152: no leverage in the order is no leverage check (no box-assumed 1×).
    let leverage = o
        .leverage
        .as_ref()
        .map(|l| parse("leverage", l))
        .transpose()?;
    if leverage.is_some_and(|l| l <= D::ZERO) {
        return Err(malformed("leverage must be positive"));
    }
    // The index must be this order's account (F7).
    let acct = input.index.account();
    if acct.tenant != o.tenant || acct.key_ref != o.key_ref {
        return Err(RefusalReason::Internal);
    }

    let rules = rules_for(input.rulebook, &o.key_ref);
    if let Some(markets) = &rules.markets {
        if !markets.iter().any(|m| m == &o.symbol) {
            return Err(RefusalReason::MarketNotAllowed);
        }
    }
    let band = band(reference, band_bps_for(input.rulebook, o).unwrap_or(0))?;
    if band != *input.band {
        return Err(RefusalReason::Internal);
    }
    // §71.151: only a band the rule book sets is checked; with none a limit order goes out at its own price.
    if let (Some(_), Some(p)) = (rules.price_band_bps, price) {
        if !band.contains(p) {
            return Err(RefusalReason::PriceOutsideBand);
        }
    }
    if let Some(max) = cap("max_order_notional_usd", &rules.max_order_notional_usd)? {
        if notional > max {
            return Err(RefusalReason::OrderTooLarge);
        }
    }
    if let (Some(max), Some(leverage)) = (cap("max_leverage", &rules.max_leverage)?, leverage) {
        if leverage > max {
            return Err(RefusalReason::LeverageTooHigh);
        }
    }
    // §56.4: reduce-only orders are exempt from the cap (they still count toward turnover).
    if !o.reduce_only {
        if let Some(max) = cap("daily_turnover_usd", &rules.daily_turnover_usd)? {
            // FORMATS §71.152: turnover is counted only for a cap that is set: from the index rebuilt from every page
            // this boot (§40.4) with the switches known now, else TurnoverNotYetCounted.
            let switches = input.switches.ok_or(RefusalReason::TurnoverNotYetCounted)?;
            if !input.index.is_rebuilt() {
                return Err(RefusalReason::TurnoverNotYetCounted);
            }
            let turnover = input.index.turnover_today(input.now, switches)?;
            // §61.6: notional ≤ cap − turnover; a negative remainder refuses.
            let remaining = exact::sub(max, turnover)?;
            if remaining < D::ZERO || notional > remaining {
                return Err(RefusalReason::DailyTurnoverExceeded);
            }
        }
    }
    Ok(notional)
}
