//! The per-order checks against the tenant's rule book (SPEC "Rule books"; FORMATS §13, §35.5,
//! §56, §57.4–57.5, §61.5–61.7). Pure: every input, including trusted now (§47), is a parameter.

use crate::exact::{self, malformed, parse};
use crate::index::{AccountIndex, Switches};
use crate::{request_id, symbol};
use pb_formats::order::{MarginMode, OrderRequest, OrderType, RefusalReason};
use pb_formats::rulebook::{AccountRules, RuleBook};
use pb_formats::{Exchange, KeyRef, UnixMillis};
use rust_decimal::Decimal as D;

/// The rules for one attached key: its own entry replaces the defaults entirely (never merged).
pub fn rules_for<'a>(rulebook: &'a RuleBook, key_ref: &KeyRef) -> &'a AccountRules {
    rulebook
        .accounts
        .get(&key_ref.0)
        .unwrap_or(&rulebook.defaults)
}

/// Rule books signed before "no limit" was an empty field carry these values for it. Exactly these values are no limit;
/// every other value is a limit.
pub const NO_BAND_BPS: u32 = 1_000_000;
const NO_USD_CAP: i64 = 1_000_000_000_000_000;
const NO_LEVERAGE_CAP: i64 = 1000;

/// The daily cap of these rules, if they set one. Turnover is counted only then.
pub fn daily_cap(rules: &AccountRules) -> Result<Option<D>, RefusalReason> {
    cap("daily_turnover_usd", &rules.daily_turnover_usd, NO_USD_CAP)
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
    Ok(Band {
        // A band of 100 % or more has no lower price: only its upper one is checked.
        lower: exact::sub(reference, delta)?.max(D::ZERO),
        upper: exact::add(reference, delta)?,
    })
}

impl Band {
    pub fn contains(&self, price: D) -> bool {
        self.lower <= price && price <= self.upper
    }
}

/// FORMATS §71.150/§71.151: the box holds no rule values, and a rule the rule book doesn't set is not applied. The
/// band width for `order` is its account's `price_band_bps`; `None`: no band (a market order goes out as the
/// exchange's own market order, a limit order at its own price unchecked).
pub fn band_bps_for(rulebook: &RuleBook, order: &OrderRequest) -> Option<u32> {
    rules_for(rulebook, &order.key_ref)
        .price_band_bps
        .filter(|b| *b != NO_BAND_BPS)
}

/// The band for `order` at `reference` under its account's rules, to pass to [`check`]. With no band in the rule book it
/// is zero-width at the reference and checks nothing.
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

/// A cap, parsed; `None`: no box cap (§71.121), also for the old `no_limit` value.
fn cap(
    field: &str,
    value: &Option<pb_formats::Decimal>,
    no_limit: i64,
) -> Result<Option<D>, RefusalReason> {
    let v = value.as_ref().map(|v| parse(field, v)).transpose()?;
    Ok(v.filter(|v| *v != D::from(no_limit)))
}

/// The answer where the box cannot make the exchange trade at the leverage the order names.
pub const LEVERAGE_NOT_SET: &str = "this leverage cannot be set with this order";

/// The price an order is judged at, for the band and for its value: the limit price where it has one, the trigger price
/// of a market order that waits for a trigger (it fills near it), and `None` for a plain market order, which has the
/// exchange's current price. The trigger of an order with a limit price, take-profit and stop-loss are not looked at.
pub fn risk_price(order: &OrderRequest) -> Option<&pb_formats::Decimal> {
    match order.order_type {
        OrderType::Limit => order.price.as_ref(),
        OrderType::Market => order.trigger.as_ref().map(|t| &t.price),
    }
}

/// Whether `order` can only lower a position, so that the market list and the size and turnover limits do not apply (the
/// band and the leverage limit always do). Only where the exchange documents that it enforces the flag for this kind of
/// order, and the adapter sends it. Any other reduce-only order is checked like an order without the flag.
fn reducing(order: &OrderRequest, category: &str) -> bool {
    // A new order that goes to work at once, with nothing attached. No page read says what becomes of the flag when a
    // trigger sets an order off, and an attached take-profit or stop-loss is an order of its own.
    let plain = order.change.is_none()
        && order.trigger.is_none()
        && order.take_profit.is_none()
        && order.stop_loss.is_none();
    if !order.reduce_only || !plain {
        return false;
    }
    let no_mode = order.margin_mode.is_none();
    match (order.exchange, category) {
        // "`true` means your position can only reduce in size", "Valid for `linear`, `inverse` & `option`":
        // https://bybit-exchange.github.io/docs/v5/order/create-order. With separate long and short positions Bybit
        // requires `positionIdx`, which is never sent. Options are checked like any order.
        (Exchange::Bybit, "linear" | "inverse") => no_mode,
        // Binance: no API page found that defines the flag, so nothing is lifted.
        // "Reduce-only orders can only reduce or close a position; they cannot open a new position or increase an existing
        // one": https://docs.deribit.com/api-reference/trading/private-close_position, with a perpetual as its example.
        // Options are not named there. Cross is the only margin mode, named or not.
        (Exchange::Deribit, "future") => no_mode || order.margin_mode == Some(MarginMode::Cross),
        // OKX documents `reduceOnly` for swaps and futures in net mode, and only in "Futures mode and Multi-currency margin"
        // (https://www.okx.com/docs-v5/en/, "Place order"). The order does not show the account's mode, so a
        // portfolio-margin account, where the flag is not documented, cannot be told apart.
        (Exchange::Okx, _) => false,
        // Spot, and everything not confirmed above.
        _ => false,
    }
}

/// The daily cap `order` is held against: the account's, unless the order can only lower a position.
pub fn daily_cap_for(
    rulebook: &RuleBook,
    order: &OrderRequest,
) -> Result<Option<D>, RefusalReason> {
    let (category, _) = symbol::parse(order.exchange, &order.symbol)?;
    if reducing(order, category) {
        return Ok(None);
    }
    daily_cap(rules_for(rulebook, &order.key_ref))
}

/// One order to check.
pub struct Input<'a> {
    pub rulebook: &'a RuleBook,
    pub order: &'a OrderRequest,
    /// The adapter's single reference price (§56.6).
    pub reference_price: &'a pb_formats::Decimal,
    /// The band from [`band_for`] at `reference_price`: the same one this check computes, or the order is refused
    /// `Internal`.
    pub band: &'a Band,
    /// The adapter's value of the order at its [`risk_price`], else at `reference_price`: held against the daily cap and
    /// recorded.
    pub notional_usd: &'a pb_formats::Decimal,
    /// The adapter's size of the order, held against `max_order_notional_usd`: the same number, except for a sold option
    /// (its margin).
    pub size_usd: &'a pb_formats::Decimal,
    /// The order's account index, rebuilt from every page this boot (§40.4); turnover comes from it,
    /// never from a number the caller supplies.
    pub index: &'a AccountIndex,
    /// Who is switched off now (§67.12). Needed only to count turnover against a set cap (§71.152); `None`: not
    /// known now.
    pub switches: Option<&'a dyn Switches>,
    /// Trusted now, taken after the request arrived (§47).
    pub now: UnixMillis,
}

/// Every check, in this order: well-formedness (`Malformed`), market, band, size, leverage, daily turnover. An order
/// that can only lower a position meets the first, the band and the leverage limit only. `Ok` means the order may be approved with `notional_usd`.
pub fn check(input: &Input) -> Result<D, RefusalReason> {
    let o = input.order;
    request_id::check(&o.request_id, input.now)?;
    let (category, _) = symbol::parse(o.exchange, &o.symbol)?;
    let reducing = reducing(o, category);
    let qty = parse("qty", &o.qty)?;
    if qty <= D::ZERO {
        return Err(malformed("qty must be positive"));
    }
    match (o.order_type, &o.price) {
        (OrderType::Limit, None) => return Err(malformed("a limit order needs a price")),
        (OrderType::Market, Some(_)) => return Err(malformed("a market order has no price")),
        _ => {}
    }
    let price = risk_price(o).map(|p| parse("price", p)).transpose()?;
    if price.is_some_and(|p| p <= D::ZERO) {
        return Err(malformed("price must be positive"));
    }
    let reference = parse("reference price", input.reference_price)?;
    let notional = parse("notional_usd", input.notional_usd)?;
    let size = parse("size_usd", input.size_usd)?;
    if notional <= D::ZERO || size <= D::ZERO {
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
        if !reducing && !markets.iter().any(|m| m == &o.symbol) {
            return Err(RefusalReason::MarketNotAllowed);
        }
    }
    let band_bps = band_bps_for(input.rulebook, o);
    let band = band(reference, band_bps.unwrap_or(0))?;
    if band != *input.band {
        return Err(RefusalReason::Internal);
    }
    // §71.151: only a band the rule book sets is checked; with none a limit order goes out at its own price.
    // A plain market order has no price to check, and is never rewritten.
    if band_bps.is_some() && price.is_some_and(|p| !band.contains(p)) {
        return Err(RefusalReason::PriceOutsideBand);
    }
    let max_size = cap(
        "max_order_notional_usd",
        &rules.max_order_notional_usd,
        NO_USD_CAP,
    )?;
    if let Some(max) = max_size.filter(|_| !reducing) {
        if size > max {
            return Err(RefusalReason::OrderTooLarge);
        }
    }
    if let (Some(max), Some(leverage)) = (
        cap("max_leverage", &rules.max_leverage, NO_LEVERAGE_CAP)?,
        leverage,
    ) {
        // Spot and options have no leverage for the limit to apply to. Reduce-only orders are held to it too: naming a
        // leverage sets it at the exchange, where it stays for every later order.
        if !matches!(category, "spot" | "option") && leverage > max {
            return Err(RefusalReason::LeverageTooHigh);
        }
    }
    if let Some(max) = daily_cap_for(input.rulebook, o)? {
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
    Ok(notional)
}
