//! The adapter contract and the order planning every adapter shares.

use crate::decimal::{self, check_lot, mul_exact, on_tick};
use crate::error::{malformed, AdapterError};
use crate::ports::{Account, HttpRequest, KmsReceipt};
use crate::symbol::Instrument;
use pb_formats::keys::KeyVerification;
use pb_formats::order::{
    ChangeAction, MarginMode, OrderChange, OrderRequest, OrderType, Side, TimeInForce,
    TriggerDirection,
};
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
    /// The limit order's own price (which must already be on the tick). `None`: a market order, sent as the
    /// exchange's own market order. The box never chooses a price.
    pub limit_price: Option<D>,
    /// Sent with the exchange's native reduce-only flag (FORMATS §56.4).
    pub reduce_only: bool,
    /// The leverage set on the instrument before the order (FORMATS §61.2): the order's, or 1 when it
    /// has none. `None` where the exchange has no per-instrument setting (spot, cross-margin accounts)
    /// and when the order names none.
    pub set_leverage: Option<D>,
    /// The order's value: quantity × the price it is judged at (its limit price, a triggered market order's trigger
    /// price, else the exchange's current price), the quote currency read as USD; for inverse instruments the contracts'
    /// USD value. An amended order has its full new value. Positive for an order, 0 for a cancel.
    /// This is what counts as daily turnover and what is recorded; for a sold option, the underlying's value.
    pub notional_usd: D,
    /// What the order size limit is held against: `notional_usd`, except for a sold option, whose size is its margin
    /// ([`value_option`]).
    pub size_usd: D,
    /// What else PB's order says. An adapter sends each of these as it is or refuses the order
    /// ([`OrderPlan::plain`]); it never drops one.
    pub terms: OrderTerms,
    /// Set: not a new order but a cancel or an amend of this one. An amend sends `qty` and `limit_price`.
    pub change: Option<OrderChange>,
}

/// The order's optional parts, exactly as PB sent them; None: not part of the order, and the exchange's default applies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrderTerms {
    pub time_in_force: Option<TimeInForce>,
    pub margin_mode: Option<MarginMode>,
    /// The price that sets the order off, on the tick, and from which side it is reached.
    pub trigger: Option<(D, Option<TriggerDirection>)>,
    /// On the tick.
    pub take_profit: Option<D>,
    /// On the tick.
    pub stop_loss: Option<D>,
}

impl OrderPlan {
    /// Refuses everything beyond a new plain market or limit order: for an adapter, or a product, that does not support
    /// more. Dropping a trigger would send a waiting order out at once.
    pub fn plain(&self) -> Result<(), AdapterError> {
        if self.change.is_some() || self.terms != OrderTerms::default() {
            return Err(malformed("not supported on this exchange"));
        }
        Ok(())
    }
}

/// One fill the exchange reports for the account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fill {
    /// The client order id the exchange holds for the filled order; empty when it has none.
    pub client_order_id: String,
    pub at: UnixMillis,
}

/// An exchange's order id goes into signed requests: plain characters only.
pub fn check_exchange_order_id(id: &str) -> Result<(), AdapterError> {
    let ok = (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ok.then_some(())
        .ok_or_else(|| malformed("exchange order id is not plain"))
}

/// The plan of a cancel: no price, size or limit is involved, so nothing is read from the exchange for it.
pub fn plan_cancel(
    order: &OrderRequest,
    instrument: Instrument,
    client_order_id: String,
) -> Result<OrderPlan, AdapterError> {
    let change = order
        .change
        .clone()
        .filter(|c| c.action == ChangeAction::Cancel)
        .ok_or_else(|| malformed("not a cancel"))?;
    check_exchange_order_id(&change.exchange_order_id)?;
    Ok(OrderPlan {
        instrument,
        client_order_id,
        buy: true,
        qty: D::ZERO,
        limit_price: None,
        reduce_only: false,
        set_leverage: None,
        notional_usd: D::ZERO,
        size_usd: D::ZERO,
        terms: OrderTerms::default(),
        change: Some(change),
    })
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
    /// currency, which is read as USD.
    Linear { quote: String },
    /// Quantity in contracts worth a fixed amount of the base asset each: qty × coins × price, in the quote currency.
    LinearContracts { quote: String, coins: D },
    /// Quantity in contracts worth a fixed USD amount each (inverse): qty × contract_usd.
    Inverse { contract_usd: D },
}

/// Currencies an option's price counts as USD in. Any other is the underlying coin, or not understood.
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
    /// Rules that are not all positive are refused: a misread field must never switch a check off.
    pub fn validate(&self) -> Result<(), AdapterError> {
        if self.tick <= D::ZERO || self.lot_step <= D::ZERO || self.min_qty <= D::ZERO {
            return Err(malformed(format!(
                "instrument rules invalid: tick {}, lot step {}, minimum {}",
                self.tick, self.lot_step, self.min_qty
            )));
        }
        match &self.kind {
            ContractKind::LinearContracts { coins, .. } if *coins <= D::ZERO => {
                Err(malformed(format!("contract size {coins} is not positive")))
            }
            ContractKind::Inverse { contract_usd } if *contract_usd <= D::ZERO => Err(malformed(
                format!("contract value {contract_usd} is not positive"),
            )),
            _ => Ok(()),
        }
    }
}

/// The value of `qty` at `price`, exact and positive, or refused. The quote currency is read as USD.
pub fn counted_notional(rules: &InstrumentRules, qty: D, price: D) -> Result<D, AdapterError> {
    rules.validate()?;
    if qty <= D::ZERO || price <= D::ZERO {
        return Err(malformed(format!(
            "quantity {qty} at price {price} is not positive"
        )));
    }
    match &rules.kind {
        ContractKind::Linear { .. } => mul_exact(qty, price),
        ContractKind::LinearContracts { coins, .. } => mul_exact(mul_exact(qty, *coins)?, price),
        ContractKind::Inverse { contract_usd } => mul_exact(qty, *contract_usd),
    }
}

/// What an adapter reads from the exchange to value an option order ([`option_value`]). Nothing here comes from the
/// order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OptionMarket {
    /// Coins of the underlying that one unit of the order's quantity stands for: 1 where the exchange takes the
    /// quantity in coins, the contract size (with its multiplier) where it takes contracts.
    pub coins: D,
    pub call: bool,
    pub strike: D,
    /// The underlying's current price in USD.
    pub underlying: D,
    /// The option's current price per coin, in the currency its orders are priced in.
    pub mark: D,
    /// Whether the option is priced in the underlying coin (coin-settled options) and not in USD or a USD stablecoin.
    pub priced_in_coin: bool,
}

/// An option order's USD values. They differ for a sold option only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OptionValue {
    /// For the order size limit: the premium of a bought option, the margin of a sold one.
    pub size: D,
    /// For the daily turnover: the premium of a bought option, the underlying's value of a sold one.
    pub notional: D,
}

/// The USD values of an option order for `qty`, as PB computes them: bought, quantity × the option's price; sold,
/// quantity × the underlying's price, and for the size limit quantity × [`short_option_margin`]. The option's price is
/// the order's own limit price, else the exchange's mark. Exact, or refused.
pub fn option_value(
    market: &OptionMarket,
    buy: bool,
    qty: D,
    limit_price: Option<D>,
) -> Result<OptionValue, AdapterError> {
    let price = limit_price.unwrap_or(market.mark);
    for (v, what) in [
        (qty, "quantity"),
        (price, "option price"),
        (market.coins, "contract size"),
        (market.strike, "strike"),
        (market.underlying, "underlying price"),
    ] {
        if v <= D::ZERO {
            return Err(malformed(format!("{what} {v} is not positive")));
        }
    }
    let coins = mul_exact(qty, market.coins)?;
    let price = if market.priced_in_coin {
        mul_exact(price, market.underlying)?
    } else {
        price
    };
    if buy {
        let premium = mul_exact(coins, price)?;
        return Ok(OptionValue {
            size: premium,
            notional: premium,
        });
    }
    let margin = short_option_margin(market.underlying, market.strike, market.call, price)?;
    Ok(OptionValue {
        size: mul_exact(coins, margin)?,
        notional: mul_exact(coins, market.underlying)?,
    })
}

/// Puts an option order's two values into its plan, in place of the ones [`try_plan`] gives, which are no USD value for an
/// option. The price is the one the order is judged at, as for every order: its limit price, else its trigger price,
/// else the mark. An amend names no side, so each of its values is the larger of a purchase's and a sale's; `change` must
/// be set before this is called.
pub fn value_option(plan: &mut OrderPlan, market: &OptionMarket) -> Result<(), AdapterError> {
    let price = plan.limit_price.or(plan.terms.trigger.map(|(p, _)| p));
    let value = |buy| option_value(market, buy, plan.qty, price);
    let v = if plan.change.is_some() {
        let (bought, sold) = (value(true)?, value(false)?);
        OptionValue {
            size: bought.size.max(sold.size),
            notional: bought.notional.max(sold.notional),
        }
    } else {
        value(plan.buy)?
    };
    plan.size_usd = v.size;
    plan.notional_usd = v.notional;
    Ok(())
}

/// The initial margin of one coin of a sold option, in USD:
/// max(10 % × underlying − out-of-the-money amount, 7 % × underlying) + option price.
pub fn short_option_margin(
    underlying: D,
    strike: D,
    call: bool,
    price: D,
) -> Result<D, AdapterError> {
    let otm = if call {
        sub_exact(strike, underlying)?
    } else {
        sub_exact(underlying, strike)?
    }
    .max(D::ZERO);
    let tenth = mul_exact(underlying, D::new(10, 2))?;
    let floor = mul_exact(underlying, D::new(7, 2))?;
    // a + b as a − (−b).
    sub_exact(sub_exact(tenth, otm)?.max(floor), -price)
}

/// a − b, refused unless exact: rust_decimal drops decimal places when the digits do not fit.
fn sub_exact(a: D, b: D) -> Result<D, AdapterError> {
    let r = a
        .checked_sub(b)
        .ok_or_else(|| malformed(format!("{a} - {b} overflows")))?;
    if !a.is_zero() && !b.is_zero() && !r.is_zero() && r.scale() != a.scale().max(b.scale()) {
        return Err(malformed(format!("{a} - {b} would need rounding")));
    }
    Ok(r)
}

/// Why an order was not planned. Both carry the error the caller sees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanRefusal {
    /// The price is off the tick, or the quantity is off the lot step or below the minimum: newer rules from the
    /// exchange could allow the order.
    StepMismatch(AdapterError),
    /// Anything else.
    Other(AdapterError),
}

impl From<AdapterError> for PlanRefusal {
    fn from(e: AdapterError) -> Self {
        PlanRefusal::Other(e)
    }
}

impl From<PlanRefusal> for AdapterError {
    fn from(r: PlanRefusal) -> Self {
        match r {
            PlanRefusal::StepMismatch(e) | PlanRefusal::Other(e) => e,
        }
    }
}

/// Plans an order with the instrument's rules: market → the exchange's own market order; limit → its own price, which
/// must be on the tick; quantity on the lot step and at least the minimum, never changed; leverage per
/// [`LeverageMode`]; the value as [`OrderPlan::notional_usd`] says, `reference` being the exchange's current price. An
/// amend is planned as an order of its whole new size and price. `_band_bps` changes nothing: holding the price against
/// the band is box-limits' check.
pub fn plan_order(
    order: &OrderRequest,
    instrument: Instrument,
    client_order_id: String,
    rules: &InstrumentRules,
    reference: D,
    _band_bps: Option<u32>,
) -> Result<OrderPlan, AdapterError> {
    try_plan(
        order,
        instrument,
        client_order_id,
        rules,
        reference,
        _band_bps,
    )
    .map_err(AdapterError::from)
}

/// [`plan_order`], saying whether a refusal is about the instrument's steps.
pub fn try_plan(
    order: &OrderRequest,
    instrument: Instrument,
    client_order_id: String,
    rules: &InstrumentRules,
    reference: D,
    _band_bps: Option<u32>,
) -> Result<OrderPlan, PlanRefusal> {
    rules.validate()?;
    let buy = order.side == Side::Buy;
    let qty = decimal::positive(&order.qty, "quantity")?;
    // The rules are valid here, so a refusal is about the quantity.
    check_lot(qty, rules.lot_step, rules.min_qty).map_err(PlanRefusal::StepMismatch)?;
    let limit_price = match order.order_type {
        OrderType::Market => {
            if order.price.is_some() {
                return Err(malformed("a market order carries no price").into());
            }
            None
        }
        OrderType::Limit => {
            let p = order
                .price
                .as_ref()
                .ok_or_else(|| malformed("a limit order needs a price"))?;
            let p = decimal::positive(p, "price")?;
            if !on_tick(p, rules.tick) {
                return Err(PlanRefusal::StepMismatch(malformed(format!(
                    "price {p} is not on the tick {}",
                    rules.tick
                ))));
            }
            Some(p)
        }
    };
    let price_on_tick = |p: &pb_formats::Decimal, what: &str| -> Result<D, AdapterError> {
        let p = decimal::positive(p, what)?;
        on_tick(p, rules.tick)
            .then_some(p)
            .ok_or_else(|| malformed(format!("{what} {p} is not on the tick {}", rules.tick)))
    };
    let terms = OrderTerms {
        time_in_force: order.time_in_force,
        margin_mode: order.margin_mode,
        trigger: order
            .trigger
            .as_ref()
            .map(|t| price_on_tick(&t.price, "trigger price").map(|p| (p, t.direction)))
            .transpose()?,
        take_profit: order
            .take_profit
            .as_ref()
            .map(|p| price_on_tick(p, "take-profit price"))
            .transpose()?,
        stop_loss: order
            .stop_loss
            .as_ref()
            .map(|p| price_on_tick(p, "stop-loss price"))
            .transpose()?,
    };
    if let Some(c) = &order.change {
        // Planned like a new limit order of the amended size and price. A cancel never comes here ([`plan_cancel`]).
        if c.action != ChangeAction::Amend || limit_price.is_none() {
            return Err(malformed("an amended order needs its size and limit price").into());
        }
        check_exchange_order_id(&c.exchange_order_id)?;
    }
    let leverage = match &order.leverage {
        Some(l) => Some(decimal::positive(l, "leverage")?),
        None => None,
    };
    let set_leverage = match rules.leverage {
        LeverageMode::Spot => {
            if leverage.is_some_and(|l| l != D::ONE) {
                return Err(malformed("leverage on a spot order").into());
            }
            if order.reduce_only {
                return Err(malformed("reduce-only is not available on spot").into());
            }
            None
        }
        // A closing order must always get out: setting leverage first could be refused, or change the margin of the very
        // position being closed. The leverage it names is still held to the rule book's limit.
        LeverageMode::PerInstrument if order.reduce_only => None,
        // FORMATS §71.152: only the order's own leverage is set; none in the order → no set-leverage (the
        // exchange's current setting stands).
        LeverageMode::PerInstrument => leverage,
        LeverageMode::Account => None,
    };
    if reference <= D::ZERO {
        return Err(malformed("reference price must be positive").into());
    }
    // The same price box-limits holds against the band (its `risk_price`).
    let price = limit_price
        .or(terms.trigger.map(|(p, _)| p))
        .unwrap_or(reference);
    let notional_usd = counted_notional(rules, qty, price)?;
    Ok(OrderPlan {
        instrument,
        client_order_id,
        buy,
        qty,
        limit_price,
        reduce_only: order.reduce_only,
        set_leverage,
        notional_usd,
        size_usd: notional_usd,
        terms,
        change: order.change.clone(),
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

    /// The whole size of the order that `plan` amends, filled part included, as the exchange holds it now. Err = not
    /// known, and the amend is refused.
    fn order_size(
        &self,
        _account: &Account,
        _plan: &OrderPlan,
        _receipts: &mut Vec<KmsReceipt>,
    ) -> impl Future<Output = Result<D, AdapterError>> + Send {
        std::future::ready(Err(malformed("not supported on this exchange")))
    }

    /// Whether `plan`'s cancel or amend is in force, looked up by the exchange's order id. `Found`: it is (a cancelled or
    /// already finished order for a cancel; exactly the new size and price for an amend). `NotFound`: the order is there,
    /// unchanged, or the exchange says there is no such order. Err = could not ask.
    fn change_status(
        &self,
        _account: &Account,
        _plan: &OrderPlan,
        _receipts: &mut Vec<KmsReceipt>,
    ) -> impl Future<Output = Result<OrderStatus, AdapterError>> + Send {
        std::future::ready(Err(malformed("not supported on this exchange")))
    }

    /// Every fill of the account since `since`, all pages, all categories this adapter trades. Err = the list is not
    /// complete.
    fn fills_since(
        &self,
        _account: &Account,
        _since: UnixMillis,
        _receipts: &mut Vec<KmsReceipt>,
    ) -> impl Future<Output = Result<Vec<Fill>, AdapterError>> + Send {
        std::future::ready(Err(malformed("not supported on this exchange")))
    }

    /// As [`Self::fills_since`], at least for `symbols`: the ones the key has orders in. An exchange that lists the whole
    /// account's fills needs no symbols and answers with all of them. One that lists fills only symbol by symbol answers
    /// for these alone: a fill in any other symbol stays unseen.
    fn fills_of(
        &self,
        account: &Account,
        _symbols: &[String],
        since: UnixMillis,
        receipts: &mut Vec<KmsReceipt>,
    ) -> impl Future<Output = Result<Vec<Fill>, AdapterError>> + Send {
        self.fills_since(account, since, receipts)
    }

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
        assert_eq!((m.limit_price, m.notional_usd), (None, D::from(64)));
        let l = plan_order(
            &order(Side::Sell, OrderType::Limit, "0.001", Some("70000")),
            inst(),
            &lin,
            r,
            None,
        )
        .unwrap();
        assert_eq!(l.limit_price, Some(D::from(70_000)));
    }

    /// A band changes nothing in the plan: a market order stays one, for both sides and whatever the band's width.
    #[test]
    fn a_price_band_leaves_market_orders_as_they_are() {
        let lin = rules(ContractKind::Linear {
            quote: "USDT".into(),
        });
        for side in [Side::Buy, Side::Sell] {
            let o = order(side, OrderType::Market, "0.001", None);
            for bps in [None, Some(0), Some(150), Some(10_000), Some(u32::MAX)] {
                let p = plan_order(&o, inst(), &lin, D::from(64_000), bps).unwrap();
                assert_eq!(
                    (p.buy, p.limit_price, p.notional_usd),
                    (side == Side::Buy, None, D::from(64)),
                    "{side:?} {bps:?}"
                );
            }
        }
    }

    /// FORMATS §35.5 + §52.8: a market order goes out with no price, its notional qty × the reference; a limit order
    /// goes out at its own price and is worth qty × that price, whatever the band.
    #[test]
    fn market_and_limit_plans() {
        let r = D::from(64_000);
        let lin = rules(ContractKind::Linear {
            quote: "USDT".into(),
        });
        for side in [Side::Buy, Side::Sell] {
            let p = plan_order(
                &order(side, OrderType::Market, "0.001", None),
                inst(),
                &lin,
                r,
                None,
            )
            .unwrap();
            assert_eq!(p.buy, side == Side::Buy);
            assert_eq!((p.limit_price, p.notional_usd), (None, D::from(64)));
        }
        for side in [Side::Buy, Side::Sell] {
            let p = plan_order(
                &order(side, OrderType::Limit, "0.001", Some("64500")),
                inst(),
                &lin,
                r,
                Some(150),
            )
            .unwrap();
            assert_eq!(
                (p.buy, p.limit_price),
                (side == Side::Buy, Some(D::from(64_500)))
            );
            assert_eq!(p.notional_usd, dd("64.5"), "{side:?}");
        }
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
            None,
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
                    plan_order(&o, inst(), &lin, r, None),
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

    /// A market order gets no price on any tick; its value is qty × the reference as the exchange gave it, for both
    /// sides.
    #[test]
    fn a_market_order_has_no_price_and_counts_at_the_reference() {
        for (tick, reference, notional) in [
            ("25", "64000", "64"),
            ("25", "64000.3", "64.0003"),
            ("0.5", "64000.3", "64.0003"),
            ("0.5", "64000.5", "64.0005"),
        ] {
            for side in [Side::Buy, Side::Sell] {
                let p = plan_order(
                    &order(side, OrderType::Market, "0.001", None),
                    inst(),
                    &with_tick(dd(tick)),
                    dd(reference),
                    None,
                )
                .unwrap();
                assert_eq!(
                    (p.buy, p.limit_price, p.notional_usd),
                    (side == Side::Buy, None, dd(notional)),
                    "{side:?} {reference} on {tick}"
                );
            }
        }
    }

    /// A buy limit keeps its own price as given (never rounded) and counts at it;
    /// reduce_only and the instrument pass through untouched, and reduce-only sets no leverage (§61.2), for limit and for market orders (FORMATS §56.4).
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
        assert!(p.buy && p.reduce_only);
        assert_eq!(p.set_leverage, None);
        assert_eq!(p.instrument, eth);
        assert_eq!(
            (p.qty, p.limit_price.unwrap(), p.notional_usd),
            (dd("0.002"), dd("64500.1"), dd("129.0002"))
        );
        let mut o = order(Side::Sell, OrderType::Market, "0.001", None);
        o.reduce_only = true;
        let p = plan_order(&o, inst(), &lin, D::from(64_000), None).unwrap();
        assert!(p.reduce_only && !p.buy);
        assert_eq!((p.limit_price, p.set_leverage), (None, None));
        // Also when it names one.
        o.leverage = Some(pb_formats::Decimal("3".into()));
        let p = plan_order(&o, inst(), &lin, D::from(64_000), None).unwrap();
        assert_eq!(p.set_leverage, None);
        o.reduce_only = false;
        let p = plan_order(&o, inst(), &lin, D::from(64_000), None).unwrap();
        assert_eq!(p.set_leverage, Some(D::from(3)));
        let o = order(Side::Sell, OrderType::Market, "0.001", None);
        assert!(
            !plan_order(&o, inst(), &lin, D::from(64_000), None)
                .unwrap()
                .reduce_only
        );
    }

    /// FORMATS §52.8: inverse notional is qty × the contract's USD size for every side and order type,
    /// independent of the price; the price sent is the limit order's own, or none (market).
    #[test]
    fn inverse_notional_scales_with_the_contract_size_not_the_price() {
        let ten = rules(ContractKind::Inverse {
            contract_usd: D::from(10),
        });
        for (o, band) in [
            (order(Side::Buy, OrderType::Market, "7", None), None),
            (order(Side::Sell, OrderType::Market, "7", None), None),
            (
                order(Side::Sell, OrderType::Limit, "7", Some("64500")),
                Some(150),
            ),
            (
                order(Side::Buy, OrderType::Limit, "7", Some("1")),
                Some(150),
            ),
        ] {
            let p = plan_order(&o, inst(), &ten, D::from(64_000), band).unwrap();
            assert_eq!(p.notional_usd, D::from(70), "{o:?}");
            assert_eq!(p.limit_price, o.price.as_ref().map(|p| dd(&p.0)), "{o:?}");
        }
        let tenth = rules(ContractKind::Inverse {
            contract_usd: dd("0.1"),
        });
        let p = plan_order(
            &order(Side::Sell, OrderType::Market, "3", None),
            inst(),
            &tenth,
            D::from(64_000),
            None,
        )
        .unwrap();
        assert_eq!(p.notional_usd, dd("0.3"));
    }

    /// Zero and non-plain quantities, non-positive or non-plain limit prices and a non-positive reference are
    /// Malformed; a reference below one tick is counted as it is.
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
            assert!(malformed(plan_order(&o, inst(), &lin, r, None)), "{o:?}");
        }
        let sell = order(Side::Sell, OrderType::Market, "0.001", None);
        let buy = order(Side::Buy, OrderType::Market, "0.001", None);
        for reference in [D::ZERO, D::from(-1)] {
            for o in [&buy, &sell] {
                assert!(
                    malformed(plan_order(o, inst(), &lin, reference, None)),
                    "{reference} {o:?}"
                );
            }
        }
        // 0.05 on a tick of 0.1.
        for o in [&buy, &sell] {
            let p = plan_order(o, inst(), &lin, dd("0.05"), None).unwrap();
            assert_eq!((p.limit_price, p.notional_usd), (None, dd("0.00005")));
        }
    }

    /// Rules that are not positive refuse the order instead of switching a check off. A quote currency never does: its
    /// amount is read as USD.
    #[test]
    fn invalid_rules_are_refused_and_every_quote_counts_as_usd() {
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
            rules(ContractKind::LinearContracts {
                quote: "USDT".into(),
                coins: D::ZERO,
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
                    plan_order(&o, inst(), &r, D::from(64_000), None),
                    Err(AdapterError::Malformed(_))
                ),
                "{r:?}"
            );
        }
        for q in ["USD", "USDT", "USDC", "BTC", "EUR"] {
            let r = rules(ContractKind::Linear { quote: q.into() });
            let p = plan_order(&o, inst(), &r, D::from(64_000), None).unwrap();
            assert_eq!(p.notional_usd, D::from(64), "{q}");
        }
    }

    fn amend(qty: &str, price: Option<&str>) -> OrderRequest {
        OrderRequest {
            change: Some(OrderChange {
                action: ChangeAction::Amend,
                exchange_order_id: "ex-1".into(),
                kind: pb_formats::order::OrderIdKind::Order,
            }),
            ..order(Side::Buy, OrderType::Limit, qty, price)
        }
    }

    /// An amend is planned and valued as a new order of its whole new size and price, never by the difference.
    #[test]
    fn an_amended_order_has_its_full_new_value() {
        let lin = rules(ContractKind::Linear {
            quote: "USDT".into(),
        });
        let r = D::from(64_000);
        let o = amend("0.003", Some("63000"));
        let p = plan_order(&o, inst(), &lin, r, Some(150)).unwrap();
        assert_eq!(p.notional_usd, D::from(189));
        assert_eq!((p.qty, p.limit_price), (dd("0.003"), Some(dd("63000"))));
        assert_eq!(p.change, o.change);

        let mut market = order(Side::Buy, OrderType::Market, "0.003", None);
        market.change = o.change.clone();
        let mut cancel = o.clone();
        if let Some(c) = &mut cancel.change {
            c.action = ChangeAction::Cancel;
        }
        let mut bad_id = o.clone();
        if let Some(c) = &mut bad_id.change {
            c.exchange_order_id = "ex 1".into();
        }
        for bad in [market, cancel.clone(), bad_id, amend("0.003", None)] {
            assert!(
                matches!(
                    plan_order(&bad, inst(), &lin, r, None),
                    Err(AdapterError::Malformed(_))
                ),
                "{bad:?}"
            );
        }
        let c = plan_cancel(&cancel, inst(), CID.into()).unwrap();
        assert_eq!(c.notional_usd, D::ZERO);
    }

    /// A limit order is worth qty × its own price, for both sides, whatever the reference and the band.
    #[test]
    fn a_limit_order_counts_at_its_own_price() {
        let half = with_tick(dd("0.5"));
        for (side, price, value) in [
            (Side::Sell, "63040.5", "63.0405"),
            (Side::Buy, "64960", "64.96"),
            (Side::Sell, "128000", "128"),
        ] {
            for band in [None, Some(150)] {
                let p = plan_order(
                    &order(side, OrderType::Limit, "0.001", Some(price)),
                    inst(),
                    &half,
                    dd("64000.3"),
                    band,
                )
                .unwrap();
                assert_eq!(
                    (p.limit_price, p.notional_usd),
                    (Some(dd(price)), dd(value)),
                    "{side:?} {band:?}"
                );
            }
        }
    }

    /// The trigger price values a market order that waits for it. With a limit price the trigger has no say, and neither
    /// have take-profit and stop-loss.
    #[test]
    fn a_trigger_values_only_an_order_without_a_limit_price() {
        let lin = rules(ContractKind::Linear {
            quote: "USDT".into(),
        });
        let value = |price: Option<&str>, trigger: Option<&str>| {
            let t = if price.is_some() {
                OrderType::Limit
            } else {
                OrderType::Market
            };
            let mut o = order(Side::Buy, t, "0.001", price);
            o.trigger = trigger.map(|p| pb_formats::order::Trigger {
                price: Decimal(p.into()),
                direction: None,
            });
            o.take_profit = Some(Decimal("90000".into()));
            o.stop_loss = Some(Decimal("10000".into()));
            plan_order(&o, inst(), &lin, D::from(64_000), None)
                .unwrap()
                .notional_usd
        };
        assert_eq!(value(None, None), dd("64"));
        assert_eq!(value(None, Some("70000")), dd("70"));
        assert_eq!(value(Some("65000"), None), dd("65"));
        assert_eq!(value(Some("65000"), Some("70000")), dd("65"));
    }

    /// FORMATS §61, §71.152: per-instrument leverage is set to the order's (none in the order: no set-leverage); spot refuses leverage > 1 and
    /// reduce-only; cross-margin exchanges set nothing.
    #[test]
    fn leverage_modes() {
        let mut o = order(Side::Buy, OrderType::Market, "0.001", None);
        let lin = rules(ContractKind::Linear {
            quote: "USDT".into(),
        });
        let p = plan_order(&o, inst(), &lin, D::from(64_000), None).unwrap();
        assert_eq!((p.set_leverage, p.client_order_id.as_str()), (None, CID));
        o.leverage = Some(Decimal("3".into()));
        assert_eq!(
            plan_order(&o, inst(), &lin, D::from(64_000), None)
                .unwrap()
                .set_leverage,
            Some(D::from(3))
        );
        let account = InstrumentRules {
            leverage: LeverageMode::Account,
            ..lin.clone()
        };
        assert_eq!(
            plan_order(&o, inst(), &account, D::from(64_000), None)
                .unwrap()
                .set_leverage,
            None
        );
        let spot = InstrumentRules {
            leverage: LeverageMode::Spot,
            ..lin.clone()
        };
        assert!(matches!(
            plan_order(&o, inst(), &spot, D::from(64_000), None),
            Err(AdapterError::Malformed(_))
        ));
        o.leverage = Some(Decimal("1".into()));
        assert_eq!(
            plan_order(&o, inst(), &spot, D::from(64_000), None)
                .unwrap()
                .set_leverage,
            None
        );
        o.leverage = None;
        o.reduce_only = true;
        assert!(matches!(
            plan_order(&o, inst(), &spot, D::from(64_000), None),
            Err(AdapterError::Malformed(_))
        ));
        o.leverage = Some(Decimal("0".into()));
        o.reduce_only = false;
        assert!(matches!(
            plan_order(&o, inst(), &lin, D::from(64_000), None),
            Err(AdapterError::Malformed(_))
        ));
    }

    /// `counted_notional` is qty × the price given, exactly, and refuses inputs that would switch the count off.
    #[test]
    fn counted_notional_is_the_quantity_at_the_price() {
        let half = with_tick(dd("0.5"));
        let contracts = rules(ContractKind::LinearContracts {
            quote: "USDT".into(),
            coins: dd("0.01"),
        });
        let inverse = rules(ContractKind::Inverse {
            contract_usd: D::from(10),
        });
        for (r, qty, price, want) in [
            (&half, "0.001", "64960.3045", "64.9603045"),
            (&contracts, "5", "64000", "3200"),
            (&inverse, "25", "64960.3", "250"),
        ] {
            assert_eq!(counted_notional(r, dd(qty), dd(price)), Ok(dd(want)));
        }
        let q = dd("0.001");
        for (r, qty, price) in [
            (with_tick(D::ZERO), q, dd("64960")),
            (half.clone(), q, D::ZERO),
            (half.clone(), q, dd("-64960")),
            (half.clone(), D::ZERO, dd("64960")),
            (inverse.clone(), D::ONE, D::ZERO),
            (half.clone(), D::new(1, 20), D::new(1, 20)),
        ] {
            assert!(
                matches!(
                    counted_notional(&r, qty, price),
                    Err(AdapterError::Malformed(_))
                ),
                "{r:?} {qty} {price}"
            );
        }
    }

    fn call(strike: &str) -> OptionMarket {
        OptionMarket {
            coins: D::ONE,
            call: true,
            strike: dd(strike),
            underlying: D::from(64_000),
            mark: D::from(600),
            priced_in_coin: false,
        }
    }

    /// Bought: the premium, for both limits. Sold: the underlying for turnover, the margin for the order size.
    #[test]
    fn option_values() {
        let half = dd("0.5");
        let buy = option_value(&call("65000"), true, half, None).unwrap();
        assert_eq!((buy.size, buy.notional), (dd("300"), dd("300")));
        // 6400 − 1000 out of the money + 600 = 6000 a coin.
        let sell = option_value(&call("65000"), false, half, None).unwrap();
        assert_eq!((sell.size, sell.notional), (dd("3000"), dd("32000")));
        // The order's own limit price stands in for the mark.
        let buy = option_value(&call("65000"), true, half, Some(dd("700"))).unwrap();
        assert_eq!((buy.size, buy.notional), (dd("350"), dd("350")));
        let sell = option_value(&call("65000"), false, half, Some(dd("700"))).unwrap();
        assert_eq!((sell.size, sell.notional), (dd("3050"), dd("32000")));
        // 50 contracts of 0.01 coin, priced in the coin: 0.01 × 64 000 = 640 a coin.
        let coin = OptionMarket {
            coins: dd("0.01"),
            mark: dd("0.01"),
            priced_in_coin: true,
            ..call("65000")
        };
        let buy = option_value(&coin, true, D::from(50), None).unwrap();
        assert_eq!((buy.size, buy.notional), (dd("320"), dd("320")));
        let sell = option_value(&coin, false, D::from(50), None).unwrap();
        assert_eq!((sell.size, sell.notional), (dd("3020"), dd("32000")));
    }

    #[test]
    fn short_option_margins() {
        for (strike, is_call, want, why) in [
            ("64000", true, "7000", "at the money: 10 %"),
            ("60000", true, "7000", "call in the money: 10 %"),
            ("65000", true, "6000", "call 1000 out of the money"),
            ("65920", true, "5080", "call exactly at the 7 % floor"),
            ("70000", true, "5080", "call far out of the money: 7 %"),
            ("68000", false, "7000", "put in the money: 10 %"),
            ("63000", false, "6000", "put 1000 out of the money"),
            ("50000", false, "5080", "put far out of the money: 7 %"),
        ] {
            assert_eq!(
                short_option_margin(D::from(64_000), dd(strike), is_call, D::from(600)),
                Ok(dd(want)),
                "{why}"
            );
        }
    }

    /// A missing (zero) or negative input, or one that cannot be computed exactly, refuses: no value is made up.
    #[test]
    fn options_that_cannot_be_valued_are_refused() {
        let good = call("65000");
        for bad in [D::ZERO, D::from(-1)] {
            for buy in [true, false] {
                for (m, qty, price) in [
                    (good.clone(), bad, None),
                    (good.clone(), D::ONE, Some(bad)),
                    (
                        OptionMarket {
                            mark: bad,
                            ..good.clone()
                        },
                        D::ONE,
                        None,
                    ),
                    (
                        OptionMarket {
                            coins: bad,
                            ..good.clone()
                        },
                        D::ONE,
                        None,
                    ),
                    (
                        OptionMarket {
                            strike: bad,
                            ..good.clone()
                        },
                        D::ONE,
                        None,
                    ),
                    (
                        OptionMarket {
                            underlying: bad,
                            ..good.clone()
                        },
                        D::ONE,
                        None,
                    ),
                ] {
                    assert!(
                        matches!(
                            option_value(&m, buy, qty, price),
                            Err(AdapterError::Malformed(_))
                        ),
                        "{m:?} {qty} {price:?}"
                    );
                }
            }
        }
        let tiny = D::new(1, 28);
        assert!(option_value(&good, true, tiny, Some(dd("0.1"))).is_err());
        assert!(short_option_margin(D::from(64_000), tiny, false, D::ONE).is_err());
    }

    /// The plan gets both values: they differ for a sold option only, and an amend has the larger of each.
    #[test]
    fn an_option_plan_holds_its_size_and_its_turnover() {
        let planned = |o: &OrderRequest, m: &OptionMarket| {
            let opt = InstrumentRules {
                leverage: LeverageMode::Account,
                ..rules(ContractKind::Linear {
                    quote: "USDT".into(),
                })
            };
            let mut p = plan_order(o, inst(), &opt, m.mark, None).unwrap();
            assert_eq!(p.size_usd, p.notional_usd);
            value_option(&mut p, m).unwrap();
            (p.size_usd, p.notional_usd)
        };
        let m = call("65000");
        let limit = |side| order(side, OrderType::Limit, "0.5", Some("700"));
        let market = |side| order(side, OrderType::Market, "0.5", None);
        assert_eq!(planned(&market(Side::Buy), &m), (dd("300"), dd("300")));
        assert_eq!(planned(&limit(Side::Buy), &m), (dd("350"), dd("350")));
        assert_eq!(planned(&market(Side::Sell), &m), (dd("3000"), dd("32000")));
        assert_eq!(planned(&limit(Side::Sell), &m), (dd("3050"), dd("32000")));
        let mut stop = market(Side::Buy);
        stop.trigger = Some(pb_formats::order::Trigger {
            price: Decimal("800".into()),
            direction: None,
        });
        assert_eq!(planned(&stop, &m), (dd("400"), dd("400")));

        assert_eq!(
            planned(&amend("0.5", Some("700")), &m),
            (dd("3050"), dd("32000")),
            "a sale is the larger of both"
        );
        assert_eq!(
            planned(&amend("0.5", Some("70000")), &m),
            (dd("37700"), dd("35000")),
            "dearer than its underlying: the sale's margin, the purchase's premium"
        );

        let mut p =
            plan_order(&limit(Side::Sell), inst(), &with_tick(D::ONE), m.mark, None).unwrap();
        let bad = OptionMarket {
            strike: D::ZERO,
            ..m
        };
        assert!(matches!(
            value_option(&mut p, &bad),
            Err(AdapterError::Malformed(_))
        ));
    }

    /// Every order but a sold option has one value for both limits.
    #[test]
    fn size_and_turnover_are_the_same_for_other_orders() {
        for kind in [
            ContractKind::Linear {
                quote: "USDT".into(),
            },
            ContractKind::Inverse {
                contract_usd: D::from(10),
            },
        ] {
            for side in [Side::Buy, Side::Sell] {
                let o = order(side, OrderType::Limit, "2", Some("63000"));
                let p =
                    plan_order(&o, inst(), &rules(kind.clone()), D::from(64_000), None).unwrap();
                assert_eq!(p.size_usd, p.notional_usd, "{kind:?} {side:?}");
            }
        }
    }
}
