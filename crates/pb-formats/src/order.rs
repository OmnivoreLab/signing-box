//! PB → box order API over mutual TLS 1.3 (X25519MLKEM768 only). PB decides orders exactly as today;
//! the box only enforces the tenant's rule book and signs.

use crate::common::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    Buy,
    Sell,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OrderType {
    Market,
    Limit,
}

/// POST /v1/orders
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OrderRequest {
    pub v: u16,
    /// Lowercase canonical UUIDv7 chosen by PB (anything else is `Malformed`). The exchange client order id is
    /// derived from it, so a retry with the same request_id cannot place a second order.
    pub request_id: String,
    pub tenant: TenantId,
    pub key_ref: KeyRef,
    /// The rule-book version PB believes is current. Newer than the box's → box fetches first; older → refused.
    pub rulebook_version_seen: u64,
    pub exchange: Exchange,
    /// `<category>:<native symbol>` (contracts-v0.26), e.g. `linear:BTCUSDT`, `spot:BTC-USDT`.
    pub symbol: String,
    pub side: Side,
    pub order_type: OrderType,
    pub qty: Decimal,
    pub price: Option<Decimal>,
    pub leverage: Option<Decimal>,
    pub reduce_only: bool,
    /// How long the order stays in force. None: not part of this order, so the exchange's own default applies; the box
    /// never fills it in. The same holds for every optional field below.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_in_force: Option<TimeInForce>,
    /// Which margin the order uses, where the exchange takes it with each order (OKX).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub margin_mode: Option<MarginMode>,
    /// The order waits on the exchange until this price is reached, then goes out as `order_type`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<Trigger>,
    /// Closes this order's size at the market when the price reaches it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub take_profit: Option<Decimal>,
    /// As `take_profit`, on the losing side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_loss: Option<Decimal>,
    /// Set only by the box, for an order made from a [`CancelRequest`] or an [`AmendRequest`]. Refused in
    /// POST /v1/orders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<OrderChange>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TimeInForce {
    /// Good till cancelled.
    Gtc,
    /// Immediate or cancel.
    Ioc,
    /// Fill or kill.
    Fok,
    /// Only as a maker, good till cancelled.
    PostOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MarginMode {
    Cash,
    Cross,
    Isolated,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Trigger {
    pub price: Decimal,
    /// From which side the price reaches it. None where the exchange takes no direction.
    pub direction: Option<TriggerDirection>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TriggerDirection {
    /// The price rises to it.
    Up,
    /// The price falls to it.
    Down,
}

/// What an order id names: some exchanges keep waiting trigger orders apart from working orders.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OrderIdKind {
    Order,
    Trigger,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChangeAction {
    Cancel,
    Amend,
}

/// The existing order a request changes, by the exchange's own order id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OrderChange {
    pub action: ChangeAction,
    pub exchange_order_id: String,
    pub kind: OrderIdKind,
}

/// POST /v1/orders/cancel
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CancelRequest {
    pub v: u16,
    /// A new id of its own, under the same rules as an order's.
    pub request_id: String,
    pub tenant: TenantId,
    pub key_ref: KeyRef,
    pub rulebook_version_seen: u64,
    pub exchange: Exchange,
    pub symbol: String,
    pub exchange_order_id: String,
    pub kind: OrderIdKind,
}

/// POST /v1/orders/amend: the order's whole new size and price, never a difference. The amended order passes the same
/// checks as a new one of that size and price.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AmendRequest {
    pub v: u16,
    /// A new id of its own, under the same rules as an order's.
    pub request_id: String,
    pub tenant: TenantId,
    pub key_ref: KeyRef,
    pub rulebook_version_seen: u64,
    pub exchange: Exchange,
    pub symbol: String,
    pub exchange_order_id: String,
    pub kind: OrderIdKind,
    pub qty: Decimal,
    pub price: Decimal,
}

impl From<CancelRequest> for OrderRequest {
    /// Size 0 and no price. The side has no meaning here and is always `buy`.
    fn from(c: CancelRequest) -> Self {
        OrderRequest {
            v: c.v,
            request_id: c.request_id,
            tenant: c.tenant,
            key_ref: c.key_ref,
            rulebook_version_seen: c.rulebook_version_seen,
            exchange: c.exchange,
            symbol: c.symbol,
            side: Side::Buy,
            order_type: OrderType::Market,
            qty: Decimal("0".into()),
            price: None,
            leverage: None,
            reduce_only: false,
            time_in_force: None,
            margin_mode: None,
            trigger: None,
            take_profit: None,
            stop_loss: None,
            change: Some(OrderChange {
                action: ChangeAction::Cancel,
                exchange_order_id: c.exchange_order_id,
                kind: c.kind,
            }),
        }
    }
}

impl From<AmendRequest> for OrderRequest {
    /// A limit order of the new size and price. The side is always `buy`: no check depends on it. Never reduce-only: the
    /// box can't know that from here, so the amended order is counted.
    fn from(a: AmendRequest) -> Self {
        OrderRequest {
            v: a.v,
            request_id: a.request_id,
            tenant: a.tenant,
            key_ref: a.key_ref,
            rulebook_version_seen: a.rulebook_version_seen,
            exchange: a.exchange,
            symbol: a.symbol,
            side: Side::Buy,
            order_type: OrderType::Limit,
            qty: a.qty,
            price: Some(a.price),
            leverage: None,
            reduce_only: false,
            time_in_force: None,
            margin_mode: None,
            trigger: None,
            take_profit: None,
            stop_loss: None,
            change: Some(OrderChange {
                action: ChangeAction::Amend,
                exchange_order_id: a.exchange_order_id,
                kind: a.kind,
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "reason", rename_all = "snake_case", deny_unknown_fields)]
pub enum RefusalReason {
    OffSwitch,
    /// The running box version came into force without the waiting period, and the fund's rule book does not accept that:
    /// refused until the period has passed.
    WaitingPeriod,
    RuleBookStale,
    RuleBookUnavailable,
    TenantStopped,
    KeyNotActive,
    KeyNotAttached,
    MarketNotAllowed,
    OrderTooLarge,
    LeverageTooHigh,
    PriceOutsideBand,
    DailyTurnoverExceeded,
    TurnoverNotYetCounted,
    /// The exchange reports a fill that carries one of the box's order ids, but no approval for it is on record. The key
    /// is stopped.
    UnrecordedFill,
    LedgerUnavailable,
    S3Unavailable,
    /// KMS failed after `approved` and `KmsCall` were written (contracts-v0.9).
    KmsUnavailable,
    /// The exchange could not be reached and the order was certainly not sent; its approval no longer counts.
    ExchangeUnavailable,
    /// The rule book in force does not list the key's exchange server.
    ExchangeHostNotApproved,
    AwsRulesMismatch,
    ExchangeRejected {
        code: String,
    },
    Malformed {
        detail: String,
    },
    Internal,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum OrderOutcome {
    Sent { exchange_order_id: String },
    Refused { refusal: RefusalReason },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OrderResponse {
    pub v: u16,
    pub request_id: String,
    pub outcome: OrderOutcome,
    /// Canonical hash of the box record written for this decision.
    pub record_hash: Hash32,
}
