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
    /// Lowercase canonical UUIDv7 chosen by PB (anything else is `Malformed`; FORMATS §40.2). The exchange client order id is
    /// derived from it (FORMATS §23.4).
    pub request_id: String,
    pub tenant: TenantId,
    pub key_ref: KeyRef,
    /// The rule-book version PB believes is current. Newer than the box's → box fetches first; older → refused.
    pub rulebook_version_seen: u64,
    pub exchange: Exchange,
    /// `<category>:<native symbol>` (contracts-v0.26, FORMATS §57.4), e.g. `linear:BTCUSDT`, `spot:BTC-USDT`.
    pub symbol: String,
    pub side: Side,
    pub order_type: OrderType,
    pub qty: Decimal,
    pub price: Option<Decimal>,
    pub leverage: Option<Decimal>,
    pub reduce_only: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "reason", rename_all = "snake_case", deny_unknown_fields)]
pub enum RefusalReason {
    OffSwitch,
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
    LedgerUnavailable,
    S3Unavailable,
    /// KMS failed after `approved` and `KmsCall` were written (contracts-v0.9, FORMATS §23.3).
    KmsUnavailable,
    /// The exchange could not be reached and the order was certainly not sent (FORMATS §70.2).
    ExchangeUnavailable,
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
