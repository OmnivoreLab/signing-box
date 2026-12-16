//! Rule-book fixtures: genesis and next versions, approval statements.

use pb_formats::order::{OrderRequest, OrderType, Side};
use pb_formats::rulebook::{AccountRules, Approvers, RuleBook};
use pb_formats::statement::StatementBody;
use pb_formats::{Decimal, Exchange, IdentityId, KeyRef, TenantId, UnixMillis, FORMAT_VERSION};
use std::collections::BTreeMap;

pub fn d(s: &str) -> Decimal {
    Decimal(s.into())
}

/// markets BTCUSDT/ETHUSDT, max order 50 000 USD, leverage 3, daily turnover 500 000 USD, band 150 bps.
pub fn default_rules() -> AccountRules {
    AccountRules {
        markets: Some(vec!["linear:BTCUSDT".into(), "linear:ETHUSDT".into()]),
        max_order_notional_usd: Some(d("50000")),
        max_leverage: Some(d("3")),
        daily_turnover_usd: Some(d("500000")),
        price_band_bps: Some(150),
    }
}

pub fn genesis(
    keys_host: &str,
    approvers: &[IdentityId],
    threshold: u8,
    issued_at: UnixMillis,
) -> RuleBook {
    RuleBook {
        v: FORMAT_VERSION,
        tenant: None,
        version: 1,
        prev_hash: None,
        tenant_name: "Spec Test Fund".into(),
        keys_host: keys_host.into(),
        rulebook_kms_key_arn: None,
        approvers: Approvers {
            threshold,
            identities: approvers.to_vec(),
        },
        accept_fast_lane: false,
        defaults: default_rules(),
        accounts: BTreeMap::new(),
        issued_at,
    }
}

pub fn tenant_id(v1: &RuleBook) -> TenantId {
    v1.tenant_id_if_genesis()
        .expect("version 1")
        .expect("canonical")
}

/// The next version, correctly chained.
pub fn next(prev: &RuleBook, tenant: &TenantId, issued_at: UnixMillis) -> RuleBook {
    RuleBook {
        tenant: Some(tenant.clone()),
        version: prev.version + 1,
        prev_hash: Some(prev.hash().expect("canonical")),
        issued_at,
        ..prev.clone()
    }
}

/// The body of the approval statement for `rb` (tenant None only for version 1).
pub fn approval_body(rb: &RuleBook) -> StatementBody {
    StatementBody::RuleBookVersion {
        tenant: rb.tenant.clone(),
        version: rb.version,
        rulebook_hash: rb.hash().expect("canonical"),
    }
}

/// A limit order on Bybit (`qty` × `price` = notional).
pub fn order(
    tenant: &TenantId,
    key_ref: &KeyRef,
    rulebook_version_seen: u64,
    symbol: &str,
    qty: &str,
    price: &str,
    leverage: Option<&str>,
) -> OrderRequest {
    OrderRequest {
        v: FORMAT_VERSION,
        request_id: super::uuid_v7(super::now_ms(), &super::unique("order")),
        tenant: tenant.clone(),
        key_ref: key_ref.clone(),
        rulebook_version_seen,
        exchange: Exchange::Bybit,
        symbol: symbol.into(),
        side: Side::Buy,
        order_type: OrderType::Limit,
        qty: d(qty),
        price: Some(d(price)),
        leverage: leverage.map(d),
        reduce_only: false,
        time_in_force: None,
        margin_mode: None,
        trigger: None,
        take_profit: None,
        stop_loss: None,
        change: None,
    }
}
