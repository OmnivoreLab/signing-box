//! The release-log part of the check before every order (FORMATS 13.1, 24.8, 45): the log is read
//! to its end after the order arrived, then off switches and the fast-lane rule are applied.
//!
//! The tenant's next rule-book key is box-rulebook's (`RuleBooks::refresh`, agreed 7 Dec): it
//! lists `rulebooks/<t>/<N+1>`, verifies newer versions and owns every tenant stop, including the
//! FORMATS 45.1 delete-marker rule. box-main calls both before every order.

use crate::follower::{FundIntegration, RefreshState, ReleaseLogFollower};
use crate::store::ObjectStore;
use pb_formats::order::RefusalReason;
use pb_formats::releaselog::SwitchScope;
use pb_formats::{Exchange, IdentityId, KeyRef, TenantId};
use pb_releaselog::FOURTEEN_DAYS_MS;

/// What the order is about.
#[derive(Clone, Debug)]
pub struct OrderScope<'a> {
    pub tenant: &'a TenantId,
    /// The tenant's rule book says it accepts fast-lane box versions (FORMATS 45.2).
    pub accept_fast_lane: bool,
    pub exchange: Exchange,
    pub key_ref: &'a KeyRef,
    /// The identity owning the exchange key (an `Identity`-scoped off switch covers its orders).
    pub owner_identity: &'a IdentityId,
    /// The running box's attested PCR0.
    pub own_pcr0: &'a str,
}

/// Why the order is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The release log could not be read to its end (FORMATS 13.1, 24.8).
    S3Unavailable(String),
    /// An off switch in force covers the order, or the running version is not activated.
    OffSwitch,
    /// The running version came by the fast lane, the tenant does not accept that, and the waiting period is not over.
    WaitingPeriod,
}

impl Refusal {
    pub fn reason(&self) -> RefusalReason {
        match self {
            Refusal::S3Unavailable(_) => RefusalReason::S3Unavailable,
            Refusal::OffSwitch => RefusalReason::OffSwitch,
            Refusal::WaitingPeriod => RefusalReason::WaitingPeriod,
        }
    }
}

/// Does an off switch with this scope cover the order?
pub fn covers(scope: &SwitchScope, order: &OrderScope<'_>) -> bool {
    match scope {
        SwitchScope::All => true,
        SwitchScope::Exchange { exchange } => *exchange == order.exchange,
        SwitchScope::Tenant { tenant } => tenant == order.tenant,
        SwitchScope::Account { key_ref } => key_ref == order.key_ref,
        SwitchScope::Identity { identity } => identity == order.owner_identity,
        SwitchScope::BoxVersion { pcr0 } => pcr0 == order.own_pcr0,
    }
}

impl ReleaseLogFollower {
    /// The release-log check before an order. The log is read after this call starts (45.3).
    pub async fn check_order(
        &self,
        store: &impl ObjectStore,
        order: &OrderScope<'_>,
    ) -> Result<(), Refusal> {
        self.check_order_integration(store, order).await.map(|_| ())
    }

    /// [`Self::check_order`], with what the same read says about the exchange's integration for this fund. `Ok` says
    /// nothing about the key's server: the caller must still find it there.
    pub async fn check_order_integration(
        &self,
        store: &impl ObjectStore,
        order: &OrderScope<'_>,
    ) -> Result<FundIntegration, Refusal> {
        if let RefreshState::Paused(reason) = self.refresh(store).await {
            return Err(Refusal::S3Unavailable(reason));
        }
        // One locked read for all decisions (a concurrent refresh cannot mix two states). While
        // another order's walk is partway through newly landed entries this can say "not fresh"
        // even though our own refresh reached the end: a brief, fail-closed refusal.
        let Some((off, activation, integration)) =
            self.order_view(order.own_pcr0, order.exchange, order.accept_fast_lane)
        else {
            return Err(Refusal::S3Unavailable("release log not fresh".into()));
        };
        if off.iter().any(|s| covers(s, order)) {
            return Err(Refusal::OffSwitch);
        }
        // The running version must be activated; a fast-lane activation is refused for tenants
        // that do not accept it until 14 days after its visible time (FORMATS 45.2, 36, 47).
        let Some(activation) = activation else {
            return Err(Refusal::OffSwitch);
        };
        if activation.fast_lane && !order.accept_fast_lane {
            // "Now" is AWS time read after the order arrived: the S3 Date header of this check's
            // own listings (FORMATS 47), never a clock the host controls. None → cannot tell → refuse.
            let lifted = self
                .newest_server_time()
                .is_some_and(|now| now >= activation.stored_at.saturating_add(FOURTEEN_DAYS_MS));
            if !lifted {
                return Err(Refusal::WaitingPeriod);
            }
        }
        Ok(integration)
    }

    /// The exchange's integration for a fund, from a log read made now: what a connect, a key check and an order's
    /// status query need. Off switches are not judged: an order already sent must still be resolved.
    pub async fn read_integration(
        &self,
        store: &impl ObjectStore,
        exchange: Exchange,
        accept_fast_lane: bool,
    ) -> Result<FundIntegration, Refusal> {
        if let RefreshState::Paused(reason) = self.refresh(store).await {
            return Err(Refusal::S3Unavailable(reason));
        }
        self.integration(exchange, accept_fast_lane)
            .ok_or_else(|| Refusal::S3Unavailable("release log not fresh".into()))
    }

    /// Every exchange's integration for a fund, as [`Self::read_integration`] gives one.
    pub async fn read_integrations(
        &self,
        store: &impl ObjectStore,
        accept_fast_lane: bool,
    ) -> Result<Vec<FundIntegration>, Refusal> {
        if let RefreshState::Paused(reason) = self.refresh(store).await {
            return Err(Refusal::S3Unavailable(reason));
        }
        self.integrations(accept_fast_lane)
            .ok_or_else(|| Refusal::S3Unavailable("release log not fresh".into()))
    }

    /// A fresh read made now (e.g. after a stop decision, FORMATS 27.2): the head seq once the
    /// read reaches the end of the log, None if it did not succeed.
    pub async fn refresh_now(&self, store: &impl ObjectStore) -> Option<u64> {
        match self.refresh(store).await {
            RefreshState::Fresh { head_seq } => Some(head_seq),
            RefreshState::Paused(_) => None,
        }
    }
}
