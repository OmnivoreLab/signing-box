//! The box API's rule-book and record reads over box-rulebook's service (3b-4): `POST /v1/rulebooks`,
//! `GET /v1/tenants/{tenant}/enforced` and `GET /v1/identities/{identity}`.
//!
//! Owner: caphub-box-rulebook-3b. See [`super`] for the rules.

use std::sync::Arc;

use pb_formats::api::{ApiError, ApiErrorCode, RuleBookOutcome};
use pb_formats::identity::IdentityRecord;
use pb_formats::record::BoxRecord;
use pb_formats::rulebook::RuleBookFile;
use pb_formats::Hash32;

use super::order_ports::RuleBookService;
use crate::ports::{api_error, ApiResult};

/// The three routes, over the boot's one rule-book service (from `order_ports::production`).
pub struct RuleBookApi {
    pub service: Arc<RuleBookService>,
    pub deps: super::BoxDeps,
}

/// A box-rulebook error as the API answer: an API-level error (503 and friends) or a statement refusal.
fn refusal_or_error(e: &box_rulebook::RuleBookError) -> Result<RuleBookOutcome, ApiError> {
    e.to_api()
        .map(|refusal| RuleBookOutcome::Refused { refusal })
}

/// A read's failure: never a refusal, an API error (`Internal`-like faults are 503 so the caller retries).
fn read_error(e: &box_rulebook::RuleBookError) -> ApiError {
    match e.to_api() {
        Err(api) => api,
        Ok(_) => api_error(
            ApiErrorCode::LedgerUnavailable,
            "the record can't be read now",
        ),
    }
}

impl RuleBookApi {
    pub fn new<G>(p: &super::order_ports::Production<G>, deps: &super::BoxDeps) -> Self {
        RuleBookApi {
            service: p.rulebooks.clone(),
            deps: deps.clone(),
        }
    }

    /// POST /v1/rulebooks: a new version, its approvals checked live (box-rulebook `submit`, trusted now §47).
    pub async fn submit_rulebook(&self, file: RuleBookFile) -> ApiResult<RuleBookOutcome> {
        let Some(now) = self.deps.trusted_now() else {
            return Err(api_error(ApiErrorCode::Starting, "no trusted time yet"));
        };
        match self.service.submit(&file, now).await {
            Ok(enforced) => Ok(RuleBookOutcome::Accepted { enforced }),
            Err(e) => {
                // Every refusal the caller can't act on is logged with its cause (spec-tests: an unlogged Internal).
                if matches!(e, box_rulebook::RuleBookError::Internal(_)) || e.is_unavailable() {
                    self.deps.alarms.alarm("rulebook submit", &format!("{e}"));
                }
                refusal_or_error(&e)
            }
        }
    }

    /// GET /v1/tenants/{tenant}/enforced: the newest keyed `EnforcingVersion` the box signed (§71.38), as the ledger
    /// returns it and the box re-verified it. 404 when there is none.
    pub async fn enforced(&self, tenant: Hash32) -> ApiResult<BoxRecord> {
        // FORMATS §71.153: adopt the tenant first, so an enforcing record another box signed is re-attested under this
        // box's key before it is answered. Best effort: a tenant that can't be refreshed now (stopped, unreadable,
        // no trusted time) still gets the ledger's record; the read itself never changes a rule.
        if let Some(now) = self.deps.trusted_now() {
            let _ = self.service.refresh(&tenant, now).await;
        }
        self.service
            .env()
            .ledger
            .enforcing_record(&tenant)
            .await
            .map_err(|e| api_error(ApiErrorCode::LedgerUnavailable, e))?
            .ok_or_else(|| api_error(ApiErrorCode::NotFound, "no enforced version"))
    }

    /// GET /v1/identities/{identity}: the newest record of the verified chain (S3 files, box signatures, every
    /// transition through keys-passkeys). 404 when there is no such identity; a stopped chain is its API error.
    pub async fn identity(&self, id: Hash32) -> ApiResult<IdentityRecord> {
        let (records, _) = self
            .service
            .env()
            .identity_chain_verified(&id)
            .await
            .map_err(|e| read_error(&e))?;
        records
            .into_iter()
            .last()
            .map(|s| s.record)
            .ok_or_else(|| api_error(ApiErrorCode::NotFound, "no such identity"))
    }
}
