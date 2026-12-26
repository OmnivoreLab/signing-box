//! The box API's rule-book and record reads over box-rulebook's service (3b-4): `POST /v1/rulebooks`,
//! `GET /v1/tenants/{tenant}/enforced` (PB listener only) and `GET /v1/integrations`; the identity read below serves
//! no route (no listener routes `/v1/identities/{identity}`).
//!
//! Owner: caphub-box-rulebook-3b. See [`super`] for the rules.

use std::sync::Arc;

use box_ex_core::host::Entry;
use box_freshness::{FundIntegration, ObjectStore, ReleaseLogFollower};
use pb_formats::api::{
    ApiError, ApiErrorCode, IntegrationNow, IntegrationsResponse, RuleBookOutcome,
};
use pb_formats::identity::IdentityRecord;
use pb_formats::record::BoxRecord;
use pb_formats::rulebook::{RuleBook, RuleBookFile};
use pb_formats::Hash32;

use super::order_ports::RuleBookService;
use crate::ports::{api_error, ApiResult};

/// The routes above, over the boot's one rule-book service (from `order_ports::production`).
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

/// Whether the fund accepts the fast lane, from a read of the rule book this box enforces for it. Without one, or with
/// the fund stopped, it does not. A rule book that can't be read now is an error.
fn accepts_fast_lane(book: Result<RuleBook, box_rulebook::RuleBookError>) -> ApiResult<bool> {
    use box_rulebook::RuleBookError::{NoRuleBook, TenantStopped};
    match book {
        Ok(b) => Ok(b.accept_fast_lane),
        Err(NoRuleBook(_) | TenantStopped { .. }) => Ok(false),
        Err(e) => Err(read_error(&e)),
    }
}

/// What the log's answers let a fund use. As for an order, an entry with a root the box can't use approves nothing,
/// be it the one in force or the newest. The config's roots never stand in here.
fn in_force(found: Vec<FundIntegration>) -> IntegrationsResponse {
    let usable = |i: &pb_releaselog::IntegrationInForce| {
        Entry::load(&i.integration, super::exchange::usable_root).is_ok()
    };
    let now = found
        .into_iter()
        .filter(|f| f.newest.as_ref().is_some_and(usable))
        .filter_map(|f| f.in_force.filter(usable))
        .map(|i| IntegrationNow {
            exchange: i.integration.exchange,
            hosts: i.integration.hosts.into_iter().map(|h| h.api).collect(),
        })
        .collect();
    IntegrationsResponse::new(now)
}

/// From a log read made now; one that can't be read to its end is an error.
async fn integrations_now(
    log: &ReleaseLogFollower,
    store: &impl ObjectStore,
    accept_fast_lane: bool,
) -> ApiResult<IntegrationsResponse> {
    log.read_integrations(store, accept_fast_lane)
        .await
        .map(in_force)
        .map_err(|_| api_error(ApiErrorCode::S3Unavailable, "the release log can't be read"))
}

impl RuleBookApi {
    pub fn new<G>(p: &super::order_ports::Production<G>, deps: &super::BoxDeps) -> Self {
        RuleBookApi {
            service: p.rulebooks.clone(),
            deps: deps.clone(),
        }
    }

    /// POST /v1/rulebooks: a new version, its approvals checked live (box-rulebook `submit`, at trusted now).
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

    /// GET /v1/tenants/{tenant}/enforced: the newest keyed `EnforcingVersion` the box signed, as the ledger
    /// returns it and the box re-verified it. 404 when there is none.
    pub async fn enforced(&self, tenant: Hash32) -> ApiResult<BoxRecord> {
        // Adopt the tenant first, so an enforcing record another box signed is re-attested under this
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

    /// GET /v1/integrations: what is in force now for the fund; for no particular fund as one that does not accept
    /// the fast lane; for a fund without a rule book yet as its FIRST rule book takes it (the fast lane accepted).
    /// Only the signed log decides; nothing is accepted by this answer (the first key re-checks the host against the
    /// fund's own rule book).
    pub async fn integrations(
        &self,
        r#for: crate::ports::IntegrationsFor,
    ) -> ApiResult<IntegrationsResponse> {
        use crate::ports::IntegrationsFor;
        let accept_fast_lane = match r#for {
            IntegrationsFor::Any => false,
            IntegrationsFor::NewFund => true,
            IntegrationsFor::Fund(t) => {
                let Some(now) = self.deps.trusted_now() else {
                    return Err(api_error(ApiErrorCode::Starting, "no trusted time yet"));
                };
                accepts_fast_lane(self.service.refresh(&t, now).await)?
            }
        };
        let log = super::rulebook::LiveLog::from_deps(&self.deps);
        integrations_now(&log.follower, &log.store(), accept_fast_lane).await
    }

    /// The newest identity record of the verified chain (no route serves it any more) (S3 files, box signatures, every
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

#[cfg(test)]
mod tests {
    use super::*;
    use box_freshness::{Bucket, Fetched, KeyListing, StoreError, Version};
    use box_rulebook::{RuleBookError, Stop};
    use pb_formats::record::StopReason;
    use pb_formats::B64u;

    /// A signed release log: Bybit's integration with one host, activated normally; later, by the fast lane, Bybit's
    /// with a second host and OKX's first. Its TLS roots are no certificates.
    struct Log {
        objects: serde_json::Value,
        down: bool,
    }

    impl Log {
        fn new() -> (ReleaseLogFollower, Self) {
            let objects: serde_json::Value = serde_json::from_str(include_str!(
                "../../../box-freshness/tests/fixtures/integration.json"
            ))
            .unwrap();
            let root = Hash32(objects["trust_root"].as_str().unwrap().into());
            let down = false;
            (ReleaseLogFollower::new(root), Log { objects, down })
        }
        fn object(&self, key: &str) -> Option<&serde_json::Value> {
            let all = self.objects["objects"].as_array().unwrap();
            all.iter().find(|o| o["key"] == key)
        }
    }

    impl ObjectStore for Log {
        async fn list_key(&self, _: Bucket, key: &str) -> Result<KeyListing, StoreError> {
            if self.down {
                return Err(StoreError::Unavailable("internal detail".into()));
            }
            let Some(o) = self.object(key) else {
                return Ok(KeyListing::default());
            };
            let at = o["s3_stored_at"].as_i64().unwrap();
            let v = Version {
                version_id: "v0".into(),
                last_modified: at,
            };
            Ok(KeyListing {
                versions: vec![v.clone()],
                oldest: Some(v),
                total_versions: 1,
                server_time: Some(at),
                ..Default::default()
            })
        }
        async fn get_version(
            &self,
            _: Bucket,
            key: &str,
            _: &str,
            _: u64,
        ) -> Result<Fetched, StoreError> {
            let o = self.object(key).ok_or(StoreError::NotFound)?;
            let bytes = B64u(o["versions_b64u"][0].as_str().unwrap().into());
            Ok(Fetched::Body {
                bytes: bytes.decode().unwrap(),
                full_object_checksum: true,
            })
        }
    }

    /// The log's answer with every TLS root replaced by a usable one.
    async fn found(accept_fast_lane: bool) -> Vec<FundIntegration> {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = B64u::encode(p.self_signed(&key).unwrap().der());
        let (f, log) = Log::new();
        let mut all = f.read_integrations(&log, accept_fast_lane).await.unwrap();
        for i in &mut all {
            for e in [&mut i.in_force, &mut i.newest].into_iter().flatten() {
                for h in &mut e.integration.hosts {
                    h.tls_roots = vec![ca.clone()];
                }
            }
        }
        all
    }

    fn json(r: &IntegrationsResponse) -> String {
        assert_eq!(r.check(), Ok(()));
        serde_json::to_string(r).unwrap()
    }

    const NONE: &str = r#"{"v":1,"integrations":[]}"#;

    #[tokio::test]
    async fn a_fund_gets_what_is_in_force_for_it() {
        assert_eq!(
            json(&in_force(found(false).await)),
            r#"{"v":1,"integrations":[{"exchange":"bybit","hosts":["api.bybit.example"]}]}"#
        );
        assert_eq!(
            json(&in_force(found(true).await)),
            r#"{"v":1,"integrations":[{"exchange":"bybit","hosts":["api.bybit.example","api.eu.bybit.example"]},{"exchange":"okx","hosts":["api.okx.example"]}]}"#
        );
        assert_eq!(json(&in_force(vec![])), NONE);
    }

    // As for an order: one unusable root, in the entry in force or in the newest, and the exchange is not there.
    #[tokio::test]
    async fn an_entry_the_box_cannot_use_is_left_out() {
        for newest in [false, true] {
            let mut all = found(true).await;
            let bybit = &mut all[0];
            let e = if newest {
                &mut bybit.newest
            } else {
                &mut bybit.in_force
            };
            e.as_mut().unwrap().integration.hosts[0].tls_roots = vec![B64u::encode(&[0x30, 0])];
            assert_eq!(
                json(&in_force(all)),
                r#"{"v":1,"integrations":[{"exchange":"okx","hosts":["api.okx.example"]}]}"#
            );
        }
        let (f, log) = Log::new();
        let r = integrations_now(&f, &log, true).await.unwrap();
        assert_eq!(json(&r), NONE, "no root of this log is a certificate");
    }

    // Also right after a good read.
    #[tokio::test]
    async fn an_unreadable_log_is_unavailable_never_an_old_answer() {
        let (f, mut log) = Log::new();
        assert!(integrations_now(&f, &log, true).await.is_ok());
        log.down = true;
        let e = integrations_now(&f, &log, true).await.unwrap_err();
        assert_eq!(e.code, ApiErrorCode::S3Unavailable);
        assert!(!e.detail.contains("internal detail"), "{}", e.detail);
    }

    #[test]
    fn the_fast_lane_comes_from_the_enforced_rule_book_only() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../../pb-formats/vectors/rulebook.v1.json"))
                .unwrap();
        let mut book: RuleBook = serde_json::from_value(v["object"].clone()).unwrap();
        for accept in [true, false] {
            book.accept_fast_lane = accept;
            assert_eq!(accepts_fast_lane(Ok(book.clone())), Ok(accept));
        }
        let fund = Hash32::of(b"fund");
        assert_eq!(
            accepts_fast_lane(Err(RuleBookError::NoRuleBook(fund.clone()))),
            Ok(false)
        );
        let stop = Stop::new(StopReason::Gap, 2, "gap");
        assert_eq!(
            accepts_fast_lane(Err(RuleBookError::TenantStopped { tenant: fund, stop })),
            Ok(false)
        );
        for (e, code) in [
            (
                RuleBookError::S3Unavailable("x".into()),
                ApiErrorCode::S3Unavailable,
            ),
            (
                RuleBookError::KmsUnavailable("x".into()),
                ApiErrorCode::KmsUnavailable,
            ),
            (
                RuleBookError::Internal("x".into()),
                ApiErrorCode::LedgerUnavailable,
            ),
        ] {
            assert_eq!(accepts_fast_lane(Err(e)).unwrap_err().code, code);
        }
    }
}
