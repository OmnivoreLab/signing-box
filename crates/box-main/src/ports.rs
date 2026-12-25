//! What the HTTP layer asks of the rest of the box. box-main implements [`BoxApi`] by wiring the box crates
//! (box-attest-seal, keys-passkeys, box-rulebook, box-records, box-freshness, box-limits, box-awsrules, the
//! exchange adapters, keys-intake). Each method maps one route of pb-formats `api.rs`.
//!
//! Every decided outcome (accepted or refused) is `Ok`; `Err(ApiError)` is only for malformed input (400),
//! not found (404), or starting / an unreachable dependency (503).

use std::future::Future;

use box_transport::peer::PeerIdentity;
use pb_formats::api::{
    ApiError, ApiErrorCode, IntegrationsResponse, LinkAccepted, LinkAssertion,
    RegistrationChallenge, RegistrationChallengeRequest, RegistrationChallengeStatus,
    RegistrationChallengeStatusQuery, RegistrationOutcome, RuleBookOutcome, StatementOutcome,
    SubmitStatement,
};
use pb_formats::attestation::{AttestationResponse, AwsSettingsReadout, LoginAuthorityAttestation};
use pb_formats::identity::{IdentityRecord, IdentityRegistration, RecoveryRequest};
use pb_formats::keys::KeyRecord;
use pb_formats::order::{OrderRequest, OrderResponse};
use pb_formats::record::BoxRecord;
use pb_formats::rulebook::RuleBookFile;
use pb_formats::{Hash32, FORMAT_VERSION};

pub type ApiResult<T> = Result<T, ApiError>;

pub fn api_error(code: ApiErrorCode, detail: impl Into<String>) -> ApiError {
    ApiError {
        v: FORMAT_VERSION,
        code,
        detail: detail.into(),
        never_sent: false,
    }
}

/// One file of the static keys page (built into the box image).
#[derive(Clone, Copy, Debug)]
pub struct StaticAsset {
    pub content_type: &'static str,
    pub body: &'static [u8],
}

/// Whose integrations GET /v1/integrations answers for (one query form each, anything else refused).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntegrationsFor {
    /// No query: no particular fund, as a fund that does not accept the fast lane (`accept_fast_lane` false).
    Any,
    /// `?tenant=<64 hex>`: that fund's own rule book decides.
    Fund(Hash32),
    /// `?fund=new`: a fund without a rule book yet, answered as its FIRST rule book takes it (the fast lane accepted).
    /// It accepts nothing: the box checks the host again, against the fund's own rule book, at its first key.
    NewFund,
}

pub trait BoxApi: Send + Sync + 'static {
    fn attestation(
        &self,
        nonce: [u8; 32],
    ) -> impl Future<Output = ApiResult<AttestationResponse>> + Send;
    /// The login authority's CA, attested over the caller's nonce. Answered before the box is ready
    /// (the managers register the anchor from it while the first boot waits).
    fn login_authority(
        &self,
        nonce: [u8; 32],
    ) -> impl Future<Output = ApiResult<LoginAuthorityAttestation>> + Send;
    /// The attested read-out of the box's AWS settings. Built only from the last PASSING
    /// `check_box_settings` report; none yet, or the last check failed → 503.
    fn aws_settings(
        &self,
        nonce: [u8; 32],
    ) -> impl Future<Output = ApiResult<AwsSettingsReadout>> + Send;
    /// PB mTLS listener only: `caller` is the verified enrolled PB server, the challenge's origin.
    fn registration_challenge(
        &self,
        caller: PeerIdentity,
        req: RegistrationChallengeRequest,
    ) -> impl Future<Output = ApiResult<RegistrationChallenge>> + Send;
    /// PB mTLS listener only: consumed only on a matching completion code.
    fn challenge_status(
        &self,
        caller: PeerIdentity,
        q: RegistrationChallengeStatusQuery,
    ) -> impl Future<Output = ApiResult<RegistrationChallengeStatus>> + Send;
    /// PB mTLS listener only.
    fn link_challenge(
        &self,
        caller: PeerIdentity,
        req: RegistrationChallengeRequest,
    ) -> impl Future<Output = ApiResult<RegistrationChallenge>> + Send;
    /// PB mTLS listener only: `caller` is the verified PB server; `req.identity` is its user's linked
    /// identity. No public route.
    fn recovery_challenge(
        &self,
        caller: PeerIdentity,
        req: pb_formats::api::RecoveryChallengeRequest,
    ) -> impl Future<Output = ApiResult<RegistrationChallenge>> + Send;
    /// Keys host.
    fn link(&self, req: LinkAssertion) -> impl Future<Output = ApiResult<LinkAccepted>> + Send;
    fn register(
        &self,
        req: IdentityRegistration,
    ) -> impl Future<Output = ApiResult<RegistrationOutcome>> + Send;
    fn submit_statement(
        &self,
        req: SubmitStatement,
    ) -> impl Future<Output = ApiResult<StatementOutcome>> + Send;
    fn submit_rulebook(
        &self,
        file: RuleBookFile,
    ) -> impl Future<Output = ApiResult<RuleBookOutcome>> + Send;
    fn recover(
        &self,
        req: RecoveryRequest,
    ) -> impl Future<Output = ApiResult<RegistrationOutcome>> + Send;
    /// Keys host: a read challenge for `keys_host` (the served host).
    fn my_events_challenge(
        &self,
        keys_host: String,
    ) -> impl Future<Output = ApiResult<pb_formats::api::MyEventsChallenge>> + Send {
        let _ = keys_host;
        async { starting() }
    }
    /// Keys host: verify, grant, relay; the sealed bundle passes through.
    fn my_events(
        &self,
        keys_host: String,
        req: pb_formats::api::MyEventsRequest,
    ) -> impl Future<Output = ApiResult<pb_formats::api::MyEventsResponse>> + Send {
        let _ = (keys_host, req);
        async { starting() }
    }
    fn identity(&self, id: Hash32) -> impl Future<Output = ApiResult<IdentityRecord>> + Send;
    fn key(&self, key_ref: Hash32) -> impl Future<Output = ApiResult<KeyRecord>> + Send;
    /// The approvers of `tenant`'s rule book the box enforces NOW (its own verified copy), for the keys host's small
    /// approver view of a key record. None: no rule book in force here (or unreadable): nobody gets that view.
    fn approvers(&self, tenant: Hash32) -> impl Future<Output = Option<Vec<Hash32>>> + Send {
        let _ = tenant;
        async { None }
    }
    fn enforced(&self, tenant: Hash32) -> impl Future<Output = ApiResult<BoxRecord>> + Send;
    /// PB mTLS listener only: the exchanges the fund can be served at, from a release log read for this call. An
    /// unreadable log is an error, never an earlier answer. See [`IntegrationsFor`].
    fn integrations(
        &self,
        r#for: IntegrationsFor,
    ) -> impl Future<Output = ApiResult<IntegrationsResponse>> + Send;
    /// `caller` is the verified enrolled PB server (mutual TLS).
    fn order(
        &self,
        caller: PeerIdentity,
        req: OrderRequest,
    ) -> impl Future<Output = ApiResult<OrderResponse>> + Send;
    /// The keys page's static files; `None` → 404. `path` is the raw request path (it may contain `..`, `//` or
    /// percent escapes): implementations must look it up by exact match in a table built into the image, never join
    /// it onto a filesystem path.
    fn static_asset(&self, path: &str) -> Option<StaticAsset>;
}

/// Answers every API route with 503 `Starting`; used until the box crates are wired.
#[derive(Clone, Copy, Debug, Default)]
pub struct NotWired;

fn starting<T>() -> ApiResult<T> {
    Err(api_error(ApiErrorCode::Starting, "not wired"))
}

impl BoxApi for NotWired {
    async fn attestation(&self, _: [u8; 32]) -> ApiResult<AttestationResponse> {
        starting()
    }
    async fn login_authority(&self, _: [u8; 32]) -> ApiResult<LoginAuthorityAttestation> {
        starting()
    }
    async fn aws_settings(&self, _: [u8; 32]) -> ApiResult<AwsSettingsReadout> {
        starting()
    }
    async fn registration_challenge(
        &self,
        _: PeerIdentity,
        _: RegistrationChallengeRequest,
    ) -> ApiResult<RegistrationChallenge> {
        starting()
    }
    async fn challenge_status(
        &self,
        _: PeerIdentity,
        _: RegistrationChallengeStatusQuery,
    ) -> ApiResult<RegistrationChallengeStatus> {
        starting()
    }
    async fn link_challenge(
        &self,
        _: PeerIdentity,
        _: RegistrationChallengeRequest,
    ) -> ApiResult<RegistrationChallenge> {
        starting()
    }
    async fn recovery_challenge(
        &self,
        _: PeerIdentity,
        _: pb_formats::api::RecoveryChallengeRequest,
    ) -> ApiResult<RegistrationChallenge> {
        starting()
    }
    async fn link(&self, _: LinkAssertion) -> ApiResult<LinkAccepted> {
        starting()
    }
    async fn register(&self, _: IdentityRegistration) -> ApiResult<RegistrationOutcome> {
        starting()
    }
    async fn submit_statement(&self, _: SubmitStatement) -> ApiResult<StatementOutcome> {
        starting()
    }
    async fn submit_rulebook(&self, _: RuleBookFile) -> ApiResult<RuleBookOutcome> {
        starting()
    }
    async fn recover(&self, _: RecoveryRequest) -> ApiResult<RegistrationOutcome> {
        starting()
    }
    async fn identity(&self, _: Hash32) -> ApiResult<IdentityRecord> {
        starting()
    }
    async fn key(&self, _: Hash32) -> ApiResult<KeyRecord> {
        starting()
    }
    async fn enforced(&self, _: Hash32) -> ApiResult<BoxRecord> {
        starting()
    }
    async fn integrations(&self, _: IntegrationsFor) -> ApiResult<IntegrationsResponse> {
        starting()
    }
    async fn order(&self, _: PeerIdentity, _: OrderRequest) -> ApiResult<OrderResponse> {
        starting()
    }
    fn static_asset(&self, _: &str) -> Option<StaticAsset> {
        None
    }
}
