//! The API the box serves once it has booted (slice 3b-2): orders go to [`crate::orders::Orders`] when the boot has
//! wired them; until then, and for every route not wired yet (registration and the other keys-host routes), the
//! answer is `NotWired`'s 503 Starting. Also the box's [`AwsSettings`]: the boot's settings check result.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use box_transport::peer::PeerIdentity;
use pb_formats::api::{
    RegistrationChallenge, RegistrationChallengeRequest, RegistrationOutcome, RuleBookOutcome,
    StatementOutcome, SubmitStatement,
};
use pb_formats::attestation::{AttestationResponse, AwsSettingsReadout, LoginAuthorityAttestation};
use pb_formats::identity::{IdentityRecord, IdentityRegistration, RecoveryRequest};
use pb_formats::keys::KeyRecord;
use pb_formats::order::{OrderRequest, OrderResponse, RefusalReason};
use pb_formats::record::BoxRecord;
use pb_formats::rulebook::RuleBookFile;
use pb_formats::Hash32;

use crate::adapters::order_ports::AwsSettings;
use crate::orders::{CallerCert, OrderPorts, Orders};
use crate::ports::{ApiResult, BoxApi, NotWired, StaticAsset};

/// The box's AWS settings as its last check found them (box-awsrules `check_box_settings`, §53). The boot sets it
/// after its check passes; until then, or after a failed re-check, orders are refused `AwsRulesMismatch` (§67.6:
/// never a tenant stop).
/// It also keeps the last passing report, which `/.well-known/aws-settings` signs (§43.6).
#[derive(Debug, Default)]
pub struct CheckedSettings {
    ok: AtomicBool,
    last: std::sync::Mutex<Option<(box_awsrules::check::Report, i64)>>,
}

impl CheckedSettings {
    /// A check's outcome: `Some((report, read_at))` when it passed, `None` when it failed (the read-out answers 503
    /// until the next passing check).
    pub fn record(&self, passed: Option<(box_awsrules::check::Report, i64)>) {
        let ok = passed.is_some();
        *self.last.lock().unwrap_or_else(|p| p.into_inner()) = passed;
        self.ok.store(ok, Ordering::SeqCst);
    }
    fn last(&self) -> Option<(box_awsrules::check::Report, i64)> {
        if !self.ok.load(Ordering::SeqCst) {
            return None;
        }
        self.last.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

impl AwsSettings for CheckedSettings {
    fn usable(&self) -> Result<(), RefusalReason> {
        if self.ok.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(RefusalReason::AwsRulesMismatch)
        }
    }
}

/// Orders once wired, `NotWired` for everything else.
/// What `/.well-known/attestation` signs for each caller's nonce (§10, §43.6): a fresh document from the enclave's
/// attester over the box's TLS SPKI and record public key (the same `user_data` as the boot's own attestation).
pub struct AttestSource {
    pub attester: Arc<dyn box_attest_seal::Attester + Send + Sync>,
    pub tls_spki_der: Vec<u8>,
    pub record_public_key: Vec<u8>,
    /// SHA-256 of the attestation root the config pins (FORMATS §71.192).
    pub attestation_root_sha256: pb_formats::Hash32,
}

/// The attester and the sealed login CA's exact bytes (§37.3).
type LoginSource = (Arc<dyn box_attest_seal::Attester + Send + Sync>, Vec<u8>);

/// Cloning shares the slots: `main` keeps a handle to wire them after the boot.
pub struct LiveApi<P: OrderPorts, K, X> {
    orders: Arc<OnceLock<Arc<Orders<P>>>>,
    keys: Arc<OnceLock<Arc<K>>>,
    attest: Arc<OnceLock<Arc<AttestSource>>>,
    /// §37.3: the attester and the sealed login CA, set by the boot as soon as the keys page has its certificate.
    login: Arc<OnceLock<LoginSource>>,
    passkeys: Arc<OnceLock<Arc<crate::adapters::passkeys::PasskeyApi>>>,
    settings: Arc<OnceLock<Arc<CheckedSettings>>>,
    rulebooks: Arc<OnceLock<Arc<crate::adapters::rulebook_api::RuleBookApi>>>,
    intake: Arc<OnceLock<Arc<crate::adapters::intake::IntakeApi<X>>>>,
    my_events: Arc<OnceLock<Arc<crate::adapters::my_events::BoxMyEvents>>>,
}

/// A 503's detail never carries an internal error's text (S3, ledger, KMS) out of the box: the code says retry.
fn generic_503(mut e: pb_formats::api::ApiError) -> pb_formats::api::ApiError {
    use pb_formats::api::ApiErrorCode::*;
    if matches!(
        e.code,
        Starting | S3Unavailable | LedgerUnavailable | KmsUnavailable | ExchangeUnavailable | Busy
    ) {
        e.detail = "temporarily unavailable; retry".into();
    }
    e
}

impl<P: OrderPorts, K, X> Clone for LiveApi<P, K, X> {
    fn clone(&self) -> Self {
        LiveApi {
            orders: self.orders.clone(),
            keys: self.keys.clone(),
            attest: self.attest.clone(),
            login: self.login.clone(),
            passkeys: self.passkeys.clone(),
            settings: self.settings.clone(),
            rulebooks: self.rulebooks.clone(),
            intake: self.intake.clone(),
            my_events: self.my_events.clone(),
        }
    }
}

impl<P: OrderPorts, K, X> Default for LiveApi<P, K, X> {
    fn default() -> Self {
        LiveApi {
            orders: Arc::new(OnceLock::new()),
            keys: Arc::new(OnceLock::new()),
            attest: Arc::new(OnceLock::new()),
            login: Arc::new(OnceLock::new()),
            passkeys: Arc::new(OnceLock::new()),
            settings: Arc::new(OnceLock::new()),
            rulebooks: Arc::new(OnceLock::new()),
            intake: Arc::new(OnceLock::new()),
            my_events: Arc::new(OnceLock::new()),
        }
    }
}

impl<P: OrderPorts, K, X> LiveApi<P, K, X> {
    /// Wire POST /v1/statements (keys-intake, once). Until the §71.55 seed has loaded, key intake answers Busy.
    pub fn wire_intake(&self, i: Arc<crate::adapters::intake::IntakeApi<X>>) {
        let _ = self.intake.set(i);
    }
    /// Wire FORMATS 71.146 my events (once).
    pub fn wire_my_events(&self, m: Arc<crate::adapters::my_events::BoxMyEvents>) {
        let _ = self.my_events.set(m);
    }
    /// Wire the order path (once; later calls are ignored).
    pub fn wire_orders(&self, orders: Arc<Orders<P>>) {
        let _ = self.orders.set(orders);
    }
    /// Wire `/.well-known/aws-settings` (once; also needs the attestation slot for the attester).
    pub fn wire_settings(&self, s: Arc<CheckedSettings>) {
        let _ = self.settings.set(s);
    }
    /// Wire rule-book submission and the enforced/identity reads (box-rulebook's RuleBookApi, once).
    pub fn wire_rulebooks(&self, r: Arc<crate::adapters::rulebook_api::RuleBookApi>) {
        let _ = self.rulebooks.set(r);
    }
    /// Wire registration and link (§71.43–§71.48, once).
    pub fn wire_passkeys(&self, p: Arc<crate::adapters::passkeys::PasskeyApi>) {
        let _ = self.passkeys.set(p);
    }
    /// Wire `/.well-known/attestation/login-authority` (once; the boot calls it during install, §63.6).
    pub fn wire_login_authority(
        &self,
        attester: Arc<dyn box_attest_seal::Attester + Send + Sync>,
        ca_cert_der: Vec<u8>,
    ) {
        let _ = self.login.set((attester, ca_cert_der));
    }
    /// Wire `/.well-known/attestation` (once).
    pub fn wire_attestation(&self, a: Arc<AttestSource>) {
        let _ = self.attest.set(a);
    }
    /// Wire the key-record reads (once).
    pub fn wire_keys(&self, keys: Arc<K>) {
        let _ = self.keys.set(keys);
    }
}

impl<P, K, X> BoxApi for LiveApi<P, K, X>
where
    P: OrderPorts,
    K: crate::adapters::intake::KeyRecords + 'static,
    X: keys_intake::ports::ExchangePort + 'static,
{
    /// §37.3: the sealed login CA's exact bytes, attested over the caller's nonce.
    async fn login_authority(&self, n: [u8; 32]) -> ApiResult<LoginAuthorityAttestation> {
        let Some((attester, ca)) = self.login.get() else {
            return NotWired.login_authority(n).await;
        };
        box_attest_seal::attest::login_authority_attestation(
            &**attester,
            &pb_formats::B64u::encode(&n).0,
            ca,
        )
        .map_err(|e| {
            crate::ports::api_error(
                pb_formats::api::ApiErrorCode::Starting,
                format!("login authority attestation unavailable: {e:?}"),
            )
        })
        .map_err(generic_503)
    }
    /// §10 + §43.6: a fresh attestation document over the caller's nonce, binding the box's TLS SPKI and record key.
    async fn attestation(&self, n: [u8; 32]) -> ApiResult<AttestationResponse> {
        let Some(a) = self.attest.get() else {
            return NotWired.attestation(n).await;
        };
        box_attest_seal::attest::attestation_response(
            &*a.attester,
            &pb_formats::B64u::encode(&n).0,
            &a.tls_spki_der,
            &a.record_public_key,
            &a.attestation_root_sha256,
        )
        .map_err(|e| {
            crate::ports::api_error(
                pb_formats::api::ApiErrorCode::Starting,
                format!("attestation unavailable: {e:?}"),
            )
        })
        .map_err(generic_503)
    }
    /// §43.6: the last PASSING settings check, attested over the caller's nonce. No passing check yet, or the last
    /// one failed → 503.
    async fn aws_settings(&self, n: [u8; 32]) -> ApiResult<AwsSettingsReadout> {
        let (Some(a), Some(s)) = (self.attest.get(), self.settings.get()) else {
            return NotWired.aws_settings(n).await;
        };
        let Some((report, read_at)) = s.last() else {
            return NotWired.aws_settings(n).await;
        };
        box_awsrules::readout::aws_settings_readout(
            &*a.attester,
            &pb_formats::B64u::encode(&n).0,
            &report,
            read_at,
        )
        .map_err(|e| {
            crate::ports::api_error(
                pb_formats::api::ApiErrorCode::Starting,
                format!("aws settings read-out unavailable: {e:?}"),
            )
        })
        .map_err(generic_503)
    }
    // §71.43–§71.48: the routes are mounted on the PB listener only (routes.rs); `c` is the verified caller.
    async fn registration_challenge(
        &self,
        c: PeerIdentity,
        r: RegistrationChallengeRequest,
    ) -> ApiResult<RegistrationChallenge> {
        match self.passkeys.get() {
            Some(p) => p.registration_challenge(&c, &r).map_err(generic_503),
            None => NotWired.registration_challenge(c, r).await,
        }
    }
    async fn challenge_status(
        &self,
        c: PeerIdentity,
        q: pb_formats::api::RegistrationChallengeStatusQuery,
    ) -> ApiResult<pb_formats::api::RegistrationChallengeStatus> {
        match self.passkeys.get() {
            Some(p) => p.challenge_status(&c, &q).map_err(generic_503),
            None => NotWired.challenge_status(c, q).await,
        }
    }
    async fn link_challenge(
        &self,
        c: PeerIdentity,
        r: RegistrationChallengeRequest,
    ) -> ApiResult<RegistrationChallenge> {
        match self.passkeys.get() {
            Some(p) => p.link_challenge(&c, &r).map_err(generic_503),
            None => NotWired.link_challenge(c, r).await,
        }
    }
    async fn recovery_challenge(
        &self,
        c: PeerIdentity,
        r: pb_formats::api::RecoveryChallengeRequest,
    ) -> ApiResult<RegistrationChallenge> {
        match self.passkeys.get() {
            Some(p) => p.recovery_challenge(&c, &r).await.map_err(generic_503),
            None => NotWired.recovery_challenge(c, r).await,
        }
    }
    async fn link(
        &self,
        r: pb_formats::api::LinkAssertion,
    ) -> ApiResult<pb_formats::api::LinkAccepted> {
        match self.passkeys.get() {
            Some(p) => p.link(&r).await.map_err(generic_503),
            None => NotWired.link(r).await,
        }
    }
    async fn register(&self, r: IdentityRegistration) -> ApiResult<RegistrationOutcome> {
        match self.passkeys.get() {
            Some(p) => p.register(&r).await.map_err(generic_503),
            None => NotWired.register(r).await,
        }
    }
    async fn my_events_challenge(
        &self,
        keys_host: String,
    ) -> ApiResult<pb_formats::api::MyEventsChallenge> {
        match self.my_events.get() {
            Some(m) => m.challenge(&keys_host).map_err(generic_503),
            None => NotWired.my_events_challenge(keys_host).await,
        }
    }
    async fn my_events(
        &self,
        keys_host: String,
        req: pb_formats::api::MyEventsRequest,
    ) -> ApiResult<pb_formats::api::MyEventsResponse> {
        match self.my_events.get() {
            Some(m) => m.read(&keys_host, req).await.map_err(generic_503),
            None => NotWired.my_events(keys_host, req).await,
        }
    }
    async fn submit_statement(&self, r: SubmitStatement) -> ApiResult<StatementOutcome> {
        match self.intake.get() {
            Some(i) => i.submit_statement(r).await.map_err(generic_503),
            None => NotWired.submit_statement(r).await,
        }
    }
    async fn submit_rulebook(&self, f: RuleBookFile) -> ApiResult<RuleBookOutcome> {
        match self.rulebooks.get() {
            Some(r) => r.submit_rulebook(f).await.map_err(generic_503),
            None => NotWired.submit_rulebook(f).await,
        }
    }
    async fn recover(&self, r: RecoveryRequest) -> ApiResult<RegistrationOutcome> {
        match self.passkeys.get() {
            Some(p) => p.recover(&r).await.map_err(generic_503),
            None => NotWired.recover(r).await,
        }
    }
    async fn identity(&self, id: Hash32) -> ApiResult<IdentityRecord> {
        match self.rulebooks.get() {
            Some(r) => r.identity(id).await.map_err(generic_503),
            None => NotWired.identity(id).await,
        }
    }
    /// The newest verified key record (box-rulebook's verified store). PB's identity-link reads it over the box's
    /// SPKI-pinned keys-host TLS (§27.3) to check owner, tenant and exchange before linking or unlinking a key.
    async fn key(&self, k: Hash32) -> ApiResult<KeyRecord> {
        use crate::adapters::intake::StoreError;
        use pb_formats::api::ApiErrorCode;
        let Some(keys) = self.keys.get() else {
            return NotWired.key(k).await;
        };
        match keys.newest(&k).await {
            Ok(Some(r)) => Ok(r),
            Ok(None) => Err(crate::ports::api_error(
                ApiErrorCode::NotFound,
                "no such key",
            )),
            // A stopped chain has no usable key: answered as not found, so a link check fails closed.
            Err(StoreError::Stopped) => Err(crate::ports::api_error(
                ApiErrorCode::NotFound,
                "key chain stopped",
            )),
            Err(StoreError::Unavailable(_)) => Err(crate::ports::api_error(
                ApiErrorCode::S3Unavailable,
                "key records unavailable",
            )),
        }
    }
    async fn enforced(&self, t: Hash32) -> ApiResult<BoxRecord> {
        match self.rulebooks.get() {
            Some(r) => r.enforced(t).await.map_err(generic_503),
            None => NotWired.enforced(t).await,
        }
    }
    async fn integrations(
        &self,
        t: Option<Hash32>,
    ) -> ApiResult<pb_formats::api::IntegrationsResponse> {
        match self.rulebooks.get() {
            Some(r) => r.integrations(t).await.map_err(generic_503),
            None => NotWired.integrations(t).await,
        }
    }
    /// §64.2 (A-5): the caller's certificate validity travels with the order.
    async fn order(&self, caller: PeerIdentity, req: OrderRequest) -> ApiResult<OrderResponse> {
        match self.orders.get() {
            Some(o) => o.handle(CallerCert::from(&caller), req).await,
            None => NotWired.order(caller, req).await,
        }
    }
    /// The keys page (keys-ui), by exact path only.
    fn static_asset(&self, path: &str) -> Option<StaticAsset> {
        keys_ui::asset(path).map(|a| StaticAsset {
            content_type: a.content_type,
            body: a.body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // §53 + §67.6: orders are refused AwsRulesMismatch until the boot's settings check has passed, and again after a
    // failed re-check.
    #[test]
    fn settings_gate_orders_until_checked() {
        let s = CheckedSettings::default();
        assert_eq!(s.usable(), Err(RefusalReason::AwsRulesMismatch));
        assert!(s.last().is_none());
        s.record(Some((box_awsrules::check::Report::default(), 7)));
        assert_eq!(s.usable(), Ok(()));
        assert_eq!(s.last().map(|l| l.1), Some(7));
        // §43.6: a failed re-check drops the read-out too (503), not only orders.
        s.record(None);
        assert_eq!(s.usable(), Err(RefusalReason::AwsRulesMismatch));
        assert!(s.last().is_none());
    }
}
