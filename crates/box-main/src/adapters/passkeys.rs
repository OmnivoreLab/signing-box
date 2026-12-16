//! keys-passkeys stores and preflight.
//!
//! Owner: caphub-keys-passkeys-d3. See [`super`] for the rules.
//!
//! Duties (box-main acceptance list, STATUS.md):
//! - ChallengeStore and the verify_* calls with `TrustedNow`.
//! - The preflight is `verify_statement_preflight(cfg, signed, &chain, now)` on the owner's verified IdentityChain,
//!   checked through box-rulebook's `BoxSignatureCheck`.
//!
//! What lives here:
//! - [`Passkeys`]: one per boot, shared by the keys page, box-rulebook's StatementVerifier and keys-intake: the
//!   [`PasskeyConfig`] from the image, the [`ChallengeStore`], and [`BoxNonceLedger`], keys-passkeys' replay port
//!   over the same box-records replay state as [`super::intake::BoxReplayClaims`] (one replay state per box).
//! - [`BoxPreflight`]: keys-intake's `StatementPreflight` over [`OwnerChains`] (box-rulebook's verified identity
//!   chains: S3 files, box signatures checked, `IdentityChain::verify`).

use std::future::Future;
use std::sync::Arc;

use keys_intake::ports::{PreflightError, StatementPreflight};
use keys_passkeys::{
    verify_statement_preflight, ChallengeStore, ConfigError, IdentityChain, NonceLedger,
    PasskeyConfig, ReplayCheckUnavailable,
};
use pb_formats::api::StatementRefusal;
use pb_formats::statement::{SignedStatement, StatementBody};
use pb_formats::time::TrustedNow;
use pb_formats::{Hash32, IdentityId, UnixMillis};

use super::intake::StatementReplay;

/// keys-passkeys' `NonceLedger` over the box's replay state (box-records `claim_statement`/`release_statement`).
pub struct BoxNonceLedger<S> {
    replay: Arc<S>,
}

impl<S> BoxNonceLedger<S> {
    pub fn new(replay: Arc<S>) -> Self {
        BoxNonceLedger { replay }
    }
}

impl<S: StatementReplay> NonceLedger for BoxNonceLedger<S> {
    fn claim(
        &self,
        identity: &IdentityId,
        statement_hash: &Hash32,
        not_before: UnixMillis,
    ) -> Result<bool, ReplayCheckUnavailable> {
        self.replay
            .claim_statement(identity, statement_hash, not_before)
            .map_err(|box_records::ReplayUnavailable| ReplayCheckUnavailable)
    }
    fn release(&self, identity: &IdentityId, statement_hash: &Hash32) {
        self.replay.release_statement(identity, statement_hash)
    }
}

/// The box's passkey handles: one per boot, shared (`Arc`).
pub struct Passkeys<S> {
    config: PasskeyConfig,
    challenges: ChallengeStore,
    nonces: BoxNonceLedger<S>,
}

impl<S> Passkeys<S> {
    /// `keys_hosts` and `related_origins` come from the image (`BoxConfig`); a bad list refuses the start.
    pub fn new<H: AsRef<str>>(
        keys_hosts: &[H],
        related_origins: &[H],
        replay: Arc<S>,
    ) -> Result<Arc<Self>, ConfigError> {
        Ok(Arc::new(Passkeys {
            config: PasskeyConfig::new(keys_hosts, related_origins)?,
            challenges: ChallengeStore::new(),
            nonces: BoxNonceLedger::new(replay),
        }))
    }
    pub fn config(&self) -> &PasskeyConfig {
        &self.config
    }
    pub fn challenges(&self) -> &ChallengeStore {
        &self.challenges
    }
    pub fn nonces(&self) -> &BoxNonceLedger<S> {
        &self.nonces
    }
}

impl Passkeys<super::BoxRecorder> {
    pub fn from_deps(deps: &super::BoxDeps) -> Result<Arc<Self>, ConfigError> {
        Passkeys::new(
            &deps.config.keys_hosts,
            &deps.config.related_origins,
            deps.recorder.clone(),
        )
    }
}

/// An identity's verified chain, from box-rulebook's store (rulebook.rs implements it): the S3 files with their box
/// signatures checked, through `IdentityChain::verify`. `Ok(None)`: no such identity. A stopped, broken or
/// unreadable chain is `Err`.
pub trait OwnerChains: Send + Sync {
    fn verified_chain(
        &self,
        owner: &IdentityId,
    ) -> impl Future<Output = Result<Option<IdentityChain>, String>> + Send;
}

/// keys-intake's `StatementPreflight` (FORMATS 65.2): keys-passkeys' `verify_statement_preflight` against the
/// owner's verified chain and trusted now. No replay claim.
pub struct BoxPreflight<S, C> {
    passkeys: Arc<Passkeys<S>>,
    chains: C,
}

impl<S, C> BoxPreflight<S, C> {
    pub fn new(passkeys: Arc<Passkeys<S>>, chains: C) -> Self {
        BoxPreflight { passkeys, chains }
    }
}

impl<S: Send + Sync, C: OwnerChains> StatementPreflight for BoxPreflight<S, C> {
    async fn preflight(
        &self,
        signed: &SignedStatement,
        owner: &IdentityId,
        now: TrustedNow,
    ) -> Result<(), PreflightError> {
        let chain = match self.chains.verified_chain(owner).await {
            Ok(Some(c)) => c,
            Ok(None) => return Err(PreflightError::Refused(StatementRefusal::UnknownIdentity)),
            Err(e) => return Err(PreflightError::Unavailable(e)),
        };
        match verify_statement_preflight(self.passkeys.config(), signed, &chain, now) {
            Ok(_) => Ok(()),
            Err(r) => match r.to_api() {
                Ok(refusal) => Err(PreflightError::Refused(refusal)),
                Err(code) => Err(PreflightError::Unavailable(format!(
                    "{code:?}: {}",
                    r.rule()
                ))),
            },
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The PB challenge and link routes (FORMATS 71.43-71.48)
// ---------------------------------------------------------------------------------------------------------------

use pb_formats::api::{
    ApiError, ApiErrorCode, LinkAccepted, LinkAssertion, RecoveryChallengeRequest,
    RegistrationChallenge, RegistrationChallengeRequest, RegistrationChallengeStatus,
    RegistrationChallengeStatusQuery, RegistrationOutcome,
};
use pb_formats::identity::{IdentityRegistration, RecoveryRequest};
use pb_formats::FORMAT_VERSION;

/// box-rulebook's identity write (FORMATS 4 step 3): seq 1 of a new identity.
/// The futures are boxed `dyn Future + Send`: the production service's future is proven `Send` here, where its type is
/// concrete, so the route futures stay `Send + 'static` for the HTTP layer (an `impl Future` here hits rustc's
/// "not general enough" limit for higher-ranked Send).
pub trait IdentityWriter: Send + Sync {
    fn create_identity<'a>(
        &'a self,
        write: &'a keys_passkeys::Transition,
        now: TrustedNow,
    ) -> WriteFuture<'a>;
    fn append_identity<'a>(
        &'a self,
        write: &'a keys_passkeys::Transition,
        now: TrustedNow,
    ) -> WriteFuture<'a>;
}

/// A box-rulebook identity write in flight.
pub type WriteFuture<'a> =
    std::pin::Pin<Box<dyn Future<Output = Result<(), box_rulebook::RuleBookError>> + Send + 'a>>;

impl IdentityWriter for Arc<super::order_ports::RuleBookService> {
    fn create_identity<'a>(
        &'a self,
        write: &'a keys_passkeys::Transition,
        now: TrustedNow,
    ) -> WriteFuture<'a> {
        Box::pin(self.env().create_identity(write, now))
    }
    fn append_identity<'a>(
        &'a self,
        write: &'a keys_passkeys::Transition,
        now: TrustedNow,
    ) -> WriteFuture<'a> {
        Box::pin(self.env().append_identity(write, now))
    }
}

type NowFn = Box<dyn Fn() -> Option<TrustedNow> + Send + Sync>;

/// The PB challenge, status, link and registration routes over keys-passkeys and box-rulebook. Every method answers
/// with pb-formats API types. Completion codes appear only in the completing response, never in a log or an error.
pub struct PasskeyFlows<S, C, W> {
    passkeys: Arc<Passkeys<S>>,
    chains: C,
    writer: W,
    now: NowFn,
    /// Every recovery, and every attempt with a wrong recovery code, raises an alarm (FORMATS 71.52).
    alarms: Arc<dyn super::AlarmSink>,
}

/// The production composition: the box's one `Passkeys` (the one box-rulebook's statement verifier holds, so there
/// is one challenge store and one replay state), its verified store and its rule-book service.
pub type PasskeyApi = PasskeyFlows<
    super::BoxRecorder,
    Arc<super::rulebook::VerifiedStore<super::order_ports::RuleBookService>>,
    Arc<super::order_ports::RuleBookService>,
>;

/// Builds [`PasskeyApi`] from the order path's [`super::order_ports::Production`]. Time is `deps.trusted_now()` only.
pub fn production<G>(
    deps: &super::BoxDeps,
    production: &super::order_ports::Production<G>,
) -> Result<PasskeyApi, String> {
    let passkeys = production.rulebooks.env().verifier.passkeys.clone();
    let d = deps.clone();
    Ok(PasskeyFlows::new(
        passkeys,
        production.store.clone(),
        production.rulebooks.clone(),
        Box::new(move || d.trusted_now()),
        deps.alarms.clone(),
    ))
}

impl<C: OwnerChains> OwnerChains for Arc<C> {
    async fn verified_chain(&self, owner: &IdentityId) -> Result<Option<IdentityChain>, String> {
        (**self).verified_chain(owner).await
    }
}

fn err(code: ApiErrorCode, detail: impl Into<String>) -> ApiError {
    crate::ports::api_error(code, detail)
}

/// A keys-passkeys refusal on a route whose answer has no `Refused` form (challenge, status, link): an API error.
/// The detail is the rule only, never input or a code.
fn refusal_error(r: &keys_passkeys::Refusal) -> ApiError {
    match r.to_api() {
        Ok(StatementRefusal::UnknownIdentity) => err(ApiErrorCode::NotFound, r.rule()),
        Ok(_) => err(ApiErrorCode::Malformed, format!("refused ({})", r.rule())),
        Err(code) => err(code, r.rule()),
    }
}

fn check_v(v: u16) -> Result<(), ApiError> {
    if v == FORMAT_VERSION {
        Ok(())
    } else {
        Err(err(ApiErrorCode::UnsupportedVersion, "v"))
    }
}

fn decode32(b: &pb_formats::B64u, what: &'static str) -> Result<Vec<u8>, ApiError> {
    match b.decode() {
        Ok(v) if v.len() == 32 => Ok(v),
        _ => Err(err(ApiErrorCode::Malformed, what)),
    }
}

impl<S, C, W> PasskeyFlows<S, C, W>
where
    S: Send + Sync,
    C: OwnerChains,
    W: IdentityWriter,
{
    pub fn new(
        passkeys: Arc<Passkeys<S>>,
        chains: C,
        writer: W,
        now: NowFn,
        alarms: Arc<dyn super::AlarmSink>,
    ) -> Self {
        PasskeyFlows {
            passkeys,
            chains,
            writer,
            alarms,
            now,
        }
    }

    /// Trusted now, or 503 Starting before the first AWS reply (FORMATS 47).
    fn now(&self) -> Result<TrustedNow, ApiError> {
        (self.now)().ok_or_else(|| err(ApiErrorCode::Starting, "no trusted time yet"))
    }

    /// PB listener only (71.43): a first-registration challenge.
    pub fn registration_challenge(
        &self,
        _caller: &box_transport::peer::PeerIdentity,
        req: &RegistrationChallengeRequest,
    ) -> Result<RegistrationChallenge, ApiError> {
        check_v(req.v)?;
        let now = self.now()?;
        self.passkeys
            .challenges()
            .issue_pb(self.passkeys.config(), &req.keys_host, now)
            .map_err(|r| refusal_error(&r))
    }

    /// PB listener only (71.45): a link challenge.
    pub fn link_challenge(
        &self,
        _caller: &box_transport::peer::PeerIdentity,
        req: &RegistrationChallengeRequest,
    ) -> Result<RegistrationChallenge, ApiError> {
        check_v(req.v)?;
        let now = self.now()?;
        self.passkeys
            .challenges()
            .issue_link(self.passkeys.config(), &req.keys_host, now)
            .map_err(|r| refusal_error(&r))
    }

    /// Keys host (FORMATS 71.146): a single-use 5-minute read challenge for `keys_host`, bound to no identity.
    pub fn read_challenge(
        &self,
        keys_host: &str,
    ) -> Result<pb_formats::api::MyEventsChallenge, ApiError> {
        let now = self.now()?;
        self.passkeys
            .challenges()
            .issue_read(self.passkeys.config(), keys_host, now)
            .map(|c| pb_formats::api::MyEventsChallenge {
                challenge: c.challenge,
            })
            .map_err(|r| refusal_error(&r))
    }

    /// Keys host (FORMATS 71.146), the link route's pattern: a live READ challenge for this host must exist before
    /// any identity chain is read; an unknown identity passes `None` so keys-passkeys still burns the challenge; every
    /// refusal is the SAME answer (nothing tells whether an identity or host exists). An unreadable chain is a 503
    /// and leaves the challenge live.
    pub async fn verify_read(
        &self,
        keys_host: &str,
        signed: &SignedStatement,
    ) -> Result<keys_passkeys::VerifiedRead, ApiError> {
        let now = self.now()?;
        let refused = || err(ApiErrorCode::Malformed, "read refused");
        let StatementBody::ReadMyEvents { challenge, .. } = &signed.statement.body else {
            return Err(refused());
        };
        let Ok(challenge) = decode32(challenge, "challenge") else {
            return Err(refused());
        };
        let cfg = self.passkeys.config();
        let Some(host) = cfg.served_host(keys_host) else {
            return Err(refused());
        };
        if !self.passkeys.challenges().peek(
            &challenge,
            host,
            keys_passkeys::ChallengeSource::Read,
            now,
        ) {
            return Err(refused());
        }
        let chain = match self.chains.verified_chain(&signed.statement.identity).await {
            Ok(c) => c,
            Err(cause) => {
                super::intake::log_unavailable("my-events: identity chain", &cause);
                return Err(err(
                    ApiErrorCode::S3Unavailable,
                    super::intake::chain_detail("identity chain", &cause),
                ));
            }
        };
        keys_passkeys::verify_read_my_events(
            cfg,
            self.passkeys.challenges(),
            keys_host,
            signed,
            chain.as_ref(),
            now,
        )
        .map_err(|_| refused())
    }

    /// PB listener only (71.44, 71.47, 71.48): consumed_by and its credential, once, on a matching completion code.
    pub fn challenge_status(
        &self,
        _caller: &box_transport::peer::PeerIdentity,
        q: &RegistrationChallengeStatusQuery,
    ) -> Result<RegistrationChallengeStatus, ApiError> {
        check_v(q.v)?;
        let now = self.now()?;
        let challenge = decode32(&q.challenge, "challenge")?;
        let completion = decode32(&q.completion, "completion")?;
        let (consumed_by, credential_id, cose_public_key) = match self
            .passkeys
            .challenges()
            .pb_status(&challenge, &completion, now)
        {
            keys_passkeys::PbChallengeStatus::Registered(c) => (
                Some(c.identity),
                Some(c.credential_id),
                Some(c.cose_public_key),
            ),
            _ => (None, None, None),
        };
        Ok(RegistrationChallengeStatus {
            v: FORMAT_VERSION,
            consumed_by,
            credential_id,
            cose_public_key,
        })
    }

    /// Keys host (71.45, 71.48). The challenge is checked FIRST, without spending it: a dead or foreign one is refused
    /// before any identity chain is read (no S3 for an anonymous caller). Then the identity's verified chain, then
    /// keys-passkeys' `verify_link`, which spends the challenge and mints the completion code.
    pub async fn link(&self, la: &LinkAssertion) -> Result<LinkAccepted, ApiError> {
        check_v(la.v)?;
        let now = self.now()?;
        let challenge = decode32(&la.challenge, "challenge")?;
        let cfg = self.passkeys.config();
        let Some(host) = cfg.keys_hosts().iter().find(|h| {
            self.passkeys.challenges().peek(
                &challenge,
                h,
                keys_passkeys::ChallengeSource::Link,
                now,
            )
        }) else {
            return Err(refusal_error(&keys_passkeys::Refusal::ChallengeMismatch));
        };
        // The challenge is spent only by a link that verifies (keys-passkeys checks before it spends), so a junk body
        // can't burn it. An unknown identity and a failed assertion get the SAME answer, so holding a live challenge
        // tells nobody which identities exist.
        let refused = || err(ApiErrorCode::Malformed, "link refused");
        let chain = match self.chains.verified_chain(&la.identity).await {
            Ok(Some(c)) => c,
            // Spent (so one challenge can't drive unbounded chain reads), with the same answer as any refusal.
            Ok(None) => {
                let _ = self.passkeys.challenges().take(&challenge, host, now);
                return Err(refused());
            }
            Err(cause) => {
                super::intake::log_unavailable("passkeys: identity chain", &cause);
                return Err(err(
                    ApiErrorCode::S3Unavailable,
                    super::intake::chain_detail("identity chain", &cause),
                ));
            }
        };
        let completion = keys_passkeys::verify_link(
            cfg,
            self.passkeys.challenges(),
            host.as_str(),
            la.v,
            &la.identity,
            &la.challenge,
            &la.assertion,
            &chain,
            now,
        )
        .map_err(|r| match r.to_api() {
            Err(code) => err(code, r.rule()),
            Ok(_) => refused(),
        })?;
        Ok(LinkAccepted {
            v: FORMAT_VERSION,
            identity: la.identity.clone(),
            completion,
        })
    }

    /// PB listener only (71.52): a recovery challenge, for the authenticated PB user whose linked identity is recovered.
    /// `req.identity`: the identity linked to the authenticated PB user (PB names it; the challenge recovers only that one).
    /// Only for an identity the box has (its verified chain, as for link), fail closed: an unknown identity, a stopped
    /// or unreadable chain issues nothing. PB names its own user's linked identity, so the refusal reveals nothing new.
    pub async fn recovery_challenge(
        &self,
        _caller: &box_transport::peer::PeerIdentity,
        req: &RecoveryChallengeRequest,
    ) -> Result<RegistrationChallenge, ApiError> {
        check_v(req.v)?;
        let now = self.now()?;
        match self.chains.verified_chain(&req.identity).await {
            Ok(Some(_)) => {}
            Ok(None) => return Err(refusal_error(&keys_passkeys::Refusal::UnknownIdentity)),
            // A stopped or unreadable chain: nothing to recover onto now. Operators must see recovery is down (the
            // route is PB-only, so no untrusted caller can flood this alarm).
            Err(cause) => {
                self.alarms.alarm(
                    "passkey-recovery",
                    &format!("recovery challenge refused: identity chain unavailable: {cause}"),
                );
                return Err(err(
                    ApiErrorCode::S3Unavailable,
                    super::intake::chain_detail("identity chain", &cause),
                ));
            }
        }
        self.passkeys
            .challenges()
            .issue_recovery(self.passkeys.config(), &req.keys_host, &req.identity, now)
            .map_err(|r| refusal_error(&r))
    }

    /// Keys host (71.52): a recovery with the recovery code against a PB-issued recovery challenge (PB login + code),
    /// at most one in flight per identity, written by box-rulebook, then the challenge's outcome and completion code
    /// (71.44-71.48). Every recovery, and every wrong recovery code, raises an alarm.
    pub async fn recover(&self, req: &RecoveryRequest) -> Result<RegistrationOutcome, ApiError> {
        let now = self.now()?;
        let refused = |r: &keys_passkeys::Refusal| match r.to_api() {
            Ok(refusal) => Ok(RegistrationOutcome::Refused { refusal }),
            Err(code) => Err(err(code, r.rule())),
        };
        let cfg = self.passkeys.config();
        let challenges = self.passkeys.challenges();
        // The challenge first, spending nothing: a dead or non-recovery challenge never reads a chain.
        let Some(host) = cfg.served_host(&req.new_registration.keys_host) else {
            return refused(&keys_passkeys::Refusal::KeysHostNotServed);
        };
        let challenge = decode32(&req.new_registration.challenge, "challenge")?;
        match challenges.live_source(&challenge, host, now) {
            Some(keys_passkeys::ChallengeSource::Recovery) => {}
            None => return refused(&keys_passkeys::Refusal::ChallengeUnknownOrExpired),
            Some(_) => return refused(&keys_passkeys::Refusal::ChallengeWrongKind),
        }
        // Only the identity the challenge was issued for (PB's user's linked one), checked before any chain read.
        if challenges.recovery_identity(&challenge).as_ref() != Some(&req.identity) {
            return refused(&keys_passkeys::Refusal::RecoveryNotForIdentity);
        }
        let chain = match self.chains.verified_chain(&req.identity).await {
            Ok(Some(c)) => c,
            Ok(None) => {
                let _ = challenges.take(&challenge, host, now);
                return refused(&keys_passkeys::Refusal::UnknownIdentity);
            }
            Err(cause) => {
                super::intake::log_unavailable("passkeys: identity chain", &cause);
                return Err(err(
                    ApiErrorCode::S3Unavailable,
                    super::intake::chain_detail("identity chain", &cause),
                ));
            }
        };
        let transition = match keys_passkeys::verify_recovery(cfg, challenges, &chain, req, now) {
            Ok(t) => t,
            Err(r) => {
                if r == keys_passkeys::Refusal::RecoveryCodeMismatch {
                    self.alarms.alarm(
                        "passkey-recovery",
                        &format!("wrong recovery code for identity {}", req.identity.0),
                    );
                }
                return refused(&r);
            }
        };
        let written = self.writer.append_identity(&transition, now).await;
        challenges.end_recovery(&req.identity);
        if let Err(e) = written {
            return match e.to_api() {
                Ok(refusal) => Ok(RegistrationOutcome::Refused { refusal }),
                Err(api) => {
                    super::intake::log_unavailable("passkeys: recovery write", &e);
                    Err(api)
                }
            };
        }
        self.alarms.alarm(
            "passkey-recovery",
            &format!(
                "identity {} recovered with its recovery code",
                req.identity.0
            ),
        );
        let record = &transition.file().record;
        let record_hash = pb_formats::canonical::canonical_hash(record)
            .map_err(|_| err(ApiErrorCode::Malformed, "record"))?;
        let completion = record
            .credentials
            .iter()
            .find(|c| c.credential_id == req.new_registration.credential_id)
            .and_then(|c| {
                challenges.registered(
                    &challenge,
                    keys_passkeys::ConsumedBy {
                        identity: req.identity.clone(),
                        credential_id: c.credential_id.clone(),
                        cose_public_key: c.cose_public_key.clone(),
                    },
                )
            });
        Ok(RegistrationOutcome::Accepted {
            identity: req.identity.clone(),
            record_hash,
            completion,
        })
    }

    /// Keys host: a first registration (4, 20.1) against a PB-issued challenge (71.43), written by box-rulebook, then
    /// the challenge's outcome and its completion code (71.44, 71.47, 71.48).
    pub async fn register(
        &self,
        reg: &IdentityRegistration,
    ) -> Result<RegistrationOutcome, ApiError> {
        let now = self.now()?;
        let refused = |r: &keys_passkeys::Refusal| match r.to_api() {
            Ok(refusal) => Ok(RegistrationOutcome::Refused { refusal }),
            Err(code) => Err(err(code, r.rule())),
        };
        let verified = match keys_passkeys::verify_registration(
            self.passkeys.config(),
            self.passkeys.challenges(),
            reg,
            now,
        ) {
            Ok(v) => v,
            Err(r) => return refused(&r),
        };
        let existing = match self.chains.verified_chain(verified.identity()).await {
            Ok(c) => c,
            Err(cause) => {
                super::intake::log_unavailable("passkeys: identity chain", &cause);
                return Err(err(
                    ApiErrorCode::S3Unavailable,
                    super::intake::chain_detail("identity chain", &cause),
                ));
            }
        };
        let transition = match keys_passkeys::first_identity_record(
            &verified,
            existing.as_ref().map(|c| c.newest()),
            now,
        ) {
            Ok(t) => t,
            Err(r) => return refused(&r),
        };
        if let Err(e) = self.writer.create_identity(&transition, now).await {
            return match e.to_api() {
                Ok(refusal) => Ok(RegistrationOutcome::Refused { refusal }),
                Err(api) => {
                    super::intake::log_unavailable("passkeys: registration write", &e);
                    Err(api)
                }
            };
        }
        let record_hash = pb_formats::canonical::canonical_hash(&transition.file().record)
            .map_err(|_| err(ApiErrorCode::Malformed, "record"))?;
        let facts = verified.facts();
        let completion = reg.challenge.decode().ok().and_then(|ch| {
            self.passkeys.challenges().registered(
                &ch,
                keys_passkeys::ConsumedBy {
                    identity: facts.identity.clone(),
                    credential_id: facts.credential_id.clone(),
                    cose_public_key: facts.cose_public_key.clone(),
                },
            )
        });
        Ok(RegistrationOutcome::Accepted {
            identity: facts.identity.clone(),
            record_hash,
            completion,
        })
    }
}

/// Compile-time check (box-transport): every route future of the production [`PasskeyApi`] is `Send + 'static`, as the
/// HTTP layer awaits them in spawned tasks.
#[allow(dead_code)]
fn production_futures_are_send(
    api: Arc<PasskeyApi>,
    reg: IdentityRegistration,
    la: LinkAssertion,
    rec: RecoveryRequest,
) {
    fn send<F: Future + Send + 'static>(_: F) {}
    let a = api.clone();
    send(async move { a.register(&reg).await });
    let b = api.clone();
    send(async move { b.link(&la).await });
    send(async move { api.recover(&rec).await });
}

#[cfg(test)]
mod tests {
    use super::*;
    use box_records::testing::{FixedClock, MemoryLedger};
    use box_records::{RecordKey, Recorder};

    type R = Recorder<Arc<MemoryLedger>, FixedClock>;
    const T0: i64 = 1_796_600_000_123;

    fn recorder() -> Arc<R> {
        let r = Recorder::with_clock(
            RecordKey::from_seed(&[7u8; 32]).unwrap(),
            "a1".repeat(48),
            Arc::new(MemoryLedger::new()),
            FixedClock::at(T0),
        )
        .unwrap();
        r.mark_replay_ready_first_boot();
        Arc::new(r)
    }

    struct NoChains;
    impl OwnerChains for NoChains {
        async fn verified_chain(&self, _: &IdentityId) -> Result<Option<IdentityChain>, String> {
            Ok(None)
        }
    }
    struct DownChains;
    impl OwnerChains for DownChains {
        async fn verified_chain(&self, _: &IdentityId) -> Result<Option<IdentityChain>, String> {
            Err("S3 down".into())
        }
    }

    fn passkeys(r: Arc<R>) -> Arc<Passkeys<R>> {
        Passkeys::new(&["keys.example.org"], &[], r).unwrap()
    }

    /// The nonce ledger and keys-intake's replay claims share one replay state: a statement claimed through one is
    /// taken for the other (FORMATS 13.2, 67.16).
    #[test]
    fn one_replay_state_for_passkeys_and_intake() {
        use keys_intake::ports::ReplayClaims;
        let r = recorder();
        let pk = passkeys(r.clone());
        let replay = super::super::intake::BoxReplayClaims::new(r);
        let (id, h) = (Hash32::of(b"identity"), Hash32::of(b"statement"));
        assert_eq!(pk.nonces().claim(&id, &h, T0 - 1), Ok(true));
        assert!(replay.claim(&id, &h, T0 - 1).unwrap().is_none());
        pk.nonces().release(&id, &h);
        let claimed = replay.claim(&id, &h, T0 - 1).unwrap().expect("released");
        assert_eq!(pk.nonces().claim(&id, &h, T0 - 1), Ok(false));
        replay.release(claimed);
        assert_eq!(pk.nonces().claim(&id, &h, T0 - 1), Ok(true));
    }

    /// The image's keys hosts are validated at start; an empty list refuses it.
    #[test]
    fn config_comes_from_the_image() {
        assert!(Passkeys::<R>::new::<&str>(&[], &[], recorder()).is_err());
        let pk = passkeys(recorder());
        assert!(pk.config().served_host("keys.example.org").is_some());
        assert!(pk.config().served_host("evil.example").is_none());
    }

    /// No chain → UnknownIdentity; an unreadable chain → Unavailable (503), never a pass.
    #[test]
    fn preflight_fails_closed_without_a_verified_chain() {
        let now = keys_passkeys_now();
        let signed = keys_intake_test_statement();
        let pk = passkeys(recorder());
        let p = BoxPreflight::new(pk.clone(), NoChains);
        let r = box_records::testing::block_on(p.preflight(&signed, &Hash32::of(b"o"), now));
        assert_eq!(
            r,
            Err(PreflightError::Refused(StatementRefusal::UnknownIdentity))
        );
        let p = BoxPreflight::new(pk, DownChains);
        let r = box_records::testing::block_on(p.preflight(&signed, &Hash32::of(b"o"), now));
        assert!(matches!(r, Err(PreflightError::Unavailable(_))));
    }

    fn keys_passkeys_now() -> TrustedNow {
        use box_records::Clock;
        FixedClock::at(T0).now()
    }

    fn keys_intake_test_statement() -> SignedStatement {
        let h = Hash32::of(b"key");
        serde_json::from_value(serde_json::json!({
            "statement": {"v": 1, "identity": Hash32::of(b"o"), "keys_host": "keys.example.org",
                "issued_at": T0, "nonce": "AAAAAAAAAAAAAAAAAAAAAA", "body": {"kind": "remove_key", "key_ref": h}},
            "assertion": {"credential_id": "AA", "authenticator_data": "AA", "client_data_json": "AA",
                "signature": "AA", "user_handle": null}
        }))
        .expect("statement fixture")
    }

    // ---------------------------------------------------------------- PasskeyFlows (71.43-71.48)

    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Counts chain reads: /v1/link must not read any before its challenge checks out.
    #[derive(Default)]
    struct CountingChains(AtomicUsize);
    impl OwnerChains for CountingChains {
        async fn verified_chain(&self, _: &IdentityId) -> Result<Option<IdentityChain>, String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(None)
        }
    }

    struct NoWrites;
    impl IdentityWriter for NoWrites {
        fn create_identity<'a>(
            &'a self,
            _: &'a keys_passkeys::Transition,
            _: TrustedNow,
        ) -> WriteFuture<'a> {
            panic!("no write expected")
        }
        fn append_identity<'a>(
            &'a self,
            _: &'a keys_passkeys::Transition,
            _: TrustedNow,
        ) -> WriteFuture<'a> {
            panic!("no write expected")
        }
    }

    #[derive(Default)]
    struct CountAlarms(AtomicUsize);
    impl super::super::AlarmSink for CountAlarms {
        fn alarm(&self, _: &'static str, _: &str) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn flows(timed: bool) -> PasskeyFlows<R, CountingChains, NoWrites> {
        let now: NowFn = if timed {
            Box::new(|| Some(keys_passkeys_now()))
        } else {
            Box::new(|| None)
        };
        PasskeyFlows::new(
            passkeys(recorder()),
            CountingChains::default(),
            NoWrites,
            now,
            Arc::new(CountAlarms::default()),
        )
    }

    fn pb() -> box_transport::peer::PeerIdentity {
        box_transport::peer::PeerIdentity {
            matched_name: "pb.example.org".into(),
            dns_names: vec!["pb.example.org".into()],
            spki_sha256: Hash32::of(b"pb"),
            not_before: 0,
            not_after: i64::MAX,
        }
    }

    fn req() -> RegistrationChallengeRequest {
        RegistrationChallengeRequest {
            v: FORMAT_VERSION,
            keys_host: "keys.example.org".into(),
            pb_user: "pb-user-1".into(),
        }
    }

    fn status_q(ch: &pb_formats::B64u) -> RegistrationChallengeStatusQuery {
        RegistrationChallengeStatusQuery {
            v: FORMAT_VERSION,
            challenge: ch.clone(),
            completion: pb_formats::B64u::encode(&[0u8; 32]),
        }
    }

    /// No trusted time yet: 503 Starting, never a challenge dated by the host clock.
    #[test]
    fn formats_47_no_trusted_time_is_starting() {
        let f = flows(false);
        let e = f.registration_challenge(&pb(), &req()).unwrap_err();
        assert_eq!(e.code, ApiErrorCode::Starting);
        assert_eq!(
            f.link_challenge(&pb(), &req()).unwrap_err().code,
            ApiErrorCode::Starting
        );
    }

    /// 71.43-71.45: PB gets registration and link challenges for served hosts only; a wrong version is refused.
    #[test]
    fn formats_71_43_challenges_for_served_hosts() {
        let f = flows(true);
        let ch = f.registration_challenge(&pb(), &req()).unwrap();
        assert_eq!(ch.challenge.decode().unwrap().len(), 32);
        assert!(f.link_challenge(&pb(), &req()).is_ok());
        let mut bad = req();
        bad.keys_host = "evil.example".into();
        assert!(f.registration_challenge(&pb(), &bad).is_err());
        let mut bad = req();
        bad.v = 99;
        assert_eq!(
            f.registration_challenge(&pb(), &bad).unwrap_err().code,
            ApiErrorCode::UnsupportedVersion
        );
    }

    /// 71.48: the status of an issued challenge, without the code, names nobody; malformed queries are refused.
    #[test]
    fn formats_71_48_status_without_the_code_names_nobody() {
        let f = flows(true);
        let ch = f.registration_challenge(&pb(), &req()).unwrap();
        let s = f.challenge_status(&pb(), &status_q(&ch.challenge)).unwrap();
        assert_eq!(
            (s.consumed_by, s.credential_id, s.cose_public_key),
            (None, None, None)
        );
        let mut q = status_q(&ch.challenge);
        q.completion = pb_formats::B64u::encode(&[0u8; 16]);
        assert_eq!(
            f.challenge_status(&pb(), &q).unwrap_err().code,
            ApiErrorCode::Malformed
        );
    }

    fn link_req(challenge: pb_formats::B64u) -> LinkAssertion {
        let st = keys_intake_test_statement();
        LinkAssertion {
            v: FORMAT_VERSION,
            identity: Hash32::of(b"o"),
            challenge,
            assertion: st.assertion,
        }
    }

    /// 71.45 + security advisory: a dead, unknown or non-link challenge is refused BEFORE any identity chain is read.
    #[test]
    fn formats_71_45_link_checks_the_challenge_before_reading_a_chain() {
        let f = flows(true);
        let unknown = pb_formats::B64u::encode(&[3u8; 32]);
        assert!(box_records::testing::block_on(f.link(&link_req(unknown))).is_err());
        let reg = f.registration_challenge(&pb(), &req()).unwrap().challenge;
        assert!(box_records::testing::block_on(f.link(&link_req(reg))).is_err());
        assert_eq!(f.chains.0.load(Ordering::SeqCst), 0, "no chain read");
        // A live link challenge: now the chain is read. An unknown identity gets the same answer as a failed
        // assertion (no existence oracle) and spends the challenge (no unbounded chain reads).
        let live = f.link_challenge(&pb(), &req()).unwrap().challenge;
        let e = box_records::testing::block_on(f.link(&link_req(live.clone()))).unwrap_err();
        assert_eq!(
            (e.code, e.detail.as_str()),
            (ApiErrorCode::Malformed, "link refused")
        );
        assert_eq!(f.chains.0.load(Ordering::SeqCst), 1);
        let h = keys_passkeys::KeysHost::parse("keys.example.org").unwrap();
        let bytes = live.decode().unwrap();
        assert_eq!(
            f.passkeys
                .challenges()
                .live_source(&bytes, &h, keys_passkeys_now()),
            None
        );
    }

    fn read_stmt(challenge: &pb_formats::B64u, body_kind_read: bool) -> SignedStatement {
        let mut s = keys_intake_test_statement();
        s.statement.keys_host = "keys.example.org".into();
        if body_kind_read {
            s.statement.body = StatementBody::ReadMyEvents {
                challenge: challenge.clone(),
                reader_pub: pb_formats::B64u::encode(&[9u8; 32]),
                before: None,
            };
        }
        s
    }

    /// 71.146 (keys-passkeys' MUSTs): no chain is read without a live READ challenge for this host; an unknown identity
    /// still burns the challenge; every refusal after the burn is the same answer, as is every one before it.
    #[test]
    fn formats_71_146_read_checks_the_challenge_before_reading_a_chain_and_refuses_alike() {
        let f = flows(true);
        let host = "keys.example.org";
        let same = |e: ApiError| (e.code, e.detail);
        let refused = (ApiErrorCode::Malformed, "read refused".to_string());
        let unknown = pb_formats::B64u::encode(&[3u8; 32]);
        let run =
            |s: SignedStatement, h: &str| box_records::testing::block_on(f.verify_read(h, &s));
        // Unknown challenge, a link challenge, a host not served, another kind: refused alike, no chain read.
        assert_eq!(
            same(run(read_stmt(&unknown, true), host).unwrap_err()),
            refused
        );
        let link = f.link_challenge(&pb(), &req()).unwrap().challenge;
        assert_eq!(
            same(run(read_stmt(&link, true), host).unwrap_err()),
            refused
        );
        let live = f.read_challenge(host).unwrap().challenge;
        assert_eq!(
            same(run(read_stmt(&live, true), "keys.other.dev").unwrap_err()),
            refused
        );
        assert_eq!(
            same(run(read_stmt(&live, false), host).unwrap_err()),
            refused
        );
        assert_eq!(f.chains.0.load(Ordering::SeqCst), 0, "no chain read");
        // A live read challenge: the chain is read; the unknown identity is refused alike and burns it.
        assert_eq!(
            same(run(read_stmt(&live, true), host).unwrap_err()),
            refused
        );
        assert_eq!(f.chains.0.load(Ordering::SeqCst), 1);
        let h = keys_passkeys::KeysHost::parse(host).unwrap();
        assert_eq!(
            f.passkeys
                .challenges()
                .live_source(&live.decode().unwrap(), &h, keys_passkeys_now()),
            None,
            "burnt on the first attempt"
        );
        // Burnt: a second attempt is refused alike without another chain read.
        assert_eq!(
            same(run(read_stmt(&live, true), host).unwrap_err()),
            refused
        );
        assert_eq!(f.chains.0.load(Ordering::SeqCst), 1);
    }

    /// 71.43: a registration against a challenge PB didn't issue is refused (no write: NoWrites would panic).
    #[test]
    fn formats_71_43_register_without_a_pb_challenge_is_refused() {
        let f = flows(true);
        let reg: IdentityRegistration = serde_json::from_value(serde_json::json!({
            "v": 1, "keys_host": "keys.example.org",
            "challenge": pb_formats::B64u::encode(&[5u8; 32]),
            "credential_id": "AA", "attestation_object": "AA", "client_data_json": "AA",
            "recovery_code_hash": Hash32::of(b"r"), "recovers": null, "possession": null
        }))
        .expect("registration fixture");
        let out = box_records::testing::block_on(f.register(&reg)).unwrap();
        assert!(
            matches!(out, RegistrationOutcome::Refused { .. }),
            "{out:?}"
        );
    }

    fn rec_req(identity: IdentityId) -> RecoveryChallengeRequest {
        RecoveryChallengeRequest {
            v: FORMAT_VERSION,
            keys_host: "keys.example.org".into(),
            identity,
        }
    }

    fn recovery_req(challenge: pb_formats::B64u) -> RecoveryRequest {
        serde_json::from_value(serde_json::json!({
            "v": 1, "identity": Hash32::of(b"o"), "recovery_code": "aaaaa-bbbbb-ccccc-ddddd-eeeee-f",
            "new_registration": {
                "v": 1, "keys_host": "keys.example.org", "challenge": challenge,
                "credential_id": "AA", "attestation_object": "AA", "client_data_json": "AA",
                "recovery_code_hash": Hash32::of(b"r"), "recovers": Hash32::of(b"o"), "possession": null
            }
        }))
        .expect("recovery fixture")
    }

    /// 71.52: recovery needs a PB-issued recovery challenge; any other (or none) is refused before any chain read.
    #[test]
    fn formats_71_52_recovery_needs_a_pb_recovery_challenge() {
        let f = flows(true);
        let unknown = pb_formats::B64u::encode(&[4u8; 32]);
        let out = box_records::testing::block_on(f.recover(&recovery_req(unknown))).unwrap();
        assert!(
            matches!(out, RegistrationOutcome::Refused { .. }),
            "{out:?}"
        );
        let reg = f.registration_challenge(&pb(), &req()).unwrap().challenge;
        let out = box_records::testing::block_on(f.recover(&recovery_req(reg))).unwrap();
        assert!(
            matches!(out, RegistrationOutcome::Refused { .. }),
            "{out:?}"
        );
        assert_eq!(f.chains.0.load(Ordering::SeqCst), 0, "no chain read");
        // A live recovery challenge: the chain is read (none here: refused, challenge not spent).
        let rec = issue_recovery(&f, Hash32::of(b"o"));
        let out = box_records::testing::block_on(f.recover(&recovery_req(rec.clone()))).unwrap();
        assert!(
            matches!(out, RegistrationOutcome::Refused { .. }),
            "{out:?}"
        );
        assert_eq!(f.chains.0.load(Ordering::SeqCst), 1);
    }

    /// 71.52: a recovery challenge recovers only the identity it was issued for (PB's user's linked one), refused
    /// before any chain read.
    #[test]
    fn formats_71_52_recovery_challenge_is_bound_to_its_identity() {
        let f = flows(true);
        let other = issue_recovery(&f, Hash32::of(b"someone else"));
        let out = box_records::testing::block_on(f.recover(&recovery_req(other))).unwrap();
        assert!(
            matches!(
                out,
                RegistrationOutcome::Refused {
                    refusal: StatementRefusal::ChallengeMismatch
                }
            ),
            "{out:?}"
        );
        assert_eq!(f.chains.0.load(Ordering::SeqCst), 0, "no chain read");
    }

    /// A recovery challenge straight from the store (the route itself needs a verified chain, which these tests can't
    /// build without a real passkey).
    fn issue_recovery(
        f: &PasskeyFlows<R, CountingChains, NoWrites>,
        identity: IdentityId,
    ) -> pb_formats::B64u {
        f.passkeys
            .challenges()
            .issue_recovery(
                f.passkeys.config(),
                "keys.example.org",
                &identity,
                keys_passkeys_now(),
            )
            .unwrap()
            .challenge
    }

    struct DownChainsCounting(AtomicUsize);
    impl OwnerChains for DownChainsCounting {
        async fn verified_chain(&self, _: &IdentityId) -> Result<Option<IdentityChain>, String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err("stopped".into())
        }
    }

    /// 71.52: a recovery challenge only for an identity the box has. Unknown → refused (NotFound); a stopped or
    /// unreadable chain → refused (503). Nothing is issued either way.
    #[test]
    fn formats_71_52_no_recovery_challenge_for_an_unknown_identity() {
        let f = flows(true);
        let before = f.passkeys.challenges().outstanding();
        let e = box_records::testing::block_on(
            f.recovery_challenge(&pb(), &rec_req(Hash32::of(b"never registered"))),
        )
        .unwrap_err();
        assert_eq!(e.code, ApiErrorCode::NotFound);
        assert_eq!(
            f.chains.0.load(Ordering::SeqCst),
            1,
            "the identity's chain was looked up"
        );
        let alarms = Arc::new(CountAlarms::default());
        let down = PasskeyFlows::new(
            passkeys(recorder()),
            DownChainsCounting(AtomicUsize::new(0)),
            NoWrites,
            Box::new(|| Some(keys_passkeys_now())),
            alarms.clone(),
        );
        let e = box_records::testing::block_on(
            down.recovery_challenge(&pb(), &rec_req(Hash32::of(b"o"))),
        )
        .unwrap_err();
        assert_eq!(e.code, ApiErrorCode::S3Unavailable);
        assert_eq!(
            alarms.0.load(Ordering::SeqCst),
            1,
            "recovery being down is alarmed"
        );
        assert_eq!(
            f.passkeys.challenges().outstanding(),
            before,
            "nothing issued"
        );
        assert_eq!(down.passkeys.challenges().outstanding(), 0);
    }
}
