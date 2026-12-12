//! FORMATS §71.146 "my events": the box side.
//!
//! - `POST /v1/my-events/challenge` (keys host): a single-use 5-minute read challenge (keys-passkeys' store).
//! - `POST /v1/my-events` (keys host): the passkey-signed `read_my_events` statement is verified by keys-passkeys
//!   (`verify_read_my_events`; the challenge burns on the attempt). The box decides the streams itself:
//!   `identity:<id>` plus `tenant:<t>` for every tenant whose CURRENT enforced rule book names `<id>` among its
//!   approvers ([`TenantIndex`]); any read failure is a 503, never a grant with fewer streams. It signs a
//!   [`LedgerReadGrant`] with its record key and relays `{grant}` to the ledger's `POST /v1/my-events` over the box's
//!   own mTLS link. The sealed bundle comes back opaque: it is neither logged nor kept. One log line per grant:
//!   identity, nonce, expiry.
use crate::ports::{api_error, ApiResult};
use pb_formats::api::{
    ApiErrorCode, LedgerMyEventsRequest, MyEventsChallenge, MyEventsRequest, MyEventsResponse,
    SealedBundle,
};
use pb_formats::record::{
    LedgerReadGrant, READ_GRANT_MAX_STREAMS, READ_GRANT_MAX_TTL_MS, READ_GRANT_SCOPE,
};
use pb_formats::statement::SignedStatement;
use pb_formats::time::TrustedNow;
use pb_formats::{B64u, IdentityId, TenantId, FORMAT_VERSION};
use std::future::Future;

/// The ledger's my-events route on its box listener.
pub const LEDGER_MY_EVENTS: &str = "/v1/my-events";

/// What keys-passkeys verified: only these values go into the grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReader {
    pub identity: IdentityId,
    pub reader_pub: [u8; 32],
    /// FORMATS §71.149: the signed statement's `before`, exactly as signed (None: the newest page).
    pub before: Option<std::collections::BTreeMap<String, u64>>,
}

impl From<keys_passkeys::VerifiedRead> for VerifiedReader {
    fn from(v: keys_passkeys::VerifiedRead) -> Self {
        VerifiedReader {
            identity: v.identity().clone(),
            reader_pub: *v.reader_pub(),
            before: v.before().cloned(),
        }
    }
}

/// The passkey side (keys-passkeys through the box's passkey flows).
pub trait ReadVerifier: Send + Sync {
    fn read_challenge(&self, keys_host: &str) -> ApiResult<MyEventsChallenge>;
    fn verify_read(
        &self,
        keys_host: &str,
        signed: &SignedStatement,
    ) -> impl Future<Output = ApiResult<VerifiedReader>> + Send;
}

/// The tenants whose current enforced rule book names `identity` among its approvers, from the box's own verified
/// rule-book chains, read fresh. Stopped tenants are left out. `Err`: anything could not be read (→ 503).
pub trait TenantIndex: Send + Sync {
    fn tenants_of(
        &self,
        identity: &IdentityId,
        now: TrustedNow,
    ) -> impl Future<Output = Result<Vec<TenantId>, String>> + Send;
}

/// Signs a grant with the live box's record key.
pub trait GrantSigner: Send + Sync {
    fn sign(&self, grant: &mut LedgerReadGrant) -> Result<(), String>;
}

/// The box's ledger link (box listener, mTLS).
pub trait GrantRelay: Send + Sync {
    fn post(
        &self,
        path: &str,
        body: &[u8],
    ) -> impl Future<Output = Result<(u16, Vec<u8>), String>> + Send;
}

/// The box's ledger client as the relay.
pub struct LedgerRelay<L>(pub std::sync::Arc<L>);

impl<L: crate::startup::LedgerClient> GrantRelay for LedgerRelay<L> {
    fn post(
        &self,
        path: &str,
        body: &[u8],
    ) -> impl Future<Output = Result<(u16, Vec<u8>), String>> + Send {
        crate::startup::LedgerClient::post(&*self.0, path, body)
    }
}

type NowFn = Box<dyn Fn() -> Option<TrustedNow> + Send + Sync>;
type NonceFn = Box<dyn Fn() -> Option<[u8; 32]> + Send + Sync>;
type LogFn = Box<dyn Fn(&str) + Send + Sync>;

pub struct MyEvents<V, T, S, R> {
    verifier: V,
    index: T,
    signer: S,
    relay: R,
    /// The ledger's `log_id`; `None` (not in the measured config) → every route answers 503.
    log_id: Option<String>,
    now: NowFn,
    nonce: NonceFn,
    log: LogFn,
}

fn unavailable(code: ApiErrorCode, detail: &str) -> pb_formats::api::ApiError {
    api_error(code, detail)
}

/// 32 bytes from the system CSPRNG.
pub fn random_nonce() -> Option<[u8; 32]> {
    let mut n = [0u8; 32];
    aws_lc_rs::rand::fill(&mut n).ok()?;
    Some(n)
}

impl<V, T, S, R> MyEvents<V, T, S, R>
where
    V: ReadVerifier,
    T: TenantIndex,
    S: GrantSigner,
    R: GrantRelay,
{
    pub fn new(
        verifier: V,
        index: T,
        signer: S,
        relay: R,
        log_id: Option<String>,
        now: NowFn,
    ) -> Self {
        MyEvents {
            verifier,
            index,
            signer,
            relay,
            log_id,
            now,
            nonce: Box::new(random_nonce),
            log: Box::new(|line| eprintln!("{line}")),
        }
    }

    /// Tests: a fixed nonce source and a captured log.
    pub fn with_nonce_and_log(mut self, nonce: NonceFn, log: LogFn) -> Self {
        self.nonce = nonce;
        self.log = log;
        self
    }

    fn log_id(&self) -> ApiResult<&str> {
        self.log_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| unavailable(ApiErrorCode::Starting, "my events not configured"))
    }

    pub fn challenge(&self, keys_host: &str) -> ApiResult<MyEventsChallenge> {
        self.log_id()?;
        self.verifier.read_challenge(keys_host)
    }

    pub async fn read(&self, keys_host: &str, req: MyEventsRequest) -> ApiResult<MyEventsResponse> {
        let log_id = self.log_id()?.to_owned();
        if req.v != FORMAT_VERSION {
            return Err(api_error(ApiErrorCode::UnsupportedVersion, "v"));
        }
        // keys-passkeys: kind, challenge (burnt here, pass or fail), signature, origin, rpId, UP/UV, issued_at.
        let reader = self.verifier.verify_read(keys_host, &req.signed).await?;
        let now = (self.now)()
            .ok_or_else(|| unavailable(ApiErrorCode::Starting, "no trusted time yet"))?;
        // The streams are the box's alone: the signer's own, then each tenant it currently approves.
        let tenants = self
            .index
            .tenants_of(&reader.identity, now)
            .await
            .map_err(|_| unavailable(ApiErrorCode::S3Unavailable, "tenant index"))?;
        let mut streams = vec![format!("identity:{}", reader.identity.0)];
        for t in tenants {
            let s = format!("tenant:{}", t.0);
            if !streams.contains(&s) {
                streams.push(s);
            }
        }
        if streams.len() > READ_GRANT_MAX_STREAMS {
            // Never a grant with fewer streams than the box found.
            return Err(unavailable(
                ApiErrorCode::Busy,
                "more tenants than one grant holds",
            ));
        }
        // FORMATS §71.149: `before` may name only the streams this grant carries (each once, values ≥ 1). Refused
        // like any read refusal (the challenge is already spent).
        if !pb_formats::record::before_ok(reader.before.as_ref(), &streams) {
            return Err(api_error(ApiErrorCode::Malformed, "read refused"));
        }
        let nonce =
            (self.nonce)().ok_or_else(|| unavailable(ApiErrorCode::Busy, "no randomness"))?;
        let issued_at = i64::try_from(now.ms()).unwrap_or(i64::MAX);
        let mut grant = LedgerReadGrant {
            v: 1,
            log_id,
            identity: reader.identity.clone(),
            streams,
            scope: READ_GRANT_SCOPE.into(),
            nonce: B64u::encode(&nonce),
            issued_at,
            expires_at: issued_at.saturating_add(READ_GRANT_MAX_TTL_MS),
            reader_pub: B64u::encode(&reader.reader_pub),
            // Byte-for-byte the statement's (present only when the statement has it).
            before: reader.before.clone(),
            record_key_id: pb_formats::Hash32(String::new()),
            sig: None,
        };
        self.signer
            .sign(&mut grant)
            .map_err(|_| unavailable(ApiErrorCode::Busy, "grant not signed"))?;
        (self.log)(&format!(
            "my-events grant identity={} nonce={} expires_at={}",
            grant.identity.0, grant.nonce.0, grant.expires_at
        ));
        let body = serde_json::to_vec(&LedgerMyEventsRequest {
            grant: grant.clone(),
        })
        .map_err(|_| unavailable(ApiErrorCode::Busy, "encode"))?;
        let (status, bytes) = self
            .relay
            .post(LEDGER_MY_EVENTS, &body)
            .await
            .map_err(|_| unavailable(ApiErrorCode::LedgerUnavailable, "ledger"))?;
        match status {
            200 => {
                let sealed: SealedBundle = serde_json::from_slice(&bytes)
                    .map_err(|_| unavailable(ApiErrorCode::LedgerUnavailable, "ledger answer"))?;
                Ok(MyEventsResponse {
                    v: FORMAT_VERSION,
                    nonce: grant.nonce,
                    streams: grant.streams,
                    sealed,
                })
            }
            // Any grant failure, an unknown identity and an empty stream: one answer (71.146).
            404 => Err(api_error(ApiErrorCode::NotFound, "no events")),
            _ => Err(unavailable(ApiErrorCode::LedgerUnavailable, "ledger")),
        }
    }
}

/// The box's tenant index over box-rulebook's verified chains: every tenant in the store, each refreshed (N+1
/// adopted and verified, as before an order), kept when its enforced version's approvers name the identity. A
/// stopped tenant is left out; any other failure fails the whole index.
pub struct RuleBookTenants(pub std::sync::Arc<super::order_ports::RuleBookService>);

impl TenantIndex for RuleBookTenants {
    async fn tenants_of(
        &self,
        identity: &IdentityId,
        now: TrustedNow,
    ) -> Result<Vec<TenantId>, String> {
        let mut out = Vec::new();
        let tenants = self
            .0
            .tenants_in_store()
            .await
            .map_err(|e| format!("{e:?}"))?;
        for t in tenants {
            if keep(identity, self.0.refresh(&t, now).await)? {
                out.push(t);
            }
        }
        Ok(out)
    }
}

/// The record key behind the box's recorder.
pub struct RecorderGrants(pub std::sync::Arc<super::BoxRecorder>);

impl GrantSigner for RecorderGrants {
    fn sign(&self, grant: &mut LedgerReadGrant) -> Result<(), String> {
        self.0.sign_read_grant(grant).map_err(|e| format!("{e:?}"))
    }
}

/// keys-passkeys through the box's passkey flows.
pub struct PasskeyReads(pub std::sync::Arc<super::passkeys::PasskeyApi>);

impl ReadVerifier for PasskeyReads {
    fn read_challenge(&self, keys_host: &str) -> ApiResult<MyEventsChallenge> {
        self.0.read_challenge(keys_host)
    }
    async fn verify_read(
        &self,
        keys_host: &str,
        signed: &SignedStatement,
    ) -> ApiResult<VerifiedReader> {
        self.0.verify_read(keys_host, signed).await.map(Into::into)
    }
}

/// The production wiring.
pub type BoxMyEvents =
    MyEvents<PasskeyReads, RuleBookTenants, RecorderGrants, LedgerRelay<crate::ledger::MtlsLedger>>;

/// Builds [`BoxMyEvents`]: the passkey flows, box-rulebook's chains, the recorder's key and the ledger link. Time is
/// `deps.trusted_now()` only; `log_id` from the measured config.
pub fn production<G>(
    deps: &super::BoxDeps,
    production: &super::order_ports::Production<G>,
    passkeys: std::sync::Arc<super::passkeys::PasskeyApi>,
) -> BoxMyEvents {
    let d = deps.clone();
    MyEvents::new(
        PasskeyReads(passkeys),
        RuleBookTenants(production.rulebooks.clone()),
        RecorderGrants(deps.recorder.clone()),
        LedgerRelay(deps.ledger.clone()),
        deps.config.ledger.log_id.clone(),
        Box::new(move || d.trusted_now()),
    )
}

/// One tenant's fresh head: kept when its enforced version names `identity` among its approvers; a stopped tenant is
/// skipped; any other failure fails the index (a 503, never fewer streams).
fn keep(
    identity: &IdentityId,
    head: Result<pb_formats::rulebook::RuleBook, box_rulebook::RuleBookError>,
) -> Result<bool, String> {
    match head {
        Ok(rb) => Ok(rb.approvers.identities.contains(identity)),
        Err(box_rulebook::RuleBookError::TenantStopped { .. }) => Ok(false),
        Err(e) => Err(format!("{e:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_formats::api::ApiError;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    const ID: &str = "7e1d9a3c5b2f4e6a8c0d1f3e5a7b9c2d4e6f8a0b1c3d5e7f9a2b4c6d8e0f1a3b";

    struct Verifier;
    impl ReadVerifier for Verifier {
        fn read_challenge(&self, _: &str) -> ApiResult<MyEventsChallenge> {
            Ok(MyEventsChallenge {
                challenge: B64u::encode(&[1u8; 32]),
            })
        }
        async fn verify_read(&self, _: &str, s: &SignedStatement) -> ApiResult<VerifiedReader> {
            // As keys-passkeys: `before` exactly as signed.
            let pb_formats::statement::StatementBody::ReadMyEvents { before, .. } =
                &s.statement.body
            else {
                return Err(api_error(ApiErrorCode::Malformed, "read refused"));
            };
            Ok(VerifiedReader {
                identity: pb_formats::Hash32(ID.into()),
                reader_pub: [7u8; 32],
                before: before.clone(),
            })
        }
    }

    struct Index(Result<Vec<TenantId>, String>);
    impl TenantIndex for Index {
        async fn tenants_of(&self, _: &IdentityId, _: TrustedNow) -> Result<Vec<TenantId>, String> {
            self.0.clone()
        }
    }

    struct Key(box_records::RecordKey);
    impl GrantSigner for Key {
        fn sign(&self, g: &mut LedgerReadGrant) -> Result<(), String> {
            self.0.sign_read_grant(g).map_err(|e| format!("{e:?}"))
        }
    }

    #[derive(Default)]
    struct Relay {
        calls: AtomicUsize,
        sent: Mutex<Vec<Vec<u8>>>,
        answer: Mutex<Option<(u16, Vec<u8>)>>,
    }
    impl GrantRelay for Arc<Relay> {
        async fn post(&self, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
            assert_eq!(path, LEDGER_MY_EVENTS);
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.sent.lock().unwrap().push(body.to_vec());
            self.answer.lock().unwrap().clone().ok_or("down".into())
        }
    }

    fn sealed() -> Vec<u8> {
        serde_json::to_vec(&SealedBundle {
            v: 1,
            enc: B64u::encode(&[5u8; 32]),
            ct: B64u::encode(b"opaque ciphertext"),
        })
        .unwrap()
    }

    fn tenant(b: u8) -> TenantId {
        pb_formats::Hash32(format!("{b:02x}").repeat(32))
    }

    type Me = MyEvents<Verifier, Index, Key, Arc<Relay>>;

    fn me(
        index: Result<Vec<TenantId>, String>,
        log_id: Option<&str>,
    ) -> (Me, Arc<Relay>, Arc<Mutex<Vec<String>>>) {
        let relay = Arc::new(Relay::default());
        *relay.answer.lock().unwrap() = Some((200, sealed()));
        let logs = Arc::new(Mutex::new(Vec::new()));
        let l = logs.clone();
        let m = MyEvents::new(
            Verifier,
            Index(index),
            Key(box_records::RecordKey::from_seed(&[7u8; 32]).unwrap()),
            relay.clone(),
            log_id.map(str::to_owned),
            Box::new(|| {
                use box_records::Clock;
                Some(box_records::testing::FixedClock::at(1_796_600_000_000).now())
            }),
        )
        .with_nonce_and_log(
            Box::new(|| Some([2u8; 32])),
            Box::new(move |s| l.lock().unwrap().push(s.to_owned())),
        );
        (m, relay, logs)
    }

    fn req() -> MyEventsRequest {
        req_before(None)
    }

    fn req_before(before: Option<serde_json::Value>) -> MyEventsRequest {
        let mut body = serde_json::json!({"kind": "read_my_events", "challenge": B64u::encode(&[1u8; 32]), "reader_pub": B64u::encode(&[7u8; 32])});
        if let Some(b) = before {
            body["before"] = b;
        }
        let s: SignedStatement = serde_json::from_value(serde_json::json!({
            "statement": {"v": 1, "identity": ID, "keys_host": "keys.capcore.dev", "issued_at": 1,
                "nonce": "AAAAAAAAAAAAAAAAAAAAAA", "body": body},
            "assertion": {"credential_id": "AA", "authenticator_data": "AA", "client_data_json": "AA", "signature": "AA"}
        }))
        .unwrap();
        MyEventsRequest { v: 1, signed: s }
    }

    fn run(m: &Me) -> Result<MyEventsResponse, ApiError> {
        box_records::testing::block_on(m.read("keys.capcore.dev", req()))
    }

    /// FORMATS §71.149: the grant's `before` is the signed statement's, byte-for-byte (and absent when it is); a
    /// `before` naming an ungranted stream, a 0, or an empty map is refused like any read (nothing signed or relayed);
    /// a duplicate key never reaches here (the strict request parse refuses it).
    #[test]
    fn formats_71_149_grant_before_is_the_statements_and_refusals() {
        let own = format!("identity:{ID}");
        let t = format!("tenant:{}", tenant(0x22).0);
        let sent_grant = |relay: &Relay| -> LedgerReadGrant {
            let s: LedgerMyEventsRequest =
                serde_json::from_slice(relay.sent.lock().unwrap().last().unwrap()).unwrap();
            s.grant
        };
        // Paged: copied exactly, signed, and the encoded field equals the statement's bytes.
        let before = serde_json::json!({ own.clone(): 2001, t.clone(): 7 });
        let (m, relay, _) = me(Ok(vec![tenant(0x22)]), Some("pb-ledger-dev"));
        let r = req_before(Some(before.clone()));
        let pb_formats::statement::StatementBody::ReadMyEvents { before: st, .. } =
            &r.signed.statement.body
        else {
            unreachable!()
        };
        let st = st.clone();
        box_records::testing::block_on(m.read("keys.capcore.dev", r)).unwrap();
        let g = sent_grant(&relay);
        assert_eq!(g.before, st);
        assert_eq!(
            pb_formats::canonical::canonical_bytes(&g.before).unwrap(),
            pb_formats::canonical::canonical_bytes(&st).unwrap()
        );
        let pk = box_records::RecordKey::from_seed(&[7u8; 32])
            .unwrap()
            .public_key()
            .to_vec();
        assert!(box_records::verify_read_grant(&pk, &g));
        let mut widened = g.clone();
        widened.before.as_mut().unwrap().insert(own.clone(), 2002);
        assert!(
            !box_records::verify_read_grant(&pk, &widened),
            "a grant/statement mismatch fails"
        );
        // Newest page: no `before` key at all.
        let (m, relay, _) = me(Ok(vec![]), Some("pb-ledger-dev"));
        run(&m).unwrap();
        assert!(!String::from_utf8(relay.sent.lock().unwrap()[0].clone())
            .unwrap()
            .contains("before"));
        // Refusals: nothing signed or relayed.
        for (case, b) in [
            (
                "ungranted",
                serde_json::json!({ format!("tenant:{}", "99".repeat(32)): 5 }),
            ),
            ("zero", serde_json::json!({ own.clone(): 0 })),
            ("empty", serde_json::json!({})),
        ] {
            let (m, relay, logs) = me(Ok(vec![tenant(0x22)]), Some("pb-ledger-dev"));
            let e = box_records::testing::block_on(m.read("keys.capcore.dev", req_before(Some(b))))
                .unwrap_err();
            assert_eq!(
                (e.code, e.detail.as_str()),
                (ApiErrorCode::Malformed, "read refused"),
                "{case}"
            );
            assert_eq!(relay.calls.load(Ordering::SeqCst), 0, "{case}");
            assert!(logs.lock().unwrap().is_empty(), "{case}");
        }
        // A duplicate key: the box's strict parse refuses the request body.
        let dup = format!(
            r#"{{"v":1,"signed":{{"statement":{{"v":1,"identity":"{ID}","keys_host":"keys.capcore.dev","issued_at":1,"nonce":"AAAAAAAAAAAAAAAAAAAAAA","body":{{"kind":"read_my_events","challenge":"{c}","reader_pub":"{c}","before":{{"{own}":5,"{own}":6}}}}}},"assertion":{{"credential_id":"AA","authenticator_data":"AA","client_data_json":"AA","signature":"AA"}}}}}}"#,
            c = B64u::encode(&[1u8; 32]).0
        );
        assert!(
            pb_formats::canonical::from_slice_checked::<MyEventsRequest>(dup.as_bytes()).is_err()
        );
    }

    /// 71.146: the grant carries exactly the verified identity and reader key, the box's streams, a 10-minute TTL and
    /// the record key's signature; the sealed bundle passes through untouched; one log line (identity, nonce, expiry)
    /// and nothing of the bundle.
    #[test]
    fn formats_71_146_grant_is_the_boxs_own_and_signed() {
        let (m, relay, logs) = me(
            Ok(vec![tenant(0x22), tenant(0x22), tenant(0x33)]),
            Some("pb-ledger-dev"),
        );
        let r = run(&m).unwrap();
        let sent: LedgerMyEventsRequest =
            serde_json::from_slice(&relay.sent.lock().unwrap()[0]).unwrap();
        let g = sent.grant;
        assert_eq!(g.identity.0, ID);
        assert_eq!(g.log_id, "pb-ledger-dev");
        assert_eq!(g.reader_pub, B64u::encode(&[7u8; 32]));
        assert_eq!(
            g.streams,
            vec![
                format!("identity:{ID}"),
                format!("tenant:{}", tenant(0x22).0),
                format!("tenant:{}", tenant(0x33).0)
            ]
        );
        assert_eq!(g.expires_at - g.issued_at, READ_GRANT_MAX_TTL_MS);
        assert!(g.shape_ok());
        let pk = box_records::RecordKey::from_seed(&[7u8; 32])
            .unwrap()
            .public_key()
            .to_vec();
        assert!(box_records::verify_read_grant(&pk, &g));
        assert_eq!(
            (r.nonce.clone(), r.streams.clone()),
            (g.nonce.clone(), g.streams.clone())
        );
        assert_eq!(serde_json::to_vec(&r.sealed).unwrap(), sealed());
        let logs = logs.lock().unwrap();
        assert_eq!(logs.len(), 1);
        assert!(
            logs[0].contains(ID)
                && logs[0].contains(&g.nonce.0)
                && logs[0].contains(&g.expires_at.to_string())
        );
        assert!(
            !logs[0].contains("opaque") && !logs[0].contains(&B64u::encode(b"opaque ciphertext").0)
        );
    }

    /// 71.146: an index that can't be built is a 503, never a grant with fewer streams; nothing is signed or relayed.
    /// Too many tenants for one grant is a 503 too.
    #[test]
    fn formats_71_146_index_failure_is_503_never_fewer_streams() {
        let (m, relay, logs) = me(Err("s3 down".into()), Some("pb-ledger-dev"));
        let e = run(&m).unwrap_err();
        assert_eq!(e.code, ApiErrorCode::S3Unavailable);
        assert_eq!(relay.calls.load(Ordering::SeqCst), 0);
        assert!(logs.lock().unwrap().is_empty());
        let many = (0..READ_GRANT_MAX_STREAMS as u8).map(tenant).collect();
        let (m, relay, _) = me(Ok(many), Some("pb-ledger-dev"));
        assert_eq!(run(&m).unwrap_err().code, ApiErrorCode::Busy);
        assert_eq!(relay.calls.load(Ordering::SeqCst), 0);
    }

    /// 71.146: the ledger's 404 (any grant failure, unknown or empty) is one NotFound; anything else non-200 is a 503;
    /// no ledger log_id in the measured config → both routes 503.
    #[test]
    fn formats_71_146_ledger_answers_and_unconfigured() {
        for (status, code) in [
            (404, ApiErrorCode::NotFound),
            (409, ApiErrorCode::LedgerUnavailable),
            (500, ApiErrorCode::LedgerUnavailable),
        ] {
            let (m, relay, _) = me(Ok(vec![]), Some("pb-ledger-dev"));
            *relay.answer.lock().unwrap() = Some((status, b"{}".to_vec()));
            assert_eq!(run(&m).unwrap_err().code, code, "{status}");
        }
        let (m, relay, _) = me(Ok(vec![]), None);
        assert_eq!(run(&m).unwrap_err().code, ApiErrorCode::Starting);
        assert_eq!(
            m.challenge("keys.capcore.dev").unwrap_err().code,
            ApiErrorCode::Starting
        );
        assert_eq!(relay.calls.load(Ordering::SeqCst), 0);
    }

    fn rb(approvers: &[&IdentityId]) -> pb_formats::rulebook::RuleBook {
        use pb_formats::rulebook::{AccountRules, Approvers, RuleBook};
        RuleBook {
            v: 1,
            tenant: None,
            version: 2,
            prev_hash: None,
            tenant_name: "Example".into(),
            keys_host: "keys.example".into(),
            rulebook_kms_key_arn: None,
            approvers: Approvers {
                threshold: 1,
                identities: approvers.iter().map(|i| (*i).clone()).collect(),
            },
            accept_fast_lane: false,
            defaults: AccountRules {
                markets: None,
                max_order_notional_usd: None,
                max_leverage: None,
                daily_turnover_usd: None,
                price_band_bps: None,
            },
            accounts: Default::default(),
            issued_at: 1,
        }
    }

    /// 71.146 box side: a tenant is listed only while its CURRENT enforced rule book names the identity; an identity
    /// removed from the rule book gets no tenant stream in the next grant; a stopped tenant is skipped; any other
    /// read failure fails the index (→ 503).
    #[test]
    fn formats_71_146_tenant_index_follows_the_current_rule_book() {
        let me_id = pb_formats::Hash32(ID.into());
        let other = pb_formats::Hash32("ab".repeat(32));
        assert_eq!(keep(&me_id, Ok(rb(&[&me_id, &other]))), Ok(true));
        assert_eq!(
            keep(&me_id, Ok(rb(&[&other]))),
            Ok(false),
            "removed or never named"
        );
        assert_eq!(
            keep(
                &me_id,
                Err(box_rulebook::RuleBookError::TenantStopped {
                    tenant: tenant(1),
                    stop: box_rulebook::Stop::new(pb_formats::record::StopReason::Gap, 2, "gap"),
                })
            ),
            Ok(false)
        );
        assert!(keep(
            &me_id,
            Err(box_rulebook::RuleBookError::Internal("s3".into()))
        )
        .is_err());
    }
}
