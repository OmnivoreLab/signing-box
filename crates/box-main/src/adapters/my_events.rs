//! FORMATS §71.146 "my events": the box side.
//!
//! - `POST /v1/my-events/challenge` (keys host): a single-use 5-minute read challenge (keys-passkeys' store).
//! - `POST /v1/my-events` (keys host): the passkey-signed `read_my_events` statement is verified by keys-passkeys
//!   (`verify_read_my_events`; the challenge burns on the attempt). The box decides the streams itself:
//!   `identity:<id>` plus `tenant:<t>` for every tenant whose CURRENT enforced rule book names `<id>` among its
//!   approvers ([`TenantIndex`]); any read failure is a 503, never a grant with fewer streams. It signs a
//!   [`LedgerReadGrant`] with its record key and relays `{grant}` to the ledger's `POST /v1/my-events` over the box's
//!   own mTLS link. The sealed bundle comes back opaque: it is neither logged nor kept. One log line per grant:
//!   identity, nonce, expiry. A failed read logs only where it failed (the failing tenant and its error, the relay
//!   error, or a non-200 ledger status), never the reader, statement or grant; the answer itself stays generic.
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
            .map_err(|e| {
                // The failing tenant and its error (never the reader, statement or grant): the answer stays generic.
                (self.log)(&format!("caphub-box: my-events index failed: {e}"));
                unavailable(ApiErrorCode::S3Unavailable, "tenant index")
            })?;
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
            .map_err(|e| {
                (self.log)(&format!("caphub-box: my-events ledger relay failed: {e}"));
                unavailable(ApiErrorCode::LedgerUnavailable, "ledger")
            })?;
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
            other => {
                (self.log)(&format!(
                    "caphub-box: my-events ledger answered HTTP {other}"
                ));
                Err(unavailable(ApiErrorCode::LedgerUnavailable, "ledger"))
            }
        }
    }
}

/// pb-ledger's box-only `POST /v1/box-reader-tenants/query` (FORMATS §71.158): the tenants whose `EnforcingVersion`
/// copies are filed in `identity:<reader>`.
pub const BOX_READER_TENANTS_QUERY: &str = "/v1/box-reader-tenants/query";
/// Page size asked for, and the most pages read before the index refuses (never a silent cut).
const READER_TENANTS_PAGE: u32 = 500;
const READER_TENANTS_MAX_PAGES: usize = 20;

#[derive(serde::Serialize)]
struct ReaderTenantsQuery<'a> {
    v: u16,
    identity: &'a IdentityId,
    #[serde(skip_serializing_if = "Option::is_none")]
    after: Option<&'a TenantId>,
    limit: u32,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ReaderTenantsPage {
    v: u16,
    tenants: Vec<TenantId>,
    #[serde(default)]
    next: Option<TenantId>,
}

/// The tenants the ledger files under `identity:<reader>` (FORMATS §71.158).
pub trait ReaderTenants: Send + Sync {
    fn tenants_naming(
        &self,
        identity: &IdentityId,
    ) -> impl Future<Output = Result<Vec<TenantId>, String>> + Send;
}

/// box-rulebook as the index needs it: tenants verified this boot that list the reader, and a fresh refresh.
pub trait Books: Send + Sync {
    fn approved_by(&self, identity: &IdentityId) -> Vec<TenantId>;
    fn refresh(
        &self,
        tenant: &TenantId,
        now: TrustedNow,
    ) -> impl Future<Output = Result<pb_formats::rulebook::RuleBook, box_rulebook::RuleBookError>> + Send;
}

/// FORMATS §71.158: the reader's tenants are those the ledger files under `identity:<reader>`, plus those verified
/// this boot whose approvers name the reader. Only these are refreshed (N+1 adopted and verified, as before an
/// order): kept when the refreshed rule book names the reader; a stopped one skipped; any other failure → 503 for
/// THIS reader. No other tenant is ever touched, so another tenant's failure never blocks a reader.
pub struct ScopedTenants<Q, B> {
    pub ledger: Q,
    pub books: B,
}

impl<Q: ReaderTenants, B: Books> TenantIndex for ScopedTenants<Q, B> {
    async fn tenants_of(
        &self,
        identity: &IdentityId,
        now: TrustedNow,
    ) -> Result<Vec<TenantId>, String> {
        let mut candidates: std::collections::BTreeSet<TenantId> = self
            .ledger
            .tenants_naming(identity)
            .await
            .map_err(|e| format!("reader tenants: {e}"))?
            .into_iter()
            .collect();
        candidates.extend(self.books.approved_by(identity));
        let mut out = Vec::new();
        for t in candidates {
            let head = self.books.refresh(&t, now).await;
            if keep(identity, head).map_err(|e| format!("tenant {}: {e}", t.short()))? {
                out.push(t);
            }
        }
        Ok(out)
    }
}

/// The ledger query over the box's ledger link, every page.
pub struct LedgerReaderTenants<L>(pub std::sync::Arc<L>);

impl<L: crate::startup::LedgerClient> ReaderTenants for LedgerReaderTenants<L> {
    async fn tenants_naming(&self, identity: &IdentityId) -> Result<Vec<TenantId>, String> {
        let mut out = Vec::new();
        let mut after: Option<TenantId> = None;
        for _ in 0..READER_TENANTS_MAX_PAGES {
            let body = serde_json::to_vec(&ReaderTenantsQuery {
                v: 1,
                identity,
                after: after.as_ref(),
                limit: READER_TENANTS_PAGE,
            })
            .map_err(|e| format!("encode: {e}"))?;
            let page: ReaderTenantsPage =
                match crate::startup::LedgerClient::post(&*self.0, BOX_READER_TENANTS_QUERY, &body)
                    .await?
                {
                    (200, bytes) => serde_json::from_slice(&bytes)
                        .map_err(|e| format!("malformed reader-tenants answer: {e}"))?,
                    (status, _) => {
                        return Err(format!("reader-tenants query answered HTTP {status}"))
                    }
                };
            if page.v != 1 {
                return Err(format!("reader-tenants answered v {}", page.v));
            }
            if page.tenants.iter().any(|t| !t.is_valid()) {
                return Err("reader-tenants answered a malformed tenant id".into());
            }
            out.extend(page.tenants);
            match page.next {
                // A cursor must move forward, or the paging could loop.
                Some(n) if after.as_ref().is_none_or(|a| n > *a) => after = Some(n),
                Some(_) => return Err("reader-tenants cursor did not advance".into()),
                None => return Ok(out),
            }
        }
        Err("reader-tenants: more pages than the box reads".into())
    }
}

/// box-rulebook's service as [`Books`].
pub struct RuleBookBooks(pub std::sync::Arc<super::order_ports::RuleBookService>);

impl Books for RuleBookBooks {
    fn approved_by(&self, identity: &IdentityId) -> Vec<TenantId> {
        self.0.tenants_approved_by(identity)
    }
    fn refresh(
        &self,
        tenant: &TenantId,
        now: TrustedNow,
    ) -> impl Future<Output = Result<pb_formats::rulebook::RuleBook, box_rulebook::RuleBookError>> + Send
    {
        self.0.refresh(tenant, now)
    }
}

/// The production index.
pub type RuleBookTenants =
    ScopedTenants<LedgerReaderTenants<crate::ledger::MtlsLedger>, RuleBookBooks>;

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
        ScopedTenants {
            ledger: LedgerReaderTenants(deps.ledger.clone()),
            books: RuleBookBooks(production.rulebooks.clone()),
        },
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
            "statement": {"v": 1, "identity": ID, "keys_host": "keys.example.org", "issued_at": 1,
                "nonce": "AAAAAAAAAAAAAAAAAAAAAA", "body": body},
            "assertion": {"credential_id": "AA", "authenticator_data": "AA", "client_data_json": "AA", "signature": "AA"}
        }))
        .unwrap();
        MyEventsRequest { v: 1, signed: s }
    }

    fn run(m: &Me) -> Result<MyEventsResponse, ApiError> {
        box_records::testing::block_on(m.read("keys.example.org", req()))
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
        box_records::testing::block_on(m.read("keys.example.org", r)).unwrap();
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
            let e = box_records::testing::block_on(m.read("keys.example.org", req_before(Some(b))))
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
            r#"{{"v":1,"signed":{{"statement":{{"v":1,"identity":"{ID}","keys_host":"keys.example.org","issued_at":1,"nonce":"AAAAAAAAAAAAAAAAAAAAAA","body":{{"kind":"read_my_events","challenge":"{c}","reader_pub":"{c}","before":{{"{own}":5,"{own}":6}}}}}},"assertion":{{"credential_id":"AA","authenticator_data":"AA","client_data_json":"AA","signature":"AA"}}}}}}"#,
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
        assert_eq!(
            *logs.lock().unwrap(),
            vec!["caphub-box: my-events index failed: s3 down".to_string()],
            "the index error is logged; the answer stays generic"
        );
        assert_eq!(e.detail, "tenant index");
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
            let (m, relay, logs) = me(Ok(vec![]), Some("pb-ledger-dev"));
            *relay.answer.lock().unwrap() = Some((status, b"{}".to_vec()));
            assert_eq!(run(&m).unwrap_err().code, code, "{status}");
            let line = format!("caphub-box: my-events ledger answered HTTP {status}");
            assert_eq!(
                logs.lock().unwrap().contains(&line),
                status != 404,
                "{status}"
            );
        }
        let (m, relay, _) = me(Ok(vec![]), None);
        assert_eq!(run(&m).unwrap_err().code, ApiErrorCode::Starting);
        assert_eq!(
            m.challenge("keys.example.org").unwrap_err().code,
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

    /// The box-rulebook side of the index: what each tenant's refresh gives, and the refreshes asked for.
    struct FakeBooks {
        heads: std::collections::BTreeMap<TenantId, Result<pb_formats::rulebook::RuleBook, String>>,
        verified: Vec<TenantId>,
        refreshed: Mutex<Vec<TenantId>>,
    }
    impl Books for FakeBooks {
        fn approved_by(&self, _: &IdentityId) -> Vec<TenantId> {
            self.verified.clone()
        }
        async fn refresh(
            &self,
            t: &TenantId,
            _: TrustedNow,
        ) -> Result<pb_formats::rulebook::RuleBook, box_rulebook::RuleBookError> {
            self.refreshed.lock().unwrap().push(t.clone());
            match self.heads.get(t).cloned() {
                Some(Ok(rb)) => Ok(rb),
                Some(Err(e)) if e == "stopped" => Err(box_rulebook::RuleBookError::TenantStopped {
                    tenant: t.clone(),
                    stop: box_rulebook::Stop::new(pb_formats::record::StopReason::Deleted, 1, "x"),
                }),
                Some(Err(e)) => Err(box_rulebook::RuleBookError::LedgerUnavailable(e)),
                None => panic!("refreshed a tenant outside the reader's scope: {t:?}"),
            }
        }
    }
    struct FakeLedgerList(Result<Vec<TenantId>, String>);
    impl ReaderTenants for FakeLedgerList {
        async fn tenants_naming(&self, _: &IdentityId) -> Result<Vec<TenantId>, String> {
            self.0.clone()
        }
    }

    // covers: FORMATS-71.158
    #[test]
    fn formats_71_158_the_index_touches_only_the_readers_tenants() {
        let me_id = pb_formats::Hash32(ID.into());
        let other = pb_formats::Hash32("ab".repeat(32));
        let (mine, also_mine, removed, stopped, broken_other) =
            (tenant(1), tenant(2), tenant(3), tenant(4), tenant(5));
        let books = |verified: Vec<TenantId>, mine_ok: bool| FakeBooks {
            heads: [
                (
                    mine.clone(),
                    if mine_ok {
                        Ok(rb(&[&me_id]))
                    } else {
                        Err("down".to_string())
                    },
                ),
                (also_mine.clone(), Ok(rb(&[&other, &me_id]))),
                (removed.clone(), Ok(rb(&[&other]))),
                (stopped.clone(), Err("stopped".to_string())),
                // Unverifiable and not the reader's: must never be refreshed.
                (
                    broken_other.clone(),
                    Err("signer not in the report".to_string()),
                ),
            ]
            .into_iter()
            .filter(|(t, _)| *t != broken_other)
            .collect(),
            verified,
            refreshed: Mutex::new(Vec::new()),
        };
        let now = box_records::Clock::now(&box_records::testing::FixedClock::at(1_796_600_000_000));
        // The ledger names mine, removed and stopped; this boot verified also_mine (a copy the index does not hold).
        let idx = ScopedTenants {
            ledger: FakeLedgerList(Ok(vec![mine.clone(), removed.clone(), stopped.clone()])),
            books: books(vec![also_mine.clone()], true),
        };
        let got = box_rulebook::testing::block_on(idx.tenants_of(&me_id, now)).unwrap();
        assert_eq!(
            got,
            vec![mine.clone(), also_mine.clone()],
            "removed and stopped left out"
        );
        assert!(!idx.books.refreshed.lock().unwrap().contains(&broken_other));
        // The reader's own tenant failing: 503 for this reader, naming the tenant.
        let idx = ScopedTenants {
            ledger: FakeLedgerList(Ok(vec![mine.clone()])),
            books: books(vec![], false),
        };
        let e = box_rulebook::testing::block_on(idx.tenants_of(&me_id, now)).unwrap_err();
        assert!(e.starts_with(&format!("tenant {}:", mine.short())), "{e}");
        // The ledger list failing: 503 (never fewer of the reader's streams).
        let idx = ScopedTenants {
            ledger: FakeLedgerList(Err("down".into())),
            books: books(vec![], true),
        };
        assert!(box_rulebook::testing::block_on(idx.tenants_of(&me_id, now)).is_err());
    }

    struct Pages(Mutex<Vec<(u16, Vec<u8>)>>, Mutex<Vec<serde_json::Value>>);
    impl crate::startup::LedgerClient for Pages {
        async fn get(&self, _: &str) -> Result<(u16, Vec<u8>), String> {
            Err("unused".into())
        }
        async fn post(&self, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
            assert_eq!(path, BOX_READER_TENANTS_QUERY);
            self.1
                .lock()
                .unwrap()
                .push(serde_json::from_slice(body).unwrap());
            Ok(self.0.lock().unwrap().remove(0))
        }
    }

    // covers: FORMATS-71.158
    #[test]
    fn formats_71_158_reader_tenants_pages_until_done_and_refuses_bad_answers() {
        let me_id = pb_formats::Hash32(ID.into());
        let page = |ts: &[TenantId], next: Option<&TenantId>| {
            let mut v = serde_json::json!({"v": 1, "tenants": ts});
            if let Some(n) = next {
                v["next"] = serde_json::json!(n);
            }
            (200, serde_json::to_vec(&v).unwrap())
        };
        let run = |answers: Vec<(u16, Vec<u8>)>| {
            let p = Arc::new(Pages(Mutex::new(answers), Mutex::new(Vec::new())));
            let r = box_rulebook::testing::block_on(
                LedgerReaderTenants(p.clone()).tenants_naming(&me_id),
            );
            let asked = p.1.lock().unwrap().clone();
            (r, asked)
        };
        let (r, asked) = run(vec![
            page(&[tenant(1), tenant(2)], Some(&tenant(2))),
            page(&[tenant(3)], None),
        ]);
        assert_eq!(r.unwrap(), vec![tenant(1), tenant(2), tenant(3)]);
        assert_eq!(asked[0]["identity"], serde_json::json!(ID));
        assert!(asked[0].get("after").is_none());
        assert_eq!(asked[1]["after"], serde_json::json!(tenant(2)));
        assert_eq!(asked[1]["limit"], serde_json::json!(500));
        assert!(
            run(vec![
                page(&[tenant(1)], Some(&tenant(1))),
                page(&[], Some(&tenant(1)))
            ])
            .0
            .is_err(),
            "cursor stuck"
        );
        assert!(run(vec![(500, vec![])]).0.is_err());
        assert!(
            run(vec![(200, br#"{"v":1,"tenants":[],"extra":1}"#.to_vec())])
                .0
                .is_err()
        );
        assert!(
            run(vec![(200, br#"{"v":1,"tenants":["nothex"]}"#.to_vec())])
                .0
                .is_err()
        );
    }
}
