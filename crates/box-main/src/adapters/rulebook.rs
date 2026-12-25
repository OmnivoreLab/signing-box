//! box-rulebook ports.
//!
//! Owner: caphub-box-rulebook-3b. See [`super`] for the rules.
//!
//! Duties (box-main acceptance list, STATUS.md):
//! - StatementVerifier: ReplayClaimed, `verify_live_claimed`, `release_claimed`; `Env::append_key(file, accepted, claimed,
//!   now)`; `TrustedNow` at every call site (create/append identity and key, `RuleBookService::refresh` and `submit`).
//! - TenantKms/TenantCipher get `mode_a_arns()` from `config.rulebook_mode_a_kms_arns`. KMS key ARNs only.
//!   AccessDenied/KeyState → Settings; IncorrectKey/InvalidCiphertext → Rejected.
//! - No-head rule: a head without `rulebook_kms_key_arn` is never a match. Mode C then gets RuleBookUnavailable plus an
//!   alarm, with no KMS call.
//!
//! This file: the signing bucket ([`SigningStore`]), the box's own ledger records ([`LedgerHeads`], [`Writer`]),
//! record-key pins and box signatures ([`PinStore`], [`FileKeys`]) and the release log ([`Switches`]).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use box_aws::client::{Endpoint, Session};
use box_aws::http::{AwsHttp, CallError, TransportError};
use box_aws::s3::{EntryKind, PageMarker, S3};
use box_records::{verify_box_file_payload, verify_record, PinVerifier, RecordError};
use box_rulebook::envelope::{DataKey, TenantKms};
use box_rulebook::ports::{
    BoxKeys, CipherError, KmsReceipt, LedgerReader, LedgerView, ObjectStore, ObjectVersion,
    PutOutcome, RecordWriter, RecordedStop, StatementVerifier, StoreError, SwitchReader,
    WriteError,
};
use pb_formats::api::StatementRefusal;
use pb_formats::api::{
    BoxHeadsQuery, BoxHeadsResponse, BoxPinsQuery, BoxPinsResponse, HeadOwner, HeadQuery,
    RecordSigner, SignedEntry,
};
use pb_formats::identity::IdentityRecordFile;
use pb_formats::record::{BoxFileSignature, BoxRecord, KmsOp, PinnedRecordKey, RecordBody};
use pb_formats::releaselog::SwitchScope;
use pb_formats::statement::{SignedStatement, StatementBody};
use pb_formats::time::TrustedNow;
use pb_formats::{Hash32, IdentityId, TenantId, UnixMillis, FORMAT_VERSION};

use crate::startup::LedgerClient;

pub const BOX_HEADS_QUERY: &str = "/v1/box-heads/query";
pub const BOX_PINS_QUERY: &str = "/v1/box-pins/query";

/// Largest stored chain file read (identity, key and rule-book files are small canonical JSON).
pub const MAX_FILE_BYTES: usize = 1 << 20;
/// Most pins kept for a boot (one per box version that ever signed; far fewer in practice).
pub const MAX_PINS: usize = 1024;

fn s3_error(e: &CallError) -> StoreError {
    StoreError(match e {
        CallError::Aws(a) => format!("S3 HTTP {} {}", a.status, a.code),
        CallError::Transport(TransportError::NotSent(_)) => "S3 request not sent".into(),
        CallError::Transport(TransportError::MaybeSent(_)) => "S3 gave no answer".into(),
        CallError::Transport(TransportError::TooLarge { .. }) => "S3 reply too large".into(),
        CallError::Malformed { .. } => "malformed S3 reply".into(),
        CallError::Sign(_) => "S3 request refused locally".into(),
    })
}

fn is_status(e: &CallError, status: u16) -> bool {
    matches!(e, CallError::Aws(a) if a.status == status)
}

// ---------------------------------------------------------------------------------------------------------------------
// The signing bucket.

tokio::task_local! {
    /// The newest S3 `Date` seen by [`SigningStore`] calls made inside [`with_s3_date`].
    static S3_DATE: std::cell::Cell<Option<i64>>;
}

/// Runs `f` and returns the newest `Date` of the S3 answers it received (`None` if none had one): the order path's
/// freshness time for a rule-book refresh (orders.rs `Refreshed::server_time_ms`). Only this call's own requests count,
/// never another task's.
pub async fn with_s3_date<F: std::future::Future>(f: F) -> (F::Output, Option<i64>) {
    S3_DATE
        .scope(std::cell::Cell::new(None), async {
            let out = f.await;
            (out, S3_DATE.with(std::cell::Cell::get))
        })
        .await
}

fn note_s3_date(ms: Option<i64>) {
    if let Some(ms) = ms {
        let _ = S3_DATE.try_with(|d| d.set(Some(d.get().map_or(ms, |o| o.max(ms)))));
    }
}

/// box-rulebook's [`ObjectStore`]: the signing account's Object Lock bucket over box-aws S3, signed with the box's own
/// session, `expected_bucket_owner` = the box's account. Every read starts from a version listing.
pub struct SigningStore<H, S> {
    pub http: Arc<H>,
    pub session: Arc<S>,
    pub endpoint: Endpoint,
    pub path_style_bucket: Option<String>,
    pub expected_bucket_owner: String,
    /// The bucket's default lock mode is COMPLIANCE (otherwise GOVERNANCE).
    pub compliance: bool,
    /// Where every retention failure is alarmed.
    pub alarms: Arc<dyn super::AlarmSink>,
}

impl SigningStore<crate::aws_http::BoxAwsHttp, crate::session::BoxSession> {
    /// The signing bucket from the image config, signed with the box's session, owned by the box's account
    /// (expected bucket owner on every request).
    pub fn from_deps(deps: &super::BoxDeps) -> Self {
        let b = deps.config.aws.signing_bucket();
        SigningStore {
            http: deps.aws.clone(),
            session: deps.session.clone(),
            endpoint: b.endpoint,
            path_style_bucket: b.path_style_bucket,
            expected_bucket_owner: deps.config.aws.account_id.clone(),
            compliance: deps.config.aws.signing_bucket_lock.mode == "COMPLIANCE",
            alarms: deps.alarms.clone(),
        }
    }
}

impl<H: AwsHttp, S: Session> SigningStore<H, S> {
    fn s3(&self) -> S3<'_, H, S> {
        S3 {
            http: &self.http,
            session: &self.session,
            endpoint: &self.endpoint,
            path_style_bucket: self.path_style_bucket.as_deref(),
            expected_bucket_owner: &self.expected_bucket_owner,
        }
    }
}

impl<H: AwsHttp, S: Session> SigningStore<H, S> {
    async fn put_if_absent_raw(&self, key: &str, bytes: &[u8]) -> Result<PutOutcome, StoreError> {
        match self
            .s3()
            .put_if_absent(key, bytes, "application/json")
            .await
        {
            Ok(p) => {
                note_s3_date(p.meta.server_time_ms);
                match p.version_id {
                    Some(version_id) if !version_id.is_empty() => {
                        Ok(PutOutcome::Created { version_id })
                    }
                    // An unversioned bucket is a settings fault: nothing could be read back by version.
                    _ => Err(StoreError("PUT answered without a version id".into())),
                }
            }
            Err(e) if is_status(&e, 412) => Ok(PutOutcome::AlreadyExists),
            // Includes an ambiguous reply: box-rulebook settles it by re-reading the key.
            Err(e) => Err(s3_error(&e)),
        }
    }

    async fn list_versions_raw(&self, prefix: &str) -> Result<Vec<ObjectVersion>, StoreError> {
        let mut out = Vec::new();
        let mut from: Option<PageMarker> = None;
        let mut seen: Vec<PageMarker> = Vec::new();
        loop {
            // box-aws refuses a directory listing whose prefix lacks a trailing '/'; box-rulebook also lists exact
            // keys (a key's stored owner, the previous key), which go to the one-key listing. Both are
            // "ListObjectVersions with this prefix", and longer keys are filtered by the caller as before.
            let s3 = self.s3();
            let page = if prefix.ends_with('/') {
                s3.list_versions_page(prefix, from.as_ref()).await
            } else {
                s3.list_key_versions_page(prefix, from.as_ref()).await
            }
            .map_err(|e| s3_error(&e))?;
            note_s3_date(page.meta.server_time_ms);
            if page.next.is_some() && page.entries.is_empty() {
                return Err(StoreError(
                    "a truncated listing page with no entries (no progress)".into(),
                ));
            }
            for e in page.entries {
                if !e.key.starts_with(prefix) {
                    return Err(StoreError("listing entry outside the prefix".into()));
                }
                out.push(ObjectVersion {
                    key: e.key,
                    version_id: e.version_id,
                    delete_marker: e.kind == EntryKind::DeleteMarker,
                    last_modified: e.last_modified_ms,
                });
            }
            match page.next {
                None => return Ok(out),
                // No progress ends the listing as a failure, never a loop.
                Some(m) if seen.contains(&m) => {
                    return Err(StoreError(
                        "the listing repeated a page marker (no progress)".into(),
                    ))
                }
                Some(m) => {
                    seen.push(m.clone());
                    from = Some(m);
                }
            }
        }
    }

    async fn get_version_raw(
        &self,
        key: &str,
        version_id: &str,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        match self.s3().get(key, Some(version_id), MAX_FILE_BYTES).await {
            Ok(o) => {
                note_s3_date(o.meta.server_time_ms);
                if o.version_id.as_deref() != Some(version_id) {
                    return Err(StoreError("S3 answered another version".into()));
                }
                Ok(Some(o.body))
            }
            // Only a missing version or key means "gone" (a stop); any other 404 is a settings fault.
            Err(CallError::Aws(a))
                if a.status == 404 && matches!(a.code.as_str(), "NoSuchVersion" | "NoSuchKey") =>
            {
                Ok(None)
            }
            Err(e) => Err(s3_error(&e)),
        }
    }

    async fn retain_until_raw(
        &self,
        key: &str,
        version_id: &str,
    ) -> Result<Option<UnixMillis>, StoreError> {
        match self.s3().get_retention(key, version_id).await {
            Ok(r) => Ok(Some(r.retain_until_ms)),
            Err(CallError::Aws(a)) if a.code == "NoSuchObjectLockConfiguration" => Ok(None),
            Err(e) => Err(s3_error(&e)),
        }
    }

    async fn extend_retention(
        &self,
        key: &str,
        version_id: &str,
        until: UnixMillis,
    ) -> Result<(), StoreError> {
        let r = if self.compliance {
            self.s3()
                .put_retention_compliance(key, version_id, until)
                .await
                .map(|_| ())
                .map_err(|e| s3_error(&e))
        } else {
            // box-aws writes COMPLIANCE only; a GOVERNANCE bucket keeps its default retention.
            Err(StoreError(
                "GOVERNANCE retention is not extended by this box".into(),
            ))
        };
        if let Err(e) = &r {
            self.alarms.alarm(
                "rulebook retention",
                &format!("retention not extended: {key} {version_id}: {}", e.0),
            );
        }
        r
    }
}

/// Every S3 failure of the signing bucket is alarmed with the call, the key and S3's own error (fixed wording, never a
/// body), so a 503 the API answers is never unexplained (e2e: AddPasskey s3_unavailable with no log line).
impl<H: AwsHttp, S: Session> SigningStore<H, S> {
    fn noted<T>(
        &self,
        op: &'static str,
        key: &str,
        r: Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        if let Err(e) = &r {
            self.alarms
                .alarm("rulebook s3", &format!("{op} {key}: {}", e.0));
        }
        r
    }
}

impl<H: AwsHttp, S: Session> ObjectStore for SigningStore<H, S> {
    async fn put_if_absent(&self, key: &str, bytes: &[u8]) -> Result<PutOutcome, StoreError> {
        let r = self.put_if_absent_raw(key, bytes).await;
        self.noted("put", key, r)
    }
    async fn list_versions(&self, prefix: &str) -> Result<Vec<ObjectVersion>, StoreError> {
        let r = self.list_versions_raw(prefix).await;
        self.noted("list", prefix, r)
    }
    async fn get_version(
        &self,
        key: &str,
        version_id: &str,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let r = self.get_version_raw(key, version_id).await;
        self.noted("get", key, r)
    }
    async fn retain_until(
        &self,
        key: &str,
        version_id: &str,
    ) -> Result<Option<UnixMillis>, StoreError> {
        let r = self.retain_until_raw(key, version_id).await;
        self.noted("get retention", key, r)
    }
    /// A retention failure is alarmed inside.
    async fn extend_retention(
        &self,
        key: &str,
        version_id: &str,
        until: UnixMillis,
    ) -> Result<(), StoreError> {
        SigningStore::extend_retention(self, key, version_id, until).await
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Record-key pins.

/// Is `pcr0` among the release report's activations (switched-off ones included)? `None` while the log isn't fresh.
pub type ActivatedFn = Box<dyn Fn(&str) -> Option<bool> + Send + Sync>;

/// Pins of record keys, verified by the box itself and kept for the boot. A pin enters only after
/// [`PinVerifier`] derived the same pin from its attestation document (chain to the AWS root, PCR0–2 activated),
/// exactly as box-records admits a page's signers. Unknown keys are asked of pb-ledger's `box-pins` query; a
/// key it does not know is refused, never trusted.
pub struct PinStore<L, P> {
    ledger: Arc<L>,
    verifier: P,
    pins: Mutex<HashMap<Hash32, PinnedRecordKey>>,
    /// Tells a stranded signer (its PCR0 absent from this boot's report) from a transient failure.
    activated: Option<ActivatedFn>,
}

impl<L: LedgerClient, P: PinVerifier> PinStore<L, P> {
    pub fn new(ledger: Arc<L>, verifier: P) -> Self {
        PinStore {
            ledger,
            verifier,
            pins: Mutex::new(HashMap::new()),
            activated: None,
        }
    }

    /// With the release report's activations, so a signer that can never verify this boot is reported stranded.
    pub fn with_activations(mut self, activated: ActivatedFn) -> Self {
        self.activated = Some(activated);
        self
    }

    /// For a refused signer whose claimed PCR0 is definitely absent from this boot's fresh report: the
    /// error carrying [`box_rulebook::STRANDED_SIGNER`]. `None` when it may be transient (or the log isn't fresh).
    pub fn stranded(&self, claimed: &PinnedRecordKey) -> Option<String> {
        let activated = self.activated.as_ref()?;
        (activated(&claimed.pcr0) == Some(false))
            .then(|| format!("{}{}", box_rulebook::STRANDED_SIGNER, claimed.pcr0))
    }

    fn cached(&self, id: &Hash32) -> Option<PinnedRecordKey> {
        self.pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .cloned()
    }

    /// Admit a signer the ledger named: `Some(pin)` only if the attestation derives exactly this pin.
    pub fn admit(
        &self,
        pinned: &PinnedRecordKey,
        attestation_document: &pb_formats::B64u,
    ) -> Option<PinnedRecordKey> {
        if let Some(known) = self.cached(&pinned.record_key_id) {
            return (known == *pinned).then_some(known);
        }
        let doc = attestation_document.decode().ok()?;
        let derived = self
            .verifier
            .pin_from_attestation(attestation_document, &pinned.record_public_key)?;
        let consistent = derived.pcr0 == pinned.pcr0
            && derived.record_key_id == pinned.record_key_id
            && derived.record_public_key == pinned.record_public_key
            && pinned.attestation_sha256 == Hash32::of(&doc)
            && pinned
                .record_public_key
                .decode()
                .is_ok_and(|k| Hash32::of(&k) == pinned.record_key_id);
        if !consistent {
            return None;
        }
        let mut m = self
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if m.len() < MAX_PINS {
            m.insert(pinned.record_key_id.clone(), pinned.clone());
        }
        Some(pinned.clone())
    }

    /// The pin for `id`: cached, else from `box-pins` and verified. `Ok(None)` = no valid pin is known.
    pub async fn pin(&self, id: &Hash32) -> Result<Option<PinnedRecordKey>, String> {
        if let Some(p) = self.cached(id) {
            return Ok(Some(p));
        }
        let query = BoxPinsQuery {
            v: FORMAT_VERSION,
            record_key_ids: vec![id.clone()],
        };
        let body = serde_json::to_vec(&query).map_err(|e| format!("encode: {e}"))?;
        let resp = match self.ledger.post(BOX_PINS_QUERY, &body).await? {
            (200, bytes) => pb_formats::canonical::from_slice_checked::<BoxPinsResponse>(&bytes)
                .map_err(|e| format!("malformed box-pins answer: {e}"))?,
            (status, _) => return Err(format!("box-pins query answered HTTP {status}")),
        };
        let [answer] = <[Option<RecordSigner>; 1]>::try_from(resp.signers)
            .map_err(|_| "box-pins answered another number of signers".to_string())?;
        let Some(s) = answer.filter(|s| s.pinned.record_key_id == *id) else {
            return Ok(None);
        };
        match self.admit(&s.pinned, &s.attestation_document) {
            Some(pin) => Ok(Some(pin)),
            // A signer this boot can never verify is reported stranded, not retried as unknown.
            None => self.stranded(&s.pinned).map_or(Ok(None), Err),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Box keys: proof records and chain-file signatures.

/// What [`FileKeys`] asks of the release log.
pub trait FileCounts: Send + Sync {
    /// Does a box-file signature by `pcr0` count for a file stored at `stored_at`? `None` while the log is not fresh.
    fn box_file_counts(&self, pcr0: &str, stored_at: UnixMillis) -> Option<bool>;
}

impl FileCounts for box_freshness::follower::ReleaseLogFollower {
    fn box_file_counts(&self, pcr0: &str, stored_at: UnixMillis) -> Option<bool> {
        box_freshness::follower::ReleaseLogFollower::box_file_counts(self, pcr0, stored_at)
    }
}

/// What [`FileKeys`] signs with: the recorder's record key (box-records refuses anything but an unsigned chain file).
pub trait FileSigner: Send + Sync {
    fn sign_box_file_payload(&self, unsigned: &[u8]) -> Result<BoxFileSignature, RecordError>;
}

impl FileSigner for super::BoxRecorder {
    fn sign_box_file_payload(&self, unsigned: &[u8]) -> Result<BoxFileSignature, RecordError> {
        box_records::Recorder::sign_box_file_payload(self, unsigned)
    }
}

/// box-rulebook's [`BoxKeys`]: signs with this boot's record key; verifies under pins the box verified itself.
pub struct FileKeys<R, L, P, F> {
    pub signer: Arc<R>,
    pub pins: Arc<PinStore<L, P>>,
    pub log: Arc<F>,
}

impl<R: FileSigner, L: LedgerClient, P: PinVerifier, F: FileCounts> BoxKeys
    for FileKeys<R, L, P, F>
{
    /// Synchronous: only pins already verified this boot (from heads, pins or orders answers). An unknown signer is
    /// refused (box-rulebook refuses the record, never trusts it).
    fn verify_record(&self, record: &BoxRecord) -> Result<(), String> {
        let pin = self
            .pins
            .cached(&record.record_key_id)
            .ok_or("the record's signer has no verified pin yet")?;
        verify_record(record, &pin).map_err(|e| e.to_string())
    }

    fn sign_file(&self, unsigned: &[u8]) -> Result<BoxFileSignature, String> {
        self.signer
            .sign_box_file_payload(unsigned)
            .map_err(|e| format!("{e:?}"))
    }

    /// `Ok(false)` only for a definite fault of the file (bad signature, or a version not counting at `stored_at`);
    /// `Err` when it cannot be judged now (no pin known yet, ledger or release log unavailable).
    async fn verify_file(
        &self,
        signing_bytes: &[u8],
        signature: &BoxFileSignature,
        stored_at: UnixMillis,
    ) -> Result<bool, String> {
        let Some(pin) = self.pins.pin(&signature.record_key_id).await? else {
            return Err("no verified pin for the file's signer (refused, retried)".into());
        };
        if verify_box_file_payload(signing_bytes, signature, &pin).is_err() {
            return Ok(false);
        }
        self.log
            .box_file_counts(&pin.pcr0, stored_at)
            .ok_or_else(|| "release log not fresh".to_string())
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The box's own ledger records.

/// box-rulebook's [`RecordWriter`] over the recorder.
pub struct Writer(pub Arc<super::BoxRecorder>);

/// How a recorder outcome maps to box-rulebook's: queued must-keep records land later and are not resent.
fn write_outcome(r: Result<(), RecordError>) -> Result<(), WriteError> {
    match r {
        Ok(()) => Ok(()),
        Err(e) if e.is_queued() => Err(WriteError::Queued),
        // Signed, but final: it will never land; box-rulebook writes a fresh record later where one must land.
        Err(e @ RecordError::Ledger { .. }) => Err(WriteError::Dropped(format!("{e:?}"))),
        // Nothing was signed.
        Err(e) => Err(WriteError::Failed(format!("{e:?}"))),
    }
}

impl RecordWriter for Writer {
    async fn write(
        &self,
        tenant: Option<&TenantId>,
        identity: Option<&IdentityId>,
        body: RecordBody,
    ) -> Result<(), WriteError> {
        write_outcome(
            self.0
                .commit(tenant.cloned(), identity.cloned(), body)
                .await
                .map(|_| ()),
        )
    }
}

/// box-rulebook's [`LedgerReader`] over pb-ledger's `box-heads` query. Every returned record is re-verified under a
/// pin the box verified itself, and must belong to the queried stream and chain; anything else fails the read. The
/// enforced version and its key come only from the newest keyed `EnforcingVersion` the ledger returns, so
/// nothing depends on what this boot has seen.
pub struct LedgerHeads<L, P> {
    pub ledger: Arc<L>,
    pub pins: Arc<PinStore<L, P>>,
    /// This box's own record key: an enforcing record signed by any other key is re-attested at
    /// adoption. `None`: unknown (never re-attests).
    pub own_record_key: Option<Hash32>,
}

impl<L: LedgerClient, P: PinVerifier> LedgerHeads<L, P> {
    pub fn new(ledger: Arc<L>, pins: Arc<PinStore<L, P>>) -> Self {
        LedgerHeads {
            ledger,
            pins,
            own_record_key: None,
        }
    }

    /// Sets this box's record key, so `view` can tell an enforcing record another box signed.
    pub fn with_own_record_key(mut self, key: Hash32) -> Self {
        self.own_record_key = Some(key);
        self
    }

    fn checked<'a>(&self, e: &'a SignedEntry, owner: &HeadOwner) -> Result<&'a BoxRecord, String> {
        let Some(pin) = self.pins.admit(&e.pinned, &e.attestation_document) else {
            // Signed by a box version absent from this boot's report: stranded, not transient.
            return Err(self
                .pins
                .stranded(&e.pinned)
                .unwrap_or_else(|| "a head record's signer does not verify".into()));
        };
        verify_record(&e.record, &pin)
            .map_err(|e| format!("a head record does not verify: {e}"))?;
        let in_stream = match owner {
            HeadOwner::Tenant(t) => e.record.tenant.as_ref() == Some(t),
            HeadOwner::Identity(i) => e.record.identity.as_ref() == Some(i),
        };
        if !in_stream {
            return Err("a head record from another stream".into());
        }
        Ok(&e.record)
    }
}

impl<L: LedgerClient, P: PinVerifier> LedgerHeads<L, P> {
    /// The tenant's newest keyed `EnforcingVersion` record as the ledger returns it, re-verified under a pin
    /// the box verified itself and checked to be this tenant's (GET /v1/tenants/{tenant}/enforced). `Ok(None)`: none.
    pub async fn enforcing_record(&self, tenant: &Hash32) -> Result<Option<BoxRecord>, String> {
        let owner = HeadOwner::Tenant(tenant.clone());
        let query = BoxHeadsQuery {
            v: FORMAT_VERSION,
            heads: vec![HeadQuery {
                chain: "rulebook".into(),
                id: tenant.clone(),
                owner: owner.clone(),
            }],
        };
        let body = serde_json::to_vec(&query).map_err(|e| format!("encode: {e}"))?;
        let resp = match self.ledger.post(BOX_HEADS_QUERY, &body).await? {
            (200, bytes) => pb_formats::canonical::from_slice_checked::<BoxHeadsResponse>(&bytes)
                .map_err(|e| format!("malformed box-heads answer: {e}"))?,
            (status, _) => return Err(format!("box-heads query answered HTTP {status}")),
        };
        let [result] = <[_; 1]>::try_from(resp.results)
            .map_err(|_| "box-heads answered another number of results".to_string())?;
        let Some(e) = result.and_then(|r| r.enforcing) else {
            return Ok(None);
        };
        let rec = self.checked(&e, &owner)?;
        match &rec.body {
            RecordBody::EnforcingVersion {
                tenant: t,
                version,
                rulebook_kms_key_arn: Some(_),
                ..
            } if t == tenant && *version == e.seq => Ok(Some(rec.clone())),
            _ => Err("the enforcing entry is not a keyed EnforcingVersion of this tenant".into()),
        }
    }
}

/// The head a record names for `(chain, id)`, if it is a head record of that chain.
fn head_of(body: &RecordBody, chain: &str, id: &Hash32) -> Option<u64> {
    match body {
        RecordBody::StatementAccepted { head: Some(h), .. } if h.chain == chain && h.id == *id => {
            Some(h.seq)
        }
        RecordBody::EnforcingVersion {
            tenant, version, ..
        } if chain == "rulebook" && tenant == id => Some(*version),
        _ => None,
    }
}

impl<L: LedgerClient, P: PinVerifier> LedgerReader for LedgerHeads<L, P> {
    async fn view(
        &self,
        chain: &str,
        id: &Hash32,
        owner: &HeadOwner,
    ) -> Result<LedgerView, String> {
        let query = BoxHeadsQuery {
            v: FORMAT_VERSION,
            heads: vec![HeadQuery {
                chain: chain.to_string(),
                id: id.clone(),
                owner: owner.clone(),
            }],
        };
        let body = serde_json::to_vec(&query).map_err(|e| format!("encode: {e}"))?;
        let resp = match self.ledger.post(BOX_HEADS_QUERY, &body).await? {
            (200, bytes) => pb_formats::canonical::from_slice_checked::<BoxHeadsResponse>(&bytes)
                .map_err(|e| format!("malformed box-heads answer: {e}"))?,
            (status, _) => return Err(format!("box-heads query answered HTTP {status}")),
        };
        let [result] = <[_; 1]>::try_from(resp.results)
            .map_err(|_| "box-heads answered another number of results".to_string())?;
        let mut view = LedgerView::default();
        let Some(r) = result else {
            // No head and no stop (or a wrong owner, indistinguishable on purpose).
            return Ok(view);
        };
        if r.chain != chain || r.id != *id {
            return Err("box-heads answered another chain".into());
        }
        if let Some(e) = &r.head {
            let rec = self.checked(e, owner)?;
            let seq = head_of(&rec.body, chain, id)
                .ok_or("the head entry is not a head of this chain")?;
            if seq != e.seq {
                return Err("the head entry's seq differs from its record".into());
            }
            view.head = Some(seq);
        }
        // The newest EnforcingVersion that carries its key; none = the no-head rule (box-rulebook).
        if let Some(e) = &r.enforcing {
            let rec = self.checked(e, owner)?;
            match &rec.body {
                RecordBody::EnforcingVersion {
                    tenant,
                    version,
                    rulebook_hash,
                    rulebook_kms_key_arn: Some(arn),
                } if chain == "rulebook" && tenant == id && *version == e.seq => {
                    // An enforcing entry implies a head at least as new (QA): anything else could hide a rollback.
                    if view.head.is_none_or(|h| h < *version) {
                        return Err(
                            "the enforcing entry is newer than the head, or has none".into()
                        );
                    }
                    view.enforced = Some((*version, rulebook_hash.clone()));
                    view.enforced_key_arn = Some(arn.clone());
                    view.enforced_by_other_key = self
                        .own_record_key
                        .as_ref()
                        .is_some_and(|own| *own != rec.record_key_id);
                }
                _ => {
                    return Err(
                        "the enforcing entry is not a keyed EnforcingVersion of this tenant".into(),
                    )
                }
            }
        }
        if let Some(e) = &r.stop {
            let rec = self.checked(e, owner)?;
            view.stop = Some(match &rec.body {
                RecordBody::TenantStopped {
                    tenant,
                    reason,
                    log_seq,
                    ..
                } if chain == "rulebook" && tenant == id => RecordedStop {
                    reason: *reason,
                    log_seq: *log_seq,
                },
                RecordBody::ChainStopped {
                    head,
                    reason,
                    log_seq,
                } if head.chain == chain && head.id == *id => RecordedStop {
                    reason: *reason,
                    log_seq: *log_seq,
                },
                _ => return Err("the stop entry is not a stop of this chain".into()),
            });
        }
        Ok(view)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The release log.

/// What [`Switches`] reads: a fresh read now, and on_switch history.
pub trait FreshLog: Send + Sync {
    /// A read made at this call: the head seq once it reached the end, `None` if it did not.
    fn refresh_now(&self) -> impl std::future::Future<Output = Option<u64>> + Send;
    fn on_switch_after(&self, scope: &SwitchScope, after_seq: u64) -> bool;
}

/// box-rulebook's [`SwitchReader`]: `latest_seq` is a FRESH read (never a cached head).
pub struct Switches<F>(pub Arc<F>);

impl<F: FreshLog> SwitchReader for Switches<F> {
    async fn latest_seq(&self) -> Result<u64, String> {
        self.0
            .refresh_now()
            .await
            .ok_or_else(|| "release log not fresh".to_string())
    }
    async fn on_switch_after(&self, scope: &SwitchScope, after_seq: u64) -> Result<bool, String> {
        // A fresh read first: an on_switch that just landed must clear the stop it names.
        self.latest_seq().await?;
        Ok(self.0.on_switch_after(scope, after_seq))
    }
}

/// The mode A list from the image: every rule-book key ARN, oldest first, the last the encrypt key.
pub fn mode_a_arns(config: &crate::config::BoxConfig) -> Vec<String> {
    config.rulebook_mode_a_kms_arns.clone()
}

/// box-rulebook's `mode_c_rulebook_keys`: keys host → that tenant's rule-book key ARN, from the image.
/// Empty in this version, so every mode C envelope fails closed (configured nowhere: an object fault, no KMS call).
pub fn mode_c_keys(config: &crate::config::BoxConfig) -> BTreeMap<String, String> {
    config
        .rulebook_mode_c_keys
        .iter()
        .map(|m| (m.keys_host.clone(), m.kms_key_arn.clone()))
        .collect()
}

/// The release log as box-main reads it: the follower plus the public release-log bucket (operations account,
/// unsigned reads).
pub struct LiveLog<H> {
    pub follower: Arc<box_freshness::follower::ReleaseLogFollower>,
    pub http: Arc<H>,
    pub endpoint: Endpoint,
    pub path_style_bucket: Option<String>,
    pub expected_bucket_owner: String,
}

impl LiveLog<crate::aws_http::BoxAwsHttp> {
    /// The release-log bucket from the image config, owned by the operations account.
    pub fn from_deps(deps: &super::BoxDeps) -> Self {
        let b = deps.config.aws.release_log_bucket();
        LiveLog {
            follower: deps.release_log.clone(),
            http: deps.aws.clone(),
            endpoint: b.endpoint,
            path_style_bucket: b.path_style_bucket,
            expected_bucket_owner: deps.config.aws.operations_account_id.clone(),
        }
    }
}

impl<H: AwsHttp> LiveLog<H> {
    pub fn store(&self) -> crate::release_store::ReleaseLogStore<'_, H> {
        crate::release_store::ReleaseLogStore {
            s3: box_aws::s3::PublicS3 {
                http: &*self.http,
                endpoint: &self.endpoint,
                path_style_bucket: self.path_style_bucket.as_deref(),
                expected_bucket_owner: &self.expected_bucket_owner,
            },
        }
    }
}

impl<H: AwsHttp> FreshLog for LiveLog<H> {
    async fn refresh_now(&self) -> Option<u64> {
        self.follower.refresh_now(&self.store()).await
    }
    fn on_switch_after(&self, scope: &SwitchScope, after_seq: u64) -> bool {
        self.follower.on_switch_after(scope, after_seq)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Passkeys: box-rulebook's StatementVerifier over keys-passkeys.

/// keys-passkeys' box-signature check on chain files, answered from box-rulebook's verdicts (exact payload and signature only).
struct Verdicts<'a>(&'a box_rulebook::ports::BoxVerdicts);

impl keys_passkeys::BoxSignatureCheck for Verdicts<'_> {
    fn verified(&self, payload: &[u8], signature: &BoxFileSignature) -> bool {
        self.0.verified(payload, signature)
    }
}

/// A keys-passkeys refusal as the contract's statement refusal; an API-level error (e.g. the replay check
/// unavailable) refuses as `Internal`, never as a pass.
fn refusal(r: &keys_passkeys::Refusal) -> StatementRefusal {
    r.to_api().unwrap_or(StatementRefusal::Internal)
}

/// box-rulebook's [`StatementVerifier`] over keys-passkeys, sharing the box's one passkey config and replay state
/// ([`super::passkeys::Passkeys`]) and keys-intake's claims ([`super::intake::BoxReplayClaims`]).
pub struct Statements<S, C> {
    pub passkeys: Arc<super::passkeys::Passkeys<S>>,
    pub claims: Arc<C>,
    /// The measured box-config's canary identities (no PB registration) and the served keys host.
    pub canaries: Vec<keys_passkeys::identity::ConfigIdentity>,
    pub served_keys_host: String,
    /// Where a live check that can't be judged now (the replay state not ready, the ledger unreachable) is alarmed.
    pub alarms: Option<Arc<dyn super::AlarmSink>>,
}

impl<S, C> Statements<S, C> {
    /// keys-passkeys' refusal for a live check: a decided refusal, or (an API-level answer, e.g.
    /// `ReplayCheckUnavailable`) a 503 the caller retries, alarmed, never `refused{Internal}`.
    fn live(&self, r: &keys_passkeys::Refusal) -> box_rulebook::ports::LiveRefusal {
        match r.to_api() {
            Ok(refusal) => box_rulebook::ports::LiveRefusal::Refused(refusal),
            Err(code) => {
                if let Some(a) = &self.alarms {
                    a.alarm(
                        "rulebook live statement check",
                        &format!("can't judge now: {code:?}"),
                    );
                }
                box_rulebook::ports::LiveRefusal::Unavailable(format!(
                    "statement check unavailable: {code:?}"
                ))
            }
        }
    }
}

/// A pre-taken claim backs exactly one statement, of exactly its identity.
fn claim_names(
    claimed: &super::intake::StatementClaim,
    signed: &SignedStatement,
) -> Result<(), StatementRefusal> {
    let hash = signed
        .statement
        .hash()
        .map_err(|_| StatementRefusal::Internal)?;
    if claimed.statement_hash() != &hash || claimed.identity() != &signed.statement.identity {
        return Err(StatementRefusal::NonceReused);
    }
    Ok(())
}

impl Statements<super::BoxRecorder, super::intake::BoxReplayClaims<super::BoxRecorder>> {
    /// Both replay paths over the box's one replay state (the recorder): keys-passkeys' nonces for statements
    /// claimed here, keys-intake's claims for apply-path statements (QA: never two replay domains).
    pub fn from_deps(
        passkeys: Arc<super::passkeys::Passkeys<super::BoxRecorder>>,
        deps: &super::BoxDeps,
    ) -> Self {
        Statements {
            passkeys,
            claims: Arc::new(super::intake::BoxReplayClaims::from_deps(deps)),
            canaries: deps
                .config
                .canary_identities
                .iter()
                .map(|c| keys_passkeys::identity::ConfigIdentity {
                    identity: c.identity.clone(),
                    cose_public_key: c.cose_public_key.clone(),
                })
                .collect(),
            served_keys_host: deps.config.served_keys_host.clone(),
            // Throttled: every statement hits this for ~5 min after each start (replay_open), and anyone holding a
            // signed statement could otherwise flood the alarm log (3b-5 follow-up security MEDIUM).
            alarms: Some(Arc::new(super::ThrottledAlarms::new(
                deps.alarms.clone(),
                super::ALARM_THROTTLE,
            ))),
        }
    }
}

/// Passkey bodies change identities and go through keys-passkeys' own write path, never here.
fn not_a_passkey_body(signed: &SignedStatement) -> Result<(), StatementRefusal> {
    match signed.statement.body {
        StatementBody::AddPasskey { .. } | StatementBody::RemovePasskey { .. } => {
            Err(StatementRefusal::NotAllowedForIdentity)
        }
        _ => Ok(()),
    }
}

impl<S, C> StatementVerifier for Statements<S, C>
where
    S: Send + Sync,
    super::passkeys::BoxNonceLedger<S>: keys_passkeys::NonceLedger,
    C: keys_intake::ports::ReplayClaims<Claimed = super::intake::StatementClaim> + Send + Sync,
{
    type Chain = keys_passkeys::IdentityChain;
    type IdentityWrite = keys_passkeys::Transition;
    type ReplayClaimed = super::intake::StatementClaim;

    fn config_identity(
        &self,
        identity: &IdentityId,
    ) -> Option<Result<(Self::Chain, pb_formats::identity::IdentityRecord), StatementRefusal>> {
        if !self.canaries.iter().any(|c| &c.identity == identity) {
            return None;
        }
        Some(
            keys_passkeys::IdentityChain::from_config(
                self.passkeys.config(),
                &self.canaries,
                identity,
                &self.served_keys_host,
            )
            .map(|chain| {
                let record = chain.newest().clone();
                (chain, record)
            })
            .map_err(|r| refusal(&r)),
        )
    }

    fn verify_identity_chain(
        &self,
        files: &[IdentityRecordFile],
        box_signed: &box_rulebook::ports::BoxVerdicts,
    ) -> Result<Self::Chain, (u64, StatementRefusal)> {
        keys_passkeys::IdentityChain::verify(self.passkeys.config(), files, &Verdicts(box_signed))
            .map_err(|e| (e.seq, refusal(&e.refusal)))
    }

    fn identity_write_parts<'a>(
        &self,
        write: &'a keys_passkeys::Transition,
    ) -> (&'a IdentityRecordFile, &'a RecordBody) {
        (write.file(), write.accepted())
    }

    fn identity_write_statement<'a>(
        &self,
        write: &'a keys_passkeys::Transition,
    ) -> Option<&'a SignedStatement> {
        match &write.file().proof {
            pb_formats::identity::IdentityProof::Statement { signed, .. } => Some(signed),
            _ => None,
        }
    }

    fn verify_identity_append(
        &self,
        prefix: &[IdentityRecordFile],
        box_signed: &box_rulebook::ports::BoxVerdicts,
        write: &keys_passkeys::Transition,
    ) -> Result<(), StatementRefusal> {
        let cfg = self.passkeys.config();
        if prefix.is_empty() {
            return keys_passkeys::IdentityChain::first(cfg, write)
                .map(|_| ())
                .map_err(|e| refusal(&e.refusal));
        }
        let mut chain = keys_passkeys::IdentityChain::verify(cfg, prefix, &Verdicts(box_signed))
            .map_err(|e| refusal(&e.refusal))?;
        chain.extend(cfg, write).map_err(|e| refusal(&e.refusal))
    }

    /// Verifies a signed statement in full, with the replay claim taken last (rule-book approvals and ConnectKey).
    fn verify_live(
        &self,
        signed: &SignedStatement,
        chain: &Self::Chain,
        now: TrustedNow,
    ) -> Result<(), box_rulebook::ports::LiveRefusal> {
        not_a_passkey_body(signed)?;
        let policy =
            |_: &pb_formats::identity::IdentityRecord, _: &pb_formats::statement::Statement| Ok(());
        keys_passkeys::verify_statement(
            self.passkeys.config(),
            signed,
            None,
            Some(chain),
            now,
            self.passkeys.nonces(),
            &policy,
        )
        .map(|_| ())
        .map_err(|r| self.live(&r))
    }

    /// Verifies a signed statement without claiming: `claimed` (keys-intake's, taken before any KMS work) must name exactly this
    /// statement and its identity.
    fn verify_live_claimed(
        &self,
        signed: &SignedStatement,
        chain: &Self::Chain,
        now: TrustedNow,
        claimed: &super::intake::StatementClaim,
    ) -> Result<(), box_rulebook::ports::LiveRefusal> {
        not_a_passkey_body(signed)?;
        claim_names(claimed, signed)?;
        keys_passkeys::verify_statement_preflight(self.passkeys.config(), signed, chain, now)
            .map(|_| ())
            .map_err(|r| self.live(&r))
    }

    fn release_claimed(&self, claimed: super::intake::StatementClaim) {
        keys_intake::ports::ReplayClaims::release(&*self.claims, claimed);
    }

    fn verify_stored(
        &self,
        signed: &SignedStatement,
        signer: &pb_formats::identity::IdentityRecord,
    ) -> Result<(), StatementRefusal> {
        keys_passkeys::verify_statement_signature(self.passkeys.config(), signed, signer)
            .map(|_| ())
            .map_err(|r| refusal(&r))
    }

    fn release(&self, signed: &SignedStatement) {
        if let Ok(h) = signed.statement.hash() {
            keys_passkeys::NonceLedger::release(
                self.passkeys.nonces(),
                &signed.statement.identity,
                &h,
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// box-rulebook's verified store, as keys-passkeys and keys-intake read it.

/// A stopped chain (recorded stop) is definite; anything else could not be read or verified now.
fn store_error(e: box_rulebook::RuleBookError) -> super::intake::StoreError {
    match e {
        box_rulebook::RuleBookError::RecordChainBroken { .. }
        | box_rulebook::RuleBookError::TenantStopped { .. } => super::intake::StoreError::Stopped,
        other => super::intake::StoreError::Unavailable(format!("{other:?}")),
    }
}

/// box-rulebook's service (its one `Env`) behind keys-passkeys' [`super::passkeys::OwnerChains`] and keys-intake's
/// [`super::intake::StoredKeys`]: chains read from S3, every file's box signature checked and every transition
/// verified (keys-passkeys `IdentityChain::verify`). A stopped, broken or unreadable chain is `Err` (both callers fail
/// closed).
pub struct VerifiedStore<E>(pub Arc<E>, pub Arc<KeyRecordAlarms>);

/// box-rulebook's refusal of a key chain whose seq 1 has more than one S3 entry (a second version or a delete
/// marker): which stream holds the owner's records is unknown, so the key stays unusable. Its one constant.
pub use box_rulebook::records::KEY_SEQ1_AMBIGUOUS;
/// The alarm's source.
pub const KEY_RECORD_ALARM: &str = "key record (high)";

/// Raises the otherwise silent case: a key whose seq 1 record is ambiguous is alarmed, naming the record,
/// once per key per boot; the key stays unusable (the lookup still fails, `Unavailable`).
#[derive(Default)]
pub struct KeyRecordAlarms {
    sink: Option<Arc<dyn super::AlarmSink>>,
    seen: Mutex<std::collections::HashSet<String>>,
}

impl KeyRecordAlarms {
    pub fn new(sink: Arc<dyn super::AlarmSink>) -> Self {
        KeyRecordAlarms {
            sink: Some(sink),
            seen: Mutex::default(),
        }
    }

    /// `stored_key_owner`'s answer for `key_ref`, mapped as before (`store_error`), with the alarm on the way.
    pub fn owner(
        &self,
        key_ref: &pb_formats::KeyRef,
        r: Result<Option<IdentityId>, box_rulebook::RuleBookError>,
    ) -> Result<Option<IdentityId>, super::intake::StoreError> {
        use box_rulebook::RuleBookError as E;
        if matches!(&r, Err(E::InvalidRecord(m)) if m == KEY_SEQ1_AMBIGUOUS) {
            let record =
                box_rulebook::records::key_of::<pb_formats::keys::KeyRecordFile>(key_ref, 1);
            let new = self
                .seen
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(record.clone());
            if let (true, Some(sink)) = (new, &self.sink) {
                sink.alarm(
                    KEY_RECORD_ALARM,
                    &format!(
                        "{record} has a second version or a delete marker: the key is unusable \
                         (no order, no key check) until it is cleared"
                    ),
                );
            }
        }
        r.map_err(store_error)
    }
}

impl<S, C, V, B, L, W, X> super::passkeys::OwnerChains
    for VerifiedStore<box_rulebook::RuleBooks<S, C, V, B, L, W, X>>
where
    S: ObjectStore,
    C: box_rulebook::ports::TenantCipher,
    V: StatementVerifier<Chain = keys_passkeys::IdentityChain>,
    B: BoxKeys,
    L: LedgerReader,
    W: RecordWriter,
    X: SwitchReader,
{
    async fn verified_chain(
        &self,
        owner: &IdentityId,
    ) -> Result<Option<keys_passkeys::IdentityChain>, String> {
        self.0
            .env()
            .identity_chain_verified(owner)
            .await
            .map(|(_, chain)| chain)
            .map_err(|e| format!("{e:?}"))
    }
}

impl<S, C, V, B, L, W, X> super::intake::StoredKeys
    for VerifiedStore<box_rulebook::RuleBooks<S, C, V, B, L, W, X>>
where
    S: ObjectStore,
    C: box_rulebook::ports::TenantCipher,
    V: StatementVerifier,
    B: BoxKeys,
    L: LedgerReader,
    W: RecordWriter,
    X: SwitchReader,
{
    async fn stored(
        &self,
        key_ref: &pb_formats::KeyRef,
    ) -> Result<Option<keys_intake::ports::StoredKey>, super::intake::StoreError> {
        let env = self.0.env();
        let Some(owner) = self.1.owner(key_ref, env.stored_key_owner(key_ref).await)? else {
            // No readable seq 1: `None` only if nothing at all is stored under the key.
            let prefix =
                box_rulebook::records::prefix_of::<pb_formats::keys::KeyRecordFile>(key_ref);
            let any = env
                .store
                .list_versions(&prefix)
                .await
                .map_err(|e| super::intake::StoreError::Unavailable(e.0))?;
            return if any.is_empty() {
                Ok(None)
            } else {
                Err(super::intake::StoreError::Unavailable(
                    "the key chain's first record is missing or unreadable".into(),
                ))
            };
        };
        let chain = env.key_chain(key_ref, &owner).await.map_err(store_error)?;
        let newest = chain.last().ok_or_else(|| {
            super::intake::StoreError::Unavailable("the key chain is empty".into())
        })?;
        Ok(Some(keys_intake::ports::StoredKey {
            status: newest.record.status.clone(),
            owner: newest.record.owner.clone(),
        }))
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Rule-book keys: box-rulebook's TenantKms (its EnvelopeCipher is the TenantCipher).

/// The key check before every use: template policy and tags, no grants. `Err` is a settings
/// fault: refused, retried and alarmed, never a stop.
pub trait KeyCheck: Send + Sync {
    fn check(&self, key_arn: &str) -> impl std::future::Future<Output = Result<(), String>> + Send;
}

/// [`KeyCheck`] over box-awsrules' `check_rulebook_key`, once per listed key (the image's expectations with that
/// key's ARN), against the release view at the time of the check.
pub struct AwsRulesKeyCheck<P, V> {
    pub port: Arc<P>,
    pub expectations: box_awsrules::check::Expectations,
    /// The release view now (box-freshness); `None` while not fresh refuses the use.
    pub view: V,
}

impl<P, V> KeyCheck for AwsRulesKeyCheck<P, V>
where
    P: box_awsrules::check::AwsReadPort,
    V: Fn() -> Option<box_awsrules::check::ReleaseView> + Send + Sync,
{
    async fn check(&self, key_arn: &str) -> Result<(), String> {
        let view = (self.view)().ok_or("release log not fresh")?;
        let exp = box_awsrules::check::Expectations {
            rulebook_key_arn: key_arn.to_string(),
            ..self.expectations.clone()
        };
        box_awsrules::check::check_rulebook_key(&*self.port, &exp, &view)
            .await
            .map(|_| ())
            .map_err(|r| format!("{r:?}"))
    }
}

/// A KMS failure as box-rulebook's cipher error, with its receipt when AWS may have been reached
/// (an empty request id records a lost answer).
fn kms_failure(op: KmsOp, nonce: &str, f: box_attest_seal::seal::KmsFailure) -> CipherError {
    use box_attest_seal::seal::KmsReach;
    let receipts = match f.reach {
        KmsReach::NotReached => vec![],
        KmsReach::Answered | KmsReach::MaybeReached => vec![KmsReceipt {
            op,
            aws_request_id: f.request_id.clone().unwrap_or_default(),
            client_nonce: nonce.to_string(),
        }],
    };
    let detail = format!(
        "{}: {}",
        f.code.as_deref().unwrap_or("no answer"),
        f.message
    );
    let e = match (f.reach, f.code.as_deref()) {
        // Faults of the stored object.
        (KmsReach::Answered, Some("IncorrectKeyException" | "InvalidCiphertextException")) => {
            CipherError::rejected(detail)
        }
        // Access and settings faults: never a stop.
        (
            KmsReach::Answered,
            Some(
                "AccessDeniedException"
                | "KMSInvalidStateException"
                | "DisabledException"
                | "NotFoundException"
                | "InvalidKeyUsageException"
                | "KMSInvalidKeyUsageException",
            ),
        ) => CipherError::settings(detail),
        _ => CipherError::unavailable(detail),
    };
    e.after(receipts)
}

/// box-rulebook's [`TenantKms`] over box-attest-seal's Recipient-mode KMS: every data key comes back only as
/// `CiphertextForRecipient`, sealed to a one-time RSA key bound into a fresh attestation document, and is opened
/// inside the box. One fresh client nonce per call. Futures are driven to completion (no timeout here).
pub struct RuleBookKms<K, C> {
    pub kms: Arc<K>,
    /// NSM under nitro, the stand-in in `local-standin` builds ([`super::BoxDeps::attester`]).
    pub attester: Arc<dyn box_attest_seal::Attester + Send + Sync>,
    pub checker: Arc<C>,
    /// Every mode A key, oldest first; the last encrypts. From the image config.
    pub mode_a: Vec<String>,
}

impl<K, C> RuleBookKms<K, C> {
    /// A one-time recipient key and its attestation document; nothing reached AWS if this fails.
    fn recipient(&self) -> Result<(box_attest_seal::seal::RecipientKey, Vec<u8>), CipherError> {
        let rk = box_attest_seal::seal::RecipientKey::generate()
            .map_err(|e| CipherError::unavailable(format!("recipient key: {e:?}")))?;
        let doc = rk
            .attestation_document(&*self.attester)
            .map_err(|e| CipherError::unavailable(format!("attestation: {e:?}")))?;
        Ok((rk, doc))
    }
}

fn nonce() -> Result<String, CipherError> {
    box_attest_seal::seal::new_client_nonce()
        .map_err(|e| CipherError::unavailable(format!("nonce: {e:?}")))
}

fn data_key(
    rk: &box_attest_seal::seal::RecipientKey,
    cms: &[u8],
    receipt: &KmsReceipt,
) -> Result<box_rulebook::envelope::Zeroizing<[u8; 32]>, CipherError> {
    let opened = box_attest_seal::cms::open_ciphertext_for_recipient(rk, cms).map_err(|e| {
        CipherError::unavailable(format!("CiphertextForRecipient: {e:?}"))
            .after(vec![receipt.clone()])
    })?;
    let key: [u8; 32] = opened.as_slice().try_into().map_err(|_| {
        CipherError::unavailable("data key is not 32 bytes").after(vec![receipt.clone()])
    })?;
    Ok(box_rulebook::envelope::Zeroizing::new(key))
}

impl<K, C> TenantKms for RuleBookKms<K, C>
where
    K: box_attest_seal::seal::KmsRecipientPort,
    C: KeyCheck,
{
    async fn rulebook_key(
        &self,
        mode_c_key: Option<&str>,
    ) -> Result<(String, Vec<KmsReceipt>), CipherError> {
        let arn = mode_c_key.map_or_else(|| self.mode_a_arn(), str::to_string);
        let receipts = self.check_key(&arn).await?;
        Ok((arn, receipts))
    }

    fn mode_a_arn(&self) -> String {
        self.mode_a.last().cloned().unwrap_or_default()
    }

    fn mode_a_arns(&self) -> Vec<String> {
        self.mode_a.clone()
    }

    async fn check_key(&self, key_arn: &str) -> Result<Vec<KmsReceipt>, CipherError> {
        if !pb_formats::releaselog::is_kms_key_arn(key_arn) {
            return Err(CipherError::settings("not a KMS key ARN"));
        }
        self.checker
            .check(key_arn)
            .await
            .map_err(CipherError::settings)?;
        Ok(vec![])
    }

    async fn generate_data_key(
        &self,
        key_arn: &str,
        context: &BTreeMap<String, String>,
    ) -> Result<DataKey, CipherError> {
        let (rk, doc) = self.recipient()?;
        let nonce = nonce()?;
        let reply = self
            .kms
            .generate_data_key(
                key_arn,
                context,
                box_attest_seal::seal::Recipient {
                    attestation_document: &doc,
                },
                &nonce,
            )
            .await
            .map_err(|f| kms_failure(KmsOp::GenerateDataKey, &nonce, f))?;
        let receipt = KmsReceipt {
            op: KmsOp::GenerateDataKey,
            aws_request_id: reply.request_id.clone(),
            client_nonce: nonce,
        };
        if reply.key_id != key_arn {
            return Err(
                CipherError::unavailable("KMS answered for another key").after(vec![receipt])
            );
        }
        let plaintext = data_key(&rk, &reply.ciphertext_for_recipient, &receipt)?;
        Ok(DataKey {
            plaintext,
            encrypted: reply.ciphertext_blob,
            receipt,
        })
    }

    async fn decrypt_data_key(
        &self,
        key_arn: &str,
        encrypted: &[u8],
        context: &BTreeMap<String, String>,
    ) -> Result<(box_rulebook::envelope::Zeroizing<[u8; 32]>, KmsReceipt), CipherError> {
        let (rk, doc) = self.recipient()?;
        let nonce = nonce()?;
        let reply = self
            .kms
            .decrypt(
                key_arn,
                encrypted,
                context,
                box_attest_seal::seal::Recipient {
                    attestation_document: &doc,
                },
                &nonce,
            )
            .await
            .map_err(|f| kms_failure(KmsOp::Decrypt, &nonce, f))?;
        let receipt = KmsReceipt {
            op: KmsOp::Decrypt,
            aws_request_id: reply.request_id.clone(),
            client_nonce: nonce,
        };
        if reply.key_id != key_arn {
            return Err(
                CipherError::unavailable("KMS answered for another key").after(vec![receipt])
            );
        }
        let key = data_key(&rk, &reply.ciphertext_for_recipient, &receipt)?;
        Ok((key, receipt))
    }
}

impl<S, C, V, B, L, W, X> super::intake::KeyRecords
    for VerifiedStore<box_rulebook::RuleBooks<S, C, V, B, L, W, X>>
where
    S: ObjectStore,
    C: box_rulebook::ports::TenantCipher,
    V: StatementVerifier,
    B: BoxKeys,
    L: LedgerReader,
    W: RecordWriter,
    X: SwitchReader,
{
    /// The newest verified record of the key chain (keys-intake `account_for`); stopped → `Stopped`.
    async fn newest(
        &self,
        key_ref: &pb_formats::KeyRef,
    ) -> Result<Option<pb_formats::keys::KeyRecord>, super::intake::StoreError> {
        let env = self.0.env();
        let Some(owner) = self.1.owner(key_ref, env.stored_key_owner(key_ref).await)? else {
            return Ok(None);
        };
        let chain = env.key_chain(key_ref, &owner).await.map_err(store_error)?;
        Ok(chain.last().map(|s| s.record.clone()))
    }

    async fn last_statement_at(
        &self,
        key_ref: &pb_formats::KeyRef,
    ) -> Result<Option<UnixMillis>, super::intake::StoreError> {
        let env = self.0.env();
        let Some(owner) = self.1.owner(key_ref, env.stored_key_owner(key_ref).await)? else {
            return Ok(None);
        };
        let chain = env.key_chain(key_ref, &owner).await.map_err(store_error)?;
        Ok(super::old_keys::last_statement_at(&chain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use box_records::testing::{test_signer, AttestedPins, FixedClock, MemoryLedger};
    use box_records::{RecordKey, Recorder};
    use pb_formats::api::HeadResult;
    use pb_formats::record::StopReason;
    use std::collections::VecDeque;

    type Reply = Result<(u16, Vec<u8>), String>;

    /// Scripted ledger: answers posts in order, keeps the paths.
    #[derive(Default)]
    struct Script {
        replies: Mutex<VecDeque<Reply>>,
        paths: Mutex<Vec<String>>,
    }
    impl Script {
        fn with(replies: Vec<Reply>) -> Arc<Self> {
            Arc::new(Script {
                replies: Mutex::new(replies.into()),
                paths: Mutex::default(),
            })
        }
        fn calls(&self) -> usize {
            self.paths.lock().unwrap().len()
        }
    }
    impl LedgerClient for Script {
        async fn get(&self, _: &str) -> Reply {
            panic!("only posts")
        }
        async fn post(&self, path: &str, _: &[u8]) -> Reply {
            self.paths.lock().unwrap().push(path.into());
            self.replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("no more replies")
        }
    }

    const PCR0: &str = "111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111";

    fn key(n: u8) -> RecordKey {
        RecordKey::from_seed(&[n; 32]).unwrap()
    }

    fn pins_reply(signers: Vec<Option<RecordSigner>>) -> Reply {
        Ok((
            200,
            serde_json::to_vec(&BoxPinsResponse {
                v: FORMAT_VERSION,
                signers,
            })
            .unwrap(),
        ))
    }

    fn recorder(k: RecordKey) -> (Arc<MemoryLedger>, Recorder<Arc<MemoryLedger>, FixedClock>) {
        let ledger = Arc::new(MemoryLedger::new());
        let rec = Recorder::with_clock(
            k,
            PCR0.into(),
            ledger.clone(),
            FixedClock::at(1_796_671_172_000),
        )
        .unwrap();
        (ledger, rec)
    }

    impl FileSigner for Recorder<Arc<MemoryLedger>, FixedClock> {
        fn sign_box_file_payload(&self, unsigned: &[u8]) -> Result<BoxFileSignature, RecordError> {
            Recorder::sign_box_file_payload(self, unsigned)
        }
    }

    struct Log(Option<bool>);
    impl FileCounts for Log {
        fn box_file_counts(&self, pcr0: &str, _: UnixMillis) -> Option<bool> {
            assert_eq!(pcr0, PCR0);
            self.0
        }
    }

    fn file_payload() -> Vec<u8> {
        let f = box_rulebook::testing::first_identity(
            &box_rulebook::testing::passkey(1),
            "keys.example",
            "code",
            1_796_671_172_000,
        );
        box_rulebook::ports::box_file_payload(&f).unwrap()
    }

    // An unpinnable signer absent from the report is stranded.
    // A signer that can't be pinned is stranded only when its claimed PCR0 is definitely absent from this boot's
    // fresh report; an activated one, or a stale log, stays an ordinary (retried) refusal.
    #[tokio::test]
    async fn an_unpinnable_signer_absent_from_the_report_is_stranded() {
        let k2 = key(2);
        let gone = "e2".repeat(48);
        let ledger = Script::with(vec![
            pins_reply(vec![Some(test_signer(&k2, &gone))]),
            pins_reply(vec![Some(test_signer(&k2, PCR0))]),
            pins_reply(vec![Some(test_signer(&k2, &gone))]),
        ]);
        let fresh =
            |stale: bool| -> ActivatedFn { Box::new(move |p: &str| (!stale).then_some(p == PCR0)) };
        // Nothing is attested: every answer is refused by the verifier.
        let store =
            PinStore::new(ledger.clone(), AttestedPins::default()).with_activations(fresh(false));
        let e = store.pin(k2.record_key_id()).await.unwrap_err();
        assert!(
            e.contains(box_rulebook::STRANDED_SIGNER) && e.contains(&gone),
            "{e}"
        );
        assert!(matches!(
            box_rulebook::dependency_error(e),
            box_rulebook::RuleBookError::Stranded(_)
        ));
        assert_eq!(
            store.pin(k2.record_key_id()).await.unwrap(),
            None,
            "activated: not stranded"
        );
        let store = PinStore::new(ledger, AttestedPins::default()).with_activations(fresh(true));
        assert_eq!(
            store.pin(k2.record_key_id()).await.unwrap(),
            None,
            "stale log: not stranded"
        );
    }

    #[tokio::test]
    async fn pins_come_only_from_verified_attestations() {
        let (k1, k2) = (key(1), key(2));
        let ledger = Script::with(vec![
            pins_reply(vec![Some(test_signer(&k1, PCR0))]),
            pins_reply(vec![None]),
            pins_reply(vec![Some(test_signer(&k2, PCR0))]),
            Ok((503, vec![])),
        ]);
        // Only k1 is attested.
        let store = PinStore::new(ledger.clone(), AttestedPins::of(&[(&k1, PCR0)]));
        assert_eq!(
            store.pin(k1.record_key_id()).await.unwrap().unwrap().pcr0,
            PCR0
        );
        assert!(
            store.pin(k1.record_key_id()).await.unwrap().is_some(),
            "cached"
        );
        assert_eq!(ledger.calls(), 1);
        assert_eq!(
            store.pin(k2.record_key_id()).await.unwrap(),
            None,
            "unknown to the ledger"
        );
        assert_eq!(
            store.pin(k2.record_key_id()).await.unwrap(),
            None,
            "attestation does not verify"
        );
        assert!(
            store.pin(k2.record_key_id()).await.is_err(),
            "ledger unavailable"
        );
        // A pin naming another key id is never admitted for this one.
        let mut forged = test_signer(&k1, PCR0).pinned;
        forged.pcr0 = "2".repeat(96);
        assert_eq!(
            store.admit(&forged, &test_signer(&k1, PCR0).attestation_document),
            None
        );
    }

    #[tokio::test]
    async fn file_signatures_need_a_pin_and_a_counting_version() {
        let k = key(3);
        let id = k.record_key_id().clone();
        let (_, rec) = recorder(key(3));
        let payload = file_payload();
        let keys = |replies: Vec<Reply>, counts: Option<bool>| FileKeys {
            signer: Arc::new(recorder(key(3)).1),
            pins: Arc::new(PinStore::new(
                Script::with(replies),
                AttestedPins::of(&[(&k, PCR0)]),
            )),
            log: Arc::new(Log(counts)),
        };
        let sig = rec.sign_box_file_payload(&payload).unwrap();
        assert_eq!(sig.record_key_id, id);
        let ok = || vec![pins_reply(vec![Some(test_signer(&k, PCR0))])];
        assert_eq!(
            keys(ok(), Some(true)).verify_file(&payload, &sig, 5).await,
            Ok(true)
        );
        assert_eq!(
            keys(ok(), Some(false)).verify_file(&payload, &sig, 5).await,
            Ok(false),
            "switched off then"
        );
        assert!(
            keys(ok(), None)
                .verify_file(&payload, &sig, 5)
                .await
                .is_err(),
            "log not fresh"
        );
        assert!(keys(vec![pins_reply(vec![None])], Some(true))
            .verify_file(&payload, &sig, 5)
            .await
            .is_err());
        let mut other = payload.clone();
        other.push(b' ');
        assert_eq!(
            keys(ok(), Some(true)).verify_file(&other, &sig, 5).await,
            Ok(false),
            "other bytes"
        );
        // Signing refuses anything that is not an unsigned chain file.
        assert!(keys(vec![], Some(true)).sign_file(b"{}").is_err());
        // ML-DSA signing is randomized: a fresh signature differs but verifies the same.
        let again = keys(vec![], Some(true)).sign_file(&payload).unwrap();
        assert_eq!(again.record_key_id, sig.record_key_id);
        assert_eq!(
            keys(ok(), Some(true))
                .verify_file(&payload, &again, 5)
                .await,
            Ok(true)
        );
    }

    #[test]
    fn write_outcomes() {
        assert_eq!(write_outcome(Ok(())), Ok(()));
        assert!(matches!(
            write_outcome(Err(RecordError::Backlog)),
            Err(WriteError::Failed(_))
        ));
        assert!(matches!(
            write_outcome(Err(RecordError::Halted)),
            Err(WriteError::Failed(_))
        ));
    }

    fn heads_reply(r: Option<HeadResult>) -> Reply {
        Ok((
            200,
            serde_json::to_vec(&BoxHeadsResponse {
                v: FORMAT_VERSION,
                results: vec![r],
            })
            .unwrap(),
        ))
    }

    async fn signed(
        rec: &Recorder<Arc<MemoryLedger>, FixedClock>,
        ledger: &MemoryLedger,
        t: &TenantId,
        body: RecordBody,
    ) -> BoxRecord {
        rec.commit(Some(t.clone()), None, body).await.unwrap();
        ledger.records().last().unwrap().0.clone()
    }

    #[tokio::test]
    async fn heads_are_reverified_and_the_key_comes_from_the_enforcing_entry() {
        // Head from `head`; enforced version and key only from `enforcing`, the newest keyed EnforcingVersion.
        let k = key(4);
        let (mem, rec) = recorder(key(4));
        let t = Hash32::of(b"tenant");
        let id = Hash32::of(b"id");
        let entry = |seq, record| SignedEntry {
            seq,
            record,
            pinned: test_signer(&k, PCR0).pinned,
            attestation_document: test_signer(&k, PCR0).attestation_document,
        };
        let arn = "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-4000-8000-0000000000a1";
        let v2 = signed(
            &rec,
            &mem,
            &t,
            RecordBody::EnforcingVersion {
                tenant: t.clone(),
                version: 2,
                rulebook_hash: Hash32::of(&[2]),
                rulebook_kms_key_arn: Some(arn.into()),
            },
        )
        .await;
        rec.commit(
            Some(t.clone()),
            Some(id.clone()),
            RecordBody::StatementAccepted {
                statement_hash: Hash32::of(b"st"),
                identity: id.clone(),
                statement_kind: "rule_book_version".into(),
                head: Some(pb_formats::record::RecordHead {
                    chain: "rulebook".into(),
                    id: t.clone(),
                    seq: 3,
                }),
                backfilled: false,
            },
        )
        .await
        .unwrap();
        let accepted3 = mem.records().last().unwrap().0.clone();
        let stop = signed(
            &rec,
            &mem,
            &t,
            RecordBody::TenantStopped {
                tenant: t.clone(),
                reason: StopReason::Rollback,
                version: 3,
                log_seq: 9,
            },
        )
        .await;
        let result = |head, stop, enforcing| {
            Some(HeadResult {
                chain: "rulebook".into(),
                id: t.clone(),
                head,
                stop,
                enforcing,
            })
        };
        let ledger = Script::with(vec![
            heads_reply(result(
                Some(entry(3, accepted3.clone())),
                Some(entry(3, stop.clone())),
                Some(entry(2, v2.clone())),
            )),
            heads_reply(result(Some(entry(3, accepted3.clone())), None, None)),
            heads_reply(result(
                Some(entry(3, accepted3.clone())),
                None,
                Some(entry(2, accepted3.clone())),
            )),
            heads_reply(result(
                Some(entry(1, v2.clone())),
                None,
                Some(entry(2, v2.clone())),
            )),
            heads_reply(result(None, None, Some(entry(2, v2.clone())))),
            heads_reply(None),
        ]);
        let heads = LedgerHeads::new(
            ledger.clone(),
            Arc::new(PinStore::new(
                ledger.clone(),
                AttestedPins::of(&[(&k, PCR0)]),
            )),
        );
        let owner = HeadOwner::Tenant(t.clone());
        let v = heads.view("rulebook", &t, &owner).await.unwrap();
        assert_eq!(v.head, Some(3), "a newer StatementAccepted head");
        assert_eq!(v.enforced, Some((2, Hash32::of(&[2]))));
        assert_eq!(v.enforced_key_arn.as_deref(), Some(arn));
        assert_eq!(
            v.stop,
            Some(RecordedStop {
                reason: StopReason::Rollback,
                log_seq: 9
            })
        );
        let v = heads.view("rulebook", &t, &owner).await.unwrap();
        assert_eq!(
            (v.head, v.enforced_key_arn),
            (Some(3), None),
            "no keyed EnforcingVersion: no key (no-head rule)"
        );
        assert!(
            heads.view("rulebook", &t, &owner).await.is_err(),
            "enforcing entry that is not an EnforcingVersion"
        );
        assert!(
            heads.view("rulebook", &t, &owner).await.is_err(),
            "head seq differs from its record"
        );
        assert!(
            heads.view("rulebook", &t, &owner).await.is_err(),
            "an enforcing entry with no head"
        );
        assert_eq!(
            heads.view("rulebook", &t, &owner).await.unwrap(),
            LedgerView::default()
        );
        // An unattested signer fails the read.
        let ledger = Script::with(vec![heads_reply(result(
            Some(entry(2, v2.clone())),
            None,
            None,
        ))]);
        let other = LedgerHeads::new(
            ledger.clone(),
            Arc::new(PinStore::new(ledger, AttestedPins::default())),
        );
        assert!(other.view("rulebook", &t, &owner).await.is_err());
        // The enforcing record is flagged as another box's exactly when its record key is not this
        // box's own (then box-rulebook re-attests it at adoption); unknown own key: never flagged.
        let enforcing_only = || {
            Script::with(vec![heads_reply(result(
                Some(entry(3, accepted3.clone())),
                None,
                Some(entry(2, v2.clone())),
            ))])
        };
        let flagged = |own: Option<Hash32>| {
            let ledger = enforcing_only();
            let mut h = LedgerHeads::new(
                ledger.clone(),
                Arc::new(PinStore::new(ledger, AttestedPins::of(&[(&k, PCR0)]))),
            );
            if let Some(own) = own {
                h = h.with_own_record_key(own);
            }
            let (t, owner) = (t.clone(), owner.clone());
            async move {
                h.view("rulebook", &t, &owner)
                    .await
                    .unwrap()
                    .enforced_by_other_key
            }
        };
        assert!(!flagged(Some(v2.record_key_id.clone())).await, "own record");
        assert!(
            flagged(Some(Hash32::of(b"the new box"))).await,
            "old box's record"
        );
        assert!(!flagged(None).await, "own key unknown");
    }

    /// A release log served from a spec-tests scenario (pb-releaselog/tests/vectors/spec), as box-freshness'
    /// own tests serve it, so FileKeys runs over the real follower and pb-releaselog's real rules.
    struct ScenarioLog(BTreeMap<String, (Vec<u8>, bool, String, i64)>);
    impl ScenarioLog {
        fn load(name: &str) -> (Self, Hash32) {
            let path = format!(
                "{}/../pb-releaselog/tests/vectors/spec/{name}",
                env!("CARGO_MANIFEST_DIR")
            );
            let s: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            let mut m = BTreeMap::new();
            for o in s["objects"].as_array().unwrap() {
                let v0 = pb_formats::B64u(o["versions_b64u"][0].as_str().unwrap().into())
                    .decode()
                    .unwrap();
                m.insert(
                    o["key"].as_str().unwrap().to_owned(),
                    (
                        v0,
                        o["fetchable"].as_bool().unwrap(),
                        o["checksum"].as_str().unwrap_or("ok").to_owned(),
                        o["s3_stored_at"].as_i64().unwrap(),
                    ),
                );
            }
            (
                ScenarioLog(m),
                Hash32(s["trust_root"].as_str().unwrap().into()),
            )
        }
    }
    impl box_freshness::ObjectStore for ScenarioLog {
        async fn list_key(
            &self,
            _: box_freshness::Bucket,
            key: &str,
        ) -> Result<box_freshness::KeyListing, box_freshness::StoreError> {
            Ok(match self.0.get(key) {
                None => box_freshness::KeyListing::default(),
                Some((_, _, _, at)) => {
                    let v = box_freshness::Version {
                        version_id: "v0".into(),
                        last_modified: *at,
                    };
                    box_freshness::KeyListing {
                        versions: vec![v.clone()],
                        oldest: Some(v),
                        total_versions: 1,
                        server_time: Some(*at),
                        ..Default::default()
                    }
                }
            })
        }
        async fn get_version(
            &self,
            _: box_freshness::Bucket,
            key: &str,
            _: &str,
            _: u64,
        ) -> Result<box_freshness::Fetched, box_freshness::StoreError> {
            let (bytes, fetchable, checksum, _) =
                self.0.get(key).ok_or(box_freshness::StoreError::NotFound)?;
            if !fetchable {
                return Err(box_freshness::StoreError::Unavailable(
                    "not fetchable".into(),
                ));
            }
            if checksum == "mismatch" {
                return Err(box_freshness::StoreError::ChecksumMismatch);
            }
            Ok(box_freshness::Fetched::Body {
                bytes: bytes.clone(),
                full_object_checksum: checksum != "missing",
            })
        }
    }

    // Audit rank 6: box-file verification over the REAL release-log follower. A pinned signer
    // of an activated version counts from its activation on, not before; a pinned signer whose PCR0 the log never
    // activated never counts; a paused log is an error (never "counts"); a signature without the
    // `caphub-box-file-v1\n` domain prefix never counts.
    #[tokio::test]
    async fn box_files_need_a_pinned_activated_signer_over_the_real_log() {
        let (store, root) = ScenarioLog::load("normal_release_to_activation.json");
        let log = Arc::new(box_freshness::follower::ReleaseLogFollower::new(root));
        log.refresh(&store).await;
        let act = log
            .report()
            .and_then(|r| r.activations.last().cloned())
            .expect("the scenario activates a version");
        let pcr0 = act.pcr0.clone();
        let from = act.stored_at;
        let k = key(6);
        let payload = file_payload();
        let (_, rec) = recorder(key(6));
        let sig = rec.sign_box_file_payload(&payload).unwrap();
        let keys =
            |pinned_pcr0: &str, log: Arc<box_freshness::follower::ReleaseLogFollower>| FileKeys {
                signer: Arc::new(recorder(key(6)).1),
                pins: Arc::new(PinStore::new(
                    Script::with(vec![pins_reply(vec![Some(test_signer(&k, pinned_pcr0))])]),
                    AttestedPins::of(&[(&k, pinned_pcr0)]),
                )),
                log,
            };
        assert_eq!(
            keys(&pcr0, log.clone())
                .verify_file(&payload, &sig, from)
                .await,
            Ok(true),
            "activated, stored at its activation"
        );
        assert_eq!(
            keys(&pcr0, log.clone())
                .verify_file(&payload, &sig, from - 1)
                .await,
            Ok(false),
            "stored 1 ms before the version was activated"
        );
        let never = "c3".repeat(48);
        assert_eq!(
            keys(&never, log.clone())
                .verify_file(&payload, &sig, from)
                .await,
            Ok(false),
            "pinned, but the log never activated its PCR0"
        );
        let bare = BoxFileSignature {
            record_key_id: sig.record_key_id.clone(),
            sig: pb_formats::B64u::encode(&box_records::testing::sign_raw(&k, &payload).unwrap()),
        };
        assert_eq!(
            keys(&pcr0, log.clone())
                .verify_file(&payload, &bare, from)
                .await,
            Ok(false),
            "no caphub-box-file-v1 domain prefix"
        );
        // The off-time boundary on a log that switches that version off: stored exactly at the
        // visible off time → not counted; 1 ms before → counted.
        let (off_store, root) = ScenarioLog::load("box_version_switched_off.json");
        let off_log = Arc::new(box_freshness::follower::ReleaseLogFollower::new(root));
        off_log.refresh(&off_store).await;
        let (off_pcr0, off_at) = off_log
            .report()
            .and_then(|r| r.box_versions_off.into_iter().next())
            .expect("the scenario switches a box version off");
        assert_eq!(
            keys(&off_pcr0, off_log.clone())
                .verify_file(&payload, &sig, off_at - 1)
                .await,
            Ok(true),
            "stored 1 ms before the visible off time"
        );
        assert_eq!(
            keys(&off_pcr0, off_log.clone())
                .verify_file(&payload, &sig, off_at)
                .await,
            Ok(false),
            "stored exactly at the visible off time"
        );
        let (paused, root) = ScenarioLog::load("checksum_mismatch_pauses.json");
        let paused_log = Arc::new(box_freshness::follower::ReleaseLogFollower::new(root));
        paused_log.refresh(&paused).await;
        assert!(
            keys(&pcr0, paused_log)
                .verify_file(&payload, &sig, from)
                .await
                .is_err(),
            "a paused release log is an error, never counts"
        );
    }

    // Release-gate regression: over the REAL release-log follower, a record key attested by
    // release N still pins after N+1 is activated and N is switched off (so a tenant made at N refreshes, and is
    // carried over, under N+1 after N's off switch); a record key attested by a PCR0 the log never activated never
    // pins (that tenant fails, and the carry-over gate blocks). The file side (a file stored in N's live period still
    // counts after N's off switch) is box_files_need_a_pinned_activated_signer_over_the_real_log.
    #[tokio::test]
    async fn release_n_still_pins_after_its_off_switch_and_an_absent_pcr0_never_does() {
        use crate::test_docs::DocSigner;
        use box_attest_seal::attest::{attestation_user_data, AttestRequest};
        use box_attest_seal::Attester;
        use box_records::PinVerifier;
        let (store, root) = ScenarioLog::load("box_version_switched_off.json");
        let log = Arc::new(box_freshness::follower::ReleaseLogFollower::new(root));
        log.refresh(&store).await;
        let report = log.report().expect("the scenario verifies");
        let off_pcr0 = report
            .box_versions_off
            .keys()
            .next()
            .cloned()
            .expect("the scenario switches a box version off");
        let n = report
            .activations
            .iter()
            .find(|a| a.pcr0 == off_pcr0)
            .cloned()
            .expect("the switched-off version was activated");
        let bytes = |h: &str| -> [u8; 48] { hex::decode(h).unwrap().try_into().unwrap() };
        // A pin for `pcrs` through the box's production verifier (LivePins over the follower).
        let pin = |pcrs: [[u8; 48]; 3]| {
            let attester = DocSigner::new(pcrs);
            let record_key: Vec<u8> = (0..crate::pin::RECORD_PUBLIC_KEY_LEN)
                .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7))
                .collect();
            let doc = pb_formats::B64u::encode(
                &attester
                    .attest(&AttestRequest {
                        user_data: &attestation_user_data(b"tls-spki", &record_key),
                        nonce: [9; 32],
                        public_key: None,
                    })
                    .unwrap(),
            );
            let live = crate::adapters::order_ports::LivePins {
                source: crate::pin::AttestPinVerifierSource {
                    anchor: attester.anchor(),
                },
                log: log.clone(),
            };
            live.pin_from_attestation(&doc, &pb_formats::B64u::encode(&record_key))
        };
        let pinned = pin([
            bytes(&n.pcrs.pcr0),
            bytes(&n.pcrs.pcr1),
            bytes(&n.pcrs.pcr2),
        ])
        .expect("release N's record key still pins after N's off switch");
        assert_eq!(pinned.pcr0, off_pcr0);
        assert!(
            pin([[0xc3; 48], [0xc4; 48], [0xc5; 48]]).is_none(),
            "a PCR0 the log never activated never pins"
        );
    }

    // Audit rank 2: a record whose signature doesn't verify fails the read
    // (never an empty view, so a stop can't vanish); a stop without a head is returned; an entry for another chain
    // or another id is refused.
    #[tokio::test]
    async fn ledger_heads_fail_closed_and_keep_a_headless_stop() {
        let k = key(4);
        let (mem, rec) = recorder(key(4));
        let t = Hash32::of(b"tenant");
        let entry = |seq, record| SignedEntry {
            seq,
            record,
            pinned: test_signer(&k, PCR0).pinned,
            attestation_document: test_signer(&k, PCR0).attestation_document,
        };
        let stop = signed(
            &rec,
            &mem,
            &t,
            RecordBody::TenantStopped {
                tenant: t.clone(),
                reason: StopReason::Rollback,
                version: 3,
                log_seq: 9,
            },
        )
        .await;
        let mut tampered = stop.clone();
        tampered.at += 1;
        let result = |chain: &str, id: &Hash32, stop| {
            Some(HeadResult {
                chain: chain.into(),
                id: id.clone(),
                head: None,
                stop,
                enforcing: None,
            })
        };
        let ledger = Script::with(vec![
            heads_reply(result("rulebook", &t, Some(entry(3, stop.clone())))),
            heads_reply(result("rulebook", &t, Some(entry(3, tampered)))),
            heads_reply(result("identity", &t, Some(entry(3, stop.clone())))),
            heads_reply(result(
                "rulebook",
                &Hash32::of(b"other"),
                Some(entry(3, stop.clone())),
            )),
        ]);
        let heads = LedgerHeads::new(
            ledger.clone(),
            Arc::new(PinStore::new(
                ledger.clone(),
                AttestedPins::of(&[(&k, PCR0)]),
            )),
        );
        let owner = HeadOwner::Tenant(t.clone());
        let v = heads.view("rulebook", &t, &owner).await.unwrap();
        assert_eq!(v.head, None);
        assert_eq!(
            v.stop,
            Some(RecordedStop {
                reason: StopReason::Rollback,
                log_seq: 9
            }),
            "a stop without a head is returned"
        );
        assert!(
            heads.view("rulebook", &t, &owner).await.is_err(),
            "a record that doesn't verify fails the read, never an empty view"
        );
        assert!(
            heads.view("rulebook", &t, &owner).await.is_err(),
            "an entry for another chain"
        );
        assert!(
            heads.view("rulebook", &t, &owner).await.is_err(),
            "an entry for another id"
        );
    }

    // ---- TenantKms

    struct Doc;
    impl box_attest_seal::Attester for Doc {
        fn attest(
            &self,
            req: &box_attest_seal::attest::AttestRequest<'_>,
        ) -> Result<Vec<u8>, box_attest_seal::attest::AttestError> {
            assert!(
                req.public_key.is_some(),
                "the recipient key is bound into the document"
            );
            Ok(b"doc".to_vec())
        }
        fn pcrs(
            &self,
        ) -> Result<box_attest_seal::attest::PcrSet, box_attest_seal::attest::AttestError> {
            Ok(box_attest_seal::attest::PcrSet(
                (0..3).map(|i| (i, vec![7u8; 48])).collect(),
            ))
        }
    }

    use box_attest_seal::seal::{DataKeyReply, DecryptReply, KmsFailure, KmsReach};

    /// KMS answering each call with the next scripted failure; records the nonces it saw.
    struct Kms(Mutex<VecDeque<KmsFailure>>, Mutex<Vec<String>>);
    impl box_attest_seal::seal::KmsRecipientPort for Kms {
        async fn generate_data_key(
            &self,
            _: &str,
            _: &BTreeMap<String, String>,
            r: box_attest_seal::seal::Recipient<'_>,
            nonce: &str,
        ) -> Result<DataKeyReply, KmsFailure> {
            assert_eq!(r.attestation_document, b"doc");
            self.1.lock().unwrap().push(nonce.into());
            Err(self.0.lock().unwrap().pop_front().unwrap())
        }
        async fn decrypt(
            &self,
            _: &str,
            _: &[u8],
            _: &BTreeMap<String, String>,
            _: box_attest_seal::seal::Recipient<'_>,
            nonce: &str,
        ) -> Result<DecryptReply, KmsFailure> {
            self.1.lock().unwrap().push(nonce.into());
            Err(self.0.lock().unwrap().pop_front().unwrap())
        }
    }

    struct Check(Result<(), String>);
    impl KeyCheck for Check {
        async fn check(&self, _: &str) -> Result<(), String> {
            self.0.clone()
        }
    }

    const A1: &str =
        "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-4000-8000-0000000000a1";
    const A2: &str =
        "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-4000-8000-0000000000a2";

    fn fail(reach: KmsReach, code: Option<&str>) -> KmsFailure {
        KmsFailure {
            request_id: matches!(reach, KmsReach::Answered).then(|| "req-1".to_string()),
            code: code.map(String::from),
            message: "m".into(),
            reach,
        }
    }

    fn kms(failures: Vec<KmsFailure>, check: Result<(), String>) -> RuleBookKms<Kms, Check> {
        RuleBookKms {
            kms: Arc::new(Kms(Mutex::new(failures.into()), Mutex::default())),
            attester: Arc::new(Doc),
            checker: Arc::new(Check(check)),
            mode_a: vec![A1.into(), A2.into()],
        }
    }

    #[tokio::test]
    async fn mode_a_list_and_key_checks() {
        let k = kms(vec![], Ok(()));
        assert_eq!(k.mode_a_arns(), vec![A1.to_string(), A2.to_string()]);
        assert_eq!(k.mode_a_arn(), A2, "the newest encrypts");
        assert_eq!(k.rulebook_key(None).await.unwrap().0, A2);
        assert_eq!(k.rulebook_key(Some(A1)).await.unwrap().0, A1);
        assert!(matches!(
            k.check_key("alias/rulebook").await,
            Err(CipherError::Settings { .. })
        ));
        let bad = kms(vec![], Err("policy differs".into()));
        assert!(
            matches!(
                bad.rulebook_key(None).await,
                Err(CipherError::Settings { .. })
            ),
            "never a stop"
        );
    }

    #[tokio::test]
    async fn kms_failures_map_to_stops_only_for_object_faults() {
        let cases = [
            (
                fail(KmsReach::Answered, Some("InvalidCiphertextException")),
                "rejected",
                1,
            ),
            (
                fail(KmsReach::Answered, Some("IncorrectKeyException")),
                "rejected",
                1,
            ),
            (
                fail(KmsReach::Answered, Some("AccessDeniedException")),
                "settings",
                1,
            ),
            (
                fail(KmsReach::Answered, Some("KMSInvalidStateException")),
                "settings",
                1,
            ),
            (
                fail(KmsReach::Answered, Some("ThrottlingException")),
                "unavailable",
                1,
            ),
            // No answer: a receipt with an empty request id (the call may have reached AWS).
            (fail(KmsReach::MaybeReached, None), "unavailable", 1),
            // An object-fault code without an answer is not trusted as one.
            (
                fail(KmsReach::MaybeReached, Some("InvalidCiphertextException")),
                "unavailable",
                1,
            ),
            (fail(KmsReach::NotReached, None), "unavailable", 0),
        ];
        for (f, want, receipts) in cases {
            let k = kms(vec![f.clone()], Ok(()));
            let e = k
                .decrypt_data_key(A1, b"blob", &BTreeMap::new())
                .await
                .unwrap_err();
            let kind = match &e {
                CipherError::Rejected { .. } => "rejected",
                CipherError::Settings { .. } => "settings",
                CipherError::Unavailable { .. } => "unavailable",
            };
            assert_eq!(kind, want, "{f:?}");
            let r = match e {
                CipherError::Rejected { receipts, .. }
                | CipherError::Settings { receipts, .. }
                | CipherError::Unavailable { receipts, .. } => receipts,
            };
            assert_eq!(r.len(), receipts, "{f:?}");
            if let Some(r) = r.first() {
                assert_eq!(r.op, KmsOp::Decrypt);
                assert_eq!(r.aws_request_id, f.request_id.clone().unwrap_or_default());
                assert_eq!(&r.client_nonce, k.kms.1.lock().unwrap().last().unwrap());
            }
        }
        // GenerateDataKey records its own op, and every call has a fresh nonce.
        let k = kms(
            vec![fail(KmsReach::Answered, Some("AccessDeniedException")); 2],
            Ok(()),
        );
        for _ in 0..2 {
            let e = k
                .generate_data_key(A2, &BTreeMap::new())
                .await
                .err()
                .unwrap();
            assert!(
                matches!(e, CipherError::Settings { ref receipts, .. } if receipts[0].op == KmsOp::GenerateDataKey)
            );
        }
        let n = k.kms.1.lock().unwrap().clone();
        assert_ne!(n[0], n[1]);
    }

    // ---- StatementVerifier: claims

    #[derive(Default)]
    struct Replay(Mutex<Vec<Hash32>>, Mutex<Vec<Hash32>>);
    impl super::super::intake::StatementReplay for Replay {
        fn claim_statement(
            &self,
            _: &IdentityId,
            h: &Hash32,
            _: UnixMillis,
        ) -> Result<bool, box_records::ReplayUnavailable> {
            let mut c = self.0.lock().unwrap();
            Ok(if c.contains(h) {
                false
            } else {
                c.push(h.clone());
                true
            })
        }
        fn release_statement(&self, _: &IdentityId, h: &Hash32) {
            self.1.lock().unwrap().push(h.clone());
        }
    }

    fn st(body: StatementBody, n: u8) -> SignedStatement {
        let cred = box_rulebook::testing::passkey(1);
        box_rulebook::testing::fake_sign(
            &cred,
            pb_formats::statement::Statement {
                v: FORMAT_VERSION,
                identity: Hash32::of(b"id"),
                keys_host: "keys.example".into(),
                issued_at: 1_796_671_172_000,
                nonce: pb_formats::B64u::encode(&[n; 16]),
                body,
            },
        )
    }

    #[test]
    fn a_claim_backs_exactly_its_statement_and_is_given_back_once() {
        use keys_intake::ports::ReplayClaims;
        let replay = Arc::new(Replay::default());
        let claims = Arc::new(super::super::intake::BoxReplayClaims::new(replay.clone()));
        let body = || StatementBody::RuleBookVersion {
            tenant: None,
            version: 1,
            rulebook_hash: Hash32::of(b"rb"),
        };
        let (a, b) = (st(body(), 1), st(body(), 2));
        let h = |s: &SignedStatement| s.statement.hash().unwrap();
        let claim = claims
            .claim(&a.statement.identity, &h(&a), 0)
            .unwrap()
            .unwrap();
        assert_eq!(claim_names(&claim, &a), Ok(()));
        assert_eq!(
            claim_names(&claim, &b),
            Err(StatementRefusal::NonceReused),
            "another statement"
        );
        let other_id = claims
            .claim(&Hash32::of(b"other"), &h(&b), 0)
            .unwrap()
            .unwrap();
        assert_eq!(
            claim_names(&other_id, &b),
            Err(StatementRefusal::NonceReused),
            "another identity"
        );
        let passkeys =
            super::super::passkeys::Passkeys::new(&["keys.example"], &[], replay.clone()).unwrap();
        let s = Statements {
            passkeys,
            claims,
            alarms: None,
            canaries: Vec::new(),
            served_keys_host: "keys.example".into(),
        };
        s.release_claimed(claim);
        assert_eq!(*replay.1.lock().unwrap(), vec![h(&a)]);
        let rm = st(
            StatementBody::RemovePasskey {
                credential_id: pb_formats::B64u::encode(b"c"),
            },
            3,
        );
        assert_eq!(
            not_a_passkey_body(&rm),
            Err(StatementRefusal::NotAllowedForIdentity)
        );
        assert_eq!(not_a_passkey_body(&a), Ok(()));
    }

    // ---- SigningStore: retention failures are alarmed

    /// No AWS session at all: every signed call fails before anything is sent.
    struct NoSession;
    impl Session for NoSession {
        fn credentials(&self) -> Option<box_aws::sigv4::Credentials> {
            None
        }
        fn signing_time_ms(&self) -> i64 {
            0
        }
    }
    struct NoHttp;
    impl AwsHttp for NoHttp {
        async fn send(
            &self,
            _: box_aws::sigv4::SignedRequest,
        ) -> Result<box_aws::http::AwsResponse, TransportError> {
            panic!("nothing may be sent without a session")
        }
    }
    #[derive(Default)]
    struct Alarms(Mutex<Vec<String>>);
    impl super::super::AlarmSink for Alarms {
        fn alarm(&self, source: &'static str, detail: &str) {
            self.0.lock().unwrap().push(format!("{source}: {detail}"));
        }
    }

    /// The silent case: box-rulebook refuses a key whose seq 1 record has a second version or a delete
    /// marker (`KEY_SEQ1_AMBIGUOUS`). The box now alarms it, naming the record, once per key; the key stays
    /// unusable: the lookup is still `Unavailable`, which `account_for` turns into a refusal (S3Unavailable),
    /// so no order goes out on it. Other errors and answers pass through unchanged and unalarmed.
    #[test]
    fn an_ambiguous_key_record_is_alarmed_by_name_and_stays_unusable() {
        use box_rulebook::RuleBookError as E;
        let sink = Arc::new(Alarms::default());
        let a = KeyRecordAlarms::new(sink.clone());
        let (k1, k2) = (Hash32::of(b"key one"), Hash32::of(b"key two"));
        let ambiguous = || Err(E::InvalidRecord(KEY_SEQ1_AMBIGUOUS.into()));
        for _ in 0..3 {
            let r = a.owner(&k1, ambiguous());
            assert!(
                matches!(r, Err(super::super::intake::StoreError::Unavailable(_))),
                "{r:?}"
            );
        }
        let got = sink.0.lock().unwrap().clone();
        let record = format!("keys/{}/000000000001.json", k1.0);
        assert_eq!(got.len(), 1, "once per key: {got:?}");
        assert!(got[0].starts_with(KEY_RECORD_ALARM), "{got:?}");
        assert!(got[0].contains(&record), "names the record: {got:?}");
        // A second key: its own alarm.
        let _ = a.owner(&k2, ambiguous());
        assert_eq!(sink.0.lock().unwrap().len(), 2);
        assert!(sink.0.lock().unwrap()[1].contains(&k2.0));
        // Anything else: no alarm, the same mapping as before.
        let owner = Hash32::of(b"owner");
        assert_eq!(a.owner(&k1, Ok(Some(owner.clone()))), Ok(Some(owner)));
        assert_eq!(a.owner(&k1, Ok(None)), Ok(None));
        let other = a.owner(&k1, Err(E::InvalidRecord("bad signature".into())));
        assert!(matches!(
            other,
            Err(super::super::intake::StoreError::Unavailable(_))
        ));
        assert_eq!(sink.0.lock().unwrap().len(), 2);
    }

    fn store(compliance: bool, alarms: Arc<Alarms>) -> SigningStore<NoHttp, NoSession> {
        SigningStore {
            http: Arc::new(NoHttp),
            session: Arc::new(NoSession),
            endpoint: Endpoint {
                host: "bucket.s3.eu-central-1.amazonaws.com".into(),
                scope: box_aws::sigv4::Scope {
                    region: "eu-central-1".into(),
                    service: "s3".into(),
                },
            },
            path_style_bucket: None,
            expected_bucket_owner: "111122223333".into(),
            compliance,
            alarms,
        }
    }

    #[tokio::test]
    async fn every_retention_failure_is_alarmed_and_returned() {
        for compliance in [true, false] {
            let alarms = Arc::new(Alarms::default());
            let s = store(compliance, alarms.clone());
            assert!(s
                .extend_retention("rulebooks/t/000000000001.json", "v1", 5)
                .await
                .is_err());
            let a = alarms.0.lock().unwrap();
            assert_eq!(a.len(), 1, "compliance {compliance}");
            assert!(
                a[0].starts_with("rulebook retention: retention not extended"),
                "{a:?}"
            );
        }
        // Other failures are returned and alarmed with the call and key (a 503 is never unexplained).
        let alarms = Arc::new(Alarms::default());
        assert!(store(true, alarms.clone())
            .put_if_absent("k", b"x")
            .await
            .is_err());
        let a = alarms.0.lock().unwrap();
        assert_eq!(a.len(), 1, "{a:?}");
        assert!(a[0].starts_with("rulebook s3: put k: "), "{a:?}");
    }

    #[test]
    fn a_stopped_chain_is_definite_and_every_other_failure_retries() {
        use super::super::intake::StoreError;
        use box_rulebook::RuleBookError as E;
        let stop = box_rulebook::Stop {
            reason: StopReason::BrokenChain,
            version: 2,
            detail: "x".into(),
        };
        assert_eq!(
            store_error(E::RecordChainBroken {
                subject: Hash32::of(b"k"),
                stop: stop.clone()
            }),
            StoreError::Stopped
        );
        assert_eq!(
            store_error(E::TenantStopped {
                tenant: Hash32::of(b"t"),
                stop
            }),
            StoreError::Stopped
        );
        assert!(matches!(
            store_error(E::S3Unavailable("x".into())),
            StoreError::Unavailable(_)
        ));
        assert!(matches!(
            store_error(E::LedgerUnavailable("x".into())),
            StoreError::Unavailable(_)
        ));
    }

    #[tokio::test]
    async fn the_enforcing_record_is_reverified_and_must_be_this_tenants() {
        let k = key(6);
        let (mem, rec) = recorder(key(6));
        let t = Hash32::of(b"tenant");
        let arn = "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-4000-8000-0000000000a1";
        let v2 = signed(
            &rec,
            &mem,
            &t,
            RecordBody::EnforcingVersion {
                tenant: t.clone(),
                version: 2,
                rulebook_hash: Hash32::of(&[2]),
                rulebook_kms_key_arn: Some(arn.into()),
            },
        )
        .await;
        let entry = |seq| SignedEntry {
            seq,
            record: v2.clone(),
            pinned: test_signer(&k, PCR0).pinned,
            attestation_document: test_signer(&k, PCR0).attestation_document,
        };
        let result = |enforcing| {
            Some(HeadResult {
                chain: "rulebook".into(),
                id: t.clone(),
                head: None,
                stop: None,
                enforcing,
            })
        };
        let ledger = Script::with(vec![
            heads_reply(result(Some(entry(2)))),
            heads_reply(result(None)),
            heads_reply(result(Some(entry(3)))),
            heads_reply(result(Some(entry(2)))),
        ]);
        let heads = LedgerHeads::new(
            ledger.clone(),
            Arc::new(PinStore::new(ledger, AttestedPins::of(&[(&k, PCR0)]))),
        );
        assert_eq!(heads.enforcing_record(&t).await.unwrap(), Some(v2.clone()));
        assert_eq!(heads.enforcing_record(&t).await.unwrap(), None);
        assert!(
            heads.enforcing_record(&t).await.is_err(),
            "entry seq differs from its version"
        );
        assert!(
            heads.enforcing_record(&Hash32::of(b"other")).await.is_err(),
            "another tenant's (stream check)"
        );
    }

    #[test]
    fn an_unjudgeable_live_check_is_unavailable_and_alarmed() {
        use box_rulebook::ports::LiveRefusal;
        let replay = Arc::new(Replay::default());
        let alarms = Arc::new(Alarms::default());
        let s = Statements {
            passkeys: super::super::passkeys::Passkeys::new(&["keys.example"], &[], replay.clone())
                .unwrap(),
            claims: Arc::new(super::super::intake::BoxReplayClaims::new(replay)),
            alarms: Some(alarms.clone()),
            canaries: Vec::new(),
            served_keys_host: "keys.example".into(),
        };
        assert!(matches!(
            s.live(&keys_passkeys::Refusal::ReplayCheckUnavailable),
            LiveRefusal::Unavailable(_)
        ));
        assert_eq!(alarms.0.lock().unwrap().len(), 1, "alarmed");
        assert_eq!(
            s.live(&keys_passkeys::Refusal::NonceReused),
            LiveRefusal::Refused(StatementRefusal::NonceReused),
            "a decided refusal stays one"
        );
        assert_eq!(alarms.0.lock().unwrap().len(), 1);
    }
}

/// `SigningStore::list_versions` against box-aws' real request rules (box-rulebook's in-memory store accepts any
/// prefix, which hid that box-aws refuses a directory listing without a trailing '/').
#[cfg(test)]
mod list_versions_tests {
    use super::*;
    use box_aws::http::{AwsResponse, TransportError};
    use box_aws::sigv4::{Credentials, SignedRequest};
    use std::sync::Mutex;

    struct Http(Mutex<Vec<String>>);
    impl AwsHttp for Http {
        async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
            let q = req.path_and_query.clone();
            self.0.lock().unwrap().push(q.clone());
            // Echo the requested prefix, as S3 does.
            let prefix = q
                .split(['?', '&'])
                .find_map(|p| p.strip_prefix("prefix="))
                .unwrap_or_default()
                .replace("%2F", "/");
            let body = format!(
                r#"<ListVersionsResult><EncodingType>url</EncodingType><Name>b</Name><Prefix>{prefix}</Prefix><IsTruncated>false</IsTruncated><Version><Key>{prefix}</Key><VersionId>v1</VersionId><IsLatest>true</IsLatest><LastModified>2015-08-30T12:36:00.000Z</LastModified><ETag>"e"</ETag><Size>3</Size></Version></ListVersionsResult>"#
            );
            Ok(AwsResponse {
                status: 200,
                headers: vec![
                    ("x-amz-request-id".into(), "rid".into()),
                    ("date".into(), "Sun, 30 Aug 2015 12:36:00 GMT".into()),
                ],
                body: body.into_bytes(),
            })
        }
    }
    struct Sess;
    impl Session for Sess {
        fn credentials(&self) -> Option<Credentials> {
            Some(Credentials {
                access_key_id: "ASIA".into(),
                secret_access_key: "s".to_string().into(),
                session_token: None,
            })
        }
        fn signing_time_ms(&self) -> i64 {
            1_440_938_160_000
        }
    }
    struct NoAlarms;
    impl super::super::AlarmSink for NoAlarms {
        fn alarm(&self, _: &'static str, _: &str) {}
    }

    fn store(http: Arc<Http>) -> SigningStore<Http, Sess> {
        SigningStore {
            http,
            session: Arc::new(Sess),
            endpoint: Endpoint {
                host: "bucket.s3.eu-central-1.amazonaws.com".into(),
                scope: box_aws::sigv4::Scope {
                    region: "eu-central-1".into(),
                    service: "s3".into(),
                },
            },
            path_style_bucket: None,
            expected_bucket_owner: "111122223333".into(),
            compliance: true,
            alarms: Arc::new(NoAlarms),
        }
    }

    // The box-rulebook crate lists both directories ("keys/<ref>/") and exact keys (a key's stored owner, the
    // previous key); both reach S3 (no 503 s3_unavailable from box-aws' prefix check) and return their versions.
    #[tokio::test]
    async fn exact_keys_and_directories_are_both_listed() {
        for prefix in ["keys/abc/", "keys/abc/000000000001.json"] {
            let http = Arc::new(Http(Mutex::new(Vec::new())));
            let got = store(http.clone()).list_versions(prefix).await;
            let got = got.unwrap_or_else(|e| panic!("{prefix}: {e:?}"));
            assert_eq!(got.len(), 1, "{prefix}");
            assert_eq!(got[0].key, prefix);
            assert_eq!(http.0.lock().unwrap().len(), 1, "{prefix}: one request");
        }
    }
}
