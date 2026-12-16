//! In-memory stand-ins for tests (feature `testing`; also used by spec-tests). Never used by a
//! real box. They model the behaviour the box depends on, including the failures it must survive.

use crate::envelope::{DataKey, EnvelopeCipher, TenantKms};
use crate::ports::*;
use pb_formats::api::{HeadOwner, StatementRefusal};
use pb_formats::canonical::{canonical_bytes, canonical_hash};
use pb_formats::identity::{
    Credential, IdentityProof, IdentityRecord, IdentityRecordFile, IdentityRegistration,
    RecoveryRequest,
};
use pb_formats::record::{BoxRecord, KmsOp, RecordBody};
use pb_formats::releaselog::SwitchScope;
use pb_formats::statement::{SignedStatement, Statement, StatementBody, WebAuthnAssertion};
use pb_formats::time::TrustedNow;
use pb_formats::{B64u, Hash32, IdentityId, TenantId, UnixMillis, FORMAT_VERSION};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;
use zeroize::Zeroizing;

/// Drive a future whose I/O is all in memory (no runtime dependency; same as box-records).
pub fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    for _ in 0..1000 {
        if let std::task::Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::yield_now();
    }
    panic!("block_on: future not ready; test doubles must not wait on I/O");
}

/// Shared logical clock (ms): S3 `LastModified` and ledger `at` both come from it.
#[derive(Debug)]
pub struct Clock(pub AtomicI64);
impl Clock {
    pub fn new(start: UnixMillis) -> Self {
        Clock(AtomicI64::new(start))
    }
    pub fn tick(&self) -> UnixMillis {
        self.0.fetch_add(1, Ordering::SeqCst) + 1
    }
    pub fn now(&self) -> UnixMillis {
        self.0.load(Ordering::SeqCst)
    }
    pub fn advance(&self, ms: i64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

#[derive(Clone, Debug)]
struct Version {
    id: String,
    /// `None` = delete marker.
    bytes: Option<Vec<u8>>,
    at: UnixMillis,
    /// Object Lock retain-until (bucket default at write, §51(a)).
    retain_until: Option<UnixMillis>,
}

/// Versioned bucket stand-in that, like LocalStack, enforces `If-None-Match` but no bucket policy:
/// `force_put` adds a second version, `delete` adds a delete marker, `purge` hard-deletes.
pub struct MemStore<'c> {
    clock: &'c Clock,
    objects: Mutex<BTreeMap<String, Vec<Version>>>,
    ids: AtomicU64,
    pub down: AtomicBool,
    /// Pending failures for the next puts: no reply; `true` = S3 stored it anyway.
    fail_puts: Mutex<Vec<bool>>,
    /// Another writer's bytes that land under the key just before the next put, and whether that
    /// put then gets its 412 (`true`) or no reply at all (`false`).
    rival_puts: Mutex<Vec<(Vec<u8>, bool)>>,
    pub puts: AtomicU32,
    /// Bucket default retention applied at write (ms after the write).
    pub default_retention_ms: std::sync::atomic::AtomicI64,
    /// `PutObjectRetention` / `GetObjectRetention` fail.
    pub retention_down: AtomicBool,
    /// GetObjectRetention alone fails (the box role cannot read retention).
    pub retention_read_down: AtomicBool,
    pub retention_calls: AtomicU32,
    /// Every store call, in order, as "<op> <key or prefix>" (FORMATS §71.158: which tenant a call touched).
    pub ops: Mutex<Vec<String>>,
    /// Get/PutObjectRetention on a key under any of these prefixes fail (one tenant's retention down).
    pub retention_fail_prefixes: Mutex<Vec<String>>,
}

impl<'c> MemStore<'c> {
    pub fn new(clock: &'c Clock) -> Self {
        MemStore {
            clock,
            objects: Mutex::new(BTreeMap::new()),
            ids: AtomicU64::new(1),
            down: AtomicBool::new(false),
            fail_puts: Mutex::new(Vec::new()),
            rival_puts: Mutex::new(Vec::new()),
            puts: AtomicU32::new(0),
            default_retention_ms: std::sync::atomic::AtomicI64::new(30 * 24 * 60 * 60 * 1000),
            retention_down: AtomicBool::new(false),
            retention_read_down: AtomicBool::new(false),
            retention_calls: AtomicU32::new(0),
            ops: Mutex::new(Vec::new()),
            retention_fail_prefixes: Mutex::new(Vec::new()),
        }
    }
    /// retain-until of the first object version under `key`.
    pub fn retention_of(&self, key: &str) -> Option<UnixMillis> {
        self.objects
            .lock()
            .unwrap()
            .get(key)
            .and_then(|v| v.iter().find(|x| x.bytes.is_some()))
            .and_then(|v| v.retain_until)
    }
    /// Set retain-until below the API (e.g. a head close to expiry).
    pub fn set_retention(&self, key: &str, until: UnixMillis) {
        if let Some(v) = self
            .objects
            .lock()
            .unwrap()
            .get_mut(key)
            .and_then(|v| v.iter_mut().find(|x| x.bytes.is_some()))
        {
            v.retain_until = Some(until);
        }
    }
    /// The store calls so far whose key or prefix starts with `prefix`.
    pub fn ops_under(&self, prefix: &str) -> Vec<String> {
        self.ops
            .lock()
            .unwrap()
            .iter()
            .filter(|o| {
                o.split_once(' ')
                    .is_some_and(|(_, k)| k.starts_with(prefix))
            })
            .cloned()
            .collect()
    }
    fn record(&self, op: &str, key: &str) {
        self.ops.lock().unwrap().push(format!("{op} {key}"));
    }
    fn retention_fails_for(&self, key: &str) -> bool {
        self.retention_fail_prefixes
            .lock()
            .unwrap()
            .iter()
            .any(|p| key.starts_with(p.as_str()))
    }
    fn up(&self) -> Result<(), StoreError> {
        if self.down.load(Ordering::SeqCst) {
            Err(StoreError("connection refused".into()))
        } else {
            Ok(())
        }
    }
    fn push(&self, key: &str, bytes: Option<Vec<u8>>) -> String {
        let id = format!("v{}", self.ids.fetch_add(1, Ordering::SeqCst));
        let at = self.clock.tick();
        self.objects
            .lock()
            .unwrap()
            .entry(key.into())
            .or_default()
            .push(Version {
                id: id.clone(),
                retain_until: bytes
                    .as_ref()
                    .map(|_| at + self.default_retention_ms.load(Ordering::SeqCst)),
                bytes,
                at,
            });
        id
    }
    /// The next put fails with no reply; `written` = whether S3 stored it anyway.
    pub fn fail_next_put(&self, written: bool) {
        self.fail_puts.lock().unwrap().push(written);
    }
    /// Another writer stores `theirs` under the key of the next put just before it arrives. With
    /// `reply` the next put gets S3's 412; without, it gets no reply (ambiguous, FORMATS §21.1).
    pub fn rival_next_put(&self, theirs: &[u8], reply: bool) {
        self.rival_puts
            .lock()
            .unwrap()
            .push((theirs.to_vec(), reply));
    }
    /// PUT without `If-None-Match` (adds an object version).
    pub fn force_put(&self, key: &str, bytes: &[u8]) {
        self.push(key, Some(bytes.to_vec()));
    }
    /// DELETE without a version id (adds a delete marker).
    pub fn delete(&self, key: &str) {
        self.push(key, None);
    }
    /// Remove every trace of a key (governance-mode bypass): no marker is left.
    pub fn purge(&self, key: &str) {
        self.objects.lock().unwrap().remove(key);
    }
    /// Purge and write new bytes under the same name (new version id).
    pub fn swap(&self, key: &str, bytes: &[u8]) {
        self.purge(key);
        self.force_put(key, bytes);
    }
    /// Overwrite the bytes of a key's single version in place (tampering below the S3 API).
    pub fn tamper(&self, key: &str, bytes: &[u8]) {
        let mut m = self.objects.lock().unwrap();
        m.get_mut(key).expect("key exists")[0].bytes = Some(bytes.to_vec());
    }
    /// Bytes of the first object version.
    pub fn read(&self, key: &str) -> Option<Vec<u8>> {
        self.objects
            .lock()
            .unwrap()
            .get(key)
            .and_then(|v| v.iter().find_map(|x| x.bytes.clone()))
    }
    pub fn keys(&self) -> Vec<String> {
        self.objects.lock().unwrap().keys().cloned().collect()
    }
}

impl ObjectStore for MemStore<'_> {
    async fn put_if_absent(&self, key: &str, bytes: &[u8]) -> Result<PutOutcome, StoreError> {
        self.record("PutObject", key);
        self.up()?;
        self.puts.fetch_add(1, Ordering::SeqCst);
        let rival = self.rival_puts.lock().unwrap().pop();
        if let Some((theirs, reply)) = rival {
            self.push(key, Some(theirs));
            return if reply {
                Ok(PutOutcome::AlreadyExists)
            } else {
                Err(StoreError("timeout: no reply".into()))
            };
        }
        let exists = self
            .objects
            .lock()
            .unwrap()
            .get(key)
            .and_then(|v| v.last())
            .is_some_and(|v| v.bytes.is_some());
        if exists {
            return Ok(PutOutcome::AlreadyExists);
        }
        let fail = self.fail_puts.lock().unwrap().pop();
        match fail {
            Some(written) => {
                if written {
                    self.push(key, Some(bytes.to_vec()));
                }
                Err(StoreError("timeout: no reply".into()))
            }
            None => Ok(PutOutcome::Created {
                version_id: self.push(key, Some(bytes.to_vec())),
            }),
        }
    }
    async fn list_versions(&self, prefix: &str) -> Result<Vec<ObjectVersion>, StoreError> {
        self.record("ListObjectVersions", prefix);
        self.up()?;
        let m = self.objects.lock().unwrap();
        Ok(m.iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .flat_map(|(k, vs)| {
                vs.iter().map(move |v| ObjectVersion {
                    key: k.clone(),
                    version_id: v.id.clone(),
                    delete_marker: v.bytes.is_none(),
                    last_modified: v.at,
                })
            })
            .collect())
    }
    async fn get_version(
        &self,
        key: &str,
        version_id: &str,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        self.record("GetObject", key);
        self.up()?;
        Ok(self
            .objects
            .lock()
            .unwrap()
            .get(key)
            .and_then(|vs| vs.iter().find(|v| v.id == version_id))
            .and_then(|v| v.bytes.clone()))
    }
    async fn retain_until(
        &self,
        key: &str,
        version_id: &str,
    ) -> Result<Option<UnixMillis>, StoreError> {
        self.record("GetObjectRetention", key);
        self.up()?;
        if self.retention_down.load(Ordering::SeqCst)
            || self.retention_read_down.load(Ordering::SeqCst)
            || self.retention_fails_for(key)
        {
            return Err(StoreError("GetObjectRetention failed".into()));
        }
        Ok(self
            .objects
            .lock()
            .unwrap()
            .get(key)
            .and_then(|vs| vs.iter().find(|v| v.id == version_id))
            .and_then(|v| v.retain_until))
    }
    async fn extend_retention(
        &self,
        key: &str,
        version_id: &str,
        until: UnixMillis,
    ) -> Result<(), StoreError> {
        self.record("PutObjectRetention", key);
        self.up()?;
        self.retention_calls.fetch_add(1, Ordering::SeqCst);
        if self.retention_down.load(Ordering::SeqCst) || self.retention_fails_for(key) {
            return Err(StoreError("PutObjectRetention failed".into()));
        }
        let mut m = self.objects.lock().unwrap();
        let v = m
            .get_mut(key)
            .and_then(|vs| vs.iter_mut().find(|v| v.id == version_id))
            .ok_or_else(|| StoreError("NoSuchVersion".into()))?;
        // Compliance mode: never shortened.
        v.retain_until = Some(v.retain_until.map_or(until, |c| c.max(until)));
        Ok(())
    }
}

/// KMS stand-in for [`EnvelopeCipher`]: the one image-pinned mode A key (§67.1), mode C keys
/// accepted as given. Data keys are wrapped with a fixed mask and bound to the context
/// and key ARN; a mismatch is refused like KMS would.
/// The fake's mode A rule-book key (the image's, §67.1).
pub const MODE_A_ARN: &str = "arn:aws:kms:eu-central-1:000000000000:key/rulebook-mode-a";

#[derive(Default)]
pub struct FakeKms {
    pub down: AtomicBool,
    calls: AtomicU64,
    /// The box-awsrules key check fails (an AWS settings fault, §67.6): every use is refused.
    pub key_check_fails: AtomicBool,
    /// Decrypt fails with an AWS settings fault (AccessDenied after the request reached KMS, §67.6).
    pub decrypt_settings: AtomicBool,
    /// Every ARN `check_key` was asked about, in order.
    pub checked_keys: std::sync::Mutex<Vec<String>>,
    /// Retired mode A ARNs the image still lists (§71.15), oldest first; MODE_A_ARN is the newest.
    pub retired_mode_a: std::sync::Mutex<Vec<String>>,
    /// GenerateDataKey / Decrypt time out after the request may have reached AWS: the error
    /// carries a receipt with an empty request id (FORMATS §61.1 MaybeReached).
    pub answer_lost: AtomicBool,
    nonces: AtomicU64,
}

fn hex_to_bytes(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

impl FakeKms {
    fn nonce(&self) -> String {
        format!(
            "{:032x}",
            0x5eed_0000_0000_0000u128 + self.nonces.fetch_add(1, Ordering::SeqCst) as u128
        )
    }
    fn receipt(&self, op: KmsOp) -> KmsReceipt {
        KmsReceipt {
            op,
            aws_request_id: format!("fake-kms-{}", self.calls.fetch_add(1, Ordering::SeqCst)),
            client_nonce: self.nonce(),
        }
    }
    fn up(&self) -> Result<(), CipherError> {
        if self.down.load(Ordering::SeqCst) {
            Err(CipherError::unavailable("kms down"))
        } else {
            Ok(())
        }
    }
    fn binding(arn: &str, ctx: &BTreeMap<String, String>) -> Vec<u8> {
        let mut m = arn.as_bytes().to_vec();
        m.extend(canonical_bytes(ctx).unwrap());
        hex_to_bytes(&Hash32::of(&m).0)
    }
    /// The mode A key ARN (the same for every tenant, §67.1).
    pub fn alias(&self, _tenant: &TenantId) -> Option<String> {
        Some(MODE_A_ARN.into())
    }
    fn check(&self) -> Result<(), CipherError> {
        if self.key_check_fails.load(Ordering::SeqCst) {
            return Err(CipherError::settings(
                "key tag or policy does not match the template",
            ));
        }
        Ok(())
    }
}

impl TenantKms for FakeKms {
    async fn rulebook_key(
        &self,
        mode_c_key: Option<&str>,
    ) -> Result<(String, Vec<KmsReceipt>), CipherError> {
        self.up()?;
        self.check()?;
        Ok((mode_c_key.unwrap_or(MODE_A_ARN).to_string(), vec![]))
    }
    fn mode_a_arn(&self) -> String {
        MODE_A_ARN.into()
    }
    fn mode_a_arns(&self) -> Vec<String> {
        let mut v = self
            .retired_mode_a
            .lock()
            .map(|r| r.clone())
            .unwrap_or_default();
        v.push(MODE_A_ARN.into());
        v
    }
    async fn check_key(&self, key_arn: &str) -> Result<Vec<KmsReceipt>, CipherError> {
        self.up()?;
        if let Ok(mut c) = self.checked_keys.lock() {
            c.push(key_arn.to_string());
        }
        self.check()?;
        Ok(vec![])
    }
    async fn generate_data_key(
        &self,
        key_arn: &str,
        context: &BTreeMap<String, String>,
    ) -> Result<DataKey, CipherError> {
        self.up()?;
        if self.answer_lost.load(Ordering::SeqCst) {
            return Err(
                CipherError::unavailable("timeout after write").after(vec![KmsReceipt {
                    op: KmsOp::GenerateDataKey,
                    aws_request_id: String::new(),
                    client_nonce: self.nonce(),
                }]),
            );
        }
        let n = self.calls.load(Ordering::SeqCst);
        let key: [u8; 32] = hex_to_bytes(&Hash32::of(&n.to_be_bytes()).0)
            .try_into()
            .unwrap();
        let mut encrypted: Vec<u8> = key.iter().map(|b| b ^ 0xa5).collect();
        encrypted.extend(Self::binding(key_arn, context));
        Ok(DataKey {
            plaintext: Zeroizing::new(key),
            encrypted,
            receipt: self.receipt(KmsOp::GenerateDataKey),
        })
    }
    async fn decrypt_data_key(
        &self,
        key_arn: &str,
        encrypted: &[u8],
        context: &BTreeMap<String, String>,
    ) -> Result<(Zeroizing<[u8; 32]>, KmsReceipt), CipherError> {
        self.up()?;
        if self.decrypt_settings.load(Ordering::SeqCst) {
            return Err(CipherError::settings("AccessDeniedException")
                .after(vec![self.receipt(KmsOp::Decrypt)]));
        }
        if encrypted.len() != 64 || encrypted[32..] != Self::binding(key_arn, context)[..] {
            return Err(CipherError::rejected("InvalidCiphertextException")
                .after(vec![self.receipt(KmsOp::Decrypt)]));
        }
        let key: [u8; 32] = encrypted[..32]
            .iter()
            .map(|b| b ^ 0xa5)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        Ok((Zeroizing::new(key), self.receipt(KmsOp::Decrypt)))
    }
}

/// Fake WebAuthn: "signature" = SHA-256(credential_id || cose key || challenge).
pub fn fake_assertion(cred: &Credential, challenge: &[u8]) -> WebAuthnAssertion {
    let mut m = cred.credential_id.decode().unwrap();
    m.extend(cred.cose_public_key.decode().unwrap());
    m.extend(challenge);
    WebAuthnAssertion {
        credential_id: cred.credential_id.clone(),
        authenticator_data: B64u::encode(b"auth"),
        client_data_json: B64u::encode(b"{}"),
        signature: B64u::encode(&hex_to_bytes(&Hash32::of(&m).0)),
        user_handle: None,
    }
}

fn assertion_ok(cred: &Credential, challenge: &[u8], a: &WebAuthnAssertion) -> bool {
    a.credential_id == cred.credential_id
        && fake_assertion(cred, challenge).signature == a.signature
}

pub fn fake_sign(cred: &Credential, st: Statement) -> SignedStatement {
    let assertion = fake_assertion(cred, &st.challenge().unwrap());
    SignedStatement {
        statement: st,
        assertion,
    }
}

/// Fake registration: `attestation_object` carries the COSE key bytes; `possession` is the new
/// credential's assertion over SHA-256(canonical registration with possession = null) (§20.1).
pub fn fake_registration(
    cred: &Credential,
    keys_host: &str,
    recovery_code_hash: Hash32,
    recovers: Option<IdentityId>,
) -> IdentityRegistration {
    let mut reg = IdentityRegistration {
        v: FORMAT_VERSION,
        keys_host: keys_host.into(),
        challenge: B64u::encode(&[7u8; 32]),
        credential_id: cred.credential_id.clone(),
        attestation_object: cred.cose_public_key.clone(),
        client_data_json: B64u::encode(b"{}"),
        recovery_code_hash,
        possession: None,
        recovers,
    };
    let ch = hex_to_bytes(&canonical_hash(&reg).unwrap().0);
    reg.possession = Some(fake_assertion(cred, &ch));
    reg
}

fn verify_registration(
    reg: &IdentityRegistration,
    recovers: Option<&IdentityId>,
) -> Result<Credential, StatementRefusal> {
    // §28.1: a registration names what it is for.
    if reg.recovers.as_ref() != recovers {
        return Err(StatementRefusal::Malformed {
            detail: "registration purpose".into(),
        });
    }
    let cred = Credential {
        credential_id: reg.credential_id.clone(),
        cose_public_key: reg.attestation_object.clone(),
        added_at: 0,
    };
    let mut bare = reg.clone();
    bare.possession = None;
    let ch = hex_to_bytes(&canonical_hash(&bare).unwrap().0);
    match &reg.possession {
        Some(p) if assertion_ok(&cred, &ch, p) => Ok(cred),
        _ => Err(StatementRefusal::BadSignature),
    }
}

/// FORMATS §13.3: remove spaces and `-`, ASCII-lowercase, SHA-256 of the UTF-8 bytes.
pub fn recovery_code_hash(code: &str) -> Hash32 {
    let norm: String = code
        .chars()
        .filter(|c| *c != ' ' && *c != '-')
        .collect::<String>()
        .to_ascii_lowercase();
    Hash32::of(norm.as_bytes())
}

/// Stand-in for keys-passkeys' `Transition`: an identity write accepted by the live write path.
#[derive(Clone, Debug)]
pub struct FakeIdentityWrite {
    pub file: IdentityRecordFile,
    pub accepted: RecordBody,
}

/// Passkey stand-in for keys-passkeys. Statements: credential membership, host, identity,
/// signature; `Live` also the ±5 minute window and replay by statement hash. Identity chains:
/// every record must be exactly what its proof derives from the previous one (registration with
/// possession, AddPasskey with co-signature, RemovePasskey, recovery), no proof twice.
pub struct FakeVerifier {
    pub keys_hosts: BTreeSet<String>,
    seen: Mutex<BTreeSet<String>>,
    /// Statement hashes handed back through `release`, in call order.
    pub released: Mutex<Vec<Hash32>>,
    /// Statement hashes of pre-taken claims handed back through `release_claimed`.
    pub released_claims: Mutex<Vec<Hash32>>,
    /// The replay state can't answer (box-records not ready): live checks are `Unavailable`.
    pub replay_down: AtomicBool,
    /// §71.127: canary identities from the box-config, each with its one record.
    pub config_identities: Mutex<Vec<IdentityRecord>>,
}

impl FakeVerifier {
    /// Take the replay slot of `signed` as another (e.g. crashed) box did: a later live check of
    /// it is refused as a replay.
    pub fn mark_claimed(&self, signed: &SignedStatement) {
        let h = signed.statement.hash().unwrap();
        self.seen.lock().unwrap().insert(h.0);
    }

    pub fn new(keys_hosts: BTreeSet<String>) -> Self {
        FakeVerifier {
            keys_hosts,
            seen: Mutex::new(BTreeSet::new()),
            released: Mutex::new(Vec::new()),
            released_claims: Mutex::new(Vec::new()),
            replay_down: AtomicBool::new(false),
            config_identities: Mutex::new(Vec::new()),
        }
    }

    fn step(
        &self,
        prev: Option<&IdentityRecord>,
        file: &IdentityRecordFile,
    ) -> Result<(), StatementRefusal> {
        let bad = || StatementRefusal::Malformed {
            detail: "identity transition".into(),
        };
        let r = &file.record;
        if r.v != FORMAT_VERSION
            || !self.keys_hosts.contains(&r.keys_host)
            || r.credentials.is_empty()
            || r.credentials.len() > 20
        {
            return Err(bad());
        }
        let ids: BTreeSet<_> = r.credentials.iter().map(|c| &c.credential_id.0).collect();
        if ids.len() != r.credentials.len() {
            return Err(bad());
        }
        match prev {
            None => {
                if r.seq != 1 || r.prev_hash.is_some() {
                    return Err(bad());
                }
            }
            Some(p) => {
                if r.seq != p.seq + 1
                    || r.prev_hash != Some(canonical_hash(p).unwrap())
                    || r.identity != p.identity
                    || r.keys_host != p.keys_host
                    || r.at < p.at
                {
                    return Err(bad());
                }
            }
        }
        let same = |c: &Credential, d: &Credential| {
            c.credential_id == d.credential_id && c.cose_public_key == d.cose_public_key
        };
        match (&file.proof, prev) {
            (IdentityProof::Registration { registration }, None) => {
                if registration.keys_host != r.keys_host {
                    return Err(bad());
                }
                let c = verify_registration(registration, None)?;
                if r.credentials.len() != 1
                    || !same(&r.credentials[0], &c)
                    || Hash32::of(&c.cose_public_key.decode().unwrap()) != r.identity
                {
                    return Err(bad());
                }
                if r.recovery_code_hash != registration.recovery_code_hash
                    || r.cause != canonical_hash(registration).unwrap()
                {
                    return Err(bad());
                }
            }
            (
                IdentityProof::Statement {
                    signed,
                    co_signature,
                },
                Some(p),
            ) => {
                let st = &signed.statement;
                if st.identity != p.identity || st.keys_host != p.keys_host {
                    return Err(StatementRefusal::UnknownIdentity);
                }
                self.check(signed, p, None, false)?;
                if r.cause != st.hash().unwrap() || r.recovery_code_hash != p.recovery_code_hash {
                    return Err(bad());
                }
                match &st.body {
                    StatementBody::AddPasskey {
                        credential_id,
                        cose_public_key,
                    } => {
                        let new = Credential {
                            credential_id: credential_id.clone(),
                            cose_public_key: cose_public_key.clone(),
                            added_at: 0,
                        };
                        let ch = st.challenge().unwrap();
                        match co_signature {
                            Some(a) if assertion_ok(&new, &ch, a) => {}
                            _ => return Err(StatementRefusal::BadSignature),
                        }
                        let n = p.credentials.len();
                        if p.credentials
                            .iter()
                            .any(|c| c.credential_id == *credential_id)
                            || r.credentials.len() != n + 1
                            || r.credentials[..n] != p.credentials[..]
                            || !same(&r.credentials[n], &new)
                        {
                            return Err(bad());
                        }
                    }
                    StatementBody::RemovePasskey { credential_id } => {
                        if co_signature.is_some() {
                            return Err(bad());
                        }
                        let expected: Vec<Credential> = p
                            .credentials
                            .iter()
                            .filter(|c| c.credential_id != *credential_id)
                            .cloned()
                            .collect();
                        if expected.len() + 1 != p.credentials.len() || r.credentials != expected {
                            return Err(bad());
                        }
                    }
                    _ => return Err(bad()),
                }
            }
            (IdentityProof::Recovery { request }, Some(p)) => check_recovery(p, r, request)?,
            _ => return Err(bad()),
        }
        Ok(())
    }
}

fn check_recovery(
    p: &IdentityRecord,
    r: &IdentityRecord,
    req: &RecoveryRequest,
) -> Result<(), StatementRefusal> {
    if req.identity != p.identity
        || recovery_code_hash(&req.recovery_code.0) != p.recovery_code_hash
    {
        return Err(StatementRefusal::BadRecoveryCode);
    }
    let reg = &req.new_registration;
    let c = verify_registration(reg, Some(&p.identity))?;
    let bad = StatementRefusal::Malformed {
        detail: "recovery".into(),
    };
    if reg.keys_host != p.keys_host
        || r.credentials.len() != 1
        || r.credentials[0].credential_id != c.credential_id
        || r.credentials[0].cose_public_key != c.cose_public_key
    {
        return Err(bad);
    }
    let mut spent = req.clone();
    spent.recovery_code.0 = String::new();
    if r.recovery_code_hash != reg.recovery_code_hash || r.cause != canonical_hash(&spent).unwrap()
    {
        return Err(bad);
    }
    Ok(())
}

impl FakeVerifier {
    fn check(
        &self,
        signed: &SignedStatement,
        signer: &IdentityRecord,
        live_now: Option<UnixMillis>,
        claim: bool,
    ) -> Result<(), StatementRefusal> {
        let st = &signed.statement;
        if st.identity != signer.identity {
            return Err(StatementRefusal::UnknownIdentity);
        }
        if st.keys_host != signer.keys_host {
            return Err(StatementRefusal::KeysHostMismatch);
        }
        let cred = signer
            .credentials
            .iter()
            .find(|c| c.credential_id == signed.assertion.credential_id)
            .ok_or(StatementRefusal::UnknownCredential)?;
        if !assertion_ok(cred, &st.challenge().unwrap(), &signed.assertion) {
            return Err(StatementRefusal::BadSignature);
        }
        if let Some(now) = live_now {
            if (st.issued_at - now).abs() > 5 * 60 * 1000 {
                return Err(StatementRefusal::StatementExpired);
            }
            if claim && !self.seen.lock().unwrap().insert(st.hash().unwrap().0) {
                return Err(StatementRefusal::NonceReused);
            }
        }
        Ok(())
    }
}

/// Stand-in for keys-intake's `ReplayClaims::Claimed`: the replay slot of one statement, taken
/// before any KMS work (§67.16). Fields are public so tests can hand over a claim for another
/// statement; the real token is opaque.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeClaim {
    pub identity: IdentityId,
    pub statement_hash: Hash32,
}

impl FakeVerifier {
    /// keys-intake's claim: takes the statement's replay slot, or `None` if it is taken.
    pub fn claim(&self, signed: &SignedStatement) -> Option<FakeClaim> {
        let h = signed.statement.hash().unwrap();
        self.seen
            .lock()
            .unwrap()
            .insert(h.0.clone())
            .then(|| FakeClaim {
                identity: signed.statement.identity.clone(),
                statement_hash: h,
            })
    }
}

/// keys-passkeys' §65.3 rule: every stored file carries a box signature the check vouches for
/// over this file's own payload.
fn box_signed_ok(f: &IdentityRecordFile, check: &BoxVerdicts) -> bool {
    f.box_signature.as_ref().is_some_and(|sig| {
        let mut unsigned = f.clone();
        unsigned.box_signature = None;
        box_file_payload(&unsigned).is_ok_and(|p| check.verified(&p, sig))
    })
}

impl StatementVerifier for FakeVerifier {
    /// The verified records, oldest first.
    type Chain = Vec<IdentityRecord>;
    type IdentityWrite = FakeIdentityWrite;
    type ReplayClaimed = FakeClaim;
    fn config_identity(
        &self,
        identity: &IdentityId,
    ) -> Option<Result<(Self::Chain, IdentityRecord), StatementRefusal>> {
        let list = self.config_identities.lock().unwrap();
        let r = list.iter().find(|r| &r.identity == identity)?.clone();
        Some(Ok((vec![r.clone()], r)))
    }
    fn identity_write_parts<'a>(
        &self,
        w: &'a FakeIdentityWrite,
    ) -> (&'a IdentityRecordFile, &'a RecordBody) {
        (&w.file, &w.accepted)
    }
    fn identity_write_statement<'a>(
        &self,
        w: &'a FakeIdentityWrite,
    ) -> Option<&'a SignedStatement> {
        match &w.file.proof {
            IdentityProof::Statement { signed, .. } => Some(signed),
            _ => None,
        }
    }
    fn verify_live(
        &self,
        signed: &SignedStatement,
        chain: &Self::Chain,
        now: TrustedNow,
    ) -> Result<(), LiveRefusal> {
        if self.replay_down.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(LiveRefusal::Unavailable("replay state not ready".into()));
        }
        let newest = chain.last().ok_or(StatementRefusal::UnknownIdentity)?;
        Ok(self.check(signed, newest, Some(now_ms(now)), true)?)
    }
    fn verify_live_claimed(
        &self,
        signed: &SignedStatement,
        chain: &Self::Chain,
        now: TrustedNow,
        claimed: &FakeClaim,
    ) -> Result<(), LiveRefusal> {
        let h = signed.statement.hash().unwrap();
        if claimed.statement_hash != h || claimed.identity != signed.statement.identity {
            return Err(StatementRefusal::NonceReused.into());
        }
        let newest = chain.last().ok_or(StatementRefusal::UnknownIdentity)?;
        Ok(self.check(signed, newest, Some(now_ms(now)), false)?)
    }
    fn release_claimed(&self, claimed: FakeClaim) {
        self.seen.lock().unwrap().remove(&claimed.statement_hash.0);
        self.released_claims
            .lock()
            .unwrap()
            .push(claimed.statement_hash);
    }
    fn verify_stored(
        &self,
        signed: &SignedStatement,
        signer: &IdentityRecord,
    ) -> Result<(), StatementRefusal> {
        self.check(signed, signer, None, false)
    }
    fn verify_identity_chain(
        &self,
        files: &[IdentityRecordFile],
        box_signed: &BoxVerdicts,
    ) -> Result<Self::Chain, (u64, StatementRefusal)> {
        let mut causes = BTreeSet::new();
        for (i, f) in files.iter().enumerate() {
            if !box_signed_ok(f, box_signed) {
                return Err((
                    f.record.seq,
                    StatementRefusal::Malformed {
                        detail: "no valid box signature".into(),
                    },
                ));
            }
            if !causes.insert(f.record.cause.clone()) {
                return Err((f.record.seq, StatementRefusal::NonceReused));
            }
            self.step(i.checked_sub(1).map(|j| &files[j].record), f)
                .map_err(|e| (f.record.seq, e))?;
        }
        Ok(files.iter().map(|f| f.record.clone()).collect())
    }
    fn verify_identity_append(
        &self,
        prefix: &[IdentityRecordFile],
        box_signed: &BoxVerdicts,
        write: &FakeIdentityWrite,
    ) -> Result<(), StatementRefusal> {
        if !prefix.is_empty() {
            self.verify_identity_chain(prefix, box_signed)
                .map_err(|(_, e)| e)?;
        }
        let new = &write.file;
        if prefix.iter().any(|f| f.record.cause == new.record.cause) {
            return Err(StatementRefusal::NonceReused);
        }
        self.step(prefix.last().map(|f| &f.record), new)
    }
    /// Give the replay slot back (keys-passkeys `NonceLedger::release`) and count the call.
    fn release(&self, signed: &SignedStatement) {
        let h = signed.statement.hash().unwrap();
        self.seen.lock().unwrap().remove(&h.0);
        self.released.lock().unwrap().push(h);
    }
}

/// The box record key stand-in. A box record verifies if its `sig` is `B64u("fake-box")`. A file
/// signature is SHA-256(prefix || payload) under the fake key id; like box-records, only a
/// canonical identity / key / rule-book file with no signature can be signed. `switched_off_from`
/// models the §34.3 history: files stored at or after it no longer count.
#[derive(Default)]
pub struct FakeBoxKeys {
    pub switched_off_from: Mutex<Option<UnixMillis>>,
    pub down: AtomicBool,
}

pub fn fake_record_key_id() -> Hash32 {
    Hash32::of(b"fake-record-key")
}

fn is_signable_file(unsigned: &[u8]) -> bool {
    fn ok<T: serde::de::DeserializeOwned + serde::Serialize>(
        b: &[u8],
        unsigned: fn(&T) -> bool,
    ) -> bool {
        serde_json::from_slice::<T>(b)
            .ok()
            .is_some_and(|f| unsigned(&f) && canonical_bytes(&f).ok().as_deref() == Some(b))
    }
    ok::<IdentityRecordFile>(unsigned, |f| f.box_signature.is_none())
        || ok::<pb_formats::keys::KeyRecordFile>(unsigned, |f| f.box_signature.is_none())
        || ok::<pb_formats::rulebook::RuleBookFile>(unsigned, |f| f.box_signature.is_none())
}

fn fake_file_sig(unsigned: &[u8]) -> B64u {
    let mut m = pb_formats::record::BOX_FILE_SIGNING_PREFIX.to_vec();
    m.extend(unsigned);
    B64u::encode(&hex_to_bytes(&Hash32::of(&m).0))
}

impl BoxKeys for FakeBoxKeys {
    fn sign_file(&self, unsigned: &[u8]) -> Result<pb_formats::record::BoxFileSignature, String> {
        if !is_signable_file(unsigned) {
            return Err("not a canonical unsigned chain file".into());
        }
        Ok(pb_formats::record::BoxFileSignature {
            record_key_id: fake_record_key_id(),
            sig: fake_file_sig(unsigned),
        })
    }
    async fn verify_file(
        &self,
        unsigned: &[u8],
        signature: &pb_formats::record::BoxFileSignature,
        stored_at: UnixMillis,
    ) -> Result<bool, String> {
        if self.down.load(Ordering::SeqCst) {
            return Err("switch history unreachable".into());
        }
        let off = self
            .switched_off_from
            .lock()
            .unwrap()
            .is_some_and(|t| stored_at >= t);
        Ok(!off
            && is_signable_file(unsigned)
            && signature.record_key_id == fake_record_key_id()
            && signature.sig == fake_file_sig(unsigned))
    }
    fn verify_record(&self, record: &BoxRecord) -> Result<(), String> {
        if record.sig == B64u::encode(b"fake-box") {
            Ok(())
        } else {
            Err("signature does not verify under a pinned record key".into())
        }
    }
}

/// The ledger stand-in: the box's writer and its reader in one. Views are computed from what was
/// actually written, so a failed write is invisible to the next start, as in real life.
pub struct MemLedger<'c> {
    clock: &'c Clock,
    #[allow(clippy::type_complexity)]
    pub written: Mutex<Vec<(Option<TenantId>, Option<IdentityId>, RecordBody, UnixMillis)>>,
    pub down: AtomicBool,
    pub reads_down: AtomicBool,
    /// Reads of this one subject (a tenant or identity id) fail; others are served.
    pub reads_down_for: Mutex<Option<Hash32>>,
    /// Writes to this identity stream are refused as pb-ledger refuses a shredded one (`stream_closed`).
    pub closed_identity: Mutex<Option<IdentityId>>,
    /// FORMATS §71.158: reads of this subject fail as box-main's pin check does for a signer absent from the report;
    /// `stranded_reads` counts them.
    pub stranded_for: Mutex<Option<Hash32>>,
    pub stranded_reads: AtomicU64,
    /// Refuse only head records (`StatementAccepted`, `EnforcingVersion`): a crash between the
    /// S3 write and the ledger write (§21.3).
    pub refuse_heads: AtomicBool,
    /// Head records are signed and queued (they land, but the writer reports `Queued`).
    pub queue_heads: AtomicBool,
    /// Head records are signed and dropped (they never land).
    pub drop_heads: AtomicBool,
    /// Every record is signed and dropped.
    pub drop_all: AtomicBool,
    /// FORMATS §71.153: records at an index below this were signed by ANOTHER box (before an upgrade).
    pub foreign_before: AtomicU64,
}

impl<'c> MemLedger<'c> {
    pub fn new(clock: &'c Clock) -> Self {
        MemLedger {
            clock,
            written: Mutex::new(Vec::new()),
            down: AtomicBool::new(false),
            reads_down: AtomicBool::new(false),
            reads_down_for: Mutex::new(None),
            closed_identity: Mutex::new(None),
            stranded_for: Mutex::new(None),
            stranded_reads: AtomicU64::new(0),
            refuse_heads: AtomicBool::new(false),
            queue_heads: AtomicBool::new(false),
            drop_heads: AtomicBool::new(false),
            drop_all: AtomicBool::new(false),
            foreign_before: AtomicU64::new(0),
        }
    }
    /// Every record written, except the §71.158 approver copies (an `EnforcingVersion` also filed in an identity
    /// stream); those are [`Self::approver_copies`].
    pub fn bodies(&self) -> Vec<RecordBody> {
        self.written
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, i, b, _)| !is_approver_copy(i, b))
            .map(|(_, _, b, _)| b.clone())
            .collect()
    }
    /// FORMATS §71.158: the `EnforcingVersion` copies filed in approvers' identity streams, with that identity.
    pub fn approver_copies(&self) -> Vec<(IdentityId, RecordBody)> {
        self.written
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, i, b, _)| is_approver_copy(i, b))
            .map(|(_, i, b, _)| (i.clone().expect("an identity stream"), b.clone()))
            .collect()
    }
    /// Forget records (a ledger that lost or withheld them).
    pub fn forget(&self, f: impl Fn(&RecordBody) -> bool) {
        self.written.lock().unwrap().retain(|(_, _, b, _)| !f(b));
    }
}

impl RecordWriter for MemLedger<'_> {
    async fn write(
        &self,
        tenant: Option<&TenantId>,
        identity: Option<&IdentityId>,
        body: RecordBody,
    ) -> Result<(), WriteError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(WriteError::Failed("ledger unreachable".into()));
        }
        let head = matches!(
            body,
            RecordBody::StatementAccepted { .. } | RecordBody::EnforcingVersion { .. }
        );
        if head && self.refuse_heads.load(Ordering::SeqCst) {
            return Err(WriteError::Failed("ledger unreachable".into()));
        }
        if identity.is_some() && self.closed_identity.lock().unwrap().as_ref() == identity {
            return Err(WriteError::Dropped("stream_closed".into()));
        }
        if self.drop_all.load(Ordering::SeqCst) {
            return Err(WriteError::Dropped("stream closed".into()));
        }
        if head && self.drop_heads.load(Ordering::SeqCst) {
            return Err(WriteError::Dropped("stream closed".into()));
        }
        let queued = head && self.queue_heads.load(Ordering::SeqCst);
        let at = self.clock.tick();
        self.written
            .lock()
            .unwrap()
            .push((tenant.cloned(), identity.cloned(), body, at));
        if queued {
            Err(WriteError::Queued)
        } else {
            Ok(())
        }
    }
}

impl LedgerReader for MemLedger<'_> {
    /// Like pb-ledger (§19.7): only records written to `owner`'s stream are found.
    async fn view(
        &self,
        chain: &str,
        id: &Hash32,
        owner: &HeadOwner,
    ) -> Result<LedgerView, String> {
        if self.stranded_for.lock().unwrap().as_ref() == Some(id) {
            self.stranded_reads.fetch_add(1, Ordering::SeqCst);
            return Err(format!("{}{}", crate::STRANDED_SIGNER, "e2".repeat(48)));
        }
        if self.reads_down.load(Ordering::SeqCst)
            || self.reads_down_for.lock().unwrap().as_ref() == Some(id)
        {
            return Err("ledger unreachable".into());
        }
        let mut v = LedgerView::default();
        let foreign = self.foreign_before.load(Ordering::SeqCst);
        for (ix, (tenant_stream, identity_stream, b, _at)) in
            (0u64..).zip(self.written.lock().unwrap().iter())
        {
            let in_stream = match owner {
                HeadOwner::Tenant(t) => tenant_stream.as_ref() == Some(t),
                HeadOwner::Identity(i) => identity_stream.as_ref() == Some(i),
            };
            if !in_stream {
                continue;
            }
            match b {
                RecordBody::EnforcingVersion {
                    tenant,
                    version,
                    rulebook_hash,
                    rulebook_kms_key_arn,
                } if chain == "rulebook" && tenant == id => {
                    v.head = Some(v.head.unwrap_or(0).max(*version));
                    // As pb-ledger serves it (boxread.go pickRulebookSeq, FORMATS §71.153): a newer
                    // version replaces; at the same version the FIRST-arrived content (version, hash) stays, and
                    // of the rows with that content one signed by a pinned (this box's) key comes first, then
                    // arrival. A later row with other content at the same version is never served.
                    let this_foreign = ix < foreign;
                    let take = match &v.enforced {
                        None => true,
                        Some((e, _)) if *version > *e => true,
                        Some((e, h)) if *version == *e && h == rulebook_hash => {
                            v.enforced_by_other_key && !this_foreign
                        }
                        Some(_) => false,
                    };
                    if take {
                        v.enforced = Some((*version, rulebook_hash.clone()));
                        v.enforced_by_other_key = this_foreign;
                    }
                    let served = v
                        .enforced
                        .as_ref()
                        .is_some_and(|(e, h)| e == version && h == rulebook_hash);
                    // Once recorded, a key is never unset by a key-less record (a
                    // pre-v0.29 box after a rollback).
                    if served && rulebook_kms_key_arn.is_some() {
                        v.enforced_key_arn = rulebook_kms_key_arn.clone();
                    }
                }
                RecordBody::StatementAccepted { head: Some(h), .. }
                    if h.chain == chain && h.id == *id =>
                {
                    v.head = Some(v.head.unwrap_or(0).max(h.seq));
                }
                RecordBody::TenantStopped {
                    tenant,
                    reason,
                    log_seq,
                    ..
                } if chain == "rulebook"
                    && tenant == id
                    && v.stop.as_ref().is_none_or(|s| *log_seq >= s.log_seq) =>
                {
                    v.stop = Some(RecordedStop {
                        reason: *reason,
                        log_seq: *log_seq,
                    })
                }
                RecordBody::ChainStopped {
                    head,
                    reason,
                    log_seq,
                } if head.chain == chain
                    && head.id == *id
                    && v.stop.as_ref().is_none_or(|s| *log_seq >= s.log_seq) =>
                {
                    v.stop = Some(RecordedStop {
                        reason: *reason,
                        log_seq: *log_seq,
                    })
                }
                _ => {}
            }
        }
        Ok(v)
    }
}

/// Release-log stand-in (box-freshness, §27.2): entries are numbered from 1 (genesis); on
/// switches and other entries take the next seq.
pub struct FakeSwitches<'c> {
    _clock: &'c Clock,
    latest: AtomicU64,
    pub on: Mutex<Vec<(SwitchScope, u64)>>,
    pub down: AtomicBool,
}
impl<'c> FakeSwitches<'c> {
    pub fn new(clock: &'c Clock) -> Self {
        FakeSwitches {
            _clock: clock,
            latest: AtomicU64::new(1),
            on: Mutex::new(Vec::new()),
            down: AtomicBool::new(false),
        }
    }
    /// An on_switch appended to the log now.
    pub fn switch_on(&self, scope: SwitchScope) {
        let seq = self.latest.fetch_add(1, Ordering::SeqCst) + 1;
        self.on.lock().unwrap().push((scope, seq));
    }
    /// Any other entry appended to the log.
    pub fn other_entry(&self) {
        self.latest.fetch_add(1, Ordering::SeqCst);
    }
    pub fn latest(&self) -> u64 {
        self.latest.load(Ordering::SeqCst)
    }
}
impl SwitchReader for FakeSwitches<'_> {
    async fn latest_seq(&self) -> Result<u64, String> {
        if self.down.load(Ordering::SeqCst) {
            return Err("release log unreachable".into());
        }
        Ok(self.latest.load(Ordering::SeqCst))
    }
    async fn on_switch_after(&self, scope: &SwitchScope, after_seq: u64) -> Result<bool, String> {
        if self.down.load(Ordering::SeqCst) {
            return Err("release log unreachable".into());
        }
        Ok(self
            .on
            .lock()
            .unwrap()
            .iter()
            .any(|(s, seq)| s == scope && *seq > after_seq))
    }
}

/// A test passkey (seed → distinct credential and COSE key).
pub fn passkey(seed: u8) -> Credential {
    Credential {
        credential_id: B64u::encode(&[seed, 1, 2, 3]),
        cose_public_key: B64u::encode(&[0xa5, seed, seed, seed]),
        added_at: 0,
    }
}

/// Seq 1 of a new identity for `cred`, with its registration proof.
pub fn first_identity(
    cred: &Credential,
    keys_host: &str,
    recovery_code: &str,
    at: UnixMillis,
) -> IdentityRecordFile {
    let registration = fake_registration(cred, keys_host, recovery_code_hash(recovery_code), None);
    let record = IdentityRecord {
        v: FORMAT_VERSION,
        identity: Hash32::of(&cred.cose_public_key.decode().unwrap()),
        seq: 1,
        prev_hash: None,
        keys_host: keys_host.into(),
        credentials: vec![cred.clone()],
        recovery_code_hash: registration.recovery_code_hash.clone(),
        cause: canonical_hash(&registration).unwrap(),
        at,
    };
    IdentityRecordFile {
        record,
        proof: IdentityProof::Registration { registration },
        box_signature: None,
    }
}

/// The ledger record that names a chain write (§17.3, §21.1).
pub fn accepted_for(
    statement_hash: Hash32,
    identity: IdentityId,
    kind: &str,
    head: pb_formats::record::RecordHead,
) -> RecordBody {
    RecordBody::StatementAccepted {
        statement_hash,
        identity,
        statement_kind: kind.into(),
        head: Some(head),
        backfilled: false,
    }
}

pub type TestEnv<'a> = crate::env::Env<
    &'a MemStore<'a>,
    EnvelopeCipher<&'a FakeKms>,
    &'a FakeVerifier,
    FakeBoxKeys,
    &'a MemLedger<'a>,
    &'a MemLedger<'a>,
    &'a FakeSwitches<'a>,
>;

pub fn canonical(v: &impl serde::Serialize) -> Vec<u8> {
    canonical_bytes(v).unwrap()
}

fn is_approver_copy(identity: &Option<IdentityId>, body: &RecordBody) -> bool {
    identity.is_some() && matches!(body, RecordBody::EnforcingVersion { .. })
}
