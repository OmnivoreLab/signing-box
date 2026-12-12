//! Verifying a signed statement: WebAuthn get (FORMATS 5, 13.2, 13.5, 17.2).
//!
//! At submission use [`verify_statement`] (all of 5.1-5.7), or
//! [`crate::identity::submit_passkey_statement`] for `AddPasskey` / `RemovePasskey`. On success the
//! caller follows FORMATS 21:
//! 1. write the chain object the statement produces (key record, rule-book version, identity
//!    version) to S3 with `If-None-Match: *`; settle an ambiguous reply by re-reading the key;
//! 2. only after S3 holds it, write `StatementAccepted` ([`VerifiedStatement::accepted_record_body`],
//!    naming the new head) to the ledger, retrying until it lands;
//! 3. report "accepted" only after both.
//!
//! Release the replay claim ([`NonceLedger::release`]) **only** when the S3 write was definitely
//! refused (after the re-read). Never release it once S3 holds the object: the statement took
//! effect, and releasing would let it be applied again.
//!
//! To re-check a stored statement against a given identity record, use
//! [`verify_statement_signature`]: steps 5.1-5.5 only, returning a [`StatementSignature`]. Examples:
//! a rule-book approval against the approver's record at the object's S3 LastModified time
//! (FORMATS 17.2), or an identity-chain proof (17.1). Time and replay (5.6) belong to submission,
//! so a `StatementSignature` can never stand in for a [`VerifiedStatement`].

use crate::authdata::AuthenticatorData;
use crate::clientdata::{self, TYPE_GET};
use crate::config::{KeysHost, PasskeyConfig};
use crate::cose::CosePublicKey;
use crate::decode_limited;
use crate::error::Refusal;
use crate::TrustedNow;
use pb_formats::identity::IdentityRecord;
use pb_formats::record::{RecordBody, RecordHead};
use pb_formats::statement::{SignedStatement, Statement, StatementBody, WebAuthnAssertion};
use pb_formats::{B64u, Hash32, IdentityId, UnixMillis, FORMAT_VERSION};
use sha2::{Digest, Sha256};

/// The ledger could not answer the replay check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayCheckUnavailable;

/// FORMATS 13.2 replay protection. The implementation (box-records) must:
/// - make [`NonceLedger::claim`] **atomic**: for one `(identity, statement_hash)`, at most one
///   caller ever gets `Ok(true)`, including concurrent callers in this boot;
/// - remember every claim of this boot in memory (so the ledger operator cannot hide one by
///   withholding records), and after a restart consult the box's own signed `StatementAccepted`
///   records at or after `not_before`;
/// - after a restart, before answering claims, adopt (or count as accepted) the chain versions
///   S3 holds ahead of the ledger (FORMATS 21.3), since their statements already took effect.
///
/// `not_before` = `issued_at - 5 min`: any earlier acceptance of the same statement happened at or
/// after that time, because 5.6 only accepts within ±5 minutes of `issued_at`. Two acceptances
/// can therefore be up to 10 minutes apart.
pub trait NonceLedger {
    /// Claims `(identity, statement_hash)`. `Ok(true)`: newly claimed, go ahead. `Ok(false)`:
    /// already accepted or claimed. `Err`: the box cannot tell, so the statement is refused.
    fn claim(
        &self,
        identity: &IdentityId,
        statement_hash: &Hash32,
        not_before: UnixMillis,
    ) -> Result<bool, ReplayCheckUnavailable>;
    /// Gives back a claim whose S3 write was definitely refused, so the user can retry. Never call
    /// it once S3 holds the object (FORMATS 21).
    fn release(&self, identity: &IdentityId, statement_hash: &Hash32);
}

/// FORMATS 5.7: whether the statement's body is allowed for this identity. The owner of each body
/// decides: keys-intake for key bodies, box-rulebook for `RuleBookVersion`. Passkey bodies go
/// through [`crate::identity::submit_passkey_statement`] instead.
pub trait BodyPolicy {
    fn check(&self, record: &IdentityRecord, statement: &Statement) -> Result<(), String>;
}

impl<F: Fn(&IdentityRecord, &Statement) -> Result<(), String>> BodyPolicy for F {
    fn check(&self, record: &IdentityRecord, statement: &Statement) -> Result<(), String> {
        self(record, statement)
    }
}

/// What steps 5.1-5.5 established about a statement: who signed it, and that the signature is
/// valid for the given identity record. It says nothing about time, replay or policy.
#[derive(Clone, Debug, PartialEq)]
pub struct StatementSignature {
    /// Canonical hash of the statement (FORMATS 1). It is the replay key and the identity record's `cause`.
    pub statement_hash: Hash32,
    pub identity: IdentityId,
    /// The body's `kind` tag, e.g. `connect_key`.
    pub kind: String,
    /// The credential that signed.
    pub credential_id: B64u,
}

/// A statement that passed every check at submission (FORMATS 5.1-5.7): fresh, claimed against
/// replay, and allowed. Only this crate can create one. It is bound to the identity record it was
/// checked against.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedStatement {
    sig: StatementSignature,
    record_seq: u64,
    record_hash: Hash32,
}

impl VerifiedStatement {
    pub fn statement_hash(&self) -> &Hash32 {
        &self.sig.statement_hash
    }
    pub fn identity(&self) -> &IdentityId {
        &self.sig.identity
    }
    pub fn kind(&self) -> &str {
        &self.sig.kind
    }
    pub fn credential_id(&self) -> &B64u {
        &self.sig.credential_id
    }
    /// Seq and canonical hash of the identity record it was verified against. Apply the change
    /// only while that record is still the identity's newest.
    pub fn record(&self) -> (u64, &Hash32) {
        (self.record_seq, &self.record_hash)
    }

    /// The ledger record for this acceptance. Write it after the S3 object it names, before
    /// reporting "accepted" (FORMATS 21.1). `head` is the stored chain record this acceptance
    /// produces (FORMATS 17.3): the key record for key bodies, the rule-book version for
    /// `RuleBookVersion`.
    pub fn accepted_record_body(&self, head: Option<RecordHead>) -> RecordBody {
        RecordBody::StatementAccepted {
            statement_hash: self.sig.statement_hash.clone(),
            identity: self.sig.identity.clone(),
            statement_kind: self.sig.kind.clone(),
            backfilled: false,
            head,
        }
    }
}

/// FORMATS 5.1-5.7 at submission, against the newest version of the signer's verified `chain`
/// (None if the store answered that the identity has no versions; an unreachable store is a 503,
/// never `None`). Taking an [`crate::IdentityChain`] rather than a record means a version planted
/// in S3 can never authorise a statement: it would need a passkey-signed proof (FORMATS 17.1).
/// The chain was verified from box-signed files (FORMATS 29, 65.3), or built by this crate's own
/// write path from [`crate::Transition`]s. `now` is
/// trusted time (47). The replay claim is taken last, after every other check has passed. Passkey bodies are refused here; use
/// [`crate::identity::submit_passkey_statement`], which also builds the identity transition.
pub fn verify_statement(
    cfg: &PasskeyConfig,
    signed: &SignedStatement,
    co_signature: Option<&WebAuthnAssertion>,
    chain: Option<&crate::IdentityChain>,
    now: TrustedNow,
    nonces: &dyn NonceLedger,
    policy: &dyn BodyPolicy,
) -> Result<VerifiedStatement, Refusal> {
    // 20.1: a co-signature belongs only to AddPasskey.
    if co_signature.is_some() {
        return Err(Refusal::ProofOfPossession(
            "only add_passkey carries a co_signature",
        ));
    }
    let record = chain.ok_or(Refusal::UnknownIdentity)?.newest();
    let (verified, ()) = verify_fresh(cfg, signed, record, now, nonces, |record, st, _| {
        if matches!(
            st.body,
            StatementBody::AddPasskey { .. } | StatementBody::RemovePasskey { .. }
        ) {
            return Err(Refusal::NotAllowed(
                "passkey statements go through submit_passkey_statement".into(),
            ));
        }
        // FORMATS 71.146: a read is never a state change.
        if matches!(st.body, StatementBody::ReadMyEvents { .. }) {
            return Err(Refusal::NotAllowed(
                "read_my_events goes only to the read route".into(),
            ));
        }
        policy.check(record, st).map_err(Refusal::NotAllowed)
    })?;
    Ok(verified)
}

/// 5.1-5.5, then 5.6 time, then `check` (5.7: policy, or building the transition), then the
/// replay claim (5.6, 13.2) last, so a refused statement never holds a claim.
pub(crate) fn verify_fresh<T>(
    cfg: &PasskeyConfig,
    signed: &SignedStatement,
    record: &IdentityRecord,
    now: TrustedNow,
    nonces: &dyn NonceLedger,
    check: impl FnOnce(&IdentityRecord, &Statement, &StatementSignature) -> Result<T, Refusal>,
) -> Result<(VerifiedStatement, T), Refusal> {
    let sig = verify_statement_signature(cfg, signed, record)?;
    let st = &signed.statement;
    check_issued_at(st, crate::millis(now))?;
    let out = check(record, st, &sig)?;
    let not_before = st.issued_at.saturating_sub(crate::STATEMENT_SKEW_MS);
    match nonces.claim(&record.identity, &sig.statement_hash, not_before) {
        Ok(true) => {}
        Ok(false) => return Err(Refusal::NonceReused),
        Err(ReplayCheckUnavailable) => return Err(Refusal::ReplayCheckUnavailable),
    }
    let record_hash = pb_formats::canonical::canonical_hash(record)
        .map_err(|_| Refusal::Internal("hashing identity record"))?;
    Ok((
        VerifiedStatement {
            sig,
            record_seq: record.seq,
            record_hash,
        },
        out,
    ))
}

/// The pre-flight before KMS work (FORMATS 65.2): 5.1-5.5 against the newest version of the
/// signer's verified `chain`, and the 5.6 time window against trusted `now`. It takes **no** replay
/// claim and checks no body policy, so a pass authorises nothing by itself: the statement is
/// verified again in full (with its claim) when its change is written. keys-intake runs it before
/// any KMS call, so an unauthenticated or stale statement never costs one.
pub fn verify_statement_preflight(
    cfg: &PasskeyConfig,
    signed: &SignedStatement,
    chain: &crate::IdentityChain,
    now: TrustedNow,
) -> Result<StatementSignature, Refusal> {
    // FORMATS 71.146: a read never pre-flights a state change.
    if matches!(signed.statement.body, StatementBody::ReadMyEvents { .. }) {
        return Err(Refusal::NotAllowed(
            "read_my_events goes only to the read route".into(),
        ));
    }
    let sig = verify_statement_signature(cfg, signed, chain.newest())?;
    check_issued_at(&signed.statement, crate::millis(now))?;
    Ok(sig)
}

/// FORMATS 5.6 (time part): `issued_at` within ±5 minutes of `at`.
pub(crate) fn check_issued_at(st: &Statement, at: UnixMillis) -> Result<(), Refusal> {
    if (at as i128 - st.issued_at as i128).abs() > crate::STATEMENT_SKEW_MS as i128 {
        return Err(Refusal::StatementTime);
    }
    Ok(())
}

/// FORMATS 5.1-5.5 against `record`: the statement is for this identity and keys host, and is
/// signed by one of `record`'s credentials with a valid WebAuthn assertion from the exact keys
/// host. It does **not** check time, replay, body policy or an `AddPasskey` co-signature. Use
/// [`verify_statement`] or [`crate::identity::submit_passkey_statement`] at submission.
pub fn verify_statement_signature(
    cfg: &PasskeyConfig,
    signed: &SignedStatement,
    record: &IdentityRecord,
) -> Result<StatementSignature, Refusal> {
    let st = &signed.statement;

    // 5.1: version; the record is this identity's; keys host equal and served by this box.
    if st.v != FORMAT_VERSION {
        return Err(Refusal::UnsupportedVersion);
    }
    if record.v != FORMAT_VERSION {
        return Err(Refusal::BrokenRecordChain("record version"));
    }
    if record.identity != st.identity {
        return Err(Refusal::UnknownIdentity);
    }
    if st.keys_host != record.keys_host {
        return Err(Refusal::KeysHostMismatch);
    }
    let host = cfg
        .served_host(&record.keys_host)
        .ok_or(Refusal::KeysHostNotServed)?;
    let nonce = st.nonce.decode().map_err(|_| Refusal::Malformed("nonce"))?;
    if nonce.len() != crate::STATEMENT_NONCE_LEN {
        return Err(Refusal::Malformed("nonce"));
    }

    // 5.2: the credential is one of the record's.
    let credential_id = decode_limited(
        &signed.assertion.credential_id,
        crate::MAX_CREDENTIAL_ID,
        "credential_id",
    )?;
    let credential = record
        .credentials
        .iter()
        .find(|c| c.credential_id.decode().is_ok_and(|id| id == credential_id))
        .ok_or(Refusal::UnknownCredential)?;
    // A stored key that no longer parses is a broken record, not the user's fault.
    let cose = credential
        .cose_public_key
        .decode()
        .map_err(|_| Refusal::BrokenRecordChain("stored COSE key"))?;
    let key =
        CosePublicKey::parse(&cose).map_err(|_| Refusal::BrokenRecordChain("stored COSE key"))?;

    // 5.3-5.5 over challenge = SHA-256(canonical statement).
    let challenge = st
        .challenge()
        .map_err(|_| Refusal::Malformed("statement"))?;
    verify_assertion(host, &credential_id, &key, &signed.assertion, &challenge)?;

    Ok(StatementSignature {
        statement_hash: st.hash().map_err(|_| Refusal::Malformed("statement"))?,
        identity: record.identity.clone(),
        kind: body_kind(st)?,
        credential_id: credential.credential_id.clone(),
    })
}

/// FORMATS 5.3-5.5 for one assertion. It must be by `credential_id` with `key`, over `challenge`,
/// and from exactly `https://<host>`. Used for statement signatures, registration proof of
/// possession (20.1) and `AddPasskey` co-signatures (20.1).
pub(crate) fn verify_assertion(
    host: &KeysHost,
    credential_id: &[u8],
    key: &CosePublicKey,
    assertion: &WebAuthnAssertion,
    challenge: &[u8],
) -> Result<(), Refusal> {
    verify_assertion_at(
        host,
        &host.origin(),
        credential_id,
        key,
        assertion,
        challenge,
    )
}

/// FORMATS 71.42: the docs gate's sign-in check: exactly [`verify_assertion`]'s 5.3-5.5 path for a passkey of
/// `host` (rpIdHash = SHA-256(host)), with the expected clientDataJSON origin `origin` (a related origin, never a
/// keys host). `cose_key` is the credential's stored COSE key, parsed with the same algorithms and limits (20).
/// For the docs site only: box crates are refused this function by clippy (`disallowed-methods`), so a docs
/// sign-in can never authorise a key action.
pub fn verify_related_origin_assertion(
    host: &KeysHost,
    origin: &crate::config::RelatedOrigin,
    credential_id: &[u8],
    cose_key: &[u8],
    assertion: &WebAuthnAssertion,
    challenge: &[u8],
) -> Result<(), Refusal> {
    // Never the keys host itself, whatever list the caller built `origin` against.
    if origin.host() == host.as_str() {
        return Err(Refusal::WrongOrigin);
    }
    let key = CosePublicKey::parse(cose_key)?;
    verify_assertion_at(
        host,
        &origin.origin(),
        credential_id,
        &key,
        assertion,
        challenge,
    )
}

fn verify_assertion_at(
    host: &KeysHost,
    expected_origin: &str,
    credential_id: &[u8],
    key: &CosePublicKey,
    assertion: &WebAuthnAssertion,
    challenge: &[u8],
) -> Result<(), Refusal> {
    let presented = decode_limited(
        &assertion.credential_id,
        crate::MAX_CREDENTIAL_ID,
        "credential_id",
    )?;
    if presented != credential_id {
        return Err(Refusal::UnknownCredential);
    }
    // 5.3: clientDataJSON: webauthn.get over `challenge`, exact origin, not cross-origin.
    let client_data_json = decode_limited(
        &assertion.client_data_json,
        crate::MAX_CLIENT_DATA_JSON,
        "clientDataJSON",
    )?;
    clientdata::check_origin(&client_data_json, TYPE_GET, challenge, expected_origin)?;

    // 5.4: rpIdHash = SHA-256(keys_host); UP and UV; no attested credential data. signCount is not enforced.
    let auth_data_bytes = decode_limited(
        &assertion.authenticator_data,
        crate::MAX_AUTHENTICATOR_DATA,
        "authenticator data",
    )?;
    let auth_data = AuthenticatorData::parse(&auth_data_bytes)?;
    if auth_data.attested.is_some() {
        return Err(Refusal::AttestedCredentialData);
    }
    auth_data.check_rp_and_flags(&host.rp_id_hash())?;

    // 5.5: signature over authenticatorData || SHA-256(clientDataJSON).
    let signature = decode_limited(&assertion.signature, crate::MAX_SIGNATURE, "signature")?;
    let mut message = auth_data_bytes;
    message.extend_from_slice(&Sha256::digest(&client_data_json));
    key.verify(&message, &signature)
}

/// FORMATS 28.2: the challenge an `AddPasskey` co-signature signs:
/// SHA-256(`"caphub-add-passkey-cosign-v1\n"` || canonical statement). It is separate from the
/// statement challenge, so a main-signature assertion can never stand in for a co-signature.
pub fn cosign_challenge(st: &Statement) -> Result<[u8; 32], Refusal> {
    let bytes =
        pb_formats::canonical::canonical_bytes(st).map_err(|_| Refusal::Malformed("statement"))?;
    let mut h = Sha256::new();
    h.update(COSIGN_PREFIX);
    h.update(&bytes);
    Ok(h.finalize().into())
}

/// Domain-separation prefix for `AddPasskey` co-signatures (FORMATS 28.2).
pub const COSIGN_PREFIX: &[u8] = b"caphub-add-passkey-cosign-v1\n";

/// The `kind` tag of a statement body, exactly as serialised.
pub fn body_kind(st: &Statement) -> Result<String, Refusal> {
    let v = serde_json::to_value(&st.body).map_err(|_| Refusal::Malformed("statement body"))?;
    v.get("kind")
        .and_then(|k| k.as_str())
        .map(str::to_string)
        .ok_or(Refusal::Malformed("statement body"))
}
