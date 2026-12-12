//! Identity records: how an identity changes and how a stored chain is checked (FORMATS 3, 13.3,
//! 13.4, 13.7, 17.1, 20, 21).
//!
//! The passkey is the identity. Each version is stored as an `IdentityRecordFile`: the record plus
//! the proof that authorised it, at `identities/<identity>/<seq:012>.json` in box-rulebook's
//! chained S3 store. One function ([`next_record`]) builds the next record from (previous record,
//! proof, time). The submission functions below use it to make a new version, and readers use it
//! to re-derive every stored version from its proof and require an exact match, so a version
//! without a valid proof stops the identity. `next_record` on its own checks no challenge
//! freshness, replay or box time: it is a read-side primitive, never a write path. New versions
//! come only from the `Transition`-returning functions.
//!
//! Writers return a [`Transition`]. Per FORMATS 21: write `file` to S3 first, then `accepted` to
//! the ledger, and only then report "accepted".
//! - first record: [`crate::registration::first_identity_record`];
//! - add or remove a passkey (signed by a credential of the current record; AddPasskey also
//!   co-signed by the new credential): [`submit_passkey_statement`];
//! - recovery with the recovery code and a new passkey: [`verify_recovery`].
//!
//! Readers: [`IdentityChain::verify`] for a whole stored chain from seq 1, with every file's box
//! signature vouched for by a [`BoxSignatureCheck`] (FORMATS 29, 65.3). Writers check the
//! [`Transition`] they produced (unsigned) with [`IdentityChain::first`] (seq 1) or
//! [`IdentityChain::extend`]; nothing read from S3 can take that path.

use crate::challenge::{ChallengeSource, ChallengeStore};
use crate::config::PasskeyConfig;
use crate::cose::CosePublicKey;
use crate::decode_limited;
use crate::error::Refusal;
use crate::registration::{
    check_then_take, record_from_registration, spend, verify_registration_stored,
};
use crate::statement::{
    check_issued_at, cosign_challenge, verify_assertion, verify_fresh, verify_statement_signature,
    NonceLedger,
};
use crate::TrustedNow;
use pb_formats::canonical::canonical_hash;
use pb_formats::identity::{
    Credential, IdentityProof, IdentityRecord, IdentityRecordFile, RecoveryCode, RecoveryRequest,
};
use pb_formats::record::{RecordBody, RecordHead};
use pb_formats::statement::{SignedStatement, Statement, StatementBody, WebAuthnAssertion};
use pb_formats::{Hash32, UnixMillis, FORMAT_VERSION};
use std::collections::{HashMap, HashSet};

/// FORMATS §71.127: the longest COSE key a box-config canary entry may carry (an RS256 key fits).
const MAX_CONFIG_COSE: usize = 1024;

/// `RecordHead.chain` for identity chains (FORMATS 17.3).
pub const CHAIN_IDENTITY: &str = "identity";
/// Longest recovery code input accepted before normalising (26 characters plus separators).
pub const MAX_RECOVERY_CODE_INPUT: usize = 128;
/// Statement kind written in the `StatementAccepted`-style record for a recovery.
pub const KIND_RECOVERY: &str = "identity_recovery";

/// A new identity version, ready to persist:
/// 1. FORMATS 29: box-rulebook's store signs `file` with the record key right before the S3 put
///    (`box_signature` over `"caphub-box-file-v1\n"` || canonical file with `box_signature` =
///    null). This crate leaves `box_signature` as `None`, and nothing else may sign it first. On
///    read, the store judges it, and [`IdentityChain::verify`] refuses every file its
///    [`BoxSignatureCheck`] doesn't vouch for (FORMATS 65.3).
/// 2. FORMATS 21: write `file` to S3 with `If-None-Match: *`. Then write `accepted` to the ledger,
///    retrying until it lands. Report "accepted" only after both.
///
/// If the S3 write is definitely refused, nothing was applied: release the replay claim, if any.
///
/// Only this crate's write path makes one (no public constructor, private fields), so a file read
/// from S3 can never pass for an accepted change: box-rulebook's `IdentityWrite` relies on that
/// (FORMATS 29.2, 65.3).
#[derive(Clone, Debug, PartialEq)]
pub struct Transition {
    pub(crate) file: IdentityRecordFile,
    /// `StatementAccepted` naming the new head (FORMATS 17.3).
    pub(crate) accepted: RecordBody,
}

impl Transition {
    /// The new version to sign and store.
    pub fn file(&self) -> &IdentityRecordFile {
        &self.file
    }
    /// `StatementAccepted` naming the new head (FORMATS 17.3).
    pub fn accepted(&self) -> &RecordBody {
        &self.accepted
    }
}

/// FORMATS 13.3: remove spaces and `-`, then ASCII-lowercase.
pub fn normalize_recovery_code(code: &str) -> String {
    code.chars()
        .filter(|c| *c != ' ' && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// FORMATS 13.3: `recovery_code_hash = SHA-256(UTF-8 of the normalised code)`.
pub fn recovery_code_hash(code: &str) -> Hash32 {
    Hash32::of(normalize_recovery_code(code).as_bytes())
}

/// The time a writer stamps on the next version: box time, but never before the current version
/// (two boxes overlapping at a swap, or a clock stepping back), so readers never see time go
/// backwards. A statement proof must still be within ±5 minutes of this time, so a large clock
/// step back makes passkey changes fail (retryably) rather than stop the identity.
fn version_time(current: &IdentityRecord, now: UnixMillis) -> UnixMillis {
    now.max(current.at)
}

fn head_of(record: &IdentityRecord) -> RecordHead {
    RecordHead {
        chain: CHAIN_IDENTITY.into(),
        id: record.identity.clone(),
        seq: record.seq,
    }
}

fn successor(
    current: &IdentityRecord,
    credentials: Vec<Credential>,
    recovery_code_hash: Hash32,
    cause: Hash32,
    at: UnixMillis,
) -> Result<IdentityRecord, Refusal> {
    Ok(IdentityRecord {
        v: FORMAT_VERSION,
        identity: current.identity.clone(),
        seq: current
            .seq
            .checked_add(1)
            .ok_or(Refusal::BrokenRecordChain("seq overflow"))?,
        prev_hash: Some(
            canonical_hash(current).map_err(|_| Refusal::Internal("hashing identity record"))?,
        ),
        keys_host: current.keys_host.clone(),
        credentials,
        recovery_code_hash,
        cause,
        at,
    })
}

/// The record that `proof` produces on top of `prev` at time `at`. It checks the proof against
/// `prev` only: signatures, possession, registration purpose, recovery code, credential rules,
/// the ±5 minute statement window and time order. It does **not** check challenge freshness,
/// replay, or the chain-wide rules (a proof used twice, a recovery code reused: FORMATS 17.1,
/// 28.1); those live in [`IdentityChain`] and the submission functions. It is a building block
/// for those, and for tests that construct planted versions. Never use it to accept a version.
#[doc(hidden)]
pub fn next_record(
    cfg: &PasskeyConfig,
    prev: Option<&IdentityRecord>,
    proof: &IdentityProof,
    at: UnixMillis,
) -> Result<IdentityRecord, Refusal> {
    // Versions never go back in time. Writers use `at = max(now, current.at)` (see `version_time`),
    // so a writer never produces a version this check refuses.
    if prev.is_some_and(|p| at < p.at) {
        return Err(Refusal::BrokenRecordChain("time went backwards"));
    }
    match (prev, proof) {
        (None, IdentityProof::Registration { registration }) => {
            let facts = verify_registration_stored(cfg, registration, None)?;
            Ok(record_from_registration(&facts, at))
        }
        (Some(_), IdentityProof::Registration { .. }) => Err(Refusal::IdentityExists),
        (None, _) => Err(Refusal::UnknownIdentity),
        (
            Some(current),
            IdentityProof::Statement {
                signed,
                co_signature,
            },
        ) => {
            // 17.1: signed by a credential listed in the previous record, within ±5 minutes of the
            // time the box applied it.
            let sig = verify_statement_signature(cfg, signed, current)?;
            check_issued_at(&signed.statement, at)?;
            passkey_change(
                cfg,
                current,
                &signed.statement,
                co_signature.as_ref(),
                &sig.statement_hash,
                at,
            )
        }
        (Some(current), IdentityProof::Recovery { request }) => {
            recovered(cfg, current, request, at)
        }
    }
}

/// FORMATS 13.7, 20.1, 20.5. `AddPasskey` adds an allowed key in canonical COSE under a new
/// credential id (at most 20), and only with the new credential's co-signature over the same
/// statement. `RemovePasskey` removes a listed credential but never the last one and carries no
/// co-signature.
fn passkey_change(
    cfg: &PasskeyConfig,
    current: &IdentityRecord,
    statement: &Statement,
    co_signature: Option<&WebAuthnAssertion>,
    statement_hash: &Hash32,
    at: UnixMillis,
) -> Result<IdentityRecord, Refusal> {
    let mut credentials = current.credentials.clone();
    match &statement.body {
        StatementBody::AddPasskey {
            credential_id,
            cose_public_key,
        } => {
            let id = decode_limited(credential_id, crate::MAX_CREDENTIAL_ID, "credential_id")?;
            let cose = decode_limited(
                cose_public_key,
                crate::MAX_AUTHENTICATOR_DATA,
                "cose_public_key",
            )?;
            let key = CosePublicKey::parse(&cose)?;
            if credentials
                .iter()
                .any(|c| c.credential_id.decode().is_ok_and(|x| x == id))
            {
                return Err(Refusal::DuplicateCredential);
            }
            if credentials.len() >= crate::MAX_CREDENTIALS {
                return Err(Refusal::TooManyCredentials);
            }
            // 20.1: the new credential signs its way in, over the same statement challenge.
            let co =
                co_signature.ok_or(Refusal::ProofOfPossession("add_passkey needs co_signature"))?;
            let host = cfg
                .served_host(&current.keys_host)
                .ok_or(Refusal::KeysHostNotServed)?;
            // 28.2: over the domain-separated co-signature challenge, never the statement challenge.
            let challenge = cosign_challenge(statement)?;
            verify_assertion(host, &id, &key, co, &challenge)?;
            credentials.push(Credential {
                credential_id: pb_formats::B64u::encode(&id),
                cose_public_key: pb_formats::B64u::encode(&cose),
                added_at: at,
            });
        }
        StatementBody::RemovePasskey { credential_id } => {
            if co_signature.is_some() {
                return Err(Refusal::ProofOfPossession(
                    "only add_passkey carries a co_signature",
                ));
            }
            let id = decode_limited(credential_id, crate::MAX_CREDENTIAL_ID, "credential_id")?;
            let before = credentials.len();
            credentials.retain(|c| !c.credential_id.decode().is_ok_and(|x| x == id));
            if credentials.len() == before {
                return Err(Refusal::UnknownCredential);
            }
            if credentials.is_empty() {
                return Err(Refusal::LastCredential);
            }
        }
        _ => return Err(Refusal::NotAllowed("not a passkey statement".into())),
    }
    successor(
        current,
        credentials,
        current.recovery_code_hash.clone(),
        statement_hash.clone(),
        at,
    )
}

/// FORMATS 5 "Recovery", 13.3, 13.4, 20.1, 20.4. The new registration passes section 4 and 20.1
/// (stored mode), except that the identity already exists. The code must hash to the record's
/// `recovery_code_hash`. The new record replaces all credentials, takes the new code's hash,
/// and has `cause = hash(request with recovery_code = "")`.
fn recovered(
    cfg: &PasskeyConfig,
    current: &IdentityRecord,
    req: &RecoveryRequest,
    at: UnixMillis,
) -> Result<IdentityRecord, Refusal> {
    recovery_prechecks(current, req)?;
    let reg = verify_registration_stored(cfg, &req.new_registration, Some(&req.identity))?;
    let presented = recovery_code_hash(&req.recovery_code.0);
    if aws_lc_rs::constant_time::verify_slices_are_equal(
        presented.0.as_bytes(),
        current.recovery_code_hash.0.as_bytes(),
    )
    .is_err()
    {
        return Err(Refusal::RecoveryCodeMismatch);
    }
    // 13.4: the old code is spent. A new registration that keeps the same code hash would leave a
    // code that is now stored in the proof (20.4) still able to recover.
    if reg.recovery_code_hash == current.recovery_code_hash {
        return Err(Refusal::Malformed(
            "the new recovery code must differ from the spent one",
        ));
    }
    let mut redacted = req.clone();
    redacted.recovery_code = RecoveryCode(String::new());
    let cause =
        canonical_hash(&redacted).map_err(|_| Refusal::Internal("hashing recovery request"))?;
    let credentials = vec![Credential {
        credential_id: reg.credential_id,
        cose_public_key: reg.cose_public_key,
        added_at: at,
    }];
    successor(current, credentials, reg.recovery_code_hash, cause, at)
}

fn recovery_prechecks(current: &IdentityRecord, req: &RecoveryRequest) -> Result<(), Refusal> {
    if current.v != FORMAT_VERSION {
        return Err(Refusal::BrokenRecordChain("record version"));
    }
    if req.v != FORMAT_VERSION {
        return Err(Refusal::UnsupportedVersion);
    }
    if req.identity != current.identity {
        return Err(Refusal::UnknownIdentity);
    }
    if req.new_registration.keys_host != current.keys_host {
        return Err(Refusal::KeysHostMismatch);
    }
    // 28.1 (checked again under possession by the stored-mode verifier).
    if req.new_registration.recovers.as_ref() != Some(&req.identity) {
        return Err(Refusal::RegistrationPurpose);
    }
    let code = &req.recovery_code.0;
    if code.is_empty() || code.len() > MAX_RECOVERY_CODE_INPUT {
        return Err(Refusal::RecoveryCodeMismatch);
    }
    Ok(())
}

/// `AddPasskey` / `RemovePasskey` at submission (FORMATS 5, 13.7, 17.1, 20.1). This runs all of
/// 5.1-5.7 against the newest version of `chain` (verified, with box signatures checked): the
/// identity change itself is the 5.7
/// check, and the replay claim is taken last. It returns the transition to persist.
/// `co_signature` is `SubmitStatement.co_signature`. Refusals come before any write, so a
/// refused change never leaves a `StatementAccepted`.
pub fn submit_passkey_statement(
    cfg: &PasskeyConfig,
    chain: &IdentityChain,
    signed: &SignedStatement,
    co_signature: Option<&WebAuthnAssertion>,
    now: TrustedNow,
    nonces: &dyn NonceLedger,
) -> Result<Transition, Refusal> {
    if chain.is_config_only() {
        return Err(Refusal::NotAllowed(
            "a canary identity takes no passkey changes".into(),
        ));
    }
    let proof = IdentityProof::Statement {
        signed: signed.clone(),
        co_signature: co_signature.cloned(),
    };
    let current = chain.newest();
    let at = version_time(current, crate::millis(now));
    let (verified, record) = verify_fresh(cfg, signed, current, now, nonces, |current, _, _| {
        next_record(cfg, Some(current), &proof, at)
    })?;
    let accepted = verified.accepted_record_body(Some(head_of(&record)));
    Ok(Transition {
        file: IdentityRecordFile {
            record,
            proof,
            box_signature: None,
        },
        accepted,
    })
}

/// Recovery at submission, when every passkey is lost (FORMATS 5 "Recovery", 13.3, 13.4, 17.1,
/// 20.1, 20.4). It consumes the new registration's challenge before checking the code, so every
/// guess costs a fresh ceremony. The code is never logged (`RecoveryCode` redacts). It is stored
/// only once spent, inside this transition's proof. It takes the verified chain because a
/// recovery may not set any code hash the chain has already used (FORMATS 28.1).
pub fn verify_recovery(
    cfg: &PasskeyConfig,
    challenges: &ChallengeStore,
    chain: &IdentityChain,
    req: &RecoveryRequest,
    now: TrustedNow,
) -> Result<Transition, Refusal> {
    if chain.is_config_only() {
        return Err(Refusal::NotAllowed(
            "a canary identity has no recovery".into(),
        ));
    }
    let current = chain.newest();
    recovery_prechecks(current, req)?;
    // 71.52: the challenge must have been issued for this very identity (the PB user's linked one).
    let bound = decode_limited(&req.new_registration.challenge, 32, "challenge")
        .ok()
        .and_then(|ch| challenges.recovery_identity(&ch));
    // (A live recovery challenge always has its identity: issue_recovery binds it. Unknown or other kinds are
    // refused by the challenge check below.)
    if bound.is_some_and(|b| b != req.identity) {
        return Err(Refusal::RecoveryNotForIdentity);
    }
    // 71.52: only a recovery challenge PB issued for this user (PB login + recovery code: two factors). Verified first
    // and spent only once it checks out, except that a wrong recovery code spends it at once, so one challenge never
    // serves for guessing codes. At most one recovery per identity is in flight: box-main ends it with
    // `ChallengeStore::end_recovery` after the write.
    let proof = IdentityProof::Recovery {
        request: req.clone(),
    };
    let begun = std::cell::Cell::new(false);
    let built = check_then_take(
        cfg,
        challenges,
        &req.new_registration,
        ChallengeSource::Recovery,
        now,
        || {
            let record = match next_record(
                cfg,
                Some(current),
                &proof,
                version_time(current, crate::millis(now)),
            ) {
                Err(Refusal::RecoveryCodeMismatch) => {
                    spend(cfg, challenges, &req.new_registration, now);
                    return Err(Refusal::RecoveryCodeMismatch);
                }
                r => r?,
            };
            if chain.code_hashes.contains(&record.recovery_code_hash) {
                return Err(Refusal::Malformed(
                    "the new recovery code was already used by this identity",
                ));
            }
            if !challenges.begin_recovery(&current.identity, now) {
                return Err(Refusal::RecoveryInFlight);
            }
            begun.set(true);
            Ok(record)
        },
    );
    let record = match built {
        Ok(r) => r,
        Err(e) => {
            if begun.get() {
                challenges.end_recovery(&current.identity);
            }
            return Err(e);
        }
    };
    let accepted = RecordBody::StatementAccepted {
        statement_hash: record.cause.clone(),
        identity: record.identity.clone(),
        statement_kind: KIND_RECOVERY.into(),
        head: Some(head_of(&record)),
        backfilled: false,
    };
    Ok(Transition {
        file: IdentityRecordFile {
            record,
            proof,
            box_signature: None,
        },
        accepted,
    })
}

/// A stored identity version that does not verify. The reader stops that identity (and every
/// tenant it approves for) and raises an alarm (FORMATS 17.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainError {
    /// The seq of the first file that failed (or that was expected).
    pub seq: u64,
    pub refusal: Refusal,
}

impl std::fmt::Display for ChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "identity chain broken at seq {}: {}",
            self.seq, self.refusal
        )
    }
}
impl std::error::Error for ChainError {}

/// A verified identity chain: its newest record and every cause seen, so a proof can never be
/// used twice in one chain.
#[derive(Clone, Debug)]
pub struct IdentityChain {
    newest: IdentityRecord,
    /// Every cause (statement, registration or recovery hash) and the seq of the version it produced.
    causes: HashMap<Hash32, u64>,
    /// Every recovery code hash the chain has used (FORMATS 28.1: a recovery may not reuse one).
    code_hashes: HashSet<Hash32>,
    /// FORMATS §71.127: built from the measured box-config, never from S3. It never grows (no passkey change,
    /// no recovery, nothing written as seq 2).
    config_only: bool,
}

/// FORMATS §71.127: a canary identity named in the measured box-config: its id and its one COSE public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigIdentity {
    pub identity: pb_formats::IdentityId,
    pub cose_public_key: pb_formats::B64u,
}

/// The recovery code hash of a config identity: a domain-separated hash nobody holds a preimage of.
pub fn config_identity_recovery_hash(identity: &pb_formats::IdentityId) -> Hash32 {
    let mut b = b"caphub canary: no recovery".to_vec();
    b.extend_from_slice(identity.0.as_bytes());
    Hash32::of(&b)
}

/// FORMATS 29, 65.3: whether `signature` is valid over `payload` under a pinned record key whose box
/// version was activated, and not switched off, at the object's S3 time. Judging that needs the
/// switch history, so box-rulebook's store does it (asynchronously, before it builds a chain) and
/// answers here from its verdicts. keys-passkeys computes `payload` from the very file it is about
/// to accept (box-rulebook's `box_file_payload`: the canonical file with `box_signature` = null),
/// so a verdict can never vouch for other bytes: a genuine signature copied onto a planted file,
/// or a newer S3 version under a vouched seq, is refused.
pub trait BoxSignatureCheck {
    fn verified(&self, payload: &[u8], signature: &pb_formats::record::BoxFileSignature) -> bool;
}

/// A stored file must carry a box signature the store vouches for over this file's own bytes
/// (29.2: a planted file whose proof is genuine, e.g. a statement the box refused or never saw, is
/// still refused).
fn box_signed(file: &IdentityRecordFile, check: &dyn BoxSignatureCheck) -> Result<(), ChainError> {
    let seq = file.record.seq;
    let refused = || ChainError {
        seq,
        refusal: Refusal::BrokenRecordChain("no valid box signature"),
    };
    let Some(signature) = &file.box_signature else {
        return Err(refused());
    };
    let unsigned = IdentityRecordFile {
        box_signature: None,
        ..file.clone()
    };
    let payload = pb_formats::canonical::canonical_bytes(&unsigned).map_err(|_| ChainError {
        seq,
        refusal: Refusal::Internal("encoding a chain file"),
    })?;
    if check.verified(&payload, signature) {
        Ok(())
    } else {
        Err(refused())
    }
}

impl IdentityChain {
    /// Verifies a stored chain read from `identities/<identity>/...`: [`IdentityChain::verify`] plus
    /// a check that the chain really is `identity`'s, so a valid chain copied under another path
    /// is refused. Prefer this over `verify` whenever the S3 path is known.
    pub fn verify_for(
        cfg: &PasskeyConfig,
        identity: &pb_formats::IdentityId,
        files: &[IdentityRecordFile],
        check: &dyn BoxSignatureCheck,
    ) -> Result<Self, ChainError> {
        let chain = Self::verify(cfg, files, check)?;
        if &chain.newest.identity != identity {
            return Err(ChainError {
                seq: 1,
                refusal: Refusal::BrokenRecordChain("chain is another identity's"),
            });
        }
        Ok(chain)
    }

    /// Verifies a whole stored chain from seq 1, in order (FORMATS 17.1). Every file must carry a
    /// box signature `check` vouches for (29, 65.3), so a planted version never counts, however
    /// genuine its proof.
    pub fn verify(
        cfg: &PasskeyConfig,
        files: &[IdentityRecordFile],
        check: &dyn BoxSignatureCheck,
    ) -> Result<Self, ChainError> {
        let (first, rest) = files.split_first().ok_or(ChainError {
            seq: 1,
            refusal: Refusal::UnknownIdentity,
        })?;
        box_signed(first, check)?;
        let mut chain = Self::start(cfg, first)?;
        for f in rest {
            box_signed(f, check)?;
            chain.step(cfg, f)?;
        }
        Ok(chain)
    }

    /// FORMATS §71.127: the chain of a canary identity named in the measured box-config (`canaries`), with no
    /// registration and nothing in S3. Built here from (identity, COSE key) only: the identity must be in `canaries`,
    /// equal SHA-256 of the COSE bytes, the key must parse (ES256, EdDSA or RS256), and `keys_host` must be served.
    /// One credential whose id is the identity's 32 bytes; seq 1; no recovery. The chain is config-only: `extend`,
    /// recovery and passkey statements are refused for it.
    pub fn from_config(
        cfg: &PasskeyConfig,
        canaries: &[ConfigIdentity],
        identity: &pb_formats::IdentityId,
        keys_host: &str,
    ) -> Result<Self, Refusal> {
        let entry = canaries
            .iter()
            .find(|c| c.identity == *identity)
            .ok_or(Refusal::UnknownIdentity)?;
        let cose = decode_limited(&entry.cose_public_key, MAX_CONFIG_COSE, "cose_public_key")?;
        CosePublicKey::parse(&cose)?;
        if Hash32::of(&cose) != *identity {
            return Err(Refusal::NotAllowed(
                "the canary identity is not the hash of its COSE key".into(),
            ));
        }
        cfg.served_host(keys_host)
            .ok_or(Refusal::KeysHostNotServed)?;
        let id_bytes = hex::decode(&identity.0).map_err(|_| Refusal::Malformed("identity"))?;
        // A cause of its own domain (never equal to the recovery hash).
        let cause = {
            let mut b = b"caphub canary: config".to_vec();
            b.extend_from_slice(identity.0.as_bytes());
            Hash32::of(&b)
        };
        Ok(IdentityChain {
            newest: IdentityRecord {
                v: FORMAT_VERSION,
                identity: identity.clone(),
                seq: 1,
                prev_hash: None,
                keys_host: keys_host.to_owned(),
                credentials: vec![pb_formats::identity::Credential {
                    credential_id: pb_formats::B64u::encode(&id_bytes),
                    cose_public_key: entry.cose_public_key.clone(),
                    added_at: 0,
                }],
                recovery_code_hash: config_identity_recovery_hash(identity),
                cause,
                at: 0,
            },
            causes: HashMap::new(),
            code_hashes: HashSet::new(),
            config_only: true,
        })
    }

    /// FORMATS §71.127: a canary chain from the box-config (never stored, never extended).
    pub fn is_config_only(&self) -> bool {
        self.config_only
    }

    /// The write path for a new identity: `new` is the seq-1 transition a registration produced
    /// ([`crate::first_identity_record`]), unsigned (the store signs it right before the put).
    /// It takes a [`Transition`], which only this crate makes, so no file read from S3 can enter.
    pub fn first(cfg: &PasskeyConfig, new: &Transition) -> Result<Self, ChainError> {
        Self::start(cfg, &new.file)
    }

    /// The write path for the next version of a verified chain: `new` is a transition this crate's
    /// write path produced, unsigned. It checks `new` against the newest version and moves
    /// the head forward.
    pub fn extend(&mut self, cfg: &PasskeyConfig, new: &Transition) -> Result<(), ChainError> {
        if self.config_only {
            return Err(ChainError {
                seq: new.file.record.seq,
                refusal: Refusal::NotAllowed(
                    "a canary identity from the box-config never changes".into(),
                ),
            });
        }
        self.step(cfg, &new.file)
    }

    fn start(cfg: &PasskeyConfig, first: &IdentityRecordFile) -> Result<Self, ChainError> {
        let fail = |refusal| ChainError {
            seq: first.record.seq,
            refusal,
        };
        let expected = next_record(cfg, None, &first.proof, first.record.at).map_err(fail)?;
        if expected != first.record {
            return Err(fail(Refusal::BrokenRecordChain(
                "record does not match its proof",
            )));
        }
        Ok(IdentityChain {
            causes: HashMap::from([(first.record.cause.clone(), first.record.seq)]),
            code_hashes: HashSet::from([first.record.recovery_code_hash.clone()]),
            newest: first.record.clone(),
            config_only: false,
        })
    }

    fn step(&mut self, cfg: &PasskeyConfig, file: &IdentityRecordFile) -> Result<(), ChainError> {
        let fail = |refusal| ChainError {
            seq: file.record.seq,
            refusal,
        };
        let expected =
            next_record(cfg, Some(&self.newest), &file.proof, file.record.at).map_err(fail)?;
        if expected != file.record {
            return Err(fail(Refusal::BrokenRecordChain(
                "record does not match its proof",
            )));
        }
        if self.causes.contains_key(&file.record.cause) {
            return Err(fail(Refusal::BrokenRecordChain("proof used twice")));
        }
        if matches!(file.proof, IdentityProof::Recovery { .. })
            && self.code_hashes.contains(&file.record.recovery_code_hash)
        {
            return Err(fail(Refusal::BrokenRecordChain("recovery code reused")));
        }
        self.causes
            .insert(file.record.cause.clone(), file.record.seq);
        self.code_hashes
            .insert(file.record.recovery_code_hash.clone());
        self.newest = file.record.clone();
        Ok(())
    }

    pub fn newest(&self) -> &IdentityRecord {
        &self.newest
    }

    /// Whether a version of this chain was caused by `hash` (a statement, registration or
    /// recovery hash). FORMATS 21.4: a resubmitted statement already in the chain gets its
    /// original outcome instead of `NonceReused`.
    pub fn contains_cause(&self, hash: &Hash32) -> bool {
        self.causes.contains_key(hash)
    }

    /// The seq of the version `hash` caused, if any (FORMATS 21.4: the original outcome names that version's head).
    pub fn seq_of_cause(&self, hash: &Hash32) -> Option<u64> {
        self.causes.get(hash).copied()
    }

    /// The head to compare with the newest head named in the box's own ledger records (FORMATS 17.3).
    pub fn head(&self) -> RecordHead {
        head_of(&self.newest)
    }
}
