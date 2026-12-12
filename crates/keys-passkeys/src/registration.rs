//! Registering an identity: WebAuthn create (FORMATS 4, 13.5, 13.6, 17.1, 19.3, 20.1).

use crate::authdata::AuthenticatorData;
use crate::challenge::{ChallengeSource, ChallengeStore};
use crate::clientdata::{self, TYPE_CREATE};
use crate::config::{KeysHost, PasskeyConfig};
use crate::cose::CosePublicKey;
use crate::error::Refusal;
use crate::identity::{Transition, CHAIN_IDENTITY};
use crate::statement::verify_assertion;
use crate::TrustedNow;
use crate::{cbor, decode_limited};
use pb_formats::identity::{
    Credential, IdentityProof, IdentityRecord, IdentityRecordFile, IdentityRegistration,
};
use pb_formats::record::{RecordBody, RecordHead};
use pb_formats::{B64u, Hash32, IdentityId, UnixMillis, FORMAT_VERSION};
use sha2::{Digest, Sha256};

/// What a registration that passed FORMATS 4.1-4.3 and 20.1 establishes. The stored mode
/// ([`verify_registration_stored`]) returns only this. It does not prove the box issued the
/// challenge, so it cannot create an identity.
#[derive(Clone, Debug, PartialEq)]
pub struct RegistrationFacts {
    /// SHA-256 of the exact (canonical) COSE key bytes: the passkey is the identity.
    pub identity: IdentityId,
    pub keys_host: KeysHost,
    pub credential_id: B64u,
    pub cose_public_key: B64u,
    pub recovery_code_hash: Hash32,
    /// Canonical hash of the `IdentityRegistration`. It is the `cause` of the identity record.
    pub registration_hash: Hash32,
}

/// A registration that passed every check at submission, including the box-issued challenge, but
/// not the "identity must not exist" check (done by [`first_identity_record`] against the
/// store). Only this crate can create one.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedRegistration {
    facts: RegistrationFacts,
    /// The registration itself: the proof stored with the first record (FORMATS 17.1).
    registration: IdentityRegistration,
}

impl VerifiedRegistration {
    pub fn identity(&self) -> &IdentityId {
        &self.facts.identity
    }
    pub fn facts(&self) -> &RegistrationFacts {
        &self.facts
    }
}

/// Statement kind written in the `StatementAccepted`-style record for a first registration (FORMATS 4.4).
pub const KIND_REGISTRATION: &str = "identity_registration";

/// FORMATS 4.1-4.3 and 20.1 at submission. Once the challenge is presented for a served keys host,
/// it is consumed whatever the outcome, so it can never be used again.
pub fn verify_registration(
    cfg: &PasskeyConfig,
    challenges: &ChallengeStore,
    reg: &IdentityRegistration,
    now: TrustedNow,
) -> Result<VerifiedRegistration, Refusal> {
    // 28.1: a first registration recovers nothing. Refused before the challenge is spent.
    if reg.recovers.is_some() {
        return Err(Refusal::RegistrationPurpose);
    }
    // 71.43: only a challenge issued on the PB listener lets a new identity in. Verified first, spent only once the
    // registration checks out, so a junk body can't burn the user's challenge.
    let facts = check_then_take(cfg, challenges, reg, ChallengeSource::Pb, now, || {
        verify_registration_stored(cfg, reg, None)
    })?;
    Ok(VerifiedRegistration {
        facts,
        registration: reg.clone(),
    })
}

/// 4.1 freshness: the challenge must be one the box issued for this host; single use, 5-minute expiry.
/// The challenge must be live for this host and of kind `want` (checked without spending it); then `verify` runs, and
/// only if it passes is the challenge taken. A concurrent request that took it first wins: this one is refused.
pub(crate) fn check_then_take<T>(
    cfg: &PasskeyConfig,
    challenges: &ChallengeStore,
    reg: &IdentityRegistration,
    want: ChallengeSource,
    now: TrustedNow,
    verify: impl FnOnce() -> Result<T, Refusal>,
) -> Result<T, Refusal> {
    if reg.v != FORMAT_VERSION {
        return Err(Refusal::UnsupportedVersion);
    }
    let host = cfg
        .served_host(&reg.keys_host)
        .ok_or(Refusal::KeysHostNotServed)?;
    let challenge = decode_limited(&reg.challenge, 32, "challenge")?;
    match challenges.live_source(&challenge, host, now) {
        None => return Err(Refusal::ChallengeUnknownOrExpired),
        Some(s) if s == want => {}
        Some(_) if want == ChallengeSource::Pb => return Err(Refusal::ChallengeNotFromPb),
        Some(_) => return Err(Refusal::ChallengeWrongKind),
    }
    let out = verify()?;
    challenges.take(&challenge, host, now)?;
    Ok(out)
}

/// FORMATS 19.3 "stored" mode: every check of 4.1-4.3, 20.1 and 28.1 except freshness. `recovers`
/// is what the registration must name: `None` for an identity's first registration (seq 1),
/// `Some(identity)` for the new registration inside that identity's recovery. It re-checks a
/// stored registration (the proof of an identity's first record, or the new registration of a
/// recovery) against the challenge recorded in it. At submission, use [`verify_registration`],
/// which also proves the box issued that challenge.
pub fn verify_registration_stored(
    cfg: &PasskeyConfig,
    reg: &IdentityRegistration,
    recovers: Option<&IdentityId>,
) -> Result<RegistrationFacts, Refusal> {
    if reg.v != FORMAT_VERSION {
        return Err(Refusal::UnsupportedVersion);
    }
    // 28.1: a registration names what it is for, under the possession signature.
    if reg.recovers.as_ref() != recovers {
        return Err(Refusal::RegistrationPurpose);
    }
    let host = cfg
        .served_host(&reg.keys_host)
        .ok_or(Refusal::KeysHostNotServed)?;
    if !reg.recovery_code_hash.is_valid() {
        return Err(Refusal::Malformed("recovery_code_hash"));
    }

    // 4.1: clientDataJSON for webauthn.create over the registration's challenge, exact origin.
    let challenge = decode_limited(&reg.challenge, 32, "challenge")?;
    if challenge.len() != 32 {
        return Err(Refusal::Malformed("challenge"));
    }
    let client_data_json = decode_limited(
        &reg.client_data_json,
        crate::MAX_CLIENT_DATA_JSON,
        "clientDataJSON",
    )?;
    clientdata::check(&client_data_json, TYPE_CREATE, &challenge, host)?;

    // 4.2 (13.6): attestation object {fmt: "none", attStmt: {}, authData}, nothing else.
    let attestation_object = decode_limited(
        &reg.attestation_object,
        crate::MAX_ATTESTATION_OBJECT,
        "attestation object",
    )?;
    let auth_data_bytes = parse_attestation_object(&attestation_object)?;
    let auth_data = AuthenticatorData::parse(&auth_data_bytes)?;
    auth_data.check_rp_and_flags(&host.rp_id_hash())?;
    let attested = auth_data
        .attested
        .as_ref()
        .ok_or(Refusal::AttestedCredentialData)?;
    let credential_id = decode_limited(
        &reg.credential_id,
        crate::MAX_CREDENTIAL_ID,
        "credential_id",
    )?;
    if credential_id != attested.credential_id {
        return Err(Refusal::CredentialIdMismatch);
    }

    // 4.3 (20.2, 20.5): an allowed key in canonical COSE; the identity is SHA-256 of those bytes.
    let key = CosePublicKey::parse(attested.cose_key)?;

    // 20.1: the new credential signs its way in, with a webauthn.get over
    // SHA-256(canonical registration with possession = null).
    let possession = reg
        .possession
        .as_ref()
        .ok_or(Refusal::ProofOfPossession("registration needs possession"))?;
    let possession_challenge = possession_challenge(reg)?;
    verify_assertion(
        host,
        &credential_id,
        &key,
        possession,
        &possession_challenge,
    )?;

    let registration_hash = pb_formats::canonical::canonical_hash(reg)
        .map_err(|_| Refusal::Internal("hashing registration"))?;
    Ok(RegistrationFacts {
        identity: Hash32::of(attested.cose_key),
        keys_host: host.clone(),
        credential_id: B64u::encode(attested.credential_id),
        cose_public_key: B64u::encode(attested.cose_key),
        recovery_code_hash: reg.recovery_code_hash.clone(),
        registration_hash,
    })
}

/// FORMATS 20.1: the challenge the new credential signs = SHA-256(canonical registration with
/// `possession` = null).
pub fn possession_challenge(reg: &IdentityRegistration) -> Result<[u8; 32], Refusal> {
    let mut unsigned = reg.clone();
    unsigned.possession = None;
    let bytes = pb_formats::canonical::canonical_bytes(&unsigned)
        .map_err(|_| Refusal::Internal("hashing registration"))?;
    Ok(Sha256::digest(bytes).into())
}

/// Returns the `authData` bytes of an attestation object with `fmt == "none"` and an empty
/// `attStmt` (FORMATS 13.6). Any other member or format is refused.
fn parse_attestation_object(bytes: &[u8]) -> Result<Vec<u8>, Refusal> {
    let value = cbor::decode_exact(bytes).map_err(|_| Refusal::Malformed("attestation object"))?;
    let map = cbor::as_map(&value).map_err(|_| Refusal::Malformed("attestation object"))?;
    if map.len() != 3 {
        return Err(Refusal::UnsupportedAttestation);
    }
    match cbor::get_text(map, "fmt") {
        Some(ciborium::value::Value::Text(fmt)) if fmt == "none" => {}
        _ => return Err(Refusal::UnsupportedAttestation),
    }
    match cbor::get_text(map, "attStmt") {
        Some(ciborium::value::Value::Map(m)) if m.is_empty() => {}
        _ => return Err(Refusal::UnsupportedAttestation),
    }
    cbor::get_text(map, "authData")
        .and_then(cbor::as_bytes)
        .map(<[u8]>::to_vec)
        .ok_or(Refusal::Malformed("attestation object authData"))
}

/// The seq-1 record a verified registration produces at time `at`. Writers and chain readers
/// share this function.
pub(crate) fn record_from_registration(f: &RegistrationFacts, at: UnixMillis) -> IdentityRecord {
    IdentityRecord {
        v: FORMAT_VERSION,
        identity: f.identity.clone(),
        seq: 1,
        prev_hash: None,
        keys_host: f.keys_host.as_str().to_string(),
        credentials: vec![Credential {
            credential_id: f.credential_id.clone(),
            cose_public_key: f.cose_public_key.clone(),
            added_at: at,
        }],
        recovery_code_hash: f.recovery_code_hash.clone(),
        cause: f.registration_hash.clone(),
        at,
    }
}

/// FORMATS 4.3-4.4, 17.1, 21: the identity's first stored file (seq 1, with the registration as
/// its proof) and its ledger record. `existing` is the newest record the store holds for
/// `verified.identity()`; if it is `Some`, the identity already exists and registration is
/// refused. `None` must mean "the store answered: no object at seq 1", never "the store was
/// unreachable" (that is a 503). Write `file` to S3 with `If-None-Match: *` first, then `accepted` to the ledger.
pub fn first_identity_record(
    verified: &VerifiedRegistration,
    existing: Option<&IdentityRecord>,
    now: TrustedNow,
) -> Result<Transition, Refusal> {
    let at = crate::millis(now);
    if existing.is_some() {
        return Err(Refusal::IdentityExists);
    }
    let f = &verified.facts;
    let record = record_from_registration(f, at);
    let accepted = RecordBody::StatementAccepted {
        statement_hash: f.registration_hash.clone(),
        identity: f.identity.clone(),
        statement_kind: KIND_REGISTRATION.to_string(),
        backfilled: false,
        head: Some(RecordHead {
            chain: CHAIN_IDENTITY.into(),
            id: f.identity.clone(),
            seq: 1,
        }),
    };
    let file = IdentityRecordFile {
        record,
        proof: IdentityProof::Registration {
            registration: verified.registration.clone(),
        },
        box_signature: None,
    };
    Ok(Transition { file, accepted })
}

/// Spends `reg`'s challenge, whatever its kind (a failed attempt that must not be retried with the same challenge).
pub(crate) fn spend(
    cfg: &PasskeyConfig,
    challenges: &ChallengeStore,
    reg: &IdentityRegistration,
    now: TrustedNow,
) {
    if let (Some(host), Ok(ch)) = (
        cfg.served_host(&reg.keys_host),
        decode_limited(&reg.challenge, 32, "challenge"),
    ) {
        let _ = challenges.take(&ch, host, now);
    }
}
