//! FORMATS 71.45: linking an already-registered passkey to a PB user. PB gets a link challenge on its mTLS listener
//! ([`ChallengeStore::issue_link`]); the keys page has the browser's existing passkey sign it, and `POST /v1/link`
//! (`api::LinkAssertion { identity, challenge, assertion }`) brings the assertion to the box, which checks it here.
//! Nothing is written to S3 or the ledger: the box only records which identity consumed the challenge, for PB's
//! status route ([`ChallengeStore::pb_status`]).

use crate::challenge::{ChallengeSource, ChallengeStore};
use crate::config::PasskeyConfig;
use crate::cose::CosePublicKey;
use crate::error::Refusal;
use crate::identity::IdentityChain;
use crate::statement::verify_assertion;
use crate::{decode_limited, TrustedNow};
use pb_formats::statement::WebAuthnAssertion;
use pb_formats::{B64u, IdentityId, FORMAT_VERSION};

/// FORMATS 71.45: `assertion` by one of `identity`'s registered credentials (the newest version of its verified
/// `chain`) over the link `challenge` (the challenge bytes themselves, in place of a statement), from exactly
/// `https://<keys host>` (§5.3-5.5, §20). `keys_host` is the host the request came to; it must be served and be the
/// identity's own. The challenge must be a live link challenge issued for
/// that host. On success the challenge's status names `identity`, and the completion code for `api::LinkAccepted` (71.48) is returned.
#[allow(clippy::too_many_arguments)] // one per LinkAssertion field plus the box's context
pub fn verify_link(
    cfg: &PasskeyConfig,
    challenges: &ChallengeStore,
    keys_host: &str,
    v: u16,
    identity: &IdentityId,
    challenge: &B64u,
    assertion: &WebAuthnAssertion,
    chain: &IdentityChain,
    now: TrustedNow,
) -> Result<B64u, Refusal> {
    if v != FORMAT_VERSION {
        return Err(Refusal::UnsupportedVersion);
    }
    // FORMATS §71.127: a canary identity from the box-config is never a PB account.
    if chain.is_config_only() {
        return Err(Refusal::NotAllowed(
            "a canary identity is never linked to a PB account".into(),
        ));
    }
    let host = cfg
        .served_host(keys_host)
        .ok_or(Refusal::KeysHostNotServed)?;
    let bytes = decode_limited(challenge, 32, "challenge")?;
    // Checked without spending; spent only once the assertion verifies, so a junk body can't burn the challenge.
    match challenges.live_source(&bytes, host, now) {
        None => return Err(Refusal::ChallengeUnknownOrExpired),
        Some(ChallengeSource::Link) => {}
        Some(_) => return Err(Refusal::ChallengeWrongKind),
    }
    let record = chain.newest();
    if &record.identity != identity {
        return Err(Refusal::UnknownIdentity);
    }
    if record.keys_host != host.as_str() {
        return Err(Refusal::KeysHostMismatch);
    }
    let credential_id = decode_limited(
        &assertion.credential_id,
        crate::MAX_CREDENTIAL_ID,
        "credential_id",
    )?;
    let credential = record
        .credentials
        .iter()
        .find(|c| c.credential_id.decode().is_ok_and(|id| id == credential_id))
        .ok_or(Refusal::UnknownCredential)?;
    let cose = credential
        .cose_public_key
        .decode()
        .map_err(|_| Refusal::BrokenRecordChain("stored COSE key"))?;
    let key =
        CosePublicKey::parse(&cose).map_err(|_| Refusal::BrokenRecordChain("stored COSE key"))?;
    verify_assertion(host, &credential_id, &key, assertion, &bytes)?;
    // A concurrent request that spent it first wins.
    challenges.take(&bytes, host, now)?;
    let completion = challenges.registered(
        &bytes,
        crate::challenge::ConsumedBy {
            identity: identity.clone(),
            credential_id: credential.credential_id.clone(),
            cose_public_key: credential.cose_public_key.clone(),
        },
    );
    completion.ok_or(Refusal::Internal("randomness unavailable"))
}
