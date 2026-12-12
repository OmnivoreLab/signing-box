//! FORMATS 71.146: "my events", a user reading their own ledger records. The keys page gets a read challenge
//! ([`ChallengeStore::issue_read`]), the user's passkey signs a `ReadMyEvents` statement naming it and a fresh X25519
//! reader key, and `POST /v1/my-events` brings the signed statement here. On success box-main signs a
//! `LedgerReadGrant` for exactly this identity and reader key. A read is never a state change: nothing is written to
//! S3, no `StatementAccepted` is recorded and no replay claim is taken; the single-use read challenge is the replay
//! protection.

use crate::challenge::{ChallengeSource, ChallengeStore};
use crate::config::PasskeyConfig;
use crate::error::Refusal;
use crate::identity::IdentityChain;
use crate::statement::{check_issued_at, verify_statement_signature};
use crate::{decode_limited, TrustedNow};
use pb_formats::statement::{SignedStatement, StatementBody};
use pb_formats::{B64u, Hash32, IdentityId};
use std::collections::BTreeMap;

/// A `ReadMyEvents` that passed FORMATS 71.146: signed by one of the identity's own credentials from exactly
/// `https://<keys host>` (5.1-5.5), fresh (±5 min) and naming a live read challenge, now spent. Only this crate can
/// create one, so a grant can only follow a real check.
/// Not `Clone`: one verification, one grant.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedRead {
    identity: IdentityId,
    statement_hash: Hash32,
    credential_id: B64u,
    reader_pub: [u8; 32],
    before: Option<BTreeMap<String, u64>>,
}

impl VerifiedRead {
    /// The identity the grant is for: the signer, never a caller-supplied value.
    pub fn identity(&self) -> &IdentityId {
        &self.identity
    }
    /// Canonical hash of the signed statement.
    pub fn statement_hash(&self) -> &Hash32 {
        &self.statement_hash
    }
    /// The credential that signed.
    pub fn credential_id(&self) -> &B64u {
        &self.credential_id
    }
    /// The browser's X25519 reader key (32 raw bytes): the grant's `reader_pub`, taken from the signed statement.
    pub fn reader_pub(&self) -> &[u8; 32] {
        &self.reader_pub
    }
    /// FORMATS 71.149: the signed page cursor, exactly as the passkey approved it (None = the newest page). The grant
    /// copies it byte-for-byte; the box must still refuse it unless every key is a stream the grant carries
    /// ([`pb_formats::record::before_ok`]).
    pub fn before(&self) -> Option<&BTreeMap<String, u64>> {
        self.before.as_ref()
    }
}

/// FORMATS 71.146: checks a signed `ReadMyEvents` against the newest version of the signer's verified `chain` (None
/// if the identity has no versions). `keys_host` is the host the request came to.
///
/// Order: only a `ReadMyEvents` body is accepted here, and its challenge must be a read challenge this box issued
/// for this host. The challenge is then **spent first**, so it burns on the first verification attempt whether it
/// passes or fails. Then 5.1-5.5 (version, identity and keys host, one of the identity's own credentials, exact
/// origin, rpIdHash, UP and UV; signCount not enforced) and `issued_at` within ±5 minutes.
pub fn verify_read_my_events(
    cfg: &PasskeyConfig,
    challenges: &ChallengeStore,
    keys_host: &str,
    signed: &SignedStatement,
    chain: Option<&IdentityChain>,
    now: TrustedNow,
) -> Result<VerifiedRead, Refusal> {
    let host = cfg
        .served_host(keys_host)
        .ok_or(Refusal::KeysHostNotServed)?;
    // Only the read route takes this kind, and this route takes no other (both directions refused).
    let StatementBody::ReadMyEvents {
        challenge,
        reader_pub,
        before,
    } = &signed.statement.body
    else {
        return Err(Refusal::NotAllowed(
            "only read_my_events is accepted on the read route".into(),
        ));
    };
    let challenge = decode_limited(challenge, 32, "challenge")?;
    // A challenge of another kind (registration, link, recovery) is refused without spending it.
    match challenges.live_source(&challenge, host, now) {
        None => return Err(Refusal::ChallengeUnknownOrExpired),
        Some(ChallengeSource::Read) => {}
        Some(_) => return Err(Refusal::ChallengeWrongKind),
    }
    // Burnt on the first attempt, pass or fail (71.146). A concurrent request that spent it first wins.
    challenges.take(&challenge, host, now)?;

    let reader_pub: [u8; 32] = decode_limited(reader_pub, 32, "reader_pub")?
        .try_into()
        .map_err(|_| Refusal::Malformed("reader_pub"))?;
    if small_order(&reader_pub) {
        // A key whose shared secret anyone can predict would let the relay open the sealed bundle.
        return Err(Refusal::Malformed("reader_pub"));
    }
    if let Some(b) = before {
        if !before_shape_ok(b, &signed.statement.identity) {
            return Err(Refusal::Malformed("before"));
        }
    }
    let record = chain.ok_or(Refusal::UnknownIdentity)?.newest();
    if record.keys_host != host.as_str() {
        return Err(Refusal::KeysHostMismatch);
    }
    let sig = verify_statement_signature(cfg, signed, record)?;
    check_issued_at(&signed.statement, crate::millis(now))?;
    Ok(VerifiedRead {
        identity: sig.identity,
        statement_hash: sig.statement_hash,
        credential_id: sig.credential_id,
        reader_pub,
        before: before.clone(),
    })
}

/// FORMATS 71.149: a page cursor names at least one stream (no count bound here: the bound is the grant's
/// streams) of the forms a grant can carry (the signer's own
/// `identity:<id>`, `tenant:<64 lowercase hex>`), each seq ≥ 1. A map can't repeat a key; the box's strict JSON
/// parse refuses a duplicate in the body before this. Which tenants are granted is the box's to check.
fn before_shape_ok(b: &BTreeMap<String, u64>, identity: &IdentityId) -> bool {
    let own = format!("identity:{}", identity.0);
    let tenant = |s: &str| {
        s.strip_prefix("tenant:").is_some_and(|h| {
            h.len() == 64 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        })
    };
    !b.is_empty() && b.iter().all(|(k, v)| *v >= 1 && (*k == own || tenant(k)))
}

/// X25519 points of small order (libsodium's list), compared with the top bit masked as X25519 ignores it: with
/// one of them as the reader key, the HPKE shared secret is predictable (RFC 7748 6.1, RFC 9180 7.1.4).
const SMALL_ORDER: [&str; 7] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

fn small_order(k: &[u8; 32]) -> bool {
    SMALL_ORDER.iter().any(|h| {
        let p = hex::decode(h).unwrap_or_default();
        p.len() == 32 && p[..31] == k[..31] && p[31] == (k[31] & 0x7f)
    })
}
