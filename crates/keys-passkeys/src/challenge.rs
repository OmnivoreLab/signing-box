//! Registration challenges (FORMATS 4.1, 12, 71.43, 71.44): 32 random bytes, bound to one keys host, single
//! use, expiring 5 minutes after issue. Held in box memory only. A restart drops them and the
//! user simply starts the ceremony again.
//!
//! Each challenge carries its source (71.43). A first registration needs one issued on the PB mTLS
//! listener ([`ChallengeStore::issue_pb`]): an anonymous caller can't mint identities. Recovery stays public
//! ([`ChallengeStore::issue`]). For PB-issued challenges the store remembers, until the challenge expires, which
//! identity consumed it (71.44, 71.47), readable once with the completion code it minted (71.48) ([`ChallengeStore::pb_status`]).
//!
//! The tables are bounded. When one is full, the oldest entry is dropped, so a flood of
//! challenge requests can never stop issuing altogether. The HTTP layer (box-transport) should
//! also rate-limit challenge requests per client.

use crate::config::{KeysHost, PasskeyConfig};
use crate::error::Refusal;
use crate::TrustedNow;
use pb_formats::api::RegistrationChallenge;
use pb_formats::{B64u, IdentityId, UnixMillis, FORMAT_VERSION};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// FORMATS 12: a registration challenge expires 5 minutes after issue.
pub const CHALLENGE_TTL_MS: i64 = 5 * 60 * 1000;
/// Most outstanding challenges. Beyond this the oldest is dropped.
pub const MAX_OUTSTANDING: usize = 10_000;

/// Where a challenge was issued (FORMATS 71.43).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChallengeSource {
    /// The PB mTLS listener, for a PB user: the only source a first registration accepts.
    Pb,
    /// The public keys-page listener: recovery only.
    Public,
    /// FORMATS 71.45: a link challenge from the PB listener (`POST /v1/link/challenge`): an existing passkey proves
    /// itself for PB ([`crate::verify_link`]); never a registration.
    Link,
    /// FORMATS 71.52: a recovery challenge from the PB listener, for the authenticated PB user whose linked identity
    /// is recovered: the recovery code and the PB login together (two factors).
    Recovery,
    /// FORMATS 71.146: a "my events" read challenge from the public keys-page listener. Burnt on the first read
    /// attempt, pass or fail ([`crate::verify_read_my_events`]); never a registration, link or recovery.
    Read,
}

/// What box-main's status route reports for a PB-issued challenge (FORMATS 71.44).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PbChallengeStatus {
    /// Never issued by PB, evicted, or its status window is over.
    Unknown,
    /// Issued (or taken) but no identity registered with it yet.
    Pending,
    /// This identity registered with it (71.44), with the credential it registered or, for a link, the one that
    /// signed (71.47). All public values.
    Registered(ConsumedBy),
}

/// Who consumed a PB challenge (FORMATS 71.44, 71.47).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumedBy {
    pub identity: IdentityId,
    pub credential_id: B64u,
    pub cose_public_key: B64u,
}

/// A used PB challenge's outcome and the SHA-256 of its completion code (FORMATS 71.48).
type Outcome = (ConsumedBy, [u8; 32]);

#[derive(Default)]
struct Table {
    live: HashMap<[u8; 32], (KeysHost, UnixMillis, ChallengeSource)>,
    /// Issue order. It can hold challenges already taken; those are skipped when evicting.
    order: VecDeque<[u8; 32]>,
    /// Taken PB challenges: (status readable until = the challenge's expiry, outcome and SHA-256 of its completion
    /// code, FORMATS 71.48).
    pb_used: HashMap<[u8; 32], (UnixMillis, Option<Outcome>)>,
    /// FORMATS 71.52: identities with a recovery in flight (until this time), at most one each.
    recovering: HashMap<IdentityId, UnixMillis>,
    /// FORMATS 71.52: the identity each recovery challenge was issued for (PB names its user's linked identity).
    recovery_for: HashMap<[u8; 32], IdentityId>,
}

pub struct ChallengeStore {
    table: Mutex<Table>,
    rng: aws_lc_rs::rand::SystemRandom,
}

impl Default for ChallengeStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ChallengeStore {
    pub fn new() -> Self {
        ChallengeStore {
            table: Mutex::new(Table::default()),
            rng: aws_lc_rs::rand::SystemRandom::new(),
        }
    }

    /// Issues a fresh public challenge for `keys_host`, which must be a host this box serves: good for recovery
    /// only (FORMATS 71.43).
    pub fn issue(
        &self,
        cfg: &PasskeyConfig,
        keys_host: &str,
        now: TrustedNow,
    ) -> Result<RegistrationChallenge, Refusal> {
        self.issue_from(cfg, keys_host, now, ChallengeSource::Public)
    }

    /// FORMATS 71.52: a recovery challenge, on the PB mTLS listener only.
    /// Bound to `identity`, the one linked to the authenticated PB user: only that identity can be recovered with it,
    /// so the PB login is a real second factor next to the recovery code.
    pub fn issue_recovery(
        &self,
        cfg: &PasskeyConfig,
        keys_host: &str,
        identity: &IdentityId,
        now: TrustedNow,
    ) -> Result<RegistrationChallenge, Refusal> {
        let issued = self.issue_from(cfg, keys_host, now, ChallengeSource::Recovery)?;
        let key: [u8; 32] = issued
            .challenge
            .decode()
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or(Refusal::Internal("challenge encoding"))?;
        let mut t = self.table.lock().unwrap_or_else(|p| p.into_inner());
        if t.recovery_for.len() >= MAX_OUTSTANDING {
            let Table {
                live, recovery_for, ..
            } = &mut *t;
            recovery_for.retain(|k, _| live.contains_key(k));
        }
        t.recovery_for.insert(key, identity.clone());
        Ok(issued)
    }

    /// The identity a live recovery challenge was issued for.
    pub fn recovery_identity(&self, challenge: &[u8]) -> Option<IdentityId> {
        let key = <[u8; 32]>::try_from(challenge).ok()?;
        let t = self.table.lock().unwrap_or_else(|p| p.into_inner());
        if !t.live.contains_key(&key) {
            return None;
        }
        t.recovery_for.get(&key).cloned()
    }

    /// The kind of a live (issued, untaken, unexpired) challenge for `host`, spending nothing: callers verify the
    /// request first and spend the challenge only after it checks out, so a junk body can't burn a valid challenge.
    pub fn live_source(
        &self,
        challenge: &[u8],
        host: &KeysHost,
        now: TrustedNow,
    ) -> Option<ChallengeSource> {
        let now = crate::millis(now);
        let key = <[u8; 32]>::try_from(challenge).ok()?;
        let t = self.table.lock().unwrap_or_else(|p| p.into_inner());
        match t.live.get(&key) {
            Some((h, exp, s)) if h == host && now < *exp => Some(*s),
            _ => None,
        }
    }

    /// FORMATS 71.52: marks a recovery of `identity` in flight until `now` + the challenge TTL. `false` while another
    /// one is. box-main ends it with [`Self::end_recovery`] once the write is over, whatever its outcome.
    pub fn begin_recovery(&self, identity: &IdentityId, now: TrustedNow) -> bool {
        let now = crate::millis(now);
        let mut t = self.table.lock().unwrap_or_else(|p| p.into_inner());
        t.recovering.retain(|_, until| *until > now);
        if t.recovering.contains_key(identity) {
            return false;
        }
        if t.recovering.len() >= MAX_OUTSTANDING {
            return false;
        }
        t.recovering
            .insert(identity.clone(), now.saturating_add(CHALLENGE_TTL_MS));
        true
    }

    /// The recovery of `identity` is over (written or not).
    pub fn end_recovery(&self, identity: &IdentityId) {
        let mut t = self.table.lock().unwrap_or_else(|p| p.into_inner());
        t.recovering.remove(identity);
    }

    /// FORMATS 71.146: a "my events" read challenge, on the public keys-page listener (`POST /v1/my-events/challenge`).
    /// Bound to nothing at issue (no identity lookup oracle); bound by the signed `ReadMyEvents` that spends it. Shares
    /// the bounded table: a flood evicts public and read challenges before PB's.
    pub fn issue_read(
        &self,
        cfg: &PasskeyConfig,
        keys_host: &str,
        now: TrustedNow,
    ) -> Result<RegistrationChallenge, Refusal> {
        self.issue_from(cfg, keys_host, now, ChallengeSource::Read)
    }

    /// FORMATS 71.45: a link challenge, on the PB mTLS listener only.
    pub fn issue_link(
        &self,
        cfg: &PasskeyConfig,
        keys_host: &str,
        now: TrustedNow,
    ) -> Result<RegistrationChallenge, Refusal> {
        self.issue_from(cfg, keys_host, now, ChallengeSource::Link)
    }

    /// Issues a challenge on the PB mTLS listener (FORMATS 71.43): the only kind a first registration accepts.
    /// box-main calls it only for an authenticated PB caller.
    pub fn issue_pb(
        &self,
        cfg: &PasskeyConfig,
        keys_host: &str,
        now: TrustedNow,
    ) -> Result<RegistrationChallenge, Refusal> {
        self.issue_from(cfg, keys_host, now, ChallengeSource::Pb)
    }

    fn issue_from(
        &self,
        cfg: &PasskeyConfig,
        keys_host: &str,
        now: TrustedNow,
        source: ChallengeSource,
    ) -> Result<RegistrationChallenge, Refusal> {
        let now = crate::millis(now);
        let host = cfg
            .served_host(keys_host)
            .ok_or(Refusal::KeysHostNotServed)?
            .clone();
        let challenge: [u8; 32] = aws_lc_rs::rand::generate(&self.rng)
            .map_err(|_| Refusal::Internal("randomness unavailable"))?
            .expose();
        let expires_at = now.saturating_add(CHALLENGE_TTL_MS);
        let mut t = self.table.lock().unwrap_or_else(|p| p.into_inner());
        // Drop taken entries from the front of the queue.
        while let Some(front) = t.order.front().copied() {
            if t.live.contains_key(&front) {
                break;
            }
            t.order.pop_front();
        }
        // Full: drop the oldest PUBLIC challenge first, so an anonymous flood never pushes out PB's (71.43); only a
        // table of PB challenges alone loses its oldest PB one.
        if t.live.len() >= MAX_OUTSTANDING {
            let Table { live, order, .. } = &mut *t;
            let victim = order
                .iter()
                .copied()
                .find(|c| {
                    matches!(
                        live.get(c),
                        Some((_, _, ChallengeSource::Public | ChallengeSource::Read))
                    )
                })
                .or_else(|| order.iter().copied().find(|c| live.contains_key(c)));
            if let Some(v) = victim {
                live.remove(&v);
            }
        }
        // The queue can also hold taken entries further back. Bound it at twice the live limit.
        if t.order.len() >= 2 * MAX_OUTSTANDING {
            let Table { live, order, .. } = &mut *t;
            order.retain(|c| live.contains_key(c));
        }
        t.live.insert(challenge, (host, expires_at, source));
        t.order.push_back(challenge);
        Ok(RegistrationChallenge {
            v: FORMAT_VERSION,
            challenge: B64u::encode(&challenge),
            expires_at,
        })
    }

    /// Consumes `challenge`. It succeeds only once, before expiry, and only for the host it was
    /// issued for, returning where it was issued. A failed attempt still consumes a known challenge.
    pub fn take(
        &self,
        challenge: &[u8],
        host: &KeysHost,
        now: TrustedNow,
    ) -> Result<ChallengeSource, Refusal> {
        let now = crate::millis(now);
        let key: [u8; 32] = challenge
            .try_into()
            .map_err(|_| Refusal::ChallengeUnknownOrExpired)?;
        let mut t = self.table.lock().unwrap_or_else(|p| p.into_inner());
        t.recovery_for.remove(&key);
        match t.live.remove(&key) {
            Some((issued_for, expires_at, source)) if &issued_for == host && now < expires_at => {
                if matches!(
                    source,
                    ChallengeSource::Pb | ChallengeSource::Link | ChallengeSource::Recovery
                ) {
                    // 71.48: the outcome and its completion code expire with the challenge.
                    let keep = expires_at;
                    t.pb_used.retain(|_, (until, _)| *until > now);
                    if t.pb_used.len() >= MAX_OUTSTANDING {
                        // Bounded: drop the entry closest to its end.
                        if let Some(k) = t
                            .pb_used
                            .iter()
                            .min_by_key(|(_, (u, _))| *u)
                            .map(|(k, _)| *k)
                        {
                            t.pb_used.remove(&k);
                        }
                    }
                    t.pb_used.insert(key, (keep, None));
                }
                Ok(source)
            }
            _ => Err(Refusal::ChallengeUnknownOrExpired),
        }
    }

    /// box-main, after the first registration that used PB challenge `challenge` was written (FORMATS 71.44, 71.47):
    /// the identity and the credential it registered (`VerifiedRegistration::facts`). Ignored for a challenge that isn't a used PB one, or already has an identity.
    ///
    /// Returns the completion code (FORMATS 71.48): 32 fresh random bytes, of which the store keeps only the SHA-256.
    /// It goes back only to the completing browser (`RegistrationOutcome::Accepted.completion`), and PB's status
    /// query must carry it. `None` (no code, so the status never confirms) for a challenge that isn't a used PB one,
    /// one that already has an outcome, or if the CSPRNG fails.
    pub fn registered(&self, challenge: &[u8], consumed_by: ConsumedBy) -> Option<B64u> {
        let key = <[u8; 32]>::try_from(challenge).ok()?;
        let code: [u8; 32] = aws_lc_rs::rand::generate(&self.rng).ok()?.expose();
        let hash: [u8; 32] = Sha256::digest(code).into();
        let mut t = self.table.lock().unwrap_or_else(|p| p.into_inner());
        match t.pb_used.get_mut(&key) {
            Some((_, slot @ None)) => {
                *slot = Some((consumed_by, hash));
                Some(B64u::encode(&code))
            }
            _ => None,
        }
    }

    /// Whether `challenge` is live (issued, not taken, not expired) for `host` and of `source`, without taking it: box-main
    /// checks a `POST /v1/link` challenge before it loads the identity's chain.
    pub fn peek(
        &self,
        challenge: &[u8],
        host: &KeysHost,
        source: ChallengeSource,
        now: TrustedNow,
    ) -> bool {
        let now = crate::millis(now);
        let Ok(key) = <[u8; 32]>::try_from(challenge) else {
            return false;
        };
        let t = self.table.lock().unwrap_or_else(|p| p.into_inner());
        matches!(t.live.get(&key), Some((h, exp, s)) if h == host && now < *exp && *s == source)
    }

    /// FORMATS 71.44: a PB-issued challenge's outcome, for box-main's status route (PB listener only).
    ///
    /// FORMATS 71.48: `Registered` only when `completion` is the code minted when the challenge was consumed, and only
    /// once: a match spends the outcome. Without a matching code a consumed challenge reads `Pending`, like one not
    /// used yet, so the status tells a caller without the code nothing.
    pub fn pb_status(
        &self,
        challenge: &[u8],
        completion: &[u8],
        now: TrustedNow,
    ) -> PbChallengeStatus {
        let now = crate::millis(now);
        let Ok(key) = <[u8; 32]>::try_from(challenge) else {
            return PbChallengeStatus::Unknown;
        };
        let offered: [u8; 32] = Sha256::digest(completion).into();
        let mut t = self.table.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((
            _,
            exp,
            ChallengeSource::Pb | ChallengeSource::Link | ChallengeSource::Recovery,
        )) = t.live.get(&key)
        {
            if now < *exp {
                return PbChallengeStatus::Pending;
            }
        }
        let (until, matched) = match t.pb_used.get(&key) {
            Some((until, Some((_, hash)))) => (
                *until,
                aws_lc_rs::constant_time::verify_slices_are_equal(hash, &offered).is_ok(),
            ),
            Some((until, None)) => (*until, false),
            None => return PbChallengeStatus::Unknown,
        };
        if now >= until {
            return PbChallengeStatus::Unknown;
        }
        if !matched {
            return PbChallengeStatus::Pending;
        }
        match t.pb_used.remove(&key) {
            Some((_, Some((consumed_by, _)))) => PbChallengeStatus::Registered(consumed_by),
            _ => PbChallengeStatus::Unknown,
        }
    }

    /// Number of live (issued and untaken) challenges, expired ones included until evicted.
    pub fn outstanding(&self) -> usize {
        self.table
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .live
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // §71.13: test code may construct trusted time (allowed on this helper only).
    #[allow(clippy::disallowed_methods)]
    fn tn(ms: UnixMillis) -> TrustedNow {
        TrustedNow::from_trusted_clock(ms as u64)
    }

    #[test]
    fn formats_4_1_full_table_evicts_oldest_instead_of_refusing() {
        let cfg = PasskeyConfig::new(&["keys.example.org"], &["https://docs.example.org"]).unwrap();
        let host = cfg.served_host("keys.example.org").unwrap().clone();
        let store = ChallengeStore::new();
        let first = store
            .issue(&cfg, host.as_str(), tn(0))
            .unwrap()
            .challenge
            .decode()
            .unwrap();
        let second = store
            .issue(&cfg, host.as_str(), tn(0))
            .unwrap()
            .challenge
            .decode()
            .unwrap();
        store.take(&second, &host, tn(1)).unwrap();
        for _ in 0..MAX_OUTSTANDING {
            store.issue(&cfg, host.as_str(), tn(0)).unwrap();
        }
        assert!(store.outstanding() <= MAX_OUTSTANDING);
        // The oldest challenge was evicted, so it can no longer be used.
        assert_eq!(
            store.take(&first, &host, tn(1)),
            Err(Refusal::ChallengeUnknownOrExpired)
        );
        let newest = store
            .issue(&cfg, host.as_str(), tn(0))
            .unwrap()
            .challenge
            .decode()
            .unwrap();
        store.take(&newest, &host, tn(1)).unwrap();
    }
}
