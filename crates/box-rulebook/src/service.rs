//! The box-facing API: submit a signed version, refresh before every order, report stops.
//!
//! No lock is held across an await: per-tenant state is read as a snapshot, the I/O runs, and the
//! result is committed only if it moves the tenant forward. Concurrent writers for one tenant are
//! serialised by S3's `If-None-Match`; a stop always wins.

use crate::accept::{check_version_claiming, tenant_of, Checked};
use crate::chain::{detected, s3, Head};
use crate::env::{Env, Subject};
use crate::error::{RuleBookError, Stop};
use crate::paths::{rulebook_key, rulebook_prefix};
use crate::ports::*;
use pb_formats::canonical::canonical_bytes;
use pb_formats::record::{RecordBody, RecordHead, StopReason};
use pb_formats::rulebook::{EnforcedVersion, RuleBook, RuleBookFile};
use pb_formats::statement::{SignedStatement, StatementBody};
use pb_formats::time::TrustedNow;
use pb_formats::{Hash32, IdentityId, TenantId};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

/// What the box now enforces for a tenant (also written as an `EnforcingVersion` record).
pub type Accepted = EnforcedVersion;

/// One pass of the boot carry-over walk: every tenant in the store refreshed, so each one
/// whose enforcing record another box signed is re-attested under this box's key while the previous release is still
/// in the release log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CarryOver {
    /// Refreshed: its enforcing record is this box's (written now, already this box's, or queued to land).
    pub current: Vec<TenantId>,
    /// Stopped (a recorded stop): nothing to carry over.
    pub stopped: Vec<TenantId>,
    /// Stranded: signed by a box version absent from this boot's release report: no box running this report can
    /// verify or re-sign it. Terminal for the boot: attempted once, counted, never retried.
    /// With the signer's PCR0 (as the stranded error names it).
    pub stranded: Vec<(TenantId, String)>,
    /// Could not be refreshed now, with the error; retried by the next pass.
    pub failing: Vec<(TenantId, String)>,
}

impl CarryOver {
    /// Every tenant is current, stopped or stranded: only transient failures are retried.
    pub fn done(&self) -> bool {
        self.failing.is_empty()
    }
}

#[derive(Clone, Debug)]
struct Active {
    head: Head,
    /// Highest version whose `EnforcingVersion` record reached the ledger.
    published: u64,
    /// Must-keep ledger records (StatementAccepted for approvals) whose write failed; retried
    /// before the next `EnforcingVersion`.
    pending: Vec<(Option<IdentityId>, RecordBody)>,
}

pub struct RuleBooks<S, C, V, B, L, W, X> {
    env: Env<S, C, V, B, L, W, X>,
    tenants: Mutex<BTreeMap<TenantId, Active>>,
    /// Tenants found stranded this boot (attempted once, never retried by the carry-over walk).
    stranded: Mutex<BTreeMap<TenantId, String>>,
}

fn poisoned<T>(_: T) -> RuleBookError {
    RuleBookError::Internal("lock poisoned".into())
}

fn canon(e: pb_formats::canonical::CanonicalError) -> RuleBookError {
    RuleBookError::Internal(e.to_string())
}

impl<S, C, V, B, L, W, X> RuleBooks<S, C, V, B, L, W, X>
where
    S: ObjectStore,
    C: TenantCipher,
    V: StatementVerifier,
    B: BoxKeys,
    L: LedgerReader,
    W: RecordWriter,
    X: SwitchReader,
{
    pub fn new(env: Env<S, C, V, B, L, W, X>) -> Self {
        RuleBooks {
            env,
            tenants: Mutex::new(BTreeMap::new()),
            stranded: Mutex::new(BTreeMap::new()),
        }
    }

    /// The shared ports and record store (identity and key chains for keys-passkeys / keys-intake).
    pub fn env(&self) -> &Env<S, C, V, B, L, W, X> {
        &self.env
    }

    /// The rule book this process enforces for the tenant, as the last [`Self::refresh`] left it: no
    /// S3 read (the order path calls `refresh` first, then reads this for its checks). `None` if not
    /// loaded or stopped.
    pub fn enforced(&self, tenant: &TenantId) -> Option<RuleBook> {
        if self.stopped(tenant).is_some() {
            return None;
        }
        self.tenants
            .lock()
            .ok()?
            .get(tenant)
            .map(|a| a.head.rulebook.clone())
    }

    /// [`Self::enforced`] for the order path: `Ok(None)` only when nothing is loaded and the tenant is not
    /// stopped. A stop is `TenantStopped` and a poisoned lock `Internal`, never "no rule book" (which means no limits).
    pub fn enforced_checked(&self, tenant: &TenantId) -> Result<Option<RuleBook>, RuleBookError> {
        if let Some(stop) = self.stopped(tenant) {
            return Err(RuleBookError::TenantStopped {
                tenant: tenant.clone(),
                stop,
            });
        }
        let m = self
            .tenants
            .lock()
            .map_err(|_| RuleBookError::Internal("lock".into()))?;
        Ok(m.get(tenant).map(|a| a.head.rulebook.clone()))
    }

    /// Whether `identity` is an approver in some verified version of `tenant`'s loaded chain (v1 to the version in
    /// force). `Ok(None)` when the tenant isn't loaded in this process; a stop or a poisoned lock is an error, as for
    /// [`Self::enforced_checked`]. Memory only: no read.
    pub fn ever_approver(
        &self,
        tenant: &TenantId,
        identity: &IdentityId,
    ) -> Result<Option<bool>, RuleBookError> {
        if let Some(stop) = self.stopped(tenant) {
            return Err(RuleBookError::TenantStopped {
                tenant: tenant.clone(),
                stop,
            });
        }
        let m = self
            .tenants
            .lock()
            .map_err(|_| RuleBookError::Internal("lock".into()))?;
        Ok(m.get(tenant)
            .map(|a| a.head.ever_approvers.contains(identity)))
    }

    /// The stop in force for a tenant in this process, if any.
    pub fn stopped(&self, tenant: &TenantId) -> Option<Stop> {
        self.env.stop_of(&Subject::Tenant(tenant.clone()))
    }

    fn ensure_not_stopped(&self, tenant: &TenantId) -> Result<(), RuleBookError> {
        match self.stopped(tenant) {
            Some(stop) => Err(RuleBookError::TenantStopped {
                tenant: tenant.clone(),
                stop,
            }),
            None => Ok(()),
        }
    }

    fn snapshot(&self, tenant: &TenantId) -> Result<Option<Active>, RuleBookError> {
        Ok(self.tenants.lock().map_err(poisoned)?.get(tenant).cloned())
    }

    /// Store `head` unless the cached state is already newer; returns what is in force now.
    fn commit(&self, tenant: &TenantId, head: Head) -> Result<Active, RuleBookError> {
        let mut m = self.tenants.lock().map_err(poisoned)?;
        let e = m.entry(tenant.clone()).or_insert(Active {
            head: head.clone(),
            published: head.published,
            pending: Vec::new(),
        });
        if head.rulebook.version > e.head.rulebook.version {
            e.head = head;
        }
        Ok(e.clone())
    }

    fn mark_published(&self, tenant: &TenantId, version: u64) -> Result<(), RuleBookError> {
        if let Some(a) = self.tenants.lock().map_err(poisoned)?.get_mut(tenant) {
            a.published = a.published.max(version);
        }
        Ok(())
    }

    /// Flush must-keep records, then "tenant T: enforcing version N" (signed by box-records) for
    /// watchers and the rollback check at the next start.
    /// Returns whether every record landed. Queued or dropped records are never resent
    /// (box-records owns their delivery), but the caller must not acknowledge yet.
    async fn publish(&self, tenant: &TenantId, a: &Active) -> Result<bool, RuleBookError> {
        let mut landed = true;
        for (identity, body) in &a.pending {
            match self
                .env
                .writer
                .write(Some(tenant), identity.as_ref(), body.clone())
                .await
            {
                Ok(()) => {}
                Err(WriteError::Queued) => landed = false,
                // Dropped: never lands; keep it pending and try again later (never counted as
                // landed).
                Err(WriteError::Dropped(_)) => {
                    landed = false;
                    continue;
                }
                Err(e @ WriteError::Failed(_)) => {
                    return Err(RuleBookError::LedgerUnavailable(e.to_string()))
                }
            }
            if let Some(cur) = self.tenants.lock().map_err(poisoned)?.get_mut(tenant) {
                cur.pending.retain(|(_, b)| b != body);
            }
        }
        if a.published >= a.head.rulebook.version {
            return Ok(landed);
        }
        let body = RecordBody::EnforcingVersion {
            tenant: tenant.clone(),
            version: a.head.rulebook.version,
            rulebook_hash: a.head.hash.clone(),
            // The tenant's key, bound through the ledger (always set on new records).
            rulebook_kms_key_arn: Some(a.head.key_arn.clone()),
        };
        // The same record in the tenant's stream, then a copy in the identity stream of EVERY listed
        // approver (signed or not), so the ledger can answer which tenants name a reader. Published only once all
        // landed or are queued; a dropped tenant record rewrites the set at the next refresh (identical content).
        let streams =
            std::iter::once(None).chain(a.head.rulebook.approvers.identities.iter().map(Some));
        for identity in streams {
            match self
                .env
                .writer
                .write(Some(tenant), identity, body.clone())
                .await
            {
                Ok(()) => {}
                Err(WriteError::Queued) => landed = false,
                // The tenant stream's record dropped: not published; written again at the next refresh.
                Err(WriteError::Dropped(_)) if identity.is_none() => return Ok(false),
                // An approver's copy refused for good (e.g. a shredded identity's closed stream): that
                // approver can't be indexed, but it never blocks publishing, or every refresh would re-sign the
                // tenant and every other approver's copy forever.
                Err(WriteError::Dropped(_)) => {}
                Err(e @ WriteError::Failed(_)) => {
                    return Err(RuleBookError::LedgerUnavailable(e.to_string()))
                }
            }
        }
        self.mark_published(tenant, a.head.rulebook.version)?;
        Ok(landed)
    }

    /// Before every order (the box's rule-book check): list S3 versions of N+1,
    /// adopt and verify it if present, and return the version to enforce. S3, KMS or ledger
    /// unreachable → refuse; a broken chain → the tenant is stopped and the stop recorded.
    /// `now` = the box's trusted now, never the enclave clock.
    pub async fn refresh(
        &self,
        tenant: &TenantId,
        now: TrustedNow,
    ) -> Result<RuleBook, RuleBookError> {
        let r = self.refresh_inner(tenant, now).await;
        // Retention falls under "no other tenant is ever touched": a refresh does no retention
        // work. A reader's My events refresh must not read or extend another tenant's objects, and the pass walks
        // every chain noted this boot. Retention runs in the carry-over pass, on the tenant's own writes, and on
        // the per-boot timer in the walk's task ([`Self::retention_pass`]).
        self.env.finish(r).await
    }

    /// One retention pass over every chain object noted this boot: replaced versions to
    /// now + 10 years, a predecessor with < 9 years left and a head with < 1 year left extended. Failures stay
    /// queued for the next pass. For the carry-over walk's own task only, never a reader's call.
    pub async fn retention_pass(&self, now: TrustedNow) {
        self.env.maintain_retention(now_ms(now)).await;
    }

    async fn refresh_inner(
        &self,
        tenant: &TenantId,
        _now: TrustedNow,
    ) -> Result<RuleBook, RuleBookError> {
        let subject = Subject::Tenant(tenant.clone());
        self.env.guard(&subject).await?;
        let mut head = match self.snapshot(tenant)? {
            Some(a) => {
                // The object in force must still be the one adopted (a replaced head stops).
                match self
                    .env
                    .probe_version(tenant, a.head.rulebook.version)
                    .await?
                {
                    None => {
                        return Err(detected(
                            tenant,
                            StopReason::Gap,
                            a.head.rulebook.version,
                            "version in force vanished",
                        ))
                    }
                    Some(s) if s.version_id != a.head.version_id => {
                        return Err(detected(
                            tenant,
                            StopReason::Replaced,
                            a.head.rulebook.version,
                            "version in force was replaced",
                        ))
                    }
                    Some(_) => {
                        // An approver identity stopped in this process (its chain
                        // broke) stops the tenants it approves for at once, not at the next load.
                        // Through `guard`, so a stop an on_switch has cleared is dropped, never
                        // re-raised against the tenant.
                        for id in &a.head.rulebook.approvers.identities {
                            let subject = Subject::Identity(id.clone());
                            if self.env.stop_of(&subject).is_none() {
                                continue;
                            }
                            match self.env.guard(&subject).await {
                                Ok(()) => {}
                                Err(RuleBookError::RecordChainBroken { .. }) => {
                                    return Err(detected(
                                        tenant,
                                        StopReason::BadApproval,
                                        a.head.rulebook.version,
                                        format!("approver identity {} is stopped", id.short()),
                                    ))
                                }
                                Err(e) => return Err(e),
                            }
                        }
                        a.head
                    }
                }
            }
            None => self.env.load_chain(tenant).await?,
        };
        // N+1, N+2, ... until the next name is absent.
        let mut cache = crate::chain::ChainCache::new();
        while let Some(slot) = self
            .env
            .probe_version(tenant, head.rulebook.version + 1)
            .await?
        {
            let (file, _) = self
                .env
                .read_slot(tenant, &slot, &self.env.tenant_keys(&head.key_arn))
                .await?;
            self.env
                .check_stored(
                    tenant,
                    Some(&head.rulebook),
                    &file,
                    slot.last_modified,
                    &mut cache,
                )
                .await?;
            let hash = file.rulebook.hash().map_err(canon)?;
            // Adopting N+1 extends N's retention.
            self.env.note_replaced(
                &rulebook_key(tenant, head.rulebook.version),
                &head.version_id,
            );
            self.env
                .note_head(&rulebook_prefix(tenant), &slot.key, &slot.version_id);
            let mut ever_approvers = head.ever_approvers;
            ever_approvers.extend(file.rulebook.approvers.identities.iter().cloned());
            head = Head {
                rulebook: file.rulebook,
                hash,
                version_id: slot.version_id,
                key_arn: head.key_arn,
                published: head.published,
                ever_approvers,
            };
        }
        let active = self.commit(tenant, head)?;
        // The version in force is what S3 holds: orders proceed even while its
        // EnforcingVersion is queued or dropped (written again at the next refresh); only a failed
        // write, which leaves nothing in flight, refuses the order.
        self.publish(tenant, &active).await?;
        // A stop recorded while this call was waiting on I/O wins.
        self.ensure_not_stopped(tenant)?;
        Ok(active.head.rulebook)
    }

    /// A new rule-book version signed by the tenant's passkey(s) on the keys page.
    /// Steps, in order: checks, S3 write (conditional; an ambiguous reply is settled by re-reading),
    /// then the approvals' `StatementAccepted { head }` and `EnforcingVersion` in the ledger.
    /// `Ok` only after both; a ledger failure after the S3 write leaves the version in force and
    /// its records pending (retried before the next order). Resubmitting the version in
    /// force returns its outcome again.
    /// `now` = the box's trusted now: it bounds the approvals' ±5-minute window.
    pub async fn submit(
        &self,
        file: &RuleBookFile,
        now: TrustedNow,
    ) -> Result<Accepted, RuleBookError> {
        // A first-key statement approves a v1 only through POST /v1/statements, together with its key.
        if file
            .approvals
            .iter()
            .any(|a| matches!(a.statement.body, StatementBody::ConnectKeyNewTenant { .. }))
        {
            return Err(RuleBookError::ApprovalMismatch(
                "a first-key statement is submitted with its key, not as a rule-book file".into(),
            ));
        }
        self.submit_with(file, now, None).await
    }

    /// Accepts the tenant's first key in one approval. `v1` is the silent rule book that
    /// `key`'s `connect_key_new_tenant` statement names; `key` is its seq 1, already attached to
    /// `T = hash(v1)`. The statement is checked live and its replay slot claimed ONCE, here; then v1
    /// is written with `approvals = [statement]` (or found already in force with the same hash: a
    /// retry, no write), then the key. The claim is given back only when the key certainly did not
    /// reach S3. Returns the tenant.
    pub async fn connect_new_tenant(
        &self,
        v1: &pb_formats::rulebook::RuleBook,
        key: &pb_formats::keys::KeyRecordFile,
        accepted: RecordBody,
        now: TrustedNow,
    ) -> Result<TenantId, RuleBookError> {
        let pb_formats::keys::KeyProof::Statement { signed } = &key.proof else {
            return Err(RuleBookError::InvalidRecord(
                "a first key is proved by its statement".into(),
            ));
        };
        let tenant = crate::accept::check_genesis(v1, signed)?;
        if key.record.tenant.as_ref() != Some(&tenant)
            || key.record.owner != signed.statement.identity
        {
            return Err(RuleBookError::InvalidRecord(
                "the first key must be the signer's, attached to the new tenant".into(),
            ));
        }
        let claimed = self
            .env
            .key_statement_live(key, &key.record.owner, now)
            .await?;
        let file = RuleBookFile {
            rulebook: v1.clone(),
            approvals: vec![signed.clone()],
            box_signature: None,
        };
        let r = match self.submit_with(&file, now, Some(signed)).await {
            Ok(_) => self.env.create_key_claimed(key, accepted, now).await,
            // A v1 that did not land (or landed with its ledger records still queued) leaves the key
            // unwritten; a retry with a fresh statement finds the same v1 and goes on.
            Err(e) => Err(e),
        };
        self.env.release_unwritten(&r, claimed.as_ref());
        r.map(|()| tenant)
    }

    async fn submit_with(
        &self,
        file: &RuleBookFile,
        now: TrustedNow,
        prechecked: Option<&SignedStatement>,
    ) -> Result<Accepted, RuleBookError> {
        // `prechecked`: the one approval already checked live, its claim held by the caller:
        // never checked or released here.
        let release = |s: &SignedStatement| {
            if prechecked.is_none() {
                self.env.verifier.release(s);
            }
        };
        let rb = &file.rulebook;
        let tenant = match (rb.version, &rb.tenant) {
            (1, None) => rb.hash().map_err(canon)?,
            (1, Some(_)) | (_, None) => return Err(RuleBookError::TenantMismatch),
            (_, Some(t)) => t.clone(),
        };
        let rulebook_hash = rb.hash().map_err(canon)?;
        // Newest state first: never accept a successor of a stale version.
        let mut unledgered = false;
        let current = match self.refresh(&tenant, now).await {
            Ok(c) => Some(c),
            Err(RuleBookError::NoRuleBook(_)) => None,
            // A v1 in S3 without its ledger record; the same v1 submitted again
            // recovers it, before any live check or claim.
            Err(RuleBookError::UnledgeredModeC(_)) if rb.version == 1 => {
                unledgered = true;
                None
            }
            Err(e) => return Err(e),
        };
        if let Some(cur) = &current {
            if cur.version == rb.version && cur.hash().map_err(canon)? == rulebook_hash {
                return Ok(EnforcedVersion {
                    tenant,
                    version: rb.version,
                    rulebook_hash,
                    since: now_ms(now),
                });
            }
        }
        // An unledgered v1 is recovered before any live check or claim (a fault found in it
        // is recorded as a stop through `finish`).
        let recovered = if unledgered {
            self.env
                .finish(self.recover_unledgered_v1(&tenant, file).await)
                .await?
        } else {
            None
        };
        let (version_id, key_arn, checked) = match recovered {
            Some(r) => {
                // As on the normal path: nothing is written for a tenant stopped meanwhile (QA).
                self.ensure_not_stopped(&tenant)?;
                r
            }
            None => {
                let mut cache = crate::chain::ChainCache::new();
                self.env.load_signers(file, &mut cache).await?;
                let verifier = &self.env.verifier;
                // Live approvals are checked against the approver's verified chain (keys-passkeys), never a
                // bare record.
                let mut check = |signed: &SignedStatement| -> Result<(), RuleBookError> {
                    if let Some(p) = prechecked {
                        // Checked live by the caller, which holds its claim; anything else is refused.
                        return if signed == p {
                            Ok(())
                        } else {
                            Err(RuleBookError::ApprovalMismatch(
                                "not the first-key statement".into(),
                            ))
                        };
                    }
                    let id = &signed.statement.identity;
                    let chain = cache
                        .get(id)
                        .and_then(|(_, c)| c.as_ref())
                        .ok_or_else(|| RuleBookError::UnknownIdentity(id.clone()))?;
                    verifier
                        .verify_live(signed, chain, now)
                        .map_err(RuleBookError::from)
                };
                let mut claimed = Vec::new();
                let checked = match check_version_claiming(
                    current.as_ref(),
                    file,
                    &mut check,
                    &self.env.keys_hosts,
                    &mut claimed,
                ) {
                    Ok(c) => c,
                    Err(e) => {
                        // Give back the replay claims this call made (so a bad approval next to a good one
                        // cannot burn the good one's nonce), and only those: a claim held by another
                        // in-flight submission stays with it.
                        for i in claimed {
                            release(&file.approvals[i]);
                        }
                        return Err(e);
                    }
                };

                // A stop raised while this call was checking wins: nothing is written for a stopped tenant.
                if let Err(e) = self.ensure_not_stopped(&tenant) {
                    for i in claimed {
                        release(&file.approvals[i]);
                    }
                    return Err(e);
                }
                let (version_id, key_arn) = match self.write_version(&tenant, file).await {
                    Ok(Some(x)) => x,
                    other => {
                        // Not written by us: give back the approvals' replay claims (keys-passkeys).
                        for a in &file.approvals {
                            release(a);
                        }
                        other?;
                        // Another writer got there first; pick up whatever is there now.
                        if let Ok(now_in_force) = self.refresh(&tenant, now).await {
                            if now_in_force.version == rb.version
                                && now_in_force.hash().map_err(canon)? == rulebook_hash
                            {
                                return Ok(EnforcedVersion {
                                    tenant,
                                    version: rb.version,
                                    rulebook_hash,
                                    since: now_ms(now),
                                });
                            }
                        }
                        return Err(RuleBookError::VersionTaken {
                            version: rb.version,
                        });
                    }
                };
                (version_id, key_arn, checked)
            }
        };

        // In S3: from here the version is in force; the ledger records follow.
        // This write replaced the version in force; extend it (and keep the new head alive).
        if let Some(prev) = self
            .snapshot(&tenant)?
            .filter(|a| a.head.rulebook.version + 1 == rb.version)
        {
            self.env.note_replaced(
                &rulebook_key(&tenant, prev.head.rulebook.version),
                &prev.head.version_id,
            );
        }
        self.env.note_head(
            &rulebook_prefix(&tenant),
            &rulebook_key(&tenant, rb.version),
            &version_id,
        );
        let head = RecordHead {
            chain: "rulebook".into(),
            id: tenant.clone(),
            seq: rb.version,
        };
        let pending: Vec<(Option<IdentityId>, RecordBody)> = checked
            .approvals
            .iter()
            .map(|(identity, statement_hash)| {
                (
                    Some(identity.clone()),
                    RecordBody::StatementAccepted {
                        statement_hash: statement_hash.clone(),
                        identity: identity.clone(),
                        statement_kind: if prechecked.is_some() {
                            "connect_key_new_tenant"
                        } else {
                            "rule_book_version"
                        }
                        .into(),
                        head: Some(head.clone()),
                        backfilled: false,
                    },
                )
            })
            .collect();
        let active = {
            let mut m = self.tenants.lock().map_err(poisoned)?;
            let e = m.entry(tenant.clone()).or_insert(Active {
                head: Head {
                    rulebook: rb.clone(),
                    hash: rulebook_hash.clone(),
                    version_id: version_id.clone(),
                    key_arn: key_arn.clone(),
                    published: rb.version - 1,
                    ever_approvers: rb.approvers.identities.iter().cloned().collect(),
                },
                published: rb.version - 1,
                pending: Vec::new(),
            });
            if rb.version > e.head.rulebook.version {
                let mut ever_approvers = std::mem::take(&mut e.head.ever_approvers);
                ever_approvers.extend(rb.approvers.identities.iter().cloned());
                e.head = Head {
                    rulebook: rb.clone(),
                    hash: rulebook_hash.clone(),
                    version_id,
                    key_arn,
                    published: e.published,
                    ever_approvers,
                };
            }
            e.pending.extend(pending);
            e.clone()
        };
        if !self.publish(&tenant, &active).await? {
            return Err(RuleBookError::LedgerUnavailable(
                "ledger records queued, not yet landed".into(),
            ));
        }
        self.env.maintain_retention(now_ms(now)).await;
        self.ensure_not_stopped(&tenant)?;
        Ok(EnforcedVersion {
            tenant,
            version: rb.version,
            rulebook_hash,
            since: now_ms(now),
        })
    }

    /// Recovery of an unledgered v1, BEFORE any live check or replay claim: version 1 of a mode C
    /// tenant is in S3, written and box-signed by a box that never recorded its `EnforcingVersion`
    /// (it restarted in between), so every box refuses to load it. The same v1 submitted again is
    /// matched against it: only an envelope naming exactly the key configured for the submission's
    /// keys host is decrypted (the tenant's own key, T's exact context; anything else: no KMS
    /// call, `Ok(None)`). Same content, box signature aside, with approvals valid AS STORED (checked
    /// against the identity records at S3's time; no freshness, no claim: the writing box already
    /// checked and claimed them live) → treated as written. Other content → `Ok(None)`, and the
    /// submission goes the normal claim-first way. A fault in an object at T's own path under T's
    /// own key is a genuine fault: `Detected`, recorded by the caller.
    async fn recover_unledgered_v1(
        &self,
        tenant: &TenantId,
        file: &RuleBookFile,
    ) -> Result<Option<(String, String, Checked)>, RuleBookError> {
        let rb = &file.rulebook;
        let Some(arn) = rb.rulebook_kms_key_arn.as_ref() else {
            return Ok(None);
        };
        if rb.version != 1 || self.env.mode_c_rulebook_keys.get(&rb.keys_host) != Some(arn) {
            return Ok(None);
        }
        // Only while the ledger has no record for T: read it afresh.
        let subject = Subject::Tenant(tenant.clone());
        self.env.forget_view(&subject);
        if self.env.first_view(&subject).await?.head.is_some() {
            return Ok(None);
        }
        let Some(slot) = self.env.probe_version(tenant, 1).await? else {
            return Ok(None);
        };
        if self.env.envelope_arn(&slot).await?.as_ref() != Some(arn) {
            return Ok(None);
        }
        let (mut stored, used) = self
            .env
            .read_slot(tenant, &slot, std::slice::from_ref(arn))
            .await?;
        stored.box_signature = None;
        let mut submitted = file.clone();
        submitted.box_signature = None;
        if stored != submitted || used != *arn {
            return Ok(None);
        }
        let mut cache = crate::chain::ChainCache::new();
        self.env
            .check_stored(tenant, None, &stored, slot.last_modified, &mut cache)
            .await?;
        let approvals = stored
            .approvals
            .iter()
            .map(|a| {
                Ok((
                    a.statement.identity.clone(),
                    a.statement.hash().map_err(canon)?,
                ))
            })
            .collect::<Result<Vec<_>, RuleBookError>>()?;
        let checked = Checked {
            tenant: tenant.clone(),
            version: 1,
            rulebook_hash: rb.hash().map_err(canon)?,
            approvals,
        };
        Ok(Some((slot.version_id, used, checked)))
    }

    /// Encrypt and conditionally write one version. `Ok(None)` = the name was taken.
    async fn write_version(
        &self,
        tenant: &TenantId,
        file: &RuleBookFile,
    ) -> Result<Option<(String, String)>, RuleBookError> {
        let rb = &file.rulebook;
        // A mode C version 1 must name the key configured for its keys host.
        if let Some(a) = &rb.rulebook_kms_key_arn {
            if self.env.mode_c_rulebook_keys.get(&rb.keys_host) != Some(a) {
                return Err(RuleBookError::InvalidRuleBook(
                    "rulebook_kms_key_arn is not the key configured for this keys host".into(),
                ));
            }
        }
        // The box signs the rule book it accepts; the signature is inside the encrypted file.
        let mut signed = file.clone();
        signed.box_signature = None;
        let sig = self
            .env
            .box_keys
            .sign_file(&box_file_payload(&signed).map_err(RuleBookError::Internal)?)
            .map_err(RuleBookError::Internal)?;
        signed.box_signature = Some(sig);
        let plaintext = canonical_bytes(&signed).map_err(canon)?;
        let (stored, key_arn, receipts) = match self
            .env
            .cipher
            .encrypt(
                tenant,
                rb.version,
                rb.rulebook_kms_key_arn.as_deref(),
                &plaintext,
            )
            .await
        {
            Ok(x) => x,
            Err(e) => {
                let (_, d) = self.env.kms_error(tenant, e).await?;
                return Err(RuleBookError::KmsUnavailable(d));
            }
        };
        self.env.record_kms(tenant, receipts).await?;
        if let Some(a) = self.snapshot(tenant)? {
            if !self.env.tenant_keys(&a.head.key_arn).contains(&key_arn) {
                return Err(RuleBookError::KmsUnavailable("tenant key changed".into()));
            }
        }
        match self
            .env
            .put_settled(&rulebook_key(tenant, rb.version), &stored)
            .await?
        {
            Some(PutOutcome::Created { version_id }) => Ok(Some((version_id, key_arn))),
            _ => Ok(None),
        }
    }

    /// The tenants verified this boot whose enforced rule book lists `identity` among its approvers
    /// (the in-memory heads; no I/O).
    pub fn tenants_approved_by(&self, identity: &IdentityId) -> Vec<TenantId> {
        self.tenants
            .lock()
            .map(|m| {
                m.iter()
                    .filter(|(_, a)| a.head.rulebook.approvers.identities.contains(identity))
                    .map(|(t, _)| t.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// One carry-over pass: refresh every tenant in the store, so `publish` re-attests each
    /// enforcing record another box signed. One tenant's failure never stops the pass; `Err` only if the store can't
    /// be listed. `now` = the box's trusted now.
    pub async fn carry_over(&self, now: TrustedNow) -> Result<CarryOver, RuleBookError> {
        let mut c = CarryOver::default();
        for t in self.tenants_in_store().await? {
            let known = self.stranded.lock().map_err(poisoned)?.get(&t).cloned();
            if let Some(signer) = known {
                c.stranded.push((t, signer));
                continue;
            }
            match self.refresh(&t, now).await {
                Ok(_) => c.current.push(t),
                Err(RuleBookError::TenantStopped { .. }) => c.stopped.push(t),
                Err(RuleBookError::Stranded(e)) => {
                    let signer = crate::error::stranded_signer(&e).to_string();
                    self.stranded
                        .lock()
                        .map_err(poisoned)?
                        .insert(t.clone(), signer.clone());
                    c.stranded.push((t, signer));
                }
                Err(e) => c.failing.push((t, format!("{e:?}"))),
            }
        }
        // The pass's own retention, after every tenant was refreshed (so each chain's head and
        // predecessor are noted). It runs in the walk's task, never on a reader's call.
        self.retention_pass(now).await;
        Ok(c)
    }

    /// Tenants with at least one rule book in S3 (startup: load and check every chain).
    pub async fn tenants_in_store(&self) -> Result<Vec<TenantId>, RuleBookError> {
        let mut out = BTreeSet::new();
        for v in self
            .env
            .store
            .list_versions("rulebooks/")
            .await
            .map_err(s3)?
        {
            if let Some(t) = v
                .key
                .strip_prefix("rulebooks/")
                .and_then(|r| r.split('/').next())
            {
                let t: TenantId = Hash32(t.to_string());
                if t.is_valid() && v.key.starts_with(&rulebook_prefix(&t)) {
                    out.insert(t);
                }
            }
        }
        Ok(out.into_iter().collect())
    }
}

/// Tenant id a submitted file belongs to (version 1: derived; later: its `tenant` field).
pub fn submitted_tenant(rb: &RuleBook) -> Result<TenantId, RuleBookError> {
    tenant_of(rb)
}
