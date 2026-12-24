//! Reading a tenant's rule-book chain from S3. Any gap,
//! duplicate, delete marker, unreadable object, broken link, bad approval, rollback or replaced
//! object comes back as `Detected(Tenant)`; the public entry points record the stop.

use crate::accept::{approval_identities, check_version, tenant_of};
use crate::env::{Env, Subject};
use crate::error::{RuleBookError, Stop};
use crate::paths::{rulebook_key, rulebook_prefix};
use crate::ports::*;
use crate::records::record_at;
use crate::scan::{probe, scan_chain, ScanProblem, Slot};
use pb_formats::canonical::canonical_bytes;
use pb_formats::envelope::EncryptedObject;
use pb_formats::identity::IdentityRecord;
use pb_formats::record::{RecordBody, StopReason};
use pb_formats::rulebook::{RuleBook, RuleBookFile};
use pb_formats::statement::SignedStatement;
use pb_formats::{Hash32, IdentityId, TenantId, UnixMillis};
use std::collections::{BTreeMap, BTreeSet};

/// Identity chains read during one load or refresh (each read once).
pub(crate) type ChainCache<C> =
    BTreeMap<IdentityId, (Vec<crate::records::Stored<IdentityRecord>>, Option<C>)>;

pub(crate) fn detected(
    tenant: &TenantId,
    reason: StopReason,
    version: u64,
    detail: impl Into<String>,
) -> RuleBookError {
    RuleBookError::Detected(
        Subject::Tenant(tenant.clone()),
        Stop::new(reason, version, detail),
    )
}

pub(crate) fn s3(e: StoreError) -> RuleBookError {
    RuleBookError::S3Unavailable(e.0)
}

fn scan_stop(tenant: &TenantId, p: ScanProblem) -> RuleBookError {
    match p {
        ScanProblem::Gap { missing } => {
            detected(tenant, StopReason::Gap, missing, "version missing")
        }
        ScanProblem::Duplicate { n } => {
            detected(tenant, StopReason::Duplicate, n, "stored more than once")
        }
        ScanProblem::Deleted { n } => detected(tenant, StopReason::Deleted, n, "delete marker"),
        ScanProblem::BadName { key } => detected(
            tenant,
            StopReason::Unreadable,
            0,
            format!("unexpected object {key}"),
        ),
    }
}

/// The newest version of a tenant as read from S3, fully checked.
#[derive(Clone, Debug)]
pub(crate) struct Head {
    pub rulebook: RuleBook,
    pub hash: Hash32,
    /// S3 version id of the object holding it (pinned: a replaced object stops the tenant).
    pub version_id: String,
    /// The tenant's rule-book KMS key ARN.
    pub key_arn: String,
    /// Newest version the ledger already names in an `EnforcingVersion` (hash checked at load).
    pub published: u64,
    /// Every identity that is an approver in some verified version of this chain, v1 to this head. Collected while
    /// the chain is read (no extra read); a key attached to the tenant counts only if its owner is in it.
    pub ever_approvers: BTreeSet<IdentityId>,
}

impl<S, C, V, B, L, W, X> Env<S, C, V, B, L, W, X>
where
    S: ObjectStore,
    C: TenantCipher,
    V: StatementVerifier,
    B: BoxKeys,
    L: LedgerReader,
    W: RecordWriter,
    X: SwitchReader,
{
    pub(crate) async fn record_kms(
        &self,
        tenant: &TenantId,
        receipts: Vec<KmsReceipt>,
    ) -> Result<(), RuleBookError> {
        for r in receipts {
            self.writer
                .write(
                    Some(tenant),
                    None,
                    RecordBody::KmsCall {
                        op: r.op,
                        key_ref: None,
                        aws_request_id: r.aws_request_id,
                        client_nonce: r.client_nonce,
                        order_request_id: None,
                        statement_hash: None,
                        kms_key_arn: None,
                    },
                )
                .await
                .map_err(|e| RuleBookError::LedgerUnavailable(e.to_string()))?;
        }
        Ok(())
    }

    /// A failed cipher call: record every KMS call it reached (or may have reached) first,
    /// then return (unavailable?, detail). A failed record write is `LedgerUnavailable`.
    pub(crate) async fn kms_error(
        &self,
        tenant: &TenantId,
        e: CipherError,
    ) -> Result<(bool, String), RuleBookError> {
        let (unavailable, detail, receipts) = e.into_parts();
        self.record_kms(tenant, receipts).await?;
        Ok((unavailable, detail))
    }

    /// Version-list exactly `rulebooks/<tenant>/<n>`: `None` = absent; delete marker or duplicate → stop.
    pub(crate) async fn probe_version(
        &self,
        tenant: &TenantId,
        n: u64,
    ) -> Result<Option<Slot>, RuleBookError> {
        probe(
            &self.store,
            &rulebook_prefix(tenant),
            &rulebook_key(tenant, n),
        )
        .await
        .map_err(s3)?
        .map_err(|p| scan_stop(tenant, p))
    }

    /// Read, decrypt and parse one listed version. `key_arn` = the tenant's key once known (None
    /// only for version 1); returns the file and the key ARN its envelope names.
    pub(crate) async fn read_slot(
        &self,
        tenant: &TenantId,
        slot: &Slot,
        allowed_keys: &[String],
    ) -> Result<(RuleBookFile, String), RuleBookError> {
        let unreadable = |detail: String| detected(tenant, StopReason::Unreadable, slot.n, detail);
        let stored = self
            .store
            .get_version(&slot.key, &slot.version_id)
            .await
            .map_err(s3)?
            .ok_or_else(|| {
                detected(
                    tenant,
                    StopReason::Deleted,
                    slot.n,
                    "object version vanished",
                )
            })?;
        let (pt, arn, receipts) = match self
            .cipher
            .decrypt(tenant, slot.n, allowed_keys, &stored)
            .await
        {
            Ok(x) => x,
            Err(e) => {
                let (unavailable, d) = self.kms_error(tenant, e).await?;
                return Err(if unavailable {
                    RuleBookError::KmsUnavailable(d)
                } else {
                    unreadable(format!("decrypt: {d}"))
                });
            }
        };
        self.record_kms(tenant, receipts).await?;
        let file: RuleBookFile = pb_formats::canonical::from_slice_checked(&pt)
            .map_err(|e| unreadable(format!("json: {e}")))?;
        // Only the box writes these, always canonical; anything else was not written by a box.
        match canonical_bytes(&file) {
            Ok(c) if c == pt => {}
            _ => return Err(unreadable("not canonical JSON".into())),
        }
        if file.rulebook.version != slot.n {
            return Err(detected(
                tenant,
                StopReason::BrokenChain,
                slot.n,
                format!("object holds version {}", file.rulebook.version),
            ));
        }
        // Only rule books the box itself accepted and signed exist.
        let sig = file.box_signature.clone().ok_or_else(|| {
            detected(tenant, StopReason::InvalidProof, slot.n, "no box signature")
        })?;
        let mut unsigned = file.clone();
        unsigned.box_signature = None;
        let bytes = box_file_payload(&unsigned).map_err(RuleBookError::Internal)?;
        let valid = self
            .box_keys
            .verify_file(&bytes, &sig, slot.last_modified)
            .await
            .map_err(crate::error::dependency_error)?;
        if !valid {
            return Err(detected(
                tenant,
                StopReason::InvalidProof,
                slot.n,
                "box signature does not verify",
            ));
        }
        Ok((file, arn))
    }

    /// The key ARN a stored envelope names, read without any KMS call. `None` when the
    /// object is gone or not an envelope: [`Self::read_slot`] then decides the fault.
    pub(crate) async fn envelope_arn(&self, slot: &Slot) -> Result<Option<String>, RuleBookError> {
        let stored = self
            .store
            .get_version(&slot.key, &slot.version_id)
            .await
            .map_err(s3)?;
        Ok(stored
            .and_then(|b| serde_json::from_slice::<EncryptedObject>(&b).ok())
            .map(|o| o.kms_key_arn))
    }

    /// The keys a version after 1 may be encrypted under, given the tenant's key from version 1:
    /// a mode A tenant may use any mode A key the image has ever listed (new versions use
    /// the newest), a mode C tenant exactly its own key. Mode A and mode C never mix.
    pub(crate) fn tenant_keys(&self, tenant_key: &str) -> Vec<String> {
        let mode_a = self.cipher.mode_a_arns();
        if mode_a.iter().any(|a| a == tenant_key) {
            mode_a
        } else {
            vec![tenant_key.to_string()]
        }
    }

    /// Version 1: the key the envelope names must be the tenant's key: mode C = the ARN in
    /// the rule book; mode A = the one image-pinned rule-book key.
    pub(crate) async fn genesis_key(
        &self,
        tenant: &TenantId,
        rb: &RuleBook,
        envelope_arn: &str,
    ) -> Result<String, RuleBookError> {
        let expected = match &rb.rulebook_kms_key_arn {
            // Mode C = the ARN the rule book names, which must also be the one configured
            // for its keys host.
            Some(a) => {
                if self.mode_c_rulebook_keys.get(&rb.keys_host) != Some(a) {
                    return Err(detected(
                        tenant,
                        StopReason::Unreadable,
                        1,
                        "mode C key is not the one configured for this keys host",
                    ));
                }
                a.clone()
            }
            // Any mode A key the image has ever used.
            None if self.cipher.mode_a_arns().iter().any(|a| a == envelope_arn) => {
                envelope_arn.to_string()
            }
            None => self.cipher.mode_a_arn(),
        };
        if expected != envelope_arn {
            return Err(detected(
                tenant,
                StopReason::Unreadable,
                1,
                "version 1 is encrypted under another KMS key",
            ));
        }
        Ok(expected)
    }

    /// Read (once per load / call) the identity chain of every approver of `file` into `cache`. A
    /// broken approver chain comes back as `RecordChainBroken`.
    pub(crate) async fn load_signers(
        &self,
        file: &RuleBookFile,
        cache: &mut ChainCache<V::Chain>,
    ) -> Result<(), RuleBookError> {
        for id in approval_identities(file)? {
            // A canary identity never approves a rule book.
            if self.verifier.config_identity(&id).is_some() {
                return Err(RuleBookError::NotApprover(id));
            }
            if let std::collections::btree_map::Entry::Vacant(slot) = cache.entry(id) {
                let verified = self.identity_chain_verified(slot.key()).await?;
                slot.insert(verified);
            }
        }
        Ok(())
    }

    /// Check a stored version against its predecessor; failures are tenant stops. Each approval
    /// is checked against the approver's record newest at the object's S3 time `at`.
    pub(crate) async fn check_stored(
        &self,
        tenant: &TenantId,
        prev: Option<&RuleBook>,
        file: &RuleBookFile,
        at: UnixMillis,
        cache: &mut ChainCache<V::Chain>,
    ) -> Result<(), RuleBookError> {
        let n = file.rulebook.version;
        match self.load_signers(file, cache).await {
            Ok(()) => {}
            Err(e) if e.is_unavailable() => return Err(e),
            Err(e) => return Err(detected(tenant, StopReason::BadApproval, n, e.to_string())),
        }
        let verifier = &self.verifier;
        let cache: &ChainCache<V::Chain> = cache;
        let mut check = |signed: &SignedStatement| -> Result<(), RuleBookError> {
            let id = &signed.statement.identity;
            let unknown = || RuleBookError::UnknownIdentity(id.clone());
            let (records, _) = cache.get(id).ok_or_else(unknown)?;
            let signer = record_at(records, at).ok_or_else(unknown)?;
            if signer.identity != *id {
                return Err(unknown());
            }
            verifier
                .verify_stored(signed, signer)
                .map_err(RuleBookError::Statement)
        };
        match check_version(prev, file, &mut check, &self.keys_hosts) {
            Ok(c) if c.tenant == *tenant => Ok(()),
            Ok(_) => Err(detected(
                tenant,
                StopReason::BrokenChain,
                n,
                "tenant id differs from the S3 prefix",
            )),
            Err(
                e @ (RuleBookError::Statement(_)
                | RuleBookError::ThresholdNotMet { .. }
                | RuleBookError::ApprovalMismatch(_)
                | RuleBookError::NotApprover(_)
                | RuleBookError::UnknownIdentity(_)),
            ) => Err(detected(tenant, StopReason::BadApproval, n, e.to_string())),
            Err(e) => Err(detected(tenant, StopReason::BrokenChain, n, e.to_string())),
        }
    }

    /// Read and check the whole chain, and compare it with the box's own ledger.
    pub(crate) async fn load_chain(&self, tenant: &TenantId) -> Result<Head, RuleBookError> {
        let view = self.first_view(&Subject::Tenant(tenant.clone())).await?;
        let slots = scan_chain(&self.store, &rulebook_prefix(tenant))
            .await
            .map_err(s3)?
            .map_err(|p| scan_stop(tenant, p))?;
        let ledger_head = view.head.unwrap_or(0);
        if (slots.len() as u64) < ledger_head {
            return Err(detected(
                tenant,
                StopReason::Rollback,
                ledger_head,
                format!(
                    "S3 holds {} versions, the box enforced {ledger_head}",
                    slots.len()
                ),
            ));
        }
        if slots.is_empty() {
            return Err(RuleBookError::NoRuleBook(tenant.clone()));
        }
        let mut prev: Option<RuleBook> = None;
        // A KMS key never comes from the unsigned envelope. Version 1 may name only the image's
        // mode A key or a configured mode C key; anything else is refused before KMS is
        // asked. The key itself is checked by the cipher before every Decrypt.
        let mode_a = self.cipher.mode_a_arns();
        let mut key_arn: Option<String> = None;
        let mut cache = ChainCache::new();
        let mut head = None;
        let mut ever: BTreeSet<IdentityId> = BTreeSet::new();
        for slot in &slots {
            // Version 1: the key bound through the ledger, else the no-head rule;
            // later versions: the tenant's keys.
            let allowed: Vec<String> = match (&key_arn, &view.enforced_key_arn) {
                (Some(k), _) => self.tenant_keys(k),
                // With a recorded key (the newest keyed EnforcingVersion), v1 must be
                // under it (a mode A tenant: any listed mode A key). Anything else is refused
                // before KMS.
                (None, Some(recorded)) => self.tenant_keys(recorded),
                // No recorded key (no ledger head, or only a StatementAccepted or a
                // pre-v0.29 key-less record): a mode C v1 is refused and retried, never decrypted and
                // never a stop; mode A loads as before.
                (None, None) => {
                    if let Some(arn) = self.envelope_arn(slot).await? {
                        if !mode_a.contains(&arn)
                            && self.mode_c_rulebook_keys.values().any(|k| *k == arn)
                        {
                            // Read the ledger again at the next try: its record may land.
                            self.forget_view(&Subject::Tenant(tenant.clone()));
                            return Err(RuleBookError::UnledgeredModeC(tenant.clone()));
                        }
                    }
                    // Only mode A from here: the refusal above does not
                    // rest on the peek and the read returning the same bytes.
                    mode_a.clone()
                }
            };
            let (file, arn) = self.read_slot(tenant, slot, &allowed).await?;
            self.check_stored(tenant, prev.as_ref(), &file, slot.last_modified, &mut cache)
                .await?;
            if slot.n == 1 {
                if tenant_of(&file.rulebook)? != *tenant {
                    return Err(detected(
                        tenant,
                        StopReason::BrokenChain,
                        1,
                        "version 1 hash is not the tenant id",
                    ));
                }
                key_arn = Some(self.genesis_key(tenant, &file.rulebook, &arn).await?);
            }
            let hash = file
                .rulebook
                .hash()
                .map_err(|e| RuleBookError::Internal(e.to_string()))?;
            // The hash check uses the newest EnforcingVersion only.
            if view
                .enforced
                .as_ref()
                .is_some_and(|(v, h)| *v == slot.n && *h != hash)
            {
                return Err(detected(
                    tenant,
                    StopReason::Rollback,
                    slot.n,
                    "S3 holds another rule book than the one the box enforced",
                ));
            }
            ever.extend(file.rulebook.approvers.identities.iter().cloned());
            head = Some(Head {
                ever_approvers: ever.clone(),
                rulebook: file.rulebook.clone(),
                hash,
                version_id: slot.version_id.clone(),
                key_arn: key_arn.clone().unwrap_or_default(),
                // Only an EnforcingVersion counts as published; a head from StatementAccepted alone
                // still needs one.
                // An EnforcingVersion signed by another box's key counts as not yet published by THIS
                // box, so `publish` re-attests the same version and hash under this box's key.
                published: match &view.enforced {
                    Some((v, _)) if view.enforced_by_other_key => v.saturating_sub(1),
                    Some((v, _)) => *v,
                    None => 0,
                },
            });
            prev = Some(file.rulebook);
        }
        // The version in force, and the one it replaced (idempotent: extension takes the max).
        if let [.., prev, last] = &slots[..] {
            self.note_pred(&prev.key, &prev.version_id);
            self.note_head(&rulebook_prefix(tenant), &last.key, &last.version_id);
        } else if let [only] = &slots[..] {
            self.note_head(&rulebook_prefix(tenant), &only.key, &only.version_id);
        }
        head.ok_or_else(|| RuleBookError::NoRuleBook(tenant.clone()))
    }
}
