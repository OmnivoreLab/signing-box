//! FORMATS §6: is this `RuleBookFile` an acceptable successor of `current`? Pure CPU: the caller
//! supplies the per-approval passkey check (a verified chain for live statements, §5; the record
//! at the object's S3 time for stored ones, §17.2).

use crate::error::RuleBookError;
use pb_formats::rulebook::{AccountRules, RuleBook, RuleBookFile};
use pb_formats::statement::SignedStatement;
use pb_formats::statement::StatementBody;
use pb_formats::{Hash32, IdentityId, TenantId, FORMAT_VERSION};
use std::collections::BTreeSet;

/// Memory ceiling on approvers per rule book and approvals per file (one oversized file must not stall the box), not a
/// rule about funds: `threshold` is a u8, so no larger number could ever all be required to sign.
pub const MAX_APPROVERS: usize = 255;

/// Result of a successful check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub tenant: TenantId,
    pub version: u64,
    pub rulebook_hash: Hash32,
    /// (identity, statement hash) of every approval, in file order.
    pub approvals: Vec<(IdentityId, Hash32)>,
}

fn canon(e: pb_formats::canonical::CanonicalError) -> RuleBookError {
    RuleBookError::InvalidRuleBook(format!("not canonical-encodable: {e}"))
}

/// Tenant id of a rule book: its own hash for version 1, otherwise its `tenant` field.
pub fn tenant_of(rb: &RuleBook) -> Result<TenantId, RuleBookError> {
    match rb.tenant_id_if_genesis() {
        Some(t) => t.map_err(canon),
        None => rb
            .tenant
            .clone()
            .ok_or_else(|| RuleBookError::InvalidRuleBook("tenant missing after version 1".into())),
    }
}

/// FORMATS §71.121: `rb` is the silent v1 that `signed` (a `connect_key_new_tenant` statement) creates:
/// version 1, `tenant` and `prev_hash` None, approvers exactly `{1, [signer]}`, the statement's keys_host,
/// and `rulebook_hash` = its canonical hash. Returns the tenant `T = hash(v1)`. Pure; the statement's
/// passkey check is the caller's.
pub fn check_genesis(rb: &RuleBook, signed: &SignedStatement) -> Result<TenantId, RuleBookError> {
    let st = &signed.statement;
    let StatementBody::ConnectKeyNewTenant { rulebook_hash, .. } = &st.body else {
        return Err(RuleBookError::ApprovalMismatch(
            "not a first-key statement".into(),
        ));
    };
    if rb.version != 1 {
        return Err(RuleBookError::WrongVersion {
            expected: 1,
            got: rb.version,
        });
    }
    if rb.tenant.is_some() {
        return Err(RuleBookError::TenantMismatch);
    }
    if rb.prev_hash.is_some() {
        return Err(RuleBookError::PrevHashMismatch);
    }
    // §71.121 (4da1b92): the silent v1 is never mode C.
    if rb.rulebook_kms_key_arn.is_some() {
        return Err(RuleBookError::InvalidRuleBook(
            "a first-key rule book has no rulebook_kms_key_arn".into(),
        ));
    }
    if rb.approvers.threshold != 1 || rb.approvers.identities != [st.identity.clone()] {
        return Err(RuleBookError::ApprovalMismatch(
            "a first-key rule book's approvers are exactly the signer, threshold 1".into(),
        ));
    }
    if rb.keys_host != st.keys_host {
        return Err(RuleBookError::ApprovalMismatch(
            "statement keys_host differs from the rule book's".into(),
        ));
    }
    let hash = rb.hash().map_err(canon)?;
    if hash != *rulebook_hash {
        return Err(RuleBookError::ApprovalMismatch(
            "rulebook_hash is not the rule book's hash".into(),
        ));
    }
    Ok(hash)
}

/// Distinct identities whose chains the caller must fetch, in file order. Refuses oversized files.
pub fn approval_identities(file: &RuleBookFile) -> Result<Vec<IdentityId>, RuleBookError> {
    if file.approvals.len() > MAX_APPROVERS {
        return Err(RuleBookError::InvalidRuleBook(format!(
            "at most {MAX_APPROVERS} approvals"
        )));
    }
    let mut seen = BTreeSet::new();
    Ok(file
        .approvals
        .iter()
        .map(|a| a.statement.identity.clone())
        .filter(|i| seen.insert(i.clone()))
        .collect())
}

/// Plain shape checks that do not depend on the chain.
pub fn validate_shape(rb: &RuleBook, keys_hosts: &BTreeSet<String>) -> Result<(), RuleBookError> {
    let bad = |m: &str| Err(RuleBookError::InvalidRuleBook(m.into()));
    if rb.v != FORMAT_VERSION {
        return Err(RuleBookError::UnknownFormatVersion(rb.v));
    }
    if rb.version == 0 {
        return bad("version starts at 1");
    }
    if !valid_host(&rb.keys_host) {
        return bad("keys_host must be a bare lowercase host name");
    }
    if !keys_hosts.contains(&rb.keys_host) {
        return Err(RuleBookError::KeysHostNotServed(rb.keys_host.clone()));
    }
    if rb
        .rulebook_kms_key_arn
        .as_ref()
        .is_some_and(|a| !a.starts_with("arn:aws:kms:") || a.len() > 2048)
    {
        return bad("rulebook_kms_key_arn must be a KMS key ARN");
    }
    if rb.tenant_name.trim().is_empty() || rb.tenant_name.chars().count() > 200 {
        return bad("tenant_name must be 1..=200 characters");
    }
    if rb.issued_at <= 0 {
        return bad("issued_at must be positive");
    }
    let a = &rb.approvers;
    if a.identities.len() > MAX_APPROVERS {
        return Err(RuleBookError::InvalidRuleBook(format!(
            "at most {MAX_APPROVERS} approvers"
        )));
    }
    if a.threshold == 0 || usize::from(a.threshold) > a.identities.len() {
        return bad("approvers.threshold must be between 1 and the number of approvers");
    }
    let mut seen = BTreeSet::new();
    for id in &a.identities {
        if !id.is_valid() || !seen.insert(id) {
            return bad("approvers.identities must be distinct valid hashes");
        }
    }
    for h in [&rb.tenant, &rb.prev_hash].into_iter().flatten() {
        if !h.is_valid() {
            return bad("tenant / prev_hash must be valid hashes");
        }
    }
    validate_rules("defaults", &rb.defaults)?;
    for (k, r) in &rb.accounts {
        if !Hash32(k.clone()).is_valid() {
            return bad("accounts keys must be key_ref hashes");
        }
        validate_rules(k, r)?;
    }
    Ok(())
}

fn validate_rules(name: &str, r: &AccountRules) -> Result<(), RuleBookError> {
    for (field, d) in [
        ("max_order_notional_usd", &r.max_order_notional_usd),
        ("max_leverage", &r.max_leverage),
        ("daily_turnover_usd", &r.daily_turnover_usd),
    ] {
        // §71.121: None = no box cap.
        let Some(d) = d else { continue };
        if !d.is_valid() || d.0.starts_with('-') {
            return Err(RuleBookError::InvalidRuleBook(format!(
                "{name}.{field} must be a non-negative decimal"
            )));
        }
    }
    if let Some(m) = &r.markets {
        if m.iter().any(|s| s.trim().is_empty()) {
            return Err(RuleBookError::InvalidRuleBook(format!(
                "{name}.markets has an empty entry"
            )));
        }
    }
    Ok(())
}

fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').count() >= 2
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// FORMATS §6 steps 1–3. `current` is the version in force (None: no rule book yet). `signers`
/// holds, per approving identity, the record its statement is checked against. Every approval in
/// the file must be valid; one bad approval refuses the whole file.
/// One approval's passkey check: the caller looks up the signer (a verified chain for live
/// statements, the record at S3 time for stored ones) and verifies the assertion.
pub type ApprovalCheck<'a> = dyn FnMut(&SignedStatement) -> Result<(), RuleBookError> + 'a;

pub fn check_version(
    current: Option<&RuleBook>,
    file: &RuleBookFile,
    check: &mut ApprovalCheck<'_>,
    keys_hosts: &BTreeSet<String>,
) -> Result<Checked, RuleBookError> {
    check_version_claiming(current, file, check, keys_hosts, &mut Vec::new())
}

/// [`check_version`], also reporting in `verified` the index of every approval whose statement
/// verified (for `Live`, the ones whose replay slot this call claimed), even when it fails later.
pub fn check_version_claiming(
    current: Option<&RuleBook>,
    file: &RuleBookFile,
    check: &mut ApprovalCheck<'_>,
    keys_hosts: &BTreeSet<String>,
    verified: &mut Vec<usize>,
) -> Result<Checked, RuleBookError> {
    let rb = &file.rulebook;
    validate_shape(rb, keys_hosts)?;
    approval_identities(file)?;
    let rulebook_hash = rb.hash().map_err(canon)?;

    // Step 1 + 3: number, previous hash, tenant, keys host, KMS key.
    let (tenant, approvers) = match current {
        None => {
            if rb.version != 1 {
                return Err(RuleBookError::WrongVersion {
                    expected: 1,
                    got: rb.version,
                });
            }
            if rb.prev_hash.is_some() {
                return Err(RuleBookError::PrevHashMismatch);
            }
            if rb.tenant.is_some() {
                return Err(RuleBookError::TenantMismatch);
            }
            (rulebook_hash.clone(), &rb.approvers)
        }
        Some(cur) => {
            let expected = cur.version + 1;
            if rb.version != expected {
                return Err(RuleBookError::WrongVersion {
                    expected,
                    got: rb.version,
                });
            }
            if rb.prev_hash.as_ref() != Some(&cur.hash().map_err(canon)?) {
                return Err(RuleBookError::PrevHashMismatch);
            }
            let cur_tenant = tenant_of(cur)?;
            if rb.tenant.as_ref() != Some(&cur_tenant) {
                return Err(RuleBookError::TenantMismatch);
            }
            if rb.keys_host != cur.keys_host {
                return Err(RuleBookError::KeysHostChanged);
            }
            // FORMATS §15: set in version 1 and never changed.
            if rb.rulebook_kms_key_arn != cur.rulebook_kms_key_arn {
                return Err(RuleBookError::InvalidRuleBook(
                    "rulebook_kms_key_arn never changes".into(),
                ));
            }
            (cur_tenant, &cur.approvers)
        }
    };

    // Step 2: threshold of distinct valid approvals by the current approvers.
    let body_tenant = if rb.version == 1 {
        None
    } else {
        Some(tenant.clone())
    };
    let mut counted = BTreeSet::new();
    let mut approvals = Vec::with_capacity(file.approvals.len());
    for (i, signed) in file.approvals.iter().enumerate() {
        let st = &signed.statement;
        if st.v != FORMAT_VERSION {
            return Err(RuleBookError::UnknownFormatVersion(st.v));
        }
        match &st.body {
            StatementBody::RuleBookVersion {
                tenant: t,
                version,
                rulebook_hash: h,
            } => {
                if *t != body_tenant || *version != rb.version || *h != rulebook_hash {
                    return Err(RuleBookError::ApprovalMismatch(
                        "tenant, version or rulebook_hash differ".into(),
                    ));
                }
            }
            // FORMATS §71.121: the silent v1's one approval is the owner's first-key statement.
            StatementBody::ConnectKeyNewTenant { .. } => {
                if file.approvals.len() != 1 {
                    return Err(RuleBookError::ApprovalMismatch(
                        "a first-key statement is a v1's only approval".into(),
                    ));
                }
                check_genesis(rb, signed)?;
            }
            _ => {
                return Err(RuleBookError::ApprovalMismatch(
                    "statement is not a rule-book approval".into(),
                ))
            }
        }
        if st.keys_host != rb.keys_host {
            return Err(RuleBookError::ApprovalMismatch(
                "statement keys_host differs from the rule book's".into(),
            ));
        }
        if !approvers.identities.contains(&st.identity) {
            return Err(RuleBookError::NotApprover(st.identity.clone()));
        }
        if !counted.insert(st.identity.clone()) {
            return Err(RuleBookError::ApprovalMismatch(
                "two approvals by one identity".into(),
            ));
        }
        check(signed)?;
        verified.push(i);
        approvals.push((st.identity.clone(), st.hash().map_err(canon)?));
    }
    if counted.len() < usize::from(approvers.threshold) {
        return Err(RuleBookError::ThresholdNotMet {
            need: approvers.threshold,
            got: counted.len(),
        });
    }
    Ok(Checked {
        tenant,
        version: rb.version,
        rulebook_hash,
        approvals,
    })
}
