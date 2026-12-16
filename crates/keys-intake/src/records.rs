//! Key-record transitions (FORMATS 3, 15.3, 17.1, 21, 39.4, 41). Each builder returns the next
//! `KeyRecordFile` and its `StatementAccepted` head record, exactly as box-rulebook's
//! `check_key_transition` and `Env::put` accept them:
//! - seq 1 from `ConnectKey`: unattached, unverified, pending verification;
//! - `ReplaceKey`: a new exchange key id for the same KMS key, back to pending verification;
//! - `RemoveKey`: status removed, which is final;
//! - `AttachToTenant` / `DetachFromTenant`: only the tenant changes;
//! - a box key check: verification and status (active only if trade-only, withdrawals disabled and
//!   locked to the door's IP).
//!
//! The box signature (FORMATS 29) is left `None`; box-rulebook's store signs right before the put.

use crate::error::IntakeError;
use pb_formats::canonical::canonical_hash;
use pb_formats::envelope::SealedPassphrase;
use pb_formats::keys::{
    ip_lock_acceptable, KeyProof, KeyRecord, KeyRecordFile, KeyStatus, KeyVerification,
};
use pb_formats::record::{BoxRecord, RecordBody, RecordHead};
use pb_formats::statement::{SignedStatement, Statement, StatementBody};
use pb_formats::time::TrustedNow;
use pb_formats::{Hash32, KeyRef, UnixMillis, FORMAT_VERSION};

/// `RecordHead.chain` for key chains (FORMATS 17.3).
pub const CHAIN_KEY: &str = "key";
/// `statement_kind` of the head record for a key-check version (no statement causes it).
pub const KIND_KEY_CHECK: &str = "key_check";

fn hash<T: serde::Serialize>(v: &T) -> Result<Hash32, IntakeError> {
    canonical_hash(v).map_err(|_| IntakeError::malformed("not canonical"))
}

fn kind(st: &Statement) -> Result<String, IntakeError> {
    let v = serde_json::to_value(&st.body).map_err(|_| IntakeError::malformed("statement body"))?;
    v.get("kind")
        .and_then(|k| k.as_str())
        .map(str::to_owned)
        .ok_or_else(|| IntakeError::malformed("statement body"))
}

/// The head record box-rulebook requires with every key write: `StatementAccepted` naming the
/// new head, the file's cause and the key's owner.
fn accepted(r: &KeyRecord, kind: String) -> RecordBody {
    RecordBody::StatementAccepted {
        statement_hash: r.cause.clone(),
        identity: r.owner.clone(),
        statement_kind: kind,
        head: Some(RecordHead {
            chain: CHAIN_KEY.into(),
            id: r.key_ref.clone(),
            seq: r.seq,
        }),
        backfilled: false,
    }
}

/// Trusted time as Unix milliseconds, for the records' own times.
pub(crate) fn millis(now: TrustedNow) -> UnixMillis {
    i64::try_from(now.ms()).unwrap_or(i64::MAX)
}

/// FORMATS 65.1: `ConnectKey` carries no label. Key files sit in plaintext under
/// 10-year locks (51), so a name, or a passphrase pasted into the wrong field, would be permanent.
pub(crate) fn check_no_label(label: &Option<String>) -> Result<(), IntakeError> {
    match label {
        None => Ok(()),
        Some(_) => Err(IntakeError::malformed(
            "keys carry no label (FORMATS 65.1); PB keeps display names",
        )),
    }
}

/// FORMATS 15.3: `key_ref` = SHA-256 of the KMS key ARN.
pub fn key_ref_of(kms_key_arn: &str) -> KeyRef {
    Hash32::of(kms_key_arn.as_bytes())
}

/// Seq 1 from a `ConnectKey` statement, for the KMS key `kms_key_arn`, with the sealed exchange
/// passphrase if the exchange uses one (FORMATS 42.1).
pub fn connect_record(
    signed: &SignedStatement,
    kms_key_arn: &str,
    passphrase: Option<SealedPassphrase>,
    public_key: Option<pb_formats::B64u>,
    now: TrustedNow,
) -> Result<(KeyRecordFile, RecordBody), IntakeError> {
    let st = &signed.statement;
    // §71.121: a first-key statement connects the key already attached to its new tenant T = rulebook_hash.
    let (exchange, intake, key_spec, exchange_key_id, label, tenant, host_tenant, exchange_host) =
        match &st.body {
            StatementBody::ConnectKey {
                canary_role: _,
                exchange,
                intake,
                key_spec,
                exchange_key_id,
                label,
                tenant,
                exchange_host,
            } => (
                exchange,
                intake,
                key_spec,
                exchange_key_id,
                label,
                None,
                tenant.clone(),
                exchange_host,
            ),
            StatementBody::ConnectKeyNewTenant {
                exchange,
                intake,
                key_spec,
                exchange_key_id,
                label,
                rulebook_hash,
                exchange_host,
            } => (
                exchange,
                intake,
                key_spec,
                exchange_key_id,
                label,
                Some(rulebook_hash.clone()),
                exchange_host.as_ref().map(|_| rulebook_hash.clone()),
                exchange_host,
            ),
            _ => return Err(IntakeError::not_allowed()),
        };
    check_no_label(label)?;
    check_intake_key_id(*intake, exchange_key_id)?;
    // §71.125: a bring-your-own key records the public key the user registers; a pasted one has none.
    if public_key.is_some() != (*intake == pb_formats::statement::KeyIntake::BringYourOwn) {
        return Err(IntakeError::malformed(
            "a public key goes exactly with bring-your-own",
        ));
    }
    let at = millis(now);
    if kms_key_arn.is_empty() {
        return Err(IntakeError::malformed("kms key arn missing"));
    }
    let record = KeyRecord {
        v: FORMAT_VERSION,
        key_ref: key_ref_of(kms_key_arn),
        kms_key_arn: kms_key_arn.to_owned(),
        seq: 1,
        prev_hash: None,
        owner: st.identity.clone(),
        exchange: *exchange,
        exchange_key_id: exchange_key_id.clone(),
        key_spec: *key_spec,
        intake: *intake,
        tenant,
        status: fresh_status(*intake),
        verification: None,
        cause: hash(st)?,
        at,
        host_tenant,
        exchange_host: exchange_host.clone(),
        passphrase,
        // FORMATS 71.140: the role the connect statement names (a first-key statement names none).
        canary_role: match &st.body {
            StatementBody::ConnectKey { canary_role, .. } => *canary_role,
            _ => None,
        },
        public_key,
    };
    let head = accepted(&record, kind(st)?);
    Ok((
        file(
            record,
            KeyProof::Statement {
                signed: signed.clone(),
            },
        ),
        head,
    ))
}

/// The next version of `current` caused by a `ReplaceKey`, `RemoveKey`, `AttachToTenant` or
/// `DetachFromTenant` statement by its owner. `now` is box time; the version is stamped
/// `max(now, current.at)` so it never dates before its predecessor. `passphrase` is the newly
/// sealed passphrase for a `ReplaceKey` (FORMATS 42.1: set at Replace, carried by Attach and
/// Detach, cleared by Remove). It must be `None` for every other kind.
pub fn next_record(
    current: &KeyRecord,
    signed: &SignedStatement,
    passphrase: Option<SealedPassphrase>,
    now: TrustedNow,
) -> Result<(KeyRecordFile, RecordBody), IntakeError> {
    let st = &signed.statement;
    if st.identity != current.owner {
        return Err(IntakeError::not_allowed());
    }
    if matches!(current.status, KeyStatus::Removed) {
        return Err(IntakeError::not_allowed());
    }
    let mut r = successor(current, hash(st)?, millis(now).max(current.at))?;
    match &st.body {
        StatementBody::ReplaceKey {
            key_ref,
            intake,
            key_spec,
            exchange_key_id,
        } => {
            if *key_ref != current.key_ref {
                return Err(IntakeError::not_allowed());
            }
            // The KMS key stays (key_ref is SHA-256 of its ARN), so only the exchange key id can
            // change. A new secret or another key type is RemoveKey then ConnectKey.
            if *intake != current.intake || *key_spec != current.key_spec {
                return Err(IntakeError::Refused(
                    pb_formats::api::StatementRefusal::NotAllowedForIdentity,
                ));
            }
            check_intake_key_id(*intake, exchange_key_id)?;
            // §71.125: a bring-your-own replace keeps the KMS key (and its public key) and awaits a new id.
            r.exchange_key_id = exchange_key_id.clone();
            r.verification = None;
            r.status = fresh_status(*intake);
            r.passphrase = passphrase;
            return finish(r, signed);
        }
        // §71.125 step 2: the id the exchange issued for the registered public key.
        StatementBody::SetExchangeKeyId {
            key_ref,
            exchange_key_id,
        } => {
            if *key_ref != current.key_ref {
                return Err(IntakeError::not_allowed());
            }
            if current.status != KeyStatus::AwaitingKeyId
                || current.intake != pb_formats::statement::KeyIntake::BringYourOwn
            {
                return Err(IntakeError::Refused(
                    pb_formats::api::StatementRefusal::KeyNotAwaitingId,
                ));
            }
            check_exchange_key_id(exchange_key_id)?;
            r.exchange_key_id = Some(exchange_key_id.clone());
            r.verification = None;
            r.status = KeyStatus::PendingVerification;
        }
        StatementBody::RemoveKey { key_ref } => {
            if *key_ref != current.key_ref {
                return Err(IntakeError::not_allowed());
            }
            r.status = KeyStatus::Removed;
            r.passphrase = None;
        }
        StatementBody::AttachToTenant { key_ref, tenant } => {
            if *key_ref != current.key_ref || current.tenant.is_some() || !tenant.is_valid() {
                return Err(IntakeError::not_allowed());
            }
            r.tenant = Some(tenant.clone());
        }
        StatementBody::DetachFromTenant { key_ref, tenant } => {
            if *key_ref != current.key_ref || current.tenant.as_ref() != Some(tenant) {
                return Err(IntakeError::not_allowed());
            }
            r.tenant = None;
        }
        _ => return Err(IntakeError::not_allowed()),
    }
    if passphrase.is_some() {
        return Err(IntakeError::malformed(
            "only ConnectKey and ReplaceKey carry a passphrase",
        ));
    }
    finish(r, signed)
}

fn finish(
    r: KeyRecord,
    signed: &SignedStatement,
) -> Result<(KeyRecordFile, RecordBody), IntakeError> {
    let head = accepted(&r, kind(&signed.statement)?);
    Ok((
        file(
            r,
            KeyProof::Statement {
                signed: signed.clone(),
            },
        ),
        head,
    ))
}

/// The next version of `current` from a box `KeyCheck` record (FORMATS 39.4). The check must
/// name this key, the exchange key id of `current` and `current.seq`. The key becomes active
/// only if the exchange reports trade-only, withdrawals disabled and an IP lock
/// `ip_lock_acceptable` accepts for `door_ips` (FORMATS 52.7, 55.3). Otherwise it is refused, with
/// the reason. A misconfigured door list builds nothing (`Internal`).
pub fn checked_record(
    current: &KeyRecord,
    check: &BoxRecord,
    door_ips: &[String],
    now: TrustedNow,
) -> Result<(KeyRecordFile, RecordBody), IntakeError> {
    let RecordBody::KeyCheck {
        key_ref,
        exchange_key_id,
        checked_seq,
        verification,
    } = &check.body
    else {
        return Err(IntakeError::malformed("not a key check record"));
    };
    // §71.125: a key awaiting its id (None) is never checked, so no check vouches for it.
    if *key_ref != current.key_ref
        || current.exchange_key_id.as_deref() != Some(exchange_key_id.as_str())
        || *checked_seq != current.seq
    {
        // The key moved on (e.g. ReplaceKey) while the check ran: it vouches for nothing now.
        return Err(IntakeError::key_check(
            "the check is for another key version",
        ));
    }
    if matches!(current.status, KeyStatus::Removed) {
        return Err(IntakeError::not_allowed());
    }
    // A misconfigured image (FORMATS 55.3) writes no version: the key's state is not the user's
    // doing, and box-main alarms on `Internal`.
    if !door_ips_usable(door_ips) {
        return Err(IntakeError::Refused(
            pb_formats::api::StatementRefusal::Internal,
        ));
    }
    if verification.checked_at < current.at || check.at < current.at {
        return Err(IntakeError::key_check(
            "the check predates this key version",
        ));
    }
    // Strictly after the version it moves forward (box-rulebook: r.at > p.at).
    let at = millis(now).max(current.at.saturating_add(1)).max(check.at);
    let mut r = successor(current, hash(check)?, at)?;
    r.status = verification_status(verification, door_ips);
    r.verification = Some(verification.clone());
    let head = accepted(&r, KIND_KEY_CHECK.into());
    Ok((
        file(
            r,
            KeyProof::BoxCheck {
                record: check.clone(),
            },
        ),
        head,
    ))
}

/// `current` carried forward as seq + 1, linked to it, with a new cause and time.
fn successor(current: &KeyRecord, cause: Hash32, at: UnixMillis) -> Result<KeyRecord, IntakeError> {
    let mut r = current.clone();
    r.seq = current
        .seq
        .checked_add(1)
        .ok_or_else(|| IntakeError::malformed("seq overflow"))?;
    r.prev_hash = Some(hash(current)?);
    r.cause = cause;
    r.at = at;
    Ok(r)
}

fn file(record: KeyRecord, proof: KeyProof) -> KeyRecordFile {
    KeyRecordFile {
        record,
        proof,
        box_signature: None,
    }
}

/// Longest exchange key id accepted. Real ids are well below this.
pub const MAX_EXCHANGE_KEY_ID: usize = 128;

/// FORMATS §71.125: a connect or replace names the exchange key id exactly when the intake is `pasted`. A
/// bring-your-own id is issued by the exchange only after the shown public key is registered, and is set by
/// `SetExchangeKeyId`.
pub fn check_intake_key_id(
    intake: pb_formats::statement::KeyIntake,
    id: &Option<String>,
) -> Result<(), IntakeError> {
    use pb_formats::statement::KeyIntake;
    match (intake, id) {
        (KeyIntake::Pasted, Some(x)) => check_exchange_key_id(x),
        (KeyIntake::Pasted, None) => Err(IntakeError::malformed(
            "pasted intake needs the exchange_key_id",
        )),
        (KeyIntake::BringYourOwn, None) => Ok(()),
        (KeyIntake::BringYourOwn, Some(_)) => Err(IntakeError::malformed(
            "bring-your-own takes no exchange_key_id: set it after registering the shown public key",
        )),
    }
}

/// The status of a freshly connected or replaced key (§71.125): a bring-your-own key awaits its id.
fn fresh_status(intake: pb_formats::statement::KeyIntake) -> KeyStatus {
    match intake {
        pb_formats::statement::KeyIntake::BringYourOwn => KeyStatus::AwaitingKeyId,
        pb_formats::statement::KeyIntake::Pasted => KeyStatus::PendingVerification,
    }
}

/// FORMATS 41: the exchange's key identifier. It is signed into the record and later placed in
/// exchange request headers by the adapters, so only printable ASCII without whitespace is
/// accepted, at most [`MAX_EXCHANGE_KEY_ID`] bytes (no header injection, no record bloat).
pub fn check_exchange_key_id(id: &str) -> Result<(), IntakeError> {
    if id.is_empty() || id.len() > MAX_EXCHANGE_KEY_ID || !id.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(IntakeError::malformed(
            "exchange_key_id must be 1-128 printable ASCII characters without spaces",
        ));
    }
    Ok(())
}

/// The key status an exchange's report allows (SPEC "Exchange keys"; FORMATS 52.7, 55.3):
/// - trade-only and withdrawals disabled, always;
/// - the IP lock as `pb_formats::keys::ip_lock_acceptable` decides it, the one rule box-rulebook
///   applies too: `ip_restricted == Some(false)` is refused; a reported IP list must be exactly the
///   door's egress IPs as written in the image configuration (raw strings, every door IP once,
///   nothing else); no list reported is active (`None`: not verifiable, e.g. Coinbase;
///   `Some(true)`: restricted, list not reported, e.g. Binance's `ipRestrict`). An empty door list,
///   or one with duplicates, refuses every case.
pub fn verification_status(v: &KeyVerification, door_ips: &[String]) -> KeyStatus {
    let refused = |reason: &str| KeyStatus::Refused {
        reason: reason.into(),
    };
    // FORMATS 71.138: checked first; the other fields are placeholders, not facts.
    if v.source_ip_refused {
        return refused("the key is not locked to the box's IPs only");
    }
    if !v.trade_only {
        return refused("the key can do more than trade");
    }
    if !v.withdrawals_disabled {
        return refused("withdrawals are enabled");
    }
    if ip_lock_acceptable(v, door_ips) {
        return KeyStatus::Active;
    }
    if !door_ips_usable(door_ips) {
        refused("the box's door IP list is misconfigured")
    } else if v.ip_restricted == Some(false) {
        refused("the key is not IP-restricted")
    } else {
        refused("the key is not locked to the box's IPs only")
    }
}

/// The door list `ip_lock_acceptable` can accept anything with: not empty, no duplicates
/// (FORMATS 55.3). Anything else is a misconfigured image.
pub fn door_ips_usable(door_ips: &[String]) -> bool {
    let distinct: std::collections::BTreeSet<&str> = door_ips.iter().map(String::as_str).collect();
    !door_ips.is_empty() && distinct.len() == door_ips.len()
}
