//! Input checks shared by signing and verification. A record that fails these is never signed, and a
//! signed record that fails them is never accepted.

use crate::recorder::RecordError;
use pb_formats::order::RefusalReason;
use pb_formats::record::{Decision, KmsOp, RecordBody};
use pb_formats::{Decimal, Hash32};

/// Longest free-text identifier (order request id, asset, statement kind, exchange order id).
pub const MAX_TEXT_LEN: usize = 256;

/// PCR0: SHA-384 as 96 lowercase hex, and not all zeros (debug-mode enclaves report zeros).
pub fn pcr0(p: &str) -> Result<(), RecordError> {
    let ok = p.len() == 96
        && p.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !ok {
        return Err(RecordError::Invalid("pcr0 is not 96 lowercase hex"));
    }
    if p.bytes().all(|b| b == b'0') {
        return Err(RecordError::Invalid("pcr0 is all zeros (debug-mode box)"));
    }
    Ok(())
}

pub fn hash(h: &Hash32, what: &'static str) -> Result<(), RecordError> {
    if h.is_valid() {
        Ok(())
    } else {
        Err(RecordError::Invalid(what))
    }
}

fn text(s: &str, what: &'static str) -> Result<(), RecordError> {
    if s.is_empty() || s.len() > MAX_TEXT_LEN || s.chars().any(char::is_control) {
        Err(RecordError::Invalid(what))
    } else {
        Ok(())
    }
}

/// A KMS call's client nonce: 128 random bits as 32 lowercase hex (FORMATS 61.1).
pub fn is_client_nonce(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// AWS request ids are lower-case UUIDs, 8-4-4-4-12 (KMS and LocalStack alike).
pub fn is_aws_request_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(c),
        })
}

/// Free text inside refusals ends up in permanent records: short, printable, no secrets by
/// construction (the box puts only exchange error codes and its own fixed messages there).
fn refusal_text(r: &RefusalReason) -> Result<(), RecordError> {
    match r {
        RefusalReason::ExchangeRejected { code } => short(code, "exchange_rejected code"),
        RefusalReason::Malformed { detail } => short(detail, "malformed detail"),
        _ => Ok(()),
    }
}

/// Longest free text inside a refusal.
pub const MAX_REFUSAL_TEXT_LEN: usize = 64;

fn short(s: &str, what: &'static str) -> Result<(), RecordError> {
    if s.len() > MAX_REFUSAL_TEXT_LEN || !s.bytes().all(|c| c.is_ascii_graphic() || c == b' ') {
        Err(RecordError::Invalid(what))
    } else {
        Ok(())
    }
}

fn decimal(d: &Decimal, what: &'static str) -> Result<(), RecordError> {
    if d.is_valid() {
        Ok(())
    } else {
        Err(RecordError::Invalid(what))
    }
}

/// Largest integer canonical JSON carries (FORMATS 1, v0.27: TS/Go JCS goes through doubles).
pub const MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1;

pub fn body(b: &RecordBody) -> Result<(), RecordError> {
    // Every integer a record copies from outside (a statement head, a rule-book version, a
    // client's order) must be canonical-representable: refused here, before any seq is used, so
    // it can never surface later as a failed signature or a halt (FORMATS 1, 62.1).
    safe_integers(b)?;
    body_rules(b)
}

fn safe_integers(b: &RecordBody) -> Result<(), RecordError> {
    fn ok(v: &serde_json::Value) -> bool {
        match v {
            serde_json::Value::Number(n) => match (n.as_u64(), n.as_i64()) {
                (Some(u), _) => u <= MAX_SAFE_INTEGER,
                (None, Some(i)) => i.unsigned_abs() <= MAX_SAFE_INTEGER,
                _ => false,
            },
            serde_json::Value::Array(a) => a.iter().all(ok),
            serde_json::Value::Object(o) => o.values().all(ok),
            _ => true,
        }
    }
    let v =
        serde_json::to_value(b).map_err(|_| RecordError::Invalid("record body not encodable"))?;
    if ok(&v) {
        Ok(())
    } else {
        Err(RecordError::Invalid(
            "integer outside canonical range (2^53 - 1)",
        ))
    }
}

fn body_rules(b: &RecordBody) -> Result<(), RecordError> {
    match b {
        RecordBody::Startup {
            pcr0: p,
            prev_boot_id,
            prev_last_seq,
            prev_verified,
            ..
        } => {
            pcr0(p)?;
            match (prev_boot_id, prev_last_seq) {
                // Nothing reported (404): nothing could be verified.
                (None, None) if *prev_verified => Err(RecordError::Invalid(
                    "startup: prev_verified without a previous boot",
                )),
                (None, None) => Ok(()),
                // Verified: a real boot that wrote at least its own Startup (seq 1).
                (Some(id), Some(seq)) if *prev_verified => boot_and_seq(id, *seq),
                // Unverified: recorded as the ledger reported it, so the box can always start
                // (FORMATS 30.2); only bounded, well-formed base64url is accepted.
                (Some(id), Some(_)) => reported_boot_id(id),
                _ => Err(RecordError::Invalid(
                    "startup: prev_boot_id and prev_last_seq go together",
                )),
            }
        }
        RecordBody::OrderDecision {
            request_id,
            tenant,
            key_ref,
            order_hash,
            decision,
            symbol,
            change,
            ..
        } => {
            text(request_id, "order request_id")?;
            hash(tenant, "order tenant")?;
            hash(key_ref, "order key_ref")?;
            hash(order_hash, "order_hash")?;
            instrument(symbol)?;
            match decision {
                Decision::Sent { exchange_order_id } => {
                    text(exchange_order_id, "exchange_order_id")?
                }
                Decision::Approved { notional_usd } => {
                    decimal(notional_usd, "approved notional_usd")?;
                    if notional_usd.0.starts_with('-') {
                        return Err(RecordError::Invalid("approved notional_usd is negative"));
                    }
                }
                Decision::Refused { refusal } => refusal_text(refusal)?,
            }
            if let Some(c) = change {
                text(&c.exchange_order_id, "changed exchange_order_id")?;
            }
            Ok(())
        }
        RecordBody::KmsCall {
            op,
            key_ref,
            aws_request_id,
            order_request_id,
            statement_hash,
            kms_key_arn,
            client_nonce,
        } => {
            // The watcher matches a call whose answer was lost by this nonce (FORMATS 61.1).
            if !is_client_nonce(client_nonce) {
                return Err(RecordError::Invalid("client_nonce is not 32 lowercase hex"));
            }
            // The new key's ARN, on CreateKey only, and the key_ref is its hash (FORMATS 55.1).
            if let Some(arn) = kms_key_arn {
                if *op != KmsOp::CreateKey {
                    return Err(RecordError::Invalid(
                        "kms_key_arn on a call other than CreateKey",
                    ));
                }
                kms_arn(arn)?;
                if key_ref.as_ref() != Some(&Hash32::of(arn.as_bytes())) {
                    return Err(RecordError::Invalid(
                        "kms key_ref is not the hash of its ARN",
                    ));
                }
            } else if statement_hash.is_some() && *op == KmsOp::CreateKey && key_ref.is_some() {
                // A created key is recorded with its ARN, or an abandoned intake's key could not be
                // found again (55.1). No key_ref and no ARN: a CreateKey that failed (request id) or whose
                // answer was lost (empty id; any key it made is found by nonce in CloudTrail).
                return Err(RecordError::Invalid(
                    "intake CreateKey names a key without its ARN",
                ));
            }
            if let Some(s) = statement_hash {
                hash(s, "kms statement_hash")?;
                // Once an intake call can name its key, it must, so a resubmission resumes on the
                // same KMS key (FORMATS 52.1).
                if key_ref.is_none()
                    && matches!(
                        op,
                        KmsOp::GetPublicKey
                            | KmsOp::GetParametersForImport
                            | KmsOp::ImportKeyMaterial
                    )
                {
                    return Err(RecordError::Invalid(
                        "intake kms call without the key it acts on",
                    ));
                }
            }
            // AWS's request id when its answer arrived; empty when the call may have reached AWS but
            // the answer was lost (FORMATS 61.1: the watcher then matches by nonce).
            if !aws_request_id.is_empty() && !is_aws_request_id(aws_request_id) {
                return Err(RecordError::Invalid("aws_request_id malformed"));
            }
            // A created key's ARN came in AWS's answer, so its request id did too.
            if kms_key_arn.is_some() && aws_request_id.is_empty() {
                return Err(RecordError::Invalid(
                    "kms_key_arn without the answer's request id",
                ));
            }
            match (op, key_ref) {
                (_, Some(k)) => hash(k, "kms key_ref")?,
                // Signing ops always name the client key (the watcher matches key + request id).
                // Deleting acts on one exchange key only (FORMATS 52.4).
                (KmsOp::Sign | KmsOp::GenerateMac | KmsOp::ScheduleKeyDeletion, None) => {
                    return Err(RecordError::Invalid("kms call without the key it acts on"))
                }
                _ => {}
            }
            if let Some(r) = order_request_id {
                text(r, "kms order_request_id")?;
            }
            Ok(())
        }
        RecordBody::Balance {
            key_ref,
            asset,
            amount,
        } => {
            hash(key_ref, "balance key_ref")?;
            text(asset, "balance asset")?;
            decimal(amount, "balance amount")
        }
        RecordBody::KeyCheck {
            key_ref,
            verification,
            exchange_key_id,
            checked_seq,
        } => {
            hash(key_ref, "key_check key_ref")?;
            // FORMATS 39.4: the check names the API key and the KeyRecord seq it verified.
            text(exchange_key_id, "key_check exchange_key_id")?;
            if *checked_seq == 0 {
                return Err(RecordError::Invalid("key_check checked_seq 0"));
            }
            if verification.ip_locked_to.len() > 64 {
                return Err(RecordError::Invalid("key_check: too many IPs"));
            }
            for ip in &verification.ip_locked_to {
                if ip.parse::<std::net::IpAddr>().is_err() {
                    return Err(RecordError::Invalid("key_check: not an IP address"));
                }
            }
            Ok(())
        }
        RecordBody::KeyCheckFailing {
            key_ref,
            checked_seq,
            exchange_key_id,
            class,
            failures,
        } => {
            hash(key_ref, "key_check_failing key_ref")?;
            text(exchange_key_id, "key_check_failing exchange_key_id")?;
            if *checked_seq == 0 || *failures == 0 {
                return Err(RecordError::Invalid(
                    "key_check_failing: zero seq or failures",
                ));
            }
            if !pb_formats::record::key_check_class_ok(class) {
                return Err(RecordError::Invalid("key_check_failing: unknown class"));
            }
            Ok(())
        }
        RecordBody::StatementAccepted {
            statement_hash,
            identity,
            statement_kind,
            head,
            backfilled,
        } => {
            hash(statement_hash, "statement_hash")?;
            hash(identity, "statement identity")?;
            text(statement_kind, "statement_kind")?;
            match head {
                Some(h) => record_head(h, &["identity", "key", "rulebook"]),
                // A backfill adopts an S3 head (FORMATS 21.3), so it always names one.
                None if *backfilled => {
                    Err(RecordError::Invalid("backfilled statement without head"))
                }
                None => Ok(()),
            }
        }
        RecordBody::EnforcingVersion {
            tenant,
            version,
            rulebook_hash,
            rulebook_kms_key_arn,
        } => {
            hash(tenant, "enforcing tenant")?;
            hash(rulebook_hash, "rulebook_hash")?;
            // FORMATS 71.14: the KMS key ARN the version is encrypted under. Absent only on records
            // written before v0.29.
            if let Some(arn) = rulebook_kms_key_arn {
                kms_arn(arn)?;
            }
            if *version == 0 {
                return Err(RecordError::Invalid("rule-book version 0"));
            }
            Ok(())
        }
        // A key-intake claim (FORMATS 52.1).
        RecordBody::IntakeStarted {
            statement_hash,
            identity,
        } => {
            hash(statement_hash, "intake statement_hash")?;
            hash(identity, "intake identity")
        }
        // Stops (FORMATS 19). `version` may be 0: a tenant can be stopped before any version is usable.
        RecordBody::TenantStopped {
            tenant, log_seq, ..
        } => {
            hash(tenant, "stopped tenant")?;
            log_seq_ok(*log_seq)
        }
        // Tenant stops are TenantStopped; ChainStopped is for identity and key chains only.
        RecordBody::ChainStopped { head, log_seq, .. } => {
            record_head(head, &["identity", "key"])?;
            log_seq_ok(*log_seq)
        }
    }
}

fn record_head(h: &pb_formats::record::RecordHead, chains: &[&str]) -> Result<(), RecordError> {
    if !chains.contains(&h.chain.as_str()) {
        return Err(RecordError::Invalid("head chain not allowed here"));
    }
    hash(&h.id, "head id")?;
    if h.seq == 0 {
        return Err(RecordError::Invalid("head seq 0"));
    }
    Ok(())
}

/// `boot_id` is 16 bytes, base64url without padding; `seq` starts at 1 (FORMATS 14).
pub fn boot_and_seq(boot_id: &pb_formats::B64u, seq: u64) -> Result<(), RecordError> {
    match boot_id.decode() {
        Ok(b) if b.len() == crate::recorder::BOOT_ID_LEN && crate::B64u::encode(&b) == *boot_id => {
        }
        _ => return Err(RecordError::Invalid("boot_id is not 16 bytes base64url")),
    }
    if seq == 0 {
        return Err(RecordError::Invalid("seq 0"));
    }
    Ok(())
}

/// Everything about a record except the signature: PCR0, streams, body, and that the streams the
/// record is filed under agree with its body (a record must not land in another tenant's stream).
pub fn record_shape(
    box_pcr0: &str,
    tenant: Option<&Hash32>,
    identity: Option<&Hash32>,
    body: &RecordBody,
) -> Result<(), RecordError> {
    pcr0(box_pcr0)?;
    if let Some(t) = tenant {
        hash(t, "tenant stream")?;
    }
    if let Some(i) = identity {
        hash(i, "identity stream")?;
    }
    self::body(body)?;
    match body {
        RecordBody::Startup { pcr0: p, .. }
            if p != box_pcr0 || tenant.is_some() || identity.is_some() =>
        {
            Err(RecordError::Invalid(
                "startup pcr0/streams do not match the box",
            ))
        }
        RecordBody::OrderDecision { tenant: t, .. }
        | RecordBody::EnforcingVersion { tenant: t, .. }
        | RecordBody::TenantStopped { tenant: t, .. }
            if tenant != Some(t) =>
        {
            Err(RecordError::Invalid(
                "record filed outside its tenant's stream",
            ))
        }
        // A key intake belongs to its identity alone, never to a tenant stream (FORMATS 52.1).
        RecordBody::IntakeStarted { .. } if tenant.is_some() => Err(RecordError::Invalid(
            "intake record filed in a tenant stream",
        )),
        RecordBody::KmsCall {
            statement_hash: Some(_),
            ..
        } if tenant.is_some() || identity.is_none() => Err(RecordError::Invalid(
            "intake kms call outside its identity's stream",
        )),
        RecordBody::StatementAccepted { identity: i, .. }
        | RecordBody::IntakeStarted { identity: i, .. }
            if identity != Some(i) =>
        {
            Err(RecordError::Invalid(
                "statement record filed outside its identity's stream",
            ))
        }
        _ => Ok(()),
    }
}

/// A previous-boot id the box could not verify (FORMATS 30.2): kept as reported, but only as
/// canonical base64url of at most 64 bytes, so an unverified value cannot bloat or corrupt a
/// signed record.
fn reported_boot_id(boot_id: &pb_formats::B64u) -> Result<(), RecordError> {
    match boot_id.decode() {
        Ok(b) if b.len() <= 64 && pb_formats::B64u::encode(&b) == *boot_id => Ok(()),
        _ => Err(RecordError::Invalid(
            "startup: reported prev_boot_id is not base64url",
        )),
    }
}

/// FORMATS 27.2 / 32.2: release-log entry 1 is genesis, so a fresh read never gives 0; a stop with
/// `log_seq == 0` could be cleared by any old on_switch.
fn log_seq_ok(log_seq: u64) -> Result<(), RecordError> {
    if log_seq == 0 {
        Err(RecordError::Invalid("stop record with log_seq 0"))
    } else {
        Ok(())
    }
}

/// FORMATS 32.1: turn what the ledger reported into values a Startup record can always hold.
/// - unrepresentable boot id (not canonical base64url of at most 64 bytes) → no previous boot,
///   unverified;
/// - "verified" but failing the strict check (16-byte id, seq ≥ 1) → kept as reported, unverified;
/// - verified with nothing reported → unverified.
///
/// The caller still decides `verified` from the signed record (signature under a pinned key, and
/// the ledger's unsigned claims not contradicting it: the record is the boot's Startup record
/// (seq 1), the boot id is the same, and the contiguous seq is not below it). The contiguous seq
/// itself stays the ledger's unsigned claim, which watchers check (FORMATS 30.3, 39.1).
pub fn normalize_prev_boot(
    prev_boot: Option<(pb_formats::B64u, u64)>,
    verified: bool,
) -> (Option<(pb_formats::B64u, u64)>, bool) {
    match prev_boot {
        None => (None, false),
        Some((id, _)) if reported_boot_id(&id).is_err() => (None, false),
        // Not canonical-representable (FORMATS 32.1, 62.1): recorded as no report, never a failed
        // start.
        Some((_, seq)) if seq > MAX_SAFE_INTEGER => (None, false),
        Some((id, seq)) => {
            let strict = boot_and_seq(&id, seq).is_ok();
            (Some((id, seq)), verified && strict)
        }
    }
}

/// An exchange instrument as the adapters look it up after a restart (FORMATS 52.6): short ASCII
/// letters, digits and `-_/.:`, so nothing invisible or path-like reaches an exchange query.
pub const MAX_SYMBOL_LEN: usize = 64;

fn instrument(symbol: &str) -> Result<(), RecordError> {
    let ok = !symbol.is_empty()
        && symbol.len() <= MAX_SYMBOL_LEN
        && symbol
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/' | b'.' | b':'))
        && !symbol.contains("..");
    if ok {
        Ok(())
    } else {
        Err(RecordError::Invalid(
            "order symbol is not a plain instrument name",
        ))
    }
}

/// A KMS key ARN as AWS returns it: `arn:<partition>:kms:<region>:<12-digit account>:key/<id>` with
/// partition `[a-z-]`, region `[a-z0-9-]`, key id `[A-Za-z0-9-]` (UUID or `mrk-…`): printable
/// ASCII, bounded. The account and region are box-main's check at resumption (FORMATS 55.1).
fn kms_arn(arn: &str) -> Result<(), RecordError> {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    let ok = arn.len() <= 2048
        && arn.bytes().all(|b| b.is_ascii_graphic())
        && parts.len() == 6
        && parts[0] == "arn"
        && word(parts[1], |b| b.is_ascii_lowercase() || b == b'-')
        && parts[2] == "kms"
        && word(parts[3], |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
        })
        && parts[4].len() == 12
        && parts[4].bytes().all(|b| b.is_ascii_digit())
        && parts[5]
            .strip_prefix("key/")
            .is_some_and(|id| word(id, |b| b.is_ascii_alphanumeric() || b == b'-'));
    if ok {
        Ok(())
    } else {
        Err(RecordError::Invalid("kms_key_arn is not a KMS key ARN"))
    }
}

fn word(s: &str, ok: impl Fn(u8) -> bool) -> bool {
    !s.is_empty() && s.bytes().all(ok)
}
