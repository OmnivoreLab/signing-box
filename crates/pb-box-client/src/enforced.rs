//! The rule-book version the box enforces for a tenant (FORMATS §71.62; rulebook-flow's acceptance and
//! `rulebook_version_seen`).
//!
//! Sidecar route `GET /v1/tenants/{tenant}/enforced` → the same path on the box's PB (mutual-TLS) listener. The box
//! answers a signed `BoxRecord` of kind `enforcing_version`. The sidecar verifies it with box-records'
//! `verify_record` against the record key bound by the live pinned attestation (key id, PCR0, shape, ML-DSA-65), and
//! checks that it is about the requested tenant. PB gets the version, the rule-book hash and the record time.

use box_records::verify_record;
use pb_formats::api::ApiError;
use pb_formats::canonical::from_slice_checked;
use pb_formats::record::{BoxRecord, RecordBody};
use pb_formats::{Hash32, FORMAT_VERSION};
use serde::Serialize;

use crate::client::{BoxClient, ExchangeError};

/// A signed BoxRecord with an ML-DSA-65 signature is about 5 KiB.
pub const MAX_ENFORCED_ANSWER: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EnforcedView {
    pub tenant: Hash32,
    pub version: u64,
    pub rulebook_hash: Hash32,
    /// Since when the box enforces this version: the record's time (Unix ms), as `EnforcedVersion.since`.
    pub since: i64,
    /// Canonical hash of the verified record (for PB's audit trail).
    pub record_hash: Hash32,
}

/// The sidecar's answer. Local to PB and the sidecar (not a box format).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum EnforcedAnswer {
    Ok {
        v: u16,
        enforced: EnforcedView,
    },
    /// The box enforces no rule book for this tenant (HTTP 404).
    NotFound {
        v: u16,
    },
    BoxError {
        v: u16,
        status: u16,
        error: ApiError,
    },
    /// No usable or verifiable answer. Safe to retry.
    Unavailable {
        v: u16,
        detail: String,
    },
    Rejected {
        v: u16,
        detail: String,
    },
}

/// The tenant from a sidecar path `/v1/tenants/{tenant}/enforced`.
pub fn tenant_of(path: &str) -> Option<&str> {
    path.strip_prefix("/v1/tenants/")?
        .strip_suffix("/enforced")
        .filter(|t| !t.contains('/'))
}

/// Read and verify the box's answer for `tenant`.
pub fn classify(client: &BoxClient, tenant: &Hash32, status: u16, body: &[u8]) -> EnforcedAnswer {
    let v = FORMAT_VERSION;
    let unavailable = |d: &str| EnforcedAnswer::Unavailable {
        v,
        detail: d.to_owned(),
    };
    if body.len() > MAX_ENFORCED_ANSWER {
        return unavailable("answer too large");
    }
    match status {
        200 => {
            let Ok(record) = from_slice_checked::<BoxRecord>(body) else {
                return unavailable("answer is not a BoxRecord");
            };
            let Some(pin) = client
                .pins
                .live_by_record_key(&record.record_key_id, &client.allow)
            else {
                return unavailable("record key is not pinned from a live attestation");
            };
            if verify_record(&record, &pin.record_key()).is_err() {
                return unavailable("record signature or shape does not verify");
            }
            let RecordBody::EnforcingVersion {
                tenant: t,
                version,
                rulebook_hash,
                ..
            } = &record.body
            else {
                return unavailable("record is not an enforcing_version record");
            };
            if t != tenant {
                return unavailable("record is for another tenant");
            }
            let Ok(record_hash) =
                pb_formats::canonical::canonical_bytes(&record).map(|b| Hash32::of(&b))
            else {
                return unavailable("record does not encode");
            };
            EnforcedAnswer::Ok {
                v,
                enforced: EnforcedView {
                    tenant: t.clone(),
                    version: *version,
                    rulebook_hash: rulebook_hash.clone(),
                    since: record.at,
                    record_hash,
                },
            }
        }
        404 => EnforcedAnswer::NotFound { v },
        400 | 503 => match from_slice_checked::<ApiError>(body) {
            Ok(error) if error.v == v => EnforcedAnswer::BoxError { v, status, error },
            _ => unavailable("error without an ApiError"),
        },
        _ => unavailable("unexpected HTTP status"),
    }
}

/// Handle `GET /v1/tenants/{tenant}/enforced` from PB.
pub async fn handle(client: &BoxClient, tenant: &str) -> EnforcedAnswer {
    let v = FORMAT_VERSION;
    let t = Hash32(tenant.to_owned());
    if !t.is_valid() {
        return EnforcedAnswer::Rejected {
            v,
            detail: "tenant is not 64 lowercase hex".into(),
        };
    }
    match client
        .get_pb(
            &format!("/v1/tenants/{}/enforced", t.0),
            MAX_ENFORCED_ANSWER,
        )
        .await
    {
        Ok((status, body)) => classify(client, &t, status, &body),
        Err(ExchangeError::NotSent { detail, .. }) | Err(ExchangeError::Unknown(detail)) => {
            EnforcedAnswer::Unavailable { v, detail }
        }
    }
}
