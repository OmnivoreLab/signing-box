//! A key's newest record, read from the attested box (FORMATS §27.3; identity-link's link check, §71.51).
//!
//! Sidecar route `GET /v1/keys/{key_ref}` → the box's keys-host `GET /v1/keys/{key_ref}` (newest `KeyRecord`).
//! The box serves the record unsigned, so its authenticity comes from the link: TLS pinned to the attested box key
//! (the same pin and allow-list as orders), never a CA chain. The answer is checked against the pb-formats type,
//! its `v` and its `key_ref`, and PB gets only the fields it needs: no KMS ARN, no sealed passphrase.

use pb_formats::api::ApiError;
use pb_formats::canonical::from_slice_checked;
use pb_formats::keys::{KeyRecord, KeyStatus};
use pb_formats::{Hash32, FORMAT_VERSION};
use serde::Serialize;

use crate::client::{BoxClient, ExchangeError};

/// A KeyRecord is a few KiB at most (no secrets, a sealed passphrase at most).
pub const MAX_KEY_RECORD: usize = 32 * 1024;

/// What PB sees of a key record.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct KeyView {
    pub key_ref: Hash32,
    pub seq: u64,
    pub owner: Hash32,
    pub tenant: Option<Hash32>,
    pub exchange: pb_formats::Exchange,
    /// None (serialized null) while a bring-your-own key awaits its id (FORMATS §71.125).
    pub exchange_key_id: Option<String>,
    /// awaiting_key_id | pending_verification | active | refused | removed
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused_reason: Option<String>,
}

/// The sidecar's answer. Local to PB and the sidecar (not a box format).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum KeyAnswer {
    Ok {
        v: u16,
        record: KeyView,
    },
    /// The box does not know this key (HTTP 404).
    NotFound {
        v: u16,
    },
    /// The box answered 400/503 with an `ApiError`.
    BoxError {
        v: u16,
        status: u16,
        error: ApiError,
    },
    /// No usable answer (not pinned, unreachable, or outside the contract). Safe to retry.
    Unavailable {
        v: u16,
        detail: String,
    },
    /// The key_ref in the path is not 64 lowercase hex; nothing was sent.
    Rejected {
        v: u16,
        detail: String,
    },
}

/// The key_ref from a sidecar path `/v1/keys/{key_ref}`, if the path has that shape.
pub fn key_ref_of(path: &str) -> Option<&str> {
    path.strip_prefix("/v1/keys/").filter(|k| !k.contains('/'))
}

fn view(r: KeyRecord) -> KeyView {
    let (status, refused_reason) = match r.status {
        KeyStatus::AwaitingKeyId => ("awaiting_key_id", None),
        KeyStatus::PendingVerification => ("pending_verification", None),
        KeyStatus::Active => ("active", None),
        KeyStatus::Refused { reason } => ("refused", Some(reason)),
        KeyStatus::Removed => ("removed", None),
    };
    KeyView {
        key_ref: r.key_ref,
        seq: r.seq,
        owner: r.owner,
        tenant: r.tenant,
        exchange: r.exchange,
        exchange_key_id: r.exchange_key_id,
        status,
        refused_reason,
    }
}

/// Read the box's answer for `key_ref`.
pub fn classify(key_ref: &Hash32, status: u16, body: &[u8]) -> KeyAnswer {
    let v = FORMAT_VERSION;
    let unavailable = |d: &str| KeyAnswer::Unavailable {
        v,
        detail: d.to_owned(),
    };
    if body.len() > MAX_KEY_RECORD {
        return unavailable("answer too large");
    }
    match status {
        200 => match from_slice_checked::<KeyRecord>(body) {
            Ok(r) if r.v != FORMAT_VERSION => unavailable("record: unsupported v"),
            Ok(r) if &r.key_ref != key_ref => unavailable("record is for another key"),
            Ok(r) if !r.owner.is_valid() || r.tenant.as_ref().is_some_and(|t| !t.is_valid()) => {
                unavailable("record ids are not hashes")
            }
            Ok(r) => KeyAnswer::Ok { v, record: view(r) },
            Err(_) => unavailable("answer is not a KeyRecord"),
        },
        404 => KeyAnswer::NotFound { v },
        400 | 503 => match from_slice_checked::<ApiError>(body) {
            Ok(error) if error.v == v => KeyAnswer::BoxError { v, status, error },
            _ => unavailable("error without an ApiError"),
        },
        _ => unavailable("unexpected HTTP status"),
    }
}

/// Handle `GET /v1/keys/{key_ref}` from PB.
pub async fn handle(client: &BoxClient, key_ref: &str) -> KeyAnswer {
    let v = FORMAT_VERSION;
    let k = Hash32(key_ref.to_owned());
    if !k.is_valid() {
        return KeyAnswer::Rejected {
            v,
            detail: "key_ref is not 64 lowercase hex".into(),
        };
    }
    match client
        .get_keys_host(&format!("/v1/keys/{}", k.0), MAX_KEY_RECORD)
        .await
    {
        Ok((status, body)) => classify(&k, status, &body),
        Err(ExchangeError::NotSent { detail, .. }) | Err(ExchangeError::Unknown(detail)) => {
            KeyAnswer::Unavailable { v, detail }
        }
    }
}

#[cfg(test)]
mod awaiting_key_id_tests {
    use super::*;

    /// FORMATS §71.125 (PB-sidecar JSON contract): a bring-your-own key awaiting its id is shown with a null id.
    #[test]
    fn formats_71_125_awaiting_key_id_serializes_a_null_id() {
        let h = "11".repeat(32);
        let r: KeyRecord = serde_json::from_value(serde_json::json!({
            "v": 1, "key_ref": Hash32::of(b"arn:aws:kms:eu-central-1:1:key/k").0, "kms_key_arn": "arn:aws:kms:eu-central-1:1:key/k",
            "seq": 1, "prev_hash": null, "owner": h, "exchange": "bybit", "exchange_key_id": null,
            "key_spec": "rsa2048", "intake": "bring_your_own", "tenant": null, "status": {"state": "awaiting_key_id"},
            "verification": null, "cause": h, "at": 1, "passphrase": null, "public_key": "AA"
        }))
        .expect("an AwaitingKeyId record");
        let v = serde_json::to_value(view(r)).unwrap();
        assert_eq!(v["exchange_key_id"], serde_json::Value::Null);
        assert_eq!(v["status"], "awaiting_key_id");
    }
}
