//! The keys hosts the box serves (FORMATS §5 item 5).
//!
//! Sidecar route `GET /v1/keys-hosts` (no body; any other method 405) → the same path on the box's PB (mutual-TLS)
//! listener, pinned like orders (the attested SPKI, the PB client certificate). The box answers
//! `api::KeysHostsResponse { keys_hosts: [string] }`, exactly its `BoxConfig.keys_hosts` in config order, with no other
//! field. The sidecar parses it as that type (unknown fields refused), checks every entry again, and gives PB the list
//! in the box's order.

use pb_formats::api::{ApiError, KeysHostsResponse};
use pb_formats::canonical::from_slice_checked;
use pb_formats::FORMAT_VERSION;
use serde::Serialize;

use crate::client::{BoxClient, ExchangeError};

/// The sidecar path, and the box path it reads.
pub const PATH: &str = "/v1/keys-hosts";

/// A list of DNS names; anything larger is not an answer.
pub const MAX_KEYS_HOSTS_ANSWER: usize = 16 * 1024;

/// The sidecar's answer. Local to PB and the sidecar (not a box format).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum KeysHostsAnswer {
    /// The box's list, in the box's order.
    Ok { v: u16, keys_hosts: Vec<String> },
    /// The box answered a non-2xx status with an `ApiError`.
    BoxError {
        v: u16,
        status: u16,
        error: ApiError,
    },
    /// No usable answer (not pinned, unreachable, or outside the contract). Safe to retry.
    Unavailable { v: u16, detail: String },
}

/// How the sidecar treats a request for [`PATH`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Routed {
    /// `GET`: read the box.
    Serve,
    /// Any other method: 405, nothing sent.
    MethodNotAllowed,
}

/// `None` when `path` is not [`PATH`].
pub fn route(method: &str, path: &str) -> Option<Routed> {
    (path == PATH).then_some(if method == "GET" {
        Routed::Serve
    } else {
        Routed::MethodNotAllowed
    })
}

/// A lowercase DNS name: labels of 1–63 `[a-z0-9-]`, none starting or ending in `-`, at least two labels, at most 253
/// bytes in all. A scheme, port, path, trailing dot or uppercase letter fails the label rule.
pub fn is_keys_host(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = h.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

/// Check the box's list: non-empty, every entry a lowercase DNS name, no duplicates. `Err` names the rule broken.
pub fn check(hosts: &[String]) -> Result<(), &'static str> {
    if hosts.is_empty() {
        return Err("keys_hosts is empty");
    }
    if !hosts.iter().all(|h| is_keys_host(h)) {
        return Err("a keys host is not a lowercase DNS name");
    }
    let mut seen = std::collections::BTreeSet::new();
    if !hosts.iter().all(|h| seen.insert(h.as_str())) {
        return Err("keys_hosts has a duplicate");
    }
    Ok(())
}

/// Read the box's answer.
pub fn classify(status: u16, body: &[u8]) -> KeysHostsAnswer {
    let v = FORMAT_VERSION;
    let unavailable = |d: &str| KeysHostsAnswer::Unavailable {
        v,
        detail: d.to_owned(),
    };
    if body.len() > MAX_KEYS_HOSTS_ANSWER {
        return unavailable("answer too large");
    }
    match status {
        200..=299 => {
            let Ok(r) = from_slice_checked::<KeysHostsResponse>(body) else {
                return unavailable("answer is not a KeysHostsResponse");
            };
            match check(&r.keys_hosts) {
                Ok(()) => KeysHostsAnswer::Ok {
                    v,
                    keys_hosts: r.keys_hosts,
                },
                Err(rule) => unavailable(rule),
            }
        }
        _ => match from_slice_checked::<ApiError>(body) {
            Ok(error) => KeysHostsAnswer::BoxError { v, status, error },
            Err(_) => unavailable("error without an ApiError"),
        },
    }
}

/// Handle `GET /v1/keys-hosts` from PB.
pub async fn handle(client: &BoxClient) -> KeysHostsAnswer {
    match client.get_pb(PATH, MAX_KEYS_HOSTS_ANSWER).await {
        Ok((status, body)) => classify(status, &body),
        Err(ExchangeError::NotSent { detail, .. }) | Err(ExchangeError::Unknown(detail)) => {
            KeysHostsAnswer::Unavailable {
                v: FORMAT_VERSION,
                detail,
            }
        }
    }
}
