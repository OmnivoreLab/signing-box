//! The exchanges a fund can be served at now.
//!
//! Sidecar route `GET /v1/integrations?tenant=<64 hex>` (no body; any other method 405) → the same path and query on
//! the box's PB (mutual-TLS) listener, pinned like orders. The box alone judges the query: one it refuses comes back as
//! `box_error` with status 400. The sidecar checks the box's answer again and keeps none.

use pb_formats::api::{ApiError, IntegrationNow, IntegrationsResponse};
use pb_formats::canonical::from_slice_checked;
use pb_formats::FORMAT_VERSION;
use serde::Serialize;

use crate::client::{BoxClient, ExchangeError};
use crate::keys_hosts::Routed;

/// The sidecar path, and the box path it reads.
pub const PATH: &str = "/v1/integrations";

/// A few exchanges with at most 64 host names each.
pub const MAX_INTEGRATIONS_ANSWER: usize = 256 * 1024;

/// The sidecar's answer. Local to PB and the sidecar (not a box format).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum IntegrationsAnswer {
    /// The box's list, ascending by exchange. Empty: none in force for the fund.
    Ok {
        v: u16,
        integrations: Vec<IntegrationNow>,
    },
    /// The box answered a non-2xx status with an `ApiError`.
    BoxError {
        v: u16,
        status: u16,
        error: ApiError,
    },
    /// No usable answer (not pinned, unreachable, or outside the contract). Safe to retry.
    Unavailable { v: u16, detail: String },
}

/// `None` when `path` (without its query) is not [`PATH`].
pub fn route(method: &str, path: &str) -> Option<Routed> {
    (path == PATH).then_some(if method == "GET" {
        Routed::Serve
    } else {
        Routed::MethodNotAllowed
    })
}

/// Read the box's answer.
pub fn classify(status: u16, body: &[u8]) -> IntegrationsAnswer {
    let v = FORMAT_VERSION;
    let unavailable = |d: &str| IntegrationsAnswer::Unavailable {
        v,
        detail: d.to_owned(),
    };
    if body.len() > MAX_INTEGRATIONS_ANSWER {
        return unavailable("answer too large");
    }
    match status {
        200..=299 => {
            let Ok(r) = from_slice_checked::<IntegrationsResponse>(body) else {
                return unavailable("answer is not an IntegrationsResponse");
            };
            match r.check() {
                Ok(()) => IntegrationsAnswer::Ok {
                    v,
                    integrations: r.integrations,
                },
                Err(rule) => unavailable(rule),
            }
        }
        _ => match from_slice_checked::<ApiError>(body) {
            Ok(error) => IntegrationsAnswer::BoxError { v, status, error },
            Err(_) => unavailable("error without an ApiError"),
        },
    }
}

/// Handle `GET /v1/integrations` from PB; `query` as PB sent it.
pub async fn handle(client: &BoxClient, query: Option<&str>) -> IntegrationsAnswer {
    let path = match query {
        Some(q) => format!("{PATH}?{q}"),
        None => PATH.to_owned(),
    };
    match client.get_pb(&path, MAX_INTEGRATIONS_ANSWER).await {
        Ok((status, body)) => classify(status, &body),
        Err(ExchangeError::NotSent { detail, .. }) | Err(ExchangeError::Unknown(detail)) => {
            IntegrationsAnswer::Unavailable {
                v: FORMAT_VERSION,
                detail,
            }
        }
    }
}
