//! The sidecar's own API for PB's backend, on a unix socket (never TCP).
//!
//! `POST /v1/orders`, body = PB's canonical `OrderRequest` bytes (PB stores them before the first send and resends
//! the same bytes on every retry). The answer is always HTTP 200 with a [`GatewayAnswer`], except 404/405/413 for a
//! wrong route or an oversized body. This envelope is local to PB and this sidecar; it is not a box format.
//!
//! What PB does with each `result`:
//! - `decided`: the box's `OrderResponse` (`sent` or `refused`). Final.
//! - `retry`: resend the SAME bytes later (box 503, including `OutcomeUnknown` and `Starting`, or no usable
//!   answer). `sent: true` means the order may be live. Never retry under a new request_id.
//! - `malformed` (box 400) and `rejected` (refused here; nothing left the sidecar): not sent. Final.
//! - `conflict` (box 409 `RequestIdConflict`): nothing was done; PB has a bug. Final, with an alarm.

use bytes::Bytes;
use pb_formats::api::ApiErrorCode;
use pb_formats::order::OrderResponse;
use pb_formats::FORMAT_VERSION;
use serde::Serialize;

use crate::client::{BoxClient, OrderResult};
use crate::order::{check_request, BoxAnswer};

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum GatewayAnswer {
    Decided {
        v: u16,
        response: OrderResponse,
    },
    Retry {
        v: u16,
        code: Option<ApiErrorCode>,
        sent: bool,
        detail: String,
    },
    Malformed {
        v: u16,
        detail: String,
    },
    Conflict {
        v: u16,
        detail: String,
    },
    Rejected {
        v: u16,
        detail: String,
    },
}

/// Map the order flow's result to PB's envelope.
pub fn to_answer(r: OrderResult) -> GatewayAnswer {
    let v = FORMAT_VERSION;
    match r {
        OrderResult::Answered(BoxAnswer::Decided(response)) => {
            GatewayAnswer::Decided { v, response }
        }
        OrderResult::Answered(BoxAnswer::Retry(e)) => GatewayAnswer::Retry {
            v,
            // Starting / Busy / unreachable dependencies come before any decision; OutcomeUnknown may be live.
            sent: e.code == ApiErrorCode::OutcomeUnknown,
            code: Some(e.code),
            detail: e.detail,
        },
        OrderResult::Answered(BoxAnswer::Malformed(e)) => GatewayAnswer::Malformed {
            v,
            detail: e.detail,
        },
        OrderResult::Answered(BoxAnswer::Conflict(e)) => GatewayAnswer::Conflict {
            v,
            detail: e.detail,
        },
        OrderResult::NoAnswer { detail, sent } => GatewayAnswer::Retry {
            v,
            code: None,
            sent,
            detail,
        },
    }
}

/// Handle one `POST /v1/orders` body.
pub async fn handle_order(client: &BoxClient, body: Bytes) -> GatewayAnswer {
    let req = match check_request(&body) {
        Ok(r) => r,
        Err(e) => {
            return GatewayAnswer::Rejected {
                v: FORMAT_VERSION,
                detail: e.to_string(),
            }
        }
    };
    to_answer(client.send_order(&req, body).await)
}
