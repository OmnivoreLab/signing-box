//! The sidecar's own API for PB's backend, on a unix socket (never TCP).
//!
//! | Route (the same on the box's PB listener) | Body |
//! | --- | --- |
//! | `POST /v1/orders` | `OrderRequest`, without `change` |
//! | `POST /v1/orders/cancel` | `CancelRequest` |
//! | `POST /v1/orders/amend` | `AmendRequest` |
//!
//! The body is PB's canonical bytes (PB stores them before the first send and resends the same bytes to the
//! same route on every retry). An optional field without a value is left out; sent as null it is `rejected`.
//! The answer is always HTTP 200 with a [`GatewayAnswer`], except 404/405/413 for a wrong route or an oversized
//! body. This envelope is local to PB and this sidecar; it is not a box format.
//!
//! What PB does with each `result`:
//! - `decided`: the box's `OrderResponse` (`sent` or `refused`). Final.
//! - `retry`: resend the SAME bytes to the same route later (box 503, including `OutcomeUnknown` and
//!   `Starting`, or no usable answer). `sent: true`: not known, the order may be live, or the cancel or amend
//!   done; never take a new request_id. `sent: false`: certainly no attempt of this request_id is or will be live.
//!   Only the box can say that (`ApiError.never_sent`), and only for a request this sidecar never handed over
//!   before ([`crate::attempts`]).
//! - `malformed` (box 400) and `rejected` (refused here): no attempt of this request_id was sent. Final. Where an
//!   earlier attempt is possible the answer is `retry` with `sent: true` instead.
//! - `conflict` (box 409 `RequestIdConflict`): this body did nothing, but another body was used under the same
//!   request_id and may be live. PB has a bug. Final, with an alarm.

use bytes::Bytes;
use pb_formats::api::ApiErrorCode;
use pb_formats::order::OrderResponse;
use pb_formats::FORMAT_VERSION;
use serde::Serialize;

use crate::client::{now_ms, BoxClient, OrderResult};
use crate::order::{check_request, request_id_of, BoxAnswer, OrderRoute};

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

/// Map the order flow's result to PB's envelope. `certain`: no attempt of this request id can be live.
fn to_answer(r: OrderResult, certain: bool) -> GatewayAnswer {
    let v = FORMAT_VERSION;
    match r {
        OrderResult::Answered(BoxAnswer::Decided(response)) => {
            GatewayAnswer::Decided { v, response }
        }
        OrderResult::Answered(BoxAnswer::Retry(e)) => GatewayAnswer::Retry {
            v,
            sent: !certain,
            code: Some(e.code),
            detail: e.detail,
        },
        OrderResult::Answered(BoxAnswer::Malformed(e)) if certain => GatewayAnswer::Malformed {
            v,
            detail: e.detail,
        },
        // Refused now, e.g. because the id has become too old, which says nothing about an earlier attempt.
        OrderResult::Answered(BoxAnswer::Malformed(e)) => GatewayAnswer::Retry {
            v,
            code: Some(e.code),
            sent: true,
            detail: e.detail,
        },
        OrderResult::Answered(BoxAnswer::Conflict(e)) => GatewayAnswer::Conflict {
            v,
            detail: e.detail,
        },
        // Nothing from the box: whether it has an earlier attempt is not known, even if nothing left this time.
        OrderResult::NoAnswer { detail, .. } => GatewayAnswer::Retry {
            v,
            code: None,
            sent: true,
            detail,
        },
    }
}

/// This attempt is over and left nothing behind at the box.
fn nothing_left(r: &OrderResult) -> bool {
    match r {
        // Of every attempt the box has seen, too: it says so itself.
        OrderResult::Answered(BoxAnswer::Retry(e)) => {
            e.never_sent && e.code != ApiErrorCode::OutcomeUnknown
        }
        OrderResult::Answered(BoxAnswer::Malformed(_)) => true,
        OrderResult::Answered(BoxAnswer::Decided(_) | BoxAnswer::Conflict(_)) => false,
        OrderResult::NoAnswer { sent, .. } => !sent,
    }
}

/// Handle one body POSTed to `route`.
pub async fn handle_order(client: &BoxClient, route: OrderRoute, body: Bytes) -> GatewayAnswer {
    let v = FORMAT_VERSION;
    let req = match check_request(route, body.clone()) {
        Ok(r) => r,
        Err(e) => {
            let detail = e.to_string();
            // An earlier version of this sidecar may have accepted and sent the same body.
            return match request_id_of(&body) {
                Some(id) if !client.attempts.never_tried(&id, now_ms()) => GatewayAnswer::Retry {
                    v,
                    code: None,
                    sent: true,
                    detail,
                },
                _ => GatewayAnswer::Rejected { v, detail },
            };
        }
    };
    let first = client.attempts.begin(req.request_id(), now_ms());
    let r = client.send_order(&req).await;
    let certain = client
        .attempts
        .finish(req.request_id(), now_ms(), first, nothing_left(&r));
    to_answer(r, certain)
}
