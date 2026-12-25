//! PB-issued passkey challenges on the box's PB (mutual-TLS) listener (contracts-v0.40).
//!
//! | Sidecar route (unix socket)            | Box route (PB listener)                 | Body → answer |
//! | --- | --- | --- |
//! | `POST /v1/registration/challenge`       | same                                    | `RegistrationChallengeRequest` → `RegistrationChallenge` |
//! | `POST /v1/link/challenge`               | same                                    | `RegistrationChallengeRequest` → `RegistrationChallenge` |
//! | `POST /v1/recovery/challenge`           | same                                    | `RecoveryChallengeRequest` → `RegistrationChallenge` |
//! | `POST /v1/registration/challenge/status`| same                                    | `RegistrationChallengeStatusQuery` → `RegistrationChallengeStatus` |
//! | `POST /v1/page-entry`                   | same                                    | `PageEntryRequest` → `PageEntry`: only for PB's signed-in, registered user |
//!
//! PB user ids never reach the box. The account's email does, for display on the keys page only: kept in memory for
//! that visit, never logged, never recorded. PB binds challenge → user in its own database. The sidecar checks PB's
//! bytes (canonical, `v`), forwards exactly those bytes, checks the box's answer against the pb-formats type, and
//! caps concurrent challenge calls globally (PB rate-limits per user).

use bytes::Bytes;
use pb_formats::api::{
    ApiError, PageEntry, PageEntryRequest, RecoveryChallengeRequest, RegistrationChallenge,
    RegistrationChallengeRequest, RegistrationChallengeStatus, RegistrationChallengeStatusQuery,
};
use pb_formats::canonical::{canonical_bytes, from_slice_checked};
use pb_formats::FORMAT_VERSION;
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::sync::Semaphore;

use crate::client::{BoxClient, ExchangeError};

pub const MAX_CHALLENGE_BODY: usize = 4 * 1024;
/// Answers are small; a status answer carries a COSE key (well under 2 KiB).
pub const MAX_CHALLENGE_ANSWER: usize = 16 * 1024;
/// Global cap on concurrent challenge calls through this sidecar.
pub const MAX_CONCURRENT_CHALLENGES: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChallengeRoute {
    Registration,
    Link,
    Recovery,
    Status,
    PageEntry,
}

impl ChallengeRoute {
    pub fn from_path(path: &str) -> Option<Self> {
        match path {
            "/v1/registration/challenge" => Some(Self::Registration),
            "/v1/link/challenge" => Some(Self::Link),
            "/v1/recovery/challenge" => Some(Self::Recovery),
            "/v1/registration/challenge/status" => Some(Self::Status),
            "/v1/page-entry" => Some(Self::PageEntry),
            _ => None,
        }
    }
    /// The box route: the same path on the PB listener.
    pub fn box_path(self) -> &'static str {
        match self {
            Self::Registration => "/v1/registration/challenge",
            Self::Link => "/v1/link/challenge",
            Self::Recovery => "/v1/recovery/challenge",
            Self::Status => "/v1/registration/challenge/status",
            Self::PageEntry => "/v1/page-entry",
        }
    }
}

/// The sidecar's answer for a challenge route. Local to PB and the sidecar (not a box format).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum ChallengeAnswer {
    /// HTTP 200 from the box, checked against the pb-formats type; `response` is that object.
    Ok { v: u16, response: serde_json::Value },
    /// The box answered 400/404/409/503 with an `ApiError` (409 = `RecoveryInFlight`).
    BoxError {
        v: u16,
        status: u16,
        error: ApiError,
    },
    /// No usable answer (not pinned, unreachable, outside the contract, or the global cap). Safe to retry: a
    /// challenge call changes nothing PB relies on.
    Unavailable { v: u16, detail: String },
    /// PB's body was refused here; nothing was sent.
    Rejected { v: u16, detail: String },
}

fn checked<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
    v_of: impl Fn(&T) -> u16,
) -> Result<T, String> {
    if bytes.len() > MAX_CHALLENGE_BODY {
        return Err("body too large".into());
    }
    let t: T = from_slice_checked(bytes).map_err(|_| "not the expected type".to_string())?;
    if v_of(&t) != FORMAT_VERSION {
        return Err("unsupported v".into());
    }
    if canonical_bytes(&t).ok().as_deref() != Some(bytes) {
        return Err("body is not canonical JSON".into());
    }
    Ok(t)
}

/// Check PB's request bytes for `route`.
pub fn check_request(route: ChallengeRoute, bytes: &[u8]) -> Result<(), String> {
    match route {
        ChallengeRoute::Registration | ChallengeRoute::Link => {
            let r: RegistrationChallengeRequest =
                checked(bytes, |r: &RegistrationChallengeRequest| r.v)?;
            if r.keys_host.is_empty() || r.keys_host.len() > 253 {
                return Err("keys_host is not a host name".into());
            }
            // An opaque reference (PB sends hex HMAC-SHA256); never an email.
            let ok = (1..=64).contains(&r.pb_user.len())
                && r.pb_user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            if !ok {
                return Err("pb_user is not 1..=64 of [A-Za-z0-9_-]".into());
            }
        }
        ChallengeRoute::Recovery => {
            let r: RecoveryChallengeRequest = checked(bytes, |r: &RecoveryChallengeRequest| r.v)?;
            if r.keys_host.is_empty() || r.keys_host.len() > 253 {
                return Err("keys_host is not a host name".into());
            }
            if !r.identity.is_valid() {
                return Err("identity is not 64 lowercase hex".into());
            }
        }
        ChallengeRoute::Status => {
            let q: RegistrationChallengeStatusQuery =
                checked(bytes, |q: &RegistrationChallengeStatusQuery| q.v)?;
            if q.challenge.decode().map(|c| c.len()) != Ok(32)
                || q.completion.decode().map(|c| c.len()) != Ok(32)
            {
                return Err("challenge and completion must be 32 bytes, base64url".into());
            }
        }
        ChallengeRoute::PageEntry => {
            let r: PageEntryRequest = checked(bytes, |r: &PageEntryRequest| r.v)?;
            if r.keys_host.is_empty() || r.keys_host.len() > 253 {
                return Err("keys_host is not a host name".into());
            }
            if r.browser.decode().map(|b| b.len()) != Ok(32) {
                return Err("browser must be 32 bytes, base64url".into());
            }
        }
    }
    Ok(())
}

fn ok_value<T: DeserializeOwned + Serialize>(
    body: &[u8],
    v_of: impl Fn(&T) -> u16,
) -> Result<serde_json::Value, String> {
    let t: T =
        from_slice_checked(body).map_err(|_| "answer is not the expected type".to_string())?;
    if v_of(&t) != FORMAT_VERSION {
        return Err("answer: unsupported v".into());
    }
    serde_json::to_value(&t).map_err(|e| e.to_string())
}

/// Read the box's answer for `route`.
pub fn classify(route: ChallengeRoute, status: u16, body: &[u8]) -> ChallengeAnswer {
    let v = FORMAT_VERSION;
    if body.len() > MAX_CHALLENGE_ANSWER {
        return ChallengeAnswer::Unavailable {
            v,
            detail: "answer too large".into(),
        };
    }
    let r = match (status, route) {
        (200, ChallengeRoute::Registration | ChallengeRoute::Link | ChallengeRoute::Recovery) => {
            ok_value(body, |c: &RegistrationChallenge| c.v).and_then(|val| {
                let c: RegistrationChallenge =
                    serde_json::from_value(val.clone()).map_err(|e| e.to_string())?;
                if c.challenge.decode().map(|b| b.len()) != Ok(32) {
                    return Err("challenge is not 32 bytes".into());
                }
                Ok(val)
            })
        }
        (200, ChallengeRoute::Status) => ok_value(body, |s: &RegistrationChallengeStatus| s.v),
        (200, ChallengeRoute::PageEntry) => ok_value(body, |e: &PageEntry| e.v).and_then(|val| {
            let e: PageEntry = serde_json::from_value(val.clone()).map_err(|e| e.to_string())?;
            if e.ticket.decode().map(|b| b.len()) != Ok(32) {
                return Err("ticket is not 32 bytes".into());
            }
            Ok(val)
        }),
        (400 | 404 | 409 | 503, _) => {
            return match from_slice_checked::<ApiError>(body) {
                Ok(error) if error.v == v => ChallengeAnswer::BoxError { v, status, error },
                _ => ChallengeAnswer::Unavailable {
                    v,
                    detail: format!("HTTP {status} without an ApiError"),
                },
            }
        }
        (s, _) => Err(format!("unexpected HTTP status {s}")),
    };
    match r {
        Ok(response) => ChallengeAnswer::Ok { v, response },
        Err(detail) => ChallengeAnswer::Unavailable { v, detail },
    }
}

/// The global cap.
pub fn new_limiter() -> Semaphore {
    Semaphore::new(MAX_CONCURRENT_CHALLENGES)
}

/// Handle one challenge call from PB.
pub async fn handle(
    client: &BoxClient,
    limiter: &Semaphore,
    route: ChallengeRoute,
    body: Bytes,
) -> ChallengeAnswer {
    let v = FORMAT_VERSION;
    if let Err(detail) = check_request(route, &body) {
        return ChallengeAnswer::Rejected { v, detail };
    }
    let Ok(_permit) = limiter.try_acquire() else {
        return ChallengeAnswer::Unavailable {
            v,
            detail: "too many challenge calls at once".into(),
        };
    };
    match client
        .post_pb(route.box_path(), &body, MAX_CHALLENGE_ANSWER)
        .await
    {
        Ok((status, answer)) => classify(route, status, &answer),
        Err(ExchangeError::NotSent { detail, .. }) | Err(ExchangeError::Unknown(detail)) => {
            ChallengeAnswer::Unavailable { v, detail }
        }
    }
}
