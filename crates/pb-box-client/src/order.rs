//! What PB may send and how the box's answer is read (FORMATS §9, §23.4, §40).

use bytes::Bytes;
use pb_formats::api::{ApiError, ApiErrorCode};
use pb_formats::canonical::{canonical_bytes, from_slice_checked};
use pb_formats::order::{AmendRequest, CancelRequest, OrderRequest, OrderResponse};
use pb_formats::FORMAT_VERSION;
use serde::de::DeserializeOwned;
use serde::Serialize;

/// An order, a cancel or an amend is a few hundred bytes; anything this large is not one.
pub const MAX_ORDER_BYTES: usize = 8 * 1024;
/// The box's answers are small (an OrderResponse or an ApiError).
pub const MAX_ANSWER_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestError {
    TooLarge,
    /// Not the route's pb-formats type, `what` (unknown or duplicate fields, floats, out-of-range integers…).
    Parse {
        what: &'static str,
        detail: String,
    },
    /// An optional field is sent as null. It must be left out: one order has only one canonical form.
    ExplicitNull(String),
    /// `change` in a new order. Cancels and amends have their own routes.
    Change,
    /// Parses, but the bytes are not its canonical form. PB must send canonical bytes so a retry is byte-identical
    /// (FORMATS §40.1).
    NotCanonical,
    UnsupportedVersion,
    /// `request_id` is not a lowercase canonical UUIDv7 (FORMATS §40.2).
    RequestId,
    /// `tenant` or `key_ref` is not 64 lowercase hex.
    Id,
    /// A size, a price or the leverage is not a decimal string.
    Decimal,
}

impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestError::TooLarge => f.write_str("order body too large"),
            RequestError::Parse { what, detail } => write!(f, "not a valid {what}: {detail}"),
            RequestError::ExplicitNull(field) => {
                write!(f, "{field} is null: leave an optional field out instead")
            }
            RequestError::Change => f.write_str("change is not part of a new order"),
            RequestError::NotCanonical => f.write_str("order body is not canonical JSON"),
            RequestError::UnsupportedVersion => f.write_str("unsupported v"),
            RequestError::RequestId => {
                f.write_str("request_id is not a lowercase canonical UUIDv7")
            }
            RequestError::Id => f.write_str("tenant or key_ref is not a hash"),
            RequestError::Decimal => {
                f.write_str("a size, price or leverage is not a decimal string")
            }
        }
    }
}

/// Lowercase canonical UUID, version 7, RFC 9562 variant (`10xx`).
pub fn is_uuid_v7(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, c) in b.iter().enumerate() {
        let dash = matches!(i, 8 | 13 | 18 | 23);
        if dash != (*c == b'-') {
            return false;
        }
        if !dash && !matches!(c, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    b[14] == b'7' && matches!(b[19], b'8' | b'9' | b'a' | b'b')
}

/// The time in a UUIDv7, Unix ms; None for anything [`is_uuid_v7`] refuses.
pub fn uuid_v7_millis(s: &str) -> Option<i64> {
    if !is_uuid_v7(s) {
        return None;
    }
    i64::from_str_radix(&format!("{}{}", &s[..8], &s[9..13]), 16).ok()
}

/// The request id of a body that may fail every other check.
pub fn request_id_of(bytes: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let id = v.get("request_id")?.as_str()?;
    is_uuid_v7(id).then(|| id.to_owned())
}

/// The order routes: the same path on the sidecar's socket and on the box's PB listener, one body type each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderRoute {
    /// [`OrderRequest`]
    New,
    /// [`CancelRequest`]
    Cancel,
    /// [`AmendRequest`]
    Amend,
}

impl OrderRoute {
    pub const ALL: [OrderRoute; 3] = [Self::New, Self::Cancel, Self::Amend];

    pub fn path(self) -> &'static str {
        match self {
            Self::New => "/v1/orders",
            Self::Cancel => "/v1/orders/cancel",
            Self::Amend => "/v1/orders/amend",
        }
    }

    pub fn from_path(path: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.path() == path)
    }
}

/// A request that passed [`check_request`]. It keeps the route it was checked for and PB's exact bytes together, so
/// the bytes can't go out on another path.
#[derive(Clone, PartialEq, Eq)]
pub struct CheckedRequest {
    route: OrderRoute,
    request_id: String,
    bytes: Bytes,
}

impl CheckedRequest {
    pub fn route(&self) -> OrderRoute {
        self.route
    }
    pub fn request_id(&self) -> &str {
        &self.request_id
    }
    /// Exactly what PB sent.
    pub fn bytes(&self) -> &Bytes {
        &self.bytes
    }
}

/// Never the body.
impl std::fmt::Debug for CheckedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedRequest")
            .field("route", &self.route)
            .field("request_id", &self.request_id)
            .finish_non_exhaustive()
    }
}

/// Parse `bytes` as `T` (`what` names it) and require them to be its canonical form.
fn parse_canonical<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
    what: &'static str,
) -> Result<T, RequestError> {
    let req: T = from_slice_checked(bytes).map_err(|e| RequestError::Parse {
        what,
        detail: format!("{e:?}"),
    })?;
    if matches!(canonical_bytes(&req), Ok(c) if c == bytes) {
        return Ok(req);
    }
    Err(match explicit_null(&req, bytes) {
        Some(field) => RequestError::ExplicitNull(field),
        None => RequestError::NotCanonical,
    })
}

/// A field sent as null although the canonical form leaves it out. The name is a field of `T`: `T` refuses others.
fn explicit_null<T: Serialize>(req: &T, bytes: &[u8]) -> Option<String> {
    let sent: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let canonical = serde_json::to_value(req).ok()?;
    sent.as_object()?
        .iter()
        .find(|(k, v)| v.is_null() && canonical.get(k.as_str()).is_none())
        .map(|(k, _)| k.clone())
}

/// Check PB's request bytes for `route`. The sidecar forwards exactly these bytes, never a re-serialisation, so PB's
/// stored bytes and what the box sees are the same on every retry.
pub fn check_request(route: OrderRoute, bytes: Bytes) -> Result<CheckedRequest, RequestError> {
    if bytes.len() > MAX_ORDER_BYTES {
        return Err(RequestError::TooLarge);
    }
    // A cancel and an amend are checked as the order the box makes of them.
    let req: OrderRequest = match route {
        OrderRoute::New => {
            let req: OrderRequest = parse_canonical(&bytes, "OrderRequest")?;
            if req.change.is_some() {
                return Err(RequestError::Change);
            }
            req
        }
        OrderRoute::Cancel => parse_canonical::<CancelRequest>(&bytes, "CancelRequest")?.into(),
        OrderRoute::Amend => parse_canonical::<AmendRequest>(&bytes, "AmendRequest")?.into(),
    };
    if req.v != FORMAT_VERSION {
        return Err(RequestError::UnsupportedVersion);
    }
    if !is_uuid_v7(&req.request_id) {
        return Err(RequestError::RequestId);
    }
    if !req.tenant.is_valid() || !req.key_ref.is_valid() {
        return Err(RequestError::Id);
    }
    let decimals_ok = req.qty.is_valid()
        && [
            req.price.as_ref(),
            req.leverage.as_ref(),
            req.trigger.as_ref().map(|t| &t.price),
            req.take_profit.as_ref(),
            req.stop_loss.as_ref(),
        ]
        .into_iter()
        .flatten()
        .all(|d| d.is_valid());
    if !decimals_ok {
        return Err(RequestError::Decimal);
    }
    Ok(CheckedRequest {
        route,
        request_id: req.request_id,
        bytes,
    })
}

/// The box's answer to one request on an [`OrderRoute`].
#[derive(Debug, Clone, PartialEq)]
pub enum BoxAnswer {
    /// HTTP 200: sent or refused (a decided outcome).
    Decided(OrderResponse),
    /// HTTP 400: the box found the request malformed. Nothing was done.
    Malformed(ApiError),
    /// HTTP 409 `RequestIdConflict`: this request_id was used with another body. Nothing was done.
    Conflict(ApiError),
    /// HTTP 503: starting, a dependency is unreachable, or `OutcomeUnknown`. Retry the SAME bytes (FORMATS §23.4).
    Retry(ApiError),
}

/// An HTTP answer that is not one the contract allows. The order may still be live: PB retries the same bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerError(pub String);

fn api_error(body: &[u8]) -> Result<ApiError, AnswerError> {
    let e: ApiError =
        from_slice_checked(body).map_err(|e| AnswerError(format!("ApiError: {e:?}")))?;
    if e.v != FORMAT_VERSION {
        return Err(AnswerError("ApiError: unsupported v".into()));
    }
    Ok(e)
}

/// Read the box's answer to the request with this `request_id`.
pub fn classify(request_id: &str, status: u16, body: &[u8]) -> Result<BoxAnswer, AnswerError> {
    if body.len() > MAX_ANSWER_BYTES {
        return Err(AnswerError("answer too large".into()));
    }
    match status {
        200 => {
            let r: OrderResponse = from_slice_checked(body)
                .map_err(|e| AnswerError(format!("OrderResponse: {e:?}")))?;
            if r.v != FORMAT_VERSION {
                return Err(AnswerError("OrderResponse: unsupported v".into()));
            }
            if r.request_id != request_id {
                return Err(AnswerError("OrderResponse: request_id differs".into()));
            }
            if !r.record_hash.is_valid() {
                return Err(AnswerError(
                    "OrderResponse: record_hash is not a hash".into(),
                ));
            }
            Ok(BoxAnswer::Decided(r))
        }
        400 => Ok(BoxAnswer::Malformed(api_error(body)?)),
        409 => {
            let e = api_error(body)?;
            if e.code != ApiErrorCode::RequestIdConflict {
                return Err(AnswerError(format!("409 with code {:?}", e.code)));
            }
            Ok(BoxAnswer::Conflict(e))
        }
        503 => Ok(BoxAnswer::Retry(api_error(body)?)),
        s => Err(AnswerError(format!("unexpected HTTP status {s}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTOR: &str = include_str!("../../pb-formats/vectors/order.request.json");

    fn canonical() -> String {
        let v: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
        v["canonical"].as_str().unwrap().to_owned()
    }

    fn check(route: OrderRoute, body: &str) -> Result<CheckedRequest, RequestError> {
        check_request(route, Bytes::from(body.to_owned()))
    }

    // FORMATS §1, §9: the cross-language vector is accepted as is.
    #[test]
    fn vector_is_accepted() {
        assert!(check(OrderRoute::New, &canonical()).is_ok());
    }

    // FORMATS §40.2: request_id is a lowercase canonical UUIDv7.
    #[test]
    fn request_id_must_be_lowercase_uuid_v7() {
        assert!(is_uuid_v7("019afc3e-0000-7000-8000-000000000001"));
        for bad in [
            "019afc3e-0000-4000-8000-000000000001", // v4
            "019AFC3E-0000-7000-8000-000000000001", // uppercase
            "019afc3e-0000-7000-c000-000000000001", // wrong variant
            "019afc3e000070008000000000000001",     // no dashes
            "019afc3e-0000-7000-8000-00000000001",  // short
        ] {
            assert!(!is_uuid_v7(bad), "{bad}");
            let body = canonical().replace("019afc3e-0000-7000-8000-000000000001", bad);
            assert!(check(OrderRoute::New, &body).is_err(), "{bad}");
        }
    }

    // FORMATS §1, §11, §40.1: non-canonical, unknown or duplicate fields, floats and wrong v never leave.
    #[test]
    fn malformed_bodies_are_refused() {
        let c = canonical();
        let cases = [
            c.replacen('{', "{ ", 1),
            c.replace("\"v\":1}", "\"v\":1,\"x\":1}"),
            c.replace("\"v\":1}", "\"v\":1,\"v\":1}"),
            c.replace(
                "\"rulebook_version_seen\":14",
                "\"rulebook_version_seen\":14.0",
            ),
            c.replace("\"v\":1}", "\"v\":2}"),
            c.replace("\"qty\":\"0.01\"", "\"qty\":\"1e3\""),
            c.replace("\"tenant\":\"f7", "\"tenant\":\"F7"),
        ];
        for body in cases {
            assert!(check(OrderRoute::New, &body).is_err(), "{body}");
        }
        assert_eq!(
            check_request(OrderRoute::New, vec![b' '; MAX_ORDER_BYTES + 1].into()),
            Err(RequestError::TooLarge)
        );
    }

    // FORMATS §40.1: a 409 must carry RequestIdConflict; anything else is outside the contract.
    #[test]
    fn conflict_needs_its_code() {
        let req = check(OrderRoute::New, &canonical()).unwrap();
        let e = |c: &str| format!("{{\"code\":\"{c}\",\"detail\":\"\",\"v\":1}}");
        assert!(matches!(
            classify(req.request_id(), 409, e("request_id_conflict").as_bytes()),
            Ok(BoxAnswer::Conflict(_))
        ));
        assert!(classify(req.request_id(), 409, e("malformed").as_bytes()).is_err());
        assert!(matches!(
            classify(req.request_id(), 503, e("outcome_unknown").as_bytes()),
            Ok(BoxAnswer::Retry(_))
        ));
        assert!(classify(req.request_id(), 302, b"").is_err());
    }

    const IDS: &str =
        r#""key_ref":"da824329568320eb7302c062a808a05696cb80ddc5698150c339f74786963e06""#;
    const TENANT: &str = "f7d7cb21efa5de782d04163df2e574050adec2e331712280143cb06f08239933";

    fn cancel() -> String {
        format!(
            r#"{{"exchange":"bybit","exchange_order_id":"ex-1",{IDS},"kind":"order","request_id":"019afc3e-0000-7000-8000-000000000002","rulebook_version_seen":14,"symbol":"linear:BTCUSDT","tenant":"{TENANT}","v":1}}"#
        )
    }

    fn amend() -> String {
        format!(
            r#"{{"exchange":"bybit","exchange_order_id":"ex-1",{IDS},"kind":"order","price":"64000","qty":"0.02","request_id":"019afc3e-0000-7000-8000-000000000003","rulebook_version_seen":14,"symbol":"linear:BTCUSDT","tenant":"{TENANT}","v":1}}"#
        )
    }

    /// `canonical()` with one more field, still in canonical key order.
    fn order_with(field: &str, value: &str) -> String {
        let mut v: serde_json::Value = serde_json::from_str(&canonical()).unwrap();
        v[field] = serde_json::from_str(value).unwrap();
        String::from_utf8(canonical_bytes(&v).unwrap()).unwrap()
    }

    #[test]
    fn routes_are_exact_paths() {
        for r in OrderRoute::ALL {
            assert_eq!(OrderRoute::from_path(r.path()), Some(r));
        }
        for p in [
            "/v1/orders/",
            "/v1/orders/cancel/",
            "/v1/orders/Cancel",
            "/v1/orders/x",
            "/v1/cancel",
        ] {
            assert_eq!(OrderRoute::from_path(p), None, "{p}");
        }
    }

    #[test]
    fn each_route_takes_only_its_own_type() {
        let bodies = [
            (OrderRoute::New, canonical()),
            (OrderRoute::Cancel, cancel()),
            (OrderRoute::Amend, amend()),
        ];
        for (own, body) in &bodies {
            for route in OrderRoute::ALL {
                let r = check(route, body);
                if route == *own {
                    let r = r.unwrap();
                    assert_eq!(r.route(), route);
                    assert_eq!(r.bytes().as_ref(), body.as_bytes());
                } else {
                    assert!(
                        matches!(r, Err(RequestError::Parse { .. })),
                        "{own:?} body on {route:?}: {r:?}"
                    );
                }
            }
        }
    }

    // A cancel and an amend pass the same checks as an order.
    #[test]
    fn malformed_cancels_and_amends_are_refused() {
        for (route, c) in [(OrderRoute::Cancel, cancel()), (OrderRoute::Amend, amend())] {
            let parse = |body: String| {
                let r = check(route, &body);
                assert!(
                    matches!(r, Err(RequestError::Parse { .. })),
                    "{body}: {r:?}"
                );
            };
            parse(c.replace("\"v\":1}", "\"v\":1,\"x\":1}"));
            parse(c.replace("\"v\":1}", "\"v\":1,\"v\":1}"));
            parse(c.replace("_seen\":14", "_seen\":14.0"));
            parse(c.replace("\"kind\":\"order\",", ""));
            parse(c.replace("\"exchange_order_id\":\"ex-1\",", ""));
            for (body, want) in [
                (c.replacen('{', "{ ", 1), RequestError::NotCanonical),
                (
                    c.replace("\"v\":1}", "\"v\":2}"),
                    RequestError::UnsupportedVersion,
                ),
                (
                    c.replace("-7000-8000-", "-4000-8000-"),
                    RequestError::RequestId,
                ),
                (
                    c.replace("\"tenant\":\"f7", "\"tenant\":\"F7"),
                    RequestError::Id,
                ),
                (
                    c.replace("\"key_ref\":\"da", "\"key_ref\":\"DA"),
                    RequestError::Id,
                ),
                (" ".repeat(MAX_ORDER_BYTES + 1), RequestError::TooLarge),
            ] {
                assert_eq!(check(route, &body), Err(want), "{body}");
            }
        }
        for (from, to) in [
            ("\"qty\":\"0.02\"", "\"qty\":\"1e3\""),
            ("\"price\":\"64000\"", "\"price\":\"\""),
        ] {
            assert_eq!(
                check(OrderRoute::Amend, &amend().replace(from, to)),
                Err(RequestError::Decimal),
                "{to}"
            );
        }
    }

    // One order has one canonical form: an optional field without a value is left out, never null.
    #[test]
    fn an_explicit_null_is_refused_by_name() {
        for field in [
            "time_in_force",
            "margin_mode",
            "trigger",
            "take_profit",
            "stop_loss",
            "change",
        ] {
            let e = check(OrderRoute::New, &order_with(field, "null")).unwrap_err();
            assert_eq!(e, RequestError::ExplicitNull(field.into()));
            assert_eq!(
                e.to_string(),
                format!("{field} is null: leave an optional field out instead")
            );
        }
        // The two fields every order carries stay null when they have no value, and can't be left out.
        assert!(check(OrderRoute::New, &order_with("price", "null")).is_ok());
        assert_eq!(
            check(
                OrderRoute::New,
                &canonical().replace("\"leverage\":null,", "")
            ),
            Err(RequestError::NotCanonical)
        );
    }

    #[test]
    fn optional_fields_are_accepted_and_their_decimals_checked() {
        for (field, good, bad) in [
            ("take_profit", r#""70000""#, r#""7e4""#),
            ("stop_loss", r#""60000""#, r#""""#),
            (
                "trigger",
                r#"{"direction":null,"price":"65000"}"#,
                r#"{"direction":"up","price":"x"}"#,
            ),
        ] {
            assert!(
                check(OrderRoute::New, &order_with(field, good)).is_ok(),
                "{field}"
            );
            assert_eq!(
                check(OrderRoute::New, &order_with(field, bad)),
                Err(RequestError::Decimal),
                "{field}"
            );
        }
        for (field, value) in [
            ("time_in_force", r#""post_only""#),
            ("margin_mode", r#""cross""#),
        ] {
            assert!(
                check(OrderRoute::New, &order_with(field, value)).is_ok(),
                "{field}"
            );
        }
    }

    #[test]
    fn change_is_refused_in_a_new_order() {
        for action in ["cancel", "amend"] {
            let change =
                format!(r#"{{"action":"{action}","exchange_order_id":"ex-1","kind":"order"}}"#);
            assert_eq!(
                check(OrderRoute::New, &order_with("change", &change)),
                Err(RequestError::Change)
            );
        }
    }

    #[test]
    fn debug_never_shows_the_body() {
        let r = check(OrderRoute::Amend, &amend()).unwrap();
        let d = format!("{r:?}");
        assert!(!d.contains("BTCUSDT") && !d.contains(TENANT), "{d}");
    }
}
