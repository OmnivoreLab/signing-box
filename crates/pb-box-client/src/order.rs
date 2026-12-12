//! What PB may send and how the box's answer is read (FORMATS §9, §23.4, §40).

use pb_formats::api::{ApiError, ApiErrorCode};
use pb_formats::canonical::{canonical_bytes, from_slice_checked};
use pb_formats::order::{OrderRequest, OrderResponse};
use pb_formats::FORMAT_VERSION;

/// An OrderRequest is a few hundred bytes; anything this large is not one.
pub const MAX_ORDER_BYTES: usize = 8 * 1024;
/// The box's answers are small (an OrderResponse or an ApiError).
pub const MAX_ANSWER_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestError {
    TooLarge,
    /// Not a pb-formats OrderRequest (unknown or duplicate fields, floats, out-of-range integers…).
    NotAnOrder(String),
    /// Parses, but the bytes are not its canonical form. PB must send canonical bytes so a retry is byte-identical
    /// (FORMATS §40.1).
    NotCanonical,
    UnsupportedVersion,
    /// `request_id` is not a lowercase canonical UUIDv7 (FORMATS §40.2).
    RequestId,
    /// `tenant` or `key_ref` is not 64 lowercase hex.
    Id,
    /// `qty`, `price` or `leverage` is not a decimal string.
    Decimal,
}

impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestError::TooLarge => f.write_str("order body too large"),
            RequestError::NotAnOrder(d) => write!(f, "not an OrderRequest: {d}"),
            RequestError::NotCanonical => f.write_str("order body is not canonical JSON"),
            RequestError::UnsupportedVersion => f.write_str("unsupported v"),
            RequestError::RequestId => {
                f.write_str("request_id is not a lowercase canonical UUIDv7")
            }
            RequestError::Id => f.write_str("tenant or key_ref is not a hash"),
            RequestError::Decimal => f.write_str("qty, price or leverage is not a decimal string"),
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

/// Check PB's request bytes. The sidecar forwards exactly these bytes, never a re-serialisation, so PB's stored
/// bytes and what the box sees are the same on every retry.
pub fn check_request(bytes: &[u8]) -> Result<OrderRequest, RequestError> {
    if bytes.len() > MAX_ORDER_BYTES {
        return Err(RequestError::TooLarge);
    }
    let req: OrderRequest =
        from_slice_checked(bytes).map_err(|e| RequestError::NotAnOrder(format!("{e:?}")))?;
    if req.v != FORMAT_VERSION {
        return Err(RequestError::UnsupportedVersion);
    }
    match canonical_bytes(&req) {
        Ok(c) if c == bytes => {}
        _ => return Err(RequestError::NotCanonical),
    }
    if !is_uuid_v7(&req.request_id) {
        return Err(RequestError::RequestId);
    }
    if !req.tenant.is_valid() || !req.key_ref.is_valid() {
        return Err(RequestError::Id);
    }
    let decimals_ok = req.qty.is_valid()
        && req.price.as_ref().is_none_or(|p| p.is_valid())
        && req.leverage.as_ref().is_none_or(|l| l.is_valid());
    if !decimals_ok {
        return Err(RequestError::Decimal);
    }
    Ok(req)
}

/// The box's answer to one `POST /v1/orders`.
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

/// Read the box's answer for `req`.
pub fn classify(req: &OrderRequest, status: u16, body: &[u8]) -> Result<BoxAnswer, AnswerError> {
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
            if r.request_id != req.request_id {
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

    // FORMATS §1, §9: the cross-language vector is accepted as is.
    #[test]
    fn vector_is_accepted() {
        assert!(check_request(canonical().as_bytes()).is_ok());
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
            assert!(check_request(body.as_bytes()).is_err(), "{bad}");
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
            assert!(check_request(body.as_bytes()).is_err(), "{body}");
        }
        assert_eq!(
            check_request(&vec![b' '; MAX_ORDER_BYTES + 1]),
            Err(RequestError::TooLarge)
        );
    }

    // FORMATS §40.1: a 409 must carry RequestIdConflict; anything else is outside the contract.
    #[test]
    fn conflict_needs_its_code() {
        let req = check_request(canonical().as_bytes()).unwrap();
        let e = |c: &str| format!("{{\"code\":\"{c}\",\"detail\":\"\",\"v\":1}}");
        assert!(matches!(
            classify(&req, 409, e("request_id_conflict").as_bytes()),
            Ok(BoxAnswer::Conflict(_))
        ));
        assert!(classify(&req, 409, e("malformed").as_bytes()).is_err());
        assert!(matches!(
            classify(&req, 503, e("outcome_unknown").as_bytes()),
            Ok(BoxAnswer::Retry(_))
        ));
        assert!(classify(&req, 302, b"").is_err());
    }
}
