//! Shared call path: sign with the session, send through [`AwsHttp`], split success from AWS
//! errors. One request per call, never retried here: every attempt that may reach AWS shows up in
//! its logs and must be recordable by the caller (FORMATS §12, §57.1), so retries (including the
//! clock-skew re-sign, [`crate::http::AwsError::is_clock_skew`]) are the caller's decision.

use crate::http::{json_error, xml_error, AwsHttp, AwsResponse, CallError};
use crate::sigv4::{sign, Credentials, Request, Scope};

/// The Roles Anywhere session as box-main holds it (box-attest-seal's login refreshes it).
pub trait Session: Send + Sync {
    /// Current credentials; `None` when there is no valid session (nothing is sent).
    fn credentials(&self) -> Option<Credentials>;
    /// Unix ms to sign with: the enclave clock until the trusted clock has a value, then the
    /// trusted time (FORMATS §47).
    fn signing_time_ms(&self) -> i64;
}

/// Where a service is reached and what it is signed for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub scope: Scope,
}

/// How a service reports errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorFormat {
    Json,
    Xml,
}

/// The parts of a successful reply every result carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyMeta {
    pub request_id: String,
    /// This response's own `Date` (FORMATS §47 "fresh after arrival" is judged per read); `None`
    /// when the header was missing or not an IMF-fixdate.
    pub server_time_ms: Option<i64>,
}

/// Sign and send one request. `Ok` only for 2xx with exactly one request id.
pub async fn call<H: AwsHttp, S: Session>(
    http: &H,
    session: &S,
    endpoint: &Endpoint,
    errors: ErrorFormat,
    mut req: Request,
) -> Result<(AwsResponse, ReplyMeta), CallError> {
    let creds = session.credentials().ok_or_else(|| {
        CallError::Transport(crate::http::TransportError::NotSent(
            "no AWS session".into(),
        ))
    })?;
    req.host = endpoint.host.clone();
    let signed =
        sign(req, &creds, &endpoint.scope, session.signing_time_ms()).map_err(CallError::Sign)?;
    let resp = http.send(signed).await.map_err(CallError::Transport)?;
    finish(resp, errors)
}

/// Send one request **without credentials** (no Authorization, no session token), for public-read
/// objects such as the release log in the operations account. The request is checked by the same
/// path and header rules as a signed one. Only [`crate::s3::PublicS3`] uses this; nothing that writes
/// can reach it.
pub async fn call_anonymous<H: AwsHttp>(
    http: &H,
    endpoint: &Endpoint,
    errors: ErrorFormat,
    mut req: Request,
) -> Result<(AwsResponse, ReplyMeta), CallError> {
    req.host = endpoint.host.clone();
    let unsigned = crate::sigv4::unsigned(req).map_err(CallError::Sign)?;
    let resp = http.send(unsigned).await.map_err(CallError::Transport)?;
    finish(resp, errors)
}

/// Split success from AWS errors: `Ok` only for 2xx with exactly one valid request id.
fn finish(resp: AwsResponse, errors: ErrorFormat) -> Result<(AwsResponse, ReplyMeta), CallError> {
    if !(200..300).contains(&resp.status) {
        return Err(CallError::Aws(match errors {
            ErrorFormat::Json => json_error(&resp),
            ErrorFormat::Xml => xml_error(&resp),
        }));
    }
    let request_id = resp
        .request_id()
        .filter(|r| crate::http::valid_request_id(r))
        .map(str::to_string)
        .ok_or_else(|| CallError::Malformed {
            request_id: None,
            what: "missing or ambiguous request id".into(),
        })?;
    let server_time_ms = resp.header("date").and_then(http_date_ms);
    Ok((
        resp,
        ReplyMeta {
            request_id,
            server_time_ms,
        },
    ))
}

/// Parse an HTTP `Date` in IMF-fixdate form (`Sun, 06 Nov 1994 08:49:37 GMT`, RFC 9110 §5.6.7),
/// the only form AWS sends. Anything else is `None`.
pub fn http_date_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 29
        || &b[3..5] != b", "
        || b[7] != b' '
        || b[11] != b' '
        || b[16] != b' '
        || &b[25..] != b" GMT"
    {
        return None;
    }
    if !["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].contains(&&s[0..3]) {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let t = &s[r];
        t.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| t.parse().ok())
            .flatten()
    };
    let day = num(5..7)?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| *m == &s[8..11])? as u8
        + 1;
    let year = num(12..16)?;
    if b[19] != b':' || b[22] != b':' {
        return None;
    }
    let (h, mi, se) = (num(17..19)?, num(20..22)?, num(23..25)?);
    let date =
        time::Date::from_calendar_date(year as i32, time::Month::try_from(month).ok()?, day as u8)
            .ok()?;
    let t = time::Time::from_hms(h as u8, mi as u8, se as u8).ok()?;
    let dt = time::PrimitiveDateTime::new(date, t).assume_utc();
    // The weekday must match the date.
    if dt.weekday().to_string()[..3] != s[0..3] {
        return None;
    }
    Some(dt.unix_timestamp() * 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_dates() {
        assert_eq!(
            http_date_ms("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777_000)
        );
        assert_eq!(
            http_date_ms("Sun, 30 Aug 2015 12:36:00 GMT"),
            Some(1_440_938_160_000)
        );
        for bad in [
            "Mon, 06 Nov 1994 08:49:37 GMT", // wrong weekday
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "Sun, 31 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 24:49:37 GMT",
            "Sun, +6 Nov 1994 08:49:37 GMT",
            "",
        ] {
            assert_eq!(http_date_ms(bad), None, "{bad}");
        }
    }
}

#[cfg(test)]
mod audit {
    use super::*;
    use crate::audit_fake::*;
    use crate::http::TransportError;

    fn req() -> Request {
        Request {
            method: "POST",
            host: String::new(),
            path: "/".into(),
            query: vec![],
            headers: vec![],
            body: vec![],
            max_response_bytes: 1,
            user_agent: None,
        }
    }

    #[test]
    fn gap_no_session_sends_nothing() {
        let q = Q::bodies(&["{}"]);
        let r = run(call(&q, &Sess(false), &ep("kms"), ErrorFormat::Json, req()));
        assert!(matches!(
            r,
            Err(CallError::Transport(TransportError::NotSent(_)))
        ));
        assert!(q.seen().is_empty());
    }

    #[test]
    fn gap_request_id_shape_enforced_on_2xx() {
        let long = "r".repeat(129);
        for rid in ["", "a b", "a\u{7f}", "é", long.as_str()] {
            let q = Q::new(vec![Ok(resp(200, &[("x-amzn-requestid", rid)], "{}"))]);
            let r = run(call(&q, &Sess(true), &ep("kms"), ErrorFormat::Json, req()));
            assert!(
                matches!(
                    r,
                    Err(CallError::Malformed {
                        request_id: None,
                        ..
                    })
                ),
                "{rid:?}"
            );
        }
        let ok = "r".repeat(128);
        let q = Q::new(vec![Ok(resp(
            200,
            &[("x-amzn-requestid", ok.as_str())],
            "{}",
        ))]);
        assert!(run(call(&q, &Sess(true), &ep("kms"), ErrorFormat::Json, req())).is_ok());
    }

    #[test]
    fn gap_date_missing_or_bad_gives_no_server_time() {
        for h in [
            vec![],
            vec![("date", "Sun, 30 Aug 2015 12:36:00 UTC")],
            vec![
                ("date", "Sun, 30 Aug 2015 12:36:00 GMT"),
                ("Date", "Sun, 30 Aug 2015 12:36:00 GMT"),
            ],
        ] {
            let mut hs = h.clone();
            hs.push(("x-amzn-requestid", "r"));
            let q = Q::new(vec![Ok(resp(200, &hs, "{}"))]);
            let (_, m) = run(call(&q, &Sess(true), &ep("kms"), ErrorFormat::Json, req())).unwrap();
            assert_eq!(m.server_time_ms, None, "{h:?}");
        }
    }

    #[test]
    fn gap_xml_error_format_selected() {
        let q = Q::new(vec![Ok(resp(403, &[], "<ErrorResponse><Error><Code>AccessDenied</Code></Error><RequestId>i</RequestId></ErrorResponse>"))]);
        match run(call(&q, &Sess(true), &ep("iam"), ErrorFormat::Xml, req())) {
            Err(CallError::Aws(e)) => assert_eq!(
                (e.code.as_str(), e.request_id.as_deref()),
                ("AccessDenied", Some("i"))
            ),
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn gap_endpoint_host_overrides_request_host() {
        let q = Q::bodies(&["{}"]);
        let mut r = req();
        r.host = "attacker.example".into();
        run(call(&q, &Sess(true), &ep("kms"), ErrorFormat::Json, r)).unwrap();
        assert_eq!(q.seen()[0].host, "kms.example");
        assert_eq!(hdr(&q.seen()[0], "host"), Some("kms.example"));
    }

    // PROBE: on an AWS error, the request id is only clipped (512 chars, controls dropped), not
    // validated like on 2xx (<=128, graphic). It flows into KmsCallMade.request_id.
    #[test]
    fn want_error_request_id_validated_like_success() {
        let long = "r".repeat(300);
        let q = Q::new(vec![Ok(resp(
            400,
            &[("x-amzn-requestid", long.as_str())],
            "{}",
        ))]);
        match run(call(&q, &Sess(true), &ep("kms"), ErrorFormat::Json, req())) {
            Err(CallError::Aws(e)) => assert!(
                e.request_id.is_none(),
                "{:?}",
                e.request_id.map(|r| r.len())
            ),
            o => panic!("{o:?}"),
        }
    }
}
