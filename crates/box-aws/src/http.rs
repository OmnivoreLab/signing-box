//! The one I/O port: box-main implements [`AwsHttp`] over box-transport (TLS profile per
//! destination, vsock-proxy routes, roots from the image config, the §47 trusted clock fed from
//! every response's `Date`). box-aws builds, signs and parses; it never opens a connection.

use crate::sigv4::SignedRequest;
use std::fmt;
use std::future::Future;

/// A response as received. Header names are lowercase. `headers` must include `date` when AWS
/// sent one (box-main feeds it into the trusted clock); the body is at most the request's
/// `max_response_bytes` (the transport refuses longer bodies before buffering them).
#[derive(Clone, PartialEq, Eq)]
pub struct AwsResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Redacted: bodies can carry credentials (CreateSession) or sealed material; header values may
/// carry tokens.
impl fmt::Debug for AwsResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsResponse")
            .field("status", &self.status)
            .field(
                "header_names",
                &self.headers.iter().map(|(k, _)| k).collect::<Vec<_>>(),
            )
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}
impl AwsResponse {
    /// The single value of a header (case-insensitive name). `None` if absent or repeated.
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut it = self
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name));
        let first = it.next()?;
        if it.next().is_some() {
            return None;
        }
        Some(first.1.as_str())
    }

    /// AWS's request id: `x-amzn-RequestId` (JSON and Query services) or `x-amz-request-id` (S3).
    pub fn request_id(&self) -> Option<&str> {
        self.header("x-amzn-requestid")
            .or_else(|| self.header("x-amz-request-id"))
    }
}

/// The transport failed. `MaybeSent` means the request may have reached AWS (connection broke
/// after the request was written); `NotSent` means it certainly did not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    NotSent(String),
    MaybeSent(String),
    /// The body exceeded `max_response_bytes`; the response was dropped unread. `declared` is the
    /// `Content-Length` the transport refused on, when it had one (box-freshness reports the size
    /// without downloading).
    TooLarge {
        declared: Option<u64>,
    },
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSent(m) => write!(f, "AWS request not sent: {m}"),
            Self::MaybeSent(m) => write!(f, "AWS request may have been sent: {m}"),
            Self::TooLarge { declared: Some(n) } => {
                write!(f, "AWS response larger than allowed ({n} bytes declared)")
            }
            Self::TooLarge { declared: None } => write!(f, "AWS response larger than allowed"),
        }
    }
}

impl std::error::Error for TransportError {}

/// Sends one signed request and returns AWS's response, whatever its status.
///
/// Implementations must send each request **at most once**: no retries, no reconnect-and-resend,
/// no redirects. Every attempt that may reach AWS is a CloudTrail event the caller must be able to
/// record (FORMATS §61.10); a silent resend duplicates the client nonce and halts the box. Return
/// `NotSent` only when nothing was written to the connection.
pub trait AwsHttp: Send + Sync {
    fn send(
        &self,
        req: SignedRequest,
    ) -> impl Future<Output = Result<AwsResponse, TransportError>> + Send;
}

/// An error AWS answered with: status, request id and error code (namespace and `:...` suffix
/// stripped, e.g. `InvalidCiphertextException`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwsError {
    pub status: u16,
    pub request_id: Option<String>,
    pub code: String,
    pub message: String,
}

impl AwsError {
    /// True when AWS refused the request for the signing time. box-main then re-signs once with
    /// the `Date` of this response (which its AwsHttp already fed into the trusted clock).
    pub fn is_clock_skew(&self) -> bool {
        match self.code.as_str() {
            "RequestTimeTooSkewed" | "RequestExpired" => true,
            // KMS/JSON services and IAM/Query services report skew as a signature failure.
            "InvalidSignatureException" | "SignatureDoesNotMatch" => {
                self.message.contains("Signature expired")
                    || self.message.contains("Signature not yet current")
            }
            _ => false,
        }
    }
}

impl fmt::Display for AwsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AWS {} {} (request {})",
            self.status,
            self.code,
            self.request_id.as_deref().unwrap_or("-")
        )
    }
}

/// `com.amazonaws.kms#NotFoundException` / `NotFoundException:http://...` → `NotFoundException`.
pub fn bare_code(raw: &str) -> String {
    let s = raw.rsplit('#').next().unwrap_or(raw);
    s.split(':').next().unwrap_or(s).trim().to_string()
}

const MAX_ERROR_TEXT: usize = 512;

/// An AWS request id as the box accepts it: 1..=128 printable ASCII bytes, no spaces. Anything
/// else is treated as no request id (so a call answered with junk is MaybeReached and never a
/// FORMATS §53.8 skip).
pub fn valid_request_id(r: &str) -> bool {
    !r.is_empty() && r.len() <= 128 && r.bytes().all(|b| b.is_ascii_graphic())
}

fn clip(s: &str) -> String {
    let mut out: String = s
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_ERROR_TEXT)
        .collect();
    out.shrink_to_fit();
    out
}

/// Parse a JSON 1.0/1.1 error (KMS, Roles Anywhere): code from `x-amzn-ErrorType`, else `__type`
/// (or `code`), message from `message`/`Message`.
pub fn json_error(resp: &AwsResponse) -> AwsError {
    let v: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    let raw = resp
        .header("x-amzn-errortype")
        .map(str::to_string)
        .or_else(|| v.get("__type").and_then(|t| t.as_str()).map(str::to_string))
        .or_else(|| v.get("code").and_then(|t| t.as_str()).map(str::to_string))
        .unwrap_or_else(|| format!("Http{}", resp.status));
    let message = v
        .get("message")
        .or_else(|| v.get("Message"))
        .and_then(|m| m.as_str())
        .unwrap_or("");
    AwsError {
        status: resp.status,
        request_id: resp
            .request_id()
            .filter(|r| valid_request_id(r))
            .map(str::to_string),
        code: clip(&bare_code(&raw)),
        message: clip(message),
    }
}

/// The text of the first `<tag>…</tag>` (no attributes, no nesting) in an XML body.
pub(crate) fn xml_text<'a>(body: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = body.find(&open)? + open.len();
    let end = body[start..].find(&close)? + start;
    Some(&body[start..end])
}

/// Parse an XML error (S3, IAM/STS Query): `<Code>`, `<Message>`, `<RequestId>`.
pub fn xml_error(resp: &AwsResponse) -> AwsError {
    let body = std::str::from_utf8(&resp.body).unwrap_or("");
    let code = xml_text(body, "Code")
        .map(bare_code)
        .unwrap_or_else(|| format!("Http{}", resp.status));
    let rid = resp.request_id().or_else(|| xml_text(body, "RequestId"));
    AwsError {
        status: resp.status,
        request_id: rid.filter(|r| valid_request_id(r)).map(str::to_string),
        code: clip(&code),
        message: clip(xml_text(body, "Message").unwrap_or("")),
    }
}

/// What a call failed with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// Signing failed locally; nothing was sent.
    Sign(crate::sigv4::SignError),
    Transport(TransportError),
    /// AWS answered with an error.
    Aws(AwsError),
    /// AWS answered 2xx but the body was not what the API promises (request id kept for records).
    Malformed {
        request_id: Option<String>,
        what: String,
    },
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sign(e) => write!(f, "{e}"),
            Self::Transport(e) => write!(f, "{e}"),
            Self::Aws(e) => write!(f, "{e}"),
            Self::Malformed { request_id, what } => {
                write!(
                    f,
                    "malformed AWS response ({what}), request {}",
                    request_id.as_deref().unwrap_or("-")
                )
            }
        }
    }
}

impl std::error::Error for CallError {}

impl CallError {
    /// AWS's request id when AWS answered (for KmsCall records).
    pub fn request_id(&self) -> Option<&str> {
        match self {
            Self::Aws(e) => e.request_id.as_deref(),
            Self::Malformed { request_id, .. } => request_id.as_deref(),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16, headers: &[(&str, &str)], body: &str) -> AwsResponse {
        AwsResponse {
            status,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
                .collect(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn json_errors() {
        let r = resp(
            400,
            &[("x-amzn-RequestId", "rid-1")],
            r#"{"__type":"com.amazonaws.kms#InvalidCiphertextException","message":"bad"}"#,
        );
        let e = json_error(&r);
        assert_eq!(
            (e.code.as_str(), e.request_id.as_deref(), e.message.as_str()),
            ("InvalidCiphertextException", Some("rid-1"), "bad")
        );
        let r = resp(
            400,
            &[(
                "x-amzn-ErrorType",
                "AccessDeniedException:http://internal.amazon.com/",
            )],
            "{}",
        );
        assert_eq!(json_error(&r).code, "AccessDeniedException");
        let r = resp(503, &[], "<html>");
        assert_eq!(json_error(&r).code, "Http503");
    }

    #[test]
    fn xml_errors() {
        let r = resp(
            403,
            &[("x-amz-request-id", "s3rid")],
            "<?xml version=\"1.0\"?><Error><Code>RequestTimeTooSkewed</Code><Message>The difference between the request time and the current time is too large.</Message></Error>",
        );
        let e = xml_error(&r);
        assert_eq!(
            (e.code.as_str(), e.request_id.as_deref()),
            ("RequestTimeTooSkewed", Some("s3rid"))
        );
        assert!(e.is_clock_skew());
        let iam = resp(403, &[], "<ErrorResponse><Error><Code>AccessDenied</Code><Message>no</Message></Error><RequestId>iam-1</RequestId></ErrorResponse>");
        let e = xml_error(&iam);
        assert_eq!(
            (e.code.as_str(), e.request_id.as_deref()),
            ("AccessDenied", Some("iam-1"))
        );
        assert!(!e.is_clock_skew());
    }

    #[test]
    fn clock_skew_detection() {
        let e = |code: &str, msg: &str| AwsError {
            status: 400,
            request_id: None,
            code: code.into(),
            message: msg.into(),
        };
        assert!(e(
            "InvalidSignatureException",
            "Signature expired: 20150830T123600Z is now earlier than 20150830T124600Z"
        )
        .is_clock_skew());
        assert!(e(
            "InvalidSignatureException",
            "Signature not yet current: x is still later than y"
        )
        .is_clock_skew());
        assert!(e("RequestExpired", "").is_clock_skew());
        assert!(!e(
            "InvalidSignatureException",
            "The request signature we calculated does not match"
        )
        .is_clock_skew());
        assert!(!e("AccessDeniedException", "Signature expired").is_clock_skew());
    }

    #[test]
    fn header_rules() {
        let r = resp(200, &[("Date", "a"), ("x-amzn-RequestId", "r")], "");
        assert_eq!(r.header("date"), Some("a"));
        let dup = resp(
            200,
            &[("x-amzn-RequestId", "r1"), ("X-Amzn-RequestId", "r2")],
            "",
        );
        assert_eq!(
            dup.request_id(),
            None,
            "ambiguous request id is not trusted"
        );
        let long = resp(
            400,
            &[],
            &format!(r#"{{"__type":"X","message":"{}\u0007"}}"#, "m".repeat(2000)),
        );
        let e = json_error(&long);
        assert_eq!(e.message.len(), MAX_ERROR_TEXT);
    }
}

#[cfg(test)]
mod redaction_tests {
    use super::*;
    use crate::sigv4::{sign, Credentials, Request, Scope};
    use zeroize::Zeroizing;

    // Debug never prints secrets (token, authorization, bodies).
    #[test]
    fn debug_is_redacted() {
        let creds = Credentials {
            access_key_id: "ASIAKEY".into(),
            secret_access_key: Zeroizing::new("SECRETKEY".into()),
            session_token: Some(Zeroizing::new("SESSIONTOKEN".into())),
        };
        let req = Request {
            method: "POST",
            host: "kms.example".into(),
            path: "/".into(),
            query: vec![],
            headers: vec![],
            body: b"BODYSECRET".to_vec(),
            max_response_bytes: 1,
            user_agent: None,
        };
        let scope = Scope {
            region: "eu-central-1".into(),
            service: "kms".into(),
        };
        let sig = crate::sigv4::signature(&req, &creds, &scope, 1_440_938_160_000).unwrap();
        let signed = sign(req, &creds, &scope, 1_440_938_160_000).unwrap();
        let resp = AwsResponse {
            status: 201,
            headers: vec![("x-secret".into(), "HEADERSECRET".into())],
            body: br#"{"secretAccessKey":"RESPSECRET"}"#.to_vec(),
        };
        let all = format!("{creds:?} {sig:?} {signed:?} {resp:?}");
        for s in [
            "SECRETKEY",
            "SESSIONTOKEN",
            "BODYSECRET",
            "Signature=",
            "HEADERSECRET",
            "RESPSECRET",
        ] {
            assert!(!all.contains(s), "{s} leaked: {all}");
        }
        assert!(all.contains("x-amz-security-token") && all.contains("body_len"));
    }
}
