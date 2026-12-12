//! AWS Signature Version 4 (AWS4-HMAC-SHA256) with temporary credentials.
//!
//! Strict by design: request paths may contain only RFC 3986 unreserved characters and `/`, so the
//! canonical path equals the path (single and double URI encoding coincide; every path the box
//! sends - KMS `/`, Roles Anywhere `/profile/<uuid>`, S3 keys like `sealed/<pcr0>/box-keys-0001.json`
//! - is of that form). Header names must be unique; values must not contain CR or LF.
//!
//! The signing time is a parameter: box-main signs with the enclave clock until its trusted clock
//! has a value, then with the trusted time (FORMATS §47); see [`crate::http::AwsError::is_clock_skew`].

use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::hmac;
use std::fmt;
use time::OffsetDateTime;
use zeroize::Zeroizing;

pub const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// Temporary credentials from the Roles Anywhere session (never logged; Debug is redacted).
#[derive(Clone)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &self.access_key_id)
            .finish_non_exhaustive()
    }
}

/// The region and service a request is signed for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub region: String,
    pub service: String,
}

/// An unsigned request. `path` must start with `/` and contain only unreserved characters and `/`;
/// query parameters are given unencoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: &'static str,
    pub host: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Largest response body box-main's transport may accept for this request.
    pub max_response_bytes: usize,
    /// Sent as `user-agent` and NOT signed (a rewrite on the way would otherwise break the
    /// signature). KMS calls carry the watcher's client nonce here (FORMATS §61).
    pub user_agent: Option<String>,
}

/// A signed request, ready for [`crate::http::AwsHttp::send`]. `headers` include `host`,
/// `x-amz-date`, `x-amz-security-token` (when present), `x-amz-content-sha256` (S3) and
/// `authorization`. `path_and_query` is what goes on the request line.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedRequest {
    pub method: &'static str,
    pub host: String,
    pub path_and_query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub max_response_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    Path(String),
    Header(String),
    Clock,
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sigv4: {self:?}")
    }
}

impl std::error::Error for SignError {}

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

/// Redacted: header values (authorization, session token) and the body never print.
impl fmt::Debug for SignedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedRequest")
            .field("method", &self.method)
            .field("host", &self.host)
            .field("path_and_query", &self.path_and_query)
            .field(
                "header_names",
                &self.headers.iter().map(|(k, _)| k).collect::<Vec<_>>(),
            )
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// Redacted: the canonical request carries the session token.
impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signature")
            .field("signed_headers", &self.signed_headers)
            .finish_non_exhaustive()
    }
}
/// RFC 3986 percent-encoding of everything but unreserved characters (uppercase hex), as SigV4
/// requires for query names and values.
pub fn uri_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if unreserved(b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hex_sha256(data: &[u8]) -> String {
    hex::encode(digest(&SHA256, data).as_ref())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
        .as_ref()
        .to_vec()
}

/// `YYYYMMDDTHHMMSSZ` and `YYYYMMDD` for a time in Unix milliseconds.
pub fn amz_date(ms: i64) -> Result<(String, String), SignError> {
    let t =
        OffsetDateTime::from_unix_timestamp(ms.div_euclid(1000)).map_err(|_| SignError::Clock)?;
    let d = format!("{:04}{:02}{:02}", t.year(), u8::from(t.month()), t.day());
    Ok((
        format!("{d}T{:02}{:02}{:02}Z", t.hour(), t.minute(), t.second()),
        d,
    ))
}

/// Canonical header value: trimmed, inner runs of spaces collapsed to one.
fn canonical_value(v: &str) -> String {
    v.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The pieces of a signature, exposed for tests against AWS's SigV4 test suite.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    pub canonical_request: String,
    pub string_to_sign: String,
    pub signed_headers: String,
    pub signature: String,
}

fn check_path(path: &str) -> Result<(), SignError> {
    if !path.starts_with('/')
        || path.contains("//")
        || !path.bytes().all(|b| b == b'/' || unreserved(b))
    {
        return Err(SignError::Path(format!(
            "path must be '/' plus unreserved characters: {path:?}"
        )));
    }
    if path.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(SignError::Path("dot segments are not allowed".into()));
    }
    Ok(())
}

struct Computed {
    headers: Vec<(String, String)>,
    sig: Signature,
    authorization: String,
    path_and_query: String,
}

/// Compute the signature for `req` plus the headers SigV4 adds. Returns the final header list
/// (lowercase names, sorted) and the signature pieces.
fn compute(
    req: &Request,
    creds: &Credentials,
    scope: &Scope,
    signing_time_ms: i64,
) -> Result<Computed, SignError> {
    check_path(&req.path)?;
    let (amz, date) = amz_date(signing_time_ms)?;
    let payload_hash = hex_sha256(&req.body);

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut push = |name: &str, value: &str| -> Result<(), SignError> {
        let n = name.to_ascii_lowercase();
        if n.is_empty() || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(SignError::Header(format!("bad header name {name:?}")));
        }
        if value.chars().any(char::is_control) {
            return Err(SignError::Header(format!(
                "control character in header {name:?}"
            )));
        }
        if headers.iter().any(|(k, _)| *k == n) {
            return Err(SignError::Header(format!("duplicate header {n:?}")));
        }
        headers.push((n, canonical_value(value)));
        Ok(())
    };
    for (k, v) in &req.headers {
        let lk = k.to_ascii_lowercase();
        if matches!(
            lk.as_str(),
            "host"
                | "x-amz-date"
                | "x-amz-security-token"
                | "authorization"
                | "x-amz-content-sha256"
                | "user-agent"
        ) {
            return Err(SignError::Header(format!("{lk} is set by the signer")));
        }
        push(k, v)?;
    }
    push("host", &req.host)?;
    push("x-amz-date", &amz)?;
    if let Some(t) = &creds.session_token {
        push("x-amz-security-token", t)?;
    }
    if scope.service == "s3" {
        push("x-amz-content-sha256", &payload_hash)?;
    }
    headers.sort();

    let mut q: Vec<(String, String)> = req
        .query
        .iter()
        .map(|(k, v)| (uri_encode(k), uri_encode(v)))
        .collect();
    q.sort();
    let canonical_query = q
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = headers
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_request = format!(
        "{}\n{}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        req.method, req.path
    );
    let credential_scope = format!("{date}/{}/{}/aws4_request", scope.region, scope.service);
    let string_to_sign = format!(
        "{ALGORITHM}\n{amz}\n{credential_scope}\n{}",
        hex_sha256(canonical_request.as_bytes())
    );

    let k_secret = Zeroizing::new(format!("AWS4{}", creds.secret_access_key.as_str()));
    let k_date = Zeroizing::new(hmac_sha256(k_secret.as_bytes(), date.as_bytes()));
    let k_region = Zeroizing::new(hmac_sha256(&k_date, scope.region.as_bytes()));
    let k_service = Zeroizing::new(hmac_sha256(&k_region, scope.service.as_bytes()));
    let k_signing = Zeroizing::new(hmac_sha256(&k_service, b"aws4_request"));
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "{ALGORITHM} Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id
    );
    let path_and_query = if canonical_query.is_empty() {
        req.path.clone()
    } else {
        format!("{}?{canonical_query}", req.path)
    };
    Ok(Computed {
        headers,
        sig: Signature {
            canonical_request,
            string_to_sign,
            signed_headers,
            signature,
        },
        authorization,
        path_and_query,
    })
}

/// Sign a request (SigV4, header form).
pub fn sign(
    req: Request,
    creds: &Credentials,
    scope: &Scope,
    signing_time_ms: i64,
) -> Result<SignedRequest, SignError> {
    let Computed {
        mut headers,
        authorization,
        path_and_query,
        ..
    } = compute(&req, creds, scope, signing_time_ms)?;
    headers.push(("authorization".into(), authorization));
    if let Some(ua) = req.user_agent {
        if ua.is_empty()
            || ua.chars().any(char::is_control)
            || headers.iter().any(|(k, _)| k == "user-agent")
        {
            return Err(SignError::Header("bad or duplicate user-agent".into()));
        }
        headers.push(("user-agent".into(), ua));
    }
    Ok(SignedRequest {
        method: req.method,
        host: req.host,
        path_and_query,
        headers,
        body: req.body,
        max_response_bytes: req.max_response_bytes,
    })
}

/// A request **without** a signature or credentials (public-read objects only; see
/// [`crate::client::call_anonymous`]). The same path, header and query rules as [`sign`] apply, and
/// the auth headers are reserved here too, so none can be smuggled in through `headers`.
pub fn unsigned(req: Request) -> Result<SignedRequest, SignError> {
    // Reads only: no method that writes, no body, and no presigned-URL query keys.
    if !matches!(req.method, "GET" | "HEAD") || !req.body.is_empty() {
        return Err(SignError::Header(format!(
            "unsigned requests are GET/HEAD without a body, not {}",
            req.method
        )));
    }
    if req
        .query
        .iter()
        .any(|(k, _)| k.to_ascii_lowercase().starts_with("x-amz-"))
    {
        return Err(SignError::Header(
            "x-amz-* query keys are not allowed unsigned".into(),
        ));
    }
    check_path(&req.path)?;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut push = |name: &str, value: &str| -> Result<(), SignError> {
        let n = name.to_ascii_lowercase();
        if n.is_empty() || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(SignError::Header(format!("bad header name {name:?}")));
        }
        if value.chars().any(char::is_control) {
            return Err(SignError::Header(format!(
                "control character in header {name:?}"
            )));
        }
        if headers.iter().any(|(k, _)| *k == n) {
            return Err(SignError::Header(format!("duplicate header {n:?}")));
        }
        headers.push((n, canonical_value(value)));
        Ok(())
    };
    for (k, v) in &req.headers {
        let lk = k.to_ascii_lowercase();
        if matches!(
            lk.as_str(),
            "host"
                | "x-amz-date"
                | "x-amz-security-token"
                | "authorization"
                | "x-amz-content-sha256"
                | "user-agent"
        ) {
            return Err(SignError::Header(format!("{lk} is set by the client")));
        }
        push(k, v)?;
    }
    push("host", &req.host)?;
    if let Some(ua) = &req.user_agent {
        if ua.is_empty() {
            return Err(SignError::Header("empty user-agent".into()));
        }
        push("user-agent", ua)?;
    }
    headers.sort();
    let mut q: Vec<(String, String)> = req
        .query
        .iter()
        .map(|(k, v)| (uri_encode(k), uri_encode(v)))
        .collect();
    q.sort();
    let query = q
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let path_and_query = if query.is_empty() {
        req.path.clone()
    } else {
        format!("{}?{query}", req.path)
    };
    Ok(SignedRequest {
        method: req.method,
        host: req.host,
        path_and_query,
        headers,
        body: req.body,
        max_response_bytes: req.max_response_bytes,
    })
}
/// The signature pieces only (tests and diagnostics).
pub fn signature(
    req: &Request,
    creds: &Credentials,
    scope: &Scope,
    signing_time_ms: i64,
) -> Result<Signature, SignError> {
    compute(req, creds, scope, signing_time_ms).map(|c| c.sig)
}

#[cfg(test)]
mod tests {
    //! Known answers from AWS's SigV4 test suite (aws-sig-v4-test-suite, as shipped in botocore's
    //! tests/unit/auth/aws4_testsuite, Apache-2.0): credentials AKIDEXAMPLE /
    //! wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY, region us-east-1, service "service",
    //! 2015-08-30T12:36:00Z.
    use super::*;

    const T: i64 = 1_440_938_160_000; // 2015-08-30T12:36:00Z

    fn creds(token: Option<&str>) -> Credentials {
        Credentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: Zeroizing::new("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into()),
            session_token: token.map(|t| Zeroizing::new(t.to_string())),
        }
    }

    fn scope() -> Scope {
        Scope {
            region: "us-east-1".into(),
            service: "service".into(),
        }
    }

    fn req(
        method: &'static str,
        query: &[(&str, &str)],
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Request {
        Request {
            method,
            host: "example.amazonaws.com".into(),
            path: "/".into(),
            query: query
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.to_vec(),
            max_response_bytes: 1024,
            user_agent: None,
        }
    }

    #[test]
    fn date_format() {
        assert_eq!(
            amz_date(T).unwrap(),
            ("20150830T123600Z".into(), "20150830".into())
        );
    }

    // get-vanilla
    #[test]
    fn suite_get_vanilla() {
        let s = signature(&req("GET", &[], &[], b""), &creds(None), &scope(), T).unwrap();
        assert_eq!(
            s.canonical_request,
            "GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            s.signature,
            "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        let signed = sign(req("GET", &[], &[], b""), &creds(None), &scope(), T).unwrap();
        let auth = &signed
            .headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .unwrap()
            .1;
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        assert_eq!(signed.path_and_query, "/");
    }

    // get-vanilla-query-order-key-case
    #[test]
    fn suite_query_order() {
        let s = signature(
            &req(
                "GET",
                &[("Param2", "value2"), ("Param1", "value1")],
                &[],
                b"",
            ),
            &creds(None),
            &scope(),
            T,
        )
        .unwrap();
        assert!(s
            .canonical_request
            .starts_with("GET\n/\nParam1=value1&Param2=value2\n"));
        assert_eq!(
            s.string_to_sign,
            "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n816cd5b414d056048ba4f7c5386d6e0533120fb1fcfa93762cf0fc39e2cf19e0"
        );
    }

    // post-x-www-form-urlencoded
    #[test]
    fn suite_post_form() {
        let s = signature(
            &req(
                "POST",
                &[],
                &[("Content-Type", "application/x-www-form-urlencoded")],
                b"Param1=value1",
            ),
            &creds(None),
            &scope(),
            T,
        )
        .unwrap();
        assert_eq!(s.signed_headers, "content-type;host;x-amz-date");
        assert!(s
            .canonical_request
            .ends_with("\n9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e"));
        assert_eq!(
            s.string_to_sign,
            "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n42a5e5bb34198acb3e84da4f085bb7927f2bc277ca766e6d19c73c2154021281"
        );
    }

    // post-sts-token/post-sts-header-before: the session token is signed.
    #[test]
    fn suite_session_token_signed() {
        let token = "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR/oLxBA==";
        let s = signature(
            &req("POST", &[], &[], b""),
            &creds(Some(token)),
            &scope(),
            T,
        )
        .unwrap();
        assert_eq!(s.signed_headers, "host;x-amz-date;x-amz-security-token");
        assert_eq!(
            s.string_to_sign,
            "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\nc237e1b440d4c63c32ca95b5b99481081cb7b13c7e40434868e71567c1a882f6"
        );
        assert_eq!(
            s.signature,
            "85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead"
        );
    }

    // S3 adds x-amz-content-sha256 (payload hash) and signs it.
    #[test]
    fn s3_payload_hash_header() {
        let sc = Scope {
            region: "eu-central-1".into(),
            service: "s3".into(),
        };
        let r = sign(req("PUT", &[], &[], b"hello"), &creds(None), &sc, T).unwrap();
        let h = |k: &str| {
            r.headers
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(h("x-amz-content-sha256").unwrap(), hex_sha256(b"hello"));
        assert!(h("authorization")
            .unwrap()
            .contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"));
    }

    #[test]
    fn refusals() {
        let c = creds(None);
        let mut r = req("GET", &[], &[], b"");
        for p in [
            "/\u{1234}",
            "relative",
            "/a//b",
            "/a/../b",
            "/a b",
            "/a%20b",
            "/a?x",
        ] {
            r.path = p.into();
            assert!(
                matches!(signature(&r, &c, &scope(), T), Err(SignError::Path(_))),
                "{p}"
            );
        }
        let dup = req("GET", &[], &[("My-Header", "1"), ("my-header", "2")], b"");
        assert!(matches!(
            signature(&dup, &c, &scope(), T),
            Err(SignError::Header(_))
        ));
        let crlf = req("GET", &[], &[("My-Header", "a\r\nx-injected: 1")], b"");
        assert!(matches!(
            signature(&crlf, &c, &scope(), T),
            Err(SignError::Header(_))
        ));
        let own = req("GET", &[], &[("Authorization", "x")], b"");
        assert!(matches!(
            signature(&own, &c, &scope(), T),
            Err(SignError::Header(_))
        ));
    }

    #[test]
    fn query_encoding_and_header_values() {
        let s = signature(
            &req(
                "GET",
                &[("a b", "x/y+z~"), ("A", "")],
                &[("My-Header", "  a   b  ")],
                b"",
            ),
            &creds(None),
            &scope(),
            T,
        )
        .unwrap();
        assert!(s.canonical_request.contains("\nA=&a%20b=x%2Fy%2Bz~\n"));
        assert!(s.canonical_request.contains("\nmy-header:a b\n"));
        assert!(
            !format!("{:?}", creds(Some("tok"))).contains("wJalr"),
            "secret redacted"
        );
    }
}

#[cfg(test)]
mod audit {
    use super::*;

    fn c() -> Credentials {
        Credentials {
            access_key_id: "A".into(),
            secret_access_key: Zeroizing::new("s".into()),
            session_token: None,
        }
    }
    fn sc() -> Scope {
        Scope {
            region: "r".into(),
            service: "kms".into(),
        }
    }
    fn r(headers: &[(&str, &str)], ua: Option<&str>) -> Request {
        Request {
            method: "POST",
            host: "h".into(),
            path: "/".into(),
            query: vec![],
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: vec![],
            max_response_bytes: 1,
            user_agent: ua.map(str::to_string),
        }
    }
    const T: i64 = 1_440_938_160_000;

    #[test]
    fn gap_every_reserved_header_refused_case_insensitively() {
        for h in [
            "Host",
            "X-Amz-Date",
            "x-amz-security-token",
            "X-AMZ-CONTENT-SHA256",
            "authorization",
        ] {
            assert!(
                matches!(
                    sign(r(&[(h, "x")], None), &c(), &sc(), T),
                    Err(SignError::Header(_))
                ),
                "{h}"
            );
        }
    }

    #[test]
    fn gap_bad_header_names_refused() {
        for h in ["", "a b", "a:b", "a\r\nb", "ä", "a_b"] {
            assert!(
                matches!(
                    sign(r(&[(h, "x")], None), &c(), &sc(), T),
                    Err(SignError::Header(_))
                ),
                "{h:?}"
            );
        }
    }

    #[test]
    fn gap_user_agent_refusals_and_unsigned() {
        for ua in ["", "a\rb", "a\nb"] {
            assert!(
                matches!(
                    sign(r(&[], Some(ua)), &c(), &sc(), T),
                    Err(SignError::Header(_))
                ),
                "{ua:?}"
            );
        }
        // A User-Agent smuggled in via headers collides with the unsigned one.
        assert!(matches!(
            sign(r(&[("User-Agent", "x")], Some("y")), &c(), &sc(), T),
            Err(SignError::Header(_))
        ));
        let s = sign(r(&[], Some("ua nonce/0")), &c(), &sc(), T).unwrap();
        let auth = &s
            .headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .unwrap()
            .1;
        assert!(!auth.contains("user-agent"));
        assert_eq!(
            s.headers.last().unwrap(),
            &("user-agent".to_string(), "ua nonce/0".to_string())
        );
        // The signature does not depend on the user agent.
        let a = signature(&r(&[], Some("one")), &c(), &sc(), T).unwrap();
        let b = signature(&r(&[], Some("two")), &c(), &sc(), T).unwrap();
        assert_eq!(a.signature, b.signature);
    }

    #[test]
    fn gap_session_token_and_host_crlf_refused() {
        let mut cr = c();
        cr.session_token = Some(Zeroizing::new("t\r\nx: y".into()));
        assert!(matches!(
            sign(r(&[], None), &cr, &sc(), T),
            Err(SignError::Header(_))
        ));
        let mut q = r(&[], None);
        q.host = "h\r\nx: y".into();
        assert!(matches!(sign(q, &c(), &sc(), T), Err(SignError::Header(_))));
    }

    #[test]
    fn gap_dot_segment_and_trailing_dot_paths() {
        for p in ["/a/./b", "/.", "/..", "/a/.."] {
            let mut q = r(&[], None);
            q.path = p.into();
            assert!(
                matches!(sign(q, &c(), &sc(), T), Err(SignError::Path(_))),
                "{p}"
            );
        }
    }

    #[test]
    fn gap_clock_out_of_range() {
        assert_eq!(amz_date(i64::MAX), Err(SignError::Clock));
        assert!(matches!(
            sign(r(&[], None), &c(), &sc(), i64::MAX),
            Err(SignError::Clock)
        ));
    }

    // PROBE: header values with control characters other than CR/LF (NUL, VT, DEL) are accepted.
    #[test]
    fn want_control_chars_in_header_values_refused() {
        for v in ["a\0b", "a\x7fb"] {
            assert!(
                sign(r(&[("x-h", v)], None), &c(), &sc(), T).is_err(),
                "{v:?}"
            );
        }
        assert!(
            sign(r(&[], Some("a\0b")), &c(), &sc(), T).is_err(),
            "NUL in user-agent"
        );
    }

    // PROBE: a caller-supplied User-Agent in `headers` (with user_agent None) is silently SIGNED,
    // contrary to the "user-agent is never signed" contract.
    #[test]
    fn want_user_agent_in_headers_refused() {
        assert!(sign(r(&[("User-Agent", "x")], None), &c(), &sc(), T).is_err());
    }
}

#[cfg(test)]
mod unsigned_tests {
    use super::*;

    fn req(headers: &[(&str, &str)]) -> Request {
        Request {
            method: "GET",
            host: "s3.example".into(),
            path: "/b/k".into(),
            query: vec![("versionId".into(), "a/b".into())],
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: vec![],
            max_response_bytes: 1,
            user_agent: None,
        }
    }

    #[test]
    fn unsigned_requests() {
        let r = unsigned(req(&[("X-Amz-Checksum-Mode", "ENABLED")])).unwrap();
        assert_eq!(r.path_and_query, "/b/k?versionId=a%2Fb");
        assert_eq!(
            r.headers,
            [
                ("host".to_string(), "s3.example".to_string()),
                ("x-amz-checksum-mode".into(), "ENABLED".into())
            ]
        );
        for h in [
            "Authorization",
            "x-amz-security-token",
            "X-Amz-Date",
            "host",
            "user-agent",
            "x-amz-content-sha256",
        ] {
            assert!(
                matches!(unsigned(req(&[(h, "x")])), Err(SignError::Header(_))),
                "{h}"
            );
        }
        assert!(unsigned(req(&[("a", "1"), ("A", "2")])).is_err());
        assert!(unsigned(req(&[("a", "x\u{0}y")])).is_err());
        let mut bad = req(&[]);
        bad.path = "/b/../k".into();
        assert!(matches!(unsigned(bad), Err(SignError::Path(_))));
    }
}

#[cfg(test)]
mod unsigned_read_only_tests {
    use super::*;

    // Security review NOTE 1: unsigned requests are reads without a body or presigned query keys.
    #[test]
    fn unsigned_is_read_only() {
        let base = || Request {
            method: "GET",
            host: "s3.example".into(),
            path: "/b/k".into(),
            query: vec![],
            headers: vec![],
            body: vec![],
            max_response_bytes: 1,
            user_agent: None,
        };
        assert!(unsigned(base()).is_ok());
        let mut head = base();
        head.method = "HEAD";
        assert!(unsigned(head).is_ok());
        for m in ["PUT", "POST", "DELETE"] {
            let mut r = base();
            r.method = m;
            assert!(unsigned(r).is_err(), "{m}");
        }
        let mut body = base();
        body.body = b"x".to_vec();
        assert!(unsigned(body).is_err());
        for k in [
            "X-Amz-Signature",
            "x-amz-credential",
            "X-AMZ-SECURITY-TOKEN",
        ] {
            let mut r = base();
            r.query = vec![(k.into(), "v".into())];
            assert!(unsigned(r).is_err(), "{k}");
        }
        let mut ua = base();
        ua.user_agent = Some("caphub-box-aws/0.1".into());
        assert!(unsigned(ua)
            .unwrap()
            .headers
            .iter()
            .any(|(k, _)| k == "user-agent"));
        let mut empty_ua = base();
        empty_ua.user_agent = Some(String::new());
        assert!(unsigned(empty_ua).is_err());
    }
}
