//! The sealed-keys step's credentials (FORMATS §63): the door EC2 instance role's IMDSv2 credentials,
//! fetched through box-main's IMDS vsock-proxy route, used ONLY for the sealing key's
//! GenerateDataKey/Decrypt with Recipient, then dropped. They never become the box session (the Roles
//! Anywhere session, which needs the login authority inside the sealed keys).
//!
//! IMDSv2 (AWS EC2 user guide, "Retrieve security credentials from instance metadata"):
//! `PUT /latest/api/token` with `X-aws-ec2-metadata-token-ttl-seconds` gives a token; with it in
//! `X-aws-ec2-metadata-token`, `GET /latest/meta-data/iam/security-credentials/` names the role and
//! `GET .../<role>` returns `{"Code":"Success","Type":"AWS-HMAC","AccessKeyId","SecretAccessKey",
//! "Token","Expiration",...}`.
//!
//! The door can feed false values. The impact is a failed unseal (availability), never wrong keys:
//! the data key is confirmed by a KMS Decrypt round-trip (FORMATS §26), and KMS only answers an
//! attested Recipient call for this enclave.

use crate::client::Session;
use crate::http::{AwsResponse, TransportError};
use crate::sigv4::{Credentials, SignedRequest};
use serde::Deserialize;
use std::fmt;
use std::future::Future;
use std::sync::Mutex;
use zeroize::Zeroizing;

/// The IMDS transport (FORMATS §67.5): a port of its own, separate from [`crate::http::AwsHttp`].
/// IMDS is plain HTTP served over the door's route, so the host controls its replies. An
/// implementation must therefore **never** feed a reply's `Date` (or anything else) into the §47
/// trusted clock, and must dial only the fixed IMDS route. Keeping it a different trait means
/// box-main's clock-feeding AWS client can't be passed here by accident.
pub trait ImdsHttp: Send + Sync {
    fn send(
        &self,
        req: SignedRequest,
    ) -> impl Future<Output = Result<AwsResponse, TransportError>> + Send;
}
const TOKEN_TTL_SECONDS: &str = "300";
const MAX_IMDS_RESPONSE: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImdsError {
    Transport(TransportError),
    /// IMDS answered with something other than 200.
    Status(u16),
    /// The answer was not what IMDSv2 documents.
    Malformed(String),
    /// The instance's role is not the configured door role.
    WrongRole(String),
}

impl fmt::Display for ImdsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IMDS: {self:?}")
    }
}

impl std::error::Error for ImdsError {}

fn request(
    method: &'static str,
    host: &str,
    path: &str,
    headers: Vec<(String, String)>,
) -> SignedRequest {
    let mut h = vec![("host".to_string(), host.to_string())];
    h.extend(headers);
    SignedRequest {
        method,
        host: host.to_string(),
        path_and_query: path.to_string(),
        headers: h,
        body: vec![],
        max_response_bytes: MAX_IMDS_RESPONSE,
    }
}

async fn send<H: ImdsHttp>(http: &H, req: SignedRequest) -> Result<AwsResponse, ImdsError> {
    let resp = http.send(req).await.map_err(ImdsError::Transport)?;
    if resp.status != 200 {
        return Err(ImdsError::Status(resp.status));
    }
    Ok(resp)
}

fn printable(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic())
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ImdsCredentials {
    code: String,
    #[serde(rename = "Type")]
    kind: String,
    access_key_id: String,
    secret_access_key: String,
    token: String,
    expiration: String,
}

/// Parse and check `.../security-credentials/<role>`: Code Success, Type AWS-HMAC, all values present,
/// and not yet expired at `now_ms`. Returns the credentials and their expiry (Unix ms).
pub fn parse_credentials(body: &[u8], now_ms: i64) -> Result<(Credentials, i64), ImdsError> {
    let body = Zeroizing::new(body.to_vec());
    let c: ImdsCredentials = serde_json::from_slice(&body)
        .map_err(|e| ImdsError::Malformed(format!("credentials JSON: {:?}", e.classify())))?;
    let secret = Zeroizing::new(c.secret_access_key.clone());
    if c.code != "Success" || c.kind != "AWS-HMAC" {
        return Err(ImdsError::Malformed(format!(
            "Code {:?} Type {:?}",
            c.code, c.kind
        )));
    }
    if !printable(&c.access_key_id) || !printable(&secret) || !printable(&c.token) {
        return Err(ImdsError::Malformed(
            "empty or non-printable credential value".into(),
        ));
    }
    let exp = time::OffsetDateTime::parse(
        &c.expiration,
        &time::format_description::well_known::Rfc3339,
    )
    .map_err(|_| ImdsError::Malformed("Expiration not RFC 3339".into()))?;
    let exp_ms = i64::try_from(exp.unix_timestamp_nanos() / 1_000_000)
        .map_err(|_| ImdsError::Malformed("Expiration out of range".into()))?;
    if exp_ms <= now_ms {
        return Err(ImdsError::Malformed("credentials already expired".into()));
    }
    Ok((
        Credentials {
            access_key_id: c.access_key_id.clone(),
            secret_access_key: secret,
            session_token: Some(Zeroizing::new(c.token.clone())),
        },
        exp_ms,
    ))
}

/// Fetch the door role's credentials from IMDSv2 at `host` (box-main's route to 169.254.169.254).
/// The instance's role must be exactly `door_role_name`.
pub async fn fetch_door_credentials<H: ImdsHttp>(
    http: &H,
    host: &str,
    door_role_name: &str,
    now_ms: i64,
) -> Result<(Credentials, i64), ImdsError> {
    if door_role_name.is_empty()
        || !door_role_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b))
    {
        return Err(ImdsError::WrongRole(
            "door role name has characters IAM does not allow".into(),
        ));
    }
    let token_resp = send(
        http,
        request(
            "PUT",
            host,
            "/latest/api/token",
            vec![(
                "x-aws-ec2-metadata-token-ttl-seconds".into(),
                TOKEN_TTL_SECONDS.into(),
            )],
        ),
    )
    .await?;
    let token = Zeroizing::new(
        String::from_utf8(token_resp.body)
            .map_err(|_| ImdsError::Malformed("token not UTF-8".into()))?,
    );
    if !printable(&token) || token.len() > 512 {
        return Err(ImdsError::Malformed("bad token".into()));
    }
    let auth = || vec![("x-aws-ec2-metadata-token".to_string(), token.to_string())];
    let roles = send(
        http,
        request(
            "GET",
            host,
            "/latest/meta-data/iam/security-credentials/",
            auth(),
        ),
    )
    .await?;
    let roles = String::from_utf8(roles.body)
        .map_err(|_| ImdsError::Malformed("role list not UTF-8".into()))?;
    let names: Vec<&str> = roles
        .split('\n')
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if names != [door_role_name] {
        return Err(ImdsError::WrongRole(format!(
            "instance roles {names:?}, expected {door_role_name}"
        )));
    }
    let creds = send(
        http,
        request(
            "GET",
            host,
            &format!("/latest/meta-data/iam/security-credentials/{door_role_name}"),
            auth(),
        ),
    )
    .await?;
    // The body holds the secret key and token: wipe it once parsed.
    let body = Zeroizing::new(creds.body);
    parse_credentials(&body, now_ms)
}

/// The sealed-keys step's session: serves the door credentials until [`BootstrapSession::finish`] or
/// their expiry, then never again. It is not the box session and must not be installed as one.
pub struct BootstrapSession<C: Fn() -> i64 + Send + Sync> {
    creds: Mutex<Option<(Credentials, i64)>>,
    clock: C,
}

impl<C: Fn() -> i64 + Send + Sync> BootstrapSession<C> {
    /// `clock` gives the signing time (box-main's trusted clock, or the enclave clock before it has
    /// a value, FORMATS §47).
    pub fn new(creds: Credentials, expires_ms: i64, clock: C) -> Self {
        BootstrapSession {
            creds: Mutex::new(Some((creds, expires_ms))),
            clock,
        }
    }

    /// End the step: the credentials are dropped (their secret and token are zeroized).
    pub fn finish(&self) {
        self.creds.lock().unwrap_or_else(|p| p.into_inner()).take();
    }
}

impl<C: Fn() -> i64 + Send + Sync> Session for BootstrapSession<C> {
    fn credentials(&self) -> Option<Credentials> {
        let now = (self.clock)();
        let mut g = self.creds.lock().unwrap_or_else(|p| p.into_inner());
        match &*g {
            Some((c, exp)) if now < *exp => Some(c.clone()),
            Some(_) => {
                g.take(); // expired: drop for good
                None
            }
            None => None,
        }
    }

    fn signing_time_ms(&self) -> i64 {
        (self.clock)()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        replies: Mutex<Vec<AwsResponse>>,
        seen: Mutex<Vec<SignedRequest>>,
    }

    impl ImdsHttp for Fake {
        async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
            self.seen.lock().unwrap().push(req);
            Ok(self.replies.lock().unwrap().remove(0))
        }
    }

    fn ok(body: &str) -> AwsResponse {
        AwsResponse {
            status: 200,
            headers: vec![],
            body: body.as_bytes().to_vec(),
        }
    }

    fn run<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        match f
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("pended"),
        }
    }

    const NOW: i64 = 1_796_637_600_000; // 2026-12-07T10:00:00Z
    const CREDS: &str = r#"{"Code":"Success","LastUpdated":"2026-12-07T09:59:00Z","Type":"AWS-HMAC","AccessKeyId":"ASIADOOR","SecretAccessKey":"door-secret","Token":"door-token","Expiration":"2026-12-07T16:00:00Z"}"#;

    fn fake(replies: Vec<AwsResponse>) -> Fake {
        Fake {
            replies: Mutex::new(replies),
            seen: Mutex::new(vec![]),
        }
    }

    #[test]
    fn fetches_door_credentials() {
        let h = fake(vec![ok("tok-123"), ok("pb-door\n"), ok(CREDS)]);
        let (c, exp) = run(fetch_door_credentials(&h, "imds.local", "pb-door", NOW)).unwrap();
        assert_eq!(
            (c.access_key_id.as_str(), c.secret_access_key.as_str()),
            ("ASIADOOR", "door-secret")
        );
        assert_eq!(
            c.session_token.as_deref().map(|t| t.as_str()),
            Some("door-token")
        );
        assert_eq!(exp, NOW + 6 * 3_600_000);
        let seen = h.seen.lock().unwrap();
        assert_eq!(
            (seen[0].method, seen[0].path_and_query.as_str()),
            ("PUT", "/latest/api/token")
        );
        assert!(seen[0]
            .headers
            .contains(&("x-aws-ec2-metadata-token-ttl-seconds".into(), "300".into())));
        assert_eq!(
            seen[2].path_and_query,
            "/latest/meta-data/iam/security-credentials/pb-door"
        );
        assert!(seen[1]
            .headers
            .contains(&("x-aws-ec2-metadata-token".into(), "tok-123".into())));
        assert!(!format!("{c:?}").contains("door-secret"), "Debug redacted");
    }

    #[test]
    fn refusals() {
        let cases: Vec<(Vec<AwsResponse>, &str)> = vec![
            (vec![ok("tok"), ok("other-role\n")], "wrong role"),
            (vec![ok("tok"), ok("pb-door\nsecond\n")], "two roles"),
            (vec![ok("")], "empty token"),
            (
                vec![AwsResponse {
                    status: 401,
                    headers: vec![],
                    body: vec![],
                }],
                "status",
            ),
            (
                vec![
                    ok("tok"),
                    ok("pb-door"),
                    ok(&CREDS.replace("Success", "Failure")),
                ],
                "code",
            ),
            (
                vec![
                    ok("tok"),
                    ok("pb-door"),
                    ok(&CREDS.replace("AWS-HMAC", "Other")),
                ],
                "type",
            ),
            (
                vec![
                    ok("tok"),
                    ok("pb-door"),
                    ok(&CREDS.replace("2026-12-07T16:00:00Z", "2026-12-07T09:00:00Z")),
                ],
                "expired",
            ),
            (
                vec![
                    ok("tok"),
                    ok("pb-door"),
                    ok(&CREDS.replace("door-token", "")),
                ],
                "empty token value",
            ),
            (
                vec![ok("tok"), ok("pb-door"), ok(r#"{"Code":"Success"}"#)],
                "missing fields",
            ),
        ];
        for (replies, why) in cases {
            let h = fake(replies);
            assert!(
                run(fetch_door_credentials(&h, "imds.local", "pb-door", NOW)).is_err(),
                "{why}"
            );
        }
    }

    #[test]
    fn bootstrap_session_ends() {
        let (c, exp) = parse_credentials(CREDS.as_bytes(), NOW).unwrap();
        let now = std::sync::atomic::AtomicI64::new(NOW);
        let s = BootstrapSession::new(c, exp, || now.load(std::sync::atomic::Ordering::SeqCst));
        assert!(s.credentials().is_some());
        assert_eq!(s.signing_time_ms(), NOW);
        s.finish();
        assert!(s.credentials().is_none(), "finish drops them");
        let (c, exp) = parse_credentials(CREDS.as_bytes(), NOW).unwrap();
        let s = BootstrapSession::new(c, exp, || now.load(std::sync::atomic::Ordering::SeqCst));
        now.store(exp, std::sync::atomic::Ordering::SeqCst);
        assert!(s.credentials().is_none(), "expired");
        now.store(NOW, std::sync::atomic::Ordering::SeqCst);
        assert!(
            s.credentials().is_none(),
            "dropped for good, even if the clock goes back"
        );
    }
}
