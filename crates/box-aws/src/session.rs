//! IAM Roles Anywhere `CreateSession` over [`AwsHttp`]: box-attest-seal signs the request with
//! the session certificate (AWS4-X509-ECDSA-SHA256) and checks the reply; box-aws sends it and
//! turns the result into SigV4 credentials for every other call.

use crate::client::http_date_ms;
use crate::http::{json_error, AwsError, AwsHttp, TransportError};
use crate::sigv4::{Credentials, SignedRequest};
use box_attest_seal::login::{
    self, create_session_request, parse_create_session, LoginError, RolesAnywhereConfig,
    SessionCert,
};
use std::fmt;

const MAX_SESSION_RESPONSE: usize = 64 * 1024;

#[derive(Debug)]
pub enum SessionError {
    /// Signing or reply checks failed (box-attest-seal).
    Login(LoginError),
    Transport(TransportError),
    /// Roles Anywhere answered with an error.
    Aws(AwsError),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Login(e) => write!(f, "{e}"),
            Self::Transport(e) => write!(f, "{e}"),
            Self::Aws(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SessionError {}

/// A new session: credentials plus this reply's request id and `Date` (FORMATS §47).
#[derive(Debug)]
pub struct NewSession {
    pub credentials: login::Credentials,
    pub request_id: Option<String>,
    pub server_time_ms: Option<i64>,
}

impl From<&login::Credentials> for Credentials {
    fn from(c: &login::Credentials) -> Self {
        Credentials {
            access_key_id: c.access_key_id.clone(),
            secret_access_key: c.secret_access_key.clone(),
            session_token: Some(c.session_token.clone()),
        }
    }
}

/// Create a session. `now_ms` signs the request and judges the credentials' expiry: the enclave
/// clock before the trusted clock has a value, the trusted time after (FORMATS §47).
pub async fn create_session<H: AwsHttp>(
    http: &H,
    cfg: &RolesAnywhereConfig,
    cert: &SessionCert,
    now_ms: i64,
) -> Result<NewSession, SessionError> {
    let req = create_session_request(cfg, cert, now_ms).map_err(SessionError::Login)?;
    let mut resp = http
        .send(SignedRequest {
            method: req.method,
            host: cfg.host.clone(),
            path_and_query: req.path.into(),
            headers: req.headers,
            body: req.body,
            max_response_bytes: MAX_SESSION_RESPONSE,
        })
        .await
        .map_err(SessionError::Transport)?;
    if !(200..300).contains(&resp.status) {
        return Err(SessionError::Aws(json_error(&resp)));
    }
    // The body holds the secret key and session token: wipe it however parsing ends.
    let body = zeroize::Zeroizing::new(std::mem::take(&mut resp.body));
    let credentials =
        parse_create_session(cfg, resp.status, &body, now_ms).map_err(SessionError::Login)?;
    Ok(NewSession {
        credentials,
        request_id: resp
            .request_id()
            .filter(|r| crate::http::valid_request_id(r))
            .map(str::to_string),
        server_time_ms: resp.header("date").and_then(http_date_ms),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::AwsResponse;
    use box_attest_seal::boxkeys::BoxKeys;
    use std::sync::Mutex;

    struct Fake(Mutex<Option<AwsResponse>>, Mutex<Vec<SignedRequest>>);

    impl AwsHttp for Fake {
        async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
            self.1.lock().unwrap().push(req);
            Ok(self.0.lock().unwrap().take().unwrap())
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

    const NOW: i64 = 1_796_000_000_000; // 2026-11-30

    fn cfg() -> RolesAnywhereConfig {
        RolesAnywhereConfig {
            region: "eu-central-1".into(),
            host: "rolesanywhere.eu-central-1.amazonaws.com".into(),
            trust_anchor_arn: "arn:aws:rolesanywhere:eu-central-1:111122223333:trust-anchor/t"
                .into(),
            profile_arn: "arn:aws:rolesanywhere:eu-central-1:111122223333:profile/p".into(),
            role_arn: "arn:aws:iam::111122223333:role/pb-box".into(),
            duration_seconds: 3600,
        }
    }

    fn cert() -> SessionCert {
        let pcr0 = "ab".repeat(48);
        BoxKeys::generate(&pcr0, NOW)
            .unwrap()
            .login_authority()
            .unwrap()
            .issue_session_cert(&pcr0, NOW)
            .unwrap()
    }

    fn reply(status: u16, body: &str) -> Fake {
        Fake(
            Mutex::new(Some(AwsResponse {
                status,
                headers: vec![
                    ("x-amzn-requestid".into(), "ra-1".into()),
                    ("date".into(), "Mon, 30 Nov 2026 00:53:20 GMT".into()),
                ],
                body: body.as_bytes().to_vec(),
            })),
            Mutex::new(vec![]),
        )
    }

    #[test]
    fn session_created_and_converted() {
        let body = r#"{"credentialSet":[{"roleArn":"arn:aws:iam::111122223333:role/pb-box","credentials":{"accessKeyId":"ASIAX","secretAccessKey":"sk","sessionToken":"tok","expiration":"2026-11-30T01:53:20Z"}}]}"#;
        let h = reply(201, body);
        let s = run(create_session(&h, &cfg(), &cert(), NOW)).unwrap();
        assert_eq!(s.request_id.as_deref(), Some("ra-1"));
        assert_eq!(s.server_time_ms, Some(NOW));
        let c = Credentials::from(&s.credentials);
        assert_eq!(c.access_key_id, "ASIAX");
        assert_eq!(c.session_token.as_deref().map(|t| t.as_str()), Some("tok"));
        let seen = h.1.lock().unwrap();
        assert_eq!(
            (seen[0].method, seen[0].path_and_query.as_str()),
            ("POST", "/sessions")
        );
        assert_eq!(seen[0].host, "rolesanywhere.eu-central-1.amazonaws.com");
        assert!(seen[0]
            .headers
            .iter()
            .any(|(k, v)| k == "authorization" && v.starts_with("AWS4-X509-ECDSA-SHA256 ")));
    }

    #[test]
    fn errors() {
        let h = reply(403, r#"{"message":"Untrusted certificate"}"#);
        match run(create_session(&h, &cfg(), &cert(), NOW)) {
            Err(SessionError::Aws(e)) => assert_eq!((e.status, e.code.as_str()), (403, "Http403")),
            other => panic!("{other:?}"),
        }
        // 200 instead of 201, or a session for another role, is refused by box-attest-seal.
        let other_role = r#"{"credentialSet":[{"roleArn":"arn:aws:iam::111122223333:role/other","credentials":{"accessKeyId":"A","secretAccessKey":"s","sessionToken":"t","expiration":"2026-11-30T01:53:20Z"}}]}"#;
        for (st, body) in [(200, "{}"), (201, other_role)] {
            let h = reply(st, body);
            assert!(matches!(
                run(create_session(&h, &cfg(), &cert(), NOW)),
                Err(SessionError::Login(_))
            ));
        }
    }
}
