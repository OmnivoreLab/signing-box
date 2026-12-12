//! Bootstrap credentials for the sealed-keys step (FORMATS §63, §63.7).
//!
//! Before the box has unsealed its login authority it cannot get its own Roles Anywhere session, so the sealed-keys
//! step's AWS calls are signed with the door's EC2 instance-role credentials from IMDSv2. They are useful only with
//! this enclave's attestation (the sealing key's policy requires a Recipient whose PCR0 is activated; KMS encrypts the
//! data key to the enclave's one-time key), plus the sealed bucket's list/get/create-only put.
//!
//! - box-aws does the IMDSv2 protocol (`imds::fetch_door_credentials`: token, the instance role pinned to the
//!   configured door role, checked credentials and expiry) and the session (`imds::BootstrapSession`: served until
//!   `finish()` or expiry, then never again).
//! - [`ImdsHttp`] is its transport: box-aws's IMDS port (`imds::ImdsHttp`, a trait of its own, §67.5) over
//!   box-transport's `Connector::connect_imds`, the only plain-HTTP dial, to the fixed IMDS route. It refuses every
//!   other host. It is not an `AwsHttp`, so the clock-feeding AWS client can't stand in for it, nor it for that client;
//!   nothing it carries feeds trusted time.
//! - [`door_session`] builds the step's session, signing with trusted time (the enclave clock until there is any).
//!   The caller uses it only for the sealing-key KMS client and the sealed store, then calls `finish()`.
//! - A door that feeds false credentials only makes the calls fail (availability), never yields wrong keys: the data
//!   key is checked by box-attest-seal's Decrypt round trip (§26).

use std::sync::Arc;
use std::time::Duration;

use box_aws::http::{AwsResponse, TransportError};
use box_aws::imds::{fetch_door_credentials, BootstrapSession, ImdsError};
use box_aws::sigv4::SignedRequest;
use box_transport::connect::{Connector, IMDS_HOST};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::Request;

use crate::trusted_time::TrustedClock;

/// IMDS answers are small; anything larger is refused.
pub const MAX_IMDS_BYTES: usize = 8 * 1024;

/// box-aws's IMDS port (see the module docs). One connection per request, with a deadline.
pub struct ImdsHttp {
    pub connector: Arc<Connector>,
    pub timeout: Duration,
}

impl box_aws::imds::ImdsHttp for ImdsHttp {
    async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
        if req.host != IMDS_HOST {
            return Err(TransportError::NotSent(
                "the IMDS transport reaches IMDS only".into(),
            ));
        }
        let max = req.max_response_bytes.min(MAX_IMDS_BYTES);
        let deadline = tokio::time::Instant::now() + self.timeout;
        let not_sent = |e: String| TransportError::NotSent(e);
        let maybe_sent = |e: String| TransportError::MaybeSent(e);
        let stream = tokio::time::timeout_at(deadline, self.connector.connect_imds())
            .await
            .map_err(|_| not_sent("connect timed out".into()))?
            .map_err(|e| not_sent(format!("connect: {e}")))?;
        let (mut sender, conn) = tokio::time::timeout_at(
            deadline,
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)),
        )
        .await
        .map_err(|_| not_sent("http setup timed out".into()))?
        .map_err(|e| not_sent(format!("http: {e}")))?;
        // Aborted when this call ends on any path.
        let _driver = crate::aws_http::Driver(tokio::spawn(conn));
        let mut builder = Request::builder()
            .method(req.method)
            .uri(&req.path_and_query)
            .header(hyper::header::HOST, IMDS_HOST)
            .header(hyper::header::CONNECTION, "close");
        for (k, v) in &req.headers {
            builder = builder.header(k.as_str(), v.as_str());
        }
        let request = builder
            .body(Full::new(Bytes::from(req.body)))
            .map_err(|e| not_sent(format!("request: {e}")))?;
        let resp = tokio::time::timeout_at(deadline, sender.send_request(request))
            .await
            .map_err(|_| maybe_sent("no answer before the deadline".into()))?
            .map_err(|e| maybe_sent(format!("send: {e}")))?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let body = tokio::time::timeout_at(deadline, Limited::new(resp.into_body(), max).collect())
            .await
            .map_err(|_| maybe_sent("body not received before the deadline".into()))?
            .map_err(|e| {
                if e.downcast_ref::<LengthLimitError>().is_some() {
                    TransportError::TooLarge { declared: None }
                } else {
                    maybe_sent(format!("body: {e}"))
                }
            })?
            .to_bytes()
            .to_vec();
        Ok(AwsResponse {
            status,
            headers,
            body,
        })
    }
}

/// The signing clock for the step: trusted time, or the enclave clock before there is any (§47; box-aws's rule).
pub type StepClock = Box<dyn Fn() -> i64 + Send + Sync>;

/// The sealed-keys step's session over the door's credentials (pinned to `door_role_name`).
pub async fn door_session(
    imds: &ImdsHttp,
    door_role_name: &str,
    clock: Arc<TrustedClock>,
) -> Result<BootstrapSession<StepClock>, ImdsError> {
    let now: StepClock = Box::new(move || {
        clock.now_ms().unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
                .unwrap_or(0)
        })
    });
    let (credentials, expires_ms) =
        fetch_door_credentials(imds, IMDS_HOST, door_role_name, now()).await?;
    Ok(BootstrapSession::new(credentials, expires_ms, now))
}
