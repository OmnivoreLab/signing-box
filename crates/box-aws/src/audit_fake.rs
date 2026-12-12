//! Test-only fakes shared by the gap tests (from the test-engineer audit of the box-aws branch).
use crate::client::{Endpoint, Session};
use crate::http::{AwsHttp, AwsResponse, TransportError};
use crate::sigv4::{Credentials, Scope, SignedRequest};
use std::sync::Mutex;
use zeroize::Zeroizing;

pub struct Q {
    pub replies: Mutex<Vec<Result<AwsResponse, TransportError>>>,
    pub seen: Mutex<Vec<SignedRequest>>,
}

impl Q {
    pub fn new(mut r: Vec<Result<AwsResponse, TransportError>>) -> Self {
        r.reverse();
        Q {
            replies: Mutex::new(r),
            seen: Mutex::new(vec![]),
        }
    }
    pub fn bodies(b: &[&str]) -> Self {
        Self::new(
            b.iter()
                .map(|b| Ok(resp(200, &[("x-amzn-requestid", "rid")], b)))
                .collect(),
        )
    }
    pub fn seen(&self) -> Vec<SignedRequest> {
        self.seen.lock().unwrap().clone()
    }
}

impl AwsHttp for Q {
    async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
        self.seen.lock().unwrap().push(req);
        self.replies
            .lock()
            .unwrap()
            .pop()
            .unwrap_or(Err(TransportError::NotSent("no more".into())))
    }
}

pub fn resp(status: u16, h: &[(&str, &str)], body: &str) -> AwsResponse {
    AwsResponse {
        status,
        headers: h
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: body.as_bytes().to_vec(),
    }
}

pub struct Sess(pub bool);
impl Session for Sess {
    fn credentials(&self) -> Option<Credentials> {
        self.0.then(|| Credentials {
            access_key_id: "ASIA".into(),
            secret_access_key: Zeroizing::new("s".into()),
            session_token: Some(Zeroizing::new("tok".into())),
        })
    }
    fn signing_time_ms(&self) -> i64 {
        1_440_938_160_000
    }
}

pub fn ep(service: &str) -> Endpoint {
    Endpoint {
        host: format!("{service}.example"),
        scope: Scope {
            region: "eu-central-1".into(),
            service: service.into(),
        },
    }
}

pub fn run<F: std::future::Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    match f
        .as_mut()
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("pended"),
    }
}

pub fn hdr<'a>(r: &'a SignedRequest, k: &str) -> Option<&'a str> {
    r.headers
        .iter()
        .find(|(n, _)| n == k)
        .map(|(_, v)| v.as_str())
}
