//! Bootstrap credentials for the sealed-keys step (box-main `bootstrap.rs`; FORMATS §63): box-aws's IMDSv2 protocol and
//! BootstrapSession over box-main's ImdsHttp, through box-transport's dedicated door route (a real plain-HTTP server).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use box_aws::client::Session;
use box_aws::http::TransportError;
use box_aws::imds::ImdsHttp as _;
use box_aws::sigv4::SignedRequest;
use box_main::bootstrap::*;
use box_main::trusted_time::TrustedClock;
use box_transport::connect::{Connector, Route, Via, IMDS_HOST, IMDS_PORT};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Mon, 07 Dec 2026 19:19:32 GMT; the credentials below expire at 23:00 the same day.
const NOW: i64 = 1_796_671_172_000;
/// A host-chosen Date on every IMDS reply, a year after NOW.
const IMDS_DATE: &str = "Tue, 07 Dec 2027 19:19:32 GMT";
const CREDS: &str = r#"{"Code":"Success","LastUpdated":"2026-12-07T19:00:00Z","Type":"AWS-HMAC","AccessKeyId":"ASIADOOR","SecretAccessKey":"door-secret","Token":"door-token","Expiration":"2026-12-07T23:00:00Z"}"#;

struct Imds {
    addr: std::net::SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    connections: Arc<AtomicUsize>,
}

/// A plain-HTTP IMDS: answers each request with the next scripted (status, body) and records the request heads.
async fn imds(replies: Vec<(u16, String)>) -> Imds {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(vec![]));
    let connections = Arc::new(AtomicUsize::new(0));
    let replies = Arc::new(Mutex::new(VecDeque::from(replies)));
    let (s2, c2) = (seen.clone(), connections.clone());
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            c2.fetch_add(1, Ordering::SeqCst);
            let (seen, replies) = (s2.clone(), replies.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).to_lowercase());
                let (status, body) = replies.lock().unwrap().pop_front().unwrap();
                // The host controls IMDS, so every reply carries a Date far ahead of NOW (§67.5: never trusted time).
                let out = format!(
                    "HTTP/1.1 {status} X\r\ndate: {IMDS_DATE}\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(out.as_bytes()).await;
            });
        }
    });
    Imds {
        addr,
        seen,
        connections,
    }
}

fn door(addr: std::net::SocketAddr) -> ImdsHttp {
    ImdsHttp {
        connector: Arc::new(
            Connector::new([Route {
                host: IMDS_HOST.into(),
                port: IMDS_PORT,
                via: Via::Tcp {
                    addr: addr.to_string(),
                },
            }])
            .unwrap(),
        ),
        timeout: Duration::from_secs(5),
    }
}

fn clock() -> Arc<TrustedClock> {
    let c = TrustedClock::new();
    c.observe_ms(NOW);
    c
}

fn ok(body: &str) -> (u16, String) {
    (200, body.to_string())
}

// §63: the door's credentials through the door route: a token PUT, the role list pinned to the configured door role,
// then the credentials; the session signs until finish() and never after.
#[tokio::test]
async fn door_session_through_the_door_route() {
    let m = imds(vec![ok("tok-123"), ok("pb-door\n"), ok(CREDS)]).await;
    let s = door_session(&door(m.addr), "pb-door", clock())
        .await
        .unwrap();
    let c = s.credentials().expect("credentials");
    assert_eq!(c.access_key_id, "ASIADOOR");
    assert_eq!(s.signing_time_ms(), NOW);
    let seen = m.seen.lock().unwrap().clone();
    assert!(
        seen[0].starts_with("put /latest/api/token http/1.1"),
        "{}",
        seen[0]
    );
    assert!(seen[2].starts_with("get /latest/meta-data/iam/security-credentials/pb-door http/1.1"));
    assert!(seen
        .iter()
        .all(|r| r.contains(&format!("host: {IMDS_HOST}")) && r.contains("connection: close")));
    s.finish();
    assert!(s.credentials().is_none());
}

// §63 + box-aws: an instance role other than the configured door role is refused.
#[tokio::test]
async fn another_instance_role_is_refused() {
    let m = imds(vec![ok("tok"), ok("other-role\n")]).await;
    assert!(door_session(&door(m.addr), "pb-door", clock())
        .await
        .is_err());
}

// §63: the IMDS transport reaches IMDS only; any other host is refused before anything is dialled.
#[tokio::test]
async fn imds_transport_reaches_imds_only() {
    let m = imds(vec![ok("x")]).await;
    let r = door(m.addr)
        .send(SignedRequest {
            method: "GET",
            host: "kms.eu-central-1.amazonaws.com".into(),
            path_and_query: "/".into(),
            headers: vec![],
            body: vec![],
            max_response_bytes: 1024,
        })
        .await;
    assert!(matches!(r, Err(TransportError::NotSent(_))), "{r:?}");
    assert_eq!(m.connections.load(Ordering::SeqCst), 0);
}

// IMDS answers are small: a body over the cap is refused.
#[tokio::test]
async fn imds_body_is_capped() {
    let m = imds(vec![ok(&"x".repeat(MAX_IMDS_BYTES + 1))]).await;
    let r = door(m.addr)
        .send(SignedRequest {
            method: "GET",
            host: IMDS_HOST.into(),
            path_and_query: "/latest/meta-data/".into(),
            headers: vec![],
            body: vec![],
            max_response_bytes: 64 * 1024,
        })
        .await;
    assert!(matches!(r, Err(TransportError::TooLarge { .. })), "{r:?}");
}

// §67.5 + §63.2: IMDS never sets trusted time. Every IMDS reply here carries a Date a year ahead; after a full door
// session the trusted clock has not moved and the session still signs at NOW. (A runtime guard against an ImdsHttp
// that is ever given, or built around, the clock-feeding client.)
#[tokio::test]
async fn imds_replies_never_move_trusted_time() {
    let m = imds(vec![ok("tok"), ok("pb-door\n"), ok(CREDS)]).await;
    let c = clock();
    let s = door_session(&door(m.addr), "pb-door", c.clone())
        .await
        .unwrap();
    assert_eq!(c.now_ms(), Some(NOW), "an IMDS Date never feeds §47 time");
    assert_eq!(s.signing_time_ms(), NOW);
}

// §67.5 (compile time): box-main's IMDS transport implements box-aws's IMDS port and is NOT an AwsHttp, and the
// clock-feeding AWS client is NOT an IMDS port. If either impl is ever added, `<_ as NotA<_>>::check` becomes ambiguous
// and this file stops compiling.
const _: fn() = || {
    fn imds_port<T: box_aws::imds::ImdsHttp>() {}
    imds_port::<ImdsHttp>();

    trait NotAws<A> {
        fn check() {}
    }
    impl<T> NotAws<()> for T {}
    struct IsAws;
    impl<T: box_aws::http::AwsHttp> NotAws<IsAws> for T {}
    let _ = <ImdsHttp as NotAws<_>>::check;

    trait NotImds<A> {
        fn check() {}
    }
    impl<T> NotImds<()> for T {}
    struct IsImds;
    impl<T: box_aws::imds::ImdsHttp> NotImds<IsImds> for T {}
    let _ = <box_main::aws_http::BoxAwsHttp as NotImds<_>>::check;
};
