//! The real ports behind the installer: S3 reads of `eif/`, vsock-proxy processes, and the attestation probe.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use box_aws::client::Session;
use box_aws::http::AwsHttp;
use box_aws::s3::S3;
use box_aws::sigv4::{sign, Request, SignedRequest};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Child;
use tokio::sync::Mutex;

use crate::config::BoxRoutes;
use crate::credentials::{CredentialSource, DoorCredentials, Snapshot};
use crate::http::DoorHttp;
use crate::installer::{eif_key, Artifacts, Health, Proxies};
use crate::proxy::{allowlist_yaml, proxy_commands};
use crate::store::OpsBucket;

/// Largest EIF the door downloads.
pub const MAX_EIF_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// `eif/` reads (FORMATS §71.30): signed with the door role's IMDS credentials, never anonymous.
pub struct S3Artifacts<S> {
    pub bucket: OpsBucket<DoorHttp>,
    pub creds: DoorCredentials<S>,
    /// Unix ms for signing (the door's clock; S3 refuses a skew over 15 minutes, which fails closed).
    pub clock: fn() -> i64,
}

/// The signed GET for one `eif/` key: virtual-hosted or path-style like box-aws's S3 client, with
/// `x-amz-expected-bucket-owner` signed in (§71.16).
pub fn eif_get_request(
    bucket: &OpsBucket<DoorHttp>,
    key: &str,
    session: &Snapshot,
) -> Result<SignedRequest, String> {
    if !key.starts_with("eif/") {
        return Err(format!("{key}: only eif/ is read with door credentials"));
    }
    let path = match &bucket.path_style_bucket {
        Some(b) => format!("/{b}/{key}"),
        None => format!("/{key}"),
    };
    let req = Request {
        method: "GET",
        host: bucket.endpoint.host.clone(),
        path,
        query: vec![],
        headers: vec![("x-amz-expected-bucket-owner".into(), bucket.owner.clone())],
        body: vec![],
        max_response_bytes: 0,
        user_agent: None,
    };
    let creds = session.credentials().ok_or("no door credentials")?;
    sign(
        req,
        &creds,
        &bucket.endpoint.scope,
        session.signing_time_ms(),
    )
    .map_err(|e| format!("{key}: sign: {e:?}"))
}

impl<S: CredentialSource> Artifacts for S3Artifacts<S> {
    async fn small(&self, key: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        if !key.starts_with("eif/") {
            return Err(format!("{key}: only eif/ is read with door credentials"));
        }
        let session = self
            .creds
            .session((self.clock)())
            .await
            .map_err(|e| format!("{key}: {e}"))?;
        let s3 = S3 {
            http: &self.bucket.http,
            session: &session,
            endpoint: &self.bucket.endpoint,
            path_style_bucket: self.bucket.path_style_bucket.as_deref(),
            expected_bucket_owner: &self.bucket.owner,
        };
        s3.get(key, None, max_bytes)
            .await
            .map(|o| o.body)
            .map_err(|e| format!("{key}: {e:?}"))
    }

    async fn eif(&self, pcr0: &str, dest: &Path) -> Result<(), String> {
        let key = eif_key(pcr0);
        let session = self
            .creds
            .session((self.clock)())
            .await
            .map_err(|e| format!("{key}: {e}"))?;
        let req = eif_get_request(&self.bucket, &key, &session)?;
        let tmp = dest.with_extension("eif.partial");
        let mut f = tokio::fs::File::create(&tmp)
            .await
            .map_err(|e| format!("{key}: {e}"))?;
        let r = self.bucket.http.download(req, MAX_EIF_BYTES, &mut f).await;
        drop(f);
        if let Err(e) = r {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(format!("{key}: {e}"));
        }
        tokio::fs::rename(&tmp, dest)
            .await
            .map_err(|e| format!("{key}: {e}"))
    }
}

/// The box's outbound side, replaced as a set on every swap: one vsock-proxy child per fixed route, and the exchange
/// port (connect.rs) when the box config has one.
pub struct ProxyProcesses {
    pub binary: String,
    pub allowlist_path: PathBuf,
    /// The enclave: the only vsock peer the exchange port answers.
    cid: u32,
    children: Arc<Mutex<Vec<Child>>>,
    exchange: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

impl ProxyProcesses {
    pub fn new(binary: String, allowlist_path: PathBuf, cid: u32) -> Self {
        ProxyProcesses {
            binary,
            allowlist_path,
            cid,
            children: Arc::new(Mutex::new(Vec::new())),
            exchange: Arc::new(Mutex::new(None)),
        }
    }

    async fn start(&self, routes: &BoxRoutes) -> Result<(), String> {
        let path = self
            .allowlist_path
            .to_str()
            .ok_or("non-UTF-8 allow-list path")?;
        tokio::fs::write(&self.allowlist_path, allowlist_yaml(&routes.outbound))
            .await
            .map_err(|e| format!("allow-list: {e}"))?;
        let mut children = self.children.lock().await;
        for argv in proxy_commands(&routes.outbound, path) {
            let child = tokio::process::Command::new(&self.binary)
                .args(&argv[1..])
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .map_err(|e| format!("vsock-proxy {}: {e}", argv[1]))?;
            children.push(child);
        }
        if let Some(port) = routes.exchange_proxy_vsock {
            let serve = crate::connect::serve_vsock(port, self.cid)
                .await
                .map_err(|e| format!("exchange port {port}: {e}"))?;
            *self.exchange.lock().await = Some(tokio::spawn(async move {
                serve.await;
                eprintln!("ALARM caphub-door: exchange port {port} stopped by itself");
            }));
        }
        Ok(())
    }
}

impl Proxies for ProxyProcesses {
    /// All or nothing: a set that can't be started in full is stopped again.
    async fn apply(&self, routes: &BoxRoutes) -> Result<(), String> {
        self.stop().await;
        let started = self.start(routes).await;
        if started.is_err() {
            self.stop().await;
        }
        started
    }

    async fn stop(&self) {
        let mut children = self.children.lock().await;
        for mut c in children.drain(..) {
            let _ = c.kill().await;
        }
        if let Some(t) = self.exchange.lock().await.take() {
            t.abort();
            let _ = t.await;
        }
    }
}

/// Health: an HTTP request to `/.well-known/attestation` over the keys page's TLS (vsock). Any HTTP answer counts.
/// The certificate is not checked: the door trusts nothing the box says, it only asks whether it is up.
pub struct AttestationProbe;

impl Health for AttestationProbe {
    async fn attestation_answers(&self, cid: u32, port: u32, first_boot: bool) -> bool {
        // §63.6: on a first boot the box serves login-authority while it waits for its anchor; attestation after.
        let path = if first_boot {
            LOGIN_AUTHORITY_PROBE
        } else {
            "/.well-known/attestation"
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), probe(cid, port, path))
            .await
            .unwrap_or(false)
    }
}

/// Any HTTP answer counts (the nonce is a fixed, valid-looking value; the door never uses the response).
const LOGIN_AUTHORITY_PROBE: &str =
    "/.well-known/attestation/login-authority?nonce=0000000000000000000000000000000000000000000000000000000000000000";

async fn probe(cid: u32, port: u32, path: &str) -> bool {
    let Ok(s) = tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(cid, port)).await
    else {
        return false;
    };
    let Ok(name) = rustls::pki_types::ServerName::try_from("box.invalid") else {
        return false;
    };
    let Ok(mut tls) = tokio_rustls::TlsConnector::from(probe_config())
        .connect(name, s)
        .await
    else {
        return false;
    };
    if tls
        .write_all(
            format!("GET {path} HTTP/1.1\r\nhost: box.invalid\r\nconnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .is_err()
    {
        return false;
    }
    let mut head = [0u8; 12];
    tls.read_exact(&mut head).await.is_ok() && head.starts_with(b"HTTP/1.1 ")
}

fn probe_config() -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 is supported")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
        .with_no_client_auth();
    Arc::new(cfg)
}

/// Accepts any certificate, but still checks the handshake signature. Health probe only; never used for data.
#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 refused".into()))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Keeps the http type in scope for callers that build an OpsBucket.
pub fn ops_bucket(
    http: DoorHttp,
    endpoint: box_aws::client::Endpoint,
    path_style: Option<String>,
    owner: String,
) -> OpsBucket<DoorHttp>
where
    DoorHttp: AwsHttp,
{
    OpsBucket {
        http,
        endpoint,
        path_style_bucket: path_style,
        owner,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::CredentialSource;
    use box_aws::client::Endpoint;
    use box_aws::imds::ImdsError;
    use box_aws::sigv4::{Credentials, Scope};
    use zeroize::Zeroizing;

    struct Fixed;
    impl CredentialSource for Fixed {
        async fn fetch(&self, now_ms: i64) -> Result<(Credentials, i64), ImdsError> {
            Ok((
                Credentials {
                    access_key_id: "ASIADOOR".into(),
                    secret_access_key: Zeroizing::new("secret".into()),
                    session_token: Some(Zeroizing::new("token".into())),
                },
                now_ms + 3_600_000,
            ))
        }
    }

    fn bucket(path_style: Option<&str>) -> OpsBucket<DoorHttp> {
        bucket_on(DoorHttp::unconnected_for_tests(), path_style)
    }

    fn bucket_on(http: DoorHttp, path_style: Option<&str>) -> OpsBucket<DoorHttp> {
        OpsBucket {
            http,
            endpoint: Endpoint {
                host: "ops.s3.eu-central-1.amazonaws.com".into(),
                scope: Scope {
                    region: "eu-central-1".into(),
                    service: "s3".into(),
                },
            },
            path_style_bucket: path_style.map(String::from),
            owner: "111122223333".into(),
        }
    }

    fn header<'a>(r: &'a SignedRequest, k: &str) -> Option<&'a str> {
        r.headers
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }

    #[tokio::test]
    async fn s71_30_eif_reads_are_signed_with_door_credentials() {
        let creds = DoorCredentials::new(Fixed);
        let s = creds.session(1_765_000_000_000).await.unwrap();
        let key = format!("eif/{}.eif", "a".repeat(96));
        let r = eif_get_request(&bucket(None), &key, &s).unwrap();
        assert_eq!(r.method, "GET");
        assert_eq!(r.path_and_query, format!("/{key}"));
        let auth = header(&r, "authorization").expect("signed");
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=ASIADOOR/"));
        assert!(
            auth.contains("x-amz-expected-bucket-owner"),
            "owner header is signed: {auth}"
        );
        assert_eq!(header(&r, "x-amz-security-token"), Some("token"));
        assert_eq!(
            header(&r, "x-amz-expected-bucket-owner"),
            Some("111122223333")
        );
        let r = eif_get_request(&bucket(Some("ops")), &key, &s).unwrap();
        assert_eq!(r.path_and_query, format!("/ops/{key}"));
    }

    #[tokio::test]
    async fn s71_30_door_credentials_sign_nothing_outside_eif() {
        let creds = DoorCredentials::new(Fixed);
        let s = creds.session(1_765_000_000_000).await.unwrap();
        assert!(eif_get_request(&bucket(None), "entries/000000000001.json", &s).is_err());
        assert!(eif_get_request(&bucket(None), "sealed/x/box-keys-0001.json", &s).is_err());
    }

    // ---- S3Artifacts end to end against a local fake S3 (plain HTTP; nothing leaves the host) ----

    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::net::TcpListener;

    const NOW: i64 = 1_765_000_000_000;

    fn clock() -> i64 {
        NOW
    }

    /// Counts fetches and fails every one (IMDS down / wrong role).
    struct FailingImds(Arc<AtomicU32>);
    impl CredentialSource for FailingImds {
        async fn fetch(&self, _: i64) -> Result<(Credentials, i64), ImdsError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(ImdsError::WrongRole("not the door role".into()))
        }
    }

    /// Counts fetches; never expected to be called.
    struct Untouched(Arc<AtomicU32>);
    impl CredentialSource for Untouched {
        async fn fetch(&self, now_ms: i64) -> Result<(Credentials, i64), ImdsError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Fixed.fetch(now_ms).await
        }
    }

    /// A one-response-per-connection HTTP/1.1 server recording each request head (lower-cased).
    struct FakeS3 {
        addr: String,
        seen: Arc<std::sync::Mutex<Vec<String>>>,
    }

    async fn fake_s3(status: &'static str, body: &'static [u8]) -> FakeS3 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let rec = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                rec.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).to_ascii_lowercase());
                let head = format!(
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nx-amz-request-id: REQ1\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(body).await;
                let _ = s.shutdown().await;
            }
        });
        FakeS3 { addr, seen }
    }

    fn artifacts<S: CredentialSource>(s3: &FakeS3, src: S) -> S3Artifacts<S> {
        S3Artifacts {
            bucket: bucket_on(DoorHttp::plain_for_tests(s3.addr.clone()), None),
            creds: DoorCredentials::new(src),
            clock,
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("door-rt-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn assert_door_signed(head: &str, key: &str) {
        assert!(head.starts_with(&format!("get /{key} ")), "{head}");
        assert!(
            head.contains("authorization: aws4-hmac-sha256 credential=asiadoor/"),
            "signed with door creds: {head}"
        );
        assert!(head.contains("x-amz-security-token: token"), "{head}");
        assert!(
            head.contains("x-amz-expected-bucket-owner: 111122223333"),
            "{head}"
        );
    }

    #[tokio::test]
    async fn s71_30_small_eif_read_is_signed_on_the_wire() {
        let s3 = fake_s3("200 OK", b"{\"manifest\":1}").await;
        let a = artifacts(&s3, Fixed);
        let key = format!("eif/{}.json", "a".repeat(96));
        assert_eq!(a.small(&key, 1024).await.unwrap(), b"{\"manifest\":1}");
        let seen = s3.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_door_signed(&seen[0], &key);
    }

    #[tokio::test]
    async fn s71_30_eif_download_is_signed_and_lands_at_dest() {
        let s3 = fake_s3("200 OK", b"EIFBYTES").await;
        let a = artifacts(&s3, Fixed);
        let pcr0 = "b".repeat(96);
        let dir = scratch("ok");
        let dest = dir.join("box.eif");
        a.eif(&pcr0, &dest).await.unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"EIFBYTES");
        assert!(!dest.with_extension("eif.partial").exists());
        let seen = s3.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_door_signed(&seen[0], &eif_key(&pcr0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn s71_30_eif_denied_leaves_no_file() {
        let s3 = fake_s3("403 Forbidden", b"").await;
        let a = artifacts(&s3, Fixed);
        let dir = scratch("denied");
        let dest = dir.join("box.eif");
        let e = a.eif(&"c".repeat(96), &dest).await.unwrap_err();
        assert!(e.contains("403"), "{e}");
        assert!(!dest.exists());
        assert!(!dest.with_extension("eif.partial").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn s71_30_imds_failure_sends_nothing_not_even_anonymous() {
        let s3 = fake_s3("200 OK", b"must not be read").await;
        let calls = Arc::new(AtomicU32::new(0));
        let a = artifacts(&s3, FailingImds(calls.clone()));
        let key = format!("eif/{}.json", "d".repeat(96));
        assert!(a.small(&key, 1024).await.is_err());
        let dir = scratch("imds");
        let dest = dir.join("box.eif");
        assert!(a.eif(&"d".repeat(96), &dest).await.is_err());
        assert!(!dest.exists());
        assert!(!dest.with_extension("eif.partial").exists());
        assert_eq!(calls.load(Ordering::SeqCst), 2, "IMDS asked each time");
        assert!(s3.seen.lock().unwrap().is_empty(), "no request reached S3");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn s71_30_small_refuses_non_eif_keys_before_imds_or_network() {
        let s3 = fake_s3("200 OK", b"x").await;
        let calls = Arc::new(AtomicU32::new(0));
        let a = artifacts(&s3, Untouched(calls.clone()));
        for key in [
            "entries/000000000001.json",
            "sealed/x/box-keys-0001.json",
            "eifx/a",
        ] {
            assert!(a.small(key, 1024).await.is_err(), "{key}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0, "IMDS not asked");
        assert!(s3.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn download_refuses_non_get() {
        let s3 = fake_s3("200 OK", b"x").await;
        let creds = DoorCredentials::new(Fixed);
        let s = creds.session(NOW).await.unwrap();
        let mut req =
            eif_get_request(&bucket(None), &format!("eif/{}.eif", "e".repeat(96)), &s).unwrap();
        req.method = "PUT";
        let mut out = Vec::new();
        let r = DoorHttp::plain_for_tests(s3.addr.clone())
            .download(req, 1024, &mut out)
            .await;
        assert!(r.is_err());
        assert!(s3.seen.lock().unwrap().is_empty());
    }
}
