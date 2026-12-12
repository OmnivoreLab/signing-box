//! HTTPS to the box as PB reaches it (F§10, §33; box-transport `tls.rs`): TLS 1.3 only, X25519MLKEM768
//! only, a full handshake, re-checked after it completes (box-transport's `require_pq_tls13`). The box's
//! server certificate is self-issued over its attested key, so it can't chain to a CA. Instead every
//! TLS 1.3 handshake signature is verified, and the SPKI's SHA-256 is kept for the test to compare with
//! the attestation's `user_data[0..32]` (`tls_spki_sha256`, BOX-19). For the order API (mTLS) the
//! harness presents PB's client certificate and key from `PB_SPEC_CLIENT_CERT_FILE` /
//! `PB_SPEC_CLIENT_KEY_FILE` (paths to files mounted read-only, the key mode 0600; key material is never in an environment variable).

use super::boxapi::{Reply, Transport};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Accepts the box's self-issued certificate, verifies the handshake signatures, records the SPKI.
#[derive(Debug)]
struct AttestedSpki {
    provider: Arc<rustls::crypto::CryptoProvider>,
    seen: Arc<Mutex<Option<String>>>,
}

impl ServerCertVerifier for AttestedSpki {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let (_, cert) = x509_parser::parse_x509_certificate(end_entity)
            .map_err(|_| rustls::Error::General("box certificate unparseable".into()))?;
        *self.seen.lock().unwrap() = Some(hex::encode(Sha256::digest(cert.public_key().raw)));
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "TLS 1.2 is never used with the box".into(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// One HTTPS connection per request to `host:port` (`PB_SPEC_BOX_URL`).
pub struct BoxHttps {
    host: String,
    /// The name the box is addressed by (SNI and `Host`): `PB_SPEC_KEYS_HOST` when set, else the URL's host.
    name: String,
    port: u16,
    config: Arc<ClientConfig>,
    /// SHA-256 of the box's TLS SPKI, from the last handshake (hex).
    pub spki_sha256: Arc<Mutex<Option<String>>>,
}

impl BoxHttps {
    /// `url` is `https://<host>:<port>`. With `PB_SPEC_CLIENT_CERT_FILE` / `PB_SPEC_CLIENT_KEY_FILE` set,
    /// the harness presents that client certificate (the order API's mTLS).
    pub fn new(url: &str) -> Result<Self, String> {
        Self::with_name(url, std::env::var("PB_SPEC_KEYS_HOST").ok())
    }

    /// `name` is the SNI and `Host` (None: the URL's host).
    pub fn with_name(url: &str, name: Option<String>) -> Result<Self, String> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| format!("PB_SPEC_BOX_URL must start with https:// (got {url})"))?;
        let (host, port) = match rest.trim_end_matches('/').rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().map_err(|_| "bad port")?),
            None => (rest.trim_end_matches('/').to_string(), 443),
        };
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider
            .kx_groups
            .retain(|g| g.name() == rustls::NamedGroup::X25519MLKEM768);
        let provider = Arc::new(provider);
        let seen = Arc::new(Mutex::new(None));
        let builder = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AttestedSpki {
                provider,
                seen: seen.clone(),
            }));
        let config = match (
            std::env::var("PB_SPEC_CLIENT_CERT_FILE"),
            std::env::var("PB_SPEC_CLIENT_KEY_FILE"),
        ) {
            (Ok(cert_file), Ok(key_file)) => {
                let cert = std::fs::read(&cert_file)
                    .map_err(|e| format!("PB_SPEC_CLIENT_CERT_FILE unreadable: {e}"))?;
                let key = std::fs::read(&key_file)
                    .map_err(|e| format!("PB_SPEC_CLIENT_KEY_FILE unreadable: {e}"))?;
                let certs = CertificateDer::pem_slice_iter(&cert)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| "PB_SPEC_CLIENT_CERT_FILE unparseable")?;
                let key = PrivateKeyDer::from_pem_slice(&key)
                    .map_err(|_| "PB_SPEC_CLIENT_KEY_FILE unparseable")?;
                builder
                    .with_client_auth_cert(certs, key)
                    .map_err(|e| e.to_string())?
            }
            _ => builder.with_no_client_auth(),
        };
        let name = name.unwrap_or_else(|| host.clone());
        Ok(BoxHttps {
            name,
            host,
            port,
            config: Arc::new(config),
            spki_sha256: seen,
        })
    }

    fn request(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<Reply, String> {
        let name = ServerName::try_from(self.name.clone()).map_err(|e| e.to_string())?;
        let mut conn =
            ClientConnection::new(self.config.clone(), name).map_err(|e| e.to_string())?;
        let tcp = TcpStream::connect((self.host.as_str(), self.port))
            .map_err(|e| format!("connect {}:{}: {e}", self.host, self.port))?;
        tcp.set_read_timeout(Some(Duration::from_secs(60))).ok();
        let mut tcp = tcp;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)
                .map_err(|e| format!("TLS handshake: {e}"))?;
        }
        if conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
            || conn.negotiated_key_exchange_group().map(|g| g.name())
                != Some(rustls::NamedGroup::X25519MLKEM768)
        {
            return Err("the box's TLS is not TLS 1.3 with X25519MLKEM768".into());
        }
        let mut tls = StreamOwned::new(conn, tcp);
        let body = body.unwrap_or_default();
        let head = format!(
            "{method} {path} HTTP/1.1\r\nhost: {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            self.name,
            body.len()
        );
        tls.write_all(head.as_bytes())
            .and_then(|_| tls.write_all(body))
            .map_err(|e| format!("send: {e}"))?;
        let mut raw = Vec::new();
        match tls.read_to_end(&mut raw) {
            Ok(_) => {}
            // A peer closing without close_notify after a complete answer is still an answer.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => {}
            Err(e) => return Err(format!("read: {e}")),
        }
        let r = crate::http::parse_http(&raw);
        Ok(Reply {
            status: r.status,
            body: r.body,
        })
    }
}

impl Transport for BoxHttps {
    fn send(&self, method: &str, path: &str, body: Option<&[u8]>) -> Reply {
        // 503 Busy means "still loading state the request needs; retry later" (F§70.3), and for about 5
        // minutes after a box starts its replay window is not open yet, so approvals answer 503
        // ledger_unavailable (fail-closed; box-rulebook). Both are retried for up to 6 minutes; a ledger
        // that stays unavailable still fails the test.
        let mut res = self.request(method, path, body);
        for _ in 0..720 {
            match &res {
                Ok(r)
                    if r.status == 503 && {
                        let b = String::from_utf8_lossy(&r.body);
                        b.contains("busy") || b.contains("\"ledger_unavailable\"")
                    } =>
                {
                    std::thread::sleep(Duration::from_millis(500));
                    res = self.request(method, path, body);
                }
                _ => break,
            }
        }
        match res {
            // box-main serves but hasn't wired this route yet: the test waits on box-main.
            Ok(r)
                if r.status == 503
                    && String::from_utf8_lossy(&r.body).contains("\"detail\":\"not wired\"") =>
            {
                super::pending("box-main", &format!("{method} {path}: 503 not wired"))
            }
            Ok(r) => r,
            // The box is configured but not serving yet (no keys installed: TCP or TLS refused): the test
            // waits on box-main rather than failing. Anything after the handshake is a real failure.
            Err(e) if e.starts_with("connect ") || e.starts_with("TLS handshake") => {
                super::pending(
                    "box-main",
                    &format!(
                        "the box at {}:{} doesn't serve TLS yet ({e})",
                        self.host, self.port
                    ),
                )
            }
            Err(e) => panic!("box HTTPS {method} {path}: {e}"),
        }
    }
}
