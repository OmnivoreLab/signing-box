//! Inbound: the door relays TCP to the enclave's vsock ports; TLS ends inside the box.

use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;
use tokio_rustls::server::TlsStream;
use tokio_vsock::{VsockAddr, VsockListener, VMADDR_CID_ANY};

use crate::peer::PeerIdentity;
use crate::stream::BoxStream;
use crate::tls::MtlsServer;
use crate::{tls, Error};

/// Default time a peer gets to finish the TLS handshake.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Where a listener binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindAddr {
    /// vsock port inside the enclave (any CID); the door relays its public TCP port here.
    Vsock { port: u32 },
    /// TCP on loopback, for tests only (feature `loopback-tests`, never in a shipped build).
    #[cfg(any(test, feature = "loopback-tests"))]
    Tcp(std::net::SocketAddr),
}

enum Inner {
    Vsock(VsockListener),
    #[cfg(any(test, feature = "loopback-tests"))]
    Tcp(tokio::net::TcpListener),
}

/// Accepts raw connections. Run the TLS handshake with a [`Handshaker`] in a separate task so a slow peer never
/// blocks the accept loop.
pub struct Listener {
    inner: Inner,
}

impl Listener {
    pub async fn bind(addr: &BindAddr) -> Result<Self, Error> {
        let inner = match addr {
            BindAddr::Vsock { port } => {
                Inner::Vsock(VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, *port))?)
            }
            #[cfg(any(test, feature = "loopback-tests"))]
            BindAddr::Tcp(sa) => Inner::Tcp(tokio::net::TcpListener::bind(sa).await?),
        };
        Ok(Listener { inner })
    }

    /// The bound address (for a TCP `:0` bind, the port actually chosen).
    pub fn local_addr(&self) -> Result<BindAddr, Error> {
        match &self.inner {
            Inner::Vsock(l) => Ok(BindAddr::Vsock {
                port: l.local_addr()?.port(),
            }),
            #[cfg(any(test, feature = "loopback-tests"))]
            Inner::Tcp(l) => Ok(BindAddr::Tcp(l.local_addr()?)),
        }
    }

    pub async fn accept(&self) -> Result<BoxStream, Error> {
        match &self.inner {
            Inner::Vsock(l) => Ok(BoxStream::Vsock(l.accept().await?.0)),
            #[cfg(any(test, feature = "loopback-tests"))]
            Inner::Tcp(l) => {
                let (s, _) = l.accept().await?;
                s.set_nodelay(true)?;
                Ok(BoxStream::Tcp(s))
            }
        }
    }
}

/// A finished, checked inbound TLS connection.
pub struct Accepted {
    pub stream: TlsStream<BoxStream>,
    /// The verified caller on a mutual-TLS listener; `None` on the browser listener.
    pub peer: Option<PeerIdentity>,
    /// The caller is the canary client ([`crate::peer::CallerPolicy::canary_name`]), not one of the allowed callers.
    pub canary: bool,
    /// SPEC-TLS-11: an ACME tls-alpn-01 validation (ALPN exactly `acme-tls/1`). It got only the challenge certificate;
    /// the caller closes it at once, with no application data.
    pub acme_challenge: bool,
}

impl std::fmt::Debug for Accepted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Accepted")
            .field("peer", &self.peer)
            .field("canary", &self.canary)
            .field("acme_challenge", &self.acme_challenge)
            .finish_non_exhaustive()
    }
}

/// Runs the server handshake with a deadline, then re-checks TLS 1.3 + X25519MLKEM768 + a full handshake and, for
/// mutual TLS, that the verified caller certificate carries a DNS SAN on the listener's allow-list.
#[derive(Clone)]
pub struct Handshaker {
    acceptor: tokio_rustls::TlsAcceptor,
    /// SPEC-TLS-11: the browser listener's ALPN dispatch, `Some((normal, acme))` (see [`Handshaker::browser_with_acme`]).
    acme: Option<(Arc<ServerConfig>, Arc<ServerConfig>)>,
    timeout: Duration,
    /// `Some(allow-list)` on a mutual-TLS listener.
    callers: Option<Arc<[String]>>,
    /// The canary client's name on a mutual-TLS listener that admits one.
    canary: Option<Arc<str>>,
}

impl Handshaker {
    /// For a mutual-TLS listener (PB → box). Only [`tls::mtls_server_config`] builds an [`MtlsServer`].
    pub fn mutual(server: &MtlsServer) -> Self {
        Handshaker {
            acceptor: server.config.clone().into(),
            acme: None,
            timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            callers: Some(server.allowed.clone()),
            canary: server.canary.clone(),
        }
    }

    /// For a config from [`tls::browser_server_config`].
    pub fn browser(config: Arc<ServerConfig>) -> Self {
        Handshaker {
            acceptor: config.into(),
            acme: None,
            timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            callers: None,
            canary: None,
        }
    }

    /// SPEC-TLS-11: the keys-host listener with in-box ACME (RFC 8737 tls-alpn-01). A ClientHello whose ALPN list is
    /// EXACTLY `["acme-tls/1"]` completes with `acme` (from [`tls::acme_challenge_server_config`]: the challenge
    /// certificate only, TLS 1.3, classical X25519 allowed) and comes back as [`Accepted::acme_challenge`]; every
    /// other hello completes with `normal` (a [`tls::browser_server_config`]) under the usual PQ-only check.
    pub fn browser_with_acme(normal: Arc<ServerConfig>, acme: Arc<ServerConfig>) -> Self {
        Handshaker {
            acceptor: normal.clone().into(),
            acme: Some((normal, acme)),
            timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            callers: None,
            canary: None,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub async fn handshake(&self, raw: BoxStream) -> Result<Accepted, Error> {
        let (stream, acme_challenge) = tokio::time::timeout(self.timeout, self.accept(raw))
            .await
            .map_err(|_| Error::HandshakeTimeout)?
            .map_err(Error::from_handshake_io)?;
        if acme_challenge {
            return Ok(Accepted {
                stream,
                peer: None,
                canary: false,
                acme_challenge,
            });
        }
        let (_, conn) = stream.get_ref();
        tls::require_pq_tls13(conn)?;
        let leaf = conn.peer_certificates().and_then(|c| c.first());
        let peer = match (&self.callers, leaf) {
            (Some(allowed), Some(leaf)) => Some(PeerIdentity::from_cert(leaf, allowed)?),
            (Some(_), None) => return Err(Error::MissingPeerCertificate),
            (None, _) => None,
        };
        // Any certificate carrying the canary's name is the canary, whichever name admitted it.
        let canary = match (&self.canary, &peer) {
            (Some(c), Some(p)) => p.dns_names.iter().any(|n| n.as_str() == &**c),
            _ => false,
        };
        Ok(Accepted {
            stream,
            peer,
            canary,
            acme_challenge: false,
        })
    }

    /// The TLS handshake, choosing the config from the ClientHello when ACME is on (one deadline covers both).
    async fn accept(&self, raw: BoxStream) -> std::io::Result<(TlsStream<BoxStream>, bool)> {
        let Some((normal, acme)) = &self.acme else {
            return Ok((self.acceptor.accept(raw).await?, false));
        };
        let start =
            tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), raw).await?;
        if is_acme_hello(&start.client_hello()) {
            Ok((start.into_stream(acme.clone()).await?, true))
        } else {
            Ok((start.into_stream(normal.clone()).await?, false))
        }
    }
}

/// RFC 8737 3: a tls-alpn-01 validation offers exactly one protocol, `acme-tls/1`. Anything else (no ALPN, `h2`, or
/// `acme-tls/1` next to another protocol) is an ordinary browser connection.
fn is_acme_hello(hello: &rustls::server::ClientHello<'_>) -> bool {
    let Some(alpn) = hello.alpn() else {
        return false;
    };
    let offered: Vec<&[u8]> = alpn.collect();
    offered == [tls::ACME_TLS_ALPN]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{CertSlot, TlsIdentity};
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
    };
    use rustls::{DigitallySignedStruct, SignatureScheme};

    #[derive(Debug)]
    struct AcceptAny;

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            tls::pq_only_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    // GUARD: a mutual handshaker whose config does not demand a client certificate still refuses a caller without
    // one (only reachable by building MtlsServer inside the crate).
    #[tokio::test]
    async fn mutual_handshaker_requires_peer_certificate() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["box.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let slot = CertSlot::new();
        let id = TlsIdentity {
            cert_chain: vec![cert.der().clone()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        };
        slot.install_unattested(id).unwrap();
        let server = MtlsServer {
            config: tls::browser_server_config(slot).unwrap(),
            allowed: vec!["pb.test".to_string()].into(),
            canary: None,
        };
        let listener = Listener::bind(&BindAddr::Tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let BindAddr::Tcp(addr) = listener.local_addr().unwrap() else {
            panic!("tcp")
        };
        let client = rustls::ClientConfig::builder_with_provider(tls::pq_only_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth();
        let dial = tokio::spawn(async move {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let _ = tokio_rustls::TlsConnector::from(Arc::new(client))
                .connect(ServerName::try_from("box.test").unwrap(), tcp)
                .await;
        });
        let raw = listener.accept().await.unwrap();
        let r = Handshaker::mutual(&server).handshake(raw).await;
        assert!(
            matches!(r, Err(Error::MissingPeerCertificate)),
            "{:?}",
            r.map(|a| a.peer)
        );
        let _ = dial.await;
    }

    // -----------------------------------------------------------------------------------------------------------
    // The keys-host listener's ACME tls-alpn-01 dispatch
    // -----------------------------------------------------------------------------------------------------------

    fn slot_for(name: &str) -> (Arc<CertSlot>, CertificateDer<'static>) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec![name.to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let slot = CertSlot::new();
        slot.install_unattested(TlsIdentity {
            cert_chain: vec![cert.der().clone()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        })
        .unwrap();
        (slot, cert.der().clone())
    }

    struct Acme {
        handshaker: Handshaker,
        normal_cert: CertificateDer<'static>,
        challenge_cert: CertificateDer<'static>,
    }

    fn acme_listener() -> Acme {
        let (normal, normal_cert) = slot_for("keys.test");
        let (challenge, challenge_cert) = slot_for("keys.test");
        Acme {
            handshaker: Handshaker::browser_with_acme(
                tls::browser_server_config(normal).unwrap(),
                tls::acme_challenge_server_config(challenge).unwrap(),
            ),
            normal_cert,
            challenge_cert,
        }
    }

    /// One handshake: the client (`pq` = X25519MLKEM768 only, else classical X25519 only) offering `alpn`. Returns the
    /// server's result and the certificate the client saw (None if the client's handshake failed).
    async fn dial(
        h: &Handshaker,
        pq: bool,
        alpn: &[&[u8]],
    ) -> (Result<Accepted, Error>, Option<CertificateDer<'static>>) {
        let provider = if pq {
            tls::pq_only_provider()
        } else {
            let base = rustls::crypto::aws_lc_rs::default_provider();
            Arc::new(rustls::crypto::CryptoProvider {
                kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
                ..base
            })
        };
        let mut client = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth();
        client.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let listener = Listener::bind(&BindAddr::Tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let BindAddr::Tcp(addr) = listener.local_addr().unwrap() else {
            panic!("tcp")
        };
        let client = tokio::spawn(async move {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let s = tokio_rustls::TlsConnector::from(Arc::new(client))
                .connect(ServerName::try_from("keys.test").unwrap(), tcp)
                .await
                .ok()?;
            s.get_ref().1.peer_certificates()?.first().cloned()
        });
        let raw = listener.accept().await.unwrap();
        let r = h.handshake(raw).await;
        let seen = client.await.unwrap();
        (r, seen)
    }

    // ACME ALPN alone: the challenge certificate, even over classical X25519.
    #[tokio::test]
    async fn acme_alpn_alone_gets_the_challenge_cert_even_over_classical_x25519() {
        let a = acme_listener();
        for pq in [false, true] {
            let (r, seen) = dial(&a.handshaker, pq, &[tls::ACME_TLS_ALPN]).await;
            let r = r.unwrap();
            assert!(r.acme_challenge && r.peer.is_none());
            assert_eq!(seen.as_ref(), Some(&a.challenge_cert), "pq={pq}");
        }
    }

    // Browsers: the keys certificate, post-quantum key exchange only.
    #[tokio::test]
    async fn browsers_get_the_keys_cert_and_stay_pq_only() {
        let a = acme_listener();
        for alpn in [&[][..], &[b"h2".as_slice(), b"http/1.1"][..]] {
            let (r, seen) = dial(&a.handshaker, true, alpn).await;
            assert!(!r.unwrap().acme_challenge);
            assert_eq!(seen.as_ref(), Some(&a.normal_cert));
            // Required test:a non-ACME client offering only X25519 is refused.
            let (r, seen) = dial(&a.handshaker, false, alpn).await;
            assert!(r.is_err() && seen.is_none(), "classical non-ACME must fail");
        }
    }

    // ACME ALPN offered beside another protocol: treated as an ordinary browser.
    #[tokio::test]
    async fn acme_alpn_beside_another_protocol_is_an_ordinary_browser() {
        let a = acme_listener();
        let both: &[&[u8]] = &[tls::ACME_TLS_ALPN, b"h2"];
        // Over classical X25519 it is refused (the exception needs exactly acme-tls/1)...
        let (r, seen) = dial(&a.handshaker, false, both).await;
        assert!(r.is_err() && seen.is_none());
        // ...and over PQ it is a normal connection: never the challenge certificate.
        let (r, seen) = dial(&a.handshaker, true, both).await;
        match r {
            Ok(acc) => {
                assert!(!acc.acme_challenge);
                assert_eq!(seen.as_ref(), Some(&a.normal_cert));
            }
            // rustls refuses an ALPN list with no overlap; either way no challenge certificate was served.
            Err(_) => assert!(seen.is_none()),
        }
    }

    // ACME ALPN with no pending challenge: refused.
    #[tokio::test]
    async fn acme_with_no_pending_challenge_is_refused() {
        let (normal, _) = slot_for("keys.test");
        let h = Handshaker::browser_with_acme(
            tls::browser_server_config(normal).unwrap(),
            tls::acme_challenge_server_config(CertSlot::new()).unwrap(),
        );
        let (r, seen) = dial(&h, false, &[tls::ACME_TLS_ALPN]).await;
        assert!(r.is_err() && seen.is_none());
    }

    // A silent client still hits the handshake deadline.
    #[tokio::test]
    async fn a_silent_client_still_hits_the_handshake_deadline() {
        let h = acme_listener()
            .handshaker
            .with_timeout(Duration::from_millis(200));
        let listener = Listener::bind(&BindAddr::Tcp("127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let BindAddr::Tcp(addr) = listener.local_addr().unwrap() else {
            panic!("tcp")
        };
        let _tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let raw = listener.accept().await.unwrap();
        assert!(matches!(
            h.handshake(raw).await,
            Err(Error::HandshakeTimeout)
        ));
    }
}
