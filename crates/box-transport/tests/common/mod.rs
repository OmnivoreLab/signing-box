//! Test PKI and peers. Keys are generated per run; nothing here is a real key.
#![allow(dead_code, unused_imports)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use box_transport::identity::{self, spki_sha256, CertSlot, TlsIdentity};
use box_transport::listen::{BindAddr, Handshaker, Listener};
use box_transport::peer::{PeerIdentity, PolicyError};
use box_transport::Error;
use pb_formats::Hash32;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, HandshakeKind,
    NamedGroup, ServerConfig, SignatureScheme, SupportedProtocolVersion,
};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

pub const PB_NAME: &str = "pb-api.example.test";
pub const LEDGER_NAME: &str = "ledger.example.test";
pub const KEYS_HOST: &str = "keys.capcore.dev";
pub const BOX_NAME: &str = "box.example.test";

/// Bound on every test's network wait, so a regression hangs for seconds, not forever.
pub const T: Duration = Duration::from_secs(10);

pub use aws_lc_rs::kx_group::{
    MLKEM768, SECP256R1, SECP256R1MLKEM768, SECP384R1, X25519, X25519MLKEM768,
};
pub static TLS13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
pub static TLS12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
pub static TLS12_13: &[&SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

pub type Kx = Vec<&'static dyn SupportedKxGroup>;

pub struct Ca {
    params: CertificateParams,
    key: KeyPair,
    pub cert: CertificateDer<'static>,
    /// Intermediates between this CA and the root (this CA first; empty for a root).
    pub chain_up: Vec<CertificateDer<'static>>,
}

pub struct Leaf {
    /// Leaf first, then the intermediates up to (not including) the root.
    pub chain: Vec<CertificateDer<'static>>,
    pub cert: CertificateDer<'static>,
    pub key_pkcs8: Vec<u8>,
}

impl Leaf {
    pub fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_pkcs8.clone()))
    }
    pub fn identity(&self) -> TlsIdentity {
        TlsIdentity {
            cert_chain: self.chain.clone(),
            key: self.key(),
        }
    }
    pub fn spki(&self) -> Hash32 {
        spki_sha256(&self.cert).unwrap()
    }
    /// The same certificate without its intermediates.
    pub fn leaf_only(&self) -> Leaf {
        Leaf {
            chain: vec![self.cert.clone()],
            cert: self.cert.clone(),
            key_pkcs8: self.key_pkcs8.clone(),
        }
    }
}

fn ca_params(cn: &str) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, cn);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params
}

impl Ca {
    pub fn new(cn: &str) -> Self {
        let key = KeyPair::generate().unwrap();
        let params = ca_params(cn);
        let cert = params.self_signed(&key).unwrap().der().clone();
        Ca {
            params,
            key,
            cert,
            chain_up: vec![],
        }
    }

    /// A sub-CA issued by this CA.
    pub fn intermediate(&self, cn: &str) -> Ca {
        let key = KeyPair::generate().unwrap();
        let params = ca_params(cn);
        let cert = params
            .signed_by(&key, &Issuer::from_params(&self.params, &self.key))
            .unwrap()
            .der()
            .clone();
        let mut chain_up = vec![cert.clone()];
        chain_up.extend(self.chain_up.iter().cloned());
        Ca {
            params,
            key,
            cert,
            chain_up,
        }
    }

    /// Leaf valid from now+`start` seconds for `lifetime` seconds; `tweak` adjusts the parameters last.
    pub fn issue_with(
        &self,
        names: &[&str],
        eku: &[ExtendedKeyUsagePurpose],
        start: i64,
        lifetime: i64,
        tweak: impl FnOnce(&mut CertificateParams),
    ) -> Leaf {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params =
            CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, names.first().copied().unwrap_or("leaf"));
        params.extended_key_usages = eku.to_vec();
        let now = OffsetDateTime::now_utc();
        params.not_before = now + time::Duration::seconds(start);
        params.not_after = now + time::Duration::seconds(start + lifetime);
        tweak(&mut params);
        let cert = params
            .signed_by(&key, &Issuer::from_params(&self.params, &self.key))
            .unwrap()
            .der()
            .clone();
        let mut chain = vec![cert.clone()];
        chain.extend(self.chain_up.iter().cloned());
        Leaf {
            chain,
            cert,
            key_pkcs8: key.serialize_der(),
        }
    }

    /// A 1-hour serverAuth leaf for `name` over an existing key (e.g. the keys-page cert over the box TLS key).
    pub fn server_over(&self, name: &str, pkcs8: &[u8]) -> Leaf {
        let key = KeyPair::try_from(pkcs8).unwrap();
        let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params
            .signed_by(&key, &Issuer::from_params(&self.params, &self.key))
            .unwrap()
            .der()
            .clone();
        let mut chain = vec![cert.clone()];
        chain.extend(self.chain_up.iter().cloned());
        Leaf {
            chain,
            cert,
            key_pkcs8: pkcs8.to_vec(),
        }
    }

    pub fn issue(
        &self,
        names: &[&str],
        eku: &[ExtendedKeyUsagePurpose],
        start: i64,
        lifetime: i64,
    ) -> Leaf {
        self.issue_with(names, eku, start, lifetime, |_| {})
    }

    /// An OpenBao-style caller certificate: 1 hour, backdated 30 s, EKU clientAuth.
    pub fn caller(&self, name: &str) -> Leaf {
        self.issue(&[name], &[ExtendedKeyUsagePurpose::ClientAuth], -30, 3600)
    }

    /// An OpenBao-style server certificate: 1 hour, backdated 30 s, EKU serverAuth.
    pub fn server(&self, name: &str) -> Leaf {
        self.issue(&[name], &[ExtendedKeyUsagePurpose::ServerAuth], -30, 3600)
    }
}

/// The box TLS key (ECDSA P-256, as box-attest-seal makes it) with its self-issued mTLS certificate.
pub fn box_leaf() -> Leaf {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    box_leaf_over(&key.serialize_der())
}

pub fn box_leaf_over(pkcs8: &[u8]) -> Leaf {
    let now = SystemTime::now();
    let cert = identity::self_issued_cert(
        &PrivatePkcs8KeyDer::from(pkcs8.to_vec()),
        BOX_NAME,
        now - Duration::from_secs(60),
        now + Duration::from_secs(30 * 86400),
    )
    .unwrap();
    Leaf {
        chain: vec![cert.clone()],
        cert,
        key_pkcs8: pkcs8.to_vec(),
    }
}

pub fn slot_with(leaf: &Leaf) -> Arc<CertSlot> {
    let slot = CertSlot::new();
    slot.install_unattested(leaf.identity()).unwrap();
    slot
}

pub fn provider_with(kx: Kx) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: kx,
        ..aws_lc_rs::default_provider()
    })
}

/// Pins one SPKI hash, the way PB and the ledger pin the box's attested key. Works as server- or client-cert verifier.
#[derive(Debug)]
pub struct SpkiPin {
    pub spki: Hash32,
    provider: Arc<CryptoProvider>,
}

impl SpkiPin {
    pub fn new(spki: Hash32) -> Arc<Self> {
        Arc::new(SpkiPin {
            spki,
            provider: Arc::new(aws_lc_rs::default_provider()),
        })
    }
    fn check(&self, cert: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        match spki_sha256(cert) {
            Ok(h) if h == self.spki => Ok(()),
            _ => Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            )),
        }
    }
}

impl ServerCertVerifier for SpkiPin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _i: &[CertificateDer<'_>],
        _n: &ServerName<'_>,
        _o: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity)
            .map(|_| ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            c,
            d,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            d,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl ClientCertVerifier for SpkiPin {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _i: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity)
            .map(|_| ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            c,
            d,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            d,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Serves one fixed certificate and records the key-exchange groups each ClientHello offered.
#[derive(Debug)]
pub struct RecordingResolver {
    key: Arc<CertifiedKey>,
    pub offered: Mutex<Vec<Vec<NamedGroup>>>,
}

impl RecordingResolver {
    pub fn new(leaf: &Leaf) -> Arc<Self> {
        let key = CertifiedKey::from_der(
            leaf.chain.clone(),
            leaf.key(),
            &aws_lc_rs::default_provider(),
        )
        .unwrap();
        Arc::new(RecordingResolver {
            key: Arc::new(key),
            offered: Mutex::new(vec![]),
        })
    }
}

impl ResolvesServerCert for RecordingResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.offered
            .lock()
            .unwrap()
            .push(hello.named_groups().unwrap_or(&[]).to_vec());
        Some(self.key.clone())
    }
}

/// A PB-like caller: pins the box SPKI, presents `client`'s chain (if any), offers `kx` and `versions`.
pub fn caller_config(
    box_spki: &Hash32,
    client: Option<&Leaf>,
    kx: Kx,
    versions: &[&'static SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    let b = ClientConfig::builder_with_provider(provider_with(kx))
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(SpkiPin::new(box_spki.clone()));
    Arc::new(match client {
        Some(l) => b.with_client_auth_cert(l.chain.clone(), l.key()).unwrap(),
        None => b.with_no_client_auth(),
    })
}

/// A browser-like client: trusts `ca` (the keys-page certificate's root), no client certificate.
pub fn browser_config(
    ca: &Ca,
    kx: Kx,
    versions: &[&'static SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.cert.clone()).unwrap();
    Arc::new(
        ClientConfig::builder_with_provider(provider_with(kx))
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// What the box-side listener saw for one connection.
#[derive(Debug)]
pub struct ServerSaw {
    pub peer: Option<PeerIdentity>,
    pub group: Option<NamedGroup>,
    pub kind: Option<HandshakeKind>,
}

pub type Saw = Result<ServerSaw, Error>;

/// Bind a box listener on loopback and handle `n` connections with `hs`; each result is sent back in order.
pub async fn serve(hs: Handshaker, n: usize) -> (SocketAddr, JoinHandle<Vec<Saw>>) {
    let listener = Listener::bind(&BindAddr::Tcp("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    let addr = match listener.local_addr().unwrap() {
        BindAddr::Tcp(a) => a,
        other => panic!("unexpected {other:?}"),
    };
    let task = tokio::spawn(async move {
        let mut out = Vec::new();
        for _ in 0..n {
            let raw = tokio::time::timeout(T, listener.accept())
                .await
                .expect("accept timed out")
                .unwrap();
            let r = match hs.handshake(raw).await {
                Ok(mut acc) => {
                    let (_, conn) = acc.stream.get_ref();
                    let saw = ServerSaw {
                        peer: acc.peer.clone(),
                        group: conn.negotiated_key_exchange_group().map(|g| g.name()),
                        kind: conn.handshake_kind(),
                    };
                    let _ = acc.stream.write_all(b"ok").await;
                    let _ = acc.stream.shutdown().await;
                    Ok(saw)
                }
                Err(e) => Err(e),
            };
            out.push(r);
        }
        out
    });
    (addr, task)
}

pub async fn one(task: JoinHandle<Vec<Saw>>) -> Saw {
    tokio::time::timeout(T, task)
        .await
        .expect("server timed out")
        .unwrap()
        .pop()
        .unwrap()
}

/// Dial `addr` with `cfg` and SNI `name`; succeed only if the box's "ok" arrives (TLS 1.3 client-auth failures
/// surface on the first read).
pub async fn dial(
    addr: SocketAddr,
    cfg: Arc<ClientConfig>,
    name: &str,
) -> Result<Option<NamedGroup>, String> {
    let fut = async {
        let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        let mut tls = tokio_rustls::TlsConnector::from(cfg)
            .connect(ServerName::try_from(name.to_owned()).unwrap(), tcp)
            .await
            .map_err(|e| format!("handshake: {e}"))?;
        let mut buf = [0u8; 2];
        tls.read_exact(&mut buf)
            .await
            .map_err(|e| format!("read: {e}"))?;
        if &buf != b"ok" {
            return Err("unexpected payload".into());
        }
        Ok(tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name()))
    };
    tokio::time::timeout(T, fut)
        .await
        .map_err(|_| "dial timed out".to_string())?
}

/// The rustls error the box-side handshake failed with.
pub fn tls_err(r: &Saw) -> &rustls::Error {
    match r {
        Err(Error::Tls(e)) => e,
        other => panic!("expected a TLS refusal, got {other:?}"),
    }
}

/// The certificate error the box-side handshake failed with.
pub fn cert_err(r: &Saw) -> &CertificateError {
    match tls_err(r) {
        rustls::Error::InvalidCertificate(c) => c,
        other => panic!("expected InvalidCertificate, got {other:?}"),
    }
}

/// The caller-policy error (box-transport's own layer, after webpki).
pub fn policy_err(e: &rustls::Error) -> PolicyError {
    match e {
        rustls::Error::InvalidCertificate(CertificateError::Other(o)) => {
            o.0.downcast_ref::<PolicyError>()
                .expect("PolicyError")
                .clone()
        }
        other => panic!("expected a policy refusal, got {other:?}"),
    }
}

/// What a plain test server saw: the client's SPKI (if any) and the handshake kind, or its rustls error.
pub type PlainResult = Result<(Option<Hash32>, Option<HandshakeKind>), rustls::Error>;

/// A plain rustls server (ledger / exchange / AWS stand-in) for `n` connections. Returns the last connection's
/// client SPKI (if any) and handshake kind, or the server-side rustls error.
pub struct PlainServer {
    pub addr: SocketAddr,
    pub task: JoinHandle<PlainResult>,
}

pub async fn serve_plain(cfg: Arc<ServerConfig>, n: usize) -> PlainServer {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut last = Ok((None, None));
        for _ in 0..n {
            let (s, _) = tokio::time::timeout(T, l.accept())
                .await
                .expect("accept timed out")
                .unwrap();
            last = match tokio_rustls::TlsAcceptor::from(cfg.clone()).accept(s).await {
                Ok(mut tls) => {
                    let (_, conn) = tls.get_ref();
                    let spki = conn
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .map(|c| spki_sha256(c).unwrap());
                    let kind = conn.handshake_kind();
                    let _ = tls.write_all(b"ok").await;
                    let _ = tls.shutdown().await;
                    Ok((spki, kind))
                }
                Err(e) => Err(e
                    .get_ref()
                    .and_then(|i| i.downcast_ref::<rustls::Error>())
                    .cloned()
                    .unwrap_or_else(|| rustls::Error::General(e.to_string()))),
            };
        }
        last
    });
    PlainServer { addr, task }
}

pub async fn plain_result(s: PlainServer) -> PlainResult {
    tokio::time::timeout(T, s.task)
        .await
        .expect("server timed out")
        .unwrap()
}

pub async fn read_ok<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> bool {
    let mut b = [0u8; 2];
    matches!(
        tokio::time::timeout(T, s.read_exact(&mut b)).await,
        Ok(Ok(_))
    ) && &b == b"ok"
}

/// The enclave clock as a rustls time provider (tests only: production passes the box's trusted clock, FORMATS §64.2).
pub fn sys() -> Arc<dyn rustls::time_provider::TimeProvider> {
    Arc::new(rustls::time_provider::DefaultTimeProvider)
}
