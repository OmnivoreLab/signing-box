//! TLS profiles. SPEC "Connections and cryptography":
//! - links where both ends are ours (PB → box, box → ledger): mutual TLS 1.3, X25519MLKEM768 only;
//! - browser → keys page and generic signing screen: TLS 1.3, X25519MLKEM768 only, older browsers refused
//!   (FORMATS §13.15: the box never completes a classic handshake);
//! - box → KMS: TLS 1.3, X25519MLKEM768 required ("quantum-safe where AWS supports it (KMS does)");
//! - box → exchanges, S3, STS, Roles Anywhere: TLS 1.3, X25519MLKEM768 preferred, classic allowed.
//!
//! No profile resumes sessions or sends/accepts 0-RTT, so every connection runs a full handshake and every peer
//! certificate is verified again (our services hold 1-hour certificates). The post-handshake checks refuse a
//! resumed session as well, in case a config is ever built elsewhere.

use std::sync::Arc;

use rustls::client::Resumption;
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::CertificateDer;
use rustls::server::NoServerSessionStorage;
use rustls::time_provider::TimeProvider;
use rustls::{
    ClientConfig, CommonState, HandshakeKind, NamedGroup, ProtocolVersion, RootCertStore,
    ServerConfig, SupportedCipherSuite,
};

use crate::identity::CertSlot;
use crate::peer::{CallerPolicy, PinnedCaVerifier, PinnedServerVerifier};
use crate::Error;

/// The only key exchange the box accepts on links it controls.
pub const REQUIRED_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

fn tls13_suites(base: &CryptoProvider) -> Vec<SupportedCipherSuite> {
    base.cipher_suites
        .iter()
        .copied()
        .filter(|s| matches!(s, SupportedCipherSuite::Tls13(_)))
        .collect()
}

/// aws-lc-rs provider with TLS 1.3 suites and X25519MLKEM768 as the only key exchange.
pub fn pq_only_provider() -> Arc<CryptoProvider> {
    let base = aws_lc_rs::default_provider();
    Arc::new(CryptoProvider {
        cipher_suites: tls13_suites(&base),
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..base
    })
}

/// aws-lc-rs provider with TLS 1.3 suites, X25519MLKEM768 first and classic X25519 / P-256 as fallback.
/// Only for peers we don't control.
pub fn pq_preferred_provider() -> Arc<CryptoProvider> {
    let base = aws_lc_rs::default_provider();
    use aws_lc_rs::kx_group::{SECP256R1, X25519, X25519MLKEM768};
    Arc::new(CryptoProvider {
        cipher_suites: tls13_suites(&base),
        kx_groups: vec![X25519MLKEM768, X25519, SECP256R1],
        ..base
    })
}

fn harden_server(mut cfg: ServerConfig) -> Arc<ServerConfig> {
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    cfg.max_early_data_size = 0;
    Arc::new(cfg)
}

fn harden_client(mut cfg: ClientConfig) -> Arc<ClientConfig> {
    cfg.resumption = Resumption::disabled();
    cfg.enable_early_data = false;
    Arc::new(cfg)
}

/// Server side of PB → box: built only by [`mtls_server_config`], so a mutual-TLS listener cannot be started with
/// a config that skips the caller policy.
#[derive(Clone, Debug)]
pub struct MtlsServer {
    pub(crate) config: Arc<ServerConfig>,
    pub(crate) allowed: Arc<[String]>,
    /// The canary client's name (also in `allowed`), if one is admitted.
    pub(crate) canary: Option<Arc<str>>,
}

/// Server side of PB → box (and any other caller of ours): mutual TLS 1.3, X25519MLKEM768 only. The caller's
/// certificate must be issued by the pinned OpenBao CA and meet `policy` (FORMATS §13.14). The box presents the
/// certificate in `cert` (its attested key on a self-issued certificate).
/// Certificate validity is judged by `time`: the box's trusted clock (FORMATS §47, §64.2), never the enclave clock, so a
/// host can't wind the clock back to revive an expired caller certificate. A provider answering `None` (no trusted time
/// yet) fails every handshake.
pub fn mtls_server_config(
    cert: Arc<CertSlot>,
    policy: &CallerPolicy,
    time: Arc<dyn TimeProvider>,
) -> Result<MtlsServer, Error> {
    let provider = pq_only_provider();
    let verifier = PinnedCaVerifier::new(policy, provider.clone())?;
    let (allowed, canary) = policy.admitted()?;
    let cfg = ServerConfig::builder_with_details(provider, time)
        .with_protocol_versions(TLS13_ONLY)?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_cert_resolver(cert);
    Ok(MtlsServer {
        config: harden_server(cfg),
        allowed: allowed.into(),
        canary: canary.map(Arc::from),
    })
}

/// Server side of browser → keys page: TLS 1.3, X25519MLKEM768 only, no client certificate.
/// A browser without X25519MLKEM768 fails the handshake; the box never completes a classic one.
pub fn browser_server_config(cert: Arc<CertSlot>) -> Result<Arc<ServerConfig>, Error> {
    let cfg = ServerConfig::builder_with_provider(pq_only_provider())
        .with_protocol_versions(TLS13_ONLY)?
        .with_no_client_auth()
        .with_cert_resolver(cert);
    Ok(harden_server(cfg))
}

/// RFC 8737's ALPN protocol id for tls-alpn-01 validations.
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// SPEC-TLS-11, FORMATS 71.84: the config for ACME tls-alpn-01 validations on the keys-host listener, used only for a
/// ClientHello offering exactly `acme-tls/1` ([`crate::listen::Handshaker::browser_with_acme`]). TLS 1.3; X25519MLKEM768
/// preferred, classical X25519/P-256 allowed (the CA's validator isn't known to offer ML-KEM). `challenges` serves only
/// the throwaway RFC 8737 challenge certificate (by exact SNI, while an order is pending); the connection carries no
/// application data and is closed after the handshake.
pub fn acme_challenge_server_config(
    challenges: Arc<dyn rustls::server::ResolvesServerCert>,
) -> Result<Arc<ServerConfig>, Error> {
    let mut cfg = ServerConfig::builder_with_provider(pq_preferred_provider())
        .with_protocol_versions(TLS13_ONLY)?
        .with_no_client_auth()
        .with_cert_resolver(challenges);
    cfg.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
    Ok(harden_server(cfg))
}

/// The box's mutual-TLS client config. Only [`mtls_client_config`] makes one, and only it is accepted by
/// `Connector::connect_mtls`: a public-TLS config handed over by mistake would trust any public CA
/// for our services' names and present no client certificate.
#[derive(Clone, Debug)]
pub struct MtlsClient(pub(crate) Arc<ClientConfig>);

impl MtlsClient {
    /// Read-only view, for inspection (an `MtlsClient` is still made only by [`mtls_client_config`]).
    pub fn config(&self) -> &Arc<ClientConfig> {
        &self.0
    }
}

/// Client side of box → ledger (and other services of ours): mutual TLS 1.3, X25519MLKEM768 only. The server's
/// certificate must be issued by `pinned_cas` (OpenBao), name the host dialled, last at most 1 h + 60 s and carry
/// EKU serverAuth; the box presents `client_cert`.
/// Validity is judged by `time`, the box's trusted clock (§47, §64.2); `None` fails the handshake.
pub fn mtls_client_config(
    pinned_cas: &[CertificateDer<'static>],
    client_cert: Arc<CertSlot>,
    time: Arc<dyn TimeProvider>,
) -> Result<MtlsClient, Error> {
    let provider = pq_only_provider();
    let verifier = PinnedServerVerifier::new(pinned_cas, provider.clone())?;
    let cfg = ClientConfig::builder_with_details(provider, time)
        .with_protocol_versions(TLS13_ONLY)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_cert_resolver(client_cert);
    Ok(MtlsClient(harden_client(cfg)))
}

/// As [`mtls_client_config`], for a peer known by its enrolled identity rather than the host dialled (FORMATS §71.39:
/// the ledger is `ledger.pb.internal` behind whatever route the door gives it). The peer's certificate must chain to
/// `pinned_cas`, carry exactly one DNS SAN equal to `peer_name`, and be valid at `time`.
pub fn mtls_client_config_for_peer(
    pinned_cas: &[CertificateDer<'static>],
    client_cert: Arc<CertSlot>,
    time: Arc<dyn TimeProvider>,
    peer_name: &str,
) -> Result<MtlsClient, Error> {
    let provider = pq_only_provider();
    let verifier = PinnedServerVerifier::for_peer(pinned_cas, provider.clone(), peer_name)?;
    let cfg = ClientConfig::builder_with_details(provider, time)
        .with_protocol_versions(TLS13_ONLY)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_cert_resolver(client_cert);
    Ok(MtlsClient(harden_client(cfg)))
}

fn public(
    provider: Arc<CryptoProvider>,
    roots: RootCertStore,
    time: Arc<dyn TimeProvider>,
) -> Result<Arc<ClientConfig>, Error> {
    if roots.is_empty() {
        return Err(Error::Config("no root certificates".into()));
    }
    let cfg = ClientConfig::builder_with_details(provider, time)
        .with_protocol_versions(TLS13_ONLY)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(harden_client(cfg))
}

/// Client side of box → exchanges, S3, STS, Roles Anywhere: TLS 1.3, X25519MLKEM768 preferred, classic allowed.
/// `roots` comes from box-main (the CAs for the fixed list of destinations), never from the enclave's environment.
/// Validity is judged by `time`: trusted time, with the enclave clock only for AWS endpoints before the boot's first AWS
/// response (§64.2; forging one would need an AWS certificate key).
pub fn public_client_config(
    roots: RootCertStore,
    time: Arc<dyn TimeProvider>,
) -> Result<Arc<ClientConfig>, Error> {
    public(pq_preferred_provider(), roots, time)
}

/// Client side of box → KMS: TLS 1.3, X25519MLKEM768 required. Use with `Connector::connect_public_pq`.
/// Validity is judged by `time`, as for [`public_client_config`].
pub fn pq_public_client_config(
    roots: RootCertStore,
    time: Arc<dyn TimeProvider>,
) -> Result<Arc<ClientConfig>, Error> {
    public(pq_only_provider(), roots, time)
}

/// After a handshake: TLS 1.3, X25519MLKEM768 and a full (not resumed) handshake, or refuse.
pub fn require_pq_tls13(conn: &CommonState) -> Result<(), Error> {
    require_tls13(conn)?;
    match conn.negotiated_key_exchange_group().map(|g| g.name()) {
        Some(REQUIRED_GROUP) => Ok(()),
        other => Err(Error::NotPostQuantum(other)),
    }
}

/// After a handshake on a public link: TLS 1.3 and a full handshake (classic key exchange allowed).
pub fn require_tls13(conn: &CommonState) -> Result<(), Error> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(Error::NotTls13);
    }
    match conn.handshake_kind() {
        Some(HandshakeKind::Full) | Some(HandshakeKind::FullWithHelloRetryRequest) => Ok(()),
        _ => Err(Error::Resumed),
    }
}
