//! TLS for PB → box. Both profiles are TLS 1.3 with X25519MLKEM768 only (box-transport's provider), no resumption
//! and no 0-RTT, so every connection runs a full handshake and re-checks the box's certificate.
//!
//! - [`attestation_config`]: to the keys host, to fetch `/.well-known/attestation`. Any certificate is accepted
//!   **for this fetch only**, but the handshake still proves possession of its key (`CertificateVerify`), and the
//!   SPKI it presented is recorded so [`crate::pin::verify_response`] can bind the attestation to it (§33.1, §33.4).
//! - [`order_config`]: to the order listener. The leaf's SPKI must match a live pin (§27.3, §33.2); name, validity
//!   and CA chain are not checked (the box's mutual-TLS certificate is self-issued, §27.3). PB presents its OpenBao
//!   client certificate from a [`CertSlot`].

use std::sync::{Arc, Mutex};

use box_transport::identity::{spki_sha256, CertSlot};
use box_transport::tls::pq_only_provider;
use pb_formats::Hash32;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::Resumption;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};

use crate::allow::AllowFile;
use crate::pin::PinStore;

static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

fn harden(mut cfg: ClientConfig) -> Arc<ClientConfig> {
    cfg.resumption = Resumption::disabled();
    cfg.enable_early_data = false;
    Arc::new(cfg)
}

fn sig13(
    p: &CryptoProvider,
    m: &[u8],
    c: &CertificateDer<'_>,
    d: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    rustls::crypto::verify_tls13_signature(m, c, d, &p.signature_verification_algorithms)
}

fn bad() -> rustls::Error {
    rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
}

/// Records the SPKI hash of the certificate the keys host presented. Chain and name are deliberately unchecked:
/// the attestation, bound to this SPKI, is what is trusted.
#[derive(Debug)]
pub struct RecordSpki {
    provider: Arc<CryptoProvider>,
    seen: Mutex<Option<Hash32>>,
}

impl RecordSpki {
    /// The SPKI hash of the certificate the handshake verified, if one finished.
    pub fn seen(&self) -> Option<Hash32> {
        self.seen.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

impl ServerCertVerifier for RecordSpki {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _i: &[CertificateDer<'_>],
        _n: &ServerName<'_>,
        _o: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let spki = spki_sha256(end_entity).map_err(|_| bad())?;
        *self.seen.lock().unwrap_or_else(|p| p.into_inner()) = Some(spki);
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        sig13(&self.provider, m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A fresh config (and its recorder) for one attestation fetch.
pub fn attestation_config() -> Result<(Arc<ClientConfig>, Arc<RecordSpki>), rustls::Error> {
    let provider = pq_only_provider();
    let rec = Arc::new(RecordSpki {
        provider: provider.clone(),
        seen: Mutex::new(None),
    });
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(TLS13_ONLY)?
        .dangerous()
        .with_custom_certificate_verifier(rec.clone())
        .with_no_client_auth();
    Ok((harden(cfg), rec))
}

/// Accepts only a leaf whose SPKI matches a pin whose PCR0 is still on the allow-list.
pub struct PinnedBoxVerifier {
    provider: Arc<CryptoProvider>,
    pins: Arc<PinStore>,
    allow: Arc<AllowFile>,
}

impl std::fmt::Debug for PinnedBoxVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PinnedBoxVerifier")
    }
}

impl ServerCertVerifier for PinnedBoxVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _i: &[CertificateDer<'_>],
        _n: &ServerName<'_>,
        _o: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let spki = spki_sha256(end_entity).map_err(|_| bad())?;
        // Pick up an off switch written since the last connection (§33.2); a failed re-read keeps the old list.
        self.allow.refresh_or_alarm();
        match self.pins.live_pin(&spki, &self.allow) {
            Some(_) => Ok(ServerCertVerified::assertion()),
            None => Err(bad()),
        }
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        sig13(&self.provider, m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The order link's config: SPKI-pinned server, PB's OpenBao client certificate from `client_cert`.
pub fn order_config(
    pins: Arc<PinStore>,
    allow: Arc<AllowFile>,
    client_cert: Arc<CertSlot>,
) -> Result<Arc<ClientConfig>, rustls::Error> {
    let provider = pq_only_provider();
    let verifier = PinnedBoxVerifier {
        provider: provider.clone(),
        pins,
        allow,
    };
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(TLS13_ONLY)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_cert_resolver(client_cert);
    Ok(harden(cfg))
}

/// The keys host, for reads that must come from the attested box (e.g. `GET /v1/keys/{key_ref}`): the same SPKI
/// pin as the order link, no client certificate (the keys host serves browsers).
pub fn keys_pinned_config(
    pins: Arc<PinStore>,
    allow: Arc<AllowFile>,
) -> Result<Arc<ClientConfig>, rustls::Error> {
    let provider = pq_only_provider();
    let verifier = PinnedBoxVerifier {
        provider: provider.clone(),
        pins,
        allow,
    };
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(TLS13_ONLY)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok(harden(cfg))
}
