//! Certificates of our own services on mutual-TLS links.
//!
//! Callers (PB → box), FORMATS §13.14:
//! - chain to the pinned OpenBao issuing CA only;
//! - lifetime (notAfter − notBefore) at most 1 hour + 60 s slack;
//! - EKU extension present and containing clientAuth (webpki alone accepts a certificate with no EKU);
//! - a DNS SAN on the listener's exact allow-list (order API: enrolled PB servers only); the CN is never used.
//!
//! Services the box dials (box → ledger), SPEC "Connections" (1-hour OpenBao certificates for servers): the same
//! pinned CA, the dialled name, lifetime at most 1 hour + 60 s, and EKU serverAuth present.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use pb_formats::Hash32;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, OtherError, RootCertStore,
    SignatureScheme,
};

use crate::Error;

/// Longest certificate accepted from our own services: OpenBao issues 1-hour certificates (plus its notBefore
/// backdating). A policy may be stricter, never looser.
pub const MAX_CALLER_CERT_LIFETIME: Duration = Duration::from_secs(3600 + 60);

/// Who may call one mutual-TLS listener.
#[derive(Clone, Debug)]
pub struct CallerPolicy {
    /// Pinned OpenBao issuing CA certificate(s). Nothing else anchors a caller chain.
    pub ca_certs: Vec<CertificateDer<'static>>,
    /// Longest accepted notAfter − notBefore; at most [`MAX_CALLER_CERT_LIFETIME`].
    pub max_cert_lifetime: Duration,
    /// DNS SAN names allowed on this listener (exact, case-insensitive). Must not be empty.
    pub allowed_names: Vec<String>,
    /// The canary client's one DNS SAN, admitted besides `allowed_names` and never one of them. Its connections come
    /// back as [`crate::listen::Accepted::canary`]. `None`: no canary is admitted.
    pub canary_name: Option<String>,
}

impl CallerPolicy {
    pub fn new(ca_certs: Vec<CertificateDer<'static>>, allowed_names: Vec<String>) -> Self {
        CallerPolicy {
            ca_certs,
            max_cert_lifetime: MAX_CALLER_CERT_LIFETIME,
            allowed_names,
            canary_name: None,
        }
    }

    /// Also admit the canary client under its own name.
    pub fn with_canary(mut self, name: Option<String>) -> Self {
        self.canary_name = name;
        self
    }

    /// Every admitted name and, apart, the canary's (both normalised). The canary's name on the allow-list is a
    /// config error: one name never stands for two callers.
    pub(crate) fn admitted(&self) -> Result<(Vec<String>, Option<String>), Error> {
        let mut allowed = normalise_allow_list(&self.allowed_names)?;
        let Some(name) = &self.canary_name else {
            return Ok((allowed, None));
        };
        let canary = normalise_allow_list(std::slice::from_ref(name))?.remove(0);
        if allowed.contains(&canary) {
            return Err(Error::Config(format!(
                "caller policy: {canary:?} is both the canary and another caller"
            )));
        }
        allowed.push(canary.clone());
        Ok((allowed, Some(canary)))
    }
}

/// The verified caller of one connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    /// The allow-listed DNS SAN that admitted this caller. Attribute actions to this name, never to `dns_names[0]`.
    pub matched_name: String,
    /// All DNS SAN names in the caller's certificate (lowercase).
    pub dns_names: Vec<String>,
    /// SHA-256 of the caller certificate's SubjectPublicKeyInfo DER.
    pub spki_sha256: Hash32,
    /// The certificate's notBefore and notAfter, Unix seconds: every order re-checks them against its own trusted now
    /// (FORMATS §64.2).
    pub not_before: i64,
    pub not_after: i64,
}

impl PeerIdentity {
    /// The caller as admitted by `allowed` (already normalised). No allow-listed SAN → refused.
    pub(crate) fn from_cert(cert: &CertificateDer<'_>, allowed: &[String]) -> Result<Self, Error> {
        let info = CertInfo::parse(cert).map_err(|e| Error::BadCertificate(e.to_string()))?;
        let matched_name = info
            .dns_names
            .iter()
            .find(|n| allowed.iter().any(|a| a == *n))
            .cloned()
            .ok_or(Error::BadCertificate(
                PolicyError::NameNotAllowed.to_string(),
            ))?;
        Ok(PeerIdentity {
            matched_name,
            dns_names: info.dns_names,
            spki_sha256: info.spki_sha256,
            not_before: info.not_before,
            not_after: info.not_after,
        })
    }
}

/// A DNS name as the box compares it: lowercase ASCII letters, digits and '-', dot-separated, no empty labels, no
/// trailing dot, no wildcard. Used for allow-lists and route hosts so a typo fails at config time, not silently.
pub fn is_dns_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        // RFC 3696 §2: a top-level label is never all digits, so an IPv4 literal is not a DNS name.
        && !s
            .rsplit('.')
            .next()
            .is_some_and(|tld| !tld.is_empty() && tld.bytes().all(|b| b.is_ascii_digit()))
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// True only for an issuing intermediate CA: basicConstraints CA:true and not self-signed. The box pins OpenBao's
/// issuing CA (pki_int); a root in the pinned set would make every intermediate under it an issuer again.
pub fn is_issuing_ca(cert: &CertificateDer<'_>) -> Result<bool, Error> {
    let (rest, c) = x509_parser::parse_x509_certificate(cert.as_ref())
        .map_err(|e| Error::BadCertificate(format!("parse: {e}")))?;
    if !rest.is_empty() {
        return Err(Error::BadCertificate(
            "trailing bytes after certificate".into(),
        ));
    }
    let is_ca = c
        .basic_constraints()
        .map_err(|e| Error::BadCertificate(format!("basic constraints: {e}")))?
        .is_some_and(|b| b.value.ca);
    let self_signed = c.tbs_certificate.issuer.as_raw() == c.tbs_certificate.subject.as_raw();
    Ok(is_ca && !self_signed)
}

/// Normalise and validate an allow-list: trimmed, lowercased, each a valid DNS name, at least one entry.
pub(crate) fn normalise_allow_list(names: &[String]) -> Result<Vec<String>, Error> {
    let allowed: Vec<String> = names
        .iter()
        .map(|n| n.trim().to_ascii_lowercase())
        .collect();
    if allowed.is_empty() {
        return Err(Error::Config("caller policy: empty name allow-list".into()));
    }
    if let Some(bad) = allowed.iter().find(|n| !is_dns_name(n)) {
        return Err(Error::Config(format!(
            "caller policy: {bad:?} is not a DNS name (no wildcards or trailing dots)"
        )));
    }
    Ok(allowed)
}

/// Why a certificate that chains correctly is still refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    Unparseable(String),
    LifetimeTooLong {
        seconds: i64,
    },
    MissingClientAuthEku,
    MissingServerAuthEku,
    NameNotAllowed,
    /// The canary's name next to another one: the certificate could stand for two callers.
    CanaryNameNotAlone,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::Unparseable(m) => write!(f, "unparseable certificate: {m}"),
            PolicyError::LifetimeTooLong { seconds } => {
                write!(f, "certificate lifetime {seconds}s exceeds the limit")
            }
            PolicyError::MissingClientAuthEku => f.write_str("certificate lacks EKU clientAuth"),
            PolicyError::MissingServerAuthEku => f.write_str("certificate lacks EKU serverAuth"),
            PolicyError::NameNotAllowed => {
                f.write_str("no certificate DNS name is on this listener's allow-list")
            }
            PolicyError::CanaryNameNotAlone => {
                f.write_str("the canary's certificate names another DNS name too")
            }
        }
    }
}

impl std::error::Error for PolicyError {}

fn refuse(e: PolicyError) -> rustls::Error {
    rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(e))))
}

pub(crate) struct CertInfo {
    pub(crate) not_before: i64,
    pub(crate) not_after: i64,
    pub(crate) dns_names: Vec<String>,
    pub(crate) eku_client_auth: bool,
    pub(crate) eku_server_auth: bool,
    pub(crate) spki_sha256: Hash32,
}

impl CertInfo {
    pub(crate) fn parse(der: &CertificateDer<'_>) -> Result<Self, PolicyError> {
        use x509_parser::extensions::GeneralName;
        let bad = |e: &dyn fmt::Display| PolicyError::Unparseable(e.to_string());
        let (rest, cert) =
            x509_parser::parse_x509_certificate(der.as_ref()).map_err(|e| bad(&e))?;
        if !rest.is_empty() {
            return Err(PolicyError::Unparseable("trailing bytes".into()));
        }
        let validity = cert.validity();
        let (eku_client_auth, eku_server_auth) =
            match cert.extended_key_usage().map_err(|e| bad(&e))? {
                Some(ext) => (ext.value.client_auth, ext.value.server_auth),
                None => (false, false),
            };
        let mut dns_names = Vec::new();
        if let Some(san) = cert.subject_alternative_name().map_err(|e| bad(&e))? {
            for name in &san.value.general_names {
                if let GeneralName::DNSName(n) = name {
                    dns_names.push(n.to_ascii_lowercase());
                }
            }
        }
        Ok(CertInfo {
            not_before: validity.not_before.timestamp(),
            not_after: validity.not_after.timestamp(),
            dns_names,
            eku_client_auth,
            eku_server_auth,
            spki_sha256: Hash32::of(cert.tbs_certificate.subject_pki.raw),
        })
    }

    fn check_lifetime(&self, max_lifetime: Duration) -> Result<(), PolicyError> {
        let seconds = self.not_after.saturating_sub(self.not_before);
        if seconds < 0 || seconds as u64 > max_lifetime.as_secs() {
            return Err(PolicyError::LifetimeTooLong { seconds });
        }
        Ok(())
    }

    /// Caller policy (§13.14): lifetime, EKU clientAuth, DNS SAN on the allow-list.
    pub(crate) fn check(
        &self,
        max_lifetime: Duration,
        allowed: &[String],
    ) -> Result<(), PolicyError> {
        self.check_lifetime(max_lifetime)?;
        if !self.eku_client_auth {
            return Err(PolicyError::MissingClientAuthEku);
        }
        if !self
            .dns_names
            .iter()
            .any(|n| allowed.iter().any(|a| a == n))
        {
            return Err(PolicyError::NameNotAllowed);
        }
        Ok(())
    }

    /// A certificate carrying the canary's name carries no other: the canary is never another caller as well.
    pub(crate) fn check_canary(&self, canary: Option<&str>) -> Result<(), PolicyError> {
        match canary {
            Some(c) if self.dns_names.iter().any(|n| n == c) && self.dns_names.len() != 1 => {
                Err(PolicyError::CanaryNameNotAlone)
            }
            _ => Ok(()),
        }
    }

    /// Service policy (box → ledger): lifetime and EKU serverAuth (the name is checked by webpki).
    pub(crate) fn check_server(&self, max_lifetime: Duration) -> Result<(), PolicyError> {
        self.check_lifetime(max_lifetime)?;
        if !self.eku_server_auth {
            return Err(PolicyError::MissingServerAuthEku);
        }
        Ok(())
    }
}

fn pinned_roots(cas: &[CertificateDer<'static>]) -> Result<Arc<RootCertStore>, Error> {
    if cas.is_empty() {
        return Err(Error::Config("no pinned CA".into()));
    }
    let mut roots = RootCertStore::empty();
    for ca in cas {
        roots.add(ca.clone())?;
    }
    Ok(Arc::new(roots))
}

/// webpki chain check against the pinned CA, then the caller policy.
#[derive(Debug)]
pub(crate) struct PinnedCaVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    max_lifetime: Duration,
    allowed: Vec<String>,
    canary: Option<String>,
}

impl PinnedCaVerifier {
    pub(crate) fn new(policy: &CallerPolicy, provider: Arc<CryptoProvider>) -> Result<Self, Error> {
        if policy.max_cert_lifetime > MAX_CALLER_CERT_LIFETIME {
            return Err(Error::Config(
                "caller policy: lifetime above 1 h + 60 s".into(),
            ));
        }
        let (allowed, canary) = policy.admitted()?;
        let inner =
            WebPkiClientVerifier::builder_with_provider(pinned_roots(&policy.ca_certs)?, provider)
                .build()
                .map_err(|e| Error::Config(format!("caller verifier: {e}")))?;
        Ok(PinnedCaVerifier {
            inner,
            max_lifetime: policy.max_cert_lifetime,
            allowed,
            canary,
        })
    }
}

impl ClientCertVerifier for PinnedCaVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        // Chain first: only certificates signed by the pinned CA reach the X.509 parser below. Intermediates sent
        // by the caller are ignored: the leaf must be issued directly by a pinned CA (a sub-CA under it, or a
        // root pin with a caller-supplied chain, must not open the listener).
        let _ = intermediates;
        self.inner.verify_client_cert(end_entity, &[], now)?;
        CertInfo::parse(end_entity)
            .and_then(|info| {
                info.check(self.max_lifetime, &self.allowed)?;
                info.check_canary(self.canary.as_deref())
            })
            .map_err(refuse)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// webpki chain + name check against the pinned CA, then the service policy (≤ 1 h + 60 s, EKU serverAuth).
/// With a pinned peer name (FORMATS §71.39: the ledger's enrolled identity), the name checked is that one, not the
/// host dialled, and the certificate must carry exactly that one DNS SAN.
#[derive(Debug)]
pub(crate) struct PinnedServerVerifier {
    inner: Arc<WebPkiServerVerifier>,
    peer_name: Option<(ServerName<'static>, String)>,
}

impl PinnedServerVerifier {
    pub(crate) fn new(
        cas: &[CertificateDer<'static>],
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, Error> {
        let inner = WebPkiServerVerifier::builder_with_provider(pinned_roots(cas)?, provider)
            .build()
            .map_err(|e| Error::Config(format!("server verifier: {e}")))?;
        Ok(PinnedServerVerifier {
            inner,
            peer_name: None,
        })
    }

    /// As [`Self::new`], checking every peer against `peer_name` (a lowercase DNS name) whatever host was dialled.
    pub(crate) fn for_peer(
        cas: &[CertificateDer<'static>],
        provider: Arc<CryptoProvider>,
        peer_name: &str,
    ) -> Result<Self, Error> {
        if !is_dns_name(peer_name) {
            return Err(Error::Config(format!(
                "peer name {peer_name:?} is not a DNS name"
            )));
        }
        let name = ServerName::try_from(peer_name.to_string())
            .map_err(|e| Error::Config(format!("peer name: {e}")))?;
        let mut v = Self::new(cas, provider)?;
        v.peer_name = Some((name, peer_name.to_string()));
        Ok(v)
    }
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // As for callers: the leaf must be issued directly by a pinned CA; server-sent intermediates are ignored.
        let _ = intermediates;
        let name = self.peer_name.as_ref().map_or(server_name, |(n, _)| n);
        self.inner
            .verify_server_cert(end_entity, &[], name, ocsp_response, now)?;
        let info = CertInfo::parse(end_entity).map_err(refuse)?;
        info.check_server(MAX_CALLER_CERT_LIFETIME)
            .map_err(refuse)?;
        if let Some((_, pinned)) = &self.peer_name {
            if info.dns_names != [pinned.as_str()] {
                return Err(refuse(PolicyError::NameNotAllowed));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Allow-lists and route hosts: lowercase DNS names only. RFC 3696 §2: an all-digit top-level label (an IPv4 literal)
    // is not a DNS name.
    #[test]
    fn dns_names_and_ip_literals() {
        for ok in [
            "ledger.pb-tests",
            "kms.eu-central-1.amazonaws.com",
            "a1.b2",
            "x",
        ] {
            assert!(is_dns_name(ok), "{ok}");
        }
        for bad in [
            "169.254.169.254",
            "10.0.0.1",
            "host.123",
            "1",
            "Ledger.pb-tests",
            "a..b",
            "a.",
            "-a.b",
            "*.b",
            "",
        ] {
            assert!(!is_dns_name(bad), "{bad}");
        }
    }

    fn info(lifetime: i64, client: bool, server: bool, names: &[&str]) -> CertInfo {
        CertInfo {
            not_before: 1_000,
            not_after: 1_000 + lifetime,
            dns_names: names.iter().map(|s| s.to_string()).collect(),
            eku_client_auth: client,
            eku_server_auth: server,
            spki_sha256: Hash32::of(b"x"),
        }
    }

    const ALLOWED: &[&str] = &["pb-api.example"];
    const MAX: Duration = MAX_CALLER_CERT_LIFETIME;

    fn allowed() -> Vec<String> {
        ALLOWED.iter().map(|s| s.to_string()).collect()
    }

    // FORMATS §13.14: lifetime ≤ 1 h + 60 s; boundary accepted, one second more refused, negative refused.
    #[test]
    fn lifetime_boundary() {
        assert_eq!(
            info(3660, true, false, ALLOWED).check(MAX, &allowed()),
            Ok(())
        );
        assert_eq!(
            info(3661, true, false, ALLOWED).check(MAX, &allowed()),
            Err(PolicyError::LifetimeTooLong { seconds: 3661 })
        );
        assert_eq!(
            info(-1, true, false, ALLOWED).check(MAX, &allowed()),
            Err(PolicyError::LifetimeTooLong { seconds: -1 })
        );
    }

    // FORMATS §13.14: EKU clientAuth required (serverAuth alone is not enough).
    #[test]
    fn eku_client_auth_required() {
        assert_eq!(
            info(60, false, true, ALLOWED).check(MAX, &allowed()),
            Err(PolicyError::MissingClientAuthEku)
        );
    }

    // FORMATS §13.14: per-listener SAN allow-list, exact match (no suffix or wildcard).
    #[test]
    fn name_allow_list_is_exact() {
        for names in [
            &["evil.pb-api.example"][..],
            &["pb-api.example.evil"],
            &["*.example"],
            &["pb-api.example."],
            &[],
        ] {
            assert_eq!(
                info(60, true, false, names).check(MAX, &allowed()),
                Err(PolicyError::NameNotAllowed)
            );
        }
        assert_eq!(
            info(60, true, false, &["other", "pb-api.example"]).check(MAX, &allowed()),
            Ok(())
        );
    }

    // The canary's certificate names the canary only; without a canary configured the rule changes nothing.
    #[test]
    fn canary_name_stands_alone() {
        let c = Some("canary.example");
        let both = info(60, true, false, &["canary.example", "pb-api.example"]);
        let other = info(60, true, false, &["other.example", "canary.example"]);
        for i in [&both, &other] {
            assert_eq!(i.check_canary(c), Err(PolicyError::CanaryNameNotAlone));
            assert_eq!(i.check_canary(None), Ok(()));
        }
        assert_eq!(
            info(60, true, false, &["canary.example"]).check_canary(c),
            Ok(())
        );
        assert_eq!(
            info(60, true, false, &["pb-api.example", "other"]).check_canary(c),
            Ok(())
        );
    }

    // The canary's name is checked like any caller name and is never also another caller's; absent, it adds nothing.
    #[test]
    fn canary_name_is_validated_and_distinct() {
        let policy = |canary: Option<&str>| {
            CallerPolicy::new(vec![], vec!["pb-api.example".into()])
                .with_canary(canary.map(String::from))
                .admitted()
        };
        assert_eq!(
            policy(None).unwrap(),
            (vec!["pb-api.example".to_string()], None)
        );
        assert_eq!(
            policy(Some("Canary.Example")).unwrap(),
            (
                vec!["pb-api.example".to_string(), "canary.example".to_string()],
                Some("canary.example".to_string())
            )
        );
        for bad in ["pb-api.example", "PB-API.example", "*.example", "", " "] {
            assert!(
                matches!(policy(Some(bad)), Err(Error::Config(_))),
                "{bad:?}"
            );
        }
    }

    // FORMATS §13.14 allow-list: entries are normalised, and wildcards / trailing dots / bad labels fail at config.
    #[test]
    fn allow_list_entries_are_validated() {
        let ok = normalise_allow_list(&[" PB-API.Example.Test ".into()]).unwrap();
        assert_eq!(ok, vec!["pb-api.example.test".to_string()]);
        for bad in [
            "*.pb-tests",
            "pb-api.pb-tests.",
            "pb..local",
            "-pb.local",
            "pb_api.local",
            "pb api",
            "",
            " ",
        ] {
            assert!(
                matches!(normalise_allow_list(&[bad.into()]), Err(Error::Config(_))),
                "{bad:?}"
            );
        }
        assert!(matches!(normalise_allow_list(&[]), Err(Error::Config(_))));
    }

    // SPEC "Connections" (1-hour OpenBao certificates for servers): box → ledger server policy.
    #[test]
    fn server_policy() {
        assert_eq!(info(3660, false, true, &[]).check_server(MAX), Ok(()));
        assert_eq!(
            info(3661, false, true, &[]).check_server(MAX),
            Err(PolicyError::LifetimeTooLong { seconds: 3661 })
        );
        assert_eq!(
            info(60, true, false, &[]).check_server(MAX),
            Err(PolicyError::MissingServerAuthEku)
        );
    }

    // FORMATS §13.14: unparseable or trailing-garbage certificates are refused by the policy layer.
    #[test]
    fn unparseable_certificates() {
        assert!(matches!(
            CertInfo::parse(&CertificateDer::from(vec![0x30, 0x03, 0x01, 0x02])),
            Err(PolicyError::Unparseable(_))
        ));
        let ca = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["a.example".to_string()])
            .unwrap()
            .self_signed(&ca)
            .unwrap();
        let mut der = cert.der().to_vec();
        assert!(CertInfo::parse(&CertificateDer::from(der.clone())).is_ok());
        der.push(0);
        assert_eq!(
            CertInfo::parse(&CertificateDer::from(der)).err(),
            Some(PolicyError::Unparseable("trailing bytes".into()))
        );
    }

    // Config errors: no CA, empty or blank allow-list, lifetime looser than 1 h + 60 s.
    #[test]
    fn policy_config_errors() {
        let p = crate::tls::pq_only_provider;
        let ca = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_der = params.self_signed(&ca).unwrap().der().clone();
        let ok = CallerPolicy::new(vec![ca_der.clone()], vec!["a".into()]);
        assert!(PinnedCaVerifier::new(&ok, p()).is_ok());
        let cases = [
            CallerPolicy::new(vec![], vec!["a".into()]),
            CallerPolicy::new(vec![ca_der.clone()], vec![]),
            CallerPolicy::new(vec![ca_der.clone()], vec!["  ".into()]),
            CallerPolicy {
                max_cert_lifetime: MAX + Duration::from_secs(1),
                ..ok.clone()
            },
        ];
        for c in &cases {
            assert!(
                matches!(PinnedCaVerifier::new(c, p()), Err(Error::Config(_))),
                "{c:?}"
            );
        }
        assert!(matches!(
            PinnedCaVerifier::new(
                &CallerPolicy::new(vec![CertificateDer::from(vec![1, 2, 3])], vec!["a".into()]),
                p()
            ),
            Err(Error::Tls(_))
        ));
        assert!(matches!(
            PinnedServerVerifier::new(&[], p()),
            Err(Error::Config(_))
        ));
    }
}
