//! The box's own TLS certificates.
//!
//! One TLS key per box version, from box-attest-seal (ECDSA P-256, sealed). It is used by two certificates:
//! - the keys-page certificate (ACME, keys host), served to browsers;
//! - a self-issued certificate for mutual-TLS links (PB → box, box → ledger). Peers pin its SPKI hash from a
//!   verified attestation (`AttestationResponse.tls_spki_sha256`, FORMATS §10) instead of chaining it to a CA.
//!
//! Both carry the same SubjectPublicKeyInfo, so both match the attested hash.
//!
//! box-main moves the key from box-attest-seal into a [`CertSlot`]; this crate never imports box-attest-seal.

use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use pb_formats::Hash32;
use rustls::client::ResolvesClientCert;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::SignatureScheme;

use crate::Error;

/// A certificate chain (leaf first) and its private key.
pub struct TlsIdentity {
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

impl fmt::Debug for TlsIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsIdentity")
            .field("cert_chain_len", &self.cert_chain.len())
            .finish_non_exhaustive()
    }
}

/// SHA-256 over the leaf's whole SubjectPublicKeyInfo DER (the SEQUENCE TLV, AlgorithmIdentifier included).
/// This is `AttestationResponse.tls_spki_sha256` and `user_data[0..32]` (FORMATS §10).
pub fn spki_sha256(cert: &CertificateDer<'_>) -> Result<Hash32, Error> {
    let (rest, parsed) = x509_parser::parse_x509_certificate(cert.as_ref())
        .map_err(|e| Error::BadCertificate(format!("parse: {e}")))?;
    if !rest.is_empty() {
        return Err(Error::BadCertificate(
            "trailing bytes after certificate".into(),
        ));
    }
    Ok(Hash32::of(parsed.tbs_certificate.subject_pki.raw))
}

struct Installed {
    key: Arc<CertifiedKey>,
    spki_sha256: Hash32,
}

/// Holds the certificate a listener presents (or the client certificate the box presents) and lets box-main
/// replace it without a restart. Empty until the first `install`: an empty slot fails every handshake.
pub struct CertSlot {
    current: RwLock<Option<Installed>>,
    provider: Arc<CryptoProvider>,
}

impl CertSlot {
    pub fn new() -> Arc<Self> {
        Arc::new(CertSlot {
            current: RwLock::new(None),
            provider: crate::tls::pq_only_provider(),
        })
    }

    /// Install (or replace) the identity only if its leaf carries the attested key (`attested_spki` =
    /// `AttestationResponse.tls_spki_sha256`). Refused before anything is swapped, so a certificate over a key the
    /// box never attested is never served. This is the call box-main uses.
    pub fn install_attested(
        &self,
        id: TlsIdentity,
        attested_spki: &Hash32,
    ) -> Result<Hash32, Error> {
        let leaf = id
            .cert_chain
            .first()
            .ok_or_else(|| Error::Config("empty certificate chain".into()))?;
        if &spki_sha256(leaf)? != attested_spki {
            return Err(Error::BadCertificate(
                "leaf key is not the attested box TLS key".into(),
            ));
        }
        self.install_unattested(id)
    }

    /// Install (or replace) an identity WITHOUT checking it against the attestation: tests and tools only. The box's
    /// own keys (keys page and mTLS) always go through [`CertSlot::install_attested`]. The private key must match the
    /// leaf certificate; on any error the slot keeps what it had. Returns the leaf's SPKI hash.
    pub fn install_unattested(&self, id: TlsIdentity) -> Result<Hash32, Error> {
        let leaf = id
            .cert_chain
            .first()
            .ok_or_else(|| Error::Config("empty certificate chain".into()))?;
        let spki = spki_sha256(leaf)?;
        let signing_key = self.provider.key_provider.load_private_key(id.key)?;
        let certified = CertifiedKey::new(id.cert_chain, signing_key);
        // Strict: unlike CertifiedKey::from_der, an unknown consistency is an error here.
        certified.keys_match()?;
        let mut slot = self.current.write().unwrap_or_else(|p| p.into_inner());
        *slot = Some(Installed {
            key: Arc::new(certified),
            spki_sha256: spki.clone(),
        });
        Ok(spki)
    }

    /// SPKI hash of the installed leaf, if any.
    pub fn spki_sha256(&self) -> Option<Hash32> {
        self.read().map(|i| i.1)
    }

    fn read(&self) -> Option<(Arc<CertifiedKey>, Hash32)> {
        let slot = self.current.read().unwrap_or_else(|p| p.into_inner());
        slot.as_ref()
            .map(|i| (i.key.clone(), i.spki_sha256.clone()))
    }
}

impl fmt::Debug for CertSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertSlot")
            .field("spki_sha256", &self.spki_sha256())
            .finish_non_exhaustive()
    }
}

impl ResolvesServerCert for CertSlot {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.read().map(|i| i.0)
    }
}

impl ResolvesClientCert for CertSlot {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let (key, _) = self.read()?;
        key.key.choose_scheme(sigschemes)?;
        Some(key)
    }

    fn has_certs(&self) -> bool {
        self.read().is_some()
    }
}

/// The box's certificate for mutual-TLS links: self-issued over the attested box TLS key (decision 7 Dec).
/// EKU serverAuth (PB → box) and clientAuth (box → ledger); `name` is the DNS SAN peers dial. PB and the ledger
/// pin its SPKI from a verified attestation, so the validity window only needs to cover the box version's life;
/// box-main chooses it. The serial is random, so re-issuing over the same key never repeats issuer + serial.
pub fn self_issued_cert(
    key_pkcs8: &PrivatePkcs8KeyDer<'_>,
    name: &str,
    not_before: SystemTime,
    not_after: SystemTime,
) -> Result<CertificateDer<'static>, Error> {
    use rcgen::{
        CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
        SerialNumber,
    };
    if not_after <= not_before {
        return Err(Error::Config(
            "certificate not_after must be after not_before".into(),
        ));
    }
    if !crate::peer::is_dns_name(name) {
        return Err(Error::Config(format!(
            "box mTLS name {name:?} is not a lowercase DNS name"
        )));
    }
    let key =
        KeyPair::try_from(key_pkcs8).map_err(|e| Error::Config(format!("box tls key: {e}")))?;
    let mut params = CertificateParams::new(vec![name.to_owned()])
        .map_err(|e| Error::Config(format!("name: {e}")))?;
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params.not_before = time::OffsetDateTime::from(not_before);
    params.not_after = time::OffsetDateTime::from(not_after);
    let mut serial = [0u8; 16];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut serial)
        .map_err(|_| Error::Config("no randomness for the certificate serial".into()))?;
    serial[0] &= 0x7f; // positive INTEGER
    serial[0] |= 0x01; // and no leading zero byte
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    let cert = params
        .self_signed(&key)
        .map_err(|e| Error::Config(format!("self-issue: {e}")))?;
    Ok(cert.der().clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> (TlsIdentity, Hash32) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let pkcs8 = PrivatePkcs8KeyDer::from(key.serialize_der());
        let now = SystemTime::now();
        let cert = self_issued_cert(
            &pkcs8,
            "box.pb-local",
            now,
            now + std::time::Duration::from_secs(60),
        )
        .unwrap();
        let spki = spki_sha256(&cert).unwrap();
        (
            TlsIdentity {
                cert_chain: vec![cert],
                key: PrivateKeyDer::Pkcs8(pkcs8),
            },
            spki,
        )
    }

    // A panic while holding the slot's lock must not take the box's TLS down: the slot keeps serving the last
    // identity and accepts a new one.
    #[test]
    fn poisoned_lock_keeps_serving_and_accepts_install() {
        let (a, a_spki) = identity();
        let slot = CertSlot::new();
        slot.install_unattested(a).unwrap();
        let s = slot.clone();
        let _ = std::thread::spawn(move || {
            let _g = s.current.write().unwrap();
            panic!("poison the lock");
        })
        .join();
        assert!(slot.current.is_poisoned());
        assert_eq!(slot.spki_sha256(), Some(a_spki));
        assert!(ResolvesClientCert::has_certs(&*slot));
        let (b, b_spki) = identity();
        assert_eq!(slot.install_unattested(b).unwrap(), b_spki);
        assert_eq!(slot.spki_sha256(), Some(b_spki));
    }

    // The client-cert resolver only offers the box key for a signature scheme the server accepts.
    #[test]
    fn client_resolver_filters_by_scheme() {
        let slot = CertSlot::new();
        assert!(!ResolvesClientCert::has_certs(&*slot));
        assert!(ResolvesClientCert::resolve(
            &*slot,
            &[],
            &[SignatureScheme::ECDSA_NISTP256_SHA256]
        )
        .is_none());
        slot.install_unattested(identity().0).unwrap();
        assert!(ResolvesClientCert::has_certs(&*slot));
        let none = [SignatureScheme::ED25519, SignatureScheme::RSA_PSS_SHA256];
        assert!(ResolvesClientCert::resolve(&*slot, &[], &none).is_none());
        assert!(ResolvesClientCert::resolve(
            &*slot,
            &[],
            &[SignatureScheme::ECDSA_NISTP256_SHA256]
        )
        .is_some());
    }

    // install_attested refuses a leaf over a key that was not attested, before swapping.
    #[test]
    fn install_attested_refuses_other_key() {
        let (a, a_spki) = identity();
        let (b, _) = identity();
        let slot = CertSlot::new();
        slot.install_attested(a, &a_spki).unwrap();
        assert!(matches!(
            slot.install_attested(b, &a_spki),
            Err(Error::BadCertificate(_))
        ));
        assert_eq!(slot.spki_sha256(), Some(a_spki));
    }

    // Random serials: two certificates over the same key never share issuer + serial.
    #[test]
    fn self_issued_serials_differ() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let pkcs8 = PrivatePkcs8KeyDer::from(key.serialize_der());
        let now = SystemTime::now();
        let later = now + std::time::Duration::from_secs(60);
        let serial = |c: &CertificateDer<'_>| {
            x509_parser::parse_x509_certificate(c.as_ref())
                .unwrap()
                .1
                .tbs_certificate
                .raw_serial()
                .to_vec()
        };
        let (x, y) = (
            self_issued_cert(&pkcs8, "box.pb-local", now, later).unwrap(),
            self_issued_cert(&pkcs8, "box.pb-local", now, later).unwrap(),
        );
        assert_ne!(serial(&x), serial(&y));
        assert!(self_issued_cert(&pkcs8, "*.pb-local", now, later).is_err());
        assert!(self_issued_cert(&pkcs8, "box.pb-local", later, now).is_err());
    }
}
