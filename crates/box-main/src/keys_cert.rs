//! SPEC-TLS-11 option 1-lite: the keys host's publicly trusted certificate, issued outside the box over the box's own key.
//!
//! - `GET /.well-known/keys-csr`: a PKCS#10 CSR for the keys host, signed in the enclave with the box's attested TLS key,
//!   with that key's SPKI hash. An ACME client outside the box (DNS-01) has the CA issue a certificate for it.
//! - `POST /.well-known/keys-cert` (anyone may post; the box checks everything): the PEM chain is installed as the
//!   keys-page certificate only if its leaf carries the attested key (so the SPKI that PB and the ledger pin never
//!   changes), names exactly the keys host, has EKU serverAuth, is valid now (trusted time), and chains to one of the
//!   pinned CA roots ([`PINNED_ROOTS`]). Otherwise it is refused (logged) and the current certificate kept.
//! - Stateless: nothing is persisted. After a restart the sealed key is the same, so the poster re-posts the chain.
//! - An alarm when the installed public certificate has fewer than [`EXPIRY_ALARM_DAYS`] days left.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use box_transport::identity::{spki_sha256, CertSlot, TlsIdentity};
use pb_formats::api::ApiErrorCode;
use pb_formats::time::TrustedNow;
use pb_formats::Hash32;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::adapters::AlarmSink;
use crate::ports::{api_error, ApiResult};

/// Largest accepted chain (PEM bytes) and number of certificates in it.
pub const MAX_CHAIN_PEM_BYTES: usize = 16 * 1024;
pub const MAX_CHAIN_CERTS: usize = 4;
/// Alarm when the installed public certificate has fewer days left than this.
pub const EXPIRY_ALARM_DAYS: u64 = 20;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// The CA roots a posted chain must end in, each pinned by the SHA-256 of its SubjectPublicKeyInfo (from the CAs'
/// published files, see `keys_cert_roots/README.md`). A root file whose SPKI doesn't match its pin is never trusted.
pub const PINNED_ROOTS: &[(&str, &[u8], &str)] = &[
    (
        "ISRG Root X1",
        include_bytes!("keys_cert_roots/isrg-root-x1.der"),
        "0b9fa5a59eed715c26c1020c711b4f6ec42d58b0015e14337a39dad301c5afc3",
    ),
    (
        "ISRG Root X2",
        include_bytes!("keys_cert_roots/isrg-root-x2.der"),
        "762195c225586ee6c0237456e2107dc54f1efc21f61a792ebd515913cce68332",
    ),
    (
        "GTS Root R1",
        include_bytes!("keys_cert_roots/gts-root-r1.der"),
        "871a9194f4eed5b312ff40c84c1d524aed2f778bbff25f138cf81f680a7adc67",
    ),
    (
        "GTS Root R2",
        include_bytes!("keys_cert_roots/gts-root-r2.der"),
        "55f77de41c03792428f8d518c55104225be43a5598d926a528ad653e1ccec7bf",
    ),
    (
        "GTS Root R3",
        include_bytes!("keys_cert_roots/gts-root-r3.der"),
        "4179edd981ef747477b49626408af43daa2ca7ab7f9e082c1060f84096774348",
    ),
    (
        "GTS Root R4",
        include_bytes!("keys_cert_roots/gts-root-r4.der"),
        "9847e5653e5e9e847516e5cb818606aa7544a19be67fd7366d506988e8d84347",
    ),
];

/// SHA-256 of a certificate's SubjectPublicKeyInfo, lowercase hex.
fn spki_hex(cert: &[u8]) -> Result<String, String> {
    let (_, c) =
        x509_parser::parse_x509_certificate(cert).map_err(|e| format!("certificate: {e}"))?;
    Ok(hex::encode(Sha256::digest(
        c.tbs_certificate.subject_pki.raw,
    )))
}

/// The pinned roots as a root store; a root whose SPKI doesn't match its pin is left out (and reported).
pub fn pinned_root_store() -> Result<rustls::RootCertStore, String> {
    let mut store = rustls::RootCertStore::empty();
    for (name, der, pin) in PINNED_ROOTS {
        if spki_hex(der)? != *pin {
            return Err(format!("{name}: root file doesn't match its SPKI pin"));
        }
        store
            .add(CertificateDer::from(*der))
            .map_err(|e| format!("{name}: {e}"))?;
    }
    Ok(store)
}

/// The box's side of the keys-host certificate: its key, attested SPKI, host and the slot the browser listener serves.
pub struct KeysCert {
    host: String,
    tls_key_pkcs8: Zeroizing<Vec<u8>>,
    attested_spki: Hash32,
    slot: Arc<CertSlot>,
}

impl std::fmt::Debug for KeysCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeysCert")
            .field("host", &self.host)
            .field("attested_spki", &self.attested_spki)
            .finish_non_exhaustive()
    }
}

impl KeysCert {
    pub fn new(
        host: &str,
        tls_key_pkcs8: &[u8],
        attested_spki: Hash32,
        slot: Arc<CertSlot>,
    ) -> Self {
        KeysCert {
            host: host.to_ascii_lowercase(),
            tls_key_pkcs8: Zeroizing::new(tls_key_pkcs8.to_vec()),
            attested_spki,
            slot,
        }
    }

    /// A PKCS#10 CSR (PEM) for the keys host, signed with the attested TLS key.
    pub fn csr_pem(&self) -> Result<String, String> {
        let der = PrivatePkcs8KeyDer::from(self.tls_key_pkcs8.as_slice());
        let key = rcgen::KeyPair::try_from(&der).map_err(|e| format!("box tls key: {e}"))?;
        let mut params = rcgen::CertificateParams::new(vec![self.host.clone()])
            .map_err(|e| format!("csr name: {e}"))?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, self.host.as_str());
        let csr = params
            .serialize_request(&key)
            .map_err(|e| format!("csr: {e}"))?;
        csr.pem().map_err(|e| format!("csr pem: {e}"))
    }

    /// Checks `pem` (see the module doc) against `roots` at trusted `now_ms` and installs it. `min_not_after`: the
    /// installed public certificate's notAfter, if any; a chain ending earlier is refused (no rollback). A refusal is a
    /// fixed reason (the poster controls the bytes; nothing of them is echoed) and keeps the current certificate.
    pub fn install(
        &self,
        pem: &[u8],
        roots: &rustls::RootCertStore,
        now_ms: u64,
        current: Option<&Installed>,
    ) -> Result<Installed, &'static str> {
        if pem.len() > MAX_CHAIN_PEM_BYTES {
            return Err("chain_too_large");
        }
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
            .take(MAX_CHAIN_CERTS + 1)
            .collect::<Result<_, _>>()
            .map_err(|_| "not_pem")?;
        if chain.is_empty() || chain.len() > MAX_CHAIN_CERTS {
            return Err("chain_length");
        }
        let leaf = &chain[0];
        // The attested key, so the SPKI PB and the ledger pin never changes.
        if spki_sha256(leaf).map_err(|_| "leaf_unparsable")? != self.attested_spki {
            return Err("foreign_key");
        }
        let (_, cert) = x509_parser::parse_x509_certificate(leaf).map_err(|_| "leaf_unparsable")?;
        // Exactly the keys host: every SAN is a DNS name equal to it.
        let san = cert
            .subject_alternative_name()
            .map_err(|_| "leaf_unparsable")?
            .ok_or("san")?;
        let names = &san.value.general_names;
        let exact = !names.is_empty()
            && names.iter().all(|n| {
                matches!(n, x509_parser::extensions::GeneralName::DNSName(d) if d.eq_ignore_ascii_case(&self.host))
            });
        if !exact {
            return Err("san");
        }
        // A server leaf browsers accept: serverAuth, not a CA, keyUsage (if any) with digitalSignature.
        let eku = cert
            .extended_key_usage()
            .map_err(|_| "leaf_unparsable")?
            .ok_or("eku")?;
        if !eku.value.server_auth {
            return Err("eku");
        }
        if cert
            .basic_constraints()
            .map_err(|_| "leaf_unparsable")?
            .is_some_and(|b| b.value.ca)
        {
            return Err("ca_leaf");
        }
        if let Some(ku) = cert.key_usage().map_err(|_| "leaf_unparsable")? {
            if !ku.value.digital_signature() {
                return Err("key_usage");
            }
        }
        // The box doesn't staple OCSP: a must-staple certificate would hard-fail in browsers.
        if cert
            .extensions()
            .iter()
            .any(|e| e.oid.to_id_string() == OID_MUST_STAPLE)
        {
            return Err("must_staple");
        }
        // Certificate Transparency: browsers require embedded SCTs.
        let scts = cert
            .extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == OID_SCT_LIST)
            .and_then(|e| sct_count(e.value))
            .unwrap_or(0);
        if scts < MIN_SCTS {
            return Err("sct");
        }
        // Validity at trusted time: started (with a little skew), at least a day left, a browser-acceptable lifetime,
        // and no rollback.
        let not_before =
            u64::try_from(cert.validity().not_before.timestamp().saturating_mul(1000)).unwrap_or(0);
        let not_after =
            u64::try_from(cert.validity().not_after.timestamp().saturating_mul(1000)).unwrap_or(0);
        if not_before > now_ms.saturating_add(NOT_BEFORE_SKEW_MS) {
            return Err("not_yet_valid");
        }
        if not_after <= now_ms.saturating_add(DAY_MS) {
            return Err("expired");
        }
        if not_after.saturating_sub(not_before) > MAX_LIFETIME_DAYS * DAY_MS {
            return Err("lifetime");
        }
        // Chains to a pinned root (signatures, path, validity, serverAuth: webpki), and names the keys host. The box
        // serves exactly the path webpki built; a posted certificate off it is refused (extras could break strict
        // clients, and a same-name unsigned one is never linked in).
        let ee = webpki::EndEntityCert::try_from(leaf).map_err(|_| "leaf_unparsable")?;
        let algs = rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        let path = ee
            .verify_for_usage(
                algs.all,
                &roots.roots,
                &chain[1..],
                UnixTime::since_unix_epoch(Duration::from_millis(now_ms)),
                webpki::KeyUsage::server_auth(),
                None,
                None,
            )
            .map_err(|_| "untrusted")?;
        let name = ServerName::try_from(self.host.clone()).map_err(|_| "san")?;
        ee.verify_is_valid_for_subject_name(&name)
            .map_err(|_| "san")?;
        let mut built = vec![leaf.clone()];
        built.extend(
            path.intermediate_certificates()
                .map(|c| c.der().into_owned()),
        );
        if built.len() != chain.len() {
            return Err("unused_certs");
        }
        let chain = built;
        // No rollback: never an earlier notAfter, and the same notAfter only as the very same chain.
        if let Some(cur) = current {
            if not_after < cur.not_after || (not_after == cur.not_after && chain != cur.chain) {
                return Err("rollback");
            }
        }
        let (_, cert) =
            x509_parser::parse_x509_certificate(&chain[0]).map_err(|_| "leaf_unparsable")?;
        let installed = Installed {
            not_after,
            chain: chain.clone(),
            serial_hex: cert.tbs_certificate.raw_serial_as_string(),
            issuer_cn: cert
                .issuer()
                .iter_common_name()
                .next()
                .and_then(|c| c.as_str().ok())
                .unwrap_or("")
                .to_owned(),
        };
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.tls_key_pkcs8.to_vec()));
        self.slot
            .install_attested(
                TlsIdentity {
                    cert_chain: chain,
                    key,
                },
                &self.attested_spki,
            )
            .map_err(|_| "install")?;
        Ok(installed)
    }
}

/// An installed certificate, for the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    pub not_after: u64,
    pub chain: Vec<CertificateDer<'static>>,
    pub serial_hex: String,
    pub issuer_cn: String,
}

const OID_MUST_STAPLE: &str = "1.3.6.1.5.5.7.1.24";
const OID_SCT_LIST: &str = "1.3.6.1.4.1.11129.2.4.2";
/// Embedded SCTs a leaf must carry (Chrome and Safari want at least two).
pub const MIN_SCTS: usize = 2;
/// Longest leaf lifetime browsers accept.
pub const MAX_LIFETIME_DAYS: u64 = 398;
/// How far in the future a notBefore may be (clock skew).
pub const NOT_BEFORE_SKEW_MS: u64 = 5 * 60 * 1000;

/// The number of SCTs in an SCT-list extension value (RFC 6962 3.3: an OCTET STRING holding a TLS
/// `SignedCertificateTimestampList`), or None if it isn't one.
fn sct_count(value: &[u8]) -> Option<usize> {
    let (tag, rest) = value.split_first()?;
    if *tag != 0x04 {
        return None;
    }
    let (len, body) = match rest.split_first()? {
        (l, b) if *l < 0x80 => (*l as usize, b),
        (0x81, b) => (*b.first()? as usize, &b[1..]),
        (0x82, b) => (
            u16::from_be_bytes([*b.first()?, *b.get(1)?]) as usize,
            &b[2..],
        ),
        _ => return None,
    };
    let list = body.get(..len)?;
    if body.len() != len {
        return None;
    }
    let total = u16::from_be_bytes([*list.first()?, *list.get(1)?]) as usize;
    let mut entries = list.get(2..)?;
    if entries.len() != total {
        return None;
    }
    let mut n = 0;
    while !entries.is_empty() {
        let l = u16::from_be_bytes([*entries.first()?, *entries.get(1)?]) as usize;
        if l == 0 {
            return None;
        }
        entries = entries.get(2 + l..)?;
        n += 1;
    }
    Some(n)
}

/// `GET /.well-known/keys-csr`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KeysCsr {
    pub v: u16,
    pub keys_host: String,
    /// PKCS#10, PEM, signed with the attested keys-host TLS key.
    pub csr_pem: String,
    /// SHA-256 of that key's SPKI: the `tls_spki_sha256` of `/.well-known/attestation`.
    pub tls_spki_sha256: Hash32,
}

/// `POST /.well-known/keys-cert`: installed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KeysCertInstalled {
    pub v: u16,
    pub not_after: u64,
}

/// The two routes and the expiry alarm, over trusted time.
pub struct KeysCertApi {
    cert: Arc<KeysCert>,
    roots: rustls::RootCertStore,
    now: Arc<dyn Fn() -> Option<TrustedNow> + Send + Sync>,
    alarms: Arc<dyn AlarmSink>,
    /// The installed public certificate, if any.
    installed_until: Mutex<Option<Installed>>,
    /// FORMATS 71.84: the pending tls-alpn-01 answer, cleared once a certificate installs.
    challenges: Option<Arc<crate::acme_challenge::AcmeChallenges>>,
}

impl KeysCertApi {
    pub fn new(
        cert: Arc<KeysCert>,
        roots: rustls::RootCertStore,
        now: Arc<dyn Fn() -> Option<TrustedNow> + Send + Sync>,
        alarms: Arc<dyn AlarmSink>,
    ) -> Self {
        KeysCertApi {
            cert,
            roots,
            now,
            alarms,
            installed_until: Mutex::new(None),
            challenges: None,
        }
    }

    /// FORMATS 71.84: `POST /.well-known/acme-challenge` (a JWS from our ACME account, checked at trusted time).
    pub fn post_challenge(
        &self,
        body: &[u8],
    ) -> ApiResult<crate::acme_challenge::AcmeChallengeSet> {
        let now =
            (self.now)().ok_or_else(|| api_error(ApiErrorCode::Starting, "no trusted time yet"))?;
        match &self.challenges {
            Some(c) => c.post(body, now.ms(), std::time::Instant::now()),
            None => Err(api_error(
                ApiErrorCode::NotFound,
                "no tls-alpn-01 answer here",
            )),
        }
    }

    /// FORMATS 71.84: the tls-alpn-01 answer to clear once a certificate installs.
    pub fn with_challenges(mut self, c: Arc<crate::acme_challenge::AcmeChallenges>) -> Self {
        self.challenges = Some(c);
        self
    }

    pub fn csr(&self) -> ApiResult<KeysCsr> {
        let csr_pem = self
            .cert
            .csr_pem()
            .map_err(|e| api_error(ApiErrorCode::Starting, e))?;
        Ok(KeysCsr {
            v: pb_formats::FORMAT_VERSION,
            keys_host: self.cert.host.clone(),
            csr_pem,
            tls_spki_sha256: self.cert.attested_spki.clone(),
        })
    }

    pub fn install(&self, pem: &[u8]) -> ApiResult<KeysCertInstalled> {
        let now =
            (self.now)().ok_or_else(|| api_error(ApiErrorCode::Starting, "no trusted time yet"))?;
        // One install at a time: the rollback check and the swap see the same installed certificate.
        let mut installed = self
            .installed_until
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        match self
            .cert
            .install(pem, &self.roots, now.ms(), installed.as_ref())
        {
            Ok(i) => {
                if let Some(c) = &self.challenges {
                    c.clear();
                }
                *installed = Some(i.clone());
                // The poster controls these bytes: Debug-escaped.
                eprintln!(
                    "caphub-box: keys-cert: installed serial {:?} issuer {:?} notAfter {} ms",
                    i.serial_hex, i.issuer_cn, i.not_after
                );
                Ok(KeysCertInstalled {
                    v: pb_formats::FORMAT_VERSION,
                    not_after: i.not_after,
                })
            }
            Err(reason) => {
                eprintln!("caphub-box: keys-cert: refused: {reason}");
                Err(api_error(ApiErrorCode::Malformed, reason))
            }
        }
    }

    /// Alarms if the installed public certificate has fewer than [`EXPIRY_ALARM_DAYS`] days left. Returns whether it
    /// alarmed.
    pub fn check_expiry(&self) -> bool {
        let (Some(until), Some(now)) = (
            self.installed_until
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
                .map(|i| i.not_after),
            (self.now)(),
        ) else {
            return false;
        };
        let left = until.saturating_sub(now.ms());
        if left < EXPIRY_ALARM_DAYS * DAY_MS {
            self.alarms.alarm(
                "keys-cert",
                &format!(
                    "the keys host's public certificate expires in {} days: post a renewed chain to /.well-known/keys-cert",
                    left / DAY_MS
                ),
            );
            return true;
        }
        false
    }

    /// Alarms if no public certificate has been installed (the keys host still serves its self-issued one, which
    /// browsers refuse): after a restart the poster must re-post. Returns whether it alarmed.
    pub fn check_installed(&self) -> bool {
        if self
            .installed_until
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
        {
            return false;
        }
        self.alarms.alarm(
            "keys-cert",
            "no public certificate installed since boot: post the chain to /.well-known/keys-cert",
        );
        true
    }

    /// After `grace`, alarms if nothing was installed; then checks expiry (and installation) every `every`, for the
    /// life of the box.
    pub fn spawn_expiry_alarm(
        self: &Arc<Self>,
        grace: Duration,
        every: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(grace).await;
            this.check_installed();
            loop {
                tokio::time::sleep(every).await;
                if !this.check_installed() {
                    this.check_expiry();
                }
            }
        })
    }
}

// A poster who controls the keys host's DNS can have a valid certificate issued and later
// revoked; Firefox (CRLite) would then refuse it until a later-expiring one is posted. Mitigated by the monotonic
// notAfter, the edge cron re-posting a fresh certificate daily, and the < 20-days alarm. The rollback floor is in memory: after a
// restart anyone may post an older still-valid (even revoked) certificate until a newer one is posted, so the edge
// cron posts right after every box (re)start (a freshly issued certificate wins on notAfter), and the box alarms when
// nothing is installed 30 minutes after boot.

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, CustomExtension, ExtendedKeyUsagePurpose, IsCa,
        Issuer, KeyPair, KeyUsagePurpose,
    };
    use std::time::SystemTime;

    const HOST: &str = "keys.capcore.dev";
    const DAY: u64 = DAY_MS;

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }

    fn at(ms: u64) -> time::OffsetDateTime {
        time::OffsetDateTime::from_unix_timestamp((ms / 1000) as i64).unwrap()
    }

    /// The SCT-list extension with `n` (unsigned, well-formed) SCTs.
    fn scts(n: usize) -> CustomExtension {
        let mut sct = vec![0u8]; // v1
        sct.extend([7u8; 32]); // log id
        sct.extend(1_700_000_000_000u64.to_be_bytes());
        sct.extend([0, 0]); // no extensions
        sct.extend([4, 3, 0, 4, 1, 2, 3, 4]); // sha256/ecdsa, 4-byte signature
        let mut entries = vec![];
        for _ in 0..n {
            entries.extend((sct.len() as u16).to_be_bytes());
            entries.extend(&sct);
        }
        let mut list = (entries.len() as u16).to_be_bytes().to_vec();
        list.extend(entries);
        let mut der = vec![0x04];
        if list.len() < 0x80 {
            der.push(list.len() as u8);
        } else {
            der.extend([0x82, (list.len() >> 8) as u8, list.len() as u8]);
        }
        der.extend(list);
        CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2], der)
    }

    struct Ca {
        root: CertificateDer<'static>,
        int_der: CertificateDer<'static>,
        int_params: CertificateParams,
        int_key: KeyPair,
    }

    fn make_ca() -> Ca {
        let ca = |cn: &str| {
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            p.distinguished_name.push(rcgen::DnType::CommonName, cn);
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p
        };
        let (rk, ik) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
        let rp = ca("Test Root");
        let root = rp.self_signed(&rk).unwrap();
        let ip = ca("Test Issuing CA");
        let int = ip.signed_by(&ik, &Issuer::from_params(&rp, &rk)).unwrap();
        Ca {
            root: root.der().clone(),
            int_der: int.der().clone(),
            int_params: ip,
            int_key: ik,
        }
    }

    fn roots(ca: &Ca) -> rustls::RootCertStore {
        let mut s = rustls::RootCertStore::empty();
        s.add(ca.root.clone()).unwrap();
        s
    }

    /// A browser-acceptable leaf by default; `edit` breaks one property.
    fn leaf_pem(ca: &Ca, key: &KeyPair, edit: impl FnOnce(&mut CertificateParams)) -> Vec<u8> {
        let now = now_ms();
        let mut p = CertificateParams::new(vec![HOST.to_string()]).unwrap();
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.not_before = at(now - DAY);
        p.not_after = at(now + 89 * DAY);
        p.custom_extensions = vec![scts(2)];
        edit(&mut p);
        let leaf = p
            .signed_by(key, &Issuer::from_params(&ca.int_params, &ca.int_key))
            .unwrap();
        let mut v = leaf.pem().into_bytes();
        v.extend(pem_of(&ca.int_der));
        v
    }

    fn pem_of(der: &CertificateDer<'_>) -> Vec<u8> {
        use base64::Engine;
        let b = base64::engine::general_purpose::STANDARD.encode(der);
        let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
        for c in b.as_bytes().chunks(64) {
            s.push_str(std::str::from_utf8(c).unwrap());
            s.push('\n');
        }
        s.push_str("-----END CERTIFICATE-----\n");
        s.into_bytes()
    }

    fn box_cert() -> (KeyPair, KeysCert, Arc<CertSlot>) {
        let k = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let der = k.serialize_der();
        let self_issued = box_transport::identity::self_issued_cert(
            &PrivatePkcs8KeyDer::from(der.clone()),
            "box.test",
            SystemTime::now(),
            SystemTime::now() + Duration::from_secs(3600),
        )
        .unwrap();
        let spki = spki_sha256(&self_issued).unwrap();
        let slot = CertSlot::new();
        (k, KeysCert::new(HOST, &der, spki, slot.clone()), slot)
    }

    // covers: SPEC-TLS-11
    #[test]
    fn pinned_roots_match_their_pins() {
        assert_eq!(pinned_root_store().unwrap().len(), PINNED_ROOTS.len());
    }

    // covers: SPEC-TLS-11
    #[test]
    fn a_good_chain_installs_with_the_same_spki() {
        let (k, kc, slot) = box_cert();
        let ca = make_ca();
        let i = kc
            .install(&leaf_pem(&ca, &k, |_| {}), &roots(&ca), now_ms(), None)
            .unwrap();
        assert!(i.not_after > now_ms() + 80 * DAY);
        assert_eq!(slot.spki_sha256(), Some(kc.attested_spki.clone()));
        assert_eq!(i.issuer_cn, "Test Issuing CA");
    }

    // covers: SPEC-TLS-11
    #[test]
    fn every_bad_chain_is_refused_and_keeps_the_current_cert() {
        let (k, kc, slot) = box_cert();
        let ca = make_ca();
        let r = roots(&ca);
        let now = now_ms();
        let other = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("foreign_key", leaf_pem(&ca, &other, |_| {})),
            (
                "san",
                leaf_pem(&ca, &k, |p| {
                    p.subject_alt_names =
                        vec![rcgen::SanType::DnsName("evil.example".try_into().unwrap())]
                }),
            ),
            (
                "san",
                leaf_pem(&ca, &k, |p| {
                    p.subject_alt_names
                        .push(rcgen::SanType::DnsName("evil.example".try_into().unwrap()))
                }),
            ),
            (
                "eku",
                leaf_pem(&ca, &k, |p| {
                    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth]
                }),
            ),
            (
                "ca_leaf",
                leaf_pem(&ca, &k, |p| {
                    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained)
                }),
            ),
            (
                "key_usage",
                leaf_pem(&ca, &k, |p| {
                    p.key_usages = vec![KeyUsagePurpose::KeyEncipherment]
                }),
            ),
            (
                "must_staple",
                leaf_pem(&ca, &k, |p| {
                    p.custom_extensions.push(CustomExtension::from_oid_content(
                        &[1, 3, 6, 1, 5, 5, 7, 1, 24],
                        vec![0x30, 0x03, 0x02, 0x01, 0x05],
                    ))
                }),
            ),
            (
                "sct",
                leaf_pem(&ca, &k, |p| p.custom_extensions = vec![scts(1)]),
            ),
            ("sct", leaf_pem(&ca, &k, |p| p.custom_extensions = vec![])),
            (
                "expired",
                leaf_pem(&ca, &k, |p| {
                    p.not_before = at(now - 90 * DAY);
                    p.not_after = at(now - DAY);
                }),
            ),
            (
                "expired",
                leaf_pem(&ca, &k, |p| p.not_after = at(now + DAY / 2)),
            ),
            (
                "not_yet_valid",
                leaf_pem(&ca, &k, |p| p.not_before = at(now + DAY)),
            ),
            (
                "lifetime",
                leaf_pem(&ca, &k, |p| p.not_after = at(now + 400 * DAY)),
            ),
            ("chain_too_large", vec![b'A'; MAX_CHAIN_PEM_BYTES + 1]),
            (
                "not_pem",
                b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n".to_vec(),
            ),
            ("chain_length", b"hello".to_vec()),
            ("chain_length", {
                let mut v = leaf_pem(&ca, &k, |_| {});
                for _ in 0..4 {
                    v.extend(pem_of(&ca.int_der));
                }
                v
            }),
        ];
        for (want, pem) in cases {
            assert_eq!(kc.install(&pem, &r, now, None).unwrap_err(), want);
            assert_eq!(slot.spki_sha256(), None, "{want}: nothing installed");
        }
        // Untrusted: a good chain from a CA that isn't a pinned root.
        let other_ca = make_ca();
        assert_eq!(
            kc.install(&leaf_pem(&other_ca, &k, |_| {}), &r, now, None)
                .unwrap_err(),
            "untrusted"
        );
        assert_eq!(
            kc.install(
                &leaf_pem(&ca, &k, |_| {}),
                &pinned_root_store().unwrap(),
                now,
                None
            )
            .unwrap_err(),
            "untrusted"
        );
        // A certificate off the issuer path.
        let mut extra = leaf_pem(&ca, &k, |_| {});
        extra.extend(pem_of(&other_ca.int_der));
        assert_eq!(
            kc.install(&extra, &r, now, None).unwrap_err(),
            "unused_certs"
        );
        assert_eq!(slot.spki_sha256(), None);
        // A same-name but unsigned "intermediate" slipped in after the leaf: never linked, refused.
        let junk = {
            let jk = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            p.distinguished_name
                .push(rcgen::DnType::CommonName, "Test Issuing CA");
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.self_signed(&jk).unwrap().der().clone()
        };
        let good = leaf_pem(&ca, &k, |_| {});
        let leaf_only = String::from_utf8(good.clone()).unwrap();
        let leaf_only = leaf_only
            .split_inclusive("-----END CERTIFICATE-----\n")
            .next()
            .unwrap();
        let mut spliced = leaf_only.as_bytes().to_vec();
        spliced.extend(pem_of(&junk));
        spliced.extend(pem_of(&ca.int_der));
        assert_eq!(
            kc.install(&spliced, &r, now, None).unwrap_err(),
            "unused_certs"
        );
        assert_eq!(slot.spki_sha256(), None);
        // Rollback: an earlier notAfter, or the same notAfter as another chain, is refused; the very same chain is fine.
        let first = kc.install(&good, &r, now, None).unwrap();
        let installed = slot.spki_sha256();
        assert_eq!(
            kc.install(
                &leaf_pem(&ca, &k, |p| p.not_after = at(now + 30 * DAY)),
                &r,
                now,
                Some(&first)
            )
            .unwrap_err(),
            "rollback"
        );
        let mut other_chain = first.clone();
        other_chain.chain.reverse();
        assert_eq!(
            kc.install(&good, &r, now, Some(&other_chain)).unwrap_err(),
            "rollback"
        );
        assert_eq!(
            kc.install(&good, &r, now, Some(&first)).unwrap().chain,
            first.chain
        );
        assert_eq!(slot.spki_sha256(), installed);
    }

    // covers: SPEC-TLS-11
    #[test]
    fn the_csr_is_fixed_by_the_box_over_the_attested_key() {
        use x509_parser::prelude::FromDer;
        let (k, kc, _) = box_cert();
        let pem = kc.csr_pem().unwrap();
        let der = rustls::pki_types::CertificateSigningRequestDer::from_pem_slice(pem.as_bytes())
            .unwrap();
        let (_, req) =
            x509_parser::certification_request::X509CertificationRequest::from_der(der.as_ref())
                .unwrap();
        req.verify_signature().unwrap();
        let _ = &k;
        assert_eq!(
            Hash32(hex::encode(Sha256::digest(
                req.certification_request_info.subject_pki.raw
            ))),
            kc.attested_spki
        );
    }

    // Test stand-in for box-main's trusted clock.
    #[allow(clippy::disallowed_methods)]
    fn tn(ms: u64) -> TrustedNow {
        TrustedNow::from_trusted_clock(ms)
    }

    struct Alarms(Mutex<Vec<String>>);
    impl AlarmSink for Alarms {
        fn alarm(&self, _: &'static str, detail: &str) {
            self.0.lock().unwrap().push(detail.to_owned());
        }
    }

    // covers: SPEC-TLS-11
    #[test]
    fn the_api_refuses_with_a_fixed_code_and_alarms_near_expiry() {
        let (k, kc, _) = box_cert();
        let ca = make_ca();
        let clock = Arc::new(std::sync::atomic::AtomicU64::new(now_ms()));
        let alarms = Arc::new(Alarms(Mutex::new(vec![])));
        let api = KeysCertApi::new(
            Arc::new(kc),
            roots(&ca),
            {
                let c = clock.clone();
                Arc::new(move || Some(tn(c.load(std::sync::atomic::Ordering::SeqCst))))
            },
            alarms.clone(),
        );
        assert!(api.check_installed(), "nothing installed yet: alarm");
        let e = api.install(b"<script>").unwrap_err();
        assert_eq!(
            (e.code, e.detail.as_str()),
            (ApiErrorCode::Malformed, "chain_length")
        );
        assert!(!api.check_expiry(), "no public cert yet: no alarm");
        let ok = api.install(&leaf_pem(&ca, &k, |_| {})).unwrap();
        assert!(!api.check_installed());
        assert!(!api.check_expiry());
        clock.store(ok.not_after - 19 * DAY, std::sync::atomic::Ordering::SeqCst);
        assert!(api.check_expiry());
        assert_eq!(alarms.0.lock().unwrap().len(), 2);
    }
}
