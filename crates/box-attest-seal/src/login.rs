//! The box's AWS login (SPEC "Its keys": login authority, 1-hour certificate and 1-hour AWS login
//! through IAM Roles Anywhere; renewed every hour).
//!
//! - The login authority is a P-256 CA key sealed with the box keys (FORMATS §26.1). Its CA
//!   certificate is made once per box version ([`create_ca_cert`]) and is what the managers
//!   register as the Roles Anywhere trust anchor.
//! - Every hour a fresh in-memory P-256 key gets a 1-hour leaf from the authority
//!   ([`LoginAuthority::issue_session_cert`]).
//! - [`create_session_request`] signs `POST /sessions` with AWS4-X509-ECDSA-SHA256, following
//!   AWS's "IAM Roles Anywhere authentication signing process". box-main sends it.
//! - [`parse_create_session`] checks the reply; [`refresh_due`] says when to renew.
//!
//! The ARNs, region and endpoint host come from the box image (FORMATS §26.3 rule), never from
//! stored objects.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use base64::Engine;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SerialNumber,
};
use sha2::{Digest, Sha256};
use std::fmt;
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// Session certificates live one hour (plus 60 s back-dating for clock skew).
pub const SESSION_CERT_SECS: i64 = 3600;
pub const BACKDATE_SECS: i64 = 60;
/// CA certificate lifetime; a box version retires long before.
pub const CA_CERT_DAYS: i64 = 400;
/// Renew credentials when less than this remains.
pub const REFRESH_MARGIN_MS: i64 = 10 * 60 * 1000;
pub const ALGORITHM: &str = "AWS4-X509-ECDSA-SHA256";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginError {
    /// Key or certificate unusable (wrong curve, not a CA, key/cert mismatch, ...).
    Key(&'static str),
    Cert(String),
    /// CreateSession reply refused (status, shape, role, expiry).
    Reply(String),
    Clock,
}

impl fmt::Display for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "login: {self:?}")
    }
}

impl std::error::Error for LoginError {}

fn short_pcr0(pcr0_hex: &str) -> &str {
    &pcr0_hex[..pcr0_hex.len().min(16)]
}

fn rc_key(pkcs8: &[u8]) -> Result<KeyPair, LoginError> {
    // P-256 only.
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8)
        .map_err(|_| LoginError::Key("not a P-256 PKCS#8 key"))?;
    KeyPair::try_from(pkcs8).map_err(|_| LoginError::Key("rcgen key"))
}

fn odt(ms: i64) -> Result<OffsetDateTime, LoginError> {
    OffsetDateTime::from_unix_timestamp(ms.div_euclid(1000)).map_err(|_| LoginError::Clock)
}

/// The login authority's self-signed CA certificate, made once per box version.
pub fn create_ca_cert(
    login_authority_pkcs8: &[u8],
    pcr0_hex: &str,
    now_ms: i64,
) -> Result<Vec<u8>, LoginError> {
    let key = rc_key(login_authority_pkcs8)?;
    let mut p = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| LoginError::Cert(e.to_string()))?;
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(
        DnType::CommonName,
        format!("caphub box login authority {}", short_pcr0(pcr0_hex)),
    );
    let now = odt(now_ms)?;
    p.not_before = now - time::Duration::seconds(BACKDATE_SECS);
    p.not_after = now + time::Duration::days(CA_CERT_DAYS);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    // FORMATS §37.2: keyUsage keyCertSign (exactly).
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    p.serial_number = Some(random_serial()?.0);
    Ok(p.self_signed(&key)
        .map_err(|e| LoginError::Cert(e.to_string()))?
        .der()
        .to_vec())
}

/// Random positive 128-bit serial: (rcgen serial, decimal string for the Credential field).
fn random_serial() -> Result<(SerialNumber, String), LoginError> {
    let mut b = [0u8; 16];
    aws_lc_rs::rand::fill(&mut b).map_err(|_| LoginError::Key("rng"))?;
    b[0] &= 0x7f;
    b[0] |= 0x01; // positive, minimal DER, never zero
    Ok((
        SerialNumber::from_slice(&b),
        u128::from_be_bytes(b).to_string(),
    ))
}

/// The unsealed login authority, ready to issue session certificates.
pub struct LoginAuthority {
    issuer: Issuer<'static, KeyPair>,
    ca_cert_der: Vec<u8>,
}

impl fmt::Debug for LoginAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginAuthority { <redacted> }")
    }
}

impl LoginAuthority {
    /// `ca_cert_der` must be a CA certificate for exactly this key.
    pub fn new(login_authority_pkcs8: &[u8], ca_cert_der: &[u8]) -> Result<Self, LoginError> {
        let key = rc_key(login_authority_pkcs8)?;
        let (rest, cert) = x509_parser::parse_x509_certificate(ca_cert_der)
            .map_err(|_| LoginError::Key("CA cert does not parse"))?;
        if !rest.is_empty() || !cert.is_ca() {
            return Err(LoginError::Key("not a CA certificate"));
        }
        if cert.public_key().subject_public_key.data.as_ref() != key.public_key_raw() {
            return Err(LoginError::Key(
                "CA certificate is not for the login authority key",
            ));
        }
        let issuer = Issuer::from_ca_cert_der(&ca_cert_der.to_vec().into(), key)
            .map_err(|e| LoginError::Cert(e.to_string()))?;
        Ok(LoginAuthority {
            issuer,
            ca_cert_der: ca_cert_der.to_vec(),
        })
    }

    pub fn ca_cert_der(&self) -> &[u8] {
        &self.ca_cert_der
    }

    /// A fresh P-256 key and its 1-hour certificate.
    pub fn issue_session_cert(
        &self,
        pcr0_hex: &str,
        now_ms: i64,
    ) -> Result<SessionCert, LoginError> {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)
            .map_err(|_| LoginError::Key("P-256 keygen"))?;
        let pkcs8 = Zeroizing::new(
            key.to_pkcs8v1()
                .map_err(|_| LoginError::Key("pkcs8"))?
                .as_ref()
                .to_vec(),
        );
        let rc = KeyPair::try_from(&pkcs8[..]).map_err(|_| LoginError::Key("rcgen key"))?;
        let (serial, serial_decimal) = random_serial()?;
        let mut p = CertificateParams::new(Vec::<String>::new())
            .map_err(|e| LoginError::Cert(e.to_string()))?;
        p.distinguished_name = DistinguishedName::new();
        p.distinguished_name.push(
            DnType::CommonName,
            format!("caphub box {}", short_pcr0(pcr0_hex)),
        );
        let now = odt(now_ms)?;
        p.not_before = now - time::Duration::seconds(BACKDATE_SECS);
        p.not_after = now + time::Duration::seconds(SESSION_CERT_SECS);
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.serial_number = Some(serial);
        p.use_authority_key_identifier_extension = true;
        let cert_der = p
            .signed_by(&rc, &self.issuer)
            .map_err(|e| LoginError::Cert(e.to_string()))?
            .der()
            .to_vec();
        Ok(SessionCert {
            key,
            cert_der,
            serial_decimal,
            not_after_ms: now_ms - now_ms.rem_euclid(1000) + SESSION_CERT_SECS * 1000,
        })
    }
}

/// One hour's signing certificate. The key never leaves memory.
pub struct SessionCert {
    key: EcdsaKeyPair,
    pub cert_der: Vec<u8>,
    /// Decimal serial number, the Credential in the Authorization header.
    pub serial_decimal: String,
    pub not_after_ms: i64,
}

impl fmt::Debug for SessionCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionCert")
            .field("serial", &self.serial_decimal)
            .field("not_after_ms", &self.not_after_ms)
            .finish_non_exhaustive()
    }
}

/// From the box image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolesAnywhereConfig {
    pub region: String,
    /// e.g. `rolesanywhere.eu-central-1.amazonaws.com` (local: `aws:4566`).
    pub host: String,
    pub trust_anchor_arn: String,
    pub profile_arn: String,
    pub role_arn: String,
    pub duration_seconds: u32,
}

/// A request for box-main to send as is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequest {
    pub method: &'static str,
    pub path: &'static str,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn amz_date(now_ms: i64) -> Result<(String, String), LoginError> {
    let t = odt(now_ms)?;
    let d = format!("{:04}{:02}{:02}", t.year(), u8::from(t.month()), t.day());
    Ok((
        format!("{d}T{:02}{:02}{:02}Z", t.hour(), t.minute(), t.second()),
        d,
    ))
}

/// Sign `POST /sessions` (AWS "IAM Roles Anywhere authentication signing process").
pub fn create_session_request(
    cfg: &RolesAnywhereConfig,
    cert: &SessionCert,
    now_ms: i64,
) -> Result<SignedRequest, LoginError> {
    let body = serde_json::json!({
        "durationSeconds": cfg.duration_seconds,
        "profileArn": cfg.profile_arn,
        "roleArn": cfg.role_arn,
        "trustAnchorArn": cfg.trust_anchor_arn,
    })
    .to_string()
    .into_bytes();
    let (amz, date) = amz_date(now_ms)?;
    let x509 = base64::engine::general_purpose::STANDARD.encode(&cert.cert_der);
    // Canonical headers, sorted by lowercase name.
    let headers = [
        ("content-type", "application/json".to_string()),
        ("host", cfg.host.clone()),
        ("x-amz-date", amz.clone()),
        ("x-amz-x509", x509),
    ];
    let canonical_headers: String = headers
        .iter()
        .map(|(k, v)| format!("{k}:{}\n", v.trim()))
        .collect();
    let signed_headers = headers
        .iter()
        .map(|(k, _)| *k)
        .collect::<Vec<_>>()
        .join(";");
    let canonical_request = format!(
        "POST\n/sessions\n\n{canonical_headers}\n{signed_headers}\n{}",
        hex::encode(Sha256::digest(&body))
    );
    let scope = format!("{date}/{}/rolesanywhere/aws4_request", cfg.region);
    let string_to_sign = format!(
        "{ALGORITHM}\n{amz}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let sig = cert
        .key
        .sign(&SystemRandom::new(), string_to_sign.as_bytes())
        .map_err(|_| LoginError::Key("sign"))?;
    let authorization = format!(
        "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={}",
        cert.serial_decimal,
        hex::encode(sig.as_ref())
    );
    let mut out: Vec<(String, String)> = headers
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    out.push(("authorization".into(), authorization));
    Ok(SignedRequest {
        method: "POST",
        path: "/sessions",
        headers: out,
        body,
    })
}

/// Temporary AWS credentials, memory only.
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Zeroizing<String>,
    pub expiration_ms: i64,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("expiration_ms", &self.expiration_ms)
            .finish_non_exhaustive()
    }
}

/// Check a CreateSession reply: HTTP 201, exactly one credential set for the configured role,
/// expiring in the future and no later than the requested duration (+ 60 s slack).
pub fn parse_create_session(
    cfg: &RolesAnywhereConfig,
    status: u16,
    body: &[u8],
    now_ms: i64,
) -> Result<Credentials, LoginError> {
    // AWS answers CreateSession with 201 Created; anything else is refused.
    if status != 201 {
        return Err(LoginError::Reply(format!("HTTP {status}")));
    }
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| LoginError::Reply("not JSON".into()))?;
    let sets = v["credentialSet"]
        .as_array()
        .ok_or(LoginError::Reply("no credentialSet".into()))?;
    let [set] = sets.as_slice() else {
        return Err(LoginError::Reply(
            "expected exactly one credential set".into(),
        ));
    };
    // The role is required and must be the configured one (AWS always returns roleArn).
    if set["roleArn"].as_str() != Some(cfg.role_arn.as_str()) {
        return Err(LoginError::Reply(
            "credentials not for the configured role".into(),
        ));
    }
    let c = &set["credentials"];
    let s = |k: &str| {
        c[k].as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| LoginError::Reply(format!("missing {k}")))
    };
    let exp = OffsetDateTime::parse(
        &s("expiration")?,
        &time::format_description::well_known::Rfc3339,
    )
    .map_err(|_| LoginError::Reply("expiration not RFC 3339".into()))?;
    let expiration_ms = (exp.unix_timestamp_nanos() / 1_000_000) as i64;
    if expiration_ms <= now_ms {
        return Err(LoginError::Reply("credentials already expired".into()));
    }
    if expiration_ms > now_ms + i64::from(cfg.duration_seconds) * 1000 + 60_000 {
        return Err(LoginError::Reply(
            "credentials outlive the requested duration".into(),
        ));
    }
    Ok(Credentials {
        access_key_id: s("accessKeyId")?,
        secret_access_key: Zeroizing::new(s("secretAccessKey")?),
        session_token: Zeroizing::new(s("sessionToken")?),
        expiration_ms,
    })
}

/// Renew when less than [`REFRESH_MARGIN_MS`] of the credentials or the certificate remains.
pub fn refresh_due(now_ms: i64, creds: &Credentials, cert: &SessionCert) -> bool {
    now_ms >= creds.expiration_ms.min(cert.not_after_ms) - REFRESH_MARGIN_MS
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::KeyPair as _;
    use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};

    const NOW: i64 = 1_796_600_000_123;
    const PCR0: &str = "066460ac920bf9bb9f362807c7947b98fafbc17d6610cea5a56596fc74637d5837f64c4b02bb0c2de2843650c5f31a4d";

    fn p256() -> Zeroizing<Vec<u8>> {
        let k = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
        Zeroizing::new(k.to_pkcs8v1().unwrap().as_ref().to_vec())
    }

    fn authority() -> LoginAuthority {
        let k = p256();
        let ca = create_ca_cert(&k, PCR0, NOW).unwrap();
        LoginAuthority::new(&k, &ca).unwrap()
    }

    fn cfg() -> RolesAnywhereConfig {
        RolesAnywhereConfig {
            region: "eu-central-1".into(),
            host: "rolesanywhere.eu-central-1.amazonaws.com".into(),
            trust_anchor_arn: "arn:aws:rolesanywhere:eu-central-1:111:trust-anchor/ta".into(),
            profile_arn: "arn:aws:rolesanywhere:eu-central-1:111:profile/p".into(),
            role_arn: "arn:aws:iam::111:role/box".into(),
            duration_seconds: 3600,
        }
    }

    // SPEC "Its keys": the login authority CA certificate is a CA for exactly the sealed key.
    #[test]
    fn ca_cert_shape() {
        let k = p256();
        let der = create_ca_cert(&k, PCR0, NOW).unwrap();
        let (_, c) = x509_parser::parse_x509_certificate(&der).unwrap();
        assert!(c.is_ca());
        assert!(c
            .subject()
            .to_string()
            .contains("caphub box login authority 066460ac920bf9bb"));
        assert_eq!(
            c.validity().not_after.timestamp() - c.validity().not_before.timestamp(),
            CA_CERT_DAYS * 86400 + BACKDATE_SECS
        );
        assert_eq!(
            c.tbs_certificate
                .subject_pki
                .subject_public_key
                .data
                .as_ref(),
            KeyPair::try_from(&k[..]).unwrap().public_key_raw()
        );
        c.verify_signature(None).unwrap();
        // FORMATS §37.2: CA:true, pathLen 0, keyUsage exactly keyCertSign; valid from now - 60 s.
        let bc = c.basic_constraints().unwrap().unwrap().value;
        assert!(bc.ca);
        assert_eq!(bc.path_len_constraint, Some(0));
        let ku = c.key_usage().unwrap().unwrap().value;
        assert!(ku.key_cert_sign());
        assert!(!ku.crl_sign() && !ku.digital_signature());
        assert_eq!(
            c.validity().not_before.timestamp(),
            NOW / 1000 - BACKDATE_SECS
        );
    }

    #[test]
    fn authority_refuses_mismatched_or_non_ca() {
        let k = p256();
        let other = p256();
        let ca = create_ca_cert(&k, PCR0, NOW).unwrap();
        assert_eq!(
            LoginAuthority::new(&other, &ca).unwrap_err(),
            LoginError::Key("CA certificate is not for the login authority key")
        );
        let a = LoginAuthority::new(&k, &ca).unwrap();
        let leaf = a.issue_session_cert(PCR0, NOW).unwrap();
        assert_eq!(
            LoginAuthority::new(&k, &leaf.cert_der).unwrap_err(),
            LoginError::Key("not a CA certificate")
        );
        assert!(LoginAuthority::new(b"junk", &ca).is_err());
        assert!(format!("{a:?}").contains("redacted"));
    }

    // SPEC "1-hour certificate": leaf valid 1 h (+60 s back-dating), client auth, chains to the authority.
    #[test]
    fn session_cert_shape() {
        let a = authority();
        let s = a.issue_session_cert(PCR0, NOW).unwrap();
        let (_, c) = x509_parser::parse_x509_certificate(&s.cert_der).unwrap();
        let (_, ca) = x509_parser::parse_x509_certificate(a.ca_cert_der()).unwrap();
        c.verify_signature(Some(ca.public_key())).unwrap();
        assert!(!c.is_ca());
        assert_eq!(
            c.validity().not_after.timestamp() - c.validity().not_before.timestamp(),
            SESSION_CERT_SECS + BACKDATE_SECS
        );
        assert_eq!(c.validity().not_after.timestamp() * 1000, s.not_after_ms);
        assert_eq!(c.serial.to_string(), s.serial_decimal);
        let eku = c.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.client_auth && !eku.server_auth);
        assert_eq!(c.issuer(), ca.subject());
        // FORMATS §37.4: now - 60 s .. now + 3600 s, digitalSignature only, CN, 128-bit serial.
        assert_eq!(
            c.validity().not_before.timestamp(),
            NOW / 1000 - BACKDATE_SECS
        );
        assert_eq!(
            c.validity().not_after.timestamp(),
            NOW / 1000 + SESSION_CERT_SECS
        );
        let ku = c.key_usage().unwrap().unwrap().value;
        assert!(ku.digital_signature());
        assert!(!ku.key_cert_sign() && !ku.crl_sign() && !ku.key_encipherment());
        assert_eq!(c.subject().to_string(), "CN=caphub box 066460ac920bf9bb");
        assert!(c.raw_serial().len() == 16, "128-bit serial");
        assert!(c.raw_serial()[0] & 0x80 == 0, "positive serial");
        // Fresh key and serial each hour.
        let s2 = a.issue_session_cert(PCR0, NOW).unwrap();
        assert_ne!(s.serial_decimal, s2.serial_decimal);
        assert_ne!(s.key.public_key().as_ref(), s2.key.public_key().as_ref());
    }

    // AWS Roles Anywhere signing process: recompute canonical request and verify the signature.
    #[test]
    fn create_session_request_signature() {
        let a = authority();
        let s = a.issue_session_cert(PCR0, NOW).unwrap();
        let r = create_session_request(&cfg(), &s, NOW).unwrap();
        let h = |k: &str| {
            r.headers
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        assert_eq!(h("x-amz-date"), "20261206T233320Z");
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(h("x-amz-x509"))
                .unwrap(),
            s.cert_der
        );
        let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(body["roleArn"], "arn:aws:iam::111:role/box");
        assert_eq!(body["durationSeconds"], 3600);
        let auth = h("authorization");
        let scope = "20261206/eu-central-1/rolesanywhere/aws4_request";
        assert!(auth.starts_with(&format!("AWS4-X509-ECDSA-SHA256 Credential={}/{scope}, SignedHeaders=content-type;host;x-amz-date;x-amz-x509, Signature=", s.serial_decimal)));
        let sig = hex::decode(auth.rsplit("Signature=").next().unwrap()).unwrap();
        let canonical = format!(
            "POST\n/sessions\n\ncontent-type:application/json\nhost:{}\nx-amz-date:{}\nx-amz-x509:{}\n\ncontent-type;host;x-amz-date;x-amz-x509\n{}",
            h("host"), h("x-amz-date"), h("x-amz-x509"), hex::encode(Sha256::digest(&r.body))
        );
        let sts = format!(
            "AWS4-X509-ECDSA-SHA256\n20261206T233320Z\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical.as_bytes()))
        );
        let (_, c) = x509_parser::parse_x509_certificate(&s.cert_der).unwrap();
        UnparsedPublicKey::new(
            &ECDSA_P256_SHA256_ASN1,
            c.public_key().subject_public_key.data.as_ref(),
        )
        .verify(sts.as_bytes(), &sig)
        .unwrap();
        // Tampered body no longer matches.
        let bad = sts.replace(
            &hex::encode(Sha256::digest(canonical.as_bytes())),
            &"0".repeat(64),
        );
        assert!(UnparsedPublicKey::new(
            &ECDSA_P256_SHA256_ASN1,
            c.public_key().subject_public_key.data.as_ref()
        )
        .verify(bad.as_bytes(), &sig)
        .is_err());
    }

    fn reply(role: &str, exp: &str) -> Vec<u8> {
        serde_json::json!({"credentialSet": [{"roleArn": role, "credentials": {
            "accessKeyId": "ASIATEST", "secretAccessKey": "s3cr3t", "sessionToken": "tok", "expiration": exp}}]})
        .to_string()
        .into_bytes()
    }

    #[test]
    fn parse_reply_and_refresh() {
        let c = cfg();
        let r = parse_create_session(&c, 201, &reply(&c.role_arn, "2026-12-07T00:33:20Z"), NOW)
            .unwrap();
        assert_eq!(r.access_key_id, "ASIATEST");
        assert_eq!(*r.secret_access_key, "s3cr3t");
        assert!(
            !format!("{r:?}").contains("s3cr3t") && !format!("{r:?}").contains("tok"),
            "secrets redacted"
        );
        let s = authority().issue_session_cert(PCR0, NOW).unwrap();
        assert!(!refresh_due(NOW, &r, &s));
        assert!(
            !refresh_due(r.expiration_ms - REFRESH_MARGIN_MS - 1, &r, &s),
            "1 ms before the margin"
        );
        assert!(refresh_due(r.expiration_ms - REFRESH_MARGIN_MS, &r, &s));
        assert!(refresh_due(r.expiration_ms + 1, &r, &s));
        // The certificate expiring first also triggers a refresh (§37.4).
        let early_cert = authority()
            .issue_session_cert(PCR0, NOW - 30 * 60 * 1000)
            .unwrap();
        assert!(early_cert.not_after_ms < r.expiration_ms);
        assert!(!refresh_due(
            early_cert.not_after_ms - REFRESH_MARGIN_MS - 1,
            &r,
            &early_cert
        ));
        assert!(refresh_due(
            early_cert.not_after_ms - REFRESH_MARGIN_MS,
            &r,
            &early_cert
        ));
    }

    // Negatives with their exact reasons: status, role (wrong or missing), expiry, shape.
    #[test]
    fn parse_reply_negatives() {
        let c = cfg();
        let ok_exp = "2026-12-07T00:33:20Z";
        let err = |st: u16, body: &[u8]| match parse_create_session(&c, st, body, NOW) {
            Err(LoginError::Reply(m)) => m,
            other => panic!("expected a refusal, got {other:?}"),
        };
        assert_eq!(err(403, &reply(&c.role_arn, ok_exp)), "HTTP 403");
        assert_eq!(err(200, &reply(&c.role_arn, ok_exp)), "HTTP 200");
        let role_msg = "credentials not for the configured role";
        assert_eq!(
            err(201, &reply("arn:aws:iam::111:role/other", ok_exp)),
            role_msg
        );
        let no_role = serde_json::json!({"credentialSet": [{"credentials": {
            "accessKeyId": "A", "secretAccessKey": "s", "sessionToken": "t", "expiration": ok_exp}}]})
        .to_string();
        assert_eq!(err(201, no_role.as_bytes()), role_msg);
        assert_eq!(
            err(201, &reply(&c.role_arn, "2026-12-06T23:00:00Z")),
            "credentials already expired"
        );
        assert_eq!(
            err(201, &reply(&c.role_arn, "2026-12-07T02:00:00Z")),
            "credentials outlive the requested duration"
        );
        assert_eq!(
            err(201, &reply(&c.role_arn, "not a date")),
            "expiration not RFC 3339"
        );
        let two = serde_json::json!({"credentialSet": [{}, {}]}).to_string();
        assert_eq!(
            err(201, two.as_bytes()),
            "expected exactly one credential set"
        );
        let missing = serde_json::json!({"credentialSet": [{"roleArn": c.role_arn, "credentials": {"accessKeyId": "A", "expiration": ok_exp}}]}).to_string();
        assert_eq!(err(201, missing.as_bytes()), "missing secretAccessKey");
        assert_eq!(err(201, b"<html>"), "not JSON");
    }
}
