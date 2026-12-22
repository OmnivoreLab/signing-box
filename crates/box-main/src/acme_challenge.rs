//! SPEC-TLS-11 1-lite: the box's answer to an ACME tls-alpn-01 validation (RFC 8737) for its keys host.
//!
//! The ACME client runs outside the box (caphub-edge's helper). It posts the challenge's key authorization to
//! `POST /.well-known/acme-challenge`; for [`CHALLENGE_TTL`] the box then answers a ClientHello on `:443` that offers
//! exactly ALPN `acme-tls/1` with SNI = the keys host by presenting a throwaway self-signed certificate: a fresh P-256
//! key, SAN = the keys host, and the critical id-pe-acmeIdentifier extension holding SHA-256(key authorization). That
//! connection carries no application data. At most one challenge is pending; a new post replaces it.
//!
//! Only OUR ACME account can set it: the post is a JWS signed with the account key whose thumbprint the measured config
//! pins, fresh (trusted time) and newer than every earlier post. The CAA record naming that account (`accounturi=`)
//! stays as a second layer.
//!
//! The ALPN switch fails closed: a ClientHello offering exactly `acme-tls/1` with another SNI, or while nothing is
//! pending, fails its handshake and is served nothing.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pb_formats::api::ApiErrorCode;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ports::{api_error, ApiResult};

/// How long a posted challenge is answered.
pub const CHALLENGE_TTL: Duration = Duration::from_secs(10 * 60);
/// Longest key authorization accepted (RFC 8555 8.1: token "." base64url(SHA-256 JWK thumbprint)).
pub const MAX_KEY_AUTHORIZATION: usize = 256;

/// Its answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AcmeChallengeSet {
    pub v: u16,
    pub keys_host: String,
    pub expires_in_s: u64,
}

struct Pending {
    cert: Arc<CertifiedKey>,
    until: Instant,
}

/// The pending tls-alpn-01 answer (at most one), for the keys host only.
pub struct AcmeChallenges {
    host: String,
    /// The RFC 7638 JWK thumbprint (base64url) of OUR ACME account key, from the measured config: only a key
    /// authorization for that account is ever answered. `None`: no challenge is ever answered.
    thumbprint: Option<String>,
    pending: Mutex<Option<Pending>>,
    /// The newest accepted post's `iat`: a post must be newer (no replay).
    last_iat: Mutex<u64>,
}

impl std::fmt::Debug for AcmeChallenges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeChallenges")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

/// RFC 8555 8.1: `token "." thumbprint`, the token 16..=64 base64url chars (no padding), the thumbprint exactly the
/// pinned account's.
fn ours(key_authorization: &str, thumbprint: &str) -> bool {
    let b64u = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    key_authorization.len() <= MAX_KEY_AUTHORIZATION
        && key_authorization
            .split_once('.')
            .is_some_and(|(token, thumb)| {
                (16..=64).contains(&token.len()) && b64u(token) && thumb == thumbprint
            })
}

/// Largest accepted JWS body.
pub const MAX_JWS_BYTES: usize = 4096;
/// How far a post's `iat` may be from the box's trusted time.
pub const IAT_SKEW_MS: u64 = 5 * 60 * 1000;

/// The JWS protected header: ES256 with the account's public key inline.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JwsHeader {
    alg: String,
    jwk: Jwk,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Jwk {
    kty: String,
    crv: String,
    x: String,
    y: String,
}

/// The JWS payload.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengePost {
    key_authorization: String,
    /// Unix ms when signed.
    iat: u64,
}

fn b64u(s: &str) -> Result<Vec<u8>, &'static str> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| "jws")
}

/// RFC 7515 compact JWS, ES256 only, signed by the ACME account key whose RFC 7638 thumbprint is `thumbprint`.
fn verify_jws(body: &[u8], thumbprint: &str) -> Result<ChallengePost, &'static str> {
    use base64::Engine;
    if body.len() > MAX_JWS_BYTES {
        return Err("jws");
    }
    let s = std::str::from_utf8(body).map_err(|_| "jws")?.trim();
    let mut parts = s.split('.');
    let (Some(h), Some(p), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("jws");
    };
    let header: JwsHeader = serde_json::from_slice(&b64u(h)?).map_err(|_| "jws")?;
    if header.alg != "ES256" || header.jwk.kty != "EC" || header.jwk.crv != "P-256" {
        return Err("alg");
    }
    let (x, y) = (b64u(&header.jwk.x)?, b64u(&header.jwk.y)?);
    if x.len() != 32 || y.len() != 32 {
        return Err("jwk");
    }
    // RFC 7638: the canonical members in lexicographic order, re-encoded from the decoded coordinates.
    let enc = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        enc(&x),
        enc(&y)
    );
    if enc(&Sha256::digest(canonical.as_bytes())) != thumbprint {
        return Err("account");
    }
    let mut point = vec![0x04];
    point.extend(&x);
    point.extend(&y);
    let signing_input = format!("{h}.{p}");
    aws_lc_rs::signature::UnparsedPublicKey::new(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED,
        point,
    )
    .verify(signing_input.as_bytes(), &b64u(sig)?)
    .map_err(|_| "signature")?;
    serde_json::from_slice(&b64u(p)?).map_err(|_| "jws")
}
impl AcmeChallenges {
    pub fn new(keys_host: &str, thumbprint: Option<String>) -> Arc<Self> {
        Arc::new(AcmeChallenges {
            host: keys_host.to_ascii_lowercase(),
            thumbprint,
            pending: Mutex::new(None),
            last_iat: Mutex::new(0),
        })
    }

    /// `POST /.well-known/acme-challenge`: a compact JWS (ES256) signed by OUR ACME account key (the JWK in the
    /// protected header, its RFC 7638 thumbprint = the pinned one) over `{"key_authorization", "iat"}`. `iat` must be
    /// within [`IAT_SKEW_MS`] of trusted `now_ms` and newer than every accepted post. Only the account holder can set
    /// or replace the pending challenge.
    pub fn post(&self, body: &[u8], now_ms: u64, now: Instant) -> ApiResult<AcmeChallengeSet> {
        let Some(thumbprint) = &self.thumbprint else {
            return Err(api_error(
                ApiErrorCode::NotFound,
                "no ACME account configured",
            ));
        };
        let post =
            verify_jws(body, thumbprint).map_err(|r| api_error(ApiErrorCode::Malformed, r))?;
        if post.iat.abs_diff(now_ms) > IAT_SKEW_MS {
            return Err(api_error(ApiErrorCode::Malformed, "iat"));
        }
        let mut last = self.last_iat.lock().unwrap_or_else(|p| p.into_inner());
        if post.iat <= *last {
            return Err(api_error(ApiErrorCode::Malformed, "replay"));
        }
        self.set(&post.key_authorization, now)?;
        *last = post.iat;
        drop(last);
        eprintln!(
            "caphub-box: acme-challenge: answering tls-alpn-01 for {}",
            self.host
        );
        Ok(AcmeChallengeSet {
            v: pb_formats::FORMAT_VERSION,
            keys_host: self.host.clone(),
            expires_in_s: CHALLENGE_TTL.as_secs(),
        })
    }

    /// Serve the challenge certificate for `key_authorization` until `now` + [`CHALLENGE_TTL`] (replacing any pending one).
    pub fn set(&self, key_authorization: &str, now: Instant) -> ApiResult<()> {
        let Some(thumbprint) = &self.thumbprint else {
            return Err(api_error(
                ApiErrorCode::NotFound,
                "no ACME account configured",
            ));
        };
        if !ours(key_authorization, thumbprint) {
            return Err(api_error(ApiErrorCode::Malformed, "key_authorization"));
        }
        let cert = challenge_cert(&self.host, key_authorization)
            .map_err(|_| api_error(ApiErrorCode::Starting, "challenge certificate"))?;
        *self.lock() = Some(Pending {
            cert,
            until: now + CHALLENGE_TTL,
        });
        Ok(())
    }

    /// The challenge certificate for SNI `sni` at `now`: only the keys host, only while pending.
    pub fn answer(&self, sni: &str, now: Instant) -> Option<Arc<CertifiedKey>> {
        if !sni.eq_ignore_ascii_case(&self.host) {
            return None;
        }
        let mut p = self.lock();
        match &*p {
            Some(x) if now < x.until => Some(x.cert.clone()),
            Some(_) => {
                *p = None;
                None
            }
            None => None,
        }
    }

    /// Stop answering (a certificate has been installed).
    pub fn clear(&self) {
        *self.lock() = None;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Pending>> {
        self.pending.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl ResolvesServerCert for AcmeChallenges {
    /// Only an exact SNI match with a pending challenge gets a certificate; anything else fails the handshake.
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.answer(hello.server_name()?, Instant::now())
    }
}

/// RFC 8737 3: a fresh P-256 key, SAN = `host`, critical id-pe-acmeIdentifier = OCTET STRING SHA-256(key_authorization).
fn challenge_cert(host: &str, key_authorization: &str) -> Result<Arc<CertifiedKey>, String> {
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let mut params =
        rcgen::CertificateParams::new(vec![host.to_owned()]).map_err(|e| e.to_string())?;
    let digest: [u8; 32] = Sha256::digest(key_authorization.as_bytes()).into();
    params
        .custom_extensions
        .push(rcgen::CustomExtension::new_acme_identifier(&digest));
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    let signing = rustls::crypto::aws_lc_rs::default_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            key.serialize_der(),
        )))
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(CertifiedKey::new(
        vec![cert.der().clone()],
        signing,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "keys.example.org";
    const KA: &str =
        "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.9jg46WB3rR_AHD-EBXdN7cBkH1WOu0tA3M9fm21mqTI";
    const THUMB: &str = "9jg46WB3rR_AHD-EBXdN7cBkH1WOu0tA3M9fm21mqTI";

    // A challenge is answered only for the keys host, while pending.
    #[test]
    fn a_challenge_is_answered_only_for_the_keys_host_while_pending() {
        let c = AcmeChallenges::new(HOST, Some(THUMB.into()));
        let t0 = Instant::now();
        assert!(c.answer(HOST, t0).is_none(), "nothing pending");
        c.set(KA, t0).unwrap();
        assert!(c.answer("KEYS.example.org", t0).is_some());
        assert!(c.answer("evil.example", t0).is_none(), "exact SNI only");
        assert!(c
            .answer(HOST, t0 + CHALLENGE_TTL - Duration::from_secs(1))
            .is_some());
        assert!(c.answer(HOST, t0 + CHALLENGE_TTL).is_none(), "expired");
        assert!(c.answer(HOST, t0).is_none(), "and cleared");
    }

    // The challenge certificate carries the critical acmeIdentifier extension.
    #[test]
    fn the_challenge_cert_carries_the_critical_acme_identifier() {
        let c = AcmeChallenges::new(HOST, Some(THUMB.into()));
        c.set(KA, Instant::now()).unwrap();
        let ck = c.answer(HOST, Instant::now()).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&ck.cert[0]).unwrap();
        let ext = cert
            .extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
            .expect("acmeIdentifier");
        assert!(ext.critical);
        let digest: [u8; 32] = Sha256::digest(KA.as_bytes()).into();
        let mut want = vec![0x04, 0x20];
        want.extend_from_slice(&digest);
        assert_eq!(ext.value, want.as_slice());
        let san = cert.subject_alternative_name().unwrap().unwrap();
        assert_eq!(san.value.general_names.len(), 1);
    }

    // Only our ACME account's key authorization is ever answered.
    #[test]
    fn only_our_accounts_key_authorization_is_ever_answered() {
        let c = AcmeChallenges::new(HOST, Some(THUMB.into()));
        let t = Instant::now();
        let foreign = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(c.set(foreign, t).unwrap_err().code, ApiErrorCode::Malformed);
        assert!(c.answer(HOST, t).is_none(), "nothing served");
        assert_eq!(
            c.set(&format!("{}.{THUMB}", "a".repeat(65)), t)
                .unwrap_err()
                .code,
            ApiErrorCode::Malformed,
            "token too long"
        );
        // A pending one stays when a foreign post is refused; clear() ends it.
        c.set(KA, t).unwrap();
        assert!(c.set(foreign, t).is_err());
        assert!(c.answer(HOST, t).is_some());
        c.clear();
        assert!(c.answer(HOST, t).is_none());
        // No account configured: nothing is ever answered.
        let none = AcmeChallenges::new(HOST, None);
        assert_eq!(none.set(KA, t).unwrap_err().code, ApiErrorCode::NotFound);
    }

    /// A test ACME account (P-256) and its RFC 7638 thumbprint.
    struct Account {
        key: aws_lc_rs::signature::EcdsaKeyPair,
        x: String,
        y: String,
    }

    fn enc(b: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    }

    impl Account {
        fn new() -> Self {
            use aws_lc_rs::signature::KeyPair;
            let key = aws_lc_rs::signature::EcdsaKeyPair::generate(
                &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            )
            .unwrap();
            let p = key.public_key().as_ref().to_vec();
            Account {
                x: enc(&p[1..33]),
                y: enc(&p[33..65]),
                key,
            }
        }
        fn thumbprint(&self) -> String {
            let c = format!(
                r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
                self.x, self.y
            );
            enc(&Sha256::digest(c.as_bytes()))
        }
        fn key_authorization(&self) -> String {
            format!(
                "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.{}",
                self.thumbprint()
            )
        }
        fn jws_with(&self, header: &str, payload: &str) -> Vec<u8> {
            let (h, p) = (enc(header.as_bytes()), enc(payload.as_bytes()));
            let sig = self
                .key
                .sign(
                    &aws_lc_rs::rand::SystemRandom::new(),
                    format!("{h}.{p}").as_bytes(),
                )
                .unwrap();
            format!("{h}.{p}.{}", enc(sig.as_ref())).into_bytes()
        }
        fn header(&self) -> String {
            format!(
                r#"{{"alg":"ES256","jwk":{{"kty":"EC","crv":"P-256","x":"{}","y":"{}"}}}}"#,
                self.x, self.y
            )
        }
        fn jws(&self, key_authorization: &str, iat: u64) -> Vec<u8> {
            self.jws_with(
                &self.header(),
                &format!(r#"{{"key_authorization":"{key_authorization}","iat":{iat}}}"#),
            )
        }
    }

    const NOW: u64 = 1_800_000_000_000;

    // Only a fresh JWS from our ACME account sets the challenge.
    #[test]
    fn only_a_fresh_jws_from_our_account_sets_the_challenge() {
        let ours = Account::new();
        let c = AcmeChallenges::new(HOST, Some(ours.thumbprint()));
        let t = Instant::now();
        let ka = ours.key_authorization();
        let ok = c.post(&ours.jws(&ka, NOW), NOW, t).unwrap();
        assert_eq!((ok.keys_host.as_str(), ok.expires_in_s), (HOST, 600));
        let served = c.answer(HOST, t).unwrap();
        let refused = |body: &[u8], now_ms: u64, why: &str| {
            let e = c.post(body, now_ms, t).unwrap_err();
            assert_eq!((e.code, e.detail.as_str()), (ApiErrorCode::Malformed, why));
            // The pending challenge is untouched.
            assert!(Arc::ptr_eq(&c.answer(HOST, t).unwrap(), &served), "{why}");
        };
        // Another account (the thumbprint is public, so it signs a key authorization naming ours).
        let other = Account::new();
        refused(&other.jws(&ka, NOW + 1), NOW, "account");
        // Our JWK with a signature by another key.
        let forged = {
            let good = String::from_utf8(other.jws_with(
                &ours.header(),
                &format!(r#"{{"key_authorization":"{ka}","iat":{}}}"#, NOW + 1),
            ))
            .unwrap();
            good.into_bytes()
        };
        refused(&forged, NOW, "signature");
        // Replay, and stale or future iat.
        refused(&ours.jws(&ka, NOW), NOW, "replay");
        refused(&ours.jws(&ka, NOW - IAT_SKEW_MS - 1), NOW, "iat");
        refused(&ours.jws(&ka, NOW + IAT_SKEW_MS + 1), NOW, "iat");
        // Wrong alg, unknown header members, a key authorization for another account, junk.
        refused(
            &ours.jws_with(
                &ours.header().replace("ES256", "ES384"),
                &format!(r#"{{"key_authorization":"{ka}","iat":{}}}"#, NOW + 1),
            ),
            NOW,
            "alg",
        );
        refused(
            &ours.jws_with(
                &ours.header().replace(r#""alg""#, r#""crit":["x"],"alg""#),
                &format!(r#"{{"key_authorization":"{ka}","iat":{}}}"#, NOW + 1),
            ),
            NOW,
            "jws",
        );
        let other_ka = other.key_authorization();
        assert_eq!(
            c.post(&ours.jws(&other_ka, NOW + 2), NOW, t)
                .unwrap_err()
                .code,
            ApiErrorCode::Malformed
        );
        refused(b"not.a.jws", NOW, "jws");
        refused(&vec![b'a'; MAX_JWS_BYTES + 1], NOW, "jws");
        // A newer post from us replaces it.
        c.post(&ours.jws(&ka, NOW + 3), NOW, t).unwrap();
        assert!(!Arc::ptr_eq(&c.answer(HOST, t).unwrap(), &served));
    }
}
