//! A software WebAuthn authenticator + client. It builds exactly what a browser and a passkey send
//! (clientDataJSON, authenticatorData, attestationObject, assertion signature), and every field can be
//! bent for a negative test through `Ceremony` / `RegOpts`.

use super::cbor::Cbor;
use super::{now_ms, seed32, sha256};
use ed25519_dalek::Signer as _;
use pb_formats::identity::IdentityRegistration;
use pb_formats::statement::{SignedStatement, Statement, StatementBody, WebAuthnAssertion};
use pb_formats::{B64u, Hash32, IdentityId, UnixMillis, FORMAT_VERSION};

pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
pub const FLAG_AT: u8 = 0x40;

/// COSE algorithm ids.
pub const COSE_ES256: i64 = -7;
pub const COSE_EDDSA: i64 = -8;
pub const COSE_ES384: i64 = -35;

enum Key {
    Es256(p256::ecdsa::SigningKey),
    EdDsa(ed25519_dalek::SigningKey),
    /// The Ed25519 identity point as public key, "signing" with R = identity point, S = 0: a
    /// signature that lenient (non-strict) Ed25519 verifiers accept for ANY message (F§20.5).
    ForgedSmallOrder,
}

pub struct SoftPasskey {
    key: Key,
    pub credential_id: Vec<u8>,
}

impl SoftPasskey {
    pub fn es256(label: &str) -> Self {
        let mut i = 0u32;
        loop {
            let s = seed32(&format!("pb-spec es256 {label} {i}"));
            if let Ok(k) = p256::ecdsa::SigningKey::from_bytes((&s).into()) {
                return SoftPasskey {
                    key: Key::Es256(k),
                    credential_id: credential_id(label),
                };
            }
            i += 1;
        }
    }

    /// A small-order Ed25519 "passkey" whose signatures verify only under lenient Ed25519 checks.
    pub fn small_order_ed25519(label: &str) -> Self {
        SoftPasskey {
            key: Key::ForgedSmallOrder,
            credential_id: credential_id(label),
        }
    }

    pub fn eddsa(label: &str) -> Self {
        let k = ed25519_dalek::SigningKey::from_bytes(&seed32(&format!("pb-spec ed25519 {label}")));
        SoftPasskey {
            key: Key::EdDsa(k),
            credential_id: credential_id(label),
        }
    }

    /// COSE_Key bytes (CTAP2 canonical map order).
    pub fn cose_key(&self) -> Vec<u8> {
        match &self.key {
            Key::Es256(k) => {
                let p = k.verifying_key().to_sec1_point(false);
                cose_ec2(
                    COSE_ES256,
                    1,
                    p.x().expect("x").as_slice(),
                    p.y().expect("y").as_slice(),
                )
            }
            Key::EdDsa(k) => cose_okp(&k.verifying_key().to_bytes()),
            Key::ForgedSmallOrder => cose_ed25519_small_order(),
        }
    }

    /// The identity this passkey founds if it is the first credential: SHA-256(COSE key) (F§2).
    pub fn identity(&self) -> IdentityId {
        Hash32::of(&self.cose_key())
    }

    pub fn credential_b64(&self) -> B64u {
        B64u::encode(&self.credential_id)
    }

    /// What the authenticator signs: DER ECDSA for ES256, raw 64 bytes for EdDSA.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        match &self.key {
            Key::Es256(k) => {
                let s: p256::ecdsa::Signature = k.sign(msg);
                s.to_der().as_bytes().to_vec()
            }
            Key::EdDsa(k) => k.sign(msg).to_bytes().to_vec(),
            Key::ForgedSmallOrder => {
                let mut sig = vec![0u8; 64];
                sig[0] = 1;
                sig
            }
        }
    }

    /// WebAuthn create ceremony → `IdentityRegistration` (F§4).
    pub fn registration(
        &self,
        keys_host: &str,
        issued_challenge: &[u8],
        recovery_code_hash: Hash32,
        o: &RegOpts,
    ) -> IdentityRegistration {
        let c = &o.ceremony;
        let signed_challenge = c
            .challenge
            .clone()
            .unwrap_or_else(|| issued_challenge.to_vec());
        let cdj = client_data_json(&c.typ, &signed_challenge, &c.origin, c.cross_origin);
        let cose = o.cose_override.clone().unwrap_or_else(|| self.cose_key());
        let ad = authenticator_data(
            &c.rp_id,
            c.flags | FLAG_AT,
            c.sign_count,
            Some((&self.credential_id, &cose)),
        );
        let mut reg = IdentityRegistration {
            v: FORMAT_VERSION,
            keys_host: keys_host.into(),
            challenge: B64u::encode(issued_challenge),
            credential_id: self.credential_b64(),
            attestation_object: B64u::encode(&match o.attestation {
                // A genuinely valid self-attestation, so only the "none only" rule can refuse it.
                Attestation::Packed => {
                    let mut signed = ad.clone();
                    signed.extend(sha256(&cdj));
                    attestation_object_packed(&ad, self.cose_alg(), &self.sign(&signed))
                }
                _ => attestation_object(&o.attestation, &ad),
            }),
            client_data_json: B64u::encode(&cdj),
            recovery_code_hash,
            possession: None,
            recovers: o.recovers.clone(),
        };
        reg.possession = match &o.possession {
            Possession::Missing => None,
            Possession::Valid => {
                Some(self.assert_challenge(&possession_challenge(&reg), &Ceremony::get(keys_host)))
            }
            Possession::Ceremony(pc) => {
                Some(self.assert_challenge(&possession_challenge(&reg), pc))
            }
            Possession::ByOtherKey(label) => {
                let mut a = SoftPasskey::es256(label)
                    .assert_challenge(&possession_challenge(&reg), &Ceremony::get(keys_host));
                a.credential_id = self.credential_b64();
                Some(a)
            }
        };
        reg
    }

    /// One `webauthn.get` assertion over `challenge` (clientDataJSON from `c`; `c.challenge` overrides).
    pub fn assert_challenge(&self, challenge: &[u8], c: &Ceremony) -> WebAuthnAssertion {
        let challenge = c.challenge.clone().unwrap_or_else(|| challenge.to_vec());
        let cdj = client_data_json(&c.typ, &challenge, &c.origin, c.cross_origin);
        let ad = authenticator_data(&c.rp_id, c.flags, c.sign_count, None);
        let mut msg = ad.clone();
        msg.extend(sha256(&cdj));
        WebAuthnAssertion {
            credential_id: self.credential_b64(),
            authenticator_data: B64u::encode(&ad),
            client_data_json: B64u::encode(&cdj),
            signature: B64u::encode(&self.sign(&msg)),
            user_handle: None,
        }
    }

    /// WebAuthn get ceremony over a statement (F§5): challenge = SHA-256(canonical statement).
    pub fn sign_statement(&self, st: &Statement, c: &Ceremony) -> SignedStatement {
        SignedStatement {
            statement: st.clone(),
            assertion: self.assert_challenge(&st.challenge().expect("canonical"), c),
        }
    }

    /// The co-signature an `AddPasskey` needs from the NEW credential (F§20.1).
    /// Challenge = SHA-256("caphub-add-passkey-cosign-v1\n" ‖ canonical statement) (F§28.2).
    pub fn co_sign(&self, st: &Statement, keys_host: &str) -> WebAuthnAssertion {
        self.assert_challenge(&cosign_challenge(st), &Ceremony::get(keys_host))
    }

    /// A plain main-signature assertion offered as a co-signature: must never count (F§28.2).
    /// A co-signature made under any ceremony (docs origin, parent RP ID, create type, …): the
    /// domain-separated challenge is kept unless `c.challenge` overrides it.
    pub fn co_sign_with(&self, st: &Statement, c: &Ceremony) -> WebAuthnAssertion {
        self.assert_challenge(&cosign_challenge(st), c)
    }

    /// A co-signature made by this key but presented under `credential_id` (to isolate the key
    /// check from a credential-id comparison).
    pub fn co_sign_as(
        &self,
        st: &Statement,
        keys_host: &str,
        credential_id: &B64u,
    ) -> WebAuthnAssertion {
        let mut a = self.co_sign(st, keys_host);
        a.credential_id = credential_id.clone();
        a
    }

    pub fn co_sign_without_domain(&self, st: &Statement, keys_host: &str) -> WebAuthnAssertion {
        self.assert_challenge(
            &st.challenge().expect("canonical"),
            &Ceremony::get(keys_host),
        )
    }
}

/// The AddPasskey co-signature challenge (F§28.2).
pub fn cosign_challenge(st: &Statement) -> [u8; 32] {
    let mut m = b"caphub-add-passkey-cosign-v1
"
    .to_vec();
    m.extend(pb_formats::canonical::canonical_bytes(st).expect("canonical"));
    sha256(&m)
}

/// Possession challenge = SHA-256(canonical registration with `possession` = null) (F§20.1).
pub fn possession_challenge(reg: &IdentityRegistration) -> [u8; 32] {
    let mut r = reg.clone();
    r.possession = None;
    sha256(&pb_formats::canonical::canonical_bytes(&r).expect("canonical"))
}

/// How the proof of possession in a registration is made.
#[derive(Clone, Debug)]
pub enum Possession {
    /// A correct `webauthn.get` by the new credential.
    Valid,
    /// `possession: null`.
    Missing,
    /// A get ceremony bent by the given `Ceremony` (wrong origin, flags, challenge …).
    Ceremony(Ceremony),
    /// Signed by a different key under this credential's id.
    ByOtherKey(String),
}

fn credential_id(label: &str) -> Vec<u8> {
    seed32(&format!("pb-spec credential {label}"))[..16].to_vec()
}

pub fn cose_ec2(alg: i64, crv: i64, x: &[u8], y: &[u8]) -> Vec<u8> {
    Cbor::Map(vec![
        (Cbor::Int(1), Cbor::Int(2)),
        (Cbor::Int(3), Cbor::Int(alg)),
        (Cbor::Int(-1), Cbor::Int(crv)),
        (Cbor::Int(-2), Cbor::Bytes(x.to_vec())),
        (Cbor::Int(-3), Cbor::Bytes(y.to_vec())),
    ])
    .encode()
}

pub fn cose_okp(x: &[u8; 32]) -> Vec<u8> {
    Cbor::Map(vec![
        (Cbor::Int(1), Cbor::Int(1)),
        (Cbor::Int(3), Cbor::Int(COSE_EDDSA)),
        (Cbor::Int(-1), Cbor::Int(6)),
        (Cbor::Int(-2), Cbor::Bytes(x.to_vec())),
    ])
    .encode()
}

/// An ES384 (P-384) COSE key: a well-formed key of an algorithm that is not allowed.
pub fn cose_es384(label: &str) -> Vec<u8> {
    let x = [
        seed32(&format!("{label} x")),
        seed32(&format!("{label} x2")),
    ]
    .concat()[..48]
        .to_vec();
    let y = [
        seed32(&format!("{label} y")),
        seed32(&format!("{label} y2")),
    ]
    .concat()[..48]
        .to_vec();
    cose_ec2(COSE_ES384, 2, &x, &y)
}

/// An ES256 COSE key whose point is not on P-256 (x = y = 1).
pub fn cose_es256_off_curve() -> Vec<u8> {
    let mut one = [0u8; 32];
    one[31] = 1;
    cose_ec2(COSE_ES256, 1, &one, &one)
}

/// How the browser and authenticator behave in one ceremony. Defaults are a correct ceremony.
#[derive(Clone, Debug)]
pub struct Ceremony {
    pub typ: String,
    pub origin: String,
    pub cross_origin: Option<bool>,
    pub rp_id: String,
    pub flags: u8,
    pub sign_count: u32,
    /// Overrides the challenge placed in clientDataJSON.
    pub challenge: Option<Vec<u8>>,
}

impl Ceremony {
    pub fn get(keys_host: &str) -> Self {
        Ceremony {
            typ: "webauthn.get".into(),
            origin: format!("https://{keys_host}"),
            cross_origin: Some(false),
            rp_id: keys_host.into(),
            flags: FLAG_UP | FLAG_UV,
            sign_count: 0,
            challenge: None,
        }
    }
    pub fn create(keys_host: &str) -> Self {
        Ceremony {
            typ: "webauthn.create".into(),
            ..Ceremony::get(keys_host)
        }
    }
    pub fn origin(mut self, o: &str) -> Self {
        self.origin = o.into();
        self
    }
    pub fn rp_id(mut self, r: &str) -> Self {
        self.rp_id = r.into();
        self
    }
    pub fn typ(mut self, t: &str) -> Self {
        self.typ = t.into();
        self
    }
    pub fn flags(mut self, f: u8) -> Self {
        self.flags = f;
        self
    }
    pub fn cross_origin(mut self, c: Option<bool>) -> Self {
        self.cross_origin = c;
        self
    }
    pub fn challenge(mut self, c: &[u8]) -> Self {
        self.challenge = Some(c.to_vec());
        self
    }
    pub fn sign_count(mut self, n: u32) -> Self {
        self.sign_count = n;
        self
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Attestation {
    /// `fmt: "none"`, empty `attStmt` (the only accepted form, F§13.6).
    None,
    /// `fmt: "none"` with a non-empty `attStmt`.
    NoneWithStatement,
    /// `fmt: "packed"` self attestation.
    Packed,
}

#[derive(Clone, Debug)]
pub struct RegOpts {
    pub ceremony: Ceremony,
    pub attestation: Attestation,
    /// Registers these COSE bytes instead of the passkey's own key.
    pub cose_override: Option<Vec<u8>>,
    /// `IdentityRegistration.recovers` (F§28.1): None for a first registration, the identity for a recovery.
    pub recovers: Option<IdentityId>,
    pub possession: Possession,
}

impl RegOpts {
    pub fn new(keys_host: &str) -> Self {
        RegOpts {
            ceremony: Ceremony::create(keys_host),
            attestation: Attestation::None,
            cose_override: None,
            possession: Possession::Valid,
            recovers: None,
        }
    }
    pub fn ceremony(mut self, c: Ceremony) -> Self {
        self.ceremony = c;
        self
    }
    pub fn attestation(mut self, a: Attestation) -> Self {
        self.attestation = a;
        self
    }
    pub fn cose(mut self, cose: Vec<u8>) -> Self {
        self.cose_override = Some(cose);
        self
    }
    pub fn possession(mut self, p: Possession) -> Self {
        self.possession = p;
        self
    }
    pub fn recovers(mut self, id: Option<IdentityId>) -> Self {
        self.recovers = id;
        self
    }
}

/// clientDataJSON as browsers serialise it (type, challenge, origin, crossOrigin).
pub fn client_data_json(
    typ: &str,
    challenge: &[u8],
    origin: &str,
    cross_origin: Option<bool>,
) -> Vec<u8> {
    let co = match cross_origin {
        Some(b) => format!(",\"crossOrigin\":{b}"),
        None => String::new(),
    };
    let typ = serde_json::to_string(typ).expect("str");
    let origin = serde_json::to_string(origin).expect("str");
    format!(
        "{{\"type\":{typ},\"challenge\":\"{}\",\"origin\":{origin}{co}}}",
        B64u::encode(challenge).0
    )
    .into_bytes()
}

/// authenticatorData: rpIdHash ‖ flags ‖ signCount ‖ [aaguid ‖ credIdLen ‖ credId ‖ COSE key].
pub fn authenticator_data(
    rp_id: &str,
    flags: u8,
    sign_count: u32,
    attested: Option<(&[u8], &[u8])>,
) -> Vec<u8> {
    let mut ad = sha256(rp_id.as_bytes()).to_vec();
    ad.push(flags);
    ad.extend(sign_count.to_be_bytes());
    if let Some((cred, cose)) = attested {
        ad.extend([0u8; 16]);
        ad.extend((cred.len() as u16).to_be_bytes());
        ad.extend(cred);
        ad.extend(cose);
    }
    ad
}

pub fn attestation_object(att: &Attestation, auth_data: &[u8]) -> Vec<u8> {
    let (fmt, stmt) = match att {
        Attestation::None => ("none", Cbor::Map(vec![])),
        Attestation::NoneWithStatement => (
            "none",
            Cbor::Map(vec![(
                Cbor::text("x5c"),
                Cbor::Array(vec![Cbor::Bytes(vec![0x30, 0x00])]),
            )]),
        ),
        Attestation::Packed => (
            "packed",
            Cbor::Map(vec![
                (Cbor::text("alg"), Cbor::Int(COSE_ES256)),
                (Cbor::text("sig"), Cbor::Bytes(vec![0x30, 0x00])),
            ]),
        ),
    };
    Cbor::Map(vec![
        (Cbor::text("fmt"), Cbor::text(fmt)),
        (Cbor::text("attStmt"), stmt),
        (Cbor::text("authData"), Cbor::Bytes(auth_data.to_vec())),
    ])
    .encode()
}

/// A statement for `identity` on `keys_host`, issued now, with a fresh 16-byte nonce.
pub fn statement(identity: &IdentityId, keys_host: &str, body: StatementBody) -> Statement {
    statement_at(identity, keys_host, body, now_ms())
}

pub fn statement_at(
    identity: &IdentityId,
    keys_host: &str,
    body: StatementBody,
    issued_at: UnixMillis,
) -> Statement {
    let nonce = &seed32(&super::unique("nonce"))[..16];
    Statement {
        v: FORMAT_VERSION,
        identity: identity.clone(),
        keys_host: keys_host.into(),
        issued_at,
        nonce: B64u::encode(nonce),
        body,
    }
}

/// Flips one bit in a base64url field (for tampering tests).
pub fn flip_bit(b: &B64u, byte: usize) -> B64u {
    let mut v = b.decode().expect("b64u");
    let i = byte.min(v.len() - 1);
    v[i] ^= 0x01;
    B64u::encode(&v)
}

impl SoftPasskey {
    /// This ES256 key with its COSE map keys out of canonical order (F§20.2: must be refused).
    pub fn cose_key_noncanonical_order(&self) -> Vec<u8> {
        let Key::Es256(k) = &self.key else {
            panic!("ES256 only")
        };
        let p = k.verifying_key().to_sec1_point(false);
        Cbor::Map(vec![
            (Cbor::Int(-2), Cbor::Bytes(p.x().expect("x").to_vec())),
            (Cbor::Int(1), Cbor::Int(2)),
            (Cbor::Int(3), Cbor::Int(COSE_ES256)),
            (Cbor::Int(-1), Cbor::Int(1)),
            (Cbor::Int(-3), Cbor::Bytes(p.y().expect("y").to_vec())),
        ])
        .encode()
    }

    /// This key with `kty` written as a non-shortest integer (`0x18 0x02`; F§20.2: must be refused).
    pub fn cose_key_non_shortest_int(&self) -> Vec<u8> {
        let canonical = self.cose_key();
        assert_eq!(
            &canonical[..3],
            &[0xa5, 0x01, 0x02],
            "ES256 COSE key starts A5 01 02"
        );
        let mut out = vec![0xa5, 0x01, 0x18, 0x02];
        out.extend(&canonical[3..]);
        out
    }
}

/// An Ed25519 COSE key whose point has small order (the identity point; F§20.5: must be refused).
pub fn cose_ed25519_small_order() -> Vec<u8> {
    let mut identity = [0u8; 32];
    identity[0] = 1;
    cose_okp(&identity)
}

impl SoftPasskey {
    /// The COSE algorithm id of this passkey's key.
    pub fn cose_alg(&self) -> i64 {
        match &self.key {
            Key::Es256(_) => COSE_ES256,
            Key::EdDsa(_) | Key::ForgedSmallOrder => COSE_EDDSA,
        }
    }
}

/// `fmt: "packed"` self attestation: `attStmt = {alg, sig}` with `sig` over authData ‖ SHA-256(clientDataJSON).
pub fn attestation_object_packed(auth_data: &[u8], alg: i64, sig: &[u8]) -> Vec<u8> {
    Cbor::Map(vec![
        (Cbor::text("fmt"), Cbor::text("packed")),
        (
            Cbor::text("attStmt"),
            Cbor::Map(vec![
                (Cbor::text("alg"), Cbor::Int(alg)),
                (Cbor::text("sig"), Cbor::Bytes(sig.to_vec())),
            ]),
        ),
        (Cbor::text("authData"), Cbor::Bytes(auth_data.to_vec())),
    ])
    .encode()
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier as _;

    fn reference_verify(pk: &SoftPasskey, ss: &SignedStatement) -> bool {
        let ad = ss.assertion.authenticator_data.decode().unwrap();
        let cdj = ss.assertion.client_data_json.decode().unwrap();
        let mut msg = ad;
        msg.extend(sha256(&cdj));
        let sig = ss.assertion.signature.decode().unwrap();
        match &pk.key {
            Key::Es256(k) => p256::ecdsa::Signature::from_der(&sig)
                .map(|s| k.verifying_key().verify(&msg, &s).is_ok())
                .unwrap_or(false),
            Key::EdDsa(k) => ed25519_dalek::Signature::from_slice(&sig)
                .map(|s| k.verifying_key().verify(&msg, &s).is_ok())
                .unwrap_or(false),
            Key::ForgedSmallOrder => false,
        }
    }

    #[test]
    fn assertion_is_a_valid_webauthn_get() {
        for pk in [SoftPasskey::es256("a"), SoftPasskey::eddsa("a")] {
            let st = statement(
                &pk.identity(),
                "keys.example.test",
                StatementBody::RemovePasskey {
                    credential_id: pk.credential_b64(),
                },
            );
            let ss = pk.sign_statement(&st, &Ceremony::get("keys.example.test"));
            assert!(reference_verify(&pk, &ss));
            let cd: serde_json::Value =
                serde_json::from_slice(&ss.assertion.client_data_json.decode().unwrap()).unwrap();
            assert_eq!(cd["type"], "webauthn.get");
            assert_eq!(cd["origin"], "https://keys.example.test");
            assert_eq!(cd["challenge"], B64u::encode(&st.challenge().unwrap()).0);
            let ad = ss.assertion.authenticator_data.decode().unwrap();
            assert_eq!(&ad[..32], &sha256(b"keys.example.test"));
            assert_eq!(ad[32], FLAG_UP | FLAG_UV);
            let mut bad = ss.clone();
            bad.assertion.signature = flip_bit(&bad.assertion.signature, 10);
            assert!(!reference_verify(&pk, &bad));
        }
    }

    #[test]
    fn registration_carries_key_and_identity() {
        let pk = SoftPasskey::es256("r");
        let reg = pk.registration(
            "keys.example.test",
            &[9u8; 32],
            Hash32::of(b"code"),
            &RegOpts::new("keys.example.test"),
        );
        let ao = reg.attestation_object.decode().unwrap();
        let cose = pk.cose_key();
        assert!(
            ao.windows(cose.len()).any(|w| w == cose.as_slice()),
            "COSE key inside authData"
        );
        assert!(ao.windows(4).any(|w| w == b"none"));
        assert_eq!(cose[0], 0xa5);
        assert_eq!(pk.identity(), Hash32::of(&cose));
        assert_ne!(SoftPasskey::es256("r2").identity(), pk.identity());
        assert_eq!(
            SoftPasskey::es256("r").identity(),
            pk.identity(),
            "deterministic"
        );
    }

    #[test]
    fn client_data_escapes_origin() {
        let cd = client_data_json("webauthn.get", b"c", "https://a\"b", None);
        let v: serde_json::Value = serde_json::from_slice(&cd).unwrap();
        assert_eq!(v["origin"], "https://a\"b");
        assert!(v.get("crossOrigin").is_none());
    }
}
