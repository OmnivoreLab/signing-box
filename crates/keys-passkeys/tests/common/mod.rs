//! A software authenticator and browser for the tests. It builds real WebAuthn bytes
//! (clientDataJSON, authenticator data, attestation objects, possession and co-signature
//! assertions, statement signatures) with ES256, EdDSA and RS256 keys, so every FORMATS 4, 5
//! and 20 check runs against genuine cryptography. Each piece can be tampered with to drive the
//! negative cases.
#![allow(dead_code)]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair};
use keys_passkeys::authdata::{FLAG_AT, FLAG_ED, FLAG_UP, FLAG_UV};
use keys_passkeys::*;
use pb_formats::identity::{
    IdentityRecord, IdentityRecordFile, IdentityRegistration, RecoveryCode, RecoveryRequest,
};
use pb_formats::statement::{SignedStatement, Statement, StatementBody, WebAuthnAssertion};
use pb_formats::{B64u, Hash32, IdentityId, UnixMillis, FORMAT_VERSION};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock};

pub const HOST: &str = "keys.capcore.dev";
pub const OTHER_HOST: &str = "keys.caphub.app";
pub const DOCS_ORIGIN: &str = "https://docs.capcore.dev";
pub const NOW: UnixMillis = 1_796_600_000_000;
/// 26 lowercase Crockford base32 characters in groups (FORMATS 13.3).
pub const RECOVERY_CODE: &str = "7k2m9-q4x8v-c3t6n-p1w5r-h0jzb-e";
pub const NEW_CODE: &str = "aaaaa-bbbbb-ccccc-ddddd-eeeee-f";

pub fn cfg() -> PasskeyConfig {
    PasskeyConfig::new(&[HOST], &[DOCS_ORIGIN]).unwrap()
}

// ---------------------------------------------------------------- CBOR (test encoder)

#[derive(Clone, Debug)]
pub enum C {
    U(u64),
    /// Negative integer with value `-1 - n`.
    N(u64),
    B(Vec<u8>),
    T(String),
    A(Vec<C>),
    M(Vec<(C, C)>),
    Bool(bool),
    /// Raw bytes, used to plant non-canonical encodings.
    Raw(Vec<u8>),
}

pub fn int(i: i64) -> C {
    if i >= 0 {
        C::U(i as u64)
    } else {
        C::N((-1 - i) as u64)
    }
}
pub fn text(s: &str) -> C {
    C::T(s.to_string())
}

fn head(major: u8, n: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend([m | 24, n as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend((n as u16).to_be_bytes())
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend((n as u32).to_be_bytes())
        }
        _ => {
            out.push(m | 27);
            out.extend(n.to_be_bytes())
        }
    }
}

pub fn enc(c: &C) -> Vec<u8> {
    let mut out = Vec::new();
    enc_into(c, &mut out);
    out
}

fn enc_into(c: &C, out: &mut Vec<u8>) {
    match c {
        C::U(n) => head(0, *n, out),
        C::N(n) => head(1, *n, out),
        C::B(b) => {
            head(2, b.len() as u64, out);
            out.extend(b)
        }
        C::T(t) => {
            head(3, t.len() as u64, out);
            out.extend(t.as_bytes())
        }
        C::A(a) => {
            head(4, a.len() as u64, out);
            a.iter().for_each(|x| enc_into(x, out))
        }
        C::M(m) => {
            head(5, m.len() as u64, out);
            for (k, v) in m {
                enc_into(k, out);
                enc_into(v, out);
            }
        }
        C::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        C::Raw(r) => out.extend(r),
    }
}

// ---------------------------------------------------------------- keys

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Alg {
    Es256,
    EdDsa,
    Rs256,
}
pub const ALL_ALGS: [Alg; 3] = [Alg::Es256, Alg::EdDsa, Alg::Rs256];

#[derive(Clone)]
enum Kp {
    Ec(Arc<EcdsaKeyPair>),
    Ed(Arc<Ed25519KeyPair>),
    Rsa(Arc<RsaKeyPair>),
}

#[derive(Clone)]
pub struct SoftKey {
    pub alg: Alg,
    kp: Kp,
    pub cred_id: Vec<u8>,
}

fn shared_rsa() -> Arc<RsaKeyPair> {
    // RSA key generation is slow in debug builds; all RS256 tests share one key.
    static K: OnceLock<Arc<RsaKeyPair>> = OnceLock::new();
    K.get_or_init(|| Arc::new(RsaKeyPair::generate(KeySize::Rsa2048).unwrap()))
        .clone()
}

impl SoftKey {
    /// An RS256 key with a 4096-bit modulus, the largest FORMATS 20.5 allows (one shared key: slow
    /// to generate in debug builds).
    pub fn rsa4096() -> Self {
        static K: OnceLock<Arc<RsaKeyPair>> = OnceLock::new();
        let kp = K
            .get_or_init(|| Arc::new(RsaKeyPair::generate(KeySize::Rsa4096).unwrap()))
            .clone();
        SoftKey {
            kp: Kp::Rsa(kp),
            ..SoftKey::new(Alg::Rs256)
        }
    }

    pub fn new(alg: Alg) -> Self {
        let kp = match alg {
            Alg::Es256 => Kp::Ec(Arc::new(
                EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
            )),
            Alg::EdDsa => Kp::Ed(Arc::new(Ed25519KeyPair::generate().unwrap())),
            Alg::Rs256 => Kp::Rsa(shared_rsa()),
        };
        let cred_id: [u8; 16] = aws_lc_rs::rand::generate(&SystemRandom::new())
            .unwrap()
            .expose();
        SoftKey {
            alg,
            kp,
            cred_id: cred_id.to_vec(),
        }
    }

    /// The COSE map entries in CTAP2 canonical order, so tests can tamper with them.
    pub fn cose_entries(&self) -> Vec<(C, C)> {
        match &self.kp {
            Kp::Ec(k) => {
                let p = k.public_key().as_ref();
                vec![
                    (int(1), int(2)),
                    (int(3), int(-7)),
                    (int(-1), int(1)),
                    (int(-2), C::B(p[1..33].to_vec())),
                    (int(-3), C::B(p[33..65].to_vec())),
                ]
            }
            Kp::Ed(k) => vec![
                (int(1), int(1)),
                (int(3), int(-8)),
                (int(-1), int(6)),
                (int(-2), C::B(k.public_key().as_ref().to_vec())),
            ],
            Kp::Rsa(k) => {
                let pk = k.public_key();
                vec![
                    (int(1), int(3)),
                    (int(3), int(-257)),
                    (
                        int(-1),
                        C::B(pk.modulus().big_endian_without_leading_zero().to_vec()),
                    ),
                    (
                        int(-2),
                        C::B(pk.exponent().big_endian_without_leading_zero().to_vec()),
                    ),
                ]
            }
        }
    }

    pub fn cose(&self) -> Vec<u8> {
        enc(&C::M(self.cose_entries()))
    }

    pub fn identity(&self) -> IdentityId {
        Hash32::of(&self.cose())
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        match &self.kp {
            Kp::Ec(k) => k.sign(&rng, msg).unwrap().as_ref().to_vec(),
            Kp::Ed(k) => k.sign(msg).as_ref().to_vec(),
            Kp::Rsa(k) => {
                let mut sig = vec![0; k.public_modulus_len()];
                k.sign(&signature::RSA_PKCS1_SHA256, &rng, msg, &mut sig)
                    .unwrap();
                sig
            }
        }
    }
}

// ---------------------------------------------------------------- browser pieces

pub fn client_data(typ: &str, challenge: &[u8], origin: &str, extra: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"{typ}","challenge":"{}","origin":"{origin}"{extra}}}"#,
        B64u::encode(challenge).0
    )
    .into_bytes()
}

pub fn auth_data(
    rp_host: &str,
    flags: u8,
    attested: Option<(&[u8], &[u8])>,
    ext: Option<&[u8]>,
    suffix: &[u8],
) -> Vec<u8> {
    let mut a = Sha256::digest(rp_host.as_bytes()).to_vec();
    a.push(flags);
    a.extend(0u32.to_be_bytes());
    if let Some((id, cose)) = attested {
        a.extend([0u8; 16]);
        a.extend((id.len() as u16).to_be_bytes());
        a.extend(id);
        a.extend(cose);
    }
    if let Some(e) = ext {
        a.extend(e);
    }
    a.extend(suffix);
    a
}

/// Everything that goes into a webauthn.get assertion, with honest defaults. Used for statement
/// signatures, registration possession and AddPasskey co-signatures.
#[derive(Clone)]
pub struct AssertParts {
    pub typ: String,
    pub challenge: Vec<u8>,
    pub origin: String,
    pub cd_extra: String,
    pub rp_host: String,
    pub flags: u8,
    pub ext: Option<Vec<u8>>,
    pub attested: Option<(Vec<u8>, Vec<u8>)>,
    pub auth_suffix: Vec<u8>,
    pub cred_id: Vec<u8>,
}

impl AssertParts {
    /// Honest parts for `key` over `challenge` at `host`.
    pub fn for_challenge(key: &SoftKey, challenge: &[u8], host: &str) -> Self {
        AssertParts {
            typ: "webauthn.get".into(),
            challenge: challenge.to_vec(),
            origin: format!("https://{host}"),
            cd_extra: String::new(),
            rp_host: host.into(),
            flags: FLAG_UP | FLAG_UV,
            ext: None,
            attested: None,
            auth_suffix: vec![],
            cred_id: key.cred_id.clone(),
        }
    }

    /// Honest parts for signing statement `st` with `key`.
    pub fn new(key: &SoftKey, st: &Statement) -> Self {
        Self::for_challenge(key, &st.challenge().unwrap(), &st.keys_host)
    }

    /// The authenticator data these parts would sign.
    pub fn auth_data_bytes(&self) -> Vec<u8> {
        let mut flags = self.flags;
        if self.ext.is_some() {
            flags |= FLAG_ED;
        }
        if self.attested.is_some() {
            flags |= FLAG_AT;
        }
        auth_data(
            &self.rp_host,
            flags,
            self.attested
                .as_ref()
                .map(|(a, b)| (a.as_slice(), b.as_slice())),
            self.ext.as_deref(),
            &self.auth_suffix,
        )
    }

    /// The clientDataJSON these parts would sign.
    pub fn client_data_bytes(&self) -> Vec<u8> {
        client_data(&self.typ, &self.challenge, &self.origin, &self.cd_extra)
    }

    /// An assertion signed by `signer` over these parts (or over planted bytes in their place).
    pub fn assertion_planted(
        &self,
        signer: &SoftKey,
        auth_data: Option<Vec<u8>>,
        client_data_json: Option<Vec<u8>>,
    ) -> WebAuthnAssertion {
        let ad = auth_data.unwrap_or_else(|| self.auth_data_bytes());
        let cd = client_data_json.unwrap_or_else(|| self.client_data_bytes());
        let mut msg = ad.clone();
        msg.extend(Sha256::digest(&cd));
        WebAuthnAssertion {
            credential_id: B64u::encode(&self.cred_id),
            authenticator_data: B64u::encode(&ad),
            client_data_json: B64u::encode(&cd),
            signature: B64u::encode(&signer.sign(&msg)),
            user_handle: None,
        }
    }

    pub fn assertion(&self, signer: &SoftKey) -> WebAuthnAssertion {
        self.assertion_planted(signer, None, None)
    }

    /// Signs statement `st` with `signer` (normally the key the parts were made for).
    pub fn sign(&self, signer: &SoftKey, st: &Statement) -> SignedStatement {
        SignedStatement {
            statement: st.clone(),
            assertion: self.assertion(signer),
        }
    }

    /// Like [`AssertParts::sign`], but over planted authenticator data and/or clientDataJSON. The
    /// signature is honest over the planted bytes, so a refusal comes from the parse or compare
    /// step under test and not from the signature check.
    pub fn sign_planted(
        &self,
        signer: &SoftKey,
        st: &Statement,
        auth_data: Option<Vec<u8>>,
        client_data_json: Option<Vec<u8>>,
    ) -> SignedStatement {
        SignedStatement {
            statement: st.clone(),
            assertion: self.assertion_planted(signer, auth_data, client_data_json),
        }
    }
}

/// Everything that goes into an IdentityRegistration, with honest defaults. The possession
/// assertion (FORMATS 20.1) is computed last, over the finished registration, unless a test
/// overrides it.
pub struct RegParts {
    pub typ: String,
    pub cd_challenge: Vec<u8>,
    pub field_challenge: Vec<u8>,
    pub origin: String,
    pub cd_extra: String,
    pub rp_host: String,
    pub flags: u8,
    pub fmt: C,
    pub att_stmt: C,
    pub att_extra: Vec<(C, C)>,
    pub cred_id_in_auth: Vec<u8>,
    pub cred_id_field: Vec<u8>,
    pub cose: Vec<u8>,
    pub ext: Option<Vec<u8>>,
    pub auth_suffix: Vec<u8>,
    pub keys_host: String,
    pub recovery_code_hash: Hash32,
    pub v: u16,
    /// How to make the possession assertion (honest by default: the new credential, at the
    /// registration's keys host, over its possession challenge unless `pop_challenge` is set).
    pub pop: Pop,
    pub pop_challenge: Option<Vec<u8>>,
    pub pop_signer: SoftKey,
    /// FORMATS 28.1: `None` for a first registration, `Some(identity)` inside its recovery.
    pub recovers: Option<IdentityId>,
}

impl RegParts {
    pub fn new(key: &SoftKey, challenge: &[u8]) -> Self {
        RegParts {
            typ: "webauthn.create".into(),
            cd_challenge: challenge.to_vec(),
            field_challenge: challenge.to_vec(),
            origin: format!("https://{HOST}"),
            cd_extra: r#","crossOrigin":false"#.into(),
            rp_host: HOST.into(),
            flags: FLAG_UP | FLAG_UV | FLAG_AT,
            fmt: text("none"),
            att_stmt: C::M(vec![]),
            att_extra: vec![],
            cred_id_in_auth: key.cred_id.clone(),
            cred_id_field: key.cred_id.clone(),
            cose: key.cose(),
            ext: None,
            auth_suffix: vec![],
            keys_host: HOST.into(),
            recovery_code_hash: recovery_code_hash(RECOVERY_CODE),
            v: FORMAT_VERSION,
            pop: Pop::Honest,
            pop_challenge: None,
            pop_signer: key.clone(),
            recovers: None,
        }
    }

    pub fn auth_data(&self) -> Vec<u8> {
        let flags = if self.ext.is_some() {
            self.flags | FLAG_ED
        } else {
            self.flags
        };
        let attested = (self.flags & FLAG_AT != 0)
            .then_some((self.cred_id_in_auth.as_slice(), self.cose.as_slice()));
        auth_data(
            &self.rp_host,
            flags,
            attested,
            self.ext.as_deref(),
            &self.auth_suffix,
        )
    }

    /// The clientDataJSON these parts would send.
    pub fn client_data_bytes(&self) -> Vec<u8> {
        client_data(&self.typ, &self.cd_challenge, &self.origin, &self.cd_extra)
    }

    fn attestation_object(&self, auth_data: Vec<u8>) -> Vec<u8> {
        let mut att = vec![
            (text("fmt"), self.fmt.clone()),
            (text("attStmt"), self.att_stmt.clone()),
            (text("authData"), C::B(auth_data)),
        ];
        att.extend(self.att_extra.clone());
        enc(&C::M(att))
    }

    pub fn build(&self) -> IdentityRegistration {
        self.build_planted(None, None)
    }

    /// Builds the registration with planted authenticator data and/or clientDataJSON in place of
    /// the honest ones (the attestation object keeps `fmt`, `attStmt` and `att_extra`), then signs
    /// possession over the result.
    pub fn build_planted(
        &self,
        auth_data: Option<Vec<u8>>,
        client_data_json: Option<Vec<u8>>,
    ) -> IdentityRegistration {
        let mut reg = IdentityRegistration {
            v: self.v,
            keys_host: self.keys_host.clone(),
            challenge: B64u::encode(&self.field_challenge),
            credential_id: B64u::encode(&self.cred_id_field),
            attestation_object: B64u::encode(
                &self.attestation_object(auth_data.unwrap_or_else(|| self.auth_data())),
            ),
            client_data_json: B64u::encode(
                &client_data_json.unwrap_or_else(|| self.client_data_bytes()),
            ),
            recovery_code_hash: self.recovery_code_hash.clone(),
            recovers: self.recovers.clone(),
            possession: None,
        };
        sign_possession(&mut reg, self);
        reg
    }
}

/// How a test wants the possession assertion made.
pub enum Pop {
    Honest,
    Omit,
    Tweak(Box<dyn Fn(&mut AssertParts)>),
}

impl Pop {
    pub fn tweak(f: impl Fn(&mut AssertParts) + 'static) -> Self {
        Pop::Tweak(Box::new(f))
    }
}

/// Re-signs `reg.possession` per `parts` (call it after changing any field of a built registration).
pub fn sign_possession(reg: &mut IdentityRegistration, parts: &RegParts) {
    reg.possession = None;
    if matches!(parts.pop, Pop::Omit) {
        return;
    }
    let challenge = parts
        .pop_challenge
        .clone()
        .unwrap_or_else(|| possession_challenge(reg).unwrap().to_vec());
    let mut a = AssertParts::for_challenge(&parts.pop_signer, &challenge, &reg.keys_host);
    a.cred_id = parts.cred_id_field.clone();
    if let Pop::Tweak(f) = &parts.pop {
        f(&mut a);
    }
    reg.possession = Some(a.assertion(&parts.pop_signer));
}

/// Issues a real challenge from `store` and returns the honest parts for `key`.
pub fn reg_parts(store: &ChallengeStore, key: &SoftKey) -> RegParts {
    let ch = store.issue_pb(&cfg(), HOST, tn(NOW)).unwrap();
    RegParts::new(key, &ch.challenge.decode().unwrap())
}

/// Registers `key` end to end and returns the first stored file.
pub fn register_file(key: &SoftKey) -> IdentityRecordFile {
    let store = ChallengeStore::new();
    let reg = reg_parts(&store, key).build();
    let v = verify_registration(&cfg(), &store, &reg, tn(NOW)).unwrap();
    first_identity_record(&v, None, tn(NOW))
        .unwrap()
        .file()
        .clone()
}

/// Registers `key` end to end and returns the seq-1 transition (unsigned).
pub fn register_transition(key: &SoftKey) -> Transition {
    let store = ChallengeStore::new();
    let reg = reg_parts(&store, key).build();
    let v = verify_registration(&cfg(), &store, &reg, tn(NOW)).unwrap();
    first_identity_record(&v, None, tn(NOW)).unwrap()
}

/// Registers `key` end to end and returns its verified one-version chain.
pub fn register_chain(key: &SoftKey) -> IdentityChain {
    chain_of(&[register_file(key)])
}

/// Trusted time for tests (FORMATS 67.15, 70.13: test code may construct it).
// §71.13: test code may construct trusted time (allowed on this helper only).
#[allow(clippy::disallowed_methods)]
pub fn tn(ms: UnixMillis) -> TrustedNow {
    TrustedNow::from_trusted_clock(ms as u64)
}

/// A stand-in for the box signature box-rulebook's store puts on a file before the S3 put (FORMATS
/// 29): SHA-256 of box-rulebook's payload (the canonical file with `box_signature` = null), so it is
/// bound to the file's bytes like a real one.
pub fn box_sign(file: &IdentityRecordFile) -> pb_formats::record::BoxFileSignature {
    let unsigned = IdentityRecordFile {
        box_signature: None,
        ..file.clone()
    };
    let payload = pb_formats::canonical::canonical_bytes(&unsigned).unwrap();
    pb_formats::record::BoxFileSignature {
        record_key_id: Hash32::of(b"test record key"),
        sig: B64u::encode(&Sha256::digest(&payload)),
    }
}

/// `files` as the store holds them: each with its box signature.
pub fn stored(files: &[IdentityRecordFile]) -> Vec<IdentityRecordFile> {
    files
        .iter()
        .map(|f| IdentityRecordFile {
            box_signature: Some(box_sign(f)),
            ..f.clone()
        })
        .collect()
}

/// Vouches for a stand-in signature that is valid over exactly `payload` (box-rulebook judges real
/// ones with the record key and the switch history).
pub struct BoxChecked;
impl BoxSignatureCheck for BoxChecked {
    fn verified(&self, payload: &[u8], sig: &pb_formats::record::BoxFileSignature) -> bool {
        sig.record_key_id == Hash32::of(b"test record key")
            && sig.sig == B64u::encode(&Sha256::digest(payload))
    }
}

/// Verifies `files` as a chain (panics if they do not verify).
pub fn chain_of(files: &[IdentityRecordFile]) -> IdentityChain {
    IdentityChain::verify(&cfg(), &stored(files), &BoxChecked).unwrap()
}

/// Registers `key` end to end and returns the first identity record.
pub fn register(key: &SoftKey) -> IdentityRecord {
    register_file(key).record
}

/// A recovery request for `rec` with a fresh challenge from `store`, the new passkey `new_key`,
/// the presented `code` and a new code `new_code`.
pub fn recovery_request(
    rec: &IdentityRecord,
    store: &ChallengeStore,
    new_key: &SoftKey,
    code: &str,
    new_code: &str,
) -> RecoveryRequest {
    // FORMATS 71.52: a PB-issued recovery challenge.
    let ch = store
        .issue_recovery(&cfg(), HOST, &rec.identity, tn(NOW))
        .unwrap();
    let mut parts = RegParts::new(new_key, &ch.challenge.decode().unwrap());
    parts.recovery_code_hash = recovery_code_hash(new_code);
    parts.recovers = Some(rec.identity.clone());
    RecoveryRequest {
        v: FORMAT_VERSION,
        identity: rec.identity.clone(),
        recovery_code: RecoveryCode(code.into()),
        new_registration: parts.build(),
    }
}

// ---------------------------------------------------------------- statements

pub fn statement(identity: &IdentityId, body: StatementBody, nonce_byte: u8) -> Statement {
    Statement {
        v: FORMAT_VERSION,
        identity: identity.clone(),
        keys_host: HOST.into(),
        issued_at: NOW,
        nonce: B64u::encode(&[nonce_byte; 16]),
        body,
    }
}

pub fn remove_key_body() -> StatementBody {
    StatementBody::RemoveKey {
        key_ref: Hash32("ab".repeat(32)),
    }
}

pub fn sign(key: &SoftKey, st: &Statement) -> SignedStatement {
    AssertParts::new(key, st).sign(key, st)
}

/// The new credential's honest co-signature over `st` (FORMATS 20.1).
pub fn co_sign(new_key: &SoftKey, st: &Statement) -> WebAuthnAssertion {
    cosign_parts(new_key, st).assertion(new_key)
}

/// Honest co-signature parts: over the domain-separated challenge (FORMATS 28.2).
pub fn cosign_parts(new_key: &SoftKey, st: &Statement) -> AssertParts {
    AssertParts::for_challenge(
        new_key,
        &keys_passkeys::statement::cosign_challenge(st).unwrap(),
        &st.keys_host,
    )
}

pub fn add_body(k: &SoftKey) -> StatementBody {
    StatementBody::AddPasskey {
        credential_id: B64u::encode(&k.cred_id),
        cose_public_key: B64u::encode(&k.cose()),
    }
}

pub fn remove_body(k: &SoftKey) -> StatementBody {
    StatementBody::RemovePasskey {
        credential_id: B64u::encode(&k.cred_id),
    }
}

// ---------------------------------------------------------------- ledgers and policies

/// Nothing accepted yet; every claim succeeds.
pub struct Fresh;
impl NonceLedger for Fresh {
    fn claim(
        &self,
        _: &IdentityId,
        _: &Hash32,
        _: UnixMillis,
    ) -> Result<bool, ReplayCheckUnavailable> {
        Ok(true)
    }
    fn release(&self, _: &IdentityId, _: &Hash32) {}
}

/// The box's claims and StatementAccepted records, keyed by (identity, statement hash). Records
/// older than `not_before` are not consulted, like a ledger lookback.
#[derive(Default)]
pub struct Accepted {
    pub seen: Mutex<HashSet<(IdentityId, Hash32)>>,
    /// Acceptance times, for lookback tests.
    pub at: Mutex<Vec<(IdentityId, Hash32, UnixMillis)>>,
    /// Every not_before the verifier asked with.
    pub asked: Mutex<Vec<UnixMillis>>,
}
impl Accepted {
    pub fn with(id: &IdentityId, h: &Hash32) -> Self {
        let a = Accepted::default();
        a.seen.lock().unwrap().insert((id.clone(), h.clone()));
        a
    }
}
impl NonceLedger for Accepted {
    fn claim(
        &self,
        id: &IdentityId,
        h: &Hash32,
        not_before: UnixMillis,
    ) -> Result<bool, ReplayCheckUnavailable> {
        self.asked.lock().unwrap().push(not_before);
        Ok(self.seen.lock().unwrap().insert((id.clone(), h.clone())))
    }
    fn release(&self, id: &IdentityId, h: &Hash32) {
        self.seen.lock().unwrap().remove(&(id.clone(), h.clone()));
    }
}

/// The ledger cannot be reached.
pub struct Down;
impl NonceLedger for Down {
    fn claim(
        &self,
        _: &IdentityId,
        _: &Hash32,
        _: UnixMillis,
    ) -> Result<bool, ReplayCheckUnavailable> {
        Err(ReplayCheckUnavailable)
    }
    fn release(&self, _: &IdentityId, _: &Hash32) {}
}

pub fn allow_all(_: &IdentityRecord, _: &Statement) -> Result<(), String> {
    Ok(())
}

/// A verified identity chain that reads like its newest record (`rec.identity`, `rec.seq`, ...).
#[derive(Clone)]
pub struct Chained(pub IdentityChain);

impl std::ops::Deref for Chained {
    type Target = IdentityRecord;
    fn deref(&self) -> &IdentityRecord {
        self.0.newest()
    }
}

impl Chained {
    pub fn chain(&self) -> &IdentityChain {
        &self.0
    }
}

/// Registers `key` and returns its verified one-version chain as a [`Chained`].
pub fn register_chained(key: &SoftKey) -> Chained {
    Chained(register_chain(key))
}

/// FORMATS 5 at submission against `ch`, with a fresh ledger and an allow-all policy.
pub fn verify(signed: &SignedStatement, ch: &IdentityChain) -> Result<VerifiedStatement, Refusal> {
    verify_statement(&cfg(), signed, None, Some(ch), tn(NOW), &Fresh, &allow_all)
}

// ---------------------------------------------------------------- planted bytes (negative-path helpers)

/// clientDataJSON with the challenge member written verbatim (to plant other encodings of it).
pub fn client_data_str(typ: &str, challenge: &str, origin: &str, extra: &str) -> Vec<u8> {
    format!(r#"{{"type":"{typ}","challenge":"{challenge}","origin":"{origin}"{extra}}}"#)
        .into_bytes()
}

/// Offset of the 2-byte credential id length in authenticator data that carries attested
/// credential data (rpIdHash 32 | flags 1 | signCount 4 | aaguid 16).
pub const CRED_ID_LEN_OFFSET: usize = 53;

/// Converts an ASN.1 DER ECDSA P-256 signature to the raw `r || s` form (64 bytes).
pub fn der_to_raw_p256(der: &[u8]) -> Vec<u8> {
    assert_eq!(der[0], 0x30, "DER SEQUENCE");
    let mut pos = 2; // short-form length: ES256 DER signatures are under 128 bytes
    let mut out = Vec::with_capacity(64);
    for _ in 0..2 {
        assert_eq!(der[pos], 0x02, "DER INTEGER");
        let len = der[pos + 1] as usize;
        let int = &der[pos + 2..pos + 2 + len];
        let int = &int[int.len().saturating_sub(32)..]; // drop a leading sign byte
        out.extend(std::iter::repeat_n(0u8, 32 - int.len()));
        out.extend(int);
        pos += 2 + len;
    }
    out
}

/// Honest parts for `key` over a PB-issued recovery challenge from `store` (FORMATS 71.52).
pub fn recovery_parts(store: &ChallengeStore, key: &SoftKey, identity: &IdentityId) -> RegParts {
    let ch = store
        .issue_recovery(&cfg(), HOST, identity, tn(NOW))
        .unwrap();
    RegParts::new(key, &ch.challenge.decode().unwrap())
}
