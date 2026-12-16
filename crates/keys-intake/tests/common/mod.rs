//! Test doubles for the keys-intake ports, plus box-rulebook's own fakes. With them, every key file
//! built here is run through box-rulebook's real `check_key_transition`.
#![allow(dead_code, clippy::type_complexity)]

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::key_wrap::{KeyEncryptionKey, KeyWrapPadded, AES_256};
use aws_lc_rs::rsa::{
    KeySize, OaepPrivateDecryptingKey, PrivateDecryptingKey, OAEP_SHA256_MGF1SHA256,
};
use box_rulebook::testing::{fake_sign, first_identity, passkey, FakeBoxKeys, FakeVerifier};
use keys_intake::ports::*;
use keys_intake::{Intake, IntakeConfig};
use pb_formats::identity::{Credential, IdentityRecord};
use pb_formats::keys::{KeyRecord, KeyRecordFile, KeyStatus, KeyVerification};
use pb_formats::record::{BoxRecord, KmsOp, RecordBody};
use pb_formats::statement::{KeyIntake, SignedStatement, Statement, StatementBody};
use pb_formats::time::TrustedNow;
use pb_formats::{B64u, Exchange, Hash32, IdentityId, KeyRef, KeySpec, UnixMillis, FORMAT_VERSION};
use std::collections::BTreeSet;
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroizing;

pub const HOST: &str = "keys.example.org";
pub const NOW: UnixMillis = 1_796_600_000_000;
pub const DOOR_IP: &str = "203.0.113.7";

// ---------------------------------------------------------------- identities and statements

pub struct Owner {
    pub cred: Credential,
    pub record: IdentityRecord,
}

pub fn owner(seed: u8) -> Owner {
    let cred = passkey(seed);
    let record = first_identity(&cred, HOST, "code", NOW - 60_000).record;
    Owner { cred, record }
}

impl Owner {
    pub fn id(&self) -> &IdentityId {
        &self.record.identity
    }
    pub fn sign(&self, body: StatementBody, nonce: u8) -> SignedStatement {
        fake_sign(
            &self.cred,
            Statement {
                v: FORMAT_VERSION,
                identity: self.id().clone(),
                keys_host: HOST.into(),
                issued_at: NOW,
                nonce: B64u::encode(&[nonce; 16]),
                body,
            },
        )
    }
}

pub fn connect_body(
    exchange: Exchange,
    intake: pb_formats::statement::KeyIntake,
    spec: KeySpec,
) -> StatementBody {
    StatementBody::ConnectKey {
        tenant: None,
        exchange_host: None,
        canary_role: None,
        exchange,
        intake,
        key_spec: spec,
        // FORMATS §71.125: a pasted connect names its id; bring-your-own gets it later (SetExchangeKeyId).
        exchange_key_id: (intake == pb_formats::statement::KeyIntake::Pasted)
            .then(|| "XKEYID-1".into()),
        label: None,
    }
}

/// box-rulebook's real key-chain check (FORMATS 17.1, 39.4) on a file built here.
pub fn rulebook_accepts(
    prev: Option<&KeyRecord>,
    file: &KeyRecordFile,
    owner: &IdentityRecord,
) -> Result<(), String> {
    rulebook_accepts_with(prev, file, owner, &[DOOR_IP.to_string()])
}

/// As [`rulebook_accepts`], with the door's egress IPs as box-main configures them (FORMATS 52.7).
pub fn rulebook_accepts_with(
    prev: Option<&KeyRecord>,
    file: &KeyRecordFile,
    owner: &IdentityRecord,
    doors: &[String],
) -> Result<(), String> {
    let doors: BTreeSet<String> = doors.iter().cloned().collect();
    let verifier = FakeVerifier::new(BTreeSet::from([HOST.to_string()]));
    box_rulebook::records::check_key_transition(
        prev,
        file,
        Some(owner),
        &verifier,
        &FakeBoxKeys::default(),
        &doors,
    )
}

/// A box `KeyCheck` record as box-records would sign it (FakeBoxKeys accepts `sig = "fake-box"`).
pub fn key_check(current: &KeyRecord, v: KeyVerification, at: UnixMillis) -> BoxRecord {
    BoxRecord {
        v: FORMAT_VERSION,
        at,
        box_pcr0: "00".repeat(48),
        boot_id: B64u::encode(&[1; 16]),
        seq: 7,
        record_key_id: box_rulebook::testing::fake_record_key_id(),
        tenant: None,
        identity: Some(current.owner.clone()),
        body: RecordBody::KeyCheck {
            key_ref: current.key_ref.clone(),
            exchange_key_id: current
                .exchange_key_id
                .clone()
                .expect("a checked key has its id"),
            checked_seq: current.seq,
            verification: v,
        },
        sig: B64u::encode(b"fake-box"),
    }
}

pub fn good_verification(at: UnixMillis) -> KeyVerification {
    KeyVerification {
        source_ip_refused: false,
        trade_only: true,
        withdrawals_disabled: true,
        ip_restricted: Some(true),
        ip_locked_to: vec![DOOR_IP.into()],
        checked_at: at,
    }
}

// ---------------------------------------------------------------- KMS

fn wrapping_key() -> &'static PrivateDecryptingKey {
    // RSA-4096 key generation is slow in debug builds: one shared key.
    static K: OnceLock<PrivateDecryptingKey> = OnceLock::new();
    K.get_or_init(|| PrivateDecryptingKey::generate(KeySize::Rsa4096).unwrap())
}

/// Opens what keys-intake wrapped, as KMS would.
pub fn unwrap(alg: WrappingAlgorithm, wrapped: &[u8]) -> Vec<u8> {
    let key = OaepPrivateDecryptingKey::new(wrapping_key().clone()).unwrap();
    let oaep = |ct: &[u8]| {
        let mut out = vec![0u8; key.min_output_size()];
        key.decrypt(&OAEP_SHA256_MGF1SHA256, ct, &mut out, None)
            .unwrap()
            .to_vec()
    };
    match alg {
        WrappingAlgorithm::RsaesOaepSha256 => oaep(wrapped),
        WrappingAlgorithm::RsaAesKeyWrapSha256 => {
            let (rsa, aes) = wrapped.split_at(512);
            let k = oaep(rsa);
            assert_eq!(k.len(), 32, "AES-256 key");
            let kek = KeyEncryptionKey::new(&AES_256, &k).unwrap();
            let mut out = vec![0u8; aes.len()];
            kek.unwrap_with_padding(aes, &mut out).unwrap().to_vec()
        }
    }
}

#[derive(Default)]
pub struct FakeKms {
    /// Operation names in call order.
    pub calls: Mutex<Vec<String>>,
    /// Make the named operation fail.
    pub fail: Mutex<Option<(&'static str, KmsError)>>,
    pub created: Mutex<Vec<CreateKey>>,
    /// (arn, wrapping algorithm asked for) per GetParametersForImport.
    pub params: Mutex<Vec<(String, WrappingAlgorithm)>>,
    /// (arn, plaintext key material as KMS would see it).
    pub imported: Mutex<Vec<(String, Vec<u8>)>>,
    /// Passphrase data keys handed out (plaintext), with their contexts.
    pub data_keys: Mutex<Vec<([u8; 32], Vec<(String, String)>)>>,
    /// ARNs scheduled for deletion (FORMATS 52.4).
    pub deleted: Mutex<Vec<String>>,
    /// ARNs whose AWS settings were checked (FORMATS 53.3), and the answer to give.
    pub settings_checked: Mutex<Vec<String>>,
    pub settings: Mutex<Option<KmsError>>,
    /// ARNs given the pre-import settings check (FORMATS 53.3), and its answer.
    pub pre_import_checked: Mutex<Vec<String>>,
    pub pre_import: Mutex<Option<KmsError>>,
    /// The key holds material other than what keys-intake imported (an attacker got there first).
    pub foreign_material: Mutex<bool>,
    /// (operation, client nonce) of every call, in order (FORMATS 61.1).
    pub nonces: Mutex<Vec<(String, String)>>,
    /// Fail the named operation only on its first call.
    pub fail_once: Mutex<bool>,
    /// A second operation to fail (with `fail`, two ops can fail in one flow).
    pub fail_also: Mutex<Option<(&'static str, KmsError)>>,
    /// Answers carry no request id (FORMATS 63.9: they count as lost).
    pub blank_ids: Mutex<bool>,
    /// The ARN CreateKey returns (default [`ARN`]).
    pub arn: Mutex<Option<String>>,
    /// Cut the proof answers (GenerateMac, an imported key's GetPublicKey) to this many bytes.
    pub truncate_proof: Mutex<Option<usize>>,
}

impl FakeKms {
    fn step(&self, op: &'static str, nonce: &ClientNonce) -> Result<String, KmsError> {
        let n = nonce.as_str();
        assert!(
            n.len() == 32 && n.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "61.1: 32 lowercase hex, got {n:?}"
        );
        self.nonces.lock().unwrap().push((op.into(), n.into()));
        let mut calls = self.calls.lock().unwrap();
        calls.push(op.into());
        let mut fail = self.fail.lock().unwrap();
        if let Some((f, e)) = fail.as_ref() {
            if *f == op {
                let e = e.clone();
                if *self.fail_once.lock().unwrap() {
                    *fail = None;
                }
                return Err(e);
            }
        }
        if let Some((f, e)) = self.fail_also.lock().unwrap().as_ref() {
            if *f == op {
                return Err(e.clone());
            }
        }
        if *self.blank_ids.lock().unwrap() {
            return Ok(String::new());
        }
        Ok(req(calls.len()))
    }
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
    pub fn fail_on(&self, op: &'static str, e: KmsError) {
        *self.fail.lock().unwrap() = Some((op, e));
    }
}

/// AWS's request id form (a lowercase UUID, FORMATS 63.9): the fake KMS's n-th answer.
pub fn req(n: usize) -> String {
    format!("00000000-0000-4000-8000-{n:012x}")
}

/// A request id for an error a test makes KMS answer.
pub fn aws_req(n: usize) -> String {
    format!("aaaaaaaa-0000-4000-8000-{n:012x}")
}

pub const ARN: &str =
    "arn:aws:kms:eu-central-1:111122223333:key/0b7fd7dd-1111-2222-3333-444455556666";
/// The box's own KMS account and region.
pub const ARN_PREFIX: &str = "arn:aws:kms:eu-central-1:111122223333:key/";

impl KmsPort for FakeKms {
    async fn decrypt_passphrase_data_key(
        &self,
        edk: &[u8],
        context: &[(String, String)],
        nonce: &ClientNonce,
    ) -> Result<KmsReply<PassphraseDataKey>, KmsError> {
        let id = self.step("Decrypt", nonce)?;
        assert_eq!(edk, b"edk");
        let found = self
            .data_keys
            .lock()
            .unwrap()
            .iter()
            .find(|(_, c)| c.as_slice() == context)
            .map(|(k, _)| *k);
        let k = found.ok_or_else(|| {
            KmsError::refused("InvalidCiphertextException").with_request_id(id.clone())
        })?;
        Ok(KmsReply {
            value: PassphraseDataKey {
                plaintext: Zeroizing::new(k.to_vec()),
                encrypted_data_key: edk.to_vec(),
                kms_key_arn: "arn:passphrase-key".into(),
            },
            aws_request_id: id,
        })
    }
    async fn create_key(
        &self,
        req: &CreateKey,
        nonce: &ClientNonce,
    ) -> Result<KmsReply<String>, KmsError> {
        let id = self.step("CreateKey", nonce)?;
        self.created.lock().unwrap().push(req.clone());
        Ok(KmsReply {
            value: self
                .arn
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| ARN.into()),
            aws_request_id: id,
        })
    }
    async fn get_public_key(
        &self,
        arn: &str,
        nonce: &ClientNonce,
    ) -> Result<KmsReply<Vec<u8>>, KmsError> {
        let id = self.step("GetPublicKey", nonce)?;
        // An imported private key's public half; a bring-your-own key's stand-in.
        let value = match self.material_of(arn) {
            _ if *self.foreign_material.lock().unwrap() => b"foreign-spki".to_vec(),
            Some(pkcs8) => self.cut(spki_of(&pkcs8)),
            None => b"spki-der".to_vec(),
        };
        Ok(KmsReply {
            value,
            aws_request_id: id,
        })
    }
    async fn get_parameters_for_import(
        &self,
        arn: &str,
        alg: WrappingAlgorithm,
        nonce: &ClientNonce,
    ) -> Result<KmsReply<ImportParameters>, KmsError> {
        let id = self.step("GetParametersForImport", nonce)?;
        self.params.lock().unwrap().push((arn.into(), alg));
        let spki = wrapping_key()
            .public_key()
            .as_der()
            .unwrap()
            .as_ref()
            .to_vec();
        Ok(KmsReply {
            value: ImportParameters {
                wrapping_public_key: spki,
                import_token: b"token".to_vec(),
            },
            aws_request_id: id,
        })
    }
    async fn import_key_material(
        &self,
        arn: &str,
        token: &[u8],
        wrapped: &[u8],
        nonce: &ClientNonce,
    ) -> Result<KmsReply<()>, KmsError> {
        let id = self.step("ImportKeyMaterial", nonce)?;
        assert_eq!(token, b"token");
        let alg = self.params.lock().unwrap().last().unwrap().1;
        self.imported
            .lock()
            .unwrap()
            .push((arn.into(), unwrap(alg, wrapped)));
        Ok(KmsReply {
            value: (),
            aws_request_id: id,
        })
    }
    async fn passphrase_data_key(
        &self,
        context: &[(String, String)],
        nonce: &ClientNonce,
    ) -> Result<KmsReply<PassphraseDataKey>, KmsError> {
        let id = self.step("GenerateDataKey", nonce)?;
        let k: [u8; 32] = aws_lc_rs::rand::generate(&aws_lc_rs::rand::SystemRandom::new())
            .unwrap()
            .expose();
        self.data_keys.lock().unwrap().push((k, context.to_vec()));
        Ok(KmsReply {
            value: PassphraseDataKey {
                plaintext: Zeroizing::new(k.to_vec()),
                encrypted_data_key: b"edk".to_vec(),
                kms_key_arn: "arn:passphrase-key".into(),
            },
            aws_request_id: id,
        })
    }
    async fn schedule_key_deletion(
        &self,
        arn: &str,
        nonce: &ClientNonce,
    ) -> Result<KmsReply<()>, KmsError> {
        let id = self.step("ScheduleKeyDeletion", nonce)?;
        self.deleted.lock().unwrap().push(arn.into());
        Ok(KmsReply {
            value: (),
            aws_request_id: id,
        })
    }
    async fn check_exchange_key(&self, arn: &str) -> Result<(), KmsError> {
        self.settings_checked.lock().unwrap().push(arn.into());
        match self.settings.lock().unwrap().clone() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
    async fn check_exchange_key_before_import(&self, arn: &str) -> Result<(), KmsError> {
        self.pre_import_checked.lock().unwrap().push(arn.into());
        match self.pre_import.lock().unwrap().clone() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
    async fn generate_mac(
        &self,
        arn: &str,
        spec: KmsKeySpec,
        message: &[u8],
        nonce: &ClientNonce,
    ) -> Result<KmsReply<Vec<u8>>, KmsError> {
        let id = self.step("GenerateMac", nonce)?;
        let alg = match spec {
            KmsKeySpec::Hmac512 => aws_lc_rs::hmac::HMAC_SHA512,
            _ => aws_lc_rs::hmac::HMAC_SHA256,
        };
        let material = self.material_of(arn).unwrap_or_default();
        let mut tag = aws_lc_rs::hmac::sign(&aws_lc_rs::hmac::Key::new(alg, &material), message)
            .as_ref()
            .to_vec();
        if *self.foreign_material.lock().unwrap() {
            tag[0] ^= 1;
        }
        Ok(KmsReply {
            value: self.cut(tag),
            aws_request_id: id,
        })
    }
}

impl FakeKms {
    /// A proof answer, cut to `truncate_proof` bytes if set.
    fn cut(&self, mut v: Vec<u8>) -> Vec<u8> {
        if let Some(n) = *self.truncate_proof.lock().unwrap() {
            v.truncate(n);
        }
        v
    }
}

impl FakeKms {
    /// The plaintext material last imported into `arn`.
    fn material_of(&self, arn: &str) -> Option<Vec<u8>> {
        self.imported
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(a, _)| a == arn)
            .map(|(_, m)| m.clone())
    }
}

/// The SubjectPublicKeyInfo (DER) of a P-256 or RSA PKCS#8 private key.
pub fn spki_of(pkcs8: &[u8]) -> Vec<u8> {
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, RsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    if let Ok(k) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8) {
        return k.public_key().as_der().unwrap().as_ref().to_vec();
    }
    RsaKeyPair::from_pkcs8(pkcs8)
        .map(|k| k.public_key().as_der().unwrap().as_ref().to_vec())
        .unwrap_or_default()
}

// ---------------------------------------------------------------- ledger, pre-flight, exchange

#[derive(Default)]
pub struct FakeLog {
    pub records: Mutex<Vec<(KmsOp, Option<KeyRef>, String, IdentityId)>>,
    /// `KmsCall.statement_hash` of each record above, in the same order (FORMATS 52.1).
    pub statements: Mutex<Vec<Option<Hash32>>>,
    /// `KmsCall.client_nonce` of each record above (FORMATS 61.1).
    pub nonces: Mutex<Vec<String>>,
    /// `KmsCall.kms_key_arn` of each record above (FORMATS 55.1: CreateKey only).
    pub arns: Mutex<Vec<Option<String>>>,
    /// `IntakeStarted` claims (FORMATS 52.1).
    pub started: Mutex<Vec<(Hash32, IdentityId)>>,
    pub down: Mutex<bool>,
}

/// Stands in for `box_records::IntakeClaim`: (statement hash, identity).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestClaim(pub Hash32, pub IdentityId);

/// One `KmsCall` record as the fake ledger took it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rec {
    pub op: KmsOp,
    pub key_ref: Option<KeyRef>,
    pub aws_request_id: String,
    pub identity: IdentityId,
    pub statement_hash: Option<Hash32>,
    pub client_nonce: String,
    pub kms_key_arn: Option<String>,
}

impl FakeLog {
    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        op: KmsOp,
        key_ref: Option<&KeyRef>,
        req: &str,
        nonce: ClientNonce,
        who: &IdentityId,
        statement: Option<&Hash32>,
        arn: Option<&str>,
    ) -> Result<(), LedgerUnavailable> {
        if *self.down.lock().unwrap() {
            return Err(LedgerUnavailable("ledger down".into()));
        }
        let mut nonces = self.nonces.lock().unwrap();
        assert!(
            !nonces.iter().any(|n| n == nonce.as_str()),
            "61.1: a nonce is never recorded twice"
        );
        nonces.push(nonce.as_str().into());
        self.records
            .lock()
            .unwrap()
            .push((op, key_ref.cloned(), req.into(), who.clone()));
        self.statements.lock().unwrap().push(statement.cloned());
        self.arns.lock().unwrap().push(arn.map(str::to_owned));
        Ok(())
    }
    /// Every record so far, whole.
    pub fn recs(&self) -> Vec<Rec> {
        let records = self.records.lock().unwrap();
        let statements = self.statements.lock().unwrap();
        let nonces = self.nonces.lock().unwrap();
        let arns = self.arns.lock().unwrap();
        records
            .iter()
            .enumerate()
            .map(|(k, (op, key_ref, id, who))| Rec {
                op: *op,
                key_ref: key_ref.clone(),
                aws_request_id: id.clone(),
                identity: who.clone(),
                statement_hash: statements[k].clone(),
                client_nonce: nonces[k].clone(),
                kms_key_arn: arns[k].clone(),
            })
            .collect()
    }
}

impl KmsCallLog for FakeLog {
    type Claim = TestClaim;
    async fn intake_started(
        &self,
        h: &Hash32,
        identity: &IdentityId,
    ) -> Result<TestClaim, LedgerUnavailable> {
        if *self.down.lock().unwrap() {
            return Err(LedgerUnavailable("ledger down".into()));
        }
        self.started
            .lock()
            .unwrap()
            .push((h.clone(), identity.clone()));
        Ok(TestClaim(h.clone(), identity.clone()))
    }
    fn claimed<'c>(&self, c: &'c TestClaim) -> (&'c Hash32, &'c IdentityId) {
        (&c.0, &c.1)
    }
    async fn intake_create_key(
        &self,
        arn: Option<&str>,
        req: &str,
        nonce: ClientNonce,
        claim: &TestClaim,
    ) -> Result<(), LedgerUnavailable> {
        // As box-records: key_ref = SHA-256 of the ARN exactly as given.
        let key_ref = arn.map(|a| Hash32::of(a.as_bytes()));
        self.record(
            KmsOp::CreateKey,
            key_ref.as_ref(),
            req,
            nonce,
            &claim.1,
            Some(&claim.0),
            arn,
        )
    }
    async fn intake_kms_call(
        &self,
        op: KmsOp,
        key_ref: Option<&KeyRef>,
        req: &str,
        nonce: ClientNonce,
        claim: &TestClaim,
    ) -> Result<(), LedgerUnavailable> {
        // box-records refuses this (`Invalid`): CreateKey goes through intake_create_key.
        assert_ne!(
            op,
            KmsOp::CreateKey,
            "55.1: CreateKey via intake_create_key"
        );
        self.record(op, key_ref, req, nonce, &claim.1, Some(&claim.0), None)
    }
    async fn kms_call(
        &self,
        op: KmsOp,
        key_ref: Option<&KeyRef>,
        req: &str,
        nonce: ClientNonce,
        owner: &IdentityId,
    ) -> Result<(), LedgerUnavailable> {
        assert_ne!(
            op,
            KmsOp::CreateKey,
            "55.1: CreateKey via intake_create_key"
        );
        self.record(op, key_ref, req, nonce, owner, None, None)
    }
}

#[derive(Default)]
pub struct FakePreflight {
    pub calls: Mutex<Vec<(Hash32, IdentityId)>>,
    pub refuse: Mutex<Option<PreflightError>>,
}

impl StatementPreflight for FakePreflight {
    async fn preflight(
        &self,
        signed: &SignedStatement,
        owner: &IdentityId,
        _now: TrustedNow,
    ) -> Result<(), PreflightError> {
        self.calls
            .lock()
            .unwrap()
            .push((signed.statement.hash().unwrap(), owner.clone()));
        match self.refuse.lock().unwrap().clone() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

pub struct FakeExchange {
    pub check: Mutex<Result<KeyVerification, ExchangeError>>,
    pub requests: Mutex<Vec<KeyCheckRequest>>,
    /// Result of the pre-import check of a pasted secret (FORMATS 52.2).
    pub pasted_check: Mutex<Result<KeyVerification, ExchangeError>>,
    pub pasted_requests: Mutex<Vec<(PastedCheckRequest, Vec<u8>, Option<String>)>>,
}

impl Default for FakeExchange {
    fn default() -> Self {
        FakeExchange {
            check: Mutex::new(Ok(good_verification(NOW))),
            requests: Mutex::new(vec![]),
            pasted_check: Mutex::new(Ok(good_verification(NOW))),
            pasted_requests: Mutex::new(vec![]),
        }
    }
}

impl ExchangePort for FakeExchange {
    fn profile(&self, exchange: Exchange) -> ExchangeProfile {
        match exchange {
            // Binance: Ed25519 / RSA bring-your-own, HMAC pasted.
            Exchange::Binance => ExchangeProfile {
                bring_your_own: vec![KeySpec::Ed25519, KeySpec::Rsa2048],
                pasted: vec![KeySpec::HmacSha256],
                passphrase: Passphrase::None,
            },
            // OKX: pasted HMAC with a passphrase.
            Exchange::Okx => ExchangeProfile {
                bring_your_own: vec![],
                pasted: vec![KeySpec::HmacSha256],
                passphrase: Passphrase::Required,
            },
            // Coinbase: exchange-made private keys (pasted P-256 or Ed25519).
            Exchange::Coinbase => ExchangeProfile {
                bring_your_own: vec![],
                pasted: vec![KeySpec::EcdsaP256, KeySpec::Ed25519],
                passphrase: Passphrase::None,
            },
            Exchange::Bybit => ExchangeProfile {
                bring_your_own: vec![KeySpec::Rsa2048],
                pasted: vec![KeySpec::HmacSha256],
                passphrase: Passphrase::None,
            },
            Exchange::Deribit => ExchangeProfile {
                bring_your_own: vec![KeySpec::Ed25519],
                pasted: vec![],
                passphrase: Passphrase::None,
            },
        }
    }
    fn key_material(
        &self,
        _exchange: Exchange,
        spec: KeySpec,
        secret: &str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if secret == "unusable" {
            return Err(format!("Invalid character in {secret}"));
        }
        // HMAC: the text as is. Asymmetric: PKCS#8 DER pasted as base64url.
        match spec {
            KeySpec::HmacSha256 | KeySpec::HmacSha512 => {
                Ok(Zeroizing::new(secret.as_bytes().to_vec()))
            }
            _ => B64u(secret.into())
                .decode()
                .map(Zeroizing::new)
                .map_err(|e| e.to_string()),
        }
    }
    async fn check_pasted(
        &self,
        req: &PastedCheckRequest,
        material: &[u8],
        passphrase: Option<&str>,
    ) -> Result<KeyVerification, ExchangeError> {
        self.pasted_requests.lock().unwrap().push((
            req.clone(),
            material.to_vec(),
            passphrase.map(str::to_owned),
        ));
        self.pasted_check.lock().unwrap().clone()
    }
    async fn check_key(&self, req: &KeyCheckRequest) -> Result<KeyVerification, ExchangeError> {
        self.requests.lock().unwrap().push(req.clone());
        self.check.lock().unwrap().clone()
    }
}

/// One known KMS key per statement (61.12, 65.5); one unverified bring-your-own key per identity
/// (when `byo_pending`).
#[derive(Default)]
pub struct FakeGuard {
    /// Statement hash → (ARN, the key ref its CreateKey record names).
    pub created: Mutex<std::collections::HashMap<Hash32, (String, KeyRef)>>,
    /// key ref → newest stored status of its chain (box-rulebook's store).
    pub stored: Mutex<std::collections::HashMap<KeyRef, KeyStatus>>,
    /// key ref → owner on that newest record (default: `owner(1)`).
    pub stored_owners: Mutex<std::collections::HashMap<KeyRef, IdentityId>>,
    pub stored_down: Mutex<bool>,
    pub fail_creating: Mutex<bool>,
    pub fail_created: Mutex<bool>,
    pub fail_no_key: Mutex<bool>,
    pub fail_retiring: Mutex<bool>,
    pub rejected: Mutex<Vec<IdentityId>>,
    /// The claim kept with each statement (statement hash → claim).
    pub claims: Mutex<std::collections::HashMap<Hash32, TestClaim>>,
    /// Statements whose CreateKey is in flight: no outcome learned yet.
    pub in_flight: Mutex<std::collections::HashSet<Hash32>>,
    /// Statements marked retired (FORMATS 52.4): `begin` refuses them.
    pub retired: Mutex<std::collections::HashSet<Hash32>>,
    pub busy: Mutex<std::collections::HashSet<Hash32>>,
    pub begins: Mutex<Vec<(Hash32, KeyIntake)>>,
    pub ended: Mutex<Vec<Hash32>>,
    pub refuse: Mutex<Option<GuardError>>,
    /// Identities that already have an unverified bring-your-own key (FORMATS 52.3).
    pub byo_pending: Mutex<std::collections::HashSet<IdentityId>>,
}

impl IntakeGuard for FakeGuard {
    type Claim = TestClaim;
    async fn begin(
        &self,
        h: &Hash32,
        owner: &IdentityId,
        intake: KeyIntake,
        _now: TrustedNow,
    ) -> Result<IntakeBegin<TestClaim>, GuardError> {
        self.begins.lock().unwrap().push((h.clone(), intake));
        if let Some(e) = self.refuse.lock().unwrap().clone() {
            return Err(e);
        }
        if self.retired.lock().unwrap().contains(h) || self.in_flight.lock().unwrap().contains(h) {
            return Err(GuardError::Refused(
                pb_formats::api::StatementRefusal::NonceReused,
            ));
        }
        if !self.busy.lock().unwrap().insert(h.clone()) {
            return Ok(IntakeBegin::Busy);
        }
        let claim = self.claims.lock().unwrap().get(h).cloned();
        if let Some((arn, key_ref)) = self.created.lock().unwrap().get(h) {
            return Ok(IntakeBegin::Resume {
                kms_key_arn: arn.clone(),
                key_ref: key_ref.clone(),
                claim: claim.unwrap_or_else(|| TestClaim(h.clone(), owner.clone())),
            });
        }
        if intake == KeyIntake::BringYourOwn && self.byo_pending.lock().unwrap().contains(owner) {
            self.busy.lock().unwrap().remove(h);
            return Err(GuardError::Refused(
                pb_formats::api::StatementRefusal::KeyPending,
            ));
        }
        Ok(match claim {
            Some(claim) => IntakeBegin::Retry { claim },
            None => IntakeBegin::Fresh,
        })
    }
    async fn creating(&self, h: &Hash32, claim: &TestClaim) -> Result<(), GuardError> {
        if *self.fail_creating.lock().unwrap() {
            return Err(GuardError::Unavailable("guard store down".into()));
        }
        self.claims.lock().unwrap().insert(h.clone(), claim.clone());
        self.in_flight.lock().unwrap().insert(h.clone());
        Ok(())
    }
    async fn created(&self, h: &Hash32, arn: &str, claim: &TestClaim) -> Result<(), GuardError> {
        if *self.fail_created.lock().unwrap() {
            return Err(GuardError::Unavailable("guard store down".into()));
        }
        self.claims.lock().unwrap().insert(h.clone(), claim.clone());
        self.created
            .lock()
            .unwrap()
            .insert(h.clone(), (arn.into(), Hash32::of(arn.as_bytes())));
        self.in_flight.lock().unwrap().remove(h);
        Ok(())
    }
    async fn no_key(&self, h: &Hash32) -> Result<(), GuardError> {
        if *self.fail_no_key.lock().unwrap() {
            return Err(GuardError::Unavailable("guard store down".into()));
        }
        self.in_flight.lock().unwrap().remove(h);
        Ok(())
    }
    fn end(&self, h: &Hash32) {
        self.busy.lock().unwrap().remove(h);
        self.ended.lock().unwrap().push(h.clone());
    }
    fn pasted_rejected(&self, owner: &IdentityId) {
        self.rejected.lock().unwrap().push(owner.clone());
    }
    async fn retiring(&self, h: &Hash32, holder: bool) -> Result<(KeyRef, TestClaim), GuardError> {
        if *self.fail_retiring.lock().unwrap() {
            return Err(GuardError::Unavailable("guard store down".into()));
        }
        if !holder && self.busy.lock().unwrap().contains(h) {
            return Err(GuardError::Unavailable(
                "an attempt holds the statement".into(),
            ));
        }
        let Some((_, key_ref)) = self.created.lock().unwrap().get(h).cloned() else {
            return Err(GuardError::Refused(
                pb_formats::api::StatementRefusal::NotAllowedForIdentity,
            ));
        };
        let claim = self
            .claims
            .lock()
            .unwrap()
            .get(h)
            .cloned()
            .expect("tests keep the claim");
        self.retired.lock().unwrap().insert(h.clone());
        Ok((key_ref, claim))
    }
    async fn stored_status(&self, key_ref: &KeyRef) -> Result<Option<StoredKey>, GuardError> {
        if *self.stored_down.lock().unwrap() {
            return Err(GuardError::Unavailable("store down".into()));
        }
        let status = self.stored.lock().unwrap().get(key_ref).cloned();
        Ok(status.map(|status| StoredKey {
            status,
            owner: self
                .stored_owners
                .lock()
                .unwrap()
                .get(key_ref)
                .cloned()
                .unwrap_or_else(|| owner(1).id().clone()),
        }))
    }
}

/// The apply path's replay claims (FORMATS 67.16), like box-records' `claim_statement`.
#[derive(Default)]
pub struct FakeReplay {
    /// (identity, statement hash) claimed and not released.
    pub taken: Mutex<std::collections::HashSet<(IdentityId, Hash32)>>,
    /// Every claim asked for, with its `not_before`.
    pub asked: Mutex<Vec<(IdentityId, Hash32, UnixMillis)>>,
    pub released: Mutex<Vec<(IdentityId, Hash32)>>,
    pub down: Mutex<bool>,
}

/// A claim token: single use, deliberately not `Clone`.
#[derive(Debug, PartialEq, Eq)]
pub struct TestReplayClaim(pub IdentityId, pub Hash32);

impl ReplayClaims for FakeReplay {
    type Claimed = TestReplayClaim;
    fn claim(
        &self,
        identity: &IdentityId,
        statement_hash: &Hash32,
        not_before: UnixMillis,
    ) -> Result<Option<TestReplayClaim>, ReplayUnavailable> {
        self.asked
            .lock()
            .unwrap()
            .push((identity.clone(), statement_hash.clone(), not_before));
        if *self.down.lock().unwrap() {
            return Err(ReplayUnavailable);
        }
        let key = (identity.clone(), statement_hash.clone());
        if !self.taken.lock().unwrap().insert(key) {
            return Ok(None);
        }
        Ok(Some(TestReplayClaim(
            identity.clone(),
            statement_hash.clone(),
        )))
    }
    fn release(&self, claimed: TestReplayClaim) {
        let key = (claimed.0, claimed.1);
        self.taken.lock().unwrap().remove(&key);
        self.released.lock().unwrap().push(key);
    }
}

/// Trusted time for tests (FORMATS 67.15, 70.13: test code may construct it).
// §71.13: test code may construct trusted time (allowed on this helper only).
#[allow(clippy::disallowed_methods)]
pub fn tn(ms: UnixMillis) -> TrustedNow {
    TrustedNow::from_trusted_clock(ms as u64)
}

pub type TestIntake = Intake<FakeKms, FakeLog, FakePreflight, FakeExchange, FakeGuard, FakeReplay>;

pub fn intake() -> TestIntake {
    Intake {
        cfg: IntakeConfig {
            door_ips: vec![DOOR_IP.into()],
            kms_key_arn_prefix: ARN_PREFIX.into(),
            canary_identities: vec![],
        },
        kms: FakeKms::default(),
        log: FakeLog::default(),
        preflight: FakePreflight::default(),
        exchange: FakeExchange::default(),
        guard: FakeGuard::default(),
        replay: FakeReplay::default(),
    }
}

// ---------------------------------------------------------------- scripted doubles
// Wrappers around the doubles above. They put pre-flight, KMS and ledger calls on one shared
// timeline, so a test can prove the order of work. Each can also fail or bend one chosen step.

use std::sync::Arc;

/// The RSA-4096 wrapping key's SubjectPublicKeyInfo (DER), as `GetParametersForImport` returns it.
pub fn wrapping_spki() -> Vec<u8> {
    wrapping_key()
        .public_key()
        .as_der()
        .unwrap()
        .as_ref()
        .to_vec()
}

/// One shared RSA-2048 key: a wrapping key KMS never hands out, and a realistic pasted PKCS#8 key.
pub fn rsa2048() -> &'static PrivateDecryptingKey {
    static K: OnceLock<PrivateDecryptingKey> = OnceLock::new();
    K.get_or_init(|| PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap())
}

/// Events in call order: `preflight`, `kms:<Op>`, `log:<Op>`.
pub type Timeline = Arc<Mutex<Vec<String>>>;

fn note(t: &Timeline, event: String) {
    t.lock().unwrap().push(event);
}

/// [`FakeKms`] plus the shared timeline, an optional replacement wrapping key (SPKI bytes) and an
/// optional length for the passphrase data key's plaintext.
#[derive(Default)]
pub struct ScriptedKms {
    pub inner: FakeKms,
    pub timeline: Timeline,
    pub wrapping_spki: Option<Vec<u8>>,
    pub data_key_len: Option<usize>,
}

impl KmsPort for ScriptedKms {
    async fn decrypt_passphrase_data_key(
        &self,
        edk: &[u8],
        context: &[(String, String)],
        nonce: &ClientNonce,
    ) -> Result<KmsReply<PassphraseDataKey>, KmsError> {
        note(&self.timeline, "kms:Decrypt".into());
        self.inner
            .decrypt_passphrase_data_key(edk, context, nonce)
            .await
    }
    async fn create_key(
        &self,
        req: &CreateKey,
        nonce: &ClientNonce,
    ) -> Result<KmsReply<String>, KmsError> {
        note(&self.timeline, "kms:CreateKey".into());
        self.inner.create_key(req, nonce).await
    }
    async fn get_public_key(
        &self,
        arn: &str,
        nonce: &ClientNonce,
    ) -> Result<KmsReply<Vec<u8>>, KmsError> {
        note(&self.timeline, "kms:GetPublicKey".into());
        self.inner.get_public_key(arn, nonce).await
    }
    async fn get_parameters_for_import(
        &self,
        arn: &str,
        alg: WrappingAlgorithm,
        nonce: &ClientNonce,
    ) -> Result<KmsReply<ImportParameters>, KmsError> {
        note(&self.timeline, "kms:GetParametersForImport".into());
        let mut reply = self
            .inner
            .get_parameters_for_import(arn, alg, nonce)
            .await?;
        if let Some(spki) = &self.wrapping_spki {
            reply.value.wrapping_public_key = spki.clone();
        }
        Ok(reply)
    }
    async fn import_key_material(
        &self,
        arn: &str,
        token: &[u8],
        wrapped: &[u8],
        nonce: &ClientNonce,
    ) -> Result<KmsReply<()>, KmsError> {
        note(&self.timeline, "kms:ImportKeyMaterial".into());
        self.inner
            .import_key_material(arn, token, wrapped, nonce)
            .await
    }
    async fn passphrase_data_key(
        &self,
        context: &[(String, String)],
        nonce: &ClientNonce,
    ) -> Result<KmsReply<PassphraseDataKey>, KmsError> {
        note(&self.timeline, "kms:GenerateDataKey".into());
        let mut reply = self.inner.passphrase_data_key(context, nonce).await?;
        if let Some(n) = self.data_key_len {
            reply.value.plaintext = Zeroizing::new(vec![7u8; n]);
        }
        Ok(reply)
    }
    async fn schedule_key_deletion(
        &self,
        arn: &str,
        nonce: &ClientNonce,
    ) -> Result<KmsReply<()>, KmsError> {
        note(&self.timeline, "kms:ScheduleKeyDeletion".into());
        self.inner.schedule_key_deletion(arn, nonce).await
    }
    async fn check_exchange_key(&self, arn: &str) -> Result<(), KmsError> {
        note(&self.timeline, "kms:CheckExchangeKey".into());
        self.inner.check_exchange_key(arn).await
    }
    async fn check_exchange_key_before_import(&self, arn: &str) -> Result<(), KmsError> {
        note(&self.timeline, "kms:CheckExchangeKeyBeforeImport".into());
        self.inner.check_exchange_key_before_import(arn).await
    }
    async fn generate_mac(
        &self,
        arn: &str,
        spec: KmsKeySpec,
        message: &[u8],
        nonce: &ClientNonce,
    ) -> Result<KmsReply<Vec<u8>>, KmsError> {
        note(&self.timeline, "kms:GenerateMac".into());
        self.inner.generate_mac(arn, spec, message, nonce).await
    }
}

/// [`FakeLog`] plus the shared timeline. `fail_on` makes the ledger refuse that one operation's record.
#[derive(Default)]
pub struct ScriptedLog {
    pub inner: FakeLog,
    pub timeline: Timeline,
    pub fail_on: Option<KmsOp>,
}

impl ScriptedLog {
    fn step(&self, op: KmsOp) -> Result<(), LedgerUnavailable> {
        note(&self.timeline, format!("log:{op:?}"));
        if self.fail_on == Some(op) {
            return Err(LedgerUnavailable(format!("ledger down for {op:?}")));
        }
        Ok(())
    }
}

impl KmsCallLog for ScriptedLog {
    type Claim = TestClaim;
    async fn intake_started(
        &self,
        h: &Hash32,
        identity: &IdentityId,
    ) -> Result<TestClaim, LedgerUnavailable> {
        note(&self.timeline, "log:IntakeStarted".into());
        self.inner.intake_started(h, identity).await
    }
    fn claimed<'c>(&self, c: &'c TestClaim) -> (&'c Hash32, &'c IdentityId) {
        (&c.0, &c.1)
    }
    async fn intake_create_key(
        &self,
        arn: Option<&str>,
        req: &str,
        nonce: ClientNonce,
        claim: &TestClaim,
    ) -> Result<(), LedgerUnavailable> {
        self.step(KmsOp::CreateKey)?;
        self.inner.intake_create_key(arn, req, nonce, claim).await
    }
    async fn intake_kms_call(
        &self,
        op: KmsOp,
        key_ref: Option<&KeyRef>,
        req: &str,
        nonce: ClientNonce,
        claim: &TestClaim,
    ) -> Result<(), LedgerUnavailable> {
        self.step(op)?;
        self.inner
            .intake_kms_call(op, key_ref, req, nonce, claim)
            .await
    }
    async fn kms_call(
        &self,
        op: KmsOp,
        key_ref: Option<&KeyRef>,
        req: &str,
        nonce: ClientNonce,
        owner: &IdentityId,
    ) -> Result<(), LedgerUnavailable> {
        self.step(op)?;
        self.inner.kms_call(op, key_ref, req, nonce, owner).await
    }
}

/// [`FakePreflight`] plus the shared timeline.
#[derive(Default)]
pub struct ScriptedPreflight {
    pub inner: FakePreflight,
    pub timeline: Timeline,
}

impl StatementPreflight for ScriptedPreflight {
    async fn preflight(
        &self,
        signed: &SignedStatement,
        owner: &IdentityId,
        now: TrustedNow,
    ) -> Result<(), PreflightError> {
        note(&self.timeline, "preflight".into());
        self.inner.preflight(signed, owner, now).await
    }
}

/// [`FakeExchange`] with one chosen profile for every exchange (`None` = FakeExchange's). With
/// `b64_pkcs8`, asymmetric secrets are pasted as base64url PKCS#8 DER and decoded, as an adapter would.
#[derive(Default)]
pub struct ProfileExchange {
    pub inner: FakeExchange,
    pub profile: Option<ExchangeProfile>,
    pub b64_pkcs8: bool,
}

impl ExchangePort for ProfileExchange {
    fn profile(&self, exchange: Exchange) -> ExchangeProfile {
        self.profile
            .clone()
            .unwrap_or_else(|| self.inner.profile(exchange))
    }
    fn key_material(
        &self,
        exchange: Exchange,
        spec: KeySpec,
        secret: &str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if self.b64_pkcs8 && !KmsKeySpec::for_key_spec(spec).is_hmac() {
            return B64u(secret.to_owned())
                .decode()
                .map(Zeroizing::new)
                .map_err(|e| e.to_string());
        }
        self.inner.key_material(exchange, spec, secret)
    }
    async fn check_pasted(
        &self,
        req: &PastedCheckRequest,
        material: &[u8],
        passphrase: Option<&str>,
    ) -> Result<KeyVerification, ExchangeError> {
        self.inner.check_pasted(req, material, passphrase).await
    }
    async fn check_key(&self, req: &KeyCheckRequest) -> Result<KeyVerification, ExchangeError> {
        self.inner.check_key(req).await
    }
}

pub type ScriptedIntake =
    Intake<ScriptedKms, ScriptedLog, ScriptedPreflight, ProfileExchange, FakeGuard, FakeReplay>;

/// An intake whose pre-flight, KMS and ledger share one timeline.
pub fn scripted() -> ScriptedIntake {
    let timeline = Timeline::default();
    Intake {
        cfg: IntakeConfig {
            door_ips: vec![DOOR_IP.into()],
            kms_key_arn_prefix: ARN_PREFIX.into(),
            canary_identities: vec![],
        },
        kms: ScriptedKms {
            timeline: timeline.clone(),
            ..Default::default()
        },
        log: ScriptedLog {
            timeline: timeline.clone(),
            ..Default::default()
        },
        preflight: ScriptedPreflight {
            timeline,
            ..Default::default()
        },
        exchange: ProfileExchange::default(),
        guard: FakeGuard::default(),
        replay: FakeReplay::default(),
    }
}

/// The shared timeline so far.
pub fn timeline(i: &ScriptedIntake) -> Vec<String> {
    i.kms.timeline.lock().unwrap().clone()
}

/// Opens a sealed passphrase with `data_key`, with the AAD built from `context` (FORMATS 42.1).
pub fn open_sealed(
    data_key: &[u8],
    sealed: &pb_formats::envelope::SealedPassphrase,
    context: &pb_formats::envelope::PassphraseContext,
) -> Option<Vec<u8>> {
    use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    let aad = pb_formats::canonical::canonical_bytes(context).ok()?;
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, data_key).ok()?);
    let nonce: [u8; 12] = sealed.nonce.decode().ok()?.try_into().ok()?;
    let mut ct = sealed.ciphertext.decode().ok()?;
    key.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut ct)
        .ok()
        .map(|p| p.to_vec())
}

/// `PassphraseContext` for `key_ref`, as keys-intake seals it.
pub fn passphrase_context(key_ref: &KeyRef) -> pb_formats::envelope::PassphraseContext {
    pb_formats::envelope::PassphraseContext {
        kind: "passphrase".into(),
        key_ref: key_ref.clone(),
    }
}

/// A real P-256 private key as PKCS#8 DER, pasted as base64url (what the fake exchange decodes).
pub fn p256_pkcs8() -> (Vec<u8>, String) {
    let doc = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &aws_lc_rs::rand::SystemRandom::new(),
    )
    .unwrap();
    let der = doc.as_ref().to_vec();
    let b64 = B64u::encode(&der).0;
    (der, b64)
}
