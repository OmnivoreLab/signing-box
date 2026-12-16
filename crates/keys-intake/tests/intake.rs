//! The intake flows against port doubles (SPEC "Exchange keys"; FORMATS 8, 14.2, 15.3, 21, 42).
//! Test names carry the rule they cover.

mod common;
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::encoding::AsDer;
use common::*;
use keys_intake::ports::{
    ExchangeError, ExchangeProfile, KmsError, KmsKeySpec, Passphrase, PassphraseDataKey,
    PreflightError, WrappingAlgorithm,
};
use keys_intake::seal::{kms_context, seal_passphrase, SealError};
use keys_intake::wrap::{wrap_for_import, WrapError};
use keys_intake::{IntakeError, MAX_PASSPHRASE_LEN, MAX_PASTED_LEN};
use pb_formats::api::{ApiErrorCode, PastedSecret, StatementRefusal};
use pb_formats::keys::{KeyRecord, KeyStatus};
use pb_formats::record::KmsOp;
use pb_formats::statement::{KeyIntake, StatementBody};
use pb_formats::{B64u, Exchange, Hash32, KeySpec};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// FORMATS §71.125 step 2 on a bring-your-own key `r` (AwaitingKeyId): its id `id` set, now PendingVerification.
macro_rules! set_id {
    ($i:expr, $o:expr, $r:expr, $id:expr, $nonce:expr) => {{
        let s = $o.sign(
            StatementBody::SetExchangeKeyId {
                key_ref: $r.key_ref.clone(),
                exchange_key_id: $id.into(),
            },
            $nonce,
        );
        let a = $i.apply(&$r, &s, None, tn(NOW)).await.unwrap();
        a.prepared.file.record.clone()
    }};
}

fn secret(s: &str, passphrase: Option<&str>) -> Option<PastedSecret> {
    Some(PastedSecret {
        secret: s.into(),
        passphrase: passphrase.map(Into::into),
    })
}

#[tokio::test]
async fn spec_bring_your_own_creates_the_key_in_kms_and_returns_its_public_half() {
    let i = intake();
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
        1,
    );
    let p = i.connect(&signed, None, tn(NOW)).await.unwrap();
    assert_eq!(i.kms.calls(), ["CreateKey", "GetPublicKey"]);
    let created = i.kms.created.lock().unwrap()[0].clone();
    assert_eq!(created.spec, KmsKeySpec::EccNistEdwards25519);
    assert!(
        !created.external,
        "KMS makes the key: the private half never exists outside KMS"
    );
    assert_eq!(
        created.tags,
        vec![("pb:purpose".to_string(), "exchange-key".to_string())],
        "only the tag the IAM CreateKey statement allows"
    );
    assert_eq!(p.public_key, Some(pb_formats::B64u::encode(b"spki-der")));
    assert_eq!(p.file.record.key_ref, Hash32::of(ARN.as_bytes()));
    rulebook_accepts(None, &p.file, &o.record).unwrap();
    // The statement was pre-flighted for its own identity before any KMS call.
    assert_eq!(
        i.preflight.calls.lock().unwrap().as_slice(),
        &[(signed.statement.hash().unwrap(), o.id().clone())]
    );
}

#[tokio::test]
async fn formats_14_2_every_kms_call_is_recorded_with_awss_request_id() {
    let i = intake();
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Okx, KeyIntake::Pasted, KeySpec::HmacSha256),
        1,
    );
    let _done = i
        .connect(
            &signed,
            secret("0123456789abcdef0123456789abcdef", Some("pass phrase")),
            tn(NOW),
        )
        .await
        .unwrap();
    let recs = i.log.records.lock().unwrap().clone();
    let key_ref = Hash32::of(ARN.as_bytes());
    assert_eq!(
        recs.iter().map(|r| r.0).collect::<Vec<_>>(),
        [
            KmsOp::CreateKey,
            KmsOp::GenerateDataKey,
            KmsOp::GetParametersForImport,
            KmsOp::ImportKeyMaterial,
            KmsOp::GenerateMac
        ]
    );
    // FORMATS 52.1: claimed first, and every call names the intake statement.
    let h = signed.statement.hash().unwrap();
    assert_eq!(
        i.log.started.lock().unwrap().as_slice(),
        &[(h.clone(), o.id().clone())]
    );
    assert!(i
        .log
        .statements
        .lock()
        .unwrap()
        .iter()
        .all(|s| s.as_ref() == Some(&h)));
    for (n, (_, kr, id, who)) in recs.iter().enumerate() {
        assert_eq!(kr.as_ref(), Some(&key_ref));
        assert_eq!(id, &req(n + 1), "AWS request id of that exact call");
        assert_eq!(who, o.id());
    }
}

#[tokio::test]
async fn spec_pasted_hmac_secret_is_imported_wrapped_and_the_passphrase_sealed() {
    let i = intake();
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Okx, KeyIntake::Pasted, KeySpec::HmacSha256),
        1,
    );
    let p = i
        .connect(
            &signed,
            secret("0123456789abcdef0123456789abcdef", Some("pass phrase")),
            tn(NOW),
        )
        .await
        .unwrap();
    assert_eq!(
        i.kms.calls(),
        [
            "CreateKey",
            "GenerateDataKey",
            "GetParametersForImport",
            "ImportKeyMaterial",
            "GenerateMac"
        ]
    );
    let created = i.kms.created.lock().unwrap()[0].clone();
    assert!(created.external && created.spec == KmsKeySpec::Hmac256);
    assert_eq!(
        i.kms.params.lock().unwrap()[0].1,
        WrappingAlgorithm::RsaesOaepSha256
    );
    // KMS received exactly the secret's key material.
    assert_eq!(
        i.kms.imported.lock().unwrap()[0].1,
        b"0123456789abcdef0123456789abcdef"
    );
    assert!(p.public_key.is_none());
    // FORMATS 42.1: the passphrase is sealed into the record and opens with the data key.
    let sp = p.file.record.passphrase.clone().expect("sealed passphrase");
    let (dk, ctx) = i.kms.data_keys.lock().unwrap()[0].clone();
    let key_ref = Hash32::of(ARN.as_bytes());
    assert_eq!(
        ctx,
        vec![
            ("pb:kind".to_string(), "passphrase".to_string()),
            ("pb:key_ref".to_string(), key_ref.0.clone())
        ]
    );
    assert_eq!(
        (
            sp.alg.as_str(),
            sp.context.kind.as_str(),
            &sp.context.key_ref
        ),
        ("AES-256-GCM", "passphrase", &key_ref)
    );
    let aad = pb_formats::canonical::canonical_bytes(&sp.context).unwrap();
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &dk).unwrap());
    let nonce: [u8; 12] = sp.nonce.decode().unwrap().try_into().unwrap();
    let mut ct = sp.ciphertext.decode().unwrap();
    let plain = key
        .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut ct)
        .unwrap();
    assert_eq!(plain, b"pass phrase");
    // The record holds no secret material.
    let json = serde_json::to_string(&p.file).unwrap();
    assert!(!json.contains("0123456789abcdef") && !json.contains("pass phrase"));
}

#[tokio::test]
async fn formats_42_2_pasted_p256_private_key_is_imported_with_rsa_aes_key_wrap() {
    let i = intake();
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Coinbase, KeyIntake::Pasted, KeySpec::EcdsaP256),
        1,
    );
    let (der, pasted) = p256_pkcs8();
    let p = i
        .connect(&signed, secret(&pasted, None), tn(NOW))
        .await
        .unwrap();
    assert_eq!(
        i.kms.params.lock().unwrap()[0].1,
        WrappingAlgorithm::RsaAesKeyWrapSha256
    );
    assert_eq!(
        i.kms.imported.lock().unwrap()[0].1,
        der,
        "unwrapped by the KMS stand-in"
    );
    assert_eq!(
        i.kms.created.lock().unwrap()[0].spec,
        KmsKeySpec::EccNistP256
    );
    rulebook_accepts(None, &p.file, &o.record).unwrap();
}

#[tokio::test]
async fn formats_42_2_a_key_type_kms_cannot_import_is_refused_before_any_kms_call() {
    let i = intake();
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Coinbase, KeyIntake::Pasted, KeySpec::Ed25519),
        1,
    );
    let e = i
        .connect(&signed, secret("an ed25519 private key", None), tn(NOW))
        .await
        .unwrap_err();
    assert!(
        matches!(&e, IntakeError::Refused(StatementRefusal::Malformed { detail }) if detail.contains("bring-your-own")),
        "{e:?}"
    );
    assert!(i.kms.calls().is_empty());
    assert!(i.preflight.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn spec_exchange_keys_cheap_checks_run_before_preflight_and_parsing_before_kms() {
    let o = owner(1);
    let cases: Vec<(pb_formats::statement::StatementBody, Option<PastedSecret>)> = vec![
        // Key type the exchange does not take for this intake.
        (
            connect_body(
                Exchange::Binance,
                KeyIntake::BringYourOwn,
                KeySpec::EcdsaP256,
            ),
            None,
        ),
        // Bring-your-own with a secret.
        (
            connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
            secret("s3cret", None),
        ),
        // Pasted without the secret.
        (
            connect_body(Exchange::Binance, KeyIntake::Pasted, KeySpec::HmacSha256),
            None,
        ),
        // Oversized secret.
        (
            connect_body(Exchange::Binance, KeyIntake::Pasted, KeySpec::HmacSha256),
            secret(&"x".repeat(MAX_PASTED_LEN + 1), None),
        ),
        // A passphrase the exchange does not use.
        (
            connect_body(Exchange::Binance, KeyIntake::Pasted, KeySpec::HmacSha256),
            secret("s3cret", Some("pp")),
        ),
        // The passphrase the exchange needs is missing.
        (
            connect_body(Exchange::Okx, KeyIntake::Pasted, KeySpec::HmacSha256),
            secret("s3cret", None),
        ),
        // Not a ConnectKey at all.
        (
            StatementBody::RemoveKey {
                key_ref: Hash32("ab".repeat(32)),
            },
            None,
        ),
    ];
    for (n, (body, pasted)) in cases.into_iter().enumerate() {
        let i = intake();
        let e = i
            .connect(&o.sign(body, n as u8), pasted, tn(NOW))
            .await
            .unwrap_err();
        assert!(matches!(e, IntakeError::Refused(_)), "case {n}: {e:?}");
        assert!(i.kms.calls().is_empty(), "case {n}: no KMS call");
        assert!(
            i.preflight.calls.lock().unwrap().is_empty(),
            "case {n}: no pre-flight"
        );
    }
    // Parsing the secret waits for an authenticated statement (security review N7), and still
    // comes before the guard, the exchange and KMS.
    for (n, pasted) in [
        // The adapter can't turn it into key material.
        secret("unusable", None),
        // HMAC material too long for RSAES_OAEP_SHA_256 under RSA-4096.
        secret(&"x".repeat(447), None),
    ]
    .into_iter()
    .enumerate()
    {
        let i = intake();
        let body = connect_body(Exchange::Binance, KeyIntake::Pasted, KeySpec::HmacSha256);
        let e = i
            .connect(&o.sign(body, 1), pasted, tn(NOW))
            .await
            .unwrap_err();
        assert!(
            matches!(e, IntakeError::Refused(StatementRefusal::Malformed { .. })),
            "{n}: {e:?}"
        );
        assert_eq!(
            i.preflight.calls.lock().unwrap().len(),
            1,
            "{n}: authenticated first"
        );
        assert!(i.guard.begins.lock().unwrap().is_empty(), "{n}: no guard");
        assert!(
            i.exchange.pasted_requests.lock().unwrap().is_empty(),
            "{n}: no exchange"
        );
        assert!(i.kms.calls().is_empty(), "{n}: no KMS");
    }
}

#[tokio::test]
async fn formats_5_a_refused_statement_creates_no_kms_key() {
    let i = intake();
    *i.preflight.refuse.lock().unwrap() =
        Some(PreflightError::Refused(StatementRefusal::BadSignature));
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
        1,
    );
    assert_eq!(
        i.connect(&signed, None, tn(NOW)).await.unwrap_err(),
        IntakeError::Refused(StatementRefusal::BadSignature)
    );
    assert!(i.kms.calls().is_empty());
    // An unreadable identity chain is a 503, not a refusal.
    *i.preflight.refuse.lock().unwrap() = Some(PreflightError::Unavailable("S3 down".into()));
    assert_eq!(
        i.connect(&signed, None, tn(NOW))
            .await
            .unwrap_err()
            .to_api(),
        Err(ApiErrorCode::S3Unavailable)
    );
}

#[tokio::test]
async fn formats_14_2_a_failed_kms_record_stops_before_the_result_is_used() {
    let i = intake();
    *i.log.down.lock().unwrap() = true;
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Binance, KeyIntake::Pasted, KeySpec::HmacSha256),
        1,
    );
    let e = i
        .connect(
            &signed,
            secret("0123456789abcdef0123456789abcdef", None),
            tn(NOW),
        )
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::LedgerUnavailable));
    assert!(
        i.kms.calls().is_empty(),
        "FORMATS 52.1: the claim could not be written, so no KMS call at all"
    );
}

#[tokio::test]
async fn formats_23_3_kms_failures_map_to_503_or_a_refusal() {
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Binance, KeyIntake::Pasted, KeySpec::HmacSha256),
        1,
    );
    let i = intake();
    i.kms.fail_on("CreateKey", KmsError::unavailable("timeout"));
    assert_eq!(
        i.connect(
            &signed,
            secret("0123456789abcdef0123456789abcdef", None),
            tn(NOW)
        )
        .await
        .unwrap_err()
        .to_api(),
        Err(ApiErrorCode::KmsUnavailable)
    );
    // KMS refusing the material (e.g. wrong size for the spec) is the user's input.
    let i = intake();
    i.kms.fail_on(
        "ImportKeyMaterial",
        KmsError::refused("IncorrectKeyMaterialException"),
    );
    let e = i
        .connect(&signed, secret("short", None), tn(NOW))
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            IntakeError::Refused(StatementRefusal::KeyCheckFailed { .. })
        ),
        "{e:?}"
    );
}

// ------------------------------------------------------------------ apply

#[tokio::test]
async fn formats_17_1_apply_builds_owner_transitions_without_kms() {
    let i = intake();
    let o = owner(1);
    let connect = i
        .connect(
            &o.sign(
                connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
                1,
            ),
            None,
            tn(NOW),
        )
        .await
        .unwrap();
    let r1 = connect.file.record.clone();
    let before = i.kms.calls().len();
    let attach = o.sign(
        StatementBody::AttachToTenant {
            key_ref: r1.key_ref.clone(),
            tenant: Hash32("cd".repeat(32)),
        },
        2,
    );
    let p = i.apply(&r1, &attach, None, tn(NOW + 1)).await.unwrap();
    assert_eq!(p.prepared.file.record.tenant, Some(Hash32("cd".repeat(32))));
    assert_eq!(i.kms.calls().len(), before, "no KMS work");
    rulebook_accepts(Some(&r1), &p.prepared.file, &o.record).unwrap();
    // A stranger's statement is refused before any pre-flight.
    let calls = i.preflight.calls.lock().unwrap().len();
    let stranger = owner(2);
    let theirs = stranger.sign(
        StatementBody::RemoveKey {
            key_ref: r1.key_ref.clone(),
        },
        3,
    );
    assert_eq!(
        i.apply(&r1, &theirs, None, tn(NOW)).await.unwrap_err(),
        IntakeError::not_allowed()
    );
    assert_eq!(i.preflight.calls.lock().unwrap().len(), calls);
    // A new secret is RemoveKey then ConnectKey; other kinds take no passphrase.
    let remove = o.sign(
        StatementBody::RemoveKey {
            key_ref: r1.key_ref.clone(),
        },
        4,
    );
    assert!(i
        .apply(&r1, &remove, secret("new", None), tn(NOW))
        .await
        .is_err());
    assert!(i
        .apply(&r1, &remove, secret("", Some("pp")), tn(NOW))
        .await
        .is_err());
}

#[tokio::test]
async fn formats_42_1_replace_seals_the_new_passphrase() {
    let i = intake();
    let o = owner(1);
    let connect = i
        .connect(
            &o.sign(
                connect_body(Exchange::Okx, KeyIntake::Pasted, KeySpec::HmacSha256),
                1,
            ),
            secret("0123456789abcdef0123456789abcdef", Some("old")),
            tn(NOW),
        )
        .await
        .unwrap();
    let r1 = connect.file.record.clone();
    let replace = o.sign(
        StatementBody::ReplaceKey {
            key_ref: r1.key_ref.clone(),
            intake: r1.intake,
            key_spec: r1.key_spec,
            exchange_key_id: Some("XKEYID-2".into()),
        },
        2,
    );
    // OKX needs the passphrase of the replacement key.
    assert!(i.apply(&r1, &replace, None, tn(NOW + 1)).await.is_err());
    let p = i
        .apply(&r1, &replace, secret("", Some("new")), tn(NOW + 1))
        .await
        .unwrap();
    assert_ne!(p.prepared.file.record.passphrase, r1.passphrase);
    assert_eq!(
        i.kms.calls().last().map(String::as_str),
        Some("GenerateDataKey")
    );
}

// ------------------------------------------------------------------ checks

#[tokio::test]
async fn formats_39_4_check_names_the_version_and_key_id_it_checks() {
    let i = intake();
    let o = owner(1);
    let r1 = i
        .connect(
            &o.sign(
                connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
                1,
            ),
            None,
            tn(NOW),
        )
        .await
        .unwrap()
        .file
        .record
        .clone();
    let r1 = set_id!(i, o, r1, "XKEYID-1", 50);
    let v = i.check(&r1).await.unwrap();
    let req = i.exchange.requests.lock().unwrap()[0].clone();
    assert_eq!(
        &req.owner,
        o.id(),
        "the adapter records its KMS calls in the owner's stream"
    );
    assert_eq!(
        (
            req.checked_seq,
            req.exchange_key_id.as_str(),
            &req.key_ref,
            req.kms_key_arn.as_str()
        ),
        (2, "XKEYID-1", &r1.key_ref, ARN)
    );
    // box-main records the check (box-records signs it) and applies it.
    let check = key_check(&r1, v, NOW + 5);
    let p = i.apply_check(&r1, &check, tn(NOW + 5)).unwrap();
    assert_eq!(p.file.record.status, KeyStatus::Active);
    rulebook_accepts(Some(&r1), &p.file, &o.record).unwrap();
}

#[tokio::test]
async fn spec_exchange_key_check_failures() {
    let i = intake();
    let o = owner(1);
    let r1 = i
        .connect(
            &o.sign(
                connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
                1,
            ),
            None,
            tn(NOW),
        )
        .await
        .unwrap()
        .file
        .record
        .clone();
    let r1 = set_id!(i, o, r1, "XKEYID-1", 50);
    *i.exchange.check.lock().unwrap() = Err(ExchangeError::Rejected("-2015".into()));
    assert_eq!(
        i.check(&r1).await.unwrap_err(),
        IntakeError::Refused(StatementRefusal::ExchangeRejected {
            code: "-2015".into()
        })
    );
    *i.exchange.check.lock().unwrap() = Err(ExchangeError::Unavailable("timeout".into()));
    // FORMATS 55.2: an exchange outage, never reported as a KMS one.
    assert_eq!(
        i.check(&r1).await.unwrap_err().to_api(),
        Err(ApiErrorCode::ExchangeUnavailable)
    );
    // A removed key is not checked.
    let mut removed = r1.clone();
    removed.status = KeyStatus::Removed;
    assert_eq!(
        i.check(&removed).await.unwrap_err(),
        IntakeError::not_allowed()
    );
}

#[test]
fn spec_pasted_secrets_never_print() {
    let p = PastedSecret {
        secret: "0123456789abcdef".into(),
        passphrase: Some("pass".into()),
    };
    let printed = format!("{p:?}");
    assert!(
        !printed.contains("0123456789abcdef") && !printed.contains("pass\""),
        "{printed}"
    );
}

// ------------------------------------------------------------------ order of work (audit)

const HMAC_SECRET: &str = "0123456789abcdef0123456789abcdef";

fn okx_connect(o: &Owner) -> pb_formats::statement::SignedStatement {
    o.sign(
        connect_body(Exchange::Okx, KeyIntake::Pasted, KeySpec::HmacSha256),
        1,
    )
}

fn byo_connect(o: &Owner) -> pb_formats::statement::SignedStatement {
    o.sign(
        connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
        1,
    )
}

fn kms_ops(i: &ScriptedIntake) -> Vec<String> {
    timeline(i)
        .into_iter()
        .filter(|e| e.starts_with("kms:"))
        .collect()
}

fn preflights(i: &ScriptedIntake) -> usize {
    i.preflight.inner.calls.lock().unwrap().len()
}

fn malformed(e: &IntakeError, needle: &str) -> bool {
    matches!(e, IntakeError::Refused(StatementRefusal::Malformed { detail }) if detail.contains(needle))
}

#[tokio::test]
async fn formats_14_2_spec_preflight_first_then_every_kms_call_recorded_before_the_next() {
    // Pasted secret with a passphrase: the longest flow.
    let i = scripted();
    let o = owner(1);
    let _done = i
        .connect(&okx_connect(&o), secret(HMAC_SECRET, Some("pp")), tn(NOW))
        .await
        .unwrap();
    assert_eq!(
        timeline(&i),
        [
            "preflight",
            "log:IntakeStarted",
            "kms:CreateKey",
            "log:CreateKey",
            "kms:CheckExchangeKeyBeforeImport",
            "kms:GenerateDataKey",
            "log:GenerateDataKey",
            "kms:GetParametersForImport",
            "log:GetParametersForImport",
            "kms:ImportKeyMaterial",
            "log:ImportKeyMaterial",
            "kms:GenerateMac",
            "log:GenerateMac",
            "kms:CheckExchangeKey",
        ]
    );
    // Bring your own.
    let i = scripted();
    let _done = i.connect(&byo_connect(&o), None, tn(NOW)).await.unwrap();
    assert_eq!(
        timeline(&i),
        [
            "preflight",
            "log:IntakeStarted",
            "kms:CreateKey",
            "log:CreateKey",
            "kms:GetPublicKey", // read-only: no record (FORMATS 61.10)
            "kms:CheckExchangeKey",
        ]
    );
}

#[tokio::test]
async fn formats_14_2_a_kms_call_the_ledger_cannot_record_ends_the_flow_right_there() {
    let o = owner(1);
    let cases = [
        (KmsOp::CreateKey, true),
        (KmsOp::GetParametersForImport, true),
        (KmsOp::ImportKeyMaterial, true),
        (KmsOp::GenerateDataKey, true),
        (KmsOp::GenerateMac, true),
        (KmsOp::CreateKey, false),
    ];
    for (op, pasted) in cases {
        let mut i = scripted();
        i.log.fail_on = Some(op);
        let r = if pasted {
            i.connect(&okx_connect(&o), secret(HMAC_SECRET, Some("pp")), tn(NOW))
                .await
        } else {
            i.connect(&byo_connect(&o), None, tn(NOW)).await
        };
        assert_eq!(
            r.unwrap_err().to_api(),
            Err(ApiErrorCode::LedgerUnavailable),
            "{op:?}"
        );
        let t = timeline(&i);
        let at = t.iter().position(|e| *e == format!("log:{op:?}")).unwrap();
        // Nothing uses the call's result. A key whose CreateKey record failed holds nothing yet
        // and is deleted at once: its record may never land (security review N2).
        let after: &[&str] = if op == KmsOp::CreateKey {
            &["kms:ScheduleKeyDeletion", "log:ScheduleKeyDeletion"]
        } else {
            &[]
        };
        assert_eq!(&t[at + 1..], after, "{op:?}: {t:?}");
    }
}

#[tokio::test]
async fn formats_5_spec_a_failed_preflight_means_no_kms_call_for_pasted_and_passphrase_intake() {
    let o = owner(1);
    let coinbase = o.sign(
        connect_body(Exchange::Coinbase, KeyIntake::Pasted, KeySpec::EcdsaP256),
        1,
    );
    for refusal in [
        PreflightError::Refused(StatementRefusal::StatementExpired),
        PreflightError::Unavailable("S3 down".into()),
    ] {
        for (signed, pasted) in [
            (okx_connect(&o), secret(HMAC_SECRET, Some("pp"))),
            (coinbase.clone(), secret(&p256_pkcs8().1, None)),
        ] {
            let i = scripted();
            *i.preflight.inner.refuse.lock().unwrap() = Some(refusal.clone());
            let e = i.connect(&signed, pasted, tn(NOW)).await.unwrap_err();
            match &refusal {
                PreflightError::Refused(r) => assert_eq!(e, IntakeError::Refused(r.clone())),
                PreflightError::Unavailable(_) => {
                    assert_eq!(e.to_api(), Err(ApiErrorCode::S3Unavailable))
                }
            }
            assert_eq!(timeline(&i), ["preflight"], "no KMS call");
        }
    }
}

#[tokio::test]
async fn spec_exchange_keys_bring_your_own_hmac_is_refused_before_preflight_and_kms() {
    let mut i = scripted();
    i.exchange.profile = Some(ExchangeProfile {
        bring_your_own: vec![KeySpec::HmacSha256],
        pasted: vec![],
        passphrase: Passphrase::None,
    });
    let o = owner(1);
    let signed = o.sign(
        connect_body(
            Exchange::Binance,
            KeyIntake::BringYourOwn,
            KeySpec::HmacSha256,
        ),
        1,
    );
    let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
    assert!(malformed(&e, "asymmetric"), "{e:?}");
    assert!(timeline(&i).is_empty());
}

/// SUSPECTED BUG (src/intake.rs `connect`): the blank `exchange_key_id` check lives in
/// `connect_record`, which runs after the pre-flight and all KMS work. Such a statement creates
/// (and for pasted intake fills) a KMS key that no key record will ever name. That key can't be
/// removed (no record, so no RemoveKey) or deleted (FORMATS 15.4: no key deletion). The crate's
/// own order says cheap checks come before the pre-flight and KMS.
#[tokio::test]
async fn spec_exchange_keys_a_blank_exchange_key_id_is_refused_before_preflight_and_kms() {
    let o = owner(1);
    for (exchange, intake, spec, pasted) in [
        (
            Exchange::Binance,
            KeyIntake::BringYourOwn,
            KeySpec::Ed25519,
            None,
        ),
        (
            Exchange::Binance,
            KeyIntake::Pasted,
            KeySpec::HmacSha256,
            secret(HMAC_SECRET, None),
        ),
    ] {
        let i = scripted();
        let mut body = connect_body(exchange, intake, spec);
        if let StatementBody::ConnectKey {
            exchange_key_id, ..
        } = &mut body
        {
            *exchange_key_id = Some("  ".into());
        }
        let e = i
            .connect(&o.sign(body, 1), pasted, tn(NOW))
            .await
            .unwrap_err();
        assert!(malformed(&e, "exchange_key_id"), "{intake:?}: {e:?}");
        assert!(
            kms_ops(&i).is_empty() && preflights(&i) == 0,
            "{intake:?}: a statement that can never be recorded reached {:?}",
            timeline(&i)
        );
    }
}

// ------------------------------------------------------------------ passphrases (42.1)

#[tokio::test]
async fn formats_42_1_passphrase_must_be_non_empty_and_at_most_max_passphrase_len() {
    let o = owner(1);
    for pp in [String::new(), "p".repeat(MAX_PASSPHRASE_LEN + 1)] {
        let i = scripted();
        let e = i
            .connect(
                &okx_connect(&o),
                secret(HMAC_SECRET, Some(pp.as_str())),
                tn(NOW),
            )
            .await
            .unwrap_err();
        assert!(malformed(&e, "passphrase"), "len {}: {e:?}", pp.len());
        assert!(timeline(&i).is_empty(), "len {}: checked first", pp.len());
    }
    // Exactly MAX_PASSPHRASE_LEN is taken, and sealed whole.
    let i = scripted();
    let pp = "p".repeat(MAX_PASSPHRASE_LEN);
    let p = i
        .connect(
            &okx_connect(&o),
            secret(HMAC_SECRET, Some(pp.as_str())),
            tn(NOW),
        )
        .await
        .unwrap();
    let sealed = p.file.record.passphrase.clone().unwrap();
    let dk = i.kms.inner.data_keys.lock().unwrap()[0].0;
    assert_eq!(
        open_sealed(&dk, &sealed, &passphrase_context(&p.file.record.key_ref)).as_deref(),
        Some(pp.as_bytes())
    );
}

#[tokio::test]
async fn formats_42_1_bring_your_own_seals_the_passphrase_and_returns_the_public_half() {
    let profile = ExchangeProfile {
        bring_your_own: vec![KeySpec::Ed25519],
        pasted: vec![],
        passphrase: Passphrase::Required,
    };
    let o = owner(1);
    // Without the passphrase: refused before any work.
    let mut i = scripted();
    i.exchange.profile = Some(profile.clone());
    let e = i
        .connect(&byo_connect(&o), None, tn(NOW))
        .await
        .unwrap_err();
    assert!(malformed(&e, "passphrase"), "{e:?}");
    assert!(timeline(&i).is_empty());
    // With it: an empty secret plus the passphrase (SubmitStatement.pasted).
    let mut i = scripted();
    i.exchange.profile = Some(profile);
    let p = i
        .connect(&byo_connect(&o), secret("", Some("byo pass")), tn(NOW))
        .await
        .unwrap();
    assert_eq!(
        kms_ops(&i),
        [
            "kms:CreateKey",
            "kms:GenerateDataKey",
            "kms:GetPublicKey",
            "kms:CheckExchangeKey"
        ]
    );
    assert!(!i.kms.inner.created.lock().unwrap()[0].external);
    assert_eq!(p.public_key, Some(B64u::encode(b"spki-der")));
    let r = &p.file.record;
    let sealed = r.passphrase.clone().expect("sealed passphrase");
    assert_eq!(sealed.context, passphrase_context(&r.key_ref));
    let dk = i.kms.inner.data_keys.lock().unwrap()[0].0;
    assert_eq!(
        open_sealed(&dk, &sealed, &sealed.context).as_deref(),
        Some(&b"byo pass"[..])
    );
    rulebook_accepts(None, &p.file, &o.record).unwrap();
}

#[tokio::test]
async fn formats_42_1_a_passphrase_data_key_that_is_unusable_or_unavailable_is_a_kms_outage() {
    let o = owner(1);
    // Not 256 bits.
    let mut i = scripted();
    i.kms.data_key_len = Some(16);
    let e = i
        .connect(&okx_connect(&o), secret(HMAC_SECRET, Some("pp")), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable), "{e:?}");
    // KMS down at GenerateDataKey.
    let i = scripted();
    i.kms
        .inner
        .fail_on("GenerateDataKey", KmsError::unavailable("timeout"));
    let e = i
        .connect(&okx_connect(&o), secret(HMAC_SECRET, Some("pp")), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable), "{e:?}");
    // It may have reached KMS: recorded, with no request id (FORMATS 61.13).
    assert_eq!(
        timeline(&i).last().map(String::as_str),
        Some("log:GenerateDataKey")
    );
}

// ------------------------------------------------------------------ import (42.2)

#[tokio::test]
async fn spec_exchange_keys_a_pasted_secret_over_max_pasted_len_is_refused_first() {
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Coinbase, KeyIntake::Pasted, KeySpec::EcdsaP256),
        1,
    );
    let i = scripted();
    let too_long = "k".repeat(MAX_PASTED_LEN + 1);
    let e = i
        .connect(&signed, secret(&too_long, None), tn(NOW))
        .await
        .unwrap_err();
    assert!(malformed(&e, "secret"), "{e:?}");
    assert!(timeline(&i).is_empty());
}

#[tokio::test]
async fn formats_42_2_hmac_material_beyond_rsa_oaep_capacity_is_malformed_and_never_imported() {
    // RSAES_OAEP_SHA_256 under RSA-4096 carries at most 512 - 2*32 - 2 = 446 bytes.
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Binance, KeyIntake::Pasted, KeySpec::HmacSha256),
        1,
    );
    let i = scripted();
    let fits = "h".repeat(446);
    let _done = i
        .connect(&signed, secret(&fits, None), tn(NOW))
        .await
        .unwrap();
    assert_eq!(i.kms.inner.imported.lock().unwrap()[0].1, fits.as_bytes());
    let i = scripted();
    let e = i
        .connect(&signed, secret(&"h".repeat(447), None), tn(NOW))
        .await
        .unwrap_err();
    assert!(malformed(&e, "does not fit"), "{e:?}");
    assert!(
        !kms_ops(&i).contains(&"kms:ImportKeyMaterial".to_string()),
        "{:?}",
        timeline(&i)
    );
}

#[tokio::test]
async fn formats_42_2_a_wrapping_key_that_is_not_rsa_4096_is_a_kms_outage_and_nothing_is_imported()
{
    let o = owner(1);
    let rsa2048_spki = rsa2048().public_key().as_der().unwrap().as_ref().to_vec();
    for spki in [rsa2048_spki, b"not a SubjectPublicKeyInfo".to_vec(), vec![]] {
        let mut i = scripted();
        i.kms.wrapping_spki = Some(spki.clone());
        let e = i
            .connect(&okx_connect(&o), secret(HMAC_SECRET, Some("pp")), tn(NOW))
            .await
            .unwrap_err();
        assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable), "{e:?}");
        assert_eq!(
            timeline(&i).last().map(String::as_str),
            Some("log:GetParametersForImport"),
            "spki of {} bytes: stops before ImportKeyMaterial",
            spki.len()
        );
    }
}

#[tokio::test]
async fn formats_23_3_71_1_kms_failures_after_create_are_503_and_a_create_refusal_is_internal() {
    let o = owner(1);
    // GetParametersForImport down: no import.
    let i = scripted();
    i.kms
        .inner
        .fail_on("GetParametersForImport", KmsError::unavailable("timeout"));
    let e = i
        .connect(&okx_connect(&o), secret(HMAC_SECRET, Some("pp")), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable));
    assert_eq!(
        timeline(&i).last().map(String::as_str),
        Some("log:GetParametersForImport"),
        "a timeout may have reached KMS: recorded (61.13), then nothing"
    );
    // GetPublicKey down: no public half, no record.
    let i = scripted();
    i.kms
        .inner
        .fail_on("GetPublicKey", KmsError::unavailable("timeout"));
    let e = i
        .connect(&byo_connect(&o), None, tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable));
    assert!(
        !timeline(&i).iter().any(|e| e == "log:GetPublicKey"),
        "61.10: not recorded, failed or not"
    );
    // CreateKey refused (71.1): the box's fault, never the user's. Internal (an alarm), recorded with
    // AWS's request id and no key (55.1).
    let i = scripted();
    i.kms.inner.fail_on(
        "CreateKey",
        KmsError::refused("LimitExceededException").with_request_id(aws_req(9)),
    );
    let e = i
        .connect(&byo_connect(&o), None, tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal));
    assert_eq!(
        timeline(&i),
        [
            "preflight",
            "log:IntakeStarted",
            "kms:CreateKey",
            "log:CreateKey"
        ]
    );
    let rec = i.log.inner.recs()[0].clone();
    assert_eq!(
        (rec.aws_request_id.as_str(), rec.kms_key_arn, rec.key_ref),
        (aws_req(9).as_str(), None, None)
    );
}

/// SUSPECTED BUG (src/lib.rs `MAX_PASTED_LEN` vs src/intake.rs `importable_asymmetric` and
/// src/wrap.rs `MAX_ASYMMETRIC_MATERIAL`): the crate offers pasted RSA-2048/4096 import with an
/// 8 KiB material bound ("PKCS#8 of an RSA-4096 key is about 2.4 KiB"). But `connect` refuses any
/// pasted secret over 512 bytes before key material is derived, and PKCS#8 DER of RSA-2048 alone
/// is about 1.2 KiB (more in any text encoding). So FORMATS 42.2 pasted RSA can never be imported,
/// and the user is told "pasted intake needs the secret".
#[tokio::test]
async fn formats_42_2_a_pasted_rsa_2048_pkcs8_private_key_is_imported() {
    let mut i = scripted();
    i.exchange.profile = Some(ExchangeProfile {
        bring_your_own: vec![],
        pasted: vec![KeySpec::Rsa2048],
        passphrase: Passphrase::None,
    });
    i.exchange.b64_pkcs8 = true;
    let pkcs8 = rsa2048().as_der().unwrap().as_ref().to_vec();
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Coinbase, KeyIntake::Pasted, KeySpec::Rsa2048),
        1,
    );
    let r = i
        .connect(&signed, secret(&B64u::encode(&pkcs8).0, None), tn(NOW))
        .await;
    assert!(
        r.is_ok(),
        "a {}-byte PKCS#8 RSA-2048 key ({} chars pasted) was refused: {r:?}",
        pkcs8.len(),
        B64u::encode(&pkcs8).0.len()
    );
    assert_eq!(
        i.kms.inner.params.lock().unwrap()[0].1,
        WrappingAlgorithm::RsaAesKeyWrapSha256
    );
    assert_eq!(i.kms.inner.imported.lock().unwrap()[0].1, pkcs8);
}

// ------------------------------------------------------------------ apply (audit)

async fn connected(i: &ScriptedIntake, o: &Owner, okx: bool) -> KeyRecord {
    let p = if okx {
        i.connect(&okx_connect(o), secret(HMAC_SECRET, Some("old")), tn(NOW))
            .await
    } else {
        let r = i
            .connect(&byo_connect(o), None, tn(NOW))
            .await
            .unwrap()
            .file
            .record
            .clone();
        return set_id!(i, o, r, "XKEYID-1", 60);
    };
    p.unwrap().file.record.clone()
}

fn replace_of(o: &Owner, r: &KeyRecord, nonce: u8) -> pb_formats::statement::SignedStatement {
    o.sign(
        StatementBody::ReplaceKey {
            key_ref: r.key_ref.clone(),
            intake: r.intake,
            key_spec: r.key_spec,
            // §71.125: a bring-your-own replace names no id (it awaits a new one).
            exchange_key_id: (r.intake == KeyIntake::Pasted).then(|| "XKEYID-2".into()),
        },
        nonce,
    )
}

#[tokio::test]
async fn formats_42_1_replace_without_an_exchange_passphrase_seals_nothing_and_calls_no_kms() {
    let i = scripted();
    let o = owner(1);
    let r1 = connected(&i, &o, false).await;
    let replace = replace_of(&o, &r1, 2);
    // Binance keys have no passphrase: one is refused, before the pre-flight.
    let before = timeline(&i).len();
    let e = i
        .apply(&r1, &replace, secret("", Some("pp")), tn(NOW + 1))
        .await
        .unwrap_err();
    assert!(malformed(&e, "no passphrase"), "{e:?}");
    assert_eq!(timeline(&i).len(), before);
    let p = i.apply(&r1, &replace, None, tn(NOW + 1)).await.unwrap();
    assert_eq!(timeline(&i)[before..], ["preflight"], "no KMS work");
    let r2 = &p.prepared.file.record;
    assert_eq!(
        (r2.exchange_key_id.as_deref(), &r2.status, &r2.passphrase),
        (None, &KeyStatus::AwaitingKeyId, &None)
    );
    rulebook_accepts(Some(&r1), &p.prepared.file, &o.record).unwrap();
}

#[tokio::test]
async fn formats_42_1_replace_with_a_required_passphrase_seals_it_for_this_key_after_preflight() {
    let o = owner(1);
    let i = scripted();
    let r1 = connected(&i, &o, true).await;
    let replace = replace_of(&o, &r1, 2);
    let before = timeline(&i).len();
    // An empty passphrase is refused before the pre-flight.
    let e = i
        .apply(&r1, &replace, secret("", Some("")), tn(NOW + 1))
        .await
        .unwrap_err();
    assert!(malformed(&e, "passphrase"), "{e:?}");
    assert_eq!(timeline(&i).len(), before);
    // A failed pre-flight makes no data key.
    *i.preflight.inner.refuse.lock().unwrap() =
        Some(PreflightError::Refused(StatementRefusal::BadSignature));
    let e = i
        .apply(&r1, &replace, secret("", Some("new")), tn(NOW + 1))
        .await
        .unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::BadSignature));
    assert_eq!(timeline(&i)[before..], ["preflight"]);
    // Passing: pre-flight, then GenerateDataKey for this key_ref, recorded.
    *i.preflight.inner.refuse.lock().unwrap() = None;
    let before = timeline(&i).len();
    let p = i
        .apply(&r1, &replace, secret("", Some("new")), tn(NOW + 1))
        .await
        .unwrap();
    assert_eq!(
        timeline(&i)[before..],
        ["preflight", "kms:GenerateDataKey", "log:GenerateDataKey"]
    );
    let (dk, ctx) = i
        .kms
        .inner
        .data_keys
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert_eq!(ctx, kms_context(&r1.key_ref));
    let r2 = &p.prepared.file.record;
    let sealed = r2.passphrase.clone().unwrap();
    assert_eq!(
        open_sealed(&dk, &sealed, &passphrase_context(&r1.key_ref)).as_deref(),
        Some(&b"new"[..])
    );
    assert_eq!(
        (r2.seq, r2.exchange_key_id.as_deref().unwrap(), &r2.status),
        (2, "XKEYID-2", &KeyStatus::PendingVerification)
    );
}

#[tokio::test]
async fn formats_17_1_apply_refusals_name_their_reason_and_cost_no_preflight() {
    let i = scripted();
    let o = owner(1);
    let r1 = connected(&i, &o, false).await;
    let remove = o.sign(
        StatementBody::RemoveKey {
            key_ref: r1.key_ref.clone(),
        },
        2,
    );
    let before = timeline(&i).len();
    let e = i
        .apply(&r1, &remove, secret("new secret", None), tn(NOW))
        .await
        .unwrap_err();
    assert!(malformed(&e, "RemoveKey then ConnectKey"), "{e:?}");
    let e = i
        .apply(&r1, &remove, secret("", Some("pp")), tn(NOW))
        .await
        .unwrap_err();
    assert!(malformed(&e, "only ConnectKey and ReplaceKey"), "{e:?}");
    // A transition that does not fit the record (another key) is refused before the pre-flight.
    let other = o.sign(
        StatementBody::RemoveKey {
            key_ref: Hash32("ab".repeat(32)),
        },
        3,
    );
    assert_eq!(
        i.apply(&r1, &other, None, tn(NOW)).await.unwrap_err(),
        IntakeError::not_allowed()
    );
    assert_eq!(timeline(&i).len(), before, "no pre-flight, no KMS");
}

#[tokio::test]
async fn formats_14_2_replace_seal_failures_are_503_and_build_nothing() {
    let o = owner(1);
    let mut i = scripted();
    let r1 = connected(&i, &o, true).await;
    let replace = replace_of(&o, &r1, 2);
    i.log.fail_on = Some(KmsOp::GenerateDataKey);
    let e = i
        .apply(&r1, &replace, secret("", Some("new")), tn(NOW + 1))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::LedgerUnavailable));
    // 67.16: nothing was written, so the claim is given back.
    assert!(i.replay.taken.lock().unwrap().is_empty());
    assert_eq!(i.replay.released.lock().unwrap().len(), 1);
    i.log.fail_on = None;
    i.kms
        .inner
        .fail_on("GenerateDataKey", KmsError::unavailable("timeout"));
    let e = i
        .apply(&r1, &replace, secret("", Some("new")), tn(NOW + 1))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable));
    assert!(i.replay.taken.lock().unwrap().is_empty());
    assert_eq!(i.replay.released.lock().unwrap().len(), 2);
    // So the same statement goes through once KMS answers.
    *i.kms.inner.fail.lock().unwrap() = None;
    let _applied = i
        .apply(&r1, &replace, secret("", Some("new")), tn(NOW + 2))
        .await
        .unwrap();
}

// ------------------------------------------------------------------ checks (audit)

#[tokio::test]
async fn formats_39_4_a_check_after_replace_names_the_new_seq_and_exchange_key_id() {
    let i = scripted();
    let o = owner(1);
    let r1 = connected(&i, &o, false).await;
    let r2 = i
        .apply(&r1, &replace_of(&o, &r1, 2), None, tn(NOW + 1))
        .await
        .unwrap()
        .prepared
        .file
        .record
        .clone();
    let r2 = set_id!(i, o, r2, "XKEYID-2", 61);
    // The exchange answers after the replace (a check dated before it would be refused).
    *i.exchange.inner.check.lock().unwrap() = Ok(good_verification(NOW + 5));
    let v = i.check(&r2).await.unwrap();
    let req = i.exchange.inner.requests.lock().unwrap()[0].clone();
    assert_eq!(
        (
            req.checked_seq,
            req.exchange_key_id.as_str(),
            &req.key_ref,
            req.exchange,
            req.key_spec
        ),
        (
            4,
            "XKEYID-2",
            &r1.key_ref,
            Exchange::Binance,
            KeySpec::Ed25519
        )
    );
    let p = i
        .apply_check(&r2, &key_check(&r2, v, NOW + 5), tn(NOW + 5))
        .unwrap();
    assert_eq!(p.file.record.status, KeyStatus::Active);
    rulebook_accepts(Some(&r2), &p.file, &o.record).unwrap();
}

#[tokio::test]
async fn spec_exchange_keys_a_removed_key_is_not_checked_and_the_exchange_is_not_asked() {
    let i = scripted();
    let o = owner(1);
    let r1 = connected(&i, &o, false).await;
    let remove = o.sign(
        StatementBody::RemoveKey {
            key_ref: r1.key_ref.clone(),
        },
        2,
    );
    let removed = i
        .apply(&r1, &remove, None, tn(NOW + 1))
        .await
        .unwrap()
        .prepared
        .file
        .record
        .clone();
    assert_eq!(removed.status, KeyStatus::Removed);
    assert_eq!(
        i.check(&removed).await.unwrap_err(),
        IntakeError::not_allowed()
    );
    assert!(i.exchange.inner.requests.lock().unwrap().is_empty());
}

// ------------------------------------------------------------------ wrap (42.2)

#[test]
fn formats_42_2_wrap_refuses_a_malformed_or_non_rsa_4096_wrapping_key() {
    let good = wrapping_spki();
    let rsa2048_spki = rsa2048().public_key().as_der().unwrap().as_ref().to_vec();
    for alg in [
        WrappingAlgorithm::RsaesOaepSha256,
        WrappingAlgorithm::RsaAesKeyWrapSha256,
    ] {
        for (spki, what) in [
            (rsa2048_spki.clone(), "RSA-2048"),
            (vec![], "empty"),
            (b"garbage".to_vec(), "garbage"),
            (good[..good.len() - 1].to_vec(), "truncated"),
        ] {
            assert_eq!(
                wrap_for_import(alg, &spki, b"material"),
                Err(WrapError::BadWrappingKey),
                "{alg:?} {what}"
            );
        }
    }
}

#[test]
fn formats_42_2_rsaes_oaep_sha_256_takes_1_to_446_bytes() {
    let spki = wrapping_spki();
    let alg = WrappingAlgorithm::RsaesOaepSha256;
    assert_eq!(
        wrap_for_import(alg, &spki, b""),
        Err(WrapError::BadMaterial)
    );
    assert_eq!(
        wrap_for_import(alg, &spki, &[1; 447]),
        Err(WrapError::BadMaterial)
    );
    for len in [1, 32, 446] {
        let m: Vec<u8> = (0..len).map(|n| n as u8).collect();
        let w = wrap_for_import(alg, &spki, &m).unwrap();
        assert_eq!(w.len(), 512, "one RSA-4096 block");
        assert_eq!(unwrap(alg, &w), m, "len {len}");
    }
}

#[test]
fn formats_42_2_rsa_aes_key_wrap_takes_1_byte_to_8_kib() {
    let spki = wrapping_spki();
    let alg = WrappingAlgorithm::RsaAesKeyWrapSha256;
    assert_eq!(
        wrap_for_import(alg, &spki, b""),
        Err(WrapError::BadMaterial)
    );
    assert_eq!(
        wrap_for_import(alg, &spki, &[1u8; 8 * 1024 + 1]),
        Err(WrapError::BadMaterial)
    );
    for len in [1usize, 100, 8 * 1024] {
        let m: Vec<u8> = (0..len).map(|n| (n % 251) as u8).collect();
        let w = wrap_for_import(alg, &spki, &m).unwrap();
        // RSA-OAEP of the AES key, then RFC 5649 (padded to 8 bytes, plus an 8-byte block).
        assert_eq!(w.len(), 512 + len.div_ceil(8) * 8 + 8, "len {len}");
        assert_eq!(unwrap(alg, &w), m, "len {len}");
    }
}

#[test]
fn formats_42_2_rsa_aes_key_wrap_uses_a_fresh_aes_key_every_time() {
    let spki = wrapping_spki();
    let alg = WrappingAlgorithm::RsaAesKeyWrapSha256;
    let m = b"the same PKCS#8 bytes".to_vec();
    let a = wrap_for_import(alg, &spki, &m).unwrap();
    let b = wrap_for_import(alg, &spki, &m).unwrap();
    assert_ne!(a[512..], b[512..], "same AES key used twice");
    assert_eq!((unwrap(alg, &a), unwrap(alg, &b)), (m.clone(), m));
}

// ------------------------------------------------------------------ seal (42.1)

fn data_key(len: usize) -> PassphraseDataKey {
    PassphraseDataKey {
        plaintext: Zeroizing::new(vec![9; len]),
        encrypted_data_key: b"edk-bytes".to_vec(),
        kms_key_arn: "arn:aws:kms:eu-central-1:111122223333:key/passphrase".into(),
    }
}

#[test]
fn formats_42_1_seal_refuses_a_data_key_that_is_not_256_bits() {
    let key_ref = Hash32::of(ARN.as_bytes());
    for len in [0, 16, 31, 33, 64] {
        assert_eq!(
            seal_passphrase(&data_key(len), &key_ref, b"pp"),
            Err(SealError),
            "len {len}"
        );
    }
}

#[test]
fn formats_42_1_seal_takes_a_fresh_96_bit_nonce_every_time() {
    let key_ref = Hash32::of(ARN.as_bytes());
    let dk = data_key(32);
    let mut nonces = BTreeSet::new();
    let mut cts = BTreeSet::new();
    for _ in 0..64 {
        let s = seal_passphrase(&dk, &key_ref, b"same passphrase").unwrap();
        assert_eq!(s.nonce.decode().unwrap().len(), 12);
        nonces.insert(s.nonce.0);
        cts.insert(s.ciphertext.0);
    }
    assert_eq!((nonces.len(), cts.len()), (64, 64), "a nonce was reused");
}

#[test]
fn formats_42_1_a_sealed_passphrase_opens_only_in_its_own_key_ref_context() {
    let a = Hash32::of(ARN.as_bytes());
    let b = Hash32::of(b"arn:aws:kms:eu-central-1:111122223333:key/another");
    let dk = data_key(32);
    let s = seal_passphrase(&dk, &a, b"okx passphrase").unwrap();
    assert_eq!(
        (
            s.alg.as_str(),
            s.kms_key_arn.as_str(),
            &s.encrypted_data_key
        ),
        (
            "AES-256-GCM",
            dk.kms_key_arn.as_str(),
            &B64u::encode(b"edk-bytes")
        )
    );
    assert_eq!(s.context, passphrase_context(&a));
    assert_eq!(s.ciphertext.decode().unwrap().len(), 14 + 16, "GCM tag");
    assert_eq!(
        open_sealed(&dk.plaintext, &s, &passphrase_context(&a)).as_deref(),
        Some(&b"okx passphrase"[..])
    );
    // Another key's context, another kind, another data key, or a flipped bit: nothing opens.
    assert_eq!(
        open_sealed(&dk.plaintext, &s, &passphrase_context(&b)),
        None
    );
    let other_kind = pb_formats::envelope::PassphraseContext {
        kind: "rulebook".into(),
        key_ref: a.clone(),
    };
    assert_eq!(open_sealed(&dk.plaintext, &s, &other_kind), None);
    assert_eq!(open_sealed(&[8; 32], &s, &passphrase_context(&a)), None);
    let mut flipped = s.clone();
    let mut ct = s.ciphertext.decode().unwrap();
    ct[0] ^= 1;
    flipped.ciphertext = B64u::encode(&ct);
    assert_eq!(
        open_sealed(&dk.plaintext, &flipped, &passphrase_context(&a)),
        None
    );
    // The KMS EncryptionContext names the same key.
    assert_eq!(
        kms_context(&a),
        vec![
            ("pb:kind".to_string(), "passphrase".to_string()),
            ("pb:key_ref".to_string(), a.0.clone())
        ]
    );
}

// ------------------------------------------------------------------ KMS names

#[test]
fn formats_42_2_spec_kms_key_specs_and_wrapping_algorithms_use_awss_names() {
    let table = [
        (KeySpec::Ed25519, "ECC_NIST_EDWARDS25519", "SIGN_VERIFY"),
        (KeySpec::EcdsaP256, "ECC_NIST_P256", "SIGN_VERIFY"),
        (KeySpec::Rsa2048, "RSA_2048", "SIGN_VERIFY"),
        (KeySpec::Rsa4096, "RSA_4096", "SIGN_VERIFY"),
        (KeySpec::HmacSha256, "HMAC_256", "GENERATE_VERIFY_MAC"),
        (KeySpec::HmacSha512, "HMAC_512", "GENERATE_VERIFY_MAC"),
    ];
    for (spec, name, usage) in table {
        let k = KmsKeySpec::for_key_spec(spec);
        assert_eq!((k.aws_name(), k.aws_usage()), (name, usage), "{spec:?}");
    }
    assert_eq!(
        WrappingAlgorithm::RsaesOaepSha256.aws_name(),
        "RSAES_OAEP_SHA_256"
    );
    assert_eq!(
        WrappingAlgorithm::RsaAesKeyWrapSha256.aws_name(),
        "RSA_AES_KEY_WRAP_SHA_256"
    );
}

// ------------------------------------------------------------------ FORMATS 52 and the security review

#[tokio::test]
async fn formats_52_2_a_pasted_secret_is_checked_with_the_exchange_before_any_key_exists() {
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Okx, KeyIntake::Pasted, KeySpec::HmacSha256),
        1,
    );
    // The adapter gets the in-enclave material and the passphrase.
    let i = intake();
    let _done = i
        .connect(
            &signed,
            secret("0123456789abcdef0123456789abcdef", Some("pp")),
            tn(NOW),
        )
        .await
        .unwrap();
    let (req, material, pp) = i.exchange.pasted_requests.lock().unwrap()[0].clone();
    assert_eq!(
        (req.exchange, req.exchange_key_id.as_str(), req.key_spec),
        (Exchange::Okx, "XKEYID-1", KeySpec::HmacSha256)
    );
    assert_eq!(
        (material.as_slice(), pp.as_deref()),
        (b"0123456789abcdef0123456789abcdef".as_slice(), Some("pp"))
    );
    // A secret that can withdraw, or isn't locked to the door, never creates a key.
    for v in [
        pb_formats::keys::KeyVerification {
            source_ip_refused: false,
            withdrawals_disabled: false,
            ..good_verification(NOW)
        },
        pb_formats::keys::KeyVerification {
            source_ip_refused: false,
            ip_locked_to: vec!["198.51.100.1".into()],
            ..good_verification(NOW)
        },
    ] {
        let i = intake();
        *i.exchange.pasted_check.lock().unwrap() = Ok(v);
        let e = i
            .connect(
                &signed,
                secret("0123456789abcdef0123456789abcdef", Some("pp")),
                tn(NOW),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                e,
                IntakeError::Refused(StatementRefusal::KeyCheckFailed { .. })
            ),
            "{e:?}"
        );
        assert!(i.kms.calls().is_empty() && i.log.started.lock().unwrap().is_empty());
    }
    // The exchange rejecting the secret, or being down, also creates nothing.
    let i = intake();
    *i.exchange.pasted_check.lock().unwrap() = Err(ExchangeError::Rejected("50113".into()));
    assert_eq!(
        i.connect(
            &signed,
            secret("0123456789abcdef0123456789abcdef", Some("pp")),
            tn(NOW)
        )
        .await
        .unwrap_err(),
        IntakeError::Refused(StatementRefusal::ExchangeRejected {
            code: "50113".into()
        })
    );
    assert!(i.kms.calls().is_empty());
}

#[tokio::test]
async fn formats_52_1_a_resubmitted_statement_resumes_on_the_same_kms_key() {
    let i = intake();
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
        1,
    );
    let first = i.connect(&signed, None, tn(NOW)).await.unwrap();
    // Until box-main has finished writing the first file, the statement stays busy (review N1).
    let e = i.connect(&signed, None, tn(NOW + 500)).await.unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::Busy));
    let first_arn = first.file.record.kms_key_arn.clone();
    drop(first);
    // Retry after a lost reply, a double submit, a replay: no second key.
    let again = i.connect(&signed, None, tn(NOW + 1000)).await.unwrap();
    assert_eq!(again.file.record.kms_key_arn, first_arn);
    assert_eq!(
        i.kms.calls().iter().filter(|c| *c == "CreateKey").count(),
        1
    );
    assert_eq!(i.log.started.lock().unwrap().len(), 1, "claimed once");
    // An attempt for the same statement already in flight is told to retry later.
    let i = intake();
    i.guard
        .busy
        .lock()
        .unwrap()
        .insert(signed.statement.hash().unwrap());
    let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::Busy));
    assert!(i.kms.calls().is_empty());
}

#[tokio::test]
async fn formats_52_3_one_unverified_bring_your_own_key_per_identity() {
    let i = intake();
    let o = owner(1);
    i.guard.byo_pending.lock().unwrap().insert(o.id().clone());
    let signed = o.sign(
        connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
        1,
    );
    assert_eq!(
        i.connect(&signed, None, tn(NOW)).await.unwrap_err(),
        IntakeError::Refused(StatementRefusal::KeyPending), // FORMATS 70.3
    );
    assert!(i.kms.calls().is_empty() && i.log.started.lock().unwrap().is_empty());
    assert_eq!(i.guard.begins.lock().unwrap()[0].1, KeyIntake::BringYourOwn);
}

#[tokio::test]
async fn formats_52_4_a_key_kms_refused_for_good_is_retired_and_failed_calls_are_recorded() {
    let i = intake();
    i.kms.fail_on(
        "ImportKeyMaterial",
        KmsError::refused("IncorrectKeyMaterialException").with_request_id(aws_req(1)),
    );
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Binance, KeyIntake::Pasted, KeySpec::HmacSha256),
        1,
    );
    let e = i
        .connect(
            &signed,
            secret("0123456789abcdef0123456789abcdef", None),
            tn(NOW),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            IntakeError::Refused(StatementRefusal::KeyCheckFailed { .. })
        ),
        "{e:?}"
    );
    let recs = i.log.records.lock().unwrap().clone();
    // The failed import reached AWS, so it is recorded with AWS's request id (FORMATS 8, 52.5).
    assert!(
        recs.iter()
            .any(|r| r.0 == KmsOp::ImportKeyMaterial && r.2 == aws_req(1)),
        "{recs:?}"
    );
    // The key will never hold the secret: scheduled for deletion, and that call recorded too.
    assert_eq!(i.kms.deleted.lock().unwrap().as_slice(), &[ARN.to_string()]);
    assert_eq!(recs.last().map(|r| r.0), Some(KmsOp::ScheduleKeyDeletion));
    // A transient outage keeps the key for a resume instead.
    let i = intake();
    i.kms
        .fail_on("ImportKeyMaterial", KmsError::unavailable("timeout"));
    assert_eq!(
        i.connect(
            &signed,
            secret("0123456789abcdef0123456789abcdef", None),
            tn(NOW)
        )
        .await
        .unwrap_err()
        .to_api(),
        Err(ApiErrorCode::KmsUnavailable)
    );
    assert!(i.kms.deleted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn formats_52_4_retire_abandoned_schedules_deletion_and_records_it() {
    let i = intake();
    let o = owner(1);
    let h = Hash32::of(b"the ConnectKey statement");
    made_for(&i, &h);
    i.retire_abandoned(ARN, &h).await.unwrap();
    assert_eq!(i.kms.deleted.lock().unwrap().as_slice(), &[ARN.to_string()]);
    let rec = i.log.records.lock().unwrap()[0].clone();
    assert_eq!(
        (rec.0, rec.1),
        (KmsOp::ScheduleKeyDeletion, Some(Hash32::of(ARN.as_bytes())))
    );
    assert_eq!(
        i.log.statements.lock().unwrap().as_slice(),
        &[Some(h.clone())]
    );
    // In the claimant's stream, under the statement's claim.
    assert_eq!(rec.3, *o.id());
    // The statement is retired: it never resumes onto the key pending deletion.
    assert!(i.guard.retired.lock().unwrap().contains(&h));
}

#[tokio::test]
async fn spec_exchange_keys_adapter_errors_never_echo_the_secret() {
    let i = intake();
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Binance, KeyIntake::Pasted, KeySpec::HmacSha256),
        1,
    );
    // FakeExchange's error text echoes the input, as real decoders do.
    let e = i
        .connect(&signed, secret("unusable", None), tn(NOW))
        .await
        .unwrap_err();
    assert!(!format!("{e} {e:?}").contains("unusable"), "{e:?}");
    assert!(i.kms.calls().is_empty());
}

#[tokio::test]
async fn formats_41_exchange_key_ids_are_printable_ascii_without_spaces() {
    let o = owner(1);
    for bad in [
        "key\r\nX-Injected: 1",
        "has space",
        "",
        &"k".repeat(129),
        "naïve",
    ] {
        let i = intake();
        let mut body = connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519);
        if let StatementBody::ConnectKey {
            exchange_key_id, ..
        } = &mut body
        {
            *exchange_key_id = Some(bad.into());
        }
        let e = i
            .connect(&o.sign(body, 1), None, tn(NOW))
            .await
            .unwrap_err();
        assert!(
            matches!(e, IntakeError::Refused(StatementRefusal::Malformed { .. })),
            "{bad:?}: {e:?}"
        );
        assert!(
            i.preflight.calls.lock().unwrap().is_empty() && i.kms.calls().is_empty(),
            "{bad:?}"
        );
    }
}

#[tokio::test]
async fn formats_42_2_a_pasted_private_key_of_another_type_is_refused_before_kms() {
    let i = intake();
    let o = owner(1);
    // An RSA key pasted where the statement says P-256.
    let rsa = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
    let der = aws_lc_rs::encoding::AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&rsa).unwrap();
    let signed = o.sign(
        connect_body(Exchange::Coinbase, KeyIntake::Pasted, KeySpec::EcdsaP256),
        1,
    );
    let e = i
        .connect(
            &signed,
            secret(&pb_formats::B64u::encode(der.as_ref()).0, None),
            tn(NOW),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&e, IntakeError::Refused(StatementRefusal::Malformed { detail }) if detail.contains("key type")),
        "{e:?}"
    );
    assert!(i.kms.calls().is_empty() && i.guard.begins.lock().unwrap().is_empty());
}

// ------------------------------------------------------------------ security re-review (5f21a5f)

const BINANCE_HMAC: &str = "0123456789abcdef0123456789abcdef";

fn binance_pasted(o: &Owner) -> pb_formats::statement::SignedStatement {
    o.sign(
        connect_body(Exchange::Binance, KeyIntake::Pasted, KeySpec::HmacSha256),
        1,
    )
}

#[tokio::test]
async fn formats_52_4_a_refused_import_on_a_resumed_key_never_deletes_it() {
    // N1 scenario A: the first attempt was stored; a resubmission's import is refused.
    let i = intake();
    let o = owner(1);
    let signed = binance_pasted(&o);
    drop(
        i.connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
            .await
            .unwrap(),
    );
    i.kms.fail_on(
        "ImportKeyMaterial",
        KmsError::refused("IncorrectKeyMaterialException").with_request_id(aws_req(2)),
    );
    let e = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW + 1))
        .await
        .unwrap_err();
    assert_eq!(
        e,
        IntakeError::key_check("KMS refused the key material: IncorrectKeyMaterialException")
    );
    assert!(
        i.kms.deleted.lock().unwrap().is_empty(),
        "a resumed key is never deleted here"
    );
    assert_eq!(
        i.kms.calls().iter().filter(|c| *c == "CreateKey").count(),
        1
    );
}

#[tokio::test]
async fn formats_52_4_retire_deletes_only_a_key_with_no_chain_or_a_removed_one() {
    // N1 scenario B: box-rulebook refused a replay's second file; the stored key must survive.
    let o = owner(1);
    let h = Hash32::of(b"the ConnectKey statement");
    let key_ref = Hash32::of(ARN.as_bytes());
    for status in [
        KeyStatus::PendingVerification,
        KeyStatus::Active,
        KeyStatus::Refused {
            reason: "withdrawals are enabled".into(),
        },
    ] {
        let i = intake();
        made_for(&i, &h);
        i.guard
            .stored
            .lock()
            .unwrap()
            .insert(key_ref.clone(), status.clone());
        let e = i.retire_abandoned(ARN, &h).await.unwrap_err();
        assert_eq!(e, IntakeError::not_allowed(), "{status:?}");
        let e = i.retire_removed(ARN, o.id()).await.unwrap_err();
        assert_eq!(e, IntakeError::not_allowed(), "{status:?}");
        assert!(i.kms.calls().is_empty() && i.log.records.lock().unwrap().is_empty());
    }
    // After RemoveKey: only a Removed chain; no chain at all is not a removal.
    let i = intake();
    made_for(&i, &h);
    assert_eq!(
        i.retire_removed(ARN, o.id()).await.unwrap_err(),
        IntakeError::not_allowed()
    );
    i.guard
        .stored
        .lock()
        .unwrap()
        .insert(key_ref.clone(), KeyStatus::Removed);
    i.retire_removed(ARN, o.id()).await.unwrap();
    assert_eq!(i.kms.deleted.lock().unwrap().as_slice(), &[ARN.to_string()]);
    // In the owner's stream, not under an intake claim.
    assert_eq!(i.log.statements.lock().unwrap().as_slice(), &[None]);
    assert_eq!(i.log.records.lock().unwrap()[0].3, *o.id());
    // The store can't be read: no deletion (503).
    let i = intake();
    *i.guard.stored_down.lock().unwrap() = true;
    made_for(&i, &h);
    let e = i.retire_abandoned(ARN, &h).await.unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::LedgerUnavailable));
    assert!(i.kms.calls().is_empty());
}

#[tokio::test]
async fn formats_52_4_an_abandoned_intake_is_never_retired_while_an_attempt_holds_it() {
    // Re-review F2: a resume still writing its file near the end of the window.
    let i = intake();
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
        1,
    );
    let h = signed.statement.hash().unwrap();
    let held = i.connect(&signed, None, tn(NOW)).await.unwrap();
    let e = i.retire_abandoned(ARN, &h).await.unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::LedgerUnavailable));
    assert!(i.kms.deleted.lock().unwrap().is_empty());
    drop(held);
    // Once retired, a resubmission is refused instead of resuming onto the key.
    i.retire_abandoned(ARN, &h).await.unwrap();
    let e = i.connect(&signed, None, tn(NOW + 1)).await.unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::NonceReused));
    assert_eq!(
        i.kms.calls().iter().filter(|c| *c == "CreateKey").count(),
        1
    );
}

#[tokio::test]
async fn formats_52_1_a_resume_must_name_this_statements_recorded_key_in_the_boxs_account() {
    // N2: the guard's ARN must hash to the key ref recorded for this statement, and be ours.
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
        1,
    );
    let h = signed.statement.hash().unwrap();
    let foreign = "arn:aws:kms:eu-central-1:999999999999:key/0b7fd7dd-1111-2222-3333-444455556666";
    for (arn, key_ref) in [
        (ARN.to_string(), Hash32::of(b"another statement's key")),
        (foreign.to_string(), Hash32::of(foreign.as_bytes())),
        (ARN_PREFIX.to_string(), Hash32::of(ARN_PREFIX.as_bytes())),
    ] {
        let i = intake();
        i.guard
            .created
            .lock()
            .unwrap()
            .insert(h.clone(), (arn.clone(), key_ref));
        let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
        assert_eq!(
            e,
            IntakeError::Refused(StatementRefusal::Internal),
            "{arn}: alarm, no retry"
        );
        assert!(i.kms.calls().is_empty(), "{arn}: no KMS call");
        assert!(
            i.guard.busy.lock().unwrap().is_empty(),
            "{arn}: busy lifted"
        );
    }
    // With no account prefix configured, no resume is trusted.
    let mut i = intake();
    i.cfg.kms_key_arn_prefix.clear();
    i.guard
        .created
        .lock()
        .unwrap()
        .insert(h.clone(), (ARN.into(), Hash32::of(ARN.as_bytes())));
    assert!(i.connect(&signed, None, tn(NOW)).await.is_err());
    assert!(i.kms.calls().is_empty());
}

#[tokio::test]
async fn formats_52_2_a_busy_statement_costs_no_exchange_request_and_rejections_are_counted() {
    // N3: the guard comes before the exchange check.
    let o = owner(1);
    let signed = binance_pasted(&o);
    let i = intake();
    i.guard
        .busy
        .lock()
        .unwrap()
        .insert(signed.statement.hash().unwrap());
    let e = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::Busy));
    assert!(i.exchange.pasted_requests.lock().unwrap().is_empty());
    // A rejected secret, or one the exchange reports as unusable, is counted for the identity.
    for check in [
        Err(ExchangeError::Rejected("-2015".into())),
        Ok(pb_formats::keys::KeyVerification {
            source_ip_refused: false,
            trade_only: false,
            ..good_verification(NOW)
        }),
    ] {
        let i = intake();
        *i.exchange.pasted_check.lock().unwrap() = check;
        i.connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
            .await
            .unwrap_err();
        assert_eq!(
            i.guard.rejected.lock().unwrap().as_slice(),
            &[o.id().clone()]
        );
        assert!(i.guard.busy.lock().unwrap().is_empty() && i.kms.calls().is_empty());
    }
    // An exchange outage is not the user's doing: not counted.
    let i = intake();
    *i.exchange.pasted_check.lock().unwrap() = Err(ExchangeError::Unavailable("timeout".into()));
    let e = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::ExchangeUnavailable), "55.2");
    assert!(i.guard.rejected.lock().unwrap().is_empty());
    assert!(
        i.kms.calls().is_empty() && i.log.recs().is_empty(),
        "no key exists"
    );
}

#[tokio::test]
async fn spec_exchange_keys_exchange_error_text_never_reaches_the_client() {
    // N4: the adapter's request held the secret and the passphrase.
    let o = owner(1);
    let signed = binance_pasted(&o);
    for (code, shown) in [
        ("-2015", "-2015"),
        ("50113", "50113"),
        ("invalid key 0123456789abcdef0123456789abcdef", "rejected"),
        ("OK-ACCESS-PASSPHRASE: hunter2", "rejected"),
        ("", "rejected"),
        (&*"A".repeat(33), "rejected"),
    ] {
        let i = intake();
        *i.exchange.pasted_check.lock().unwrap() = Err(ExchangeError::Rejected(code.into()));
        let e = i
            .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
            .await
            .unwrap_err();
        assert_eq!(
            e,
            IntakeError::Refused(StatementRefusal::ExchangeRejected { code: shown.into() }),
            "{code}"
        );
    }
    let i = intake();
    *i.exchange.pasted_check.lock().unwrap() = Err(ExchangeError::Unavailable(format!(
        "POST failed, secret={BINANCE_HMAC}"
    )));
    let e = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert!(!format!("{e} {e:?}").contains(BINANCE_HMAC), "{e:?}");
}

#[tokio::test]
async fn formats_52_1_a_key_the_guard_could_not_note_is_deleted_at_once() {
    // N6: nothing else knows the ARN, and a retry would create another key.
    let i = intake();
    *i.guard.fail_created.lock().unwrap() = true;
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
        1,
    );
    let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::LedgerUnavailable));
    assert_eq!(i.kms.calls(), ["CreateKey", "ScheduleKeyDeletion"]);
    assert_eq!(i.kms.deleted.lock().unwrap().as_slice(), &[ARN.to_string()]);
    let h = signed.statement.hash().unwrap();
    assert!(i
        .log
        .records
        .lock()
        .unwrap()
        .iter()
        .any(|r| r.0 == KmsOp::ScheduleKeyDeletion));
    assert!(i
        .log
        .statements
        .lock()
        .unwrap()
        .iter()
        .all(|s| s.as_ref() == Some(&h)));
}

#[tokio::test]
async fn formats_53_3_the_keys_aws_settings_are_checked_after_the_import_and_before_the_record() {
    let o = owner(1);
    // Pasted: after ImportKeyMaterial (an EXTERNAL key is PendingImport before).
    let i = scripted();
    let _done = i
        .connect(&binance_pasted(&o), secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap();
    let t = timeline(&i);
    let import = t.iter().position(|s| s == "log:ImportKeyMaterial").unwrap();
    let check = t.iter().position(|s| s == "kms:CheckExchangeKey").unwrap();
    assert!(import < check, "{t:?}");
    assert_eq!(
        i.kms.inner.settings_checked.lock().unwrap().as_slice(),
        &[ARN.to_string()]
    );
    // A mismatch with the template: no record, not retryable (box-main alarms on Internal).
    let i = intake();
    *i.kms.settings.lock().unwrap() = Some(KmsError::refused("policy differs from the template"));
    let e = i
        .connect(&binance_pasted(&o), secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal));
    // The settings can't be read: 503, retry resumes on the same key.
    let i = intake();
    let byo = o.sign(
        connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
        1,
    );
    *i.kms.settings.lock().unwrap() = Some(KmsError::unavailable("DescribeKey timed out"));
    let e = i.connect(&byo, None, tn(NOW)).await.unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable));
    *i.kms.settings.lock().unwrap() = None;
    let c = i.connect(&byo, None, tn(NOW + 1)).await.unwrap();
    assert_eq!(c.file.record.kms_key_arn, ARN);
    assert_eq!(
        i.kms.calls().iter().filter(|c| *c == "CreateKey").count(),
        1
    );
}

#[tokio::test]
async fn formats_52_4_a_new_key_kms_refused_retires_its_statement() {
    // Re-review: after connect deletes its own new key, the statement never resumes onto it.
    let i = intake();
    i.kms.fail_on(
        "ImportKeyMaterial",
        KmsError::refused("IncorrectKeyMaterialException").with_request_id(aws_req(3)),
    );
    let o = owner(1);
    let signed = binance_pasted(&o);
    i.connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert!(i
        .guard
        .retired
        .lock()
        .unwrap()
        .contains(&signed.statement.hash().unwrap()));
    let e = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW + 1))
        .await
        .unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::NonceReused));
    assert_eq!(i.kms.deleted.lock().unwrap().len(), 1);
}

/// The guard knows `h` made the key `ARN` (as box-main's records say).
fn made_for(i: &TestIntake, h: &Hash32) {
    i.guard
        .created
        .lock()
        .unwrap()
        .insert(h.clone(), (ARN.into(), Hash32::of(ARN.as_bytes())));
    i.guard
        .claims
        .lock()
        .unwrap()
        .insert(h.clone(), TestClaim(h.clone(), owner(1).id().clone()));
}

#[tokio::test]
async fn formats_52_4_retire_abandoned_deletes_only_the_key_the_statement_made() {
    // Re-review G3: box-main hands the ARN and the statement separately.
    let h = Hash32::of(b"the ConnectKey statement");
    let other = "arn:aws:kms:eu-central-1:111122223333:key/99999999-1111-2222-3333-444455556666";
    let i = intake();
    made_for(&i, &h);
    let e = i.retire_abandoned(other, &h).await.unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal));
    assert!(i.kms.calls().is_empty());
    // The guard knows no key for the statement: refused, nothing deleted.
    let i = intake();
    let e = i.retire_abandoned(ARN, &h).await.unwrap_err();
    assert_eq!(e, IntakeError::not_allowed());
    assert!(i.kms.calls().is_empty() && i.guard.retired.lock().unwrap().is_empty());
}

#[tokio::test]
async fn formats_53_3_a_new_key_failing_its_settings_check_is_deleted_at_once() {
    // Re-review G2: the secret is already in it.
    let o = owner(1);
    let signed = binance_pasted(&o);
    let i = intake();
    *i.kms.settings.lock().unwrap() = Some(KmsError::refused("grants on the key"));
    let e = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal));
    assert_eq!(i.kms.deleted.lock().unwrap().as_slice(), &[ARN.to_string()]);
    assert!(i
        .guard
        .retired
        .lock()
        .unwrap()
        .contains(&signed.statement.hash().unwrap()));
    // A resumed key (maybe stored already) is left for box-main's alarm, not deleted here.
    let i = intake();
    made_for(&i, &signed.statement.hash().unwrap());
    *i.kms.settings.lock().unwrap() = Some(KmsError::refused("grants on the key"));
    i.connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert!(i.kms.deleted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn formats_52_1_a_resume_must_carry_this_statements_claim() {
    // box-records: intake KMS calls are recorded only under the statement's confirmed claim.
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
        1,
    );
    let h = signed.statement.hash().unwrap();
    for claim in [
        TestClaim(Hash32::of(b"another statement"), o.id().clone()),
        TestClaim(h.clone(), owner(2).id().clone()),
    ] {
        let i = intake();
        made_for(&i, &h);
        i.guard
            .claims
            .lock()
            .unwrap()
            .insert(h.clone(), claim.clone());
        let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
        assert_eq!(
            e,
            IntakeError::Refused(StatementRefusal::Internal),
            "{claim:?}"
        );
        assert!(i.kms.calls().is_empty() && i.log.records.lock().unwrap().is_empty());
    }
    // The right claim: resumed without a second IntakeStarted, every call under it.
    let i = intake();
    made_for(&i, &h);
    i.guard
        .claims
        .lock()
        .unwrap()
        .insert(h.clone(), TestClaim(h.clone(), o.id().clone()));
    let _done = i.connect(&signed, None, tn(NOW)).await.unwrap();
    assert!(i.log.started.lock().unwrap().is_empty());
    assert!(i.kms.calls().iter().all(|c| c != "CreateKey"));
    assert!(i
        .log
        .statements
        .lock()
        .unwrap()
        .iter()
        .all(|s| s.as_ref() == Some(&h)));
}

#[tokio::test]
async fn formats_52_1_a_created_key_whose_record_failed_is_retired_never_used_or_doubled() {
    // Security review N2: the CreateKey record may never land (a refused shape, a restart before
    // the queue drains), and then no record would name the key. It holds nothing yet: the
    // statement is retired and the key deleted; nothing is ever imported into it.
    let o = owner(1);
    let mut i = scripted();
    i.log.fail_on = Some(KmsOp::CreateKey);
    let e = i
        .connect(&okx_connect(&o), secret(HMAC_SECRET, Some("pp")), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::LedgerUnavailable));
    assert_eq!(
        i.kms.inner.deleted.lock().unwrap().as_slice(),
        &[ARN.to_string()]
    );
    assert!(i.kms.inner.imported.lock().unwrap().is_empty());
    assert!(i.kms.inner.data_keys.lock().unwrap().is_empty());
    i.log.fail_on = None;
    let e = i
        .connect(
            &okx_connect(&o),
            secret(HMAC_SECRET, Some("pp")),
            tn(NOW + 1),
        )
        .await
        .unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::NonceReused));
    assert_eq!(
        i.kms
            .inner
            .calls()
            .iter()
            .filter(|c| *c == "CreateKey")
            .count(),
        1,
        "one key per statement"
    );
}

#[tokio::test]
async fn formats_52_4_a_failed_deletion_in_connect_is_retried_by_retire_abandoned() {
    // QA item 2: retiring is repeatable; the deletion after it can fail.
    let o = owner(1);
    let signed = binance_pasted(&o);
    let h = signed.statement.hash().unwrap();
    let i = intake();
    *i.kms.settings.lock().unwrap() = Some(KmsError::refused("grants on the key"));
    i.kms.fail_on(
        "ScheduleKeyDeletion",
        KmsError::unavailable("KMS timed out"),
    );
    let e = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal));
    assert!(i.kms.deleted.lock().unwrap().is_empty());
    assert!(i.guard.retired.lock().unwrap().contains(&h));
    // box-main retries for the retired statement: the same key, deleted under the claim.
    *i.kms.fail.lock().unwrap() = None;
    i.retire_abandoned(ARN, &h).await.unwrap();
    assert_eq!(i.kms.deleted.lock().unwrap().as_slice(), &[ARN.to_string()]);
}

#[tokio::test]
async fn formats_71_1_only_a_user_input_import_refusal_reaches_the_client_and_only_its_code() {
    let o = owner(1);
    for (detail, want) in [
        // The material doesn't meet the key spec: the user's input, named by its short code.
        (
            "IncorrectKeyMaterialException",
            IntakeError::key_check("KMS refused the key material: IncorrectKeyMaterialException"),
        ),
        // Anything else is the box's fault: Internal (an alarm), and no AWS text (ARNs, roles).
        (
            "User: arn:aws:iam::111122223333:role/pb-box is not authorized",
            IntakeError::Refused(StatementRefusal::Internal),
        ),
        (
            "InvalidCiphertextException",
            IntakeError::Refused(StatementRefusal::Internal),
        ),
    ] {
        let i = intake();
        i.kms.fail_on(
            "ImportKeyMaterial",
            KmsError::refused(detail).with_request_id(aws_req(0)),
        );
        let e = i
            .connect(&binance_pasted(&o), secret(BINANCE_HMAC, None), tn(NOW))
            .await
            .unwrap_err();
        assert_eq!(e, want, "{detail}");
        // Either way the fresh key, which may hold the secret, is retired and deleted.
        assert_eq!(
            i.kms.deleted.lock().unwrap().as_slice(),
            &[ARN.to_string()],
            "{detail}"
        );
    }
}

// ------------------------------------------------------------------ box-awsrules 138e3b7 (53.3)

#[tokio::test]
async fn formats_53_3_a_fresh_imported_key_is_checked_before_anything_secret_goes_near_it() {
    let o = owner(1);
    let signed = binance_pasted(&o);
    // Checked once, on the ARN this attempt's CreateKey returned.
    let i = intake();
    let _done = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap();
    assert_eq!(
        i.kms.pre_import_checked.lock().unwrap().as_slice(),
        &[ARN.to_string()]
    );
    // Refused: no parameters, no import, no seal; the key is retired and deleted.
    let i = intake();
    *i.kms.pre_import.lock().unwrap() = Some(KmsError::refused("grants on the key"));
    let e = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal));
    assert_eq!(i.kms.calls(), ["CreateKey", "ScheduleKeyDeletion"]);
    assert!(i
        .guard
        .retired
        .lock()
        .unwrap()
        .contains(&signed.statement.hash().unwrap()));
    // Can't be read: 503, the key is kept, and the resume checks it again (security review H1).
    let i = intake();
    *i.kms.pre_import.lock().unwrap() = Some(KmsError::unavailable("DescribeKey timed out"));
    let e = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable));
    assert_eq!(i.kms.calls(), ["CreateKey"]);
    // The read keeps failing (a host dropping it): the retry is refused too, nothing imported.
    let e = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW + 1))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable));
    assert!(!i.kms.calls().iter().any(|c| c == "ImportKeyMaterial"));
    *i.kms.pre_import.lock().unwrap() = None;
    let _done = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW + 1))
        .await
        .unwrap();
    assert_eq!(i.kms.pre_import_checked.lock().unwrap().len(), 3);
    // Bring your own: no import, so only the full check after GetPublicKey.
    let i = intake();
    let byo = o.sign(
        connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
        1,
    );
    let _done = i.connect(&byo, None, tn(NOW)).await.unwrap();
    assert!(i.kms.pre_import_checked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn formats_53_3_the_key_must_prove_it_holds_the_pasted_secret() {
    let o = owner(1);
    // HMAC: a known-answer GenerateMac, recorded under the claim; the MAC itself is not kept.
    let i = intake();
    let p = i
        .connect(&binance_pasted(&o), secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap();
    assert!(i.kms.calls().iter().any(|c| c == "GenerateMac"));
    let rec = i.log.records.lock().unwrap().clone();
    assert!(rec
        .iter()
        .any(|r| r.0 == KmsOp::GenerateMac && r.1.is_some()));
    // The MAC itself appears nowhere in the file.
    let key_ref = p.file.record.key_ref.clone();
    let mac = aws_lc_rs::hmac::sign(
        &aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, BINANCE_HMAC.as_bytes()),
        format!("caphub-keys-intake-material-proof-v1\n{}", key_ref.0).as_bytes(),
    );
    let json = serde_json::to_string(&p.file).unwrap();
    assert!(
        !json.contains(&hex::encode(mac.as_ref())) && !json.contains(&B64u::encode(mac.as_ref()).0)
    );
    // P-256: GetPublicKey must be the pasted key's public half.
    let i = intake();
    let coinbase = o.sign(
        connect_body(Exchange::Coinbase, KeyIntake::Pasted, KeySpec::EcdsaP256),
        1,
    );
    let (_, pasted) = p256_pkcs8();
    let _done = i
        .connect(&coinbase, secret(&pasted, None), tn(NOW))
        .await
        .unwrap();
    assert!(i.kms.calls().iter().any(|c| c == "GetPublicKey"));
    // Foreign material (someone imported first and KMS lied, or a mixed-up key): never recorded,
    // and a key this attempt made is retired and deleted.
    for (signed, secret_) in [
        (binance_pasted(&o), secret(BINANCE_HMAC, None)),
        (coinbase.clone(), secret(&pasted, None)),
    ] {
        let i = intake();
        *i.kms.foreign_material.lock().unwrap() = true;
        let e = i.connect(&signed, secret_, tn(NOW)).await.unwrap_err();
        assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal));
        assert_eq!(i.kms.deleted.lock().unwrap().as_slice(), &[ARN.to_string()]);
        assert!(
            i.kms.settings_checked.lock().unwrap().is_empty(),
            "no record path"
        );
    }
    // A resumed key with foreign material is left for retire_abandoned, not deleted here.
    let i = intake();
    let signed = binance_pasted(&o);
    made_for(&i, &signed.statement.hash().unwrap());
    *i.kms.foreign_material.lock().unwrap() = true;
    let e = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal));
    assert!(i.kms.deleted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn formats_53_3_a_resumed_key_is_checked_before_the_import_in_either_state() {
    // Security review H1: a resumed key may be PendingImport or, after a lost reply, Enabled.
    let o = owner(1);
    let signed = binance_pasted(&o);
    // Enabled (pre-import check refuses on state), full check passes: the import goes ahead.
    let i = intake();
    made_for(&i, &signed.statement.hash().unwrap());
    *i.kms.pre_import.lock().unwrap() = Some(KmsError::refused("KeyState Enabled"));
    let _done = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap();
    assert!(i.kms.calls().iter().any(|c| c == "ImportKeyMaterial"));
    // Both refuse: the settings are wrong. No import; a resumed key is not deleted here.
    let i = intake();
    made_for(&i, &signed.statement.hash().unwrap());
    *i.kms.pre_import.lock().unwrap() = Some(KmsError::refused("grants on the key"));
    *i.kms.settings.lock().unwrap() = Some(KmsError::refused("grants on the key"));
    let e = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal));
    assert!(i.kms.calls().is_empty(), "{:?}", i.kms.calls());
    assert!(i.kms.deleted.lock().unwrap().is_empty());
    // A fresh key gets no such fallback: it must be PendingImport.
    let i = intake();
    *i.kms.pre_import.lock().unwrap() = Some(KmsError::refused("KeyState Enabled"));
    let e = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal));
    assert!(i.kms.settings_checked.lock().unwrap().is_empty());
}

// ------------------------------------------------------------------ client nonces and lost answers (61)

use keys_intake::ports::{IntakeGuard, KmsReach};

/// The nonce the fake KMS saw for each call of `op`, in order.
fn kms_nonces(i: &TestIntake, op: &str) -> Vec<String> {
    i.kms
        .nonces
        .lock()
        .unwrap()
        .iter()
        .filter(|(o, _)| o == op)
        .map(|(_, n)| n.clone())
        .collect()
}

fn create_keys(i: &TestIntake) -> usize {
    i.kms.calls().iter().filter(|c| *c == "CreateKey").count()
}

fn okx(o: &Owner) -> pb_formats::statement::SignedStatement {
    okx_connect(o)
}

#[tokio::test]
async fn formats_61_1_every_kms_call_has_a_fresh_nonce_and_its_record_carries_it() {
    let o = owner(1);
    let i = intake();
    let _done = i
        .connect(&okx(&o), secret(HMAC_SECRET, Some("pp")), tn(NOW))
        .await
        .unwrap();
    let recs = i.log.recs();
    let ops: Vec<KmsOp> = recs.iter().map(|r| r.op).collect();
    assert_eq!(
        ops,
        [
            KmsOp::CreateKey,
            KmsOp::GenerateDataKey,
            KmsOp::GetParametersForImport,
            KmsOp::ImportKeyMaterial,
            KmsOp::GenerateMac,
        ]
    );
    for r in &recs {
        // The record carries exactly the nonce that call was sent with.
        assert_eq!(
            kms_nonces(&i, &format!("{:?}", r.op)),
            std::slice::from_ref(&r.client_nonce),
            "{:?}",
            r.op
        );
        assert!(!r.aws_request_id.is_empty(), "answered: AWS's id");
    }
    // Every call drew its own nonce.
    let all: Vec<String> = i
        .kms
        .nonces
        .lock()
        .unwrap()
        .iter()
        .map(|(_, n)| n.clone())
        .collect();
    assert_eq!(
        all.iter().collect::<BTreeSet<_>>().len(),
        all.len(),
        "{all:?}"
    );
    // A second intake draws new ones.
    let j = intake();
    let _done = j
        .connect(&okx(&o), secret(HMAC_SECRET, Some("pp")), tn(NOW))
        .await
        .unwrap();
    assert!(j
        .kms
        .nonces
        .lock()
        .unwrap()
        .iter()
        .all(|(_, n)| !all.contains(n)));
}

#[tokio::test]
async fn formats_61_10_get_public_key_carries_a_nonce_but_gets_no_record() {
    let o = owner(1);
    // Bring your own: the public half.
    let i = intake();
    let _done = i.connect(&byo_connect(&o), None, tn(NOW)).await.unwrap();
    assert_eq!(kms_nonces(&i, "GetPublicKey").len(), 1);
    let ops: Vec<KmsOp> = i.log.recs().iter().map(|r| r.op).collect();
    assert_eq!(ops, [KmsOp::CreateKey]);
    // Pasted P-256: the material proof.
    let i = intake();
    let (_, b64) = p256_pkcs8();
    let signed = o.sign(
        connect_body(Exchange::Coinbase, KeyIntake::Pasted, KeySpec::EcdsaP256),
        1,
    );
    let _done = i
        .connect(&signed, secret(&b64, None), tn(NOW))
        .await
        .unwrap();
    assert_eq!(kms_nonces(&i, "GetPublicKey").len(), 1);
    assert!(i.log.recs().iter().all(|r| r.op != KmsOp::GetPublicKey));
}

#[tokio::test]
async fn formats_55_1_create_key_is_recorded_with_the_arn_exactly_as_aws_returned_it() {
    let o = owner(1);
    let i = intake();
    let signed = byo_connect(&o);
    let h = signed.statement.hash().unwrap();
    let _done = i.connect(&signed, None, tn(NOW)).await.unwrap();
    // Through intake_create_key: the fake ledger panics on CreateKey via intake_kms_call.
    let rec = i.log.recs()[0].clone();
    assert_eq!(rec.op, KmsOp::CreateKey);
    assert_eq!(rec.kms_key_arn.as_deref(), Some(ARN));
    assert_eq!(rec.key_ref, Some(Hash32::of(ARN.as_bytes())));
    assert_eq!(rec.statement_hash, Some(h));
    assert_eq!(rec.identity, *o.id());
    // No other record names an ARN.
    assert!(i.log.recs()[1..].iter().all(|r| r.kms_key_arn.is_none()));
}

#[tokio::test]
async fn formats_61_13_a_kms_call_whose_answer_was_lost_is_recorded_with_its_nonce() {
    let o = owner(1);
    // CreateKey lost: exactly one KmsCall { CreateKey, "", the call's nonce, statement } before
    // the 503.
    let i = intake();
    let signed = byo_connect(&o);
    let h = signed.statement.hash().unwrap();
    i.kms
        .fail_on("CreateKey", KmsError::unavailable("read timed out"));
    let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable));
    let recs = i.log.recs();
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0].op, KmsOp::CreateKey);
    assert_eq!(recs[0].aws_request_id, "");
    assert_eq!(recs[0].client_nonce, kms_nonces(&i, "CreateKey")[0]);
    assert_eq!(recs[0].statement_hash, Some(h));
    assert_eq!(
        (recs[0].kms_key_arn.clone(), recs[0].key_ref.clone()),
        (None, None)
    );
    // Never reached AWS: no record at all.
    let i = intake();
    i.kms.fail_on(
        "CreateKey",
        KmsError::unavailable("connect refused").not_reached(),
    );
    let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable));
    assert!(i.log.recs().is_empty());
    // Every other recorded op of the longest flow: lost → one record with "" and its nonce;
    // never reached → none.
    for op in [
        "GenerateDataKey",
        "GetParametersForImport",
        "ImportKeyMaterial",
        "GenerateMac",
    ] {
        for lost in [true, false] {
            let i = intake();
            let err = KmsError::unavailable("timeout");
            i.kms
                .fail_on(op, if lost { err } else { err.not_reached() });
            let e = i
                .connect(&okx(&o), secret(HMAC_SECRET, Some("pp")), tn(NOW))
                .await
                .unwrap_err();
            assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable), "{op}");
            let of_op: Vec<Rec> = i
                .log
                .recs()
                .into_iter()
                .filter(|r| format!("{:?}", r.op) == op)
                .collect();
            if lost {
                assert_eq!(of_op.len(), 1, "{op}");
                assert_eq!(of_op[0].aws_request_id, "", "{op}");
                assert_eq!(of_op[0].client_nonce, kms_nonces(&i, op)[0], "{op}");
                assert_eq!(
                    of_op[0].statement_hash,
                    Some(okx(&o).statement.hash().unwrap())
                );
            } else {
                assert!(of_op.is_empty(), "{op}: never reached, no record");
            }
        }
    }
    // An error answer without a request id counts as lost (62.7).
    let i = intake();
    i.kms
        .fail_on("GenerateDataKey", KmsError::refused("ValidationException"));
    let e = i
        .connect(&okx(&o), secret(HMAC_SECRET, Some("pp")), tn(NOW))
        .await
        .unwrap_err();
    let seal = i
        .log
        .recs()
        .into_iter()
        .find(|r| r.op == KmsOp::GenerateDataKey)
        .unwrap();
    assert_eq!(seal.aws_request_id, "");
    // 71.1: a definite refusal of the seal is the box's fault; the fresh key is deleted.
    assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal));
    assert_eq!(i.kms.deleted.lock().unwrap().as_slice(), &[ARN.to_string()]);
}

#[tokio::test]
async fn formats_61_13_a_lost_deletion_is_recorded_too() {
    let i = intake();
    let h = Hash32::of(b"the ConnectKey statement");
    made_for(&i, &h);
    i.kms.fail_on(
        "ScheduleKeyDeletion",
        KmsError::unavailable("reset after write"),
    );
    let e = i.retire_abandoned(ARN, &h).await.unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable));
    let r = i.log.recs();
    assert_eq!(r.len(), 1);
    assert_eq!(
        (
            r[0].op,
            r[0].aws_request_id.as_str(),
            r[0].statement_hash.as_ref()
        ),
        (KmsOp::ScheduleKeyDeletion, "", Some(&h))
    );
    assert_eq!(r[0].client_nonce, kms_nonces(&i, "ScheduleKeyDeletion")[0]);
}

#[tokio::test]
async fn formats_61_12_67_14_a_create_key_answered_with_a_key_is_resumed_never_repeated() {
    let o = owner(1);
    let i = intake();
    let signed = byo_connect(&o);
    // CreateKey answered with a key; the attempt then fails (GetPublicKey down).
    i.kms
        .fail_on("GetPublicKey", KmsError::unavailable("timeout"));
    *i.kms.fail_once.lock().unwrap() = true;
    i.connect(&signed, None, tn(NOW)).await.unwrap_err();
    assert_eq!(create_keys(&i), 1);
    // The resubmission resumes on that key: no second CreateKey, no second claim.
    let _done = i.connect(&signed, None, tn(NOW + 1)).await.unwrap();
    assert_eq!(create_keys(&i), 1);
    assert_eq!(i.log.started.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn formats_61_12_67_14_a_create_key_with_no_known_key_is_retried_under_the_same_claim() {
    let o = owner(1);
    let signed = byo_connect(&o);
    let h = signed.statement.hash().unwrap();
    let cases = [
        // (failure, the first CreateKey's record: Some(request id) or None)
        (KmsError::unavailable("read timed out"), Some(String::new())),
        (
            KmsError::refused("LimitExceededException").with_request_id(aws_req(7)),
            Some(aws_req(7)),
        ),
        (
            KmsError::unavailable("ThrottlingException").with_request_id(aws_req(8)),
            Some(aws_req(8)),
        ),
        (KmsError::unavailable("connect refused").not_reached(), None),
    ];
    for (err, first) in cases {
        let i = intake();
        i.kms.fail_on("CreateKey", err.clone());
        *i.kms.fail_once.lock().unwrap() = true;
        i.connect(&signed, None, tn(NOW)).await.unwrap_err();
        let p = i.connect(&signed, None, tn(NOW + 1)).await.unwrap();
        assert_eq!(p.file.record.kms_key_arn, ARN, "{err:?}");
        // A new CreateKey, under the statement's one claim.
        assert_eq!(create_keys(&i), 2, "{err:?}");
        assert_eq!(i.log.started.lock().unwrap().len(), 1, "{err:?}: one claim");
        let creates: Vec<Rec> = i
            .log
            .recs()
            .into_iter()
            .filter(|r| r.op == KmsOp::CreateKey)
            .collect();
        let ids: Vec<String> = creates.iter().map(|r| r.aws_request_id.clone()).collect();
        let want: Vec<String> = match &first {
            Some(id) => vec![id.clone(), req(2)],
            None => vec![req(2)],
        };
        assert_eq!(ids, want, "{err:?}");
        assert!(creates
            .iter()
            .all(|r| r.statement_hash.as_ref() == Some(&h)));
        // Only the answered one names a key.
        assert_eq!(creates.last().unwrap().kms_key_arn.as_deref(), Some(ARN));
        assert!(creates[..creates.len() - 1]
            .iter()
            .all(|r| r.kms_key_arn.is_none()));
    }
}

#[tokio::test]
async fn formats_61_12_a_retry_claim_for_another_statement_or_identity_is_internal() {
    let o = owner(1);
    let signed = byo_connect(&o);
    let h = signed.statement.hash().unwrap();
    for claim in [
        TestClaim(Hash32::of(b"another statement"), o.id().clone()),
        TestClaim(h.clone(), owner(2).id().clone()),
    ] {
        let i = intake();
        i.guard
            .claims
            .lock()
            .unwrap()
            .insert(h.clone(), claim.clone());
        let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
        assert_eq!(
            e,
            IntakeError::Refused(StatementRefusal::Internal),
            "{claim:?}"
        );
        assert!(i.kms.calls().is_empty() && i.log.recs().is_empty());
        assert!(i.log.started.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn formats_65_5_an_answered_create_key_the_guard_could_not_keep_never_leads_to_a_second() {
    let o = owner(1);
    let signed = byo_connect(&o);
    let i = intake();
    *i.guard.fail_created.lock().unwrap() = true;
    let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::LedgerUnavailable));
    // The key is recorded with its ARN, then deleted.
    assert_eq!(i.kms.calls(), ["CreateKey", "ScheduleKeyDeletion"]);
    assert_eq!(i.log.recs()[0].kms_key_arn.as_deref(), Some(ARN));
    // The guard works again: the statement stays refused; no second key, ever.
    *i.guard.fail_created.lock().unwrap() = false;
    let e = i.connect(&signed, None, tn(NOW + 1)).await.unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::NonceReused));
    assert_eq!(create_keys(&i), 1);
}

#[tokio::test]
async fn formats_65_5_a_failed_deletion_of_that_key_is_the_error_reported() {
    let o = owner(1);
    let i = intake();
    *i.guard.fail_created.lock().unwrap() = true;
    i.kms.fail_on(
        "ScheduleKeyDeletion",
        KmsError::unavailable("ThrottlingException").with_request_id(aws_req(5)),
    );
    let e = i
        .connect(&byo_connect(&o), None, tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable), "{e:?}");
    // The failed deletion is recorded too.
    let r = i.log.recs();
    assert_eq!(
        (r[1].op, r[1].aws_request_id.as_str()),
        (KmsOp::ScheduleKeyDeletion, aws_req(5).as_str())
    );
}

#[tokio::test]
async fn formats_65_5_a_guard_that_cannot_note_the_create_key_stops_before_it() {
    let o = owner(1);
    let i = intake();
    *i.guard.fail_creating.lock().unwrap() = true;
    let e = i
        .connect(&byo_connect(&o), None, tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::LedgerUnavailable));
    assert!(i.kms.calls().is_empty() && i.log.recs().is_empty());
}

#[tokio::test]
async fn formats_61_12_a_guard_that_cannot_hear_no_key_keeps_the_statement_refused() {
    let o = owner(1);
    let signed = byo_connect(&o);
    let i = intake();
    *i.guard.fail_no_key.lock().unwrap() = true;
    i.kms
        .fail_on("CreateKey", KmsError::unavailable("read timed out"));
    *i.kms.fail_once.lock().unwrap() = true;
    let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable));
    // The outcome never reached the guard: fail closed, the user signs a new statement.
    let e = i.connect(&signed, None, tn(NOW + 1)).await.unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::NonceReused));
    assert_eq!(create_keys(&i), 1);
}

#[tokio::test]
async fn formats_65_5_a_crash_between_create_key_and_its_outcome_leaves_the_statement_refused() {
    // `creating` noted, the attempt died before `created` / `no_key` (e.g. a panic).
    let o = owner(1);
    let signed = byo_connect(&o);
    let h = signed.statement.hash().unwrap();
    let i = intake();
    let claim = TestClaim(h.clone(), o.id().clone());
    i.guard.creating(&h, &claim).await.unwrap();
    let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::NonceReused));
    assert!(i.kms.calls().is_empty());
}

#[tokio::test]
async fn formats_65_5_retire_removed_checks_the_owner_on_the_removed_record() {
    let o = owner(1);
    let stranger = owner(2);
    let h = Hash32::of(b"the ConnectKey statement");
    let key_ref = Hash32::of(ARN.as_bytes());
    let i = intake();
    made_for(&i, &h);
    i.guard
        .stored
        .lock()
        .unwrap()
        .insert(key_ref.clone(), KeyStatus::Removed);
    i.guard
        .stored_owners
        .lock()
        .unwrap()
        .insert(key_ref.clone(), stranger.id().clone());
    // box-main named the wrong owner: alarm, no KMS call, nothing recorded in either stream.
    let e = i.retire_removed(ARN, o.id()).await.unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal));
    // A Removed chain whose owner isn't the statement's claimant: not this intake's key.
    let e = i.retire_abandoned(ARN, &h).await.unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal));
    assert!(i.kms.calls().is_empty() && i.log.recs().is_empty());
    // The right owner: deleted, in that owner's stream.
    i.retire_removed(ARN, stranger.id()).await.unwrap();
    assert_eq!(i.log.recs()[0].identity, *stranger.id());
    assert_eq!(i.log.recs()[0].statement_hash, None);
}

#[tokio::test]
async fn formats_52_4_a_key_already_pending_deletion_counts_as_retired() {
    // 65.5: box-main re-drives deletions at start until one is recorded; an earlier one may have
    // reached KMS with its answer or record lost.
    let o = owner(1);
    let key_ref = Hash32::of(ARN.as_bytes());
    let i = intake();
    i.guard
        .stored
        .lock()
        .unwrap()
        .insert(key_ref.clone(), KeyStatus::Removed);
    i.kms.fail_on(
        "ScheduleKeyDeletion",
        KmsError::refused("KMSInvalidStateException").with_request_id(aws_req(6)),
    );
    i.retire_removed(ARN, o.id()).await.unwrap();
    let r = i.log.recs();
    assert_eq!(
        (r[0].op, r[0].aws_request_id.as_str()),
        (KmsOp::ScheduleKeyDeletion, aws_req(6).as_str())
    );
    // Any other refusal is not a deletion.
    let i = intake();
    i.guard
        .stored
        .lock()
        .unwrap()
        .insert(key_ref, KeyStatus::Removed);
    i.kms.fail_on(
        "ScheduleKeyDeletion",
        KmsError::refused("AccessDeniedException").with_request_id(aws_req(7)),
    );
    assert!(matches!(
        i.retire_removed(ARN, o.id()).await.unwrap_err(),
        IntakeError::Refused(StatementRefusal::Internal) // 71.1: the box's fault
    ));
}

#[tokio::test]
async fn formats_52_2_pasted_check_with_no_door_ips_creates_no_key() {
    // 55.3: an empty door list, or one with duplicates, activates nothing; the intake stops before
    // the exchange is asked, so the user's pasted-check budget is untouched.
    let o = owner(1);
    for doors in [vec![], vec![DOOR_IP.to_string(), DOOR_IP.to_string()]] {
        for (signed, pasted) in [
            (binance_pasted(&o), secret(BINANCE_HMAC, None)),
            (byo_connect(&o), None),
        ] {
            let mut i = intake();
            i.cfg.door_ips = doors.clone();
            let e = i.connect(&signed, pasted, tn(NOW)).await.unwrap_err();
            assert_eq!(
                e,
                IntakeError::Refused(StatementRefusal::Internal),
                "{doors:?}"
            );
            assert!(i.exchange.pasted_requests.lock().unwrap().is_empty());
            assert!(i.guard.rejected.lock().unwrap().is_empty());
            assert!(i.guard.begins.lock().unwrap().is_empty());
            assert!(i.kms.calls().is_empty() && i.log.recs().is_empty());
            assert!(i.log.started.lock().unwrap().is_empty());
        }
    }
}

#[test]
fn formats_61_1_kms_errors_default_to_recorded() {
    // Leaving out a call that reached AWS halts the box; recording one that didn't costs nothing.
    assert_eq!(KmsError::unavailable("x").reach, KmsReach::MaybeReached);
    assert_eq!(KmsError::refused("x").reach, KmsReach::MaybeReached);
    assert_eq!(
        KmsError::refused("x").with_request_id("r").reach,
        KmsReach::Answered("r".into())
    );
    assert_eq!(
        KmsError::unavailable("x").not_reached().reach,
        KmsReach::NotReached
    );
}

// ------------------------------------------------------------------ review follow-ups (53.3, 63.9, 70.11)

#[tokio::test]
async fn formats_53_3_a_resumed_key_whose_settings_cannot_be_read_is_not_imported() {
    // 31afa26: the pre-import check refuses a resumed key (e.g. Enabled after an earlier import);
    // the full check that may stand in for it can't be read. Nothing secret goes near the key.
    let o = owner(1);
    let signed = binance_pasted(&o);
    let i = intake();
    made_for(&i, &signed.statement.hash().unwrap());
    *i.kms.pre_import.lock().unwrap() = Some(KmsError::refused("KeyState Enabled"));
    *i.kms.settings.lock().unwrap() = Some(KmsError::unavailable("DescribeKey timed out"));
    let e = i
        .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable));
    assert!(i.kms.calls().is_empty(), "{:?}", i.kms.calls());
    assert!(i.kms.deleted.lock().unwrap().is_empty() && i.log.recs().is_empty());
    assert_eq!(
        i.kms.settings_checked.lock().unwrap().as_slice(),
        &[ARN.to_string()]
    );
}

#[tokio::test]
async fn formats_53_3_a_short_or_empty_proof_is_not_proof() {
    // `same` compares lengths too: a prefix of the right answer proves nothing.
    let o = owner(1);
    let (_, pasted) = p256_pkcs8();
    let coinbase = o.sign(
        connect_body(Exchange::Coinbase, KeyIntake::Pasted, KeySpec::EcdsaP256),
        1,
    );
    for cut in [0, 16] {
        for (signed, secret_) in [
            (binance_pasted(&o), secret(BINANCE_HMAC, None)),
            (coinbase.clone(), secret(&pasted, None)),
        ] {
            let i = intake();
            *i.kms.truncate_proof.lock().unwrap() = Some(cut);
            let e = i.connect(&signed, secret_, tn(NOW)).await.unwrap_err();
            assert_eq!(
                e,
                IntakeError::Refused(StatementRefusal::Internal),
                "cut {cut}"
            );
            assert_eq!(i.kms.deleted.lock().unwrap().as_slice(), &[ARN.to_string()]);
            assert!(i.kms.settings_checked.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn formats_70_11_a_proof_call_aws_refuses_is_internal_and_the_new_key_is_deleted() {
    let o = owner(1);
    let (_, pasted) = p256_pkcs8();
    let coinbase = o.sign(
        connect_body(Exchange::Coinbase, KeyIntake::Pasted, KeySpec::EcdsaP256),
        1,
    );
    for (op, signed, secret_) in [
        (
            "GenerateMac",
            binance_pasted(&o),
            secret(BINANCE_HMAC, None),
        ),
        ("GetPublicKey", coinbase.clone(), secret(&pasted, None)),
    ] {
        // A definite refusal: never the user's KeyCheckFailed; the key that holds the secret goes.
        let i = intake();
        i.kms.fail_on(
            op,
            KmsError::refused("AccessDeniedException").with_request_id(aws_req(4)),
        );
        let e = i
            .connect(&signed, secret_.clone(), tn(NOW))
            .await
            .unwrap_err();
        assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal), "{op}");
        assert_eq!(i.kms.deleted.lock().unwrap().as_slice(), &[ARN.to_string()]);
        assert!(
            i.kms.settings_checked.lock().unwrap().is_empty(),
            "no record path"
        );
        if op == "GenerateMac" {
            assert!(i
                .log
                .recs()
                .iter()
                .any(|r| r.op == KmsOp::GenerateMac && r.aws_request_id == aws_req(4)));
        }
        // A transient failure: 503, the key is kept and proved again on resume.
        let i = intake();
        i.kms
            .fail_on(op, KmsError::unavailable("ThrottlingException"));
        *i.kms.fail_once.lock().unwrap() = true;
        let e = i
            .connect(&signed, secret_.clone(), tn(NOW))
            .await
            .unwrap_err();
        assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable), "{op}");
        assert!(i.kms.deleted.lock().unwrap().is_empty());
        let _done = i.connect(&signed, secret_, tn(NOW + 1)).await.unwrap();
        assert_eq!(create_keys(&i), 1);
        let proofs = i.kms.calls().iter().filter(|c| *c == op).count();
        assert_eq!(proofs, 2, "{op}: proved again on resume");
    }
}

#[tokio::test]
async fn formats_63_9_an_answer_without_a_request_id_counts_as_lost() {
    let o = owner(1);
    let signed = byo_connect(&o);
    // CreateKey: the ARN can't be recorded without the id, so the key is never used.
    let i = intake();
    *i.kms.blank_ids.lock().unwrap() = true;
    let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable));
    let r = i.log.recs();
    assert_eq!(r.len(), 2, "{r:?}");
    assert_eq!(
        (
            r[0].op,
            r[0].aws_request_id.as_str(),
            r[0].kms_key_arn.as_deref()
        ),
        (KmsOp::CreateKey, "", None)
    );
    assert_eq!(r[0].client_nonce, kms_nonces(&i, "CreateKey")[0]);
    // 71.2: the ARN is in hand, so that key is deleted at once, as its own recorded call.
    assert_eq!(
        (r[1].op, r[1].key_ref.clone()),
        (KmsOp::ScheduleKeyDeletion, Some(Hash32::of(ARN.as_bytes())))
    );
    assert_eq!(i.kms.deleted.lock().unwrap().as_slice(), &[ARN.to_string()]);
    assert!(
        i.guard.created.lock().unwrap().is_empty(),
        "never resumed onto"
    );
    // The retry creates under the same claim (61.12).
    *i.kms.blank_ids.lock().unwrap() = false;
    let _done = i.connect(&signed, None, tn(NOW + 1)).await.unwrap();
    assert_eq!(
        (create_keys(&i), i.log.started.lock().unwrap().len()),
        (2, 1)
    );
    // Every other recorded op: "" plus its nonce, and the result is used.
    let i = intake();
    let pasted = binance_pasted(&o);
    made_for(&i, &pasted.statement.hash().unwrap());
    *i.kms.blank_ids.lock().unwrap() = true;
    let _done = i
        .connect(&pasted, secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap();
    let r = i.log.recs();
    assert_eq!(r.len(), 3, "{r:?}"); // GetParametersForImport, ImportKeyMaterial, GenerateMac
    for rec in &r {
        assert_eq!(rec.aws_request_id, "", "{:?}", rec.op);
        assert_eq!(
            kms_nonces(&i, &format!("{:?}", rec.op)),
            std::slice::from_ref(&rec.client_nonce)
        );
    }
    // An error answer whose id is not AWS's form: recorded as lost too.
    let i = intake();
    i.kms.fail_on(
        "GenerateDataKey",
        KmsError::refused("ValidationException").with_request_id("not-a-request-id"),
    );
    i.connect(&okx(&o), secret(HMAC_SECRET, Some("pp")), tn(NOW))
        .await
        .unwrap_err();
    let seal = i
        .log
        .recs()
        .into_iter()
        .find(|r| r.op == KmsOp::GenerateDataKey)
        .unwrap();
    assert_eq!(seal.aws_request_id, "");
}

#[test]
fn formats_53_3_mac_algorithms_use_awss_names() {
    let table = [
        (KeySpec::HmacSha256, Some("HMAC_SHA_256")),
        (KeySpec::HmacSha512, Some("HMAC_SHA_512")),
        (KeySpec::Ed25519, None),
        (KeySpec::EcdsaP256, None),
        (KeySpec::Rsa2048, None),
        (KeySpec::Rsa4096, None),
    ];
    for (spec, alg) in table {
        assert_eq!(
            KmsKeySpec::for_key_spec(spec).mac_algorithm(),
            alg,
            "{spec:?}"
        );
    }
}

#[tokio::test]
async fn formats_53_3_a_pasted_hmac_512_secret_proves_with_sha_512() {
    let o = owner(1);
    let mut i = scripted();
    i.exchange.profile = Some(ExchangeProfile {
        bring_your_own: vec![],
        pasted: vec![KeySpec::HmacSha512],
        passphrase: Passphrase::None,
    });
    let signed = o.sign(
        connect_body(Exchange::Bybit, KeyIntake::Pasted, KeySpec::HmacSha512),
        1,
    );
    let secret512 = "s".repeat(64);
    let p = i
        .connect(&signed, secret(&secret512, None), tn(NOW))
        .await
        .unwrap();
    assert_eq!(
        i.kms.inner.created.lock().unwrap()[0].spec,
        KmsKeySpec::Hmac512
    );
    assert!(kms_ops(&i).contains(&"kms:GenerateMac".to_string()));
    // The fake KMS answers with HMAC-SHA-512 only when asked for the HMAC_512 key's algorithm.
    assert_eq!(p.file.record.key_spec, KeySpec::HmacSha512);
}

#[tokio::test]
async fn formats_52_4_71_1_a_refused_import_keeps_its_refusal_when_the_deletion_fails() {
    // The refusal is what the user (or the alarm) needs to see; a 503 would invite a retry that the
    // retired statement refuses anyway. The failed deletion is re-driven (70.10).
    let o = owner(1);
    let signed = binance_pasted(&o);
    let h = signed.statement.hash().unwrap();
    for (refusal, want) in [
        (
            "IncorrectKeyMaterialException",
            IntakeError::key_check("KMS refused the key material: IncorrectKeyMaterialException"),
        ),
        (
            "AccessDeniedException",
            IntakeError::Refused(StatementRefusal::Internal),
        ),
    ] {
        let i = intake();
        i.kms.fail_on(
            "ImportKeyMaterial",
            KmsError::refused(refusal).with_request_id(aws_req(1)),
        );
        *i.kms.fail_also.lock().unwrap() = Some((
            "ScheduleKeyDeletion",
            KmsError::unavailable("ThrottlingException").with_request_id(aws_req(2)),
        ));
        let e = i
            .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
            .await
            .unwrap_err();
        assert_eq!(e, want, "{refusal}");
        // Retired first, so nothing resumes onto it; the failed deletion is recorded for the re-drive.
        assert!(i.guard.retired.lock().unwrap().contains(&h));
        let ops: Vec<(KmsOp, String)> = i
            .log
            .recs()
            .into_iter()
            .map(|r| (r.op, r.aws_request_id))
            .filter(|(op, _)| matches!(op, KmsOp::ImportKeyMaterial | KmsOp::ScheduleKeyDeletion))
            .collect();
        assert_eq!(
            ops,
            [
                (KmsOp::ImportKeyMaterial, aws_req(1)),
                (KmsOp::ScheduleKeyDeletion, aws_req(2))
            ]
        );
    }
}

#[tokio::test]
async fn formats_55_1_the_arn_is_kept_byte_for_byte() {
    let exact = "arn:aws:kms:eu-central-1:111122223333:key/0B7FD7DD-AaBb-2222-3333-444455556666";
    let o = owner(1);
    let i = intake();
    *i.kms.arn.lock().unwrap() = Some(exact.into());
    let p = i.connect(&byo_connect(&o), None, tn(NOW)).await.unwrap();
    assert_eq!(i.log.recs()[0].kms_key_arn.as_deref(), Some(exact));
    assert_eq!(p.file.record.kms_key_arn, exact);
    assert_eq!(p.file.record.key_ref, Hash32::of(exact.as_bytes()));
    assert_ne!(
        p.file.record.key_ref,
        Hash32::of(exact.to_lowercase().as_bytes())
    );
}

#[tokio::test]
async fn formats_61_13_lost_answers_in_the_owners_stream_are_recorded_too() {
    let o = owner(1);
    // ReplaceKey's passphrase seal, lost.
    let i = intake();
    let connect = i
        .connect(&okx(&o), secret(HMAC_SECRET, Some("pp")), tn(NOW))
        .await
        .unwrap();
    let r1 = connect.file.record.clone();
    drop(connect);
    let before = i.log.recs().len();
    i.kms.fail_on(
        "GenerateDataKey",
        KmsError::unavailable("reset after write"),
    );
    let e = i
        .apply(
            &r1,
            &replace_of(&o, &r1, 2),
            secret("", Some("new")),
            tn(NOW + 1),
        )
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable));
    let r = i.log.recs()[before..].to_vec();
    assert_eq!(r.len(), 1);
    assert_eq!(
        (
            r[0].op,
            r[0].aws_request_id.as_str(),
            r[0].statement_hash.as_ref(),
            &r[0].identity
        ),
        (KmsOp::GenerateDataKey, "", None, o.id())
    );
    assert_eq!(
        r[0].client_nonce,
        *kms_nonces(&i, "GenerateDataKey").last().unwrap()
    );
    // RemoveKey's deletion: lost → recorded; never reached → no record.
    for lost in [true, false] {
        let i = intake();
        i.guard
            .stored
            .lock()
            .unwrap()
            .insert(Hash32::of(ARN.as_bytes()), KeyStatus::Removed);
        let err = KmsError::unavailable("timeout");
        i.kms.fail_on(
            "ScheduleKeyDeletion",
            if lost { err } else { err.not_reached() },
        );
        let e = i.retire_removed(ARN, o.id()).await.unwrap_err();
        assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable));
        let r = i.log.recs();
        if lost {
            assert_eq!(r.len(), 1);
            assert_eq!(
                (
                    r[0].op,
                    r[0].aws_request_id.as_str(),
                    r[0].statement_hash.as_ref()
                ),
                (KmsOp::ScheduleKeyDeletion, "", None)
            );
        } else {
            assert!(r.is_empty());
        }
    }
}

#[tokio::test]
async fn formats_52_4_a_key_whose_create_record_failed_is_deleted_even_if_the_retire_mark_fails() {
    // Security re-review hardening: fail closed on a double fault.
    let o = owner(1);
    let mut i = scripted();
    i.log.fail_on = Some(KmsOp::CreateKey);
    *i.guard.fail_retiring.lock().unwrap() = true;
    let e = i
        .connect(&byo_connect(&o), None, tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::LedgerUnavailable));
    assert_eq!(
        i.kms.inner.deleted.lock().unwrap().as_slice(),
        &[ARN.to_string()]
    );
    assert!(!kms_ops(&i).contains(&"kms:GetPublicKey".to_string()));
}

// ------------------------------------------------------------------ contracts v0.28 (65, 67.16, 71)

#[tokio::test]
async fn formats_65_1_a_connect_key_with_a_label_is_malformed_before_any_work() {
    // Key files sit in plaintext under 10-year locks: a name, or a passphrase pasted into the
    // wrong field, would become permanent.
    let o = owner(1);
    for label in ["Alice's fund", "", "pp-secret-123"] {
        let i = scripted();
        let signed = o.sign(
            StatementBody::ConnectKey {
                tenant: None,
                exchange_host: None,
                canary_role: None,
                exchange: Exchange::Binance,
                intake: KeyIntake::BringYourOwn,
                key_spec: KeySpec::Ed25519,
                exchange_key_id: Some("XKEYID-1".into()),
                label: Some(label.into()),
            },
            1,
        );
        let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
        assert!(malformed(&e, "no label"), "{label:?}: {e:?}");
        if !label.is_empty() {
            assert!(
                !format!("{e} {e:?}").contains(label),
                "the label is never echoed"
            );
        }
        assert!(timeline(&i).is_empty(), "no pre-flight, no KMS, no record");
        assert!(i.guard.begins.lock().unwrap().is_empty());
        // The record builder refuses it too.
        let e = keys_intake::connect_record(&signed, ARN, None, None, tn(NOW)).unwrap_err();
        assert!(malformed(&e, "no label"), "{label:?}");
    }
}

fn claim_key(
    o: &Owner,
    signed: &pb_formats::statement::SignedStatement,
) -> (pb_formats::IdentityId, Hash32) {
    (o.id().clone(), signed.statement.hash().unwrap())
}

#[tokio::test]
async fn formats_67_16_apply_claims_the_statement_after_the_preflight_and_before_any_kms_call() {
    let o = owner(1);
    let i = scripted();
    let r1 = connected(&i, &o, true).await;
    let replace = replace_of(&o, &r1, 2);
    let before = timeline(&i).len();
    let a = i
        .apply(&r1, &replace, secret("", Some("new")), tn(NOW + 1))
        .await
        .unwrap();
    // The claim names this statement, with not_before = issued_at − 5 min (13.2).
    let (id, h) = claim_key(&o, &replace);
    assert_eq!(a.claimed, TestReplayClaim(id.clone(), h.clone()));
    assert_eq!(
        i.replay.asked.lock().unwrap().as_slice(),
        &[(id.clone(), h.clone(), NOW - 5 * 60 * 1000)]
    );
    assert_eq!(
        &timeline(&i)[before..],
        ["preflight", "kms:GenerateDataKey", "log:GenerateDataKey"]
    );
    // A replay or double submit: NonceReused, and no KMS call.
    let before = timeline(&i).len();
    let e = i
        .apply(&r1, &replace, secret("", Some("new")), tn(NOW + 2))
        .await
        .unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::NonceReused));
    assert_eq!(&timeline(&i)[before..], ["preflight"]);
    // The replay check can't be made: 503, and no KMS call.
    let replace3 = replace_of(&o, &r1, 3);
    *i.replay.down.lock().unwrap() = true;
    let before = timeline(&i).len();
    let e = i
        .apply(&r1, &replace3, secret("", Some("new")), tn(NOW + 3))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::LedgerUnavailable));
    assert_eq!(&timeline(&i)[before..], ["preflight"]);
}

#[tokio::test]
async fn formats_67_16_every_apply_path_statement_is_claimed_and_refusals_before_it_take_none() {
    let o = owner(1);
    let i = intake();
    let connect = i.connect(&byo_connect(&o), None, tn(NOW)).await.unwrap();
    let r1 = connect.file.record.clone();
    drop(connect);
    // Remove, attach: claimed, no KMS call.
    for body in [
        StatementBody::RemoveKey {
            key_ref: r1.key_ref.clone(),
        },
        StatementBody::AttachToTenant {
            key_ref: r1.key_ref.clone(),
            tenant: Hash32("cd".repeat(32)),
        },
    ] {
        let signed = o.sign(body, 9);
        let a = i.apply(&r1, &signed, None, tn(NOW + 1)).await.unwrap();
        assert_eq!(a.claimed, {
            let (id, h) = claim_key(&o, &signed);
            TestReplayClaim(id, h)
        });
    }
    // A stranger's statement and a failed pre-flight take no claim.
    let asked = i.replay.asked.lock().unwrap().len();
    let stranger = owner(2).sign(
        StatementBody::RemoveKey {
            key_ref: r1.key_ref.clone(),
        },
        3,
    );
    assert_eq!(
        i.apply(&r1, &stranger, None, tn(NOW + 1))
            .await
            .unwrap_err(),
        IntakeError::not_allowed()
    );
    // The pre-flight runs, refuses, and no claim follows; nor when it can't be made.
    for (refusal, want) in [
        (
            PreflightError::Refused(StatementRefusal::BadSignature),
            Ok(StatementRefusal::BadSignature),
        ),
        (
            PreflightError::Unavailable("chain unreadable".into()),
            Err(ApiErrorCode::S3Unavailable),
        ),
    ] {
        let calls = i.preflight.calls.lock().unwrap().len();
        *i.preflight.refuse.lock().unwrap() = Some(refusal);
        let e = i
            .apply(&r1, &replace_of(&o, &r1, 4), None, tn(NOW + 1))
            .await
            .unwrap_err();
        assert_eq!(e.to_api(), want);
        assert_eq!(i.preflight.calls.lock().unwrap().len(), calls + 1);
    }
    assert_eq!(i.replay.asked.lock().unwrap().len(), asked);
}

#[tokio::test]
async fn formats_67_16_a_seal_that_fails_after_the_claim_gives_the_claim_back() {
    let o = owner(1);
    let i = scripted();
    let r1 = connected(&i, &o, true).await;
    let replace = replace_of(&o, &r1, 2);
    for err in [
        KmsError::unavailable("timeout"),
        KmsError::refused("AccessDeniedException").with_request_id(aws_req(3)),
    ] {
        i.kms.inner.fail_on("GenerateDataKey", err.clone());
        let e = i
            .apply(&r1, &replace, secret("", Some("new")), tn(NOW + 1))
            .await
            .unwrap_err();
        // 71.1: a definite refusal is the box's fault; the stored key is never deleted here.
        let want = if err.kind == keys_intake::ports::KmsErrorKind::Refused {
            Err(StatementRefusal::Internal)
        } else {
            Ok(())
        };
        match want {
            Err(r) => assert_eq!(e, IntakeError::Refused(r)),
            Ok(()) => assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable)),
        }
        assert!(i.kms.inner.deleted.lock().unwrap().is_empty());
        assert!(
            i.replay.taken.lock().unwrap().is_empty(),
            "{err:?}: released"
        );
    }
    assert_eq!(i.replay.released.lock().unwrap().len(), 2);
    // So the user's retry of the same statement goes through.
    *i.kms.inner.fail.lock().unwrap() = None;
    let _applied = i
        .apply(&r1, &replace, secret("", Some("new")), tn(NOW + 2))
        .await
        .unwrap();
}

#[tokio::test]
async fn formats_71_1_a_definite_kms_refusal_after_create_deletes_the_new_key_never_a_resumed_one()
{
    let o = owner(1);
    for (op, signed, pasted) in [
        (
            "GetParametersForImport",
            binance_pasted(&o),
            secret(BINANCE_HMAC, None),
        ),
        ("GenerateDataKey", okx(&o), secret(HMAC_SECRET, Some("pp"))),
        ("GetPublicKey", byo_connect(&o), None),
    ] {
        // This attempt's key: Internal, retired and deleted.
        let i = intake();
        i.kms.fail_on(
            op,
            KmsError::refused("AccessDeniedException").with_request_id(aws_req(5)),
        );
        let e = i
            .connect(&signed, pasted.clone(), tn(NOW))
            .await
            .unwrap_err();
        assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal), "{op}");
        assert_eq!(
            i.kms.deleted.lock().unwrap().as_slice(),
            &[ARN.to_string()],
            "{op}"
        );
        assert!(i
            .guard
            .retired
            .lock()
            .unwrap()
            .contains(&signed.statement.hash().unwrap()));
        assert!(i.kms.imported.lock().unwrap().is_empty());
        // A resumed key (it may be stored already): Internal, but never deleted here.
        let i = intake();
        made_for(&i, &signed.statement.hash().unwrap());
        i.kms.fail_on(
            op,
            KmsError::refused("AccessDeniedException").with_request_id(aws_req(6)),
        );
        let e = i.connect(&signed, pasted, tn(NOW)).await.unwrap_err();
        assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal), "{op}");
        assert!(i.kms.deleted.lock().unwrap().is_empty(), "{op}");
        // It really got to that call (not an earlier refusal), on the resumed key.
        assert!(i.kms.calls().iter().any(|c| c == op), "{op}");
        assert_eq!(create_keys(&i), 0);
    }
    // The proof and the import on a resumed key: Internal too, never deleted.
    for op in ["GenerateMac", "ImportKeyMaterial"] {
        let signed = binance_pasted(&o);
        let i = intake();
        made_for(&i, &signed.statement.hash().unwrap());
        i.kms.fail_on(
            op,
            KmsError::refused("AccessDeniedException").with_request_id(aws_req(7)),
        );
        let e = i
            .connect(&signed, secret(BINANCE_HMAC, None), tn(NOW))
            .await
            .unwrap_err();
        assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal), "{op}");
        assert!(i.kms.deleted.lock().unwrap().is_empty(), "{op}");
        assert!(i.kms.calls().iter().any(|c| c == op), "{op}");
    }
}

#[tokio::test]
async fn formats_71_2_a_create_key_answer_without_a_request_id_is_deleted_even_if_that_fails() {
    let o = owner(1);
    let signed = byo_connect(&o);
    let h = signed.statement.hash().unwrap();
    // A: the deletion is refused. Best effort: the lost CreateKey's 503 is what is reported.
    let i = intake();
    *i.kms.blank_ids.lock().unwrap() = true;
    *i.kms.fail_also.lock().unwrap() = Some((
        "ScheduleKeyDeletion",
        KmsError::refused("AccessDeniedException"),
    ));
    let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable));
    let r = i.log.recs();
    assert_eq!(
        (
            r[0].op,
            r[0].aws_request_id.as_str(),
            r[0].kms_key_arn.as_deref()
        ),
        (KmsOp::CreateKey, "", None)
    );
    assert_eq!(r[1].op, KmsOp::ScheduleKeyDeletion);
    assert_eq!(r[1].statement_hash, Some(h.clone()));
    assert_ne!(r[1].client_nonce, r[0].client_nonce);
    assert!(i.guard.created.lock().unwrap().is_empty());
    // The retry creates under the same claim.
    *i.kms.blank_ids.lock().unwrap() = false;
    *i.kms.fail_also.lock().unwrap() = None;
    let _done = i.connect(&signed, None, tn(NOW + 1)).await.unwrap();
    assert_eq!(
        (create_keys(&i), i.log.started.lock().unwrap().len()),
        (2, 1)
    );
    // B: the lost CreateKey's own record fails: the key is still deleted first.
    let mut s = scripted();
    *s.kms.inner.blank_ids.lock().unwrap() = true;
    s.log.fail_on = Some(KmsOp::CreateKey);
    let e = s.connect(&signed, None, tn(NOW)).await.unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::LedgerUnavailable));
    assert_eq!(
        s.kms.inner.deleted.lock().unwrap().as_slice(),
        &[ARN.to_string()]
    );
}

#[tokio::test]
async fn formats_71_2_an_unchecked_arn_is_never_deleted_on_the_word_of_a_lost_answer() {
    // Security review S3: the answer is otherwise treated as lost, so its ARN is checked first.
    let o = owner(1);
    let signed = byo_connect(&o);
    // Not in the box's own account and region: no deletion, and an alarm.
    let i = intake();
    *i.kms.blank_ids.lock().unwrap() = true;
    *i.kms.arn.lock().unwrap() = Some(
        "arn:aws:kms:eu-central-1:999999999999:key/0b7fd7dd-1111-2222-3333-444455556666".into(),
    );
    let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal));
    assert!(i.kms.deleted.lock().unwrap().is_empty());
    // A key with a stored chain (an adapter bug naming a live key): no deletion, and an alarm.
    let i = intake();
    *i.kms.blank_ids.lock().unwrap() = true;
    i.guard
        .stored
        .lock()
        .unwrap()
        .insert(Hash32::of(ARN.as_bytes()), KeyStatus::Active);
    let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal));
    assert!(i.kms.deleted.lock().unwrap().is_empty());
    // The store can't be read: left to the orphan cleanup by nonce; the lost CreateKey's 503.
    let i = intake();
    *i.kms.blank_ids.lock().unwrap() = true;
    *i.guard.stored_down.lock().unwrap() = true;
    let e = i.connect(&signed, None, tn(NOW)).await.unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable));
    assert!(i.kms.deleted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn formats_67_16_connect_key_never_uses_the_apply_path_replay_port() {
    // ConnectKey keeps its 52.1 IntakeStarted claim; box-rulebook claims it at write.
    let o = owner(1);
    let i = intake();
    let _done = i.connect(&byo_connect(&o), None, tn(NOW)).await.unwrap();
    let i2 = intake();
    let _done2 = i2
        .connect(&okx(&o), secret(HMAC_SECRET, Some("pp")), tn(NOW))
        .await
        .unwrap();
    assert!(i.replay.asked.lock().unwrap().is_empty());
    assert!(i2.replay.asked.lock().unwrap().is_empty());
}

#[test]
fn formats_42_1_open_passphrase_round_trips_and_refuses_anything_else() {
    use keys_intake::seal::open_passphrase;
    let a = Hash32::of(ARN.as_bytes());
    let b = Hash32::of(b"arn:aws:kms:eu-central-1:111122223333:key/another");
    let dk = data_key(32);
    let s = seal_passphrase(&dk, &a, b"okx passphrase").unwrap();
    assert_eq!(
        open_passphrase(&dk.plaintext, &s, &a).unwrap().as_str(),
        "okx passphrase"
    );
    // Another key ref, another data key, a short key, another algorithm or kind, a flipped bit, a bad nonce.
    assert_eq!(open_passphrase(&dk.plaintext, &s, &b), Err(SealError));
    assert_eq!(open_passphrase(&[8u8; 32], &s, &a), Err(SealError));
    assert_eq!(open_passphrase(&dk.plaintext[..16], &s, &a), Err(SealError));
    let mut t = s.clone();
    t.alg = "AES-128-GCM".into();
    assert_eq!(open_passphrase(&dk.plaintext, &t, &a), Err(SealError));
    let mut t = s.clone();
    t.context.kind = "other".into();
    assert_eq!(open_passphrase(&dk.plaintext, &t, &a), Err(SealError));
    let mut t = s.clone();
    let mut ct = t.ciphertext.decode().unwrap();
    ct[0] ^= 1;
    t.ciphertext = B64u::encode(&ct);
    assert_eq!(open_passphrase(&dk.plaintext, &t, &a), Err(SealError));
    let mut t = s.clone();
    t.nonce = B64u::encode(&[0u8; 8]);
    assert_eq!(open_passphrase(&dk.plaintext, &t, &a), Err(SealError));
}

/// FORMATS 42.1: a key whose exchange signs with a passphrase (OKX) gets it opened for the check only:
/// Decrypt recorded in the owner's stream before use, the plaintext handed to the exchange's check, redacted in Debug.
#[tokio::test]
async fn formats_42_1_a_key_check_opens_the_sealed_passphrase() {
    let i = scripted();
    let o = owner(1);
    let mut r1 = connected(&i, &o, false).await;
    let k = [5u8; 32];
    i.kms
        .inner
        .data_keys
        .lock()
        .unwrap()
        .push((k, kms_context(&r1.key_ref)));
    let dk = PassphraseDataKey {
        plaintext: Zeroizing::new(k.to_vec()),
        encrypted_data_key: b"edk".to_vec(),
        kms_key_arn: "arn:passphrase-key".into(),
    };
    r1.passphrase = Some(seal_passphrase(&dk, &r1.key_ref, b"okx passphrase").unwrap());
    *i.exchange.inner.check.lock().unwrap() = Ok(good_verification(NOW + 5));
    i.check(&r1).await.unwrap();
    let req = i
        .exchange
        .inner
        .requests
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert_eq!(
        req.passphrase.as_deref().map(String::as_str),
        Some("okx passphrase")
    );
    assert!(
        !format!("{req:?}").contains("okx passphrase"),
        "Debug redacts it"
    );
    let last = i.log.inner.records.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        (last.0, last.1, last.3),
        (
            KmsOp::Decrypt,
            Some(r1.key_ref.clone()),
            o.record.identity.clone()
        )
    );
    // A key without a passphrase calls no Decrypt.
    r1.passphrase = None;
    let before = i.log.inner.records.lock().unwrap().len();
    i.check(&r1).await.unwrap();
    assert!(i
        .exchange
        .inner
        .requests
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .passphrase
        .is_none());
    assert_eq!(i.log.inner.records.lock().unwrap().len(), before);
}

/// FORMATS 71.57: a key of an exchange that requires a passphrase but has none sealed is the box's fault (Internal),
/// never ExchangeUnavailable; no exchange call is made.
#[tokio::test]
async fn formats_71_57_a_required_passphrase_missing_is_internal() {
    let i = scripted();
    let o = owner(1);
    let mut r1 = connected(&i, &o, false).await;
    r1.exchange = Exchange::Okx;
    r1.passphrase = None;
    let before = i.exchange.inner.requests.lock().unwrap().len();
    assert_eq!(
        i.check(&r1).await.unwrap_err(),
        IntakeError::Refused(StatementRefusal::Internal)
    );
    assert_eq!(i.exchange.inner.requests.lock().unwrap().len(), before);
}

/// FORMATS 71.75: a canary identity's pasted key that the exchange check refuses is still sealed (it is meant to be
/// refused and stays connected for the re-checks); an ordinary identity's is refused before any key exists.
#[tokio::test]
async fn formats_71_75_a_canary_refused_pasted_key_is_still_sealed() {
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Okx, KeyIntake::Pasted, KeySpec::HmacSha256),
        1,
    );
    let withdraw = pb_formats::keys::KeyVerification {
        source_ip_refused: false,
        withdrawals_disabled: false,
        ..good_verification(NOW)
    };
    // Ordinary: refused, nothing created.
    let i = intake();
    *i.exchange.pasted_check.lock().unwrap() = Ok(withdraw.clone());
    assert!(i
        .connect(
            &signed,
            secret("0123456789abcdef0123456789abcdef", Some("pp")),
            tn(NOW)
        )
        .await
        .is_err());
    assert!(i.kms.calls().is_empty());
    // Canary, but the exchange reports the key ACCEPTABLE: never connected (box-main alarms).
    let mut i = intake();
    i.cfg.canary_identities = vec![o.id().clone()];
    *i.exchange.pasted_check.lock().unwrap() = Ok(good_verification(NOW));
    assert_eq!(
        i.connect(
            &signed,
            secret("0123456789abcdef0123456789abcdef", Some("pp")),
            tn(NOW)
        )
        .await
        .unwrap_err(),
        IntakeError::key_check(keys_intake::CANARY_ACCEPTED)
    );
    assert!(i.kms.calls().is_empty());
    // Canary: sealed, recorded PendingVerification (its first key check records the refusal).
    let mut i = intake();
    i.cfg.canary_identities = vec![o.id().clone()];
    *i.exchange.pasted_check.lock().unwrap() = Ok(withdraw);
    let done = i
        .connect(
            &signed,
            secret("0123456789abcdef0123456789abcdef", Some("pp")),
            tn(NOW),
        )
        .await
        .unwrap();
    assert_eq!(
        done.file.record.status,
        pb_formats::keys::KeyStatus::PendingVerification
    );
    assert!(!i.kms.calls().is_empty());
    assert!(i.expect_refused(o.id()) && !i.expect_refused(owner(2).id()));
}

/// FORMATS 71.140: a canary's G key connects when its exchange reports it acceptable, and the record carries the
/// role; a G the exchange refuses is not connected (G must be Active); a role from an ordinary identity is malformed.
#[tokio::test]
async fn formats_71_140_a_g_canary_key_connects_when_acceptable() {
    use pb_formats::keys::CanaryRole;
    let o = owner(1);
    let with_role = |role: Option<CanaryRole>| {
        let mut body = connect_body(Exchange::Okx, KeyIntake::Pasted, KeySpec::HmacSha256);
        if let StatementBody::ConnectKey { canary_role, .. } = &mut body {
            *canary_role = role;
        }
        o.sign(body, 1)
    };
    let pasted = || secret("0123456789abcdef0123456789abcdef", Some("pp"));
    let mut i = intake();
    i.cfg.canary_identities = vec![o.id().clone()];
    *i.exchange.pasted_check.lock().unwrap() = Ok(good_verification(NOW));
    let done = i
        .connect(&with_role(Some(CanaryRole::G)), pasted(), tn(NOW))
        .await
        .unwrap();
    assert_eq!(done.file.record.canary_role, Some(CanaryRole::G));
    assert!(!i.expect_refused_key(o.id(), Some(CanaryRole::G)));
    assert!(
        i.expect_refused_key(o.id(), Some(CanaryRole::X)) && i.expect_refused_key(o.id(), None)
    );
    // W stays must-be-refused: acceptable → never connected.
    let mut i = intake();
    i.cfg.canary_identities = vec![o.id().clone()];
    *i.exchange.pasted_check.lock().unwrap() = Ok(good_verification(NOW));
    assert_eq!(
        i.connect(&with_role(Some(CanaryRole::W)), pasted(), tn(NOW))
            .await
            .unwrap_err(),
        IntakeError::key_check(keys_intake::CANARY_ACCEPTED)
    );
    // A refused G is not sealed.
    let mut i = intake();
    i.cfg.canary_identities = vec![o.id().clone()];
    *i.exchange.pasted_check.lock().unwrap() = Ok(pb_formats::keys::KeyVerification {
        withdrawals_disabled: false,
        ..good_verification(NOW)
    });
    assert!(i
        .connect(&with_role(Some(CanaryRole::G)), pasted(), tn(NOW))
        .await
        .is_err());
    assert!(i.kms.calls().is_empty());
    // An ordinary identity may not name a role.
    let i = intake();
    *i.exchange.pasted_check.lock().unwrap() = Ok(good_verification(NOW));
    assert!(matches!(
        i.connect(&with_role(Some(CanaryRole::G)), pasted(), tn(NOW))
            .await,
        Err(IntakeError::Refused(StatementRefusal::Malformed { .. }))
    ));
}

// ------------------------------------------------------------------ FORMATS §71.125: bring-your-own in two steps

/// Step 1: a bring-your-own connect names no id and a pasted one needs it; either mismatch is Malformed before any KMS
/// call or exchange request.
#[tokio::test]
async fn spec_71_125_step_1_id_rules_are_checked_before_any_kms_call() {
    let i = intake();
    let o = owner(1);
    let mut byo = connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519);
    if let StatementBody::ConnectKey {
        exchange_key_id, ..
    } = &mut byo
    {
        *exchange_key_id = Some("XKEYID-1".into());
    }
    let e = i.connect(&o.sign(byo, 1), None, tn(NOW)).await.unwrap_err();
    assert!(
        malformed(&e, "bring-your-own takes no exchange_key_id"),
        "{e:?}"
    );
    let mut pasted = connect_body(Exchange::Okx, KeyIntake::Pasted, KeySpec::HmacSha256);
    if let StatementBody::ConnectKey {
        exchange_key_id, ..
    } = &mut pasted
    {
        *exchange_key_id = None;
    }
    let e = i
        .connect(&o.sign(pasted, 2), secret(HMAC_SECRET, Some("pp")), tn(NOW))
        .await
        .unwrap_err();
    assert!(
        malformed(&e, "pasted intake needs the exchange_key_id"),
        "{e:?}"
    );
    assert!(i.kms.calls().is_empty(), "no KMS key");
    assert!(i.exchange.requests.lock().unwrap().is_empty());
}

/// Step 1: the bring-your-own key is made in KMS and recorded AwaitingKeyId, with no id and its public key; it is not
/// checkable until step 2.
#[tokio::test]
async fn spec_71_125_byo_connect_awaits_its_id_with_the_kms_public_key() {
    let i = intake();
    let o = owner(1);
    let p = i.connect(&byo_connect(&o), None, tn(NOW)).await.unwrap();
    let r = p.file.record.clone();
    assert_eq!(
        (&r.status, r.exchange_key_id.as_ref()),
        (&KeyStatus::AwaitingKeyId, None)
    );
    assert_eq!(r.public_key, Some(pb_formats::B64u::encode(b"spki-der")));
    assert_eq!(
        p.public_key, r.public_key,
        "the outcome returns the same key"
    );
    rulebook_accepts(None, &p.file, &o.record).unwrap();
    drop(p);
    assert_eq!(i.check(&r).await.unwrap_err(), IntakeError::not_allowed());
    assert!(
        i.exchange.requests.lock().unwrap().is_empty(),
        "never checked"
    );
}

/// Step 2: SetExchangeKeyId only on a bring-your-own key awaiting its id, by its owner.
#[tokio::test]
async fn spec_71_125_set_exchange_key_id_only_on_an_awaiting_byo_key_by_its_owner() {
    let i = intake();
    let o = owner(1);
    let p = i.connect(&byo_connect(&o), None, tn(NOW)).await.unwrap();
    let r1 = p.file.record.clone();
    drop(p);
    let set = |who: &Owner, r: &KeyRecord, n: u8| {
        who.sign(
            StatementBody::SetExchangeKeyId {
                key_ref: r.key_ref.clone(),
                exchange_key_id: "XKEYID-9".into(),
            },
            n,
        )
    };
    assert_eq!(
        i.apply(&r1, &set(&owner(2), &r1, 2), None, tn(NOW))
            .await
            .unwrap_err(),
        IntakeError::not_allowed(),
        "a non-owner"
    );
    let a = i.apply(&r1, &set(&o, &r1, 3), None, tn(NOW)).await.unwrap();
    let r2 = a.prepared.file.record.clone();
    assert_eq!(
        (r2.seq, r2.exchange_key_id.as_deref(), &r2.status),
        (2, Some("XKEYID-9"), &KeyStatus::PendingVerification)
    );
    assert_eq!(r2.public_key, r1.public_key);
    rulebook_accepts(Some(&r1), &a.prepared.file, &o.record).unwrap();
    let not_awaiting = IntakeError::Refused(StatementRefusal::KeyNotAwaitingId);
    assert_eq!(
        i.apply(&r2, &set(&o, &r2, 4), None, tn(NOW))
            .await
            .unwrap_err(),
        not_awaiting,
        "PendingVerification"
    );
    let mut active = r2.clone();
    active.status = KeyStatus::Active;
    assert_eq!(
        i.apply(&active, &set(&o, &active, 5), None, tn(NOW))
            .await
            .unwrap_err(),
        not_awaiting,
        "Active"
    );
    let mut removed = r1.clone();
    removed.status = KeyStatus::Removed;
    assert!(
        i.apply(&removed, &set(&o, &removed, 6), None, tn(NOW))
            .await
            .is_err(),
        "Removed"
    );
    // A pasted key never awaits an id.
    let s = scripted();
    let pasted = connected(&s, &o, true).await;
    assert_eq!(
        s.apply(&pasted, &set(&o, &pasted, 7), None, tn(NOW))
            .await
            .unwrap_err(),
        not_awaiting,
        "pasted"
    );
}

/// What binds the id to the key is the check: an id whose registered public key isn't this key fails authentication at
/// the exchange, and the check is Refused.
#[tokio::test]
async fn spec_71_125_an_id_registered_with_another_public_key_is_refused_at_the_check() {
    let i = intake();
    let o = owner(1);
    let r1 = i
        .connect(&byo_connect(&o), None, tn(NOW))
        .await
        .unwrap()
        .file
        .record
        .clone();
    let r2 = set_id!(i, o, r1, "someone-elses-key", 2);
    *i.exchange.check.lock().unwrap() = Err(ExchangeError::Rejected("-2015".into()));
    assert_eq!(
        i.check(&r2).await.unwrap_err(),
        IntakeError::Refused(StatementRefusal::ExchangeRejected {
            code: "-2015".into()
        })
    );
    assert_eq!(
        i.exchange.requests.lock().unwrap()[0].exchange_key_id,
        "someone-elses-key",
        "signed with this KMS key under that id"
    );
}

/// RemoveKey works while the key awaits its id, and the removed key's KMS key is scheduled for deletion (§52.4).
#[tokio::test]
async fn spec_71_125_remove_while_awaiting_the_id_schedules_the_deletion() {
    let i = intake();
    let o = owner(1);
    let p = i.connect(&byo_connect(&o), None, tn(NOW)).await.unwrap();
    let r1 = p.file.record.clone();
    drop(p);
    let remove = o.sign(
        StatementBody::RemoveKey {
            key_ref: r1.key_ref.clone(),
        },
        2,
    );
    let a = i.apply(&r1, &remove, None, tn(NOW)).await.unwrap();
    assert_eq!(a.prepared.file.record.status, KeyStatus::Removed);
    rulebook_accepts(Some(&r1), &a.prepared.file, &o.record).unwrap();
    i.guard
        .stored
        .lock()
        .unwrap()
        .insert(r1.key_ref.clone(), KeyStatus::Removed);
    i.retire_removed(ARN, o.id()).await.unwrap();
    assert_eq!(i.kms.deleted.lock().unwrap().as_slice(), &[ARN.to_string()]);
}

/// FORMATS 71.143: right after this attempt's own import, KMS may still see the key as PendingImport. An
/// InvalidState proof answer is re-asked with a fresh nonce: once → accepted, key kept, two GenerateMac nonces;
/// every time → a resumable 503 (KmsUnavailable), never Internal, never a deletion. IncorrectKeyMaterial stays the
/// user's KeyCheckFailed; AccessDenied on the proof stays Internal with the deletion.
#[tokio::test]
async fn formats_71_143_pending_import_after_our_own_import_is_transient() {
    let o = owner(1);
    let invalid = || KmsError::refused("KMSInvalidStateException").with_request_id(aws_req(1));
    let macs = |i: &TestIntake| {
        i.kms
            .nonces
            .lock()
            .unwrap()
            .iter()
            .filter(|(op, _)| op == "GenerateMac")
            .map(|(_, n)| n.clone())
            .collect::<Vec<_>>()
    };

    // Once: accepted on the re-ask, key kept.
    let i = intake();
    i.kms.fail_on("GenerateMac", invalid());
    *i.kms.fail_once.lock().unwrap() = true;
    let done = i
        .connect(&binance_pasted(&o), secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap();
    assert_eq!(done.file.record.status, KeyStatus::PendingVerification);
    assert!(i.kms.deleted.lock().unwrap().is_empty());
    let n = macs(&i);
    assert_eq!(n.len(), 2, "{n:?}");
    assert_ne!(n[0], n[1], "a fresh nonce per attempt (61.1)");

    // Every time: a 503 after the bound, the key kept for the resume.
    let i = intake();
    i.kms.fail_on("GenerateMac", invalid());
    let e = i
        .connect(&binance_pasted(&o), secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e.to_api(), Err(ApiErrorCode::KmsUnavailable), "{e:?}");
    assert!(i.kms.deleted.lock().unwrap().is_empty());
    assert_eq!(
        macs(&i).len(),
        keys_intake::IMPORT_SETTLE_WAITS_MS.len() + 1
    );

    // The settings check right after the import keeps reading not Enabled: re-read up to the bound, then a 503.
    let i = intake();
    *i.kms.settings.lock().unwrap() = Some(KmsError::refused("settings: KeyDisabled(\"arn\")"));
    let e = i
        .connect(&binance_pasted(&o), secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(
        e.to_api(),
        Err(ApiErrorCode::KmsUnavailable),
        "a key that stays not Enabled: 503 after the bound, not Internal"
    );
    assert!(i.kms.deleted.lock().unwrap().is_empty());
    assert_eq!(
        i.kms.settings_checked.lock().unwrap().len(),
        keys_intake::IMPORT_SETTLE_WAITS_MS.len() + 1
    );

    // Unchanged: AccessDenied on the proof is Internal, and this attempt's key is deleted.
    let i = intake();
    i.kms.fail_on(
        "GenerateMac",
        KmsError::refused("AccessDeniedException").with_request_id(aws_req(2)),
    );
    let e = i
        .connect(&binance_pasted(&o), secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert_eq!(e, IntakeError::Refused(StatementRefusal::Internal));
    assert!(!i.kms.deleted.lock().unwrap().is_empty());
    assert_eq!(macs(&i).len(), 1, "a definite refusal is not re-asked");

    // Unchanged: IncorrectKeyMaterial on the import is the user's KeyCheckFailed.
    let i = intake();
    i.kms.fail_on(
        "ImportKeyMaterial",
        KmsError::refused("IncorrectKeyMaterialException").with_request_id(aws_req(3)),
    );
    let e = i
        .connect(&binance_pasted(&o), secret(BINANCE_HMAC, None), tn(NOW))
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            IntakeError::Refused(StatementRefusal::KeyCheckFailed { .. })
        ),
        "{e:?}"
    );
}
