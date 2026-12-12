//! FORMATS 5 (verifying a signed statement) with rule 13.2. Test names carry the rule they cover.

// Test tables pair a case name with a tamper function.
#![allow(clippy::type_complexity)]

mod common;
use common::*;
use keys_passkeys::authdata::{FLAG_UP, FLAG_UV};
use keys_passkeys::*;
use pb_formats::api::{ApiErrorCode, StatementRefusal};
use pb_formats::record::RecordBody;
use pb_formats::statement::StatementBody;
use pb_formats::{B64u, Hash32};

fn setup(alg: Alg) -> (SoftKey, Chained) {
    let key = SoftKey::new(alg);
    let rec = register_chained(&key);
    (key, rec)
}

fn refused_assertion(tweak: impl FnOnce(&mut AssertParts)) -> Refusal {
    let (key, rec) = setup(Alg::Es256);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let mut parts = AssertParts::new(&key, &st);
    tweak(&mut parts);
    verify(&parts.sign(&key, &st), rec.chain()).expect_err("must be refused")
}

// ------------------------------------------------------------------ positives

#[test]
fn formats_5_accepts_statements_signed_with_each_algorithm() {
    for alg in ALL_ALGS {
        let (key, rec) = setup(alg);
        let st = statement(&rec.identity, remove_key_body(), 1);
        let v = verify(&sign(&key, &st), rec.chain()).unwrap_or_else(|e| panic!("{alg:?}: {e}"));
        assert_eq!(v.statement_hash(), &st.hash().unwrap());
        assert_eq!(v.identity(), &rec.identity);
        assert_eq!(v.kind(), "remove_key");
        assert_eq!(v.credential_id().decode().unwrap(), key.cred_id);
        assert_eq!(
            v.record(),
            (
                rec.seq,
                &pb_formats::canonical::canonical_hash(&*rec).unwrap()
            ),
            "bound to the record it was checked against"
        );
        assert_eq!(
            v.accepted_record_body(None),
            RecordBody::StatementAccepted {
                statement_hash: st.hash().unwrap(),
                identity: rec.identity.clone(),
                statement_kind: "remove_key".into(),
                head: None,
                backfilled: false
            }
        );
    }
}

#[test]
fn formats_5_4_sign_count_zero_and_extensions_accepted() {
    // Synced passkeys report signCount 0 (the soft authenticator always does).
    let (key, rec) = setup(Alg::EdDsa);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let mut parts = AssertParts::new(&key, &st);
    parts.ext = Some(enc(&C::M(vec![(text("credProtect"), int(1))])));
    verify(&parts.sign(&key, &st), rec.chain()).unwrap();
}

// ------------------------------------------------------------------ 5.1

#[test]
fn formats_5_1_refuses_unknown_version() {
    let (key, rec) = setup(Alg::Es256);
    let mut st = statement(&rec.identity, remove_key_body(), 1);
    st.v = 2;
    assert_eq!(
        verify(&sign(&key, &st), rec.chain()).unwrap_err(),
        Refusal::UnsupportedVersion
    );
}

#[test]
fn formats_5_1_refuses_identity_without_record() {
    let (key, rec) = setup(Alg::Es256);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let r = verify_statement(
        &cfg(),
        &sign(&key, &st),
        None,
        None,
        tn(NOW),
        &Fresh,
        &allow_all,
    );
    assert_eq!(r.unwrap_err(), Refusal::UnknownIdentity);
}

#[test]
fn formats_5_1_refuses_statement_for_another_identity() {
    let (key, rec) = setup(Alg::Es256);
    let st = statement(&Hash32("cd".repeat(32)), remove_key_body(), 1);
    assert_eq!(
        verify(&sign(&key, &st), rec.chain()).unwrap_err(),
        Refusal::UnknownIdentity
    );
}

#[test]
fn formats_5_1_refuses_keys_host_not_the_records() {
    let two = PasskeyConfig::new(&[HOST, OTHER_HOST], &[DOCS_ORIGIN]).unwrap();
    let (key, rec) = setup(Alg::Es256);
    let mut st = statement(&rec.identity, remove_key_body(), 1);
    st.keys_host = OTHER_HOST.into();
    // Signed honestly for the other host, still refused: the identity belongs to HOST.
    let signed = sign(&key, &st);
    assert_eq!(
        verify_statement(
            &two,
            &signed,
            None,
            Some(rec.chain()),
            tn(NOW),
            &Fresh,
            &allow_all
        )
        .unwrap_err(),
        Refusal::KeysHostMismatch
    );
}

#[test]
fn formats_13_5_refuses_record_host_not_served_by_this_box() {
    let only_other = PasskeyConfig::new(&[OTHER_HOST], &[DOCS_ORIGIN]).unwrap();
    let (key, rec) = setup(Alg::Es256);
    let st = statement(&rec.identity, remove_key_body(), 1);
    assert_eq!(
        verify_statement(
            &only_other,
            &sign(&key, &st),
            None,
            Some(rec.chain()),
            tn(NOW),
            &Fresh,
            &allow_all
        )
        .unwrap_err(),
        Refusal::KeysHostNotServed
    );
}

#[test]
fn formats_5_1_refuses_nonce_not_16_bytes() {
    let (key, rec) = setup(Alg::Es256);
    let mut st = statement(&rec.identity, remove_key_body(), 1);
    st.nonce = B64u::encode(&[1; 15]);
    assert!(matches!(
        verify(&sign(&key, &st), rec.chain()),
        Err(Refusal::Malformed("nonce"))
    ));
}

// ------------------------------------------------------------------ 5.2

#[test]
fn formats_5_2_refuses_credential_not_in_record() {
    assert_eq!(
        refused_assertion(|p| p.cred_id = vec![3; 16]),
        Refusal::UnknownCredential
    );
}

#[test]
fn formats_5_2_refuses_another_identitys_passkey() {
    let (_, rec) = setup(Alg::Es256);
    let (other_key, _) = setup(Alg::Es256);
    let st = statement(&rec.identity, remove_key_body(), 1);
    assert_eq!(
        verify(&sign(&other_key, &st), rec.chain()).unwrap_err(),
        Refusal::UnknownCredential
    );
}

// ------------------------------------------------------------------ 5.3

#[test]
fn formats_5_3_refuses_create_type() {
    assert_eq!(
        refused_assertion(|p| p.typ = "webauthn.create".into()),
        Refusal::WrongCeremonyType
    );
}

#[test]
fn formats_5_3_refuses_challenge_of_another_statement() {
    let (key, rec) = setup(Alg::Es256);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let other = statement(&rec.identity, remove_key_body(), 2);
    let mut parts = AssertParts::new(&key, &st);
    parts.challenge = other.challenge().unwrap().to_vec();
    assert_eq!(
        verify(&parts.sign(&key, &st), rec.chain()).unwrap_err(),
        Refusal::ChallengeMismatch
    );
}

#[test]
fn formats_5_3_refuses_statement_changed_after_signing() {
    let (key, rec) = setup(Alg::Es256);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let mut signed = sign(&key, &st);
    signed.statement.body = StatementBody::RemoveKey {
        key_ref: Hash32("ef".repeat(32)),
    };
    assert_eq!(
        verify(&signed, rec.chain()).unwrap_err(),
        Refusal::ChallengeMismatch
    );
}

#[test]
fn spec_docs_sign_in_can_never_authorise_a_key_action() {
    // SPEC "Passkeys and identity" / FORMATS 5.3: a Related Origin Request from `docs.capcore.dev` uses
    // the keys host as RP ID, so rpIdHash matches and the signature is genuine, but the origin is the
    // docs site. The box refuses it.
    let r = refused_assertion(|p| p.origin = DOCS_ORIGIN.into());
    assert_eq!(r, Refusal::WrongOrigin);
    assert_eq!(r.to_api(), Ok(StatementRefusal::OriginMismatch));
}

#[test]
fn formats_5_3_refuses_near_miss_origins() {
    for origin in [
        format!("http://{HOST}"),
        format!("https://{HOST}:53030"),
        format!("https://{HOST}/"),
        "https://capcore.dev".into(),
        format!("https://a.{HOST}"),
    ] {
        assert_eq!(
            refused_assertion(|p| p.origin = origin.clone()),
            Refusal::WrongOrigin,
            "{origin}"
        );
    }
}

#[test]
fn formats_5_3_refuses_cross_origin() {
    assert_eq!(
        refused_assertion(|p| p.cd_extra = r#","crossOrigin":true"#.into()),
        Refusal::CrossOrigin
    );
    assert_eq!(
        refused_assertion(
            |p| p.cd_extra = format!(r#","crossOrigin":false,"topOrigin":"{DOCS_ORIGIN}""#)
        ),
        Refusal::CrossOrigin
    );
}

#[test]
fn formats_5_3_refuses_duplicate_type_member() {
    let r = refused_assertion(|p| p.cd_extra = r#","type":"webauthn.get""#.into());
    assert!(matches!(r, Refusal::Malformed(_)), "{r:?}");
}

// ------------------------------------------------------------------ 5.4

#[test]
fn formats_5_4_refuses_rp_id_hash_of_docs_or_parent() {
    assert_eq!(
        refused_assertion(|p| p.rp_host = "docs.capcore.dev".into()),
        Refusal::RpIdHashMismatch
    );
    assert_eq!(
        refused_assertion(|p| p.rp_host = "capcore.dev".into()),
        Refusal::RpIdHashMismatch
    );
}

#[test]
fn formats_5_4_refuses_without_up_or_uv() {
    assert_eq!(
        refused_assertion(|p| p.flags = FLAG_UV),
        Refusal::UserNotPresent
    );
    assert_eq!(
        refused_assertion(|p| p.flags = FLAG_UP),
        Refusal::UserNotVerified
    );
}

#[test]
fn formats_5_4_refuses_attested_data_and_trailing_bytes() {
    assert_eq!(
        refused_assertion(|p| p.attested = Some((vec![1; 16], SoftKey::new(Alg::EdDsa).cose()))),
        Refusal::AttestedCredentialData
    );
    assert!(matches!(
        refused_assertion(|p| p.auth_suffix = vec![0, 0]),
        Refusal::Malformed(_)
    ));
}

// ------------------------------------------------------------------ 5.5

#[test]
fn formats_5_5_refuses_signature_by_another_key() {
    for alg in ALL_ALGS {
        let (key, rec) = setup(alg);
        let impostor = SoftKey::new(if alg == Alg::EdDsa {
            Alg::Es256
        } else {
            Alg::EdDsa
        });
        let st = statement(&rec.identity, remove_key_body(), 1);
        let parts = AssertParts::new(&key, &st); // claims the owner's credential id
        assert_eq!(
            verify(&parts.sign(&impostor, &st), rec.chain()).unwrap_err(),
            Refusal::BadSignature,
            "{alg:?}"
        );
    }
}

#[test]
fn formats_5_5_refuses_tampered_signature_or_signed_data() {
    for alg in ALL_ALGS {
        let (key, rec) = setup(alg);
        let st = statement(&rec.identity, remove_key_body(), 1);
        let mut signed = sign(&key, &st);
        let mut sig = signed.assertion.signature.decode().unwrap();
        let last = sig.len() - 1;
        sig[last] ^= 1;
        signed.assertion.signature = B64u::encode(&sig);
        assert_eq!(
            verify(&signed, rec.chain()).unwrap_err(),
            Refusal::BadSignature,
            "{alg:?} sig"
        );

        // Flip the sign counter in the authenticator data: still parses, signature no longer covers it.
        let mut signed = sign(&key, &st);
        let mut ad = signed.assertion.authenticator_data.decode().unwrap();
        ad[36] ^= 1;
        signed.assertion.authenticator_data = B64u::encode(&ad);
        assert_eq!(
            verify(&signed, rec.chain()).unwrap_err(),
            Refusal::BadSignature,
            "{alg:?} authData"
        );
    }
}

#[test]
fn formats_5_5_refuses_extra_client_data_not_signed() {
    let (key, rec) = setup(Alg::Es256);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let mut signed = sign(&key, &st);
    let mut cd = signed.assertion.client_data_json.decode().unwrap();
    cd.pop();
    cd.extend(br#","x":1}"#);
    signed.assertion.client_data_json = B64u::encode(&cd);
    assert_eq!(
        verify(&signed, rec.chain()).unwrap_err(),
        Refusal::BadSignature
    );
}

// ------------------------------------------------------------------ 5.6 and 13.2

#[test]
fn formats_5_6_issued_at_window_is_plus_minus_5_minutes() {
    let (key, rec) = setup(Alg::Es256);
    let five = 5 * 60 * 1000;
    for (offset, ok) in [
        (-five, true),
        (five, true),
        (-five - 1, false),
        (five + 1, false),
        // Far outside the window, and still canonical-JSON integers (FORMATS 1: |n| <= 2^53 - 1).
        (-NOW, false),
        ((1i64 << 53) - 1 - NOW, false),
    ] {
        let mut st = statement(&rec.identity, remove_key_body(), 1);
        st.issued_at = NOW + offset;
        let r = verify(&sign(&key, &st), rec.chain());
        assert_eq!(r.is_ok(), ok, "offset {offset}: {r:?}");
        if !ok {
            assert_eq!(r.unwrap_err(), Refusal::StatementTime);
        }
    }
}

#[test]
fn formats_13_2_refuses_replayed_statement_even_after_restart() {
    let (key, rec) = setup(Alg::Es256);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let signed = sign(&key, &st);
    let first = verify(&signed, rec.chain()).unwrap();
    // The box restarted: the only memory is its StatementAccepted records in the ledger.
    let ledger = Accepted::with(first.identity(), first.statement_hash());
    let r = verify_statement(
        &cfg(),
        &signed,
        None,
        Some(rec.chain()),
        tn(NOW + 1000),
        &ledger,
        &allow_all,
    );
    assert_eq!(r.unwrap_err(), Refusal::NonceReused);
    assert_eq!(
        Refusal::NonceReused.to_api(),
        Ok(StatementRefusal::NonceReused)
    );
    // A new statement (new nonce) from the same passkey is fine.
    let st2 = statement(&rec.identity, remove_key_body(), 2);
    verify_statement(
        &cfg(),
        &sign(&key, &st2),
        None,
        Some(rec.chain()),
        tn(NOW),
        &ledger,
        &allow_all,
    )
    .unwrap();
}

#[test]
fn formats_13_2_refuses_when_replay_check_cannot_be_made() {
    let (key, rec) = setup(Alg::Es256);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let r = verify_statement(
        &cfg(),
        &sign(&key, &st),
        None,
        Some(rec.chain()),
        tn(NOW),
        &Down,
        &allow_all,
    )
    .unwrap_err();
    assert_eq!(r, Refusal::ReplayCheckUnavailable);
    assert_eq!(r.to_api(), Err(ApiErrorCode::LedgerUnavailable));
}

// ------------------------------------------------------------------ 5.7

#[test]
fn formats_5_7_refuses_body_not_allowed_for_identity() {
    let (key, rec) = setup(Alg::Es256);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let not_owner = |_: &pb_formats::identity::IdentityRecord,
                     _: &pb_formats::statement::Statement| {
        Err("not the key's owner".to_string())
    };
    let r = verify_statement(
        &cfg(),
        &sign(&key, &st),
        None,
        Some(rec.chain()),
        tn(NOW),
        &Fresh,
        &not_owner,
    )
    .unwrap_err();
    assert_eq!(r, Refusal::NotAllowed("not the key's owner".into()));
    assert_eq!(r.to_api(), Ok(StatementRefusal::NotAllowedForIdentity));
}

// ------------------------------------------------------------------ negative-path coverage (parsing and encodings)

use keys_passkeys::authdata::{FLAG_BE, FLAG_BS};
use pb_formats::statement::SignedStatement;
use sha2::{Digest, Sha256};

/// Signs honestly, applies `tweak` to the submitted statement and expects a refusal.
fn refused_signed(tweak: impl FnOnce(&mut SignedStatement)) -> Refusal {
    let (key, rec) = setup(Alg::Es256);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let mut signed = sign(&key, &st);
    tweak(&mut signed);
    verify(&signed, rec.chain()).expect_err("must be refused")
}

/// Signs planted authenticator data and/or clientDataJSON honestly and expects a refusal.
fn refused_planted(
    plant: impl FnOnce(
        &AssertParts,
        &pb_formats::statement::Statement,
    ) -> (Option<Vec<u8>>, Option<Vec<u8>>),
) -> Refusal {
    let (key, rec) = setup(Alg::Es256);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let parts = AssertParts::new(&key, &st);
    let (ad, cd) = plant(&parts, &st);
    verify(&parts.sign_planted(&key, &st, ad, cd), rec.chain()).expect_err("must be refused")
}

#[test]
fn formats_5_1_refuses_record_of_unknown_version() {
    // A corrupted stored record cannot become a verified chain; the stored-record check refuses it too.
    let (key, ch) = setup(Alg::Es256);
    let mut rec = (*ch).clone();
    let st = statement(&rec.identity, remove_key_body(), 1);
    rec.v = 2;
    let r = verify_statement_signature(&cfg(), &sign(&key, &st), &rec).unwrap_err();
    assert_eq!(r, Refusal::BrokenRecordChain("record version"));
    assert_eq!(r.to_api(), Ok(StatementRefusal::Internal));
}

#[test]
fn formats_1_statement_refuses_malformed_nonce() {
    let (key, rec) = setup(Alg::Es256);
    let padded = format!("{}==", B64u::encode(&[1; 16]).0);
    for nonce in [
        B64u(String::new()),
        B64u::encode(&[1; 17]),
        B64u(padded),
        B64u("AAAAAAAAAAAAAAAAAAAAA+".into()),
    ] {
        let mut st = statement(&rec.identity, remove_key_body(), 1);
        st.nonce = nonce.clone();
        // Signed honestly over the statement with this nonce: only the nonce check can refuse.
        assert_eq!(
            verify(&sign(&key, &st), rec.chain()).unwrap_err(),
            Refusal::Malformed("nonce"),
            "{nonce:?}"
        );
    }
}

#[test]
fn formats_1_statement_refuses_malformed_assertion_encodings() {
    let cases: [(&str, fn(&mut SignedStatement), &str); 9] = [
        (
            "empty credential id",
            |s| s.assertion.credential_id = B64u(String::new()),
            "credential_id",
        ),
        (
            "padded credential id",
            |s| s.assertion.credential_id.0.push('='),
            "credential_id",
        ),
        (
            "empty clientDataJSON",
            |s| s.assertion.client_data_json = B64u(String::new()),
            "clientDataJSON",
        ),
        (
            "padded clientDataJSON",
            |s| s.assertion.client_data_json.0.push('='),
            "clientDataJSON",
        ),
        (
            "empty authenticator data",
            |s| s.assertion.authenticator_data = B64u(String::new()),
            "authenticator data",
        ),
        (
            "padded authenticator data",
            |s| s.assertion.authenticator_data.0.push('='),
            "authenticator data",
        ),
        (
            "empty signature",
            |s| s.assertion.signature = B64u(String::new()),
            "signature",
        ),
        (
            "padded signature",
            |s| s.assertion.signature.0.push('='),
            "signature",
        ),
        (
            "signature over MAX_SIGNATURE",
            |s| s.assertion.signature = B64u::encode(&[1; MAX_SIGNATURE + 1]),
            "signature",
        ),
    ];
    for (what, tweak, field) in cases {
        assert_eq!(refused_signed(tweak), Refusal::Malformed(field), "{what}");
    }
}

#[test]
fn formats_5_3_refuses_unparseable_client_data() {
    let cases: [(&str, fn(&AssertParts) -> Vec<u8>); 5] = [
        ("not json", |_| b"not json".to_vec()),
        ("missing challenge", |_| {
            format!(r#"{{"type":"webauthn.get","origin":"https://{HOST}"}}"#).into_bytes()
        }),
        ("type is a number", |p| {
            format!(
                r#"{{"type":1,"challenge":"{}","origin":"https://{HOST}"}}"#,
                B64u::encode(&p.challenge).0
            )
            .into_bytes()
        }),
        ("origin is null", |p| {
            format!(
                r#"{{"type":"webauthn.get","challenge":"{}","origin":null}}"#,
                B64u::encode(&p.challenge).0
            )
            .into_bytes()
        }),
        ("trailing garbage", |p| {
            [p.client_data_bytes(), b"}".to_vec()].concat()
        }),
    ];
    for (what, make) in cases {
        assert_eq!(
            refused_planted(|p, _| (None, Some(make(p)))),
            Refusal::Malformed("clientDataJSON"),
            "{what}"
        );
    }
}

#[test]
fn formats_5_3_client_data_json_size_limit() {
    let (key, rec) = setup(Alg::Es256);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let mut parts = AssertParts::new(&key, &st);
    let mut pad_to = |total: usize| {
        parts.cd_extra = r#","pad":"""#.into();
        let base = parts.client_data_bytes().len();
        parts.cd_extra = format!(r#","pad":"{}""#, "a".repeat(total - base));
        assert_eq!(parts.client_data_bytes().len(), total);
        parts.sign(&key, &st)
    };
    let at_limit = pad_to(MAX_CLIENT_DATA_JSON);
    let over = pad_to(MAX_CLIENT_DATA_JSON + 1);
    verify(&at_limit, rec.chain()).unwrap();
    assert_eq!(
        verify(&over, rec.chain()).unwrap_err(),
        Refusal::Malformed("clientDataJSON")
    );
}

#[test]
fn formats_5_3_refuses_challenge_in_another_encoding() {
    // challenge must be exactly base64url(SHA-256(canonical statement)), unpadded.
    let variants: [(
        &str,
        fn(&AssertParts, &pb_formats::statement::Statement) -> String,
    ); 4] = [
        ("padded", |p, _| {
            format!("{}=", B64u::encode(&p.challenge).0)
        }),
        ("hex", |p, _| hex::encode(&p.challenge)),
        ("trailing space", |p, _| {
            format!("{} ", B64u::encode(&p.challenge).0)
        }),
        ("canonical bytes, not their hash", |_, st| {
            B64u::encode(&pb_formats::canonical::canonical_bytes(st).unwrap()).0
        }),
    ];
    for (what, encode) in variants {
        let r = refused_planted(|p, st| {
            (
                None,
                Some(client_data_str(
                    "webauthn.get",
                    &encode(p, st),
                    &p.origin,
                    "",
                )),
            )
        });
        assert_eq!(r, Refusal::ChallengeMismatch, "{what}");
    }
}

#[test]
fn formats_5_3_refuses_duplicate_security_members() {
    // A second member must never override the first (serde refuses duplicate fields).
    let r = refused_assertion(|p| p.cd_extra = r#","crossOrigin":false,"crossOrigin":true"#.into());
    assert_eq!(r, Refusal::Malformed("clientDataJSON"));
    let r = refused_assertion(|p| {
        p.cd_extra = format!(r#","challenge":"{}""#, B64u::encode(&[0; 32]).0)
    });
    assert_eq!(r, Refusal::Malformed("clientDataJSON"));
}

#[test]
fn formats_5_3_explicit_cross_origin_false_and_unknown_members_accepted() {
    let (key, rec) = setup(Alg::EdDsa);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let mut parts = AssertParts::new(&key, &st);
    parts.cd_extra = r#","crossOrigin":false,"other_keys_can_be_added_here":"x","tokenBinding":{"status":"supported"}"#.into();
    verify(&parts.sign(&key, &st), rec.chain()).unwrap();
}

#[test]
fn formats_5_4_backup_flags() {
    assert_eq!(
        refused_assertion(|p| p.flags = FLAG_UP | FLAG_UV | FLAG_BS),
        Refusal::InvalidBackupFlags
    );
    // A synced passkey (BE and BS) is accepted.
    let (key, rec) = setup(Alg::Es256);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let mut parts = AssertParts::new(&key, &st);
    parts.flags = FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS;
    verify(&parts.sign(&key, &st), rec.chain()).unwrap();
}

#[test]
fn formats_5_4_refuses_malformed_authenticator_data() {
    let r = refused_planted(|p, _| (Some(p.auth_data_bytes()[..36].to_vec()), None));
    assert_eq!(r, Refusal::Malformed("authenticator data length"));
    assert_eq!(
        refused_assertion(|p| p.ext = Some(enc(&int(1)))),
        Refusal::Malformed("extensions")
    );
    assert_eq!(
        refused_assertion(|p| p.ext = Some(enc(&C::M(vec![
            (text("credProtect"), int(1)),
            (text("credProtect"), int(2))
        ])))),
        Refusal::Malformed("extensions")
    );
    // ED flag set but nothing follows.
    assert_eq!(
        refused_assertion(|p| p.flags |= keys_passkeys::authdata::FLAG_ED),
        Refusal::Malformed("extensions")
    );
}

#[test]
fn formats_5_5_refuses_stored_key_that_is_not_base64url() {
    let (key, ch) = setup(Alg::Es256);
    let mut rec = (*ch).clone();
    let st = statement(&rec.identity, remove_key_body(), 1);
    rec.credentials[0].cose_public_key = B64u("!!".into());
    assert_eq!(
        verify_statement_signature(&cfg(), &sign(&key, &st), &rec).unwrap_err(),
        Refusal::BrokenRecordChain("stored COSE key")
    );
}

#[test]
fn formats_5_5_signature_encoding_is_strict_per_algorithm() {
    // ES256: ASN.1 DER only. EdDSA: exactly 64 bytes. RS256: exactly the modulus length.
    for alg in ALL_ALGS {
        let (key, rec) = setup(alg);
        let st = statement(&rec.identity, remove_key_body(), 1);
        let good = sign(&key, &st);
        let sig = good.assertion.signature.decode().unwrap();
        let mut variants = vec![
            ("trailing byte", [sig.clone(), vec![0]].concat()),
            ("leading zero", [vec![0], sig.clone()].concat()),
            ("one byte short", sig[1..].to_vec()),
        ];
        if alg == Alg::Es256 {
            variants.push(("raw r||s instead of DER", der_to_raw_p256(&sig)));
        }
        for (what, bad) in variants {
            let mut signed = good.clone();
            signed.assertion.signature = B64u::encode(&bad);
            assert_eq!(
                verify(&signed, rec.chain()).unwrap_err(),
                Refusal::BadSignature,
                "{alg:?}: {what}"
            );
        }
        verify(&good, rec.chain()).unwrap();
    }
}

#[test]
fn formats_5_5_signature_must_cover_auth_data_then_client_data_hash() {
    for alg in ALL_ALGS {
        let (key, rec) = setup(alg);
        let st = statement(&rec.identity, remove_key_body(), 1);
        let good = sign(&key, &st);
        let ad = good.assertion.authenticator_data.decode().unwrap();
        let cd = good.assertion.client_data_json.decode().unwrap();
        let cd_hash = Sha256::digest(&cd).to_vec();
        for (what, msg) in [
            (
                "raw clientDataJSON instead of its hash",
                [ad.clone(), cd.clone()].concat(),
            ),
            (
                "hash first, then authData",
                [cd_hash.clone(), ad.clone()].concat(),
            ),
            ("authData only", ad.clone()),
            ("clientData hash only", cd_hash.clone()),
        ] {
            let mut signed = good.clone();
            signed.assertion.signature = B64u::encode(&key.sign(&msg));
            assert_eq!(
                verify(&signed, rec.chain()).unwrap_err(),
                Refusal::BadSignature,
                "{alg:?}: {what}"
            );
        }
    }
}

#[test]
fn formats_13_2_replay_key_is_the_statement_hash_not_the_assertion() {
    let (key, rec) = setup(Alg::Es256);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let first = sign(&key, &st);
    let accepted = verify(&first, rec.chain()).unwrap();
    let ledger = Accepted::with(accepted.identity(), accepted.statement_hash());
    // The same statement asserted again: a fresh ECDSA signature, other flags, an extension.
    let mut parts = AssertParts::new(&key, &st);
    parts.flags |= FLAG_BE | FLAG_BS;
    parts.ext = Some(enc(&C::M(vec![(text("credProtect"), int(1))])));
    let second = parts.sign(&key, &st);
    assert_ne!(second.assertion.signature, first.assertion.signature);
    assert_ne!(
        second.assertion.authenticator_data,
        first.assertion.authenticator_data
    );
    verify(&second, rec.chain()).unwrap(); // valid on its own
    let r = verify_statement(
        &cfg(),
        &second,
        None,
        Some(rec.chain()),
        tn(NOW + 60_000),
        &ledger,
        &allow_all,
    )
    .unwrap_err();
    assert_eq!(r, Refusal::NonceReused);
}

// ------------------------------------------------------------------ security review fixes

#[test]
fn formats_20_3_replay_lookback_starts_at_issued_at_minus_5_minutes() {
    // A statement dated 5 minutes ahead, accepted now, would pass the time check again up to
    // 10 minutes later. The claim asks the ledger to look back to issued_at - 5 min.
    let (key, rec) = setup(Alg::Es256);
    let mut st = statement(&rec.identity, remove_key_body(), 1);
    st.issued_at = NOW + 5 * 60 * 1000;
    let signed = sign(&key, &st);
    let ledger = Accepted::default();
    verify_statement(
        &cfg(),
        &signed,
        None,
        Some(rec.chain()),
        tn(NOW),
        &ledger,
        &allow_all,
    )
    .unwrap();
    assert_eq!(ledger.asked.lock().unwrap().as_slice(), &[NOW]);
    let r = verify_statement(
        &cfg(),
        &signed,
        None,
        Some(rec.chain()),
        tn(NOW + 9 * 60 * 1000),
        &ledger,
        &allow_all,
    );
    assert_eq!(r.unwrap_err(), Refusal::NonceReused);
}

#[test]
fn formats_20_3_claim_is_atomic_and_taken_last() {
    let (key, rec) = setup(Alg::Es256);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let signed = sign(&key, &st);
    // Many threads submit the same statement at once: exactly one gets through.
    let ledger = std::sync::Arc::new(Accepted::default());
    let wins: usize = std::thread::scope(|s| {
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let ledger = ledger.clone();
                let (signed, rec) = (&signed, &rec);
                s.spawn(move || {
                    verify_statement(
                        &cfg(),
                        signed,
                        None,
                        Some(rec.chain()),
                        tn(NOW),
                        &*ledger,
                        &allow_all,
                    )
                    .is_ok() as usize
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    });
    assert_eq!(wins, 1);
    // Refusals before the claim leave nothing claimed: policy, time.
    let ledger = Accepted::default();
    let deny = |_: &pb_formats::identity::IdentityRecord, _: &pb_formats::statement::Statement| {
        Err("no".to_string())
    };
    assert!(verify_statement(
        &cfg(),
        &signed,
        None,
        Some(rec.chain()),
        tn(NOW),
        &ledger,
        &deny
    )
    .is_err());
    assert!(verify_statement(
        &cfg(),
        &signed,
        None,
        Some(rec.chain()),
        tn(NOW + 6 * 60 * 1000),
        &ledger,
        &allow_all
    )
    .is_err());
    assert!(ledger.seen.lock().unwrap().is_empty());
    // A released claim (failed ledger write) lets the user retry.
    let v = verify_statement(
        &cfg(),
        &signed,
        None,
        Some(rec.chain()),
        tn(NOW),
        &ledger,
        &allow_all,
    )
    .unwrap();
    ledger.release(v.identity(), v.statement_hash());
    verify_statement(
        &cfg(),
        &signed,
        None,
        Some(rec.chain()),
        tn(NOW),
        &ledger,
        &allow_all,
    )
    .unwrap();
}

#[test]
fn formats_17_2_stored_signature_check_ignores_time_and_replay() {
    // A rule-book approval re-checked long after it was signed, against the approver's record.
    let (key, rec) = setup(Alg::EdDsa);
    let st = statement(&rec.identity, remove_key_body(), 1);
    let sig = verify_statement_signature(&cfg(), &sign(&key, &st), &rec).unwrap();
    assert_eq!(sig.statement_hash, st.hash().unwrap());
    assert_eq!(sig.kind, "remove_key");
    // ...but it still refuses a passkey the record does not list.
    let other = SoftKey::new(Alg::EdDsa);
    assert_eq!(
        verify_statement_signature(&cfg(), &sign(&other, &st), &rec).unwrap_err(),
        Refusal::UnknownCredential
    );
}

#[test]
fn formats_17_1_corrupt_stored_key_is_a_broken_record_not_the_users_fault() {
    let (key, ch) = setup(Alg::Es256);
    let mut rec = (*ch).clone();
    rec.credentials[0].cose_public_key = B64u::encode(&[0xa0]); // an empty map: valid base64, bad key
    let st = statement(&rec.identity, remove_key_body(), 1);
    let r = verify_statement_signature(&cfg(), &sign(&key, &st), &rec).unwrap_err();
    assert_eq!(r, Refusal::BrokenRecordChain("stored COSE key"));
    assert_eq!(r.to_api(), Ok(StatementRefusal::Internal));
}

#[test]
fn formats_17_1_a_planted_identity_version_cannot_authorise_a_key_statement() {
    // Security follow-up advisory: someone with S3 write plants V's next version listing their own
    // passkey. verify_statement takes a verified IdentityChain, and the planted version has no
    // passkey-signed proof from V, so it never becomes one.
    use pb_formats::identity::{IdentityProof, IdentityRecordFile};
    let victim = SoftKey::new(Alg::Es256);
    let v1 = register_file(&victim);
    let attacker = SoftKey::new(Alg::Es256);
    let mut planted = v1.record.clone();
    planted.seq = 2;
    planted.prev_hash = Some(pb_formats::canonical::canonical_hash(&v1.record).unwrap());
    planted.credentials.push(pb_formats::identity::Credential {
        credential_id: B64u::encode(&attacker.cred_id),
        cose_public_key: B64u::encode(&attacker.cose()),
        added_at: NOW,
    });
    // The "proof" is an AddPasskey the attacker signed themselves.
    let st = statement(&v1.record.identity, add_body(&attacker), 1);
    let proof = IdentityProof::Statement {
        signed: sign(&attacker, &st),
        co_signature: Some(co_sign(&attacker, &st)),
    };
    let file = IdentityRecordFile {
        record: planted,
        proof,
        box_signature: None,
    };
    let e = IdentityChain::verify(&cfg(), &stored(&[v1.clone(), file]), &BoxChecked).unwrap_err();
    assert_eq!(e.refusal, Refusal::UnknownCredential);
    // Against V's real chain, the attacker's ConnectKey-style statement is refused.
    let st = statement(&v1.record.identity, remove_key_body(), 2);
    let real = chain_of(std::slice::from_ref(&v1));
    assert_eq!(
        verify(&sign(&attacker, &st), &real).unwrap_err(),
        Refusal::UnknownCredential
    );
}

// ------------------------------------------------------------------ the pre-flight (65.2)

#[test]
fn formats_65_2_preflight_checks_signature_and_time_but_takes_no_claim() {
    let key = SoftKey::new(Alg::Es256);
    let ch = register_chain(&key);
    let id = ch.newest().identity.clone();
    let signed = sign(&key, &statement(&id, remove_key_body(), 1));
    let h = signed.statement.hash().unwrap();
    // Passes: 5.1-5.5 plus the window, and names the signer.
    let sig = verify_statement_preflight(&cfg(), &signed, &ch, tn(NOW)).unwrap();
    assert_eq!(
        (sig.statement_hash.clone(), sig.identity.clone()),
        (h.clone(), id.clone())
    );
    // No replay claim: a statement already accepted still passes the pre-flight, twice, while the
    // full check refuses it.
    verify_statement_preflight(&cfg(), &signed, &ch, tn(NOW)).unwrap();
    assert_eq!(
        verify_statement(
            &cfg(),
            &signed,
            None,
            Some(&ch),
            tn(NOW),
            &Accepted::with(&id, &h),
            &allow_all
        )
        .unwrap_err(),
        Refusal::NonceReused
    );
    // 5.6: ±5 minutes of trusted now, inclusive.
    let skew = keys_passkeys::STATEMENT_SKEW_MS;
    for (at, ok) in [
        (NOW - skew, true),
        (NOW + skew, true),
        (NOW - skew - 1, false),
        (NOW + skew + 1, false),
    ] {
        let r = verify_statement_preflight(&cfg(), &signed, &ch, tn(at));
        assert_eq!(r.is_ok(), ok, "{at}");
        if !ok {
            assert_eq!(r.unwrap_err(), Refusal::StatementTime);
        }
    }
    // 5.3-5.5: a key that isn't in the record.
    let other = SoftKey::new(Alg::Es256);
    let forged = sign(&other, &statement(&id, remove_key_body(), 2));
    assert_eq!(
        verify_statement_preflight(&cfg(), &forged, &ch, tn(NOW)).unwrap_err(),
        Refusal::UnknownCredential
    );
    // Against another identity's chain.
    let stranger = register_chain(&other);
    assert_eq!(
        verify_statement_preflight(&cfg(), &signed, &stranger, tn(NOW)).unwrap_err(),
        Refusal::UnknownIdentity
    );
    // The newest version counts: once the passkey is removed, its statements fail the pre-flight.
    let laptop = SoftKey::new(Alg::EdDsa);
    let t2 = submit_passkey_statement(
        &cfg(),
        &ch,
        &sign(&key, &statement(&id, add_body(&laptop), 3)),
        Some(&co_sign(&laptop, &statement(&id, add_body(&laptop), 3))),
        tn(NOW),
        &Fresh,
    )
    .unwrap();
    let mut ch2 = ch.clone();
    ch2.extend(&cfg(), &t2).unwrap();
    let t3 = submit_passkey_statement(
        &cfg(),
        &ch2,
        &sign(&laptop, &statement(&id, remove_body(&key), 4)),
        None,
        tn(NOW),
        &Fresh,
    )
    .unwrap();
    ch2.extend(&cfg(), &t3).unwrap();
    assert_eq!(
        verify_statement_preflight(&cfg(), &signed, &ch2, tn(NOW)).unwrap_err(),
        Refusal::UnknownCredential
    );
}
