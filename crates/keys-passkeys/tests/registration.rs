//! FORMATS 4 (registering an identity) with rules 13.5 and 13.6. Test names carry the rule they cover.

// Test tables pair a case name with a tamper function.
#![allow(clippy::type_complexity)]

mod common;
use common::*;
use keys_passkeys::authdata::{FLAG_AT, FLAG_BS, FLAG_UP, FLAG_UV};
use keys_passkeys::*;
use pb_formats::api::{ApiErrorCode, StatementRefusal};
use pb_formats::canonical::canonical_hash;
use pb_formats::Hash32;

fn run(store: &ChallengeStore, parts: &RegParts) -> Result<VerifiedRegistration, Refusal> {
    verify_registration(&cfg(), store, &parts.build(), tn(NOW))
}

fn refused(tweak: impl FnOnce(&mut RegParts)) -> Refusal {
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let mut parts = reg_parts(&store, &key);
    tweak(&mut parts);
    run(&store, &parts).expect_err("must be refused")
}

/// Like [`refused`], but `plant` may also return planted authenticator data and/or clientDataJSON.
fn refused_planted(
    plant: impl FnOnce(&mut RegParts) -> (Option<Vec<u8>>, Option<Vec<u8>>),
) -> Refusal {
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let mut parts = reg_parts(&store, &key);
    let (ad, cd) = plant(&mut parts);
    verify_registration(&cfg(), &store, &parts.build_planted(ad, cd), tn(NOW))
        .expect_err("must be refused")
}

// ------------------------------------------------------------------ positives

#[test]
fn formats_4_registers_es256_eddsa_rs256() {
    for alg in ALL_ALGS {
        let store = ChallengeStore::new();
        let key = SoftKey::new(alg);
        let reg = reg_parts(&store, &key).build();
        let v = verify_registration(&cfg(), &store, &reg, tn(NOW))
            .unwrap_or_else(|e| panic!("{alg:?}: {e}"));
        assert_eq!(
            v.identity(),
            &key.identity(),
            "{alg:?}: identity = SHA-256(COSE key)"
        );
        let t = first_identity_record(&v, None, tn(NOW)).unwrap();
        let rec = t.file().record.clone();
        assert_eq!(rec.seq, 1);
        assert_eq!(rec.prev_hash, None);
        assert_eq!(rec.keys_host, HOST);
        assert_eq!(rec.identity, Hash32::of(&key.cose()));
        assert_eq!(rec.credentials.len(), 1);
        assert_eq!(
            rec.credentials[0].credential_id.decode().unwrap(),
            key.cred_id
        );
        assert_eq!(
            rec.credentials[0].cose_public_key.decode().unwrap(),
            key.cose()
        );
        assert_eq!(rec.recovery_code_hash, recovery_code_hash(RECOVERY_CODE));
        assert_eq!(
            rec.cause,
            canonical_hash(&reg).unwrap(),
            "FORMATS 4.4: cause = canonical hash of the registration"
        );
        // FORMATS 17.1: the stored file is self-proving.
        assert_eq!(
            t.file().proof,
            pb_formats::identity::IdentityProof::Registration {
                registration: reg.clone()
            }
        );
        IdentityChain::verify(&cfg(), &stored(std::slice::from_ref(t.file())), &BoxChecked)
            .unwrap();
    }
}

#[test]
fn formats_4_4_registration_ledger_record() {
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::EdDsa);
    let reg = reg_parts(&store, &key).build();
    let v = verify_registration(&cfg(), &store, &reg, tn(NOW)).unwrap();
    match first_identity_record(&v, None, tn(NOW))
        .unwrap()
        .accepted()
        .clone()
    {
        pb_formats::record::RecordBody::StatementAccepted {
            statement_hash,
            identity,
            statement_kind,
            head,
            backfilled,
        } => {
            assert_eq!(statement_hash, canonical_hash(&reg).unwrap());
            assert_eq!(identity, key.identity());
            assert_eq!(statement_kind, "identity_registration");
            assert_eq!(
                head,
                Some(pb_formats::record::RecordHead {
                    chain: "identity".into(),
                    id: key.identity(),
                    seq: 1
                }),
                "FORMATS 17.3"
            );
            assert!(!backfilled, "FORMATS 29.3: live acceptance, not a backfill");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn formats_4_1_cross_origin_absent_is_accepted() {
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let mut parts = reg_parts(&store, &key);
    parts.cd_extra = r#","other_keys_can_be_added_here":"ignored""#.into();
    run(&store, &parts).unwrap();
}

#[test]
fn formats_4_2_extensions_are_parsed_exactly() {
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let mut parts = reg_parts(&store, &key);
    parts.ext = Some(enc(&C::M(vec![(text("credProtect"), int(2))])));
    run(&store, &parts).unwrap();
}

#[test]
fn formats_4_2_backup_flags_be_and_bs_accepted() {
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let mut parts = reg_parts(&store, &key);
    parts.flags |= keys_passkeys::authdata::FLAG_BE | FLAG_BS;
    run(&store, &parts).unwrap();
}

// ------------------------------------------------------------------ 4.1 clientDataJSON and challenge

#[test]
fn formats_4_1_refuses_wrong_type() {
    assert_eq!(
        refused(|p| p.typ = "webauthn.get".into()),
        Refusal::WrongCeremonyType
    );
    assert_eq!(
        refused(|p| p.typ = "payment.get".into()),
        Refusal::WrongCeremonyType
    );
}

#[test]
fn formats_4_1_refuses_client_data_challenge_not_the_issued_one() {
    assert_eq!(
        refused(|p| p.cd_challenge = vec![9; 32]),
        Refusal::ChallengeMismatch
    );
}

#[test]
fn formats_4_1_refuses_challenge_never_issued() {
    assert_eq!(
        refused(|p| {
            p.cd_challenge = vec![7; 32];
            p.field_challenge = vec![7; 32];
        }),
        Refusal::ChallengeUnknownOrExpired
    );
}

#[test]
fn formats_4_1_challenge_is_single_use() {
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let parts = reg_parts(&store, &key);
    run(&store, &parts).unwrap();
    assert_eq!(
        run(&store, &parts).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
}

#[test]
fn formats_4_1_a_failed_attempt_does_not_burn_the_challenge() {
    // Verified before it is spent: a junk body can't burn the user's challenge; the honest one still works, once.
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let mut parts = reg_parts(&store, &key);
    parts.origin = DOCS_ORIGIN.into();
    assert_eq!(run(&store, &parts).unwrap_err(), Refusal::WrongOrigin);
    parts.origin = format!("https://{HOST}");
    assert!(run(&store, &parts).is_ok());
    assert_eq!(
        run(&store, &parts).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
}

#[test]
fn formats_12_challenge_expires_after_5_minutes() {
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let parts = reg_parts(&store, &key);
    let r = verify_registration(&cfg(), &store, &parts.build(), tn(NOW + 5 * 60 * 1000));
    assert_eq!(r.unwrap_err(), Refusal::ChallengeUnknownOrExpired);
    // Just inside the window it is accepted.
    let parts = reg_parts(&store, &key);
    verify_registration(&cfg(), &store, &parts.build(), tn(NOW + 5 * 60 * 1000 - 1)).unwrap();
}

#[test]
fn formats_13_5_challenge_bound_to_its_keys_host() {
    let two = PasskeyConfig::new(&[HOST, OTHER_HOST], &[DOCS_ORIGIN]).unwrap();
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let ch = store
        .issue_pb(&two, OTHER_HOST, tn(NOW))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    let parts = RegParts::new(&key, &ch); // registers for HOST with a challenge issued for OTHER_HOST
    assert_eq!(
        verify_registration(&two, &store, &parts.build(), tn(NOW)).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
}

#[test]
fn formats_4_1_refuses_docs_origin_and_near_misses() {
    for origin in [
        DOCS_ORIGIN.to_string(),
        format!("http://{HOST}"),
        format!("https://{HOST}:443"),
        format!("https://{HOST}:53030"),
        format!("https://{HOST}/"),
        format!("https://{}", HOST.to_uppercase()),
        "https://example.org".into(),
        format!("https://evil.{HOST}"),
        format!("https://{HOST}.evil.com"),
        format!("https://{OTHER_HOST}"),
        String::new(),
    ] {
        assert_eq!(
            refused(|p| p.origin = origin.clone()),
            Refusal::WrongOrigin,
            "{origin}"
        );
    }
}

#[test]
fn formats_4_1_refuses_cross_origin() {
    for extra in [
        r#","crossOrigin":true"#,
        r#","crossOrigin":null"#,
        r#","crossOrigin":"false""#,
        r#","crossOrigin":0"#,
    ] {
        assert_eq!(
            refused(|p| p.cd_extra = extra.into()),
            Refusal::CrossOrigin,
            "{extra}"
        );
    }
    assert_eq!(
        refused(|p| p.cd_extra = format!(r#","topOrigin":"{DOCS_ORIGIN}""#)),
        Refusal::CrossOrigin
    );
}

#[test]
fn formats_4_1_refuses_duplicate_client_data_members() {
    // A second "origin" must not be able to override the first.
    let r = refused(|p| p.cd_extra = format!(r#","origin":"{DOCS_ORIGIN}""#));
    assert!(matches!(r, Refusal::Malformed(_)), "{r:?}");
}

#[test]
fn formats_13_5_refuses_keys_host_not_served() {
    assert_eq!(
        refused(|p| p.keys_host = OTHER_HOST.into()),
        Refusal::KeysHostNotServed
    );
    assert_eq!(
        refused(|p| p.keys_host = "docs.example.org".into()),
        Refusal::KeysHostNotServed
    );
}

#[test]
fn formats_1_refuses_unknown_version() {
    assert_eq!(refused(|p| p.v = 2), Refusal::UnsupportedVersion);
    assert_eq!(
        Refusal::UnsupportedVersion.to_api(),
        Err(ApiErrorCode::UnsupportedVersion)
    );
}

// ------------------------------------------------------------------ 4.2 authenticator data and attestation

#[test]
fn formats_4_2_refuses_rp_id_hash_of_other_hosts() {
    for host in [
        "example.org",
        "docs.example.org",
        OTHER_HOST,
        "KEYS.EXAMPLE.ORG",
    ] {
        assert_eq!(
            refused(|p| p.rp_host = host.into()),
            Refusal::RpIdHashMismatch,
            "{host}"
        );
    }
}

#[test]
fn formats_4_2_refuses_without_up_or_uv() {
    assert_eq!(
        refused(|p| p.flags = FLAG_UV | FLAG_AT),
        Refusal::UserNotPresent
    );
    assert_eq!(
        refused(|p| p.flags = FLAG_UP | FLAG_AT),
        Refusal::UserNotVerified
    );
}

#[test]
fn formats_4_2_refuses_backup_state_without_backup_eligible() {
    assert_eq!(refused(|p| p.flags |= FLAG_BS), Refusal::InvalidBackupFlags);
}

#[test]
fn formats_4_2_refuses_missing_attested_credential_data() {
    assert_eq!(
        refused(|p| p.flags = FLAG_UP | FLAG_UV),
        Refusal::AttestedCredentialData
    );
}

#[test]
fn formats_13_6_refuses_attestation_other_than_none() {
    assert_eq!(
        refused(|p| p.fmt = text("packed")),
        Refusal::UnsupportedAttestation
    );
    assert_eq!(
        refused(|p| p.fmt = text("None")),
        Refusal::UnsupportedAttestation
    );
    assert_eq!(
        refused(|p| p.att_stmt = C::M(vec![(text("alg"), int(-7))])),
        Refusal::UnsupportedAttestation
    );
    assert_eq!(
        refused(|p| p.att_extra = vec![(text("extra"), int(1))]),
        Refusal::UnsupportedAttestation
    );
}

#[test]
fn formats_4_2_refuses_trailing_bytes_in_authenticator_data() {
    let r = refused(|p| p.auth_suffix = vec![0]);
    assert!(matches!(r, Refusal::Malformed(_)), "{r:?}");
}

#[test]
fn formats_4_2_refuses_extension_flag_without_extensions() {
    let r = refused(|p| p.flags |= keys_passkeys::authdata::FLAG_ED);
    assert!(matches!(r, Refusal::Malformed(_)), "{r:?}");
}

#[test]
fn formats_4_2_refuses_credential_id_mismatch() {
    assert_eq!(
        refused(|p| p.cred_id_field = vec![1; 16]),
        Refusal::CredentialIdMismatch
    );
}

#[test]
fn formats_4_2_refuses_credential_id_length_lies() {
    // The length field claims more bytes than the authenticator data holds.
    let r = refused_planted(|p| {
        let mut ad = p.auth_data();
        let claimed = (ad.len() - CRED_ID_LEN_OFFSET - 2 + 1) as u16;
        ad[CRED_ID_LEN_OFFSET..CRED_ID_LEN_OFFSET + 2].copy_from_slice(&claimed.to_be_bytes());
        (Some(ad), None)
    });
    assert_eq!(r, Refusal::Malformed("credential id length"));
    // The length field claims fewer bytes: the rest of the id is read as the COSE key (0xff is a
    // CBOR "break" and can never start a key).
    let r = refused_planted(|p| {
        p.cred_id_in_auth = vec![0xff; 16];
        p.cred_id_field = vec![0xff; 16];
        let mut ad = p.auth_data();
        ad[CRED_ID_LEN_OFFSET..CRED_ID_LEN_OFFSET + 2].copy_from_slice(&8u16.to_be_bytes());
        (Some(ad), None)
    });
    assert_eq!(r, Refusal::UnsupportedKey);
    // Zero-length id.
    let r = refused(|p| {
        p.cred_id_in_auth = vec![];
        p.cred_id_field = vec![1];
    });
    assert_eq!(r, Refusal::Malformed("credential id length"));
    // Over WebAuthn's 1023-byte limit, even though the bytes are present and the length is honest.
    let r = refused(|p| {
        p.cred_id_in_auth = vec![0xa5; 1024];
        p.cred_id_field = vec![0xa5; 1024];
    });
    assert_eq!(r, Refusal::Malformed("credential id length"));
    // An honest length, but not the id the registration names.
    assert_eq!(
        refused(|p| p.cred_id_in_auth = vec![0xa5; 300]),
        Refusal::CredentialIdMismatch
    );
}

#[test]
fn formats_4_2_credential_id_of_1023_bytes_accepted() {
    // WebAuthn's upper bound is inclusive.
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let mut parts = reg_parts(&store, &key);
    parts.cred_id_in_auth = vec![0xa5; 1023];
    parts.cred_id_field = vec![0xa5; 1023];
    let v = run(&store, &parts).unwrap();
    assert_eq!(v.facts().credential_id.decode().unwrap(), vec![0xa5; 1023]);
}

#[test]
fn formats_4_2_refuses_empty_or_oversized_credential_id_field() {
    assert_eq!(
        refused(|p| p.cred_id_field = vec![]),
        Refusal::Malformed("credential_id")
    );
    assert_eq!(
        refused(|p| p.cred_id_field = vec![1; 1024]),
        Refusal::Malformed("credential_id")
    );
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let mut reg = reg_parts(&store, &key).build();
    reg.credential_id.0.push('='); // padding is not allowed
    assert_eq!(
        verify_registration(&cfg(), &store, &reg, tn(NOW)).unwrap_err(),
        Refusal::Malformed("credential_id")
    );
}

#[test]
fn formats_4_2_refuses_authenticator_data_too_short_or_too_long() {
    // Shorter than rpIdHash | flags | signCount.
    let r = refused_planted(|p| (Some(p.auth_data()[..36].to_vec()), None));
    assert_eq!(r, Refusal::Malformed("authenticator data length"));
    // Longer than MAX_AUTHENTICATOR_DATA (inside an attestation object that is itself within its limit).
    let r = refused(|p| {
        p.ext = Some(enc(&C::M(vec![(
            text("pad"),
            C::B(vec![0; MAX_AUTHENTICATOR_DATA]),
        )])))
    });
    assert_eq!(r, Refusal::Malformed("authenticator data length"));
}

#[test]
fn formats_4_2_refuses_truncated_attested_credential_data() {
    // AT set, but the aaguid / length header is cut short.
    let r = refused_planted(|p| (Some(p.auth_data()[..37 + 17].to_vec()), None));
    assert_eq!(r, Refusal::Malformed("attested credential data"));
    // Cut inside the credential id.
    let r = refused_planted(|p| {
        (
            Some(p.auth_data()[..CRED_ID_LEN_OFFSET + 2 + 8].to_vec()),
            None,
        )
    });
    assert_eq!(r, Refusal::Malformed("credential id length"));
    // Cut inside the COSE key.
    let r = refused_planted(|p| {
        let ad = p.auth_data();
        (Some(ad[..ad.len() - 5].to_vec()), None)
    });
    assert_eq!(r, Refusal::UnsupportedKey);
}

#[test]
fn formats_4_3_refuses_attested_data_without_cose_key() {
    assert_eq!(refused(|p| p.cose = vec![]), Refusal::UnsupportedKey);
}

#[test]
fn formats_4_2_refuses_malformed_extensions() {
    let many = |n: i64| C::M((0..n).map(|i| (int(i), int(0))).collect());
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("not a map", enc(&int(1))),
        ("text, not a map", enc(&text("credProtect"))),
        (
            "duplicate key",
            enc(&C::M(vec![
                (text("credProtect"), int(1)),
                (text("credProtect"), int(2)),
            ])),
        ),
        ("byte-string key", enc(&C::M(vec![(C::B(vec![1]), int(1))]))),
        (
            "non-shortest integer",
            enc(&C::M(vec![(text("credProtect"), C::Raw(vec![0x18, 0x02]))])),
        ),
        ("indefinite-length map", vec![0xbf, 0x61, b'a', 0x01, 0xff]),
        ("65 entries", enc(&many(65))),
    ];
    for (what, ext) in cases {
        assert_eq!(
            refused(|p| p.ext = Some(ext.clone())),
            Refusal::Malformed("extensions"),
            "{what}"
        );
    }
    // 64 entries is the limit and is accepted.
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let mut parts = reg_parts(&store, &key);
    parts.ext = Some(enc(&many(64)));
    run(&store, &parts).unwrap();
}

#[test]
fn formats_13_6_refuses_malformed_attestation_objects() {
    fn refused_att(make: impl FnOnce(Vec<u8>) -> C) -> Refusal {
        let store = ChallengeStore::new();
        let key = SoftKey::new(Alg::Es256);
        let parts = reg_parts(&store, &key);
        let mut reg = parts.build();
        reg.attestation_object = pb_formats::B64u::encode(&enc(&make(parts.auth_data())));
        verify_registration(&cfg(), &store, &reg, tn(NOW)).expect_err("must be refused")
    }
    let null = || C::Raw(vec![0xf6]);
    assert_eq!(
        refused_att(|ad| C::A(vec![text("none"), C::M(vec![]), C::B(ad)])),
        Refusal::Malformed("attestation object")
    );
    assert_eq!(
        refused_att(|ad| C::M(vec![
            (text("fmt"), text("none")),
            (text("fmt"), text("none")),
            (text("authData"), C::B(ad))
        ])),
        Refusal::Malformed("attestation object"),
        "duplicate fmt"
    );
    assert_eq!(
        refused_att(|ad| C::M(vec![
            (text("fmt"), text("none")),
            (text("authData"), C::B(ad))
        ])),
        Refusal::UnsupportedAttestation,
        "no attStmt"
    );
    assert_eq!(
        refused_att(|ad| C::M(vec![
            (text("fmt"), int(0)),
            (text("attStmt"), C::M(vec![])),
            (text("authData"), C::B(ad))
        ])),
        Refusal::UnsupportedAttestation,
        "fmt not text"
    );
    for att_stmt in [C::A(vec![]), null(), C::B(vec![])] {
        assert_eq!(
            refused_att(|ad| C::M(vec![
                (text("fmt"), text("none")),
                (text("attStmt"), att_stmt.clone()),
                (text("authData"), C::B(ad))
            ])),
            Refusal::UnsupportedAttestation,
            "attStmt {att_stmt:?}"
        );
    }
    assert_eq!(
        refused_att(|ad| C::M(vec![
            (text("fmt"), text("none")),
            (text("attStmt"), C::M(vec![])),
            (text("authdata"), C::B(ad))
        ])),
        Refusal::Malformed("attestation object authData"),
        "authData missing (wrong case)"
    );
    assert_eq!(
        refused_att(|_| C::M(vec![
            (text("fmt"), text("none")),
            (text("attStmt"), C::M(vec![])),
            (text("authData"), text("bytes expected"))
        ])),
        Refusal::Malformed("attestation object authData"),
        "authData not a byte string"
    );
}

#[test]
fn formats_13_7_refuses_cose_keys_outside_the_allowed_shapes() {
    // FORMATS 13.7 allows exactly: ES256 P-256 point on curve, Ed25519, RSA 2048-8192. Each tweak
    // below keeps the map otherwise honest, so the named check is the one that refuses.
    type Tweak = Box<dyn Fn(&mut Vec<(C, C)>)>;
    fn tw(f: impl Fn(&mut Vec<(C, C)>) + 'static) -> Tweak {
        Box::new(f)
    }
    let es: Vec<(&str, Tweak)> = vec![
        ("missing y", tw(|e| e.truncate(4))),
        (
            "missing crv",
            tw(|e| {
                e.remove(2);
            }),
        ),
        (
            "x 31 bytes",
            tw(|e| {
                if let C::B(x) = &mut e[3].1 {
                    x.pop();
                }
            }),
        ),
        (
            "x with a leading zero",
            tw(|e| {
                if let C::B(x) = &mut e[3].1 {
                    x.insert(0, 0);
                }
            }),
        ),
        ("y as integer", tw(|e| e[4].1 = int(1))),
        ("compressed y (bool)", tw(|e| e[4].1 = C::Bool(true))),
        ("kty as text", tw(|e| e[0].1 = text("EC2"))),
        ("text labels", tw(|e| e[0].0 = text("1"))),
    ];
    let ed: Vec<(&str, Tweak)> = vec![
        ("Ed448 curve", tw(|e| e[2].1 = int(7))),
        (
            "x 31 bytes",
            tw(|e| {
                if let C::B(x) = &mut e[3].1 {
                    x.pop();
                }
            }),
        ),
        ("x 57 bytes", tw(|e| e[3].1 = C::B(vec![1; 57]))),
        (
            "missing crv",
            tw(|e| {
                e.remove(2);
            }),
        ),
    ];
    let rsa: Vec<(&str, Tweak)> = vec![
        (
            "n with a leading zero",
            tw(|e| {
                if let C::B(n) = &mut e[2].1 {
                    n.insert(0, 0);
                }
            }),
        ),
        (
            "n of 2047 bits",
            tw(|e| {
                if let C::B(n) = &mut e[2].1 {
                    n[0] = 0x7f;
                }
            }),
        ),
        (
            "n of 8193 bits",
            tw(|e| e[2].1 = C::B([vec![0x01], vec![0xff; 1024]].concat())),
        ),
        ("n as integer", tw(|e| e[2].1 = int(65537))),
        ("e = 1", tw(|e| e[3].1 = C::B(vec![1]))),
        (
            "e with a leading zero",
            tw(|e| e[3].1 = C::B(vec![0, 1, 0, 1])),
        ),
        ("e of 5 bytes", tw(|e| e[3].1 = C::B(vec![1, 0, 0, 0, 1]))),
        ("e empty", tw(|e| e[3].1 = C::B(vec![]))),
        ("extra kid", tw(|e| e.push((int(2), C::B(vec![1]))))),
    ];
    for (alg, cases) in [(Alg::Es256, es), (Alg::EdDsa, ed), (Alg::Rs256, rsa)] {
        let key = SoftKey::new(alg);
        for (what, tweak) in cases {
            let mut entries = key.cose_entries();
            tweak(&mut entries);
            assert_eq!(
                refused(|p| p.cose = enc(&C::M(entries))),
                Refusal::UnsupportedKey,
                "{alg:?}: {what}"
            );
        }
    }
    // Not a map at all.
    assert_eq!(
        refused(|p| p.cose = enc(&C::A(vec![int(2), int(-7)]))),
        Refusal::UnsupportedKey
    );
}

#[test]
fn formats_4_1_refuses_malformed_challenge_field() {
    assert_eq!(
        refused(|p| p.field_challenge = vec![]),
        Refusal::Malformed("challenge")
    );
    assert_eq!(
        refused(|p| p.field_challenge = vec![7; 33]),
        Refusal::Malformed("challenge")
    );
    // Decodes, but is not a 32-byte challenge the box issued.
    assert_eq!(
        refused(|p| p.field_challenge = p.field_challenge[..16].to_vec()),
        Refusal::ChallengeUnknownOrExpired
    );
    // The issued challenge, but padded.
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let mut reg = reg_parts(&store, &key).build();
    reg.challenge.0.push('=');
    assert_eq!(
        verify_registration(&cfg(), &store, &reg, tn(NOW)).unwrap_err(),
        Refusal::Malformed("challenge")
    );
}

#[test]
fn formats_1_refuses_recovery_code_hash_not_64_lowercase_hex() {
    let good = recovery_code_hash(RECOVERY_CODE).0;
    for bad in [
        good.to_uppercase(),
        good[..63].to_string(),
        format!("{good}0"),
        String::new(),
    ] {
        assert_eq!(
            refused(|p| p.recovery_code_hash = Hash32(bad.clone())),
            Refusal::Malformed("recovery_code_hash"),
            "{bad:?}"
        );
    }
}

#[test]
fn formats_4_1_refuses_unparseable_client_data() {
    let ch = |p: &RegParts| pb_formats::B64u::encode(&p.cd_challenge).0;
    type Make = Box<dyn Fn(&RegParts) -> Vec<u8>>;
    fn mk(f: impl Fn(&RegParts) -> Vec<u8> + 'static) -> Make {
        Box::new(f)
    }
    let cases: Vec<(&str, Make)> = vec![
        ("not json", mk(|_| b"not json".to_vec())),
        ("json array", mk(|_| b"[]".to_vec())),
        (
            "missing origin",
            mk(move |p| {
                format!(r#"{{"type":"webauthn.create","challenge":"{}"}}"#, ch(p)).into_bytes()
            }),
        ),
        (
            "missing challenge",
            mk(|_| {
                format!(r#"{{"type":"webauthn.create","origin":"https://{HOST}"}}"#).into_bytes()
            }),
        ),
        (
            "type is a number",
            mk(move |p| {
                format!(
                    r#"{{"type":1,"challenge":"{}","origin":"https://{HOST}"}}"#,
                    ch(p)
                )
                .into_bytes()
            }),
        ),
        (
            "challenge is an array",
            mk(|_| {
                format!(r#"{{"type":"webauthn.create","challenge":[],"origin":"https://{HOST}"}}"#)
                    .into_bytes()
            }),
        ),
        (
            "trailing garbage",
            mk(|p| [p.client_data_bytes(), b"x".to_vec()].concat()),
        ),
    ];
    for (what, make) in cases {
        let r = refused_planted(|p| (None, Some(make(p))));
        assert_eq!(r, Refusal::Malformed("clientDataJSON"), "{what}");
    }
}

#[test]
fn formats_4_2_refuses_trailing_bytes_after_attestation_object() {
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let parts = reg_parts(&store, &key);
    let mut reg = parts.build();
    let mut att = reg.attestation_object.decode().unwrap();
    att.push(0);
    reg.attestation_object = pb_formats::B64u::encode(&att);
    let r = verify_registration(&cfg(), &store, &reg, tn(NOW)).unwrap_err();
    assert!(matches!(r, Refusal::Malformed(_)), "{r:?}");
}

// ------------------------------------------------------------------ 4.3 COSE key and identity

#[test]
fn formats_4_3_refuses_other_algorithms() {
    let key = SoftKey::new(Alg::Es256);
    let mut es384 = key.cose_entries();
    es384[1] = (int(3), int(-35));
    assert_eq!(
        refused(|p| p.cose = enc(&C::M(es384))),
        Refusal::UnsupportedKey
    );
    let mut kty_mismatch = key.cose_entries();
    kty_mismatch[1] = (int(3), int(-8));
    assert_eq!(
        refused(|p| p.cose = enc(&C::M(kty_mismatch))),
        Refusal::UnsupportedKey
    );
    let mut wrong_curve = key.cose_entries();
    wrong_curve[2] = (int(-1), int(2));
    assert_eq!(
        refused(|p| p.cose = enc(&C::M(wrong_curve))),
        Refusal::UnsupportedKey
    );
}

#[test]
fn formats_13_7_refuses_extra_cose_parameters() {
    let key = SoftKey::new(Alg::EdDsa);
    let mut extra = key.cose_entries();
    extra.push((int(2), C::B(vec![1, 2, 3]))); // kid
    assert_eq!(
        refused(|p| p.cose = enc(&C::M(extra))),
        Refusal::UnsupportedKey
    );
}

#[test]
fn formats_13_7_refuses_point_not_on_curve() {
    let key = SoftKey::new(Alg::Es256);
    let mut bad = key.cose_entries();
    bad[4] = (int(-3), C::B(vec![1; 32]));
    assert_eq!(
        refused(|p| p.cose = enc(&C::M(bad))),
        Refusal::UnsupportedKey
    );
}

#[test]
fn formats_13_7_refuses_short_rsa_and_bad_exponent() {
    let rsa1024 = vec![
        (int(1), int(3)),
        (int(3), int(-257)),
        (int(-1), C::B([vec![0xc1], vec![0x55; 127]].concat())),
        (int(-2), C::B(vec![1, 0, 1])),
    ];
    assert_eq!(
        refused(|p| p.cose = enc(&C::M(rsa1024))),
        Refusal::UnsupportedKey
    );
    let key = SoftKey::new(Alg::Rs256);
    let mut even_e = key.cose_entries();
    even_e[3] = (int(-2), C::B(vec![1, 0, 0]));
    assert_eq!(
        refused(|p| p.cose = enc(&C::M(even_e))),
        Refusal::UnsupportedKey
    );
}

#[test]
fn formats_4_3_refuses_non_canonical_cose_encoding() {
    // kty encoded as 0x18 0x02 instead of 0x02: same key, different bytes, so a different identity.
    let key = SoftKey::new(Alg::Es256);
    let mut long = key.cose_entries();
    long[0] = (int(1), C::Raw(vec![0x18, 0x02]));
    assert_eq!(
        refused(|p| p.cose = enc(&C::M(long))),
        Refusal::UnsupportedKey
    );
}

#[test]
fn formats_4_3_identity_must_not_exist() {
    let key = SoftKey::new(Alg::Es256);
    let existing = register(&key);
    let store = ChallengeStore::new();
    let mut parts = reg_parts(&store, &key);
    parts.recovery_code_hash = recovery_code_hash("other-code"); // the same passkey registering again
    let v = run(&store, &parts).unwrap();
    assert_eq!(v.identity(), &existing.identity);
    assert_eq!(
        first_identity_record(&v, Some(&existing), tn(NOW)).unwrap_err(),
        Refusal::IdentityExists
    );
    assert_eq!(
        Refusal::IdentityExists.to_api(),
        Ok(StatementRefusal::RegistrationExists)
    );
}
#[test]
fn formats_1_refuses_bad_base64_and_oversized_fields() {
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let tweaks: [fn(&mut pb_formats::identity::IdentityRegistration); 4] = [
        |r| r.client_data_json.0.push('='), // padding is not allowed
        |r| r.client_data_json.0.push('B'), // stray bits
        |r| r.attestation_object = pb_formats::B64u("A".repeat(20_000)),
        |r| r.recovery_code_hash = Hash32("not-a-hash".into()),
    ];
    for (i, tweak) in tweaks.iter().enumerate() {
        let mut reg = reg_parts(&store, &key).build();
        tweak(&mut reg);
        let r = verify_registration(&cfg(), &store, &reg, tn(NOW));
        assert!(matches!(r, Err(Refusal::Malformed(_))), "case {i}: {r:?}");
    }
}

#[test]
fn formats_4_1_client_data_json_size_limit() {
    // MAX_CLIENT_DATA_JSON bytes are accepted; one more is refused before parsing.
    let pad_to = |p: &mut RegParts, total: usize| {
        p.cd_extra = r#","pad":"""#.into();
        let base = p.client_data_bytes().len();
        p.cd_extra = format!(r#","pad":"{}""#, "a".repeat(total - base));
        assert_eq!(p.client_data_bytes().len(), total);
    };
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let mut parts = reg_parts(&store, &key);
    pad_to(&mut parts, MAX_CLIENT_DATA_JSON);
    run(&store, &parts).unwrap();
    assert_eq!(
        refused(|p| pad_to(p, MAX_CLIENT_DATA_JSON + 1)),
        Refusal::Malformed("clientDataJSON")
    );
}

#[test]
fn formats_4_1_refuses_challenge_in_another_encoding() {
    // The same 32 bytes, but not as unpadded base64url: compared exactly, so refused.
    let variants: [(&str, fn(&[u8]) -> String); 3] = [
        ("padded", |c| format!("{}=", pb_formats::B64u::encode(c).0)),
        ("hex", |c| hex::encode(c)),
        ("trailing space", |c| {
            format!("{} ", pb_formats::B64u::encode(c).0)
        }),
    ];
    for (what, encode) in variants {
        let r = refused_planted(|p| {
            (
                None,
                Some(client_data_str(
                    "webauthn.create",
                    &encode(&p.cd_challenge),
                    &p.origin,
                    "",
                )),
            )
        });
        assert_eq!(r, Refusal::ChallengeMismatch, "{what}");
    }
}

#[test]
fn formats_4_1_attempt_for_another_host_leaves_the_challenge() {
    let two = PasskeyConfig::new(&[HOST, OTHER_HOST], &[DOCS_ORIGIN]).unwrap();
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let for_other = |ch: &[u8]| {
        let mut p = RegParts::new(&key, ch);
        p.keys_host = OTHER_HOST.into();
        p.origin = format!("https://{OTHER_HOST}");
        p.rp_host = OTHER_HOST.into();
        p.build()
    };
    let ch = store
        .issue_pb(&two, OTHER_HOST, tn(NOW))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    // Presented for HOST: refused (not live for that host), and the challenge is NOT spent.
    assert_eq!(
        verify_registration(&two, &store, &RegParts::new(&key, &ch).build(), tn(NOW)).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
    // The honest registration for OTHER_HOST with that challenge still works, once.
    verify_registration(&two, &store, &for_other(&ch), tn(NOW)).unwrap();
    assert_eq!(
        verify_registration(&two, &store, &for_other(&ch), tn(NOW)).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
    // Control: a fresh challenge for OTHER_HOST with the same honest parts is accepted.
    let fresh = store
        .issue_pb(&two, OTHER_HOST, tn(NOW))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    verify_registration(&two, &store, &for_other(&fresh), tn(NOW)).unwrap();
}

#[test]
fn formats_4_1_one_challenge_one_registration_under_concurrency() {
    // Single use must hold when the same registration races itself on many threads.
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let cfg = cfg();
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::EdDsa);
    let reg = reg_parts(&store, &key).build();
    let (ok, spent) = (AtomicUsize::new(0), AtomicUsize::new(0));
    std::thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| match verify_registration(&cfg, &store, &reg, tn(NOW)) {
                Ok(_) => {
                    ok.fetch_add(1, SeqCst);
                }
                Err(Refusal::ChallengeUnknownOrExpired) => {
                    spent.fetch_add(1, SeqCst);
                }
                Err(e) => panic!("unexpected refusal: {e}"),
            });
        }
    });
    assert_eq!((ok.into_inner(), spent.into_inner()), (1, 15));
}

// ------------------------------------------------------------------ 20.1 proof of possession

#[test]
fn formats_20_1_registration_needs_possession_by_the_new_credential() {
    assert_eq!(
        refused(|p| p.pop = Pop::Omit),
        Refusal::ProofOfPossession("registration needs possession")
    );
    // Signed by another key over the right challenge.
    assert_eq!(
        refused(|p| p.pop_signer = SoftKey::new(Alg::Es256)),
        Refusal::BadSignature
    );
    // Over another challenge: the box's registration challenge itself, or a stale registration.
    assert_eq!(
        refused(|p| p.pop_challenge = Some(p.field_challenge.clone())),
        Refusal::ChallengeMismatch
    );
    // Naming another credential.
    assert_eq!(
        refused(|p| p.pop = Pop::tweak(|a| a.cred_id = vec![8; 16])),
        Refusal::UnknownCredential
    );
    // From the docs site, with webauthn.create, for another RP, or without UV.
    let tweaks: [fn(&mut AssertParts); 4] = [
        |a| a.origin = DOCS_ORIGIN.into(),
        |a| a.typ = "webauthn.create".into(),
        |a| a.rp_host = "docs.example.org".into(),
        |a| a.flags = keys_passkeys::authdata::FLAG_UP,
    ];
    let expected = [
        Refusal::WrongOrigin,
        Refusal::WrongCeremonyType,
        Refusal::RpIdHashMismatch,
        Refusal::UserNotVerified,
    ];
    for (tweak, want) in tweaks.iter().zip(expected) {
        let tweak = *tweak;
        assert_eq!(refused(move |p| p.pop = Pop::tweak(tweak)), want);
    }
}

#[test]
fn formats_20_1_possession_covers_every_registration_field() {
    // Changing any field after possession was signed invalidates it.
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::EdDsa);
    let parts = reg_parts(&store, &key);
    let mut reg = parts.build();
    reg.recovery_code_hash = recovery_code_hash("swapped-by-pb");
    assert_eq!(
        verify_registration(&cfg(), &store, &reg, tn(NOW)).unwrap_err(),
        Refusal::ChallengeMismatch
    );
    assert_eq!(possession_challenge(&parts.build()).unwrap().len(), 32);
}

#[test]
fn formats_20_2_cose_key_must_be_canonical() {
    let key = SoftKey::new(Alg::Es256);
    for (a, b) in [(0, 1), (2, 3), (3, 4), (0, 4)] {
        let mut entries = key.cose_entries();
        entries.swap(a, b);
        assert_eq!(
            refused(|p| p.cose = enc(&C::M(entries.clone()))),
            Refusal::UnsupportedKey,
            "swap {a},{b}"
        );
    }
}

#[test]
fn formats_20_5_rsa_needs_e_65537_and_at_most_4096_bits() {
    let key = SoftKey::new(Alg::Rs256);
    for e in [vec![3u8], vec![1, 0, 0, 1], vec![0, 1, 0, 1], vec![1, 0, 3]] {
        let mut entries = key.cose_entries();
        entries[3] = (int(-2), C::B(e.clone()));
        assert_eq!(
            refused(|p| p.cose = enc(&C::M(entries))),
            Refusal::UnsupportedKey,
            "e = {e:?}"
        );
    }
    let mut big = key.cose_entries();
    big[2] = (int(-1), C::B([vec![0xc1], vec![0x55; 512]].concat())); // 4104 bits
    assert_eq!(
        refused(|p| p.cose = enc(&C::M(big))),
        Refusal::UnsupportedKey
    );
}

#[test]
fn formats_20_5_refuses_small_order_and_non_canonical_ed25519() {
    let mut p_minus_1 = [0xffu8; 32];
    p_minus_1[0] = 0xec;
    p_minus_1[31] = 0x7f;
    let mut p = p_minus_1;
    p[0] = 0xed;
    let mut identity_with_sign_bit = [0u8; 32];
    identity_with_sign_bit[0] = 1;
    identity_with_sign_bit[31] = 0x80;
    for x in [
        [0u8; 32],
        {
            let mut a = [0u8; 32];
            a[0] = 1;
            a
        },
        p_minus_1,
        p,
        identity_with_sign_bit,
    ] {
        let entries = vec![
            (int(1), int(1)),
            (int(3), int(-8)),
            (int(-1), int(6)),
            (int(-2), C::B(x.to_vec())),
        ];
        assert_eq!(
            refused(|p| p.cose = enc(&C::M(entries))),
            Refusal::UnsupportedKey,
            "{x:02x?}"
        );
    }
}

#[test]
fn formats_4_1_client_data_must_be_a_json_object() {
    // A derived serde struct would also take the positional array form; the box refuses it.
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let parts = reg_parts(&store, &key);
    let challenge = pb_formats::B64u::encode(&parts.cd_challenge).0;
    let array = format!(r#"["webauthn.create","{challenge}","https://{HOST}",false]"#).into_bytes();
    let reg = parts.build_planted(None, Some(array));
    assert_eq!(
        verify_registration(&cfg(), &store, &reg, tn(NOW)).unwrap_err(),
        Refusal::Malformed("clientDataJSON")
    );
    // Leading whitespace is not what browsers send either.
    let parts = reg_parts(&store, &key);
    let mut spaced = b" ".to_vec();
    spaced.extend(parts.client_data_bytes());
    let reg = parts.build_planted(None, Some(spaced));
    assert_eq!(
        verify_registration(&cfg(), &store, &reg, tn(NOW)).unwrap_err(),
        Refusal::Malformed("clientDataJSON")
    );
}

#[test]
fn formats_20_5_accepts_rsa_4096() {
    // The upper bound is inclusive: a real 4096-bit RS256 authenticator registers.
    let store = ChallengeStore::new();
    let key = SoftKey::rsa4096();
    let n = match &key.cose_entries()[2].1 {
        C::B(n) => n.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!((n.len(), n[0] & 0x80), (512, 0x80), "a 4096-bit modulus");
    let reg = reg_parts(&store, &key).build();
    let v = verify_registration(&cfg(), &store, &reg, tn(NOW)).unwrap();
    assert_eq!(v.identity(), &key.identity());
}

// ---------------------------------------------------------------- FORMATS 71.43 / 71.44: PB-issued challenges

#[test]
fn formats_71_43_first_registration_needs_a_pb_challenge() {
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    // A public challenge (the anonymous listener) lets no new identity in, ever.
    let ch = store
        .issue(&cfg(), HOST, tn(NOW))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    let reg = RegParts::new(&key, &ch).build();
    assert_eq!(
        verify_registration(&cfg(), &store, &reg, tn(NOW)).unwrap_err(),
        Refusal::ChallengeNotFromPb
    );
    assert_eq!(
        verify_registration(&cfg(), &store, &reg, tn(NOW)).unwrap_err(),
        Refusal::ChallengeNotFromPb
    );
    assert_eq!(
        store.pb_status(&ch, &[0u8; 32], tn(NOW)),
        PbChallengeStatus::Unknown
    );
    // A PB challenge works once.
    let ch = store
        .issue_pb(&cfg(), HOST, tn(NOW))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    let reg = RegParts::new(&key, &ch).build();
    assert!(verify_registration(&cfg(), &store, &reg, tn(NOW)).is_ok());
    assert_eq!(
        verify_registration(&cfg(), &store, &reg, tn(NOW)).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
}

#[test]
fn formats_71_48_pb_challenge_status_needs_the_completion_code_once() {
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::Es256);
    let ch = store
        .issue_pb(&cfg(), HOST, tn(NOW))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    let none = [0u8; 32];
    assert_eq!(
        store.pb_status(&ch, &none, tn(NOW)),
        PbChallengeStatus::Pending
    );
    let v =
        verify_registration(&cfg(), &store, &RegParts::new(&key, &ch).build(), tn(NOW)).unwrap();
    assert_eq!(
        store.pb_status(&ch, &none, tn(NOW)),
        PbChallengeStatus::Pending
    );
    // box-main, once the identity record is written: the code goes to the completing browser only.
    let cb = ConsumedBy {
        identity: v.identity().clone(),
        credential_id: v.facts().credential_id.clone(),
        cose_public_key: v.facts().cose_public_key.clone(),
    };
    let code = store.registered(&ch, cb.clone()).unwrap().decode().unwrap();
    assert_eq!(code.len(), 32);
    // Set once: a later call gets no code and can't rename it.
    let other = ConsumedBy {
        identity: Hash32::of(b"other"),
        ..cb.clone()
    };
    assert_eq!(store.registered(&ch, other), None);
    // Without the code (the attacker who started the flow), the status says nothing.
    assert_eq!(
        store.pb_status(&ch, &none, tn(NOW + 1)),
        PbChallengeStatus::Pending
    );
    let mut wrong = code.clone();
    wrong[0] ^= 1;
    assert_eq!(
        store.pb_status(&ch, &wrong, tn(NOW + 1)),
        PbChallengeStatus::Pending
    );
    // Expires with the challenge.
    let end = NOW + keys_passkeys::challenge::CHALLENGE_TTL_MS;
    assert_eq!(
        store.pb_status(&ch, &code, tn(end)),
        PbChallengeStatus::Unknown
    );
    // With the code: Registered, once.
    assert_eq!(
        store.pb_status(&ch, &code, tn(end - 1)),
        PbChallengeStatus::Registered(cb.clone())
    );
    assert_eq!(
        store.pb_status(&ch, &code, tn(end - 1)),
        PbChallengeStatus::Unknown
    );
    // A public challenge never gets a code or a status, even if box-main reports one.
    let public = store
        .issue(&cfg(), HOST, tn(NOW))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    assert_eq!(store.registered(&public, cb.clone()), None);
    assert_eq!(
        store.pb_status(&public, &none, tn(NOW)),
        PbChallengeStatus::Unknown
    );
    // Every code is fresh.
    let a = store
        .issue_pb(&cfg(), HOST, tn(NOW))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    let b = store
        .issue_pb(&cfg(), HOST, tn(NOW))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    for c in [&a, &b] {
        verify_registration(&cfg(), &store, &RegParts::new(&key, c).build(), tn(NOW)).unwrap();
    }
    assert_ne!(store.registered(&a, cb.clone()), store.registered(&b, cb));
}

#[test]
fn formats_71_43_a_public_challenge_flood_never_evicts_a_pb_challenge() {
    let store = ChallengeStore::new();
    let pb = store
        .issue_pb(&cfg(), HOST, tn(NOW))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    for _ in 0..keys_passkeys::challenge::MAX_OUTSTANDING + 5 {
        store.issue(&cfg(), HOST, tn(NOW)).unwrap();
    }
    assert!(store.outstanding() <= keys_passkeys::challenge::MAX_OUTSTANDING);
    let key = SoftKey::new(Alg::Es256);
    assert!(
        verify_registration(&cfg(), &store, &RegParts::new(&key, &pb).build(), tn(NOW)).is_ok()
    );
}
