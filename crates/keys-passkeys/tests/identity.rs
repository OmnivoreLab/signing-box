//! Identity changes and stored chains: add/remove a passkey (13.7, 20.1), recovery (5 "Recovery",
//! 13.3, 13.4, 20.4), self-proving chains (17.1), proof of possession (20.1). Test names carry the
//! rule they cover.

mod common;
use common::*;
use keys_passkeys::identity::next_record;
use keys_passkeys::*;
use pb_formats::canonical::canonical_hash;
use pb_formats::identity::{
    IdentityProof, IdentityRecord, IdentityRecordFile, RecoveryCode, RecoveryRequest,
};
use pb_formats::record::{RecordBody, RecordHead};
use pb_formats::statement::StatementBody;
use pb_formats::{Hash32, FORMAT_VERSION};
use sha2::{Digest, Sha256};

/// Signs `body` with `signer`, co-signs with `co` when given, and submits it against `ch`.
fn submit(
    signer: &SoftKey,
    co: Option<&SoftKey>,
    ch: &IdentityChain,
    body: StatementBody,
    nonce: u8,
) -> Result<Transition, Refusal> {
    let st = statement(&ch.newest().identity, body, nonce);
    let co_sig = co.map(|k| co_sign(k, &st));
    submit_passkey_statement(
        &cfg(),
        ch,
        &sign(signer, &st),
        co_sig.as_ref(),
        tn(NOW),
        &Fresh,
    )
}

/// AddPasskey for `new` signed by `signer` and co-signed by `new`.
fn add(
    signer: &SoftKey,
    ch: &IdentityChain,
    new: &SoftKey,
    nonce: u8,
) -> Result<Transition, Refusal> {
    submit(signer, Some(new), ch, add_body(new), nonce)
}

fn remove(
    signer: &SoftKey,
    ch: &IdentityChain,
    gone: &SoftKey,
    nonce: u8,
) -> Result<Transition, Refusal> {
    submit(signer, None, ch, remove_body(gone), nonce)
}

fn verify_chain(files: &[IdentityRecordFile]) -> Result<IdentityChain, ChainError> {
    IdentityChain::verify(&cfg(), &stored(files), &BoxChecked)
}

/// `ch` extended by the version `t` writes.
fn then(ch: &IdentityChain, t: &Transition) -> IdentityChain {
    let mut next = ch.clone();
    next.extend(&cfg(), t).unwrap();
    next
}

// ------------------------------------------------------------------ add / remove a passkey

#[test]
fn formats_20_1_add_passkey_signed_by_existing_and_co_signed_by_new() {
    for alg in ALL_ALGS {
        let phone = SoftKey::new(Alg::Es256);
        let f1 = register_file(&phone);
        let rec1 = f1.record.clone();
        let laptop = SoftKey::new(alg);
        let t = add(&phone, &chain_of(std::slice::from_ref(&f1)), &laptop, 1)
            .unwrap_or_else(|e| panic!("{alg:?}: {e}"));
        let rec2 = t.file().record.clone();
        assert_eq!(rec2.seq, 2);
        assert_eq!(rec2.prev_hash, Some(canonical_hash(&rec1).unwrap()));
        assert_eq!(rec2.identity, rec1.identity, "the identity never changes");
        assert_eq!(rec2.credentials.len(), 2);
        assert_eq!(
            rec2.credentials[1].cose_public_key.decode().unwrap(),
            laptop.cose()
        );
        assert_eq!(rec2.recovery_code_hash, rec1.recovery_code_hash);
        assert!(matches!(
            &t.file().proof,
            IdentityProof::Statement {
                co_signature: Some(_),
                ..
            }
        ));
        match t.accepted() {
            RecordBody::StatementAccepted {
                statement_kind,
                head,
                statement_hash,
                ..
            } => {
                assert_eq!(statement_kind, "add_passkey");
                assert_eq!(statement_hash, &rec2.cause);
                assert_eq!(
                    head,
                    &Some(RecordHead {
                        chain: "identity".into(),
                        id: rec1.identity.clone(),
                        seq: 2
                    }),
                    "FORMATS 17.3"
                );
            }
            other => panic!("{other:?}"),
        }
        // FORMATS 17.1: the stored chain proves itself.
        let chain = verify_chain(&[f1.clone(), t.file().clone()]).unwrap();
        assert_eq!(chain.newest(), &rec2);
        // The new passkey now signs for the same identity, but not against the old version.
        let st = statement(&rec2.identity, remove_key_body(), 2);
        verify(&sign(&laptop, &st), &chain).unwrap();
        assert_eq!(
            verify(&sign(&laptop, &st), &chain_of(std::slice::from_ref(&f1))).unwrap_err(),
            Refusal::UnknownCredential
        );
    }
}

#[test]
fn formats_20_1_add_passkey_refuses_missing_or_wrong_co_signature() {
    let phone = SoftKey::new(Alg::Es256);
    let ch = register_chain(&phone);
    let rec = ch.newest().clone();
    let laptop = SoftKey::new(Alg::EdDsa);
    let st = statement(&rec.identity, add_body(&laptop), 1);
    let signed = sign(&phone, &st);
    let run = |co: Option<pb_formats::statement::WebAuthnAssertion>| {
        submit_passkey_statement(&cfg(), &ch, &signed, co.as_ref(), tn(NOW), &Fresh).unwrap_err()
    };

    assert_eq!(
        run(None),
        Refusal::ProofOfPossession("add_passkey needs co_signature")
    );
    // Signed by another key that claims the new credential's id.
    let impostor = SoftKey::new(Alg::EdDsa);
    assert_eq!(
        run(Some(cosign_parts(&laptop, &st).assertion(&impostor))),
        Refusal::BadSignature
    );
    // The new credential's assertion over another statement.
    let other = statement(&rec.identity, add_body(&laptop), 2);
    assert_eq!(
        run(Some(co_sign(&laptop, &other))),
        Refusal::ChallengeMismatch
    );
    // A different credential id than the one being added.
    let mut parts = cosign_parts(&laptop, &st);
    parts.cred_id = vec![9; 16];
    assert_eq!(
        run(Some(parts.assertion(&laptop))),
        Refusal::UnknownCredential
    );
    // From the docs site, or without user verification.
    let mut parts = cosign_parts(&laptop, &st);
    parts.origin = DOCS_ORIGIN.into();
    assert_eq!(run(Some(parts.assertion(&laptop))), Refusal::WrongOrigin);
    let mut parts = cosign_parts(&laptop, &st);
    parts.flags = keys_passkeys::authdata::FLAG_UP;
    assert_eq!(
        run(Some(parts.assertion(&laptop))),
        Refusal::UserNotVerified
    );
    // The existing passkey's own signature reused as the co-signature.
    assert_eq!(
        run(Some(signed.assertion.clone())),
        Refusal::UnknownCredential
    );
}

#[test]
fn spec_b1_victims_passkey_cannot_join_an_attackers_identity() {
    // Security review B1 / FORMATS 20.1. The victim's credential id and public key are public.
    // The attacker cannot produce the victim's signature, so every path that lists the victim's
    // passkey in an identity the attacker controls is refused.
    let victim = SoftKey::new(Alg::Es256);
    let _victim_rec = register(&victim);
    let attacker = SoftKey::new(Alg::Es256);
    let attacker_file = register_file(&attacker);
    let attacker_rec = attacker_file.record.clone();

    // (a) AddPasskey of the victim's key into the attacker's identity, "co-signed" by the attacker.
    let st = statement(&attacker_rec.identity, add_body(&victim), 1);
    let forged_co = cosign_parts(&victim, &st).assertion(&attacker);
    let r = submit_passkey_statement(
        &cfg(),
        &chain_of(std::slice::from_ref(&attacker_file)),
        &sign(&attacker, &st),
        Some(&forged_co),
        tn(NOW),
        &Fresh,
    );
    assert_eq!(r.unwrap_err(), Refusal::BadSignature);

    // (b) Registering the victim's key as a new identity (with the attacker's recovery code).
    let store = ChallengeStore::new();
    let mut parts = reg_parts(&store, &victim);
    parts.recovery_code_hash = recovery_code_hash("attacker-code");
    parts.pop_signer = attacker.clone();
    assert_eq!(
        verify_registration(&cfg(), &store, &parts.build(), tn(NOW)).unwrap_err(),
        Refusal::BadSignature
    );
    // ...or with no possession at all.
    let mut parts = reg_parts(&store, &victim);
    parts.pop = Pop::Omit;
    assert_eq!(
        verify_registration(&cfg(), &store, &parts.build(), tn(NOW)).unwrap_err(),
        Refusal::ProofOfPossession("registration needs possession")
    );
    // ...or by re-ordering the victim's COSE map to get a "new" identity (review N1, FORMATS 20.2).
    let mut parts = reg_parts(&store, &victim);
    let mut entries = victim.cose_entries();
    entries.swap(0, 1);
    parts.cose = enc(&C::M(entries));
    assert_eq!(
        verify_registration(&cfg(), &store, &parts.build(), tn(NOW)).unwrap_err(),
        Refusal::UnsupportedKey
    );

    // (c) Recovering the attacker's identity with a "new registration" carrying the victim's key.
    let mut parts = recovery_parts(&store, &victim, &attacker_rec.identity);
    parts.recovery_code_hash = recovery_code_hash(NEW_CODE);
    parts.recovers = Some(attacker_rec.identity.clone());
    parts.pop_signer = attacker.clone();
    let req = RecoveryRequest {
        v: FORMAT_VERSION,
        identity: attacker_rec.identity.clone(),
        recovery_code: RecoveryCode(RECOVERY_CODE.into()),
        new_registration: parts.build(),
    };
    assert_eq!(
        verify_recovery(
            &cfg(),
            &store,
            &chain_of(std::slice::from_ref(&attacker_file)),
            &req,
            tn(NOW)
        )
        .unwrap_err(),
        Refusal::BadSignature
    );
}

#[test]
fn formats_13_7_add_passkey_refuses_duplicate_or_invalid_key() {
    let phone = SoftKey::new(Alg::Es256);
    let ch = register_chain(&phone);
    assert_eq!(
        add(&phone, &ch, &phone, 1).unwrap_err(),
        Refusal::DuplicateCredential
    );
    let bad = StatementBody::AddPasskey {
        credential_id: pb_formats::B64u::encode(&[5; 16]),
        cose_public_key: pb_formats::B64u::encode(&enc(&C::M(vec![
            (int(1), int(2)),
            (int(3), int(-35)),
        ]))),
    };
    assert_eq!(
        submit(&phone, Some(&SoftKey::new(Alg::Es256)), &ch, bad, 2).unwrap_err(),
        Refusal::UnsupportedKey
    );
    // A key listed in non-canonical order is a different byte string for the same key (FORMATS 20.2).
    let laptop = SoftKey::new(Alg::EdDsa);
    let mut entries = laptop.cose_entries();
    entries.swap(2, 3);
    let reordered = StatementBody::AddPasskey {
        credential_id: pb_formats::B64u::encode(&laptop.cred_id),
        cose_public_key: pb_formats::B64u::encode(&enc(&C::M(entries))),
    };
    assert_eq!(
        submit(&phone, Some(&laptop), &ch, reordered, 3).unwrap_err(),
        Refusal::UnsupportedKey
    );
}

#[test]
fn formats_13_7_at_most_20_credentials() {
    let phone = SoftKey::new(Alg::EdDsa);
    let mut files = vec![register_file(&phone)];
    let mut ch = chain_of(&files);
    for i in 1..20u8 {
        let t = add(&phone, &ch, &SoftKey::new(Alg::EdDsa), i).unwrap();
        ch = then(&ch, &t);
        files.push(t.file().clone());
    }
    assert_eq!(ch.newest().credentials.len(), 20);
    assert_eq!(
        add(&phone, &ch, &SoftKey::new(Alg::EdDsa), 99).unwrap_err(),
        Refusal::TooManyCredentials
    );
    verify_chain(&files).unwrap();
}

#[test]
fn formats_13_7_remove_passkey_but_never_the_last() {
    let phone = SoftKey::new(Alg::Es256);
    let laptop = SoftKey::new(Alg::Rs256);
    let ch1 = register_chain(&phone);
    let ch2 = then(&ch1, &add(&phone, &ch1, &laptop, 1).unwrap());
    let ch3 = then(&ch2, &remove(&laptop, &ch2, &phone, 2).unwrap());
    let rec3 = ch3.newest().clone();
    assert_eq!(rec3.seq, 3);
    assert_eq!(rec3.credentials.len(), 1);
    // The removed phone can no longer sign.
    let st = statement(&rec3.identity, remove_key_body(), 3);
    assert_eq!(
        verify(&sign(&phone, &st), &ch3).unwrap_err(),
        Refusal::UnknownCredential
    );
    // The laptop cannot remove itself: it is the last credential.
    assert_eq!(
        remove(&laptop, &ch3, &laptop, 4).unwrap_err(),
        Refusal::LastCredential
    );
    // Removing an unknown credential is refused.
    assert_eq!(
        remove(&laptop, &ch3, &phone, 5).unwrap_err(),
        Refusal::UnknownCredential
    );
    // A co-signature belongs only to AddPasskey.
    let ch4 = then(
        &ch3,
        &add(&laptop, &ch3, &SoftKey::new(Alg::EdDsa), 6).unwrap(),
    );
    let r = submit(&laptop, Some(&laptop), &ch4, remove_body(&laptop), 7).unwrap_err();
    assert_eq!(
        r,
        Refusal::ProofOfPossession("only add_passkey carries a co_signature")
    );
}

#[test]
fn formats_5_2_removed_passkey_cannot_add_a_key_after_its_removal() {
    // The owner removes stolen credential C (signed by B) while the thief submits AddPasskey signed
    // by C. Both were valid against record N, but the thief's lands after the removal: the box
    // re-checks it against the newest record, where C is gone.
    let b = SoftKey::new(Alg::Es256);
    let c = SoftKey::new(Alg::Es256);
    let ch1 = register_chain(&b);
    let ch_n = then(&ch1, &add(&b, &ch1, &c, 1).unwrap());
    let thief_key = SoftKey::new(Alg::EdDsa);
    let thief_st = statement(&ch_n.newest().identity, add_body(&thief_key), 2);
    let thief_signed = sign(&c, &thief_st);
    let thief_co = co_sign(&thief_key, &thief_st);
    let ch_n1 = then(&ch_n, &remove(&b, &ch_n, &c, 3).unwrap());
    let r = submit_passkey_statement(
        &cfg(),
        &ch_n1,
        &thief_signed,
        Some(&thief_co),
        tn(NOW),
        &Fresh,
    );
    assert_eq!(r.unwrap_err(), Refusal::UnknownCredential);
}

#[test]
fn formats_5_7_passkey_bodies_and_other_bodies_take_their_own_paths() {
    let phone = SoftKey::new(Alg::Es256);
    let ch = register_chain(&phone);
    let rec = ch.newest().clone();
    // submit_passkey_statement handles only passkey bodies...
    let r = submit(&phone, None, &ch, remove_key_body(), 1).unwrap_err();
    assert!(matches!(r, Refusal::NotAllowed(_)), "{r:?}");
    // ...and verify_statement refuses them, so no caller can accept one without building the transition.
    let laptop = SoftKey::new(Alg::EdDsa);
    let st = statement(&rec.identity, add_body(&laptop), 2);
    let r = verify(&sign(&phone, &st), &ch).unwrap_err();
    assert!(matches!(r, Refusal::NotAllowed(_)), "{r:?}");
    // verify_statement refuses a co-signature on any other kind.
    let st = statement(&rec.identity, remove_key_body(), 3);
    let co = co_sign(&laptop, &st);
    let r = verify_statement(
        &cfg(),
        &sign(&phone, &st),
        Some(&co),
        Some(&ch),
        tn(NOW),
        &Fresh,
        &allow_all,
    )
    .unwrap_err();
    assert_eq!(
        r,
        Refusal::ProofOfPossession("only add_passkey carries a co_signature")
    );
}

#[test]
fn formats_20_3_passkey_statement_is_claimed_once_and_refusals_hold_no_claim() {
    let phone = SoftKey::new(Alg::Es256);
    let ch = register_chain(&phone);
    let rec = ch.newest().clone();
    let laptop = SoftKey::new(Alg::EdDsa);
    let st = statement(&rec.identity, add_body(&laptop), 1);
    let signed = sign(&phone, &st);
    let co = co_sign(&laptop, &st);
    let ledger = Accepted::default();
    submit_passkey_statement(&cfg(), &ch, &signed, Some(&co), tn(NOW), &ledger).unwrap();
    assert_eq!(
        submit_passkey_statement(&cfg(), &ch, &signed, Some(&co), tn(NOW), &ledger).unwrap_err(),
        Refusal::NonceReused
    );
    assert_eq!(
        ledger.asked.lock().unwrap()[0],
        NOW - 5 * 60 * 1000,
        "FORMATS 20.3: look back from issued_at - 5 min"
    );
    // A refused change (last credential) leaves no claim behind.
    let st = statement(&rec.identity, remove_body(&phone), 2);
    let ledger = Accepted::default();
    assert_eq!(
        submit_passkey_statement(&cfg(), &ch, &sign(&phone, &st), None, tn(NOW), &ledger)
            .unwrap_err(),
        Refusal::LastCredential
    );
    assert!(ledger.seen.lock().unwrap().is_empty());
}

// ------------------------------------------------------------------ recovery

#[test]
fn formats_13_4_recovery_replaces_credentials_and_spends_the_code() {
    let lost = SoftKey::new(Alg::Es256);
    let f1 = register_file(&lost);
    let rec1 = f1.record.clone();
    let store = ChallengeStore::new();
    let new_key = SoftKey::new(Alg::EdDsa);
    // Retyped in capitals with spaces instead of dashes (FORMATS 13.3 normalisation).
    let typed = RECOVERY_CODE.to_uppercase().replace('-', " ");
    let req = recovery_request(&rec1, &store, &new_key, &typed, NEW_CODE);
    let t = verify_recovery(
        &cfg(),
        &store,
        &chain_of(std::slice::from_ref(&f1)),
        &req,
        tn(NOW),
    )
    .unwrap();
    let rec2 = t.file().record.clone();
    assert_eq!(rec2.seq, 2);
    assert_eq!(rec2.identity, rec1.identity);
    assert_eq!(rec2.credentials.len(), 1);
    assert_eq!(
        rec2.credentials[0].cose_public_key.decode().unwrap(),
        new_key.cose()
    );
    assert_eq!(rec2.recovery_code_hash, recovery_code_hash(NEW_CODE));
    let mut redacted = req.clone();
    redacted.recovery_code = RecoveryCode(String::new());
    assert_eq!(
        rec2.cause,
        canonical_hash(&redacted).unwrap(),
        "cause = hash with recovery_code set to \"\""
    );
    assert_ne!(rec2.cause, canonical_hash(&req).unwrap());
    match t.accepted() {
        RecordBody::StatementAccepted {
            statement_hash,
            statement_kind,
            head,
            ..
        } => {
            assert_eq!(statement_hash, &rec2.cause);
            assert_eq!(statement_kind, "identity_recovery");
            assert_eq!(head.as_ref().map(|h| h.seq), Some(2));
        }
        other => panic!("{other:?}"),
    }
    // FORMATS 20.4: the spent code is stored in the proof, and the chain still proves itself.
    assert!(
        matches!(&t.file().proof, IdentityProof::Recovery { request } if request.recovery_code.0 == typed)
    );
    let ch2 = verify_chain(&[f1.clone(), t.file().clone()]).unwrap();
    // The lost passkey no longer signs; the new one does.
    let st = statement(&rec2.identity, remove_key_body(), 1);
    assert_eq!(
        verify(&sign(&lost, &st), &ch2).unwrap_err(),
        Refusal::UnknownCredential
    );
    verify(&sign(&new_key, &st), &ch2).unwrap();
    // The old code is spent.
    let req2 = recovery_request(
        &rec2,
        &store,
        &SoftKey::new(Alg::Es256),
        RECOVERY_CODE,
        "bbbbb-ccccc-ddddd-eeeee-fffff-g",
    );
    assert_eq!(
        verify_recovery(
            &cfg(),
            &store,
            &chain_of(&[f1.clone(), t.file().clone()]),
            &req2,
            tn(NOW)
        )
        .unwrap_err(),
        Refusal::RecoveryCodeMismatch
    );
}

#[test]
fn formats_13_4_recovery_must_set_a_new_code() {
    let ch = register_chain(&SoftKey::new(Alg::Es256));
    let rec = ch.newest().clone();
    let store = ChallengeStore::new();
    // Same code, even typed differently: refused, or the stored (spent) code would still recover.
    let req = recovery_request(
        &rec,
        &store,
        &SoftKey::new(Alg::EdDsa),
        RECOVERY_CODE,
        &RECOVERY_CODE.to_uppercase(),
    );
    let r = verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)).unwrap_err();
    assert!(matches!(r, Refusal::Malformed(_)), "{r:?}");
}

#[test]
fn formats_20_4_recovery_code_is_never_printed() {
    let ch = register_chain(&SoftKey::new(Alg::Es256));
    let rec = ch.newest().clone();
    let store = ChallengeStore::new();
    let req = recovery_request(
        &rec,
        &store,
        &SoftKey::new(Alg::EdDsa),
        RECOVERY_CODE,
        NEW_CODE,
    );
    let printed = format!("{req:?}");
    assert!(
        !printed.contains(RECOVERY_CODE) && !printed.contains("7k2m9"),
        "{printed}"
    );
    let refusal = verify_recovery(
        &cfg(),
        &store,
        &ch,
        &recovery_request(
            &rec,
            &store,
            &SoftKey::new(Alg::EdDsa),
            "wrong-code",
            NEW_CODE,
        ),
        tn(NOW),
    )
    .unwrap_err();
    assert!(!format!("{refusal} {refusal:?}").contains("wrong-code"));
}

#[test]
fn formats_13_3_refuses_wrong_recovery_code() {
    let ch = register_chain(&SoftKey::new(Alg::Es256));
    let rec = ch.newest().clone();
    let store = ChallengeStore::new();
    for code in [
        "aaaaa-aaaaa-aaaaa-aaaaa-aaaaa-a",
        "",
        &"x".repeat(200),
        "7k2m9q4x8vc3t6np1w5rh0jzb",
        "7k2m9\tq4x8v-c3t6n-p1w5r-h0jzb-e",
        "7k2m9–q4x8v–c3t6n–p1w5r–h0jzb–e",
    ] {
        let req = recovery_request(&rec, &store, &SoftKey::new(Alg::EdDsa), code, NEW_CODE);
        let r = verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)).unwrap_err();
        assert_eq!(r, Refusal::RecoveryCodeMismatch, "{code:?}");
        assert_eq!(
            r.to_api(),
            Ok(pb_formats::api::StatementRefusal::BadRecoveryCode)
        );
    }
}

#[test]
fn formats_13_3_wrong_guess_spends_the_ceremony() {
    let ch = register_chain(&SoftKey::new(Alg::Es256));
    let rec = ch.newest().clone();
    let store = ChallengeStore::new();
    let mut req = recovery_request(
        &rec,
        &store,
        &SoftKey::new(Alg::EdDsa),
        "aaaaa-aaaaa-aaaaa-aaaaa-aaaaa-a",
        NEW_CODE,
    );
    assert_eq!(
        verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)).unwrap_err(),
        Refusal::RecoveryCodeMismatch
    );
    req.recovery_code = RecoveryCode(RECOVERY_CODE.into());
    assert_eq!(
        verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
}

#[test]
fn formats_13_4_recovery_requires_a_valid_registration_for_the_same_host() {
    let ch = register_chain(&SoftKey::new(Alg::Es256));
    let rec = ch.newest().clone();
    let store = ChallengeStore::new();
    let new_key = SoftKey::new(Alg::EdDsa);
    // Wrong identity.
    let mut req = recovery_request(&rec, &store, &new_key, RECOVERY_CODE, NEW_CODE);
    req.identity = Hash32("00".repeat(32));
    assert_eq!(
        verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)).unwrap_err(),
        Refusal::UnknownIdentity
    );
    // Another keys host.
    let mut req = recovery_request(&rec, &store, &new_key, RECOVERY_CODE, NEW_CODE);
    req.new_registration.keys_host = OTHER_HOST.into();
    assert_eq!(
        verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)).unwrap_err(),
        Refusal::KeysHostMismatch
    );
    // Unknown request version.
    let mut req = recovery_request(&rec, &store, &new_key, RECOVERY_CODE, NEW_CODE);
    req.v = 2;
    assert_eq!(
        verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)).unwrap_err(),
        Refusal::UnsupportedVersion
    );
    // The new passkey created from the docs site.
    let mut parts = recovery_parts(&store, &new_key, &rec.identity);
    parts.origin = DOCS_ORIGIN.into();
    parts.recovery_code_hash = recovery_code_hash(NEW_CODE);
    parts.recovers = Some(rec.identity.clone());
    let req = RecoveryRequest {
        v: FORMAT_VERSION,
        identity: rec.identity.clone(),
        recovery_code: RecoveryCode(RECOVERY_CODE.into()),
        new_registration: parts.build(),
    };
    assert_eq!(
        verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)).unwrap_err(),
        Refusal::WrongOrigin
    );
    // The new passkey without proof of possession (FORMATS 20.1).
    let mut parts = recovery_parts(&store, &new_key, &rec.identity);
    parts.pop = Pop::Omit;
    parts.recovery_code_hash = recovery_code_hash(NEW_CODE);
    parts.recovers = Some(rec.identity.clone());
    let req = RecoveryRequest {
        v: FORMAT_VERSION,
        identity: rec.identity.clone(),
        recovery_code: RecoveryCode(RECOVERY_CODE.into()),
        new_registration: parts.build(),
    };
    assert!(matches!(
        verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)),
        Err(Refusal::ProofOfPossession(_))
    ));
    // A replayed recovery (challenge already spent).
    let req = recovery_request(&rec, &store, &new_key, RECOVERY_CODE, NEW_CODE);
    verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)).unwrap();
    assert_eq!(
        verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
}

#[test]
fn formats_13_3_recovery_code_normalisation_and_hash() {
    let expected = Hash32(hex::encode(Sha256::digest(b"7k2m9q4x8vc3t6np1w5rh0jzbe")));
    assert_eq!(
        normalize_recovery_code(RECOVERY_CODE),
        "7k2m9q4x8vc3t6np1w5rh0jzbe"
    );
    for typed in [
        RECOVERY_CODE,
        "7K2M9-Q4X8V-C3T6N-P1W5R-H0JZB-E",
        "7k2m9 q4x8v c3t6n p1w5r h0jzb e",
        "7k2m9q4x8vc3t6np1w5rh0jzbe",
        " -7k2m9q4x8vc3t6np1w5rh0jzbe- ",
    ] {
        assert_eq!(recovery_code_hash(typed), expected, "{typed}");
    }
    // Only spaces and '-' are removed and only ASCII is lower-cased: no Crockford O/0 or L/1 folding.
    for other in [
        "7k2m9q4x8vc3t6np1w5rh0jzbE\u{0301}",
        "7k2m9q4x8vc3t6np1w5rhojzbe",
        "7k2m9q4x8vc3t6np1w5rh0jzbe\t",
    ] {
        assert_ne!(recovery_code_hash(other), expected, "{other:?}");
    }
}

// ------------------------------------------------------------------ stored chains (FORMATS 17.1)

/// phone registers, adds laptop, removes laptop. Returns the files and keys.
fn three_versions() -> (Vec<IdentityRecordFile>, SoftKey, SoftKey) {
    let phone = SoftKey::new(Alg::Es256);
    let laptop = SoftKey::new(Alg::EdDsa);
    let f1 = register_file(&phone);
    let ch1 = chain_of(std::slice::from_ref(&f1));
    let t2 = add(&phone, &ch1, &laptop, 1).unwrap();
    let ch2 = then(&ch1, &t2);
    let f3 = remove(&phone, &ch2, &laptop, 2).unwrap().file().clone();
    (vec![f1, t2.file().clone(), f3], phone, laptop)
}

#[test]
fn formats_17_1_chain_verifies_and_reports_its_head() {
    let (files, _, _) = three_versions();
    let chain = verify_chain(&files).unwrap();
    assert_eq!(chain.newest(), &files[2].record);
    assert_eq!(
        chain.head(),
        RecordHead {
            chain: CHAIN_IDENTITY.into(),
            id: files[0].record.identity.clone(),
            seq: 3
        }
    );
    for f in &files {
        assert!(
            chain.contains_cause(&f.record.cause),
            "FORMATS 21.4 resubmission lookup"
        );
    }
    // The whole chain verifies to its newest version (the write path, extend(), is tested with
    // transitions).
    let chain = verify_chain(&files).unwrap();
    assert_eq!(chain.newest(), &files[2].record);
}

#[test]
fn formats_17_1_refuses_a_record_that_does_not_match_its_proof() {
    let (mut files, _, laptop) = three_versions();
    // The stored record claims the laptop is still listed.
    let laptop_cred = files[1].record.credentials[1].clone();
    files[2].record.credentials.push(laptop_cred);
    let e = verify_chain(&files).unwrap_err();
    assert_eq!(
        e,
        ChainError {
            seq: 3,
            refusal: Refusal::BrokenRecordChain("record does not match its proof")
        }
    );
    let _ = laptop;
    // Changed recovery code hash, keys host, time of a credential.
    let (files, _, _) = three_versions();
    for tamper in [
        |r: &mut IdentityRecord| r.recovery_code_hash = Hash32("11".repeat(32)),
        |r: &mut IdentityRecord| r.keys_host = OTHER_HOST.into(),
        |r: &mut IdentityRecord| r.credentials[0].added_at += 1,
        |r: &mut IdentityRecord| r.prev_hash = Some(Hash32("22".repeat(32))),
        |r: &mut IdentityRecord| r.seq = 4,
        |r: &mut IdentityRecord| r.cause = Hash32("33".repeat(32)),
    ] {
        let mut f = files.clone();
        tamper(&mut f[1].record);
        assert_eq!(verify_chain(&f).unwrap_err().seq, f[1].record.seq.max(2));
    }
}

#[test]
fn formats_17_1_refuses_gaps_and_a_first_file_that_is_not_a_registration() {
    let (files, _, _) = three_versions();
    assert!(
        verify_chain(&[files[0].clone(), files[2].clone()]).is_err(),
        "gap"
    );
    assert_eq!(
        verify_chain(&files[1..]).unwrap_err().refusal,
        Refusal::UnknownIdentity
    );
    assert_eq!(
        verify_chain(&[]).unwrap_err().refusal,
        Refusal::UnknownIdentity
    );
    // A registration proof in the middle of a chain.
    let mut f = files.clone();
    f[1].proof = files[0].proof.clone();
    assert_eq!(
        verify_chain(&f).unwrap_err().refusal,
        Refusal::IdentityExists
    );
}

#[test]
fn formats_17_1_refuses_a_proof_used_twice() {
    // add P (S1), remove P (S2), then a forged version 4 replays S1. It is signed by a credential
    // of version 3, within ±5 minutes, and time does not go backwards. Only the chain's memory of
    // causes catches it.
    let (files, _, _) = three_versions();
    let replayed = files[1].proof.clone();
    let forged_record = next_record(
        &cfg(),
        Some(&files[2].record),
        &replayed,
        files[2].record.at,
    )
    .unwrap();
    let mut forged = files.clone();
    forged.push(IdentityRecordFile {
        record: forged_record,
        proof: replayed,
        box_signature: None,
    });
    let e = verify_chain(&forged).unwrap_err();
    assert_eq!(
        e,
        ChainError {
            seq: 4,
            refusal: Refusal::BrokenRecordChain("proof used twice")
        }
    );
}

#[test]
fn formats_17_1_refuses_a_statement_proof_by_a_credential_not_in_the_previous_version() {
    let (files, _, laptop) = three_versions();
    // The removed laptop signs a new AddPasskey for version 4.
    let rec3 = &files[2].record;
    let newcomer = SoftKey::new(Alg::Es256);
    let st = statement(&rec3.identity, add_body(&newcomer), 9);
    let proof = IdentityProof::Statement {
        signed: sign(&laptop, &st),
        co_signature: Some(co_sign(&newcomer, &st)),
    };
    let mut record = rec3.clone();
    record.seq = 4;
    let mut forged = files.clone();
    forged.push(IdentityRecordFile {
        record,
        proof,
        box_signature: None,
    });
    assert_eq!(
        verify_chain(&forged).unwrap_err(),
        ChainError {
            seq: 4,
            refusal: Refusal::UnknownCredential
        }
    );
}

#[test]
fn formats_17_1_refuses_time_going_backwards_and_stale_statements() {
    let (files, phone, _) = three_versions();
    // Version 4 dated before version 3.
    let rec3 = &files[2].record;
    let newcomer = SoftKey::new(Alg::EdDsa);
    let mut st = statement(&rec3.identity, add_body(&newcomer), 7);
    st.issued_at = rec3.at - 1;
    let proof = IdentityProof::Statement {
        signed: sign(&phone, &st),
        co_signature: Some(co_sign(&newcomer, &st)),
    };
    let record = next_record(&cfg(), Some(rec3), &proof, rec3.at).unwrap();
    let mut backwards = record.clone();
    backwards.at = rec3.at - 1;
    backwards.credentials[1].added_at = rec3.at - 1;
    let mut f = files.clone();
    f.push(IdentityRecordFile {
        record: backwards,
        proof: proof.clone(),
        box_signature: None,
    });
    assert_eq!(
        verify_chain(&f).unwrap_err().refusal,
        Refusal::BrokenRecordChain("time went backwards")
    );
    // A statement applied more than 5 minutes after it was issued.
    let late_at = st.issued_at + 5 * 60 * 1000 + 1;
    assert_eq!(
        next_record(&cfg(), Some(rec3), &proof, late_at).unwrap_err(),
        Refusal::StatementTime
    );
}

#[test]
fn formats_17_1_refuses_a_stored_registration_or_recovery_that_does_not_verify() {
    // Stored registration whose possession was not signed by the registered key.
    let victim = SoftKey::new(Alg::Es256);
    let attacker = SoftKey::new(Alg::Es256);
    let mut parts = RegParts::new(&victim, &[4; 32]);
    parts.pop_signer = attacker;
    let reg = parts.build();
    let file = IdentityRecordFile {
        record: IdentityRecord {
            v: FORMAT_VERSION,
            identity: victim.identity(),
            seq: 1,
            prev_hash: None,
            keys_host: HOST.into(),
            credentials: vec![pb_formats::identity::Credential {
                credential_id: pb_formats::B64u::encode(&victim.cred_id),
                cose_public_key: pb_formats::B64u::encode(&victim.cose()),
                added_at: NOW,
            }],
            recovery_code_hash: recovery_code_hash(RECOVERY_CODE),
            cause: canonical_hash(&reg).unwrap(),
            at: NOW,
        },
        proof: IdentityProof::Registration { registration: reg },
        box_signature: None,
    };
    assert_eq!(
        verify_chain(&[file]).unwrap_err().refusal,
        Refusal::BadSignature
    );

    // A stored recovery whose code does not match the previous version.
    let f1 = register_file(&SoftKey::new(Alg::Es256));
    let store = ChallengeStore::new();
    let mut req = recovery_request(
        &f1.record,
        &store,
        &SoftKey::new(Alg::EdDsa),
        RECOVERY_CODE,
        NEW_CODE,
    );
    let good = verify_recovery(
        &cfg(),
        &store,
        &chain_of(std::slice::from_ref(&f1)),
        &req,
        tn(NOW),
    )
    .unwrap()
    .file()
    .clone();
    verify_chain(&[f1.clone(), good.clone()]).unwrap();
    req.recovery_code = RecoveryCode("aaaaa-aaaaa-aaaaa-aaaaa-aaaaa-a".into());
    let bad = IdentityRecordFile {
        record: good.record.clone(),
        proof: IdentityProof::Recovery { request: req },
        box_signature: None,
    };
    assert_eq!(
        verify_chain(&[f1, bad]).unwrap_err().refusal,
        Refusal::RecoveryCodeMismatch
    );
}

#[test]
fn formats_17_1_stored_add_passkey_needs_its_co_signature() {
    let (files, _, _) = three_versions();
    let mut f = files.clone();
    if let IdentityProof::Statement { co_signature, .. } = &mut f[1].proof {
        *co_signature = None;
    }
    assert_eq!(
        verify_chain(&f).unwrap_err(),
        ChainError {
            seq: 2,
            refusal: Refusal::ProofOfPossession("add_passkey needs co_signature")
        }
    );
}

#[test]
fn formats_19_3_stored_registration_mode_needs_no_live_challenge() {
    // The registration's challenge is long spent; stored mode still verifies it, minus freshness.
    let key = SoftKey::new(Alg::Rs256);
    let store = ChallengeStore::new();
    let reg = reg_parts(&store, &key).build();
    verify_registration(&cfg(), &store, &reg, tn(NOW)).unwrap();
    assert_eq!(
        verify_registration(&cfg(), &store, &reg, tn(NOW)).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
    let facts = verify_registration_stored(&cfg(), &reg, None).unwrap();
    assert_eq!(facts.identity, key.identity());
    // ...but still checks clientDataJSON.challenge == registration.challenge.
    let mut parts = reg_parts(&store, &key);
    parts.cd_challenge = vec![1; 32];
    assert_eq!(
        verify_registration_stored(&cfg(), &parts.build(), None).unwrap_err(),
        Refusal::ChallengeMismatch
    );
}

#[test]
fn formats_17_1_chain_copied_under_another_identity_is_refused() {
    let (files, _, _) = three_versions();
    let id = files[0].record.identity.clone();
    IdentityChain::verify_for(&cfg(), &id, &stored(&files), &BoxChecked).unwrap();
    let other = SoftKey::new(Alg::Es256).identity();
    let e = IdentityChain::verify_for(&cfg(), &other, &stored(&files), &BoxChecked).unwrap_err();
    assert_eq!(
        e.refusal,
        Refusal::BrokenRecordChain("chain is another identity's")
    );
}

#[test]
fn formats_17_1_writer_never_dates_a_version_before_the_current_one() {
    // A box whose clock is behind the current version (overlap at a swap, or a clock step back)
    // still writes a version the reader accepts.
    let phone = SoftKey::new(Alg::Es256);
    let f1 = register_file(&phone);
    let laptop = SoftKey::new(Alg::EdDsa);
    let behind = NOW - 60_000;
    let mut st = statement(&f1.record.identity, add_body(&laptop), 1);
    st.issued_at = behind;
    let t = submit_passkey_statement(
        &cfg(),
        &chain_of(std::slice::from_ref(&f1)),
        &sign(&phone, &st),
        Some(&co_sign(&laptop, &st)),
        tn(behind),
        &Fresh,
    )
    .unwrap();
    assert_eq!(
        t.file().record.at,
        f1.record.at,
        "clamped to the current version's time"
    );
    verify_chain(&[f1.clone(), t.file().clone()]).unwrap();
    // Recovery from a box that is behind is clamped the same way.
    let store = ChallengeStore::new();
    let ch = store
        .issue_recovery(&cfg(), HOST, &f1.record.identity, tn(behind))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    let mut parts = RegParts::new(&SoftKey::new(Alg::Es256), &ch);
    parts.recovery_code_hash = recovery_code_hash(NEW_CODE);
    parts.recovers = Some(f1.record.identity.clone());
    let req = RecoveryRequest {
        v: FORMAT_VERSION,
        identity: f1.record.identity.clone(),
        recovery_code: RecoveryCode(RECOVERY_CODE.into()),
        new_registration: parts.build(),
    };
    let t = verify_recovery(
        &cfg(),
        &store,
        &chain_of(std::slice::from_ref(&f1)),
        &req,
        tn(behind),
    )
    .unwrap();
    assert_eq!(t.file().record.at, f1.record.at);
    verify_chain(&[f1, t.file().clone()]).unwrap();
}

#[test]
fn formats_28_2_a_main_signature_never_stands_in_for_a_co_signature() {
    // The new passkey signs the AddPasskey statement on the generic screen (statement challenge).
    // That assertion is not a co-signature: co-signatures use their own challenge.
    let phone = SoftKey::new(Alg::Es256);
    let ch = register_chain(&phone);
    let rec = ch.newest().clone();
    let laptop = SoftKey::new(Alg::EdDsa);
    let st = statement(&rec.identity, add_body(&laptop), 1);
    let main_style = AssertParts::new(&laptop, &st).assertion(&laptop);
    let r = submit_passkey_statement(
        &cfg(),
        &ch,
        &sign(&phone, &st),
        Some(&main_style),
        tn(NOW),
        &Fresh,
    );
    assert_eq!(r.unwrap_err(), Refusal::ChallengeMismatch);
    // The honest co-signature differs only in its challenge.
    let honest = co_sign(&laptop, &st);
    submit_passkey_statement(
        &cfg(),
        &ch,
        &sign(&phone, &st),
        Some(&honest),
        tn(NOW),
        &Fresh,
    )
    .unwrap();
    let mut expected = Sha256::new();
    expected.update(b"caphub-add-passkey-cosign-v1\n");
    expected.update(pb_formats::canonical::canonical_bytes(&st).unwrap());
    assert_eq!(
        keys_passkeys::statement::cosign_challenge(&st).unwrap(),
        <[u8; 32]>::from(expected.finalize())
    );
}

#[test]
fn formats_28_1_registrations_name_their_purpose() {
    // NF1: a registration stored in one identity's history cannot be replayed into another.
    let victim = SoftKey::new(Alg::Es256);
    let v1 = register_file(&victim);
    let IdentityProof::Registration { registration: r1 } = v1.proof.clone() else {
        unreachable!()
    };
    let attacker = SoftKey::new(Alg::Es256);
    let a1 = register_file(&attacker);
    // (a) V's first registration (recovers = None) used as A's recovery: refused, live and stored.
    let req = RecoveryRequest {
        v: FORMAT_VERSION,
        identity: a1.record.identity.clone(),
        recovery_code: RecoveryCode(RECOVERY_CODE.into()),
        new_registration: r1.clone(),
    };
    let store = ChallengeStore::new();
    assert_eq!(
        verify_recovery(
            &cfg(),
            &store,
            &chain_of(std::slice::from_ref(&a1)),
            &req,
            tn(NOW)
        )
        .unwrap_err(),
        Refusal::RegistrationPurpose
    );
    let proof = IdentityProof::Recovery { request: req };
    assert_eq!(
        next_record(&cfg(), Some(&a1.record), &proof, NOW).unwrap_err(),
        Refusal::RegistrationPurpose
    );

    // (b) The registration inside V's recovery (recovers = Some(V)) as A's recovery, or as seq 1.
    let v_chain = chain_of(std::slice::from_ref(&v1));
    let vreq = recovery_request(
        &v1.record,
        &store,
        &SoftKey::new(Alg::EdDsa),
        RECOVERY_CODE,
        NEW_CODE,
    );
    let v2 = verify_recovery(&cfg(), &store, &v_chain, &vreq, tn(NOW))
        .unwrap()
        .file()
        .clone();
    let r2 = vreq.new_registration.clone();
    let into_a = IdentityProof::Recovery {
        request: RecoveryRequest {
            v: FORMAT_VERSION,
            identity: a1.record.identity.clone(),
            recovery_code: RecoveryCode(RECOVERY_CODE.into()),
            new_registration: r2.clone(),
        },
    };
    assert_eq!(
        next_record(&cfg(), Some(&a1.record), &into_a, NOW).unwrap_err(),
        Refusal::RegistrationPurpose
    );
    let twin = IdentityProof::Registration {
        registration: r2.clone(),
    };
    assert_eq!(
        next_record(&cfg(), None, &twin, NOW).unwrap_err(),
        Refusal::RegistrationPurpose
    );
    assert_eq!(
        verify_registration_stored(&cfg(), &r2, None).unwrap_err(),
        Refusal::RegistrationPurpose
    );
    verify_registration_stored(&cfg(), &r2, Some(&v1.record.identity)).unwrap();
    chain_of(&[v1, v2]);

    // (c) recovers is covered by possession: changing it breaks the signature.
    let mut tampered = r1;
    tampered.recovers = Some(a1.record.identity.clone());
    assert_eq!(
        verify_registration_stored(&cfg(), &tampered, Some(&a1.record.identity)).unwrap_err(),
        Refusal::ChallengeMismatch
    );
    // A first registration that names an identity is refused at submission.
    let mut parts = recovery_parts(&store, &SoftKey::new(Alg::Es256), &a1.record.identity);
    parts.recovers = Some(a1.record.identity.clone());
    assert_eq!(
        verify_registration(&cfg(), &store, &parts.build(), tn(NOW)).unwrap_err(),
        Refusal::RegistrationPurpose
    );
}

#[test]
fn formats_28_1_a_recovery_may_not_reuse_a_code_hash_from_the_chain() {
    // Codes h1 -> h2 -> h1: the second recovery returns to a code the chain already used.
    let f1 = register_file(&SoftKey::new(Alg::Es256));
    let store = ChallengeStore::new();
    let ch1 = chain_of(std::slice::from_ref(&f1));
    let req = recovery_request(
        &f1.record,
        &store,
        &SoftKey::new(Alg::EdDsa),
        RECOVERY_CODE,
        NEW_CODE,
    );
    let f2 = verify_recovery(&cfg(), &store, &ch1, &req, tn(NOW))
        .unwrap()
        .file()
        .clone();
    let ch2 = chain_of(&[f1.clone(), f2.clone()]);
    let back = recovery_request(
        &f2.record,
        &store,
        &SoftKey::new(Alg::EdDsa),
        NEW_CODE,
        RECOVERY_CODE,
    );
    // The writer refuses...
    let r = verify_recovery(&cfg(), &store, &ch2, &back, tn(NOW)).unwrap_err();
    assert!(matches!(r, Refusal::Malformed(_)), "{r:?}");
    // ...and a version planted anyway is refused by the reader.
    let proof = IdentityProof::Recovery { request: back };
    let record = next_record(&cfg(), Some(&f2.record), &proof, NOW).unwrap();
    let f3 = IdentityRecordFile {
        record,
        proof,
        box_signature: None,
    };
    assert_eq!(
        chain_of_err(&[f1, f2, f3]),
        ChainError {
            seq: 3,
            refusal: Refusal::BrokenRecordChain("recovery code reused")
        }
    );
}

fn chain_of_err(files: &[IdentityRecordFile]) -> ChainError {
    IdentityChain::verify(&cfg(), &stored(files), &BoxChecked).unwrap_err()
}

#[test]
fn formats_21_4_contains_cause_only_for_causes_in_the_chain() {
    let (files, phone, _) = three_versions();
    let ch = chain_of(&files);
    // A statement that never reached the chain is not "already applied".
    let never = statement(&files[0].record.identity, remove_key_body(), 77);
    assert!(!ch.contains_cause(&never.hash().unwrap()));
    let _ = sign(&phone, &never);
    assert!(!ch.contains_cause(&Hash32("00".repeat(32))));
}

#[test]
fn formats_29_3_identity_transitions_are_live_acceptances() {
    // Every identity writer emits StatementAccepted with backfilled = false and no box signature
    // (box-rulebook's store signs the file).
    let phone = SoftKey::new(Alg::Es256);
    let f1 = register_file(&phone);
    assert!(f1.box_signature.is_none());
    let ch1 = chain_of(std::slice::from_ref(&f1));
    let add_t = add(&phone, &ch1, &SoftKey::new(Alg::EdDsa), 1).unwrap();
    let store = ChallengeStore::new();
    let req = recovery_request(
        &f1.record,
        &store,
        &SoftKey::new(Alg::EdDsa),
        RECOVERY_CODE,
        NEW_CODE,
    );
    let rec_t = verify_recovery(&cfg(), &store, &ch1, &req, tn(NOW)).unwrap();
    for t in [add_t, rec_t] {
        assert!(t.file().box_signature.is_none());
        match t.accepted() {
            RecordBody::StatementAccepted {
                backfilled, head, ..
            } => {
                assert!(!*backfilled);
                assert_eq!(
                    head.clone().map(|h| (h.chain, h.seq)),
                    Some(("identity".to_string(), 2))
                );
            }
            other => panic!("{other:?}"),
        }
    }
}

// ------------------------------------------------------------------ box signatures (29, 65.3)

/// Vouches for nothing: every signature is invalid, or the store couldn't vouch for it.
struct Refuses;
impl BoxSignatureCheck for Refuses {
    fn verified(&self, _: &[u8], _: &pb_formats::record::BoxFileSignature) -> bool {
        false
    }
}

/// Vouches for anything it is asked about (a broken store adapter).
struct VouchesAll;
impl BoxSignatureCheck for VouchesAll {
    fn verified(&self, _: &[u8], _: &pb_formats::record::BoxFileSignature) -> bool {
        true
    }
}

const NO_SIG: Refusal = Refusal::BrokenRecordChain("no valid box signature");

#[test]
fn formats_65_3_a_chain_reader_refuses_a_file_without_a_valid_box_signature() {
    let (files, _, _) = three_versions();
    // All signed over their own bytes and vouched for: verifies.
    IdentityChain::verify(&cfg(), &stored(&files), &BoxChecked).unwrap();
    // A file with no signature at all, wherever it sits: refused at its seq.
    for k in 0..files.len() {
        let mut files = stored(&files);
        files[k].box_signature = None;
        let e = IdentityChain::verify(&cfg(), &files, &BoxChecked).unwrap_err();
        assert_eq!(
            e,
            ChainError {
                seq: files[k].record.seq,
                refusal: NO_SIG
            }
        );
    }
    // A signature the store doesn't vouch for (wrong key, switched-off version, …).
    assert_eq!(
        IdentityChain::verify(&cfg(), &stored(&files), &Refuses).unwrap_err(),
        ChainError {
            seq: 1,
            refusal: NO_SIG
        }
    );
    // verify_for too.
    let id = files[0].record.identity.clone();
    assert_eq!(
        IdentityChain::verify_for(&cfg(), &id, &files, &BoxChecked).unwrap_err(),
        ChainError {
            seq: 1,
            refusal: NO_SIG
        }
    );
}

#[test]
fn formats_65_3_an_unsigned_file_is_refused_even_if_the_check_would_vouch_for_anything() {
    let (files, _, _) = three_versions();
    for k in 0..files.len() {
        let mut files = stored(&files);
        files[k].box_signature = None;
        assert_eq!(
            IdentityChain::verify(&cfg(), &files, &VouchesAll).unwrap_err(),
            ChainError {
                seq: k as u64 + 1,
                refusal: NO_SIG
            }
        );
    }
}

#[test]
fn formats_29_2_a_genuine_signature_copied_onto_another_file_is_refused() {
    // The check is asked about the bytes of the file being accepted, never just its signature.
    let (files, _, _) = three_versions();
    let mut copied = stored(&files);
    // seq 3 keeps its own (genuine) signature but its record is tampered with.
    copied[2].record.at += 1;
    assert_eq!(
        IdentityChain::verify(&cfg(), &copied, &BoxChecked).unwrap_err(),
        ChainError {
            seq: 3,
            refusal: NO_SIG
        }
    );
    // seq 2's genuine signature pasted onto seq 3.
    let mut pasted = stored(&files);
    pasted[2].box_signature = pasted[1].box_signature.clone();
    assert_eq!(
        IdentityChain::verify(&cfg(), &pasted, &BoxChecked).unwrap_err(),
        ChainError {
            seq: 3,
            refusal: NO_SIG
        }
    );
}

#[test]
fn formats_29_2_a_planted_version_with_a_genuine_proof_needs_the_box_signature() {
    // The 29.2 threat: someone with S3 write plants a version whose proof is a real, passkey-signed
    // statement the box never applied (here: the genuine RemovePasskey it would have produced).
    let (files, _, _) = three_versions();
    let mut planted = stored(&files[..2]);
    planted.push(files[2].clone()); // proof genuine, but never box-signed
    assert_eq!(
        IdentityChain::verify(&cfg(), &planted, &BoxChecked).unwrap_err(),
        ChainError {
            seq: 3,
            refusal: NO_SIG
        }
    );
}

#[test]
fn formats_65_3_the_write_path_takes_only_this_crates_own_transitions() {
    // first()/extend() take a Transition, which only keys-passkeys' write functions make, so a
    // file read from S3 can never take the write path (the type rules it out).
    let phone = SoftKey::new(Alg::Es256);
    let laptop = SoftKey::new(Alg::EdDsa);
    let t1 = register_transition(&phone);
    assert!(t1.file().box_signature.is_none(), "not yet signed");
    let ch1 = IdentityChain::first(&cfg(), &t1).unwrap();
    assert_eq!(ch1.newest(), &t1.file().record);
    let t2 = add(&phone, &ch1, &laptop, 1).unwrap();
    let mut ch = ch1.clone();
    ch.extend(&cfg(), &t2).unwrap();
    assert_eq!(ch.newest(), &t2.file().record);
    // A transition that doesn't follow the newest version is refused, and moves nothing.
    let mut stale = ch.clone();
    let e = stale.extend(&cfg(), &t2).unwrap_err();
    assert_eq!(e.seq, 2);
    assert_eq!(stale.newest(), &t2.file().record);
}

// ---------------------------------------------------------------- FORMATS 71.52: PB-issued recovery challenges

fn challenge_of(req: &RecoveryRequest) -> Vec<u8> {
    req.new_registration.challenge.decode().unwrap()
}

#[test]
fn formats_71_52_recovery_needs_a_pb_recovery_challenge() {
    let ch = register_chain(&SoftKey::new(Alg::Es256));
    let rec = ch.newest().clone();
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::EdDsa);
    // A first-registration (PB) challenge, a link challenge, a public one: never a recovery.
    for issued in [
        store.issue_pb(&cfg(), HOST, tn(NOW)).unwrap(),
        store.issue_link(&cfg(), HOST, tn(NOW)).unwrap(),
        store.issue(&cfg(), HOST, tn(NOW)).unwrap(),
    ] {
        let mut parts = RegParts::new(&key, &issued.challenge.decode().unwrap());
        parts.recovery_code_hash = recovery_code_hash(NEW_CODE);
        parts.recovers = Some(rec.identity.clone());
        let req = RecoveryRequest {
            v: FORMAT_VERSION,
            identity: rec.identity.clone(),
            recovery_code: RecoveryCode(RECOVERY_CODE.into()),
            new_registration: parts.build(),
        };
        assert_eq!(
            verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)).unwrap_err(),
            Refusal::ChallengeWrongKind
        );
    }
    // A recovery challenge works once, and the status names the recovered identity with the code.
    let req = recovery_request(&rec, &store, &key, RECOVERY_CODE, NEW_CODE);
    let t = verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)).unwrap();
    store.end_recovery(&rec.identity);
    assert_eq!(
        verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
    let cred = &t.file().record.credentials[0];
    let cb = ConsumedBy {
        identity: rec.identity.clone(),
        credential_id: cred.credential_id.clone(),
        cose_public_key: cred.cose_public_key.clone(),
    };
    let code = store
        .registered(&challenge_of(&req), cb.clone())
        .unwrap()
        .decode()
        .unwrap();
    assert_eq!(
        store.pb_status(&challenge_of(&req), &code, tn(NOW)),
        PbChallengeStatus::Registered(cb)
    );
}

#[test]
fn formats_71_52_a_wrong_recovery_code_spends_the_challenge() {
    let ch = register_chain(&SoftKey::new(Alg::Es256));
    let rec = ch.newest().clone();
    let store = ChallengeStore::new();
    let key = SoftKey::new(Alg::EdDsa);
    let mut req = recovery_request(
        &rec,
        &store,
        &key,
        "aaaaa-aaaaa-aaaaa-aaaaa-aaaaa-a",
        NEW_CODE,
    );
    assert_eq!(
        verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)).unwrap_err(),
        Refusal::RecoveryCodeMismatch
    );
    // One challenge never serves for guessing codes: the right code on the same challenge is refused.
    req.recovery_code = RecoveryCode(RECOVERY_CODE.into());
    assert_eq!(
        verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
}

#[test]
fn formats_71_52_one_recovery_in_flight_per_identity() {
    let ch = register_chain(&SoftKey::new(Alg::Es256));
    let rec = ch.newest().clone();
    let store = ChallengeStore::new();
    let a = recovery_request(
        &rec,
        &store,
        &SoftKey::new(Alg::EdDsa),
        RECOVERY_CODE,
        NEW_CODE,
    );
    let b = recovery_request(
        &rec,
        &store,
        &SoftKey::new(Alg::EdDsa),
        RECOVERY_CODE,
        NEW_CODE,
    );
    verify_recovery(&cfg(), &store, &ch, &a, tn(NOW)).unwrap();
    let r = verify_recovery(&cfg(), &store, &ch, &b, tn(NOW)).unwrap_err();
    assert_eq!(r, Refusal::RecoveryInFlight);
    assert_eq!(
        r.to_api(),
        Err(pb_formats::api::ApiErrorCode::RecoveryInFlight)
    );
    // Refused while busy, so b's challenge is not spent: it works once a's write is over.
    store.end_recovery(&rec.identity);
    verify_recovery(&cfg(), &store, &ch, &b, tn(NOW)).unwrap();
    // And the in-flight mark lapses with the challenge TTL if box-main never ends it.
    let later = NOW + keys_passkeys::challenge::CHALLENGE_TTL_MS;
    assert!(store.begin_recovery(&rec.identity, tn(later)));
}

#[test]
fn formats_71_52_a_recovery_challenge_recovers_only_the_identity_it_was_issued_for() {
    // An attacker's PB account plus a victim's stolen recovery code is not enough: the challenge names PB's user's
    // linked identity, never the victim's.
    let victim = register_chain(&SoftKey::new(Alg::Es256));
    let rec = victim.newest().clone();
    let store = ChallengeStore::new();
    let attackers = Hash32::of(b"attacker's linked identity");
    let mut parts = recovery_parts(&store, &SoftKey::new(Alg::EdDsa), &attackers);
    parts.recovery_code_hash = recovery_code_hash(NEW_CODE);
    parts.recovers = Some(rec.identity.clone());
    let req = RecoveryRequest {
        v: FORMAT_VERSION,
        identity: rec.identity.clone(),
        recovery_code: RecoveryCode(RECOVERY_CODE.into()),
        new_registration: parts.build(),
    };
    assert_eq!(
        verify_recovery(&cfg(), &store, &victim, &req, tn(NOW)).unwrap_err(),
        Refusal::RecoveryNotForIdentity
    );
}

/// FORMATS 21.4: each cause maps to the seq of the version it produced, so a resubmission's original outcome can name
/// its head.
#[test]
fn formats_21_4_seq_of_cause_names_the_version() {
    let (files, _, _) = three_versions();
    let ch = chain_of(&files);
    for f in &files {
        assert_eq!(ch.seq_of_cause(&f.record.cause), Some(f.record.seq));
    }
    assert_eq!(ch.seq_of_cause(&Hash32("00".repeat(32))), None);
}
