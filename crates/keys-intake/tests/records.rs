//! Key-record transitions (FORMATS 3, 15.3, 17.1, 39.4, 41, 42.1). Every file built here is also
//! checked by box-rulebook's own `check_key_transition`. Test names carry the rule they cover.

mod common;
use common::*;
use keys_intake::{
    checked_record, connect_record, next_record, IntakeError, CHAIN_KEY, KIND_KEY_CHECK,
};
use pb_formats::api::StatementRefusal;
use pb_formats::canonical::canonical_hash;
use pb_formats::envelope::{PassphraseContext, SealedPassphrase};
use pb_formats::keys::{KeyRecord, KeyStatus, KeyVerification};
use pb_formats::record::{RecordBody, RecordHead};
use pb_formats::statement::{KeyIntake, StatementBody};
use pb_formats::{B64u, Exchange, Hash32, KeySpec};

fn sealed(key_ref: &Hash32, tag: u8) -> SealedPassphrase {
    SealedPassphrase {
        alg: "AES-256-GCM".into(),
        kms_key_arn: "arn:passphrase-key".into(),
        encrypted_data_key: B64u::encode(&[tag; 8]),
        nonce: B64u::encode(&[tag; 12]),
        context: PassphraseContext {
            kind: "passphrase".into(),
            key_ref: key_ref.clone(),
        },
        ciphertext: B64u::encode(&[tag; 24]),
    }
}

/// Seq 1 for `o`: a Binance pasted HMAC key (pending verification with its id; §71.125 bring-your-own keys start
/// AwaitingKeyId and have their own tests).
fn seq1(o: &Owner) -> KeyRecord {
    let signed = o.sign(
        connect_body(Exchange::Binance, KeyIntake::Pasted, KeySpec::HmacSha256),
        1,
    );
    let (file, _) = connect_record(&signed, ARN, None, None, tn(NOW)).unwrap();
    rulebook_accepts(None, &file, &o.record).unwrap();
    file.record
}

#[test]
fn formats_15_3_connect_record_is_seq_1_pending_and_named_by_arn_hash() {
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Okx, KeyIntake::Pasted, KeySpec::HmacSha256),
        1,
    );
    let key_ref = Hash32::of(ARN.as_bytes());
    let (file, head) =
        connect_record(&signed, ARN, Some(sealed(&key_ref, 1)), None, tn(NOW)).unwrap();
    let r = &file.record;
    assert_eq!(r.key_ref, key_ref, "key_ref = SHA-256(kms_key_arn)");
    assert_eq!((r.seq, r.prev_hash.as_ref()), (1, None));
    assert_eq!(r.owner, *o.id());
    assert_eq!(
        r.exchange_key_id.as_deref(),
        Some("XKEYID-1"),
        "FORMATS 41: exchange_key_id"
    );
    assert_eq!(r.status, KeyStatus::PendingVerification);
    assert!(r.tenant.is_none() && r.verification.is_none());
    assert_eq!(r.cause, canonical_hash(&signed.statement).unwrap());
    assert!(r.passphrase.is_some(), "FORMATS 42.1: set at ConnectKey");
    assert!(
        file.box_signature.is_none(),
        "FORMATS 29: box-rulebook's store signs it"
    );
    assert_eq!(
        head,
        RecordBody::StatementAccepted {
            statement_hash: r.cause.clone(),
            identity: o.id().clone(),
            statement_kind: "connect_key".into(),
            head: Some(RecordHead {
                chain: CHAIN_KEY.into(),
                id: key_ref,
                seq: 1
            }),
            backfilled: false,
        }
    );
    rulebook_accepts(None, &file, &o.record).unwrap();
}

#[test]
fn formats_17_1_connect_refuses_other_bodies_and_empty_ids() {
    let o = owner(1);
    let remove = o.sign(
        StatementBody::RemoveKey {
            key_ref: Hash32("ab".repeat(32)),
        },
        1,
    );
    assert_eq!(
        connect_record(&remove, ARN, None, None, tn(NOW)).unwrap_err(),
        IntakeError::not_allowed()
    );
    let mut body = connect_body(Exchange::Binance, KeyIntake::Pasted, KeySpec::HmacSha256);
    if let StatementBody::ConnectKey {
        exchange_key_id, ..
    } = &mut body
    {
        *exchange_key_id = Some("  ".into());
    }
    assert!(matches!(
        connect_record(&o.sign(body, 2), ARN, None, None, tn(NOW)),
        Err(IntakeError::Refused(StatementRefusal::Malformed { .. }))
    ));
}

#[test]
fn formats_17_1_replace_changes_only_the_exchange_key_id_and_passphrase() {
    let o = owner(1);
    let r1 = seq1(&o);
    let signed = o.sign(
        StatementBody::ReplaceKey {
            key_ref: r1.key_ref.clone(),
            intake: r1.intake,
            key_spec: r1.key_spec,
            exchange_key_id: Some("XKEYID-2".into()),
        },
        2,
    );
    let (file, head) =
        next_record(&r1, &signed, Some(sealed(&r1.key_ref, 2)), tn(NOW + 10)).unwrap();
    let r2 = &file.record;
    assert_eq!(r2.seq, 2);
    assert_eq!(r2.prev_hash, Some(canonical_hash(&r1).unwrap()));
    assert_eq!(r2.exchange_key_id.as_deref(), Some("XKEYID-2"));
    assert_eq!(r2.kms_key_arn, r1.kms_key_arn, "the KMS key stays");
    assert_eq!(r2.status, KeyStatus::PendingVerification);
    assert!(r2.passphrase.is_some(), "FORMATS 42.1: set at ReplaceKey");
    assert!(
        matches!(head, RecordBody::StatementAccepted { ref statement_kind, .. } if statement_kind == "replace_key")
    );
    // box-rulebook's check (pre-v0.24) carries the passphrase unchanged, so it runs without one here.
    let (plain, _) = next_record(&r1, &signed, None, tn(NOW + 10)).unwrap();
    rulebook_accepts(Some(&r1), &plain, &o.record).unwrap();
}

#[test]
fn formats_17_1_replace_cannot_change_the_key_type_or_intake() {
    let o = owner(1);
    let r1 = seq1(&o);
    for (intake, spec) in [
        (KeyIntake::BringYourOwn, KeySpec::Rsa2048),
        (KeyIntake::Pasted, KeySpec::Ed25519),
    ] {
        let signed = o.sign(
            StatementBody::ReplaceKey {
                key_ref: r1.key_ref.clone(),
                intake,
                key_spec: spec,
                exchange_key_id: Some("X2".into()),
            },
            2,
        );
        assert_eq!(
            next_record(&r1, &signed, None, tn(NOW)).unwrap_err(),
            IntakeError::not_allowed(),
            "{intake:?} {spec:?}"
        );
    }
}

#[test]
fn formats_42_1_remove_is_final_and_clears_the_passphrase() {
    let o = owner(1);
    let mut r1 = seq1(&o);
    r1.passphrase = Some(sealed(&r1.key_ref, 1));
    let signed = o.sign(
        StatementBody::RemoveKey {
            key_ref: r1.key_ref.clone(),
        },
        2,
    );
    let (file, _) = next_record(&r1, &signed, None, tn(NOW + 1)).unwrap();
    assert_eq!(file.record.status, KeyStatus::Removed);
    assert!(file.record.passphrase.is_none(), "cleared by RemoveKey");
    // Nothing follows a removed key.
    let attach = o.sign(
        StatementBody::AttachToTenant {
            key_ref: r1.key_ref.clone(),
            tenant: Hash32("cd".repeat(32)),
        },
        3,
    );
    assert_eq!(
        next_record(&file.record, &attach, None, tn(NOW + 2)).unwrap_err(),
        IntakeError::not_allowed()
    );
}

#[test]
fn formats_17_1_attach_and_detach_change_only_the_tenant() {
    let o = owner(1);
    let r1 = seq1(&o);
    let tenant = Hash32("cd".repeat(32));
    let attach = o.sign(
        StatementBody::AttachToTenant {
            key_ref: r1.key_ref.clone(),
            tenant: tenant.clone(),
        },
        2,
    );
    let (f2, _) = next_record(&r1, &attach, None, tn(NOW + 1)).unwrap();
    assert_eq!(f2.record.tenant, Some(tenant.clone()));
    rulebook_accepts(Some(&r1), &f2, &o.record).unwrap();
    // Attaching an attached key, or detaching from another tenant, is refused.
    let again = o.sign(
        StatementBody::AttachToTenant {
            key_ref: r1.key_ref.clone(),
            tenant: Hash32("ef".repeat(32)),
        },
        3,
    );
    assert_eq!(
        next_record(&f2.record, &again, None, tn(NOW + 2)).unwrap_err(),
        IntakeError::not_allowed()
    );
    let wrong = o.sign(
        StatementBody::DetachFromTenant {
            key_ref: r1.key_ref.clone(),
            tenant: Hash32("ef".repeat(32)),
        },
        4,
    );
    assert_eq!(
        next_record(&f2.record, &wrong, None, tn(NOW + 2)).unwrap_err(),
        IntakeError::not_allowed()
    );
    let detach = o.sign(
        StatementBody::DetachFromTenant {
            key_ref: r1.key_ref.clone(),
            tenant,
        },
        5,
    );
    let (f3, _) = next_record(&f2.record, &detach, None, tn(NOW + 3)).unwrap();
    assert!(f3.record.tenant.is_none());
    rulebook_accepts(Some(&f2.record), &f3, &o.record).unwrap();
}

#[test]
fn formats_17_1_only_the_owner_and_only_this_key() {
    let o = owner(1);
    let stranger = owner(2);
    let r1 = seq1(&o);
    let theirs = stranger.sign(
        StatementBody::RemoveKey {
            key_ref: r1.key_ref.clone(),
        },
        2,
    );
    assert_eq!(
        next_record(&r1, &theirs, None, tn(NOW)).unwrap_err(),
        IntakeError::not_allowed()
    );
    let other_key = o.sign(
        StatementBody::RemoveKey {
            key_ref: Hash32("ab".repeat(32)),
        },
        3,
    );
    assert_eq!(
        next_record(&r1, &other_key, None, tn(NOW)).unwrap_err(),
        IntakeError::not_allowed()
    );
    // A passphrase only rides on ConnectKey and ReplaceKey.
    let remove = o.sign(
        StatementBody::RemoveKey {
            key_ref: r1.key_ref.clone(),
        },
        4,
    );
    assert!(matches!(
        next_record(&r1, &remove, Some(sealed(&r1.key_ref, 1)), tn(NOW)),
        Err(IntakeError::Refused(StatementRefusal::Malformed { .. }))
    ));
}

#[test]
fn formats_17_1_versions_never_date_before_their_predecessor() {
    let o = owner(1);
    let r1 = seq1(&o);
    let tenant = Hash32("cd".repeat(32));
    let attach = o.sign(
        StatementBody::AttachToTenant {
            key_ref: r1.key_ref.clone(),
            tenant,
        },
        2,
    );
    // A box clock behind the current version still writes a version box-rulebook accepts.
    let (f2, _) = next_record(&r1, &attach, None, tn(NOW - 30_000)).unwrap();
    assert_eq!(f2.record.at, r1.at);
    rulebook_accepts(Some(&r1), &f2, &o.record).unwrap();
}

// ------------------------------------------------------------------ key checks (39.4)

#[test]
fn formats_39_4_a_passing_check_activates_the_key() {
    let o = owner(1);
    let r1 = seq1(&o);
    let check = key_check(&r1, good_verification(NOW + 5), NOW + 5);
    let (file, head) = checked_record(&r1, &check, &[DOOR_IP.into()], tn(NOW + 5)).unwrap();
    assert_eq!(file.record.status, KeyStatus::Active);
    assert_eq!(file.record.verification, Some(good_verification(NOW + 5)));
    assert_eq!(file.record.cause, canonical_hash(&check).unwrap());
    assert!(file.record.at > r1.at);
    assert!(
        matches!(head, RecordBody::StatementAccepted { ref statement_kind, ref head, .. }
        if statement_kind == KIND_KEY_CHECK && head.as_ref().map(|h| h.seq) == Some(2))
    );
    rulebook_accepts(Some(&r1), &file, &o.record).unwrap();
}

#[test]
fn spec_exchange_keys_inactive_unless_trade_only_no_withdrawals_and_locked_to_the_door() {
    let o = owner(1);
    let r1 = seq1(&o);
    let cases: [(KeyVerification, &str); 3] = [
        (
            KeyVerification {
                source_ip_refused: false,
                trade_only: false,
                ..good_verification(NOW)
            },
            "more than trade",
        ),
        (
            KeyVerification {
                source_ip_refused: false,
                withdrawals_disabled: false,
                ..good_verification(NOW)
            },
            "withdrawals",
        ),
        (
            KeyVerification {
                source_ip_refused: false,
                ip_locked_to: vec!["198.51.100.1".into()],
                ..good_verification(NOW)
            },
            "not locked to the box",
        ),
    ];
    for (v, why) in cases {
        let check = key_check(&r1, v, NOW);
        let (file, _) = checked_record(&r1, &check, &[DOOR_IP.into()], tn(NOW)).unwrap();
        match &file.record.status {
            KeyStatus::Refused { reason } => assert!(reason.contains(why), "{reason}"),
            other => panic!("{other:?}"),
        }
        rulebook_accepts(Some(&r1), &file, &o.record).unwrap();
    }
}

#[test]
fn formats_39_4_a_check_of_another_version_vouches_for_nothing() {
    let o = owner(1);
    let r1 = seq1(&o);
    // The check started on seq 1 / XKEYID-1, then the key was replaced (seq 2, XKEYID-2).
    let check = key_check(&r1, good_verification(NOW), NOW);
    let replace = o.sign(
        StatementBody::ReplaceKey {
            key_ref: r1.key_ref.clone(),
            intake: r1.intake,
            key_spec: r1.key_spec,
            exchange_key_id: Some("XKEYID-2".into()),
        },
        2,
    );
    let (f2, _) = next_record(&r1, &replace, None, tn(NOW + 1)).unwrap();
    assert!(matches!(
        checked_record(&f2.record, &check, &[DOOR_IP.into()], tn(NOW + 2)),
        Err(IntakeError::Refused(
            StatementRefusal::KeyCheckFailed { .. }
        ))
    ));
    // A check older than the version is refused too.
    let stale = key_check(&f2.record, good_verification(NOW - 1), NOW - 1);
    assert!(matches!(
        checked_record(&f2.record, &stale, &[DOOR_IP.into()], tn(NOW + 2)),
        Err(IntakeError::Refused(
            StatementRefusal::KeyCheckFailed { .. }
        ))
    ));
    // And a record that is not a key check.
    let mut wrong = key_check(&r1, good_verification(NOW), NOW);
    wrong.body = RecordBody::Balance {
        key_ref: r1.key_ref.clone(),
        asset: "USDT".into(),
        amount: pb_formats::Decimal("1".into()),
    };
    assert!(matches!(
        checked_record(&r1, &wrong, &[DOOR_IP.into()], tn(NOW)),
        Err(IntakeError::Refused(StatementRefusal::Malformed { .. }))
    ));
}

// ------------------------------------------------------------------ audit: every refusal branch

fn replace(
    o: &Owner,
    r: &KeyRecord,
    key_ref: Hash32,
    id: &str,
    nonce: u8,
) -> pb_formats::statement::SignedStatement {
    o.sign(
        StatementBody::ReplaceKey {
            key_ref,
            intake: r.intake,
            key_spec: r.key_spec,
            exchange_key_id: Some(id.into()),
        },
        nonce,
    )
}

fn attach(
    o: &Owner,
    key_ref: &Hash32,
    tenant: Hash32,
    nonce: u8,
) -> pb_formats::statement::SignedStatement {
    o.sign(
        StatementBody::AttachToTenant {
            key_ref: key_ref.clone(),
            tenant,
        },
        nonce,
    )
}

fn detach(
    o: &Owner,
    key_ref: &Hash32,
    tenant: Hash32,
    nonce: u8,
) -> pb_formats::statement::SignedStatement {
    o.sign(
        StatementBody::DetachFromTenant {
            key_ref: key_ref.clone(),
            tenant,
        },
        nonce,
    )
}

fn is_malformed(r: Result<(pb_formats::keys::KeyRecordFile, RecordBody), IntakeError>) -> bool {
    matches!(
        r,
        Err(IntakeError::Refused(StatementRefusal::Malformed { .. }))
    )
}

fn is_check_failed(r: Result<(pb_formats::keys::KeyRecordFile, RecordBody), IntakeError>) -> bool {
    matches!(
        r,
        Err(IntakeError::Refused(
            StatementRefusal::KeyCheckFailed { .. }
        ))
    )
}

fn other_key() -> Hash32 {
    Hash32("ab".repeat(32))
}

fn tenant() -> Hash32 {
    Hash32("cd".repeat(32))
}

#[test]
fn formats_15_3_connect_record_refuses_an_empty_kms_key_arn() {
    let o = owner(1);
    let signed = o.sign(
        connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
        1,
    );
    assert!(is_malformed(connect_record(
        &signed,
        "",
        None,
        None,
        tn(NOW)
    )));
}

#[test]
fn formats_17_1_replace_must_name_this_key_and_a_non_blank_exchange_key_id() {
    let o = owner(1);
    let r1 = seq1(&o);
    assert_eq!(
        next_record(&r1, &replace(&o, &r1, other_key(), "X2", 2), None, tn(NOW)).unwrap_err(),
        IntakeError::not_allowed()
    );
    for blank in ["", " ", "\t\n"] {
        assert!(
            is_malformed(next_record(
                &r1,
                &replace(&o, &r1, r1.key_ref.clone(), blank, 3),
                None,
                tn(NOW)
            )),
            "{blank:?}"
        );
    }
}

#[test]
fn formats_17_1_replace_of_an_active_attached_key_resets_verification_and_keeps_the_tenant() {
    let o = owner(1);
    let r1 = seq1(&o);
    let (f2, _) = next_record(
        &r1,
        &attach(&o, &r1.key_ref, tenant(), 2),
        None,
        tn(NOW + 1),
    )
    .unwrap();
    let r2 = f2.record;
    let check = key_check(&r2, good_verification(NOW + 2), NOW + 2);
    let (f3, _) = checked_record(&r2, &check, &[DOOR_IP.into()], tn(NOW + 2)).unwrap();
    rulebook_accepts(Some(&r2), &f3, &o.record).unwrap();
    let r3 = f3.record;
    assert_eq!(r3.status, KeyStatus::Active);
    let (f4, _) = next_record(
        &r3,
        &replace(&o, &r3, r3.key_ref.clone(), "XKEYID-2", 4),
        None,
        tn(NOW + 3),
    )
    .unwrap();
    let r4 = &f4.record;
    assert_eq!(
        r4.status,
        KeyStatus::PendingVerification,
        "a new exchange key is unverified"
    );
    assert_eq!(r4.verification, None);
    assert_eq!(r4.tenant, Some(tenant()), "the tenant is carried");
    assert_eq!(
        (r4.seq, r4.exchange_key_id.as_deref().unwrap()),
        (4, "XKEYID-2")
    );
    rulebook_accepts(Some(&r3), &f4, &o.record).unwrap();
}

#[test]
fn formats_17_1_attach_refuses_another_key_and_an_invalid_tenant_id() {
    let o = owner(1);
    let r1 = seq1(&o);
    assert_eq!(
        next_record(&r1, &attach(&o, &other_key(), tenant(), 2), None, tn(NOW)).unwrap_err(),
        IntakeError::not_allowed()
    );
    for bad in [
        Hash32("CD".repeat(32)),
        Hash32("cd".repeat(31)),
        Hash32(String::new()),
        Hash32("zz".repeat(32)),
    ] {
        assert_eq!(
            next_record(&r1, &attach(&o, &r1.key_ref, bad.clone(), 3), None, tn(NOW)).unwrap_err(),
            IntakeError::not_allowed(),
            "{bad:?}"
        );
    }
}

#[test]
fn formats_17_1_detach_refuses_another_key_and_a_key_that_is_not_attached() {
    let o = owner(1);
    let r1 = seq1(&o);
    assert_eq!(
        next_record(&r1, &detach(&o, &r1.key_ref, tenant(), 2), None, tn(NOW)).unwrap_err(),
        IntakeError::not_allowed(),
        "not attached"
    );
    let (f2, _) = next_record(&r1, &attach(&o, &r1.key_ref, tenant(), 3), None, tn(NOW)).unwrap();
    assert_eq!(
        next_record(
            &f2.record,
            &detach(&o, &other_key(), tenant(), 4),
            None,
            tn(NOW)
        )
        .unwrap_err(),
        IntakeError::not_allowed(),
        "another key"
    );
}

#[test]
fn formats_17_1_statement_kinds_that_are_not_key_transitions_are_not_allowed() {
    let o = owner(1);
    let r1 = seq1(&o);
    let bodies = [
        connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
        StatementBody::AddPasskey {
            credential_id: B64u::encode(b"cred"),
            cose_public_key: B64u::encode(b"cose"),
        },
        StatementBody::RemovePasskey {
            credential_id: B64u::encode(b"cred"),
        },
        StatementBody::RuleBookVersion {
            tenant: Some(tenant()),
            version: 2,
            rulebook_hash: other_key(),
        },
    ];
    for (n, body) in bodies.into_iter().enumerate() {
        assert_eq!(
            next_record(&r1, &o.sign(body, n as u8 + 2), None, tn(NOW)).unwrap_err(),
            IntakeError::not_allowed(),
            "case {n}"
        );
    }
}

#[test]
fn formats_42_1_attach_detach_and_checks_carry_the_passphrase_and_take_no_new_one() {
    let o = owner(1);
    let mut r1 = seq1(&o);
    r1.passphrase = Some(sealed(&r1.key_ref, 1));
    // A new passphrase rides only on ConnectKey and ReplaceKey.
    assert!(is_malformed(next_record(
        &r1,
        &attach(&o, &r1.key_ref, tenant(), 2),
        Some(sealed(&r1.key_ref, 2)),
        tn(NOW)
    )));
    let (f2, _) = next_record(
        &r1,
        &attach(&o, &r1.key_ref, tenant(), 2),
        None,
        tn(NOW + 1),
    )
    .unwrap();
    assert_eq!(f2.record.passphrase, r1.passphrase, "carried by attach");
    rulebook_accepts(Some(&r1), &f2, &o.record).unwrap();
    assert!(is_malformed(next_record(
        &f2.record,
        &detach(&o, &r1.key_ref, tenant(), 3),
        Some(sealed(&r1.key_ref, 3)),
        tn(NOW)
    )));
    let (f3, _) = next_record(
        &f2.record,
        &detach(&o, &r1.key_ref, tenant(), 3),
        None,
        tn(NOW + 2),
    )
    .unwrap();
    assert_eq!(f3.record.passphrase, r1.passphrase, "carried by detach");
    rulebook_accepts(Some(&f2.record), &f3, &o.record).unwrap();
    let check = key_check(&f3.record, good_verification(NOW + 3), NOW + 3);
    let (f4, _) = checked_record(&f3.record, &check, &[DOOR_IP.into()], tn(NOW + 3)).unwrap();
    assert_eq!(
        f4.record.passphrase, r1.passphrase,
        "carried by a key check"
    );
    rulebook_accepts(Some(&f3.record), &f4, &o.record).unwrap();
}

/// box-rulebook (pre-v0.24) has no passphrase rule yet: its `carried()` copies the previous
/// passphrase into the expected record, so it refuses a ReplaceKey that sets a new passphrase and a
/// RemoveKey that clears it, both of which FORMATS 42.1 requires. keys-intake builds what 42.1 says.
/// This fails until box-rulebook's `check_key_transition` implements 42.1. It is a cross-crate
/// contract break, not a keys-intake bug: an OKX-style key could never be removed.
#[test]
fn formats_42_1_rulebook_accepts_the_passphrase_set_at_replace_and_cleared_at_remove() {
    let o = owner(1);
    let mut r1 = seq1(&o);
    r1.passphrase = Some(sealed(&r1.key_ref, 1));
    let (replaced, _) = next_record(
        &r1,
        &replace(&o, &r1, r1.key_ref.clone(), "XKEYID-2", 2),
        Some(sealed(&r1.key_ref, 2)),
        tn(NOW + 1),
    )
    .unwrap();
    let remove = o.sign(
        StatementBody::RemoveKey {
            key_ref: r1.key_ref.clone(),
        },
        3,
    );
    let (removed, _) = next_record(&r1, &remove, None, tn(NOW + 1)).unwrap();
    let verdicts = (
        rulebook_accepts(Some(&r1), &replaced, &o.record),
        rulebook_accepts(Some(&r1), &removed, &o.record),
    );
    assert_eq!(verdicts, (Ok(()), Ok(())), "(replace sets, remove clears)");
}

#[test]
fn formats_17_1_seq_overflow_is_refused_not_wrapped() {
    let o = owner(1);
    let mut r = seq1(&o);
    r.seq = u64::MAX;
    assert!(is_malformed(next_record(
        &r,
        &attach(&o, &r.key_ref, tenant(), 2),
        None,
        tn(NOW)
    )));
    let check = key_check(&r, good_verification(NOW), NOW);
    assert!(is_malformed(checked_record(
        &r,
        &check,
        &[DOOR_IP.into()],
        tn(NOW)
    )));
}

// ------------------------------------------------------------------ audit: key checks (39.4)

#[test]
fn formats_39_4_a_check_on_a_removed_key_is_not_allowed() {
    let o = owner(1);
    let r1 = seq1(&o);
    let remove = o.sign(
        StatementBody::RemoveKey {
            key_ref: r1.key_ref.clone(),
        },
        2,
    );
    let (f2, _) = next_record(&r1, &remove, None, tn(NOW + 1)).unwrap();
    // The check names the removed version exactly; it still moves nothing.
    let check = key_check(&f2.record, good_verification(NOW + 2), NOW + 2);
    assert_eq!(
        checked_record(&f2.record, &check, &[DOOR_IP.into()], tn(NOW + 2)).unwrap_err(),
        IntakeError::not_allowed()
    );
}

#[test]
fn formats_39_4_key_ref_exchange_key_id_and_checked_seq_each_bind_the_check() {
    let o = owner(1);
    let r1 = seq1(&o);
    let door = [DOOR_IP.to_string()];
    // key_ref alone.
    let mut c = key_check(&r1, good_verification(NOW), NOW);
    if let RecordBody::KeyCheck { key_ref, .. } = &mut c.body {
        *key_ref = other_key();
    }
    assert!(
        is_check_failed(checked_record(&r1, &c, &door, tn(NOW))),
        "key_ref"
    );
    // exchange_key_id alone.
    let mut c = key_check(&r1, good_verification(NOW), NOW);
    if let RecordBody::KeyCheck {
        exchange_key_id, ..
    } = &mut c.body
    {
        *exchange_key_id = "XKEYID-OTHER".into();
    }
    assert!(
        is_check_failed(checked_record(&r1, &c, &door, tn(NOW))),
        "exchange_key_id"
    );
    // checked_seq alone: the check started on seq 1, then an attach moved the key to seq 2 with
    // the same exchange key id.
    let c = key_check(&r1, good_verification(NOW), NOW);
    let (f2, _) = next_record(
        &r1,
        &attach(&o, &r1.key_ref, tenant(), 2),
        None,
        tn(NOW + 1),
    )
    .unwrap();
    assert_eq!(f2.record.exchange_key_id, r1.exchange_key_id);
    assert!(
        is_check_failed(checked_record(&f2.record, &c, &door, tn(NOW + 2))),
        "checked_seq"
    );
}

#[test]
fn formats_39_4_a_check_dated_before_the_version_is_refused_by_either_clock() {
    let o = owner(1);
    let r1 = seq1(&o);
    let door = [DOOR_IP.to_string()];
    // The exchange's checked_at alone is older.
    let c = key_check(&r1, good_verification(NOW - 1), NOW + 1);
    assert!(
        is_check_failed(checked_record(&r1, &c, &door, tn(NOW + 1))),
        "checked_at"
    );
    // The box record's own time alone is older.
    let c = key_check(&r1, good_verification(NOW + 1), NOW - 1);
    assert!(
        is_check_failed(checked_record(&r1, &c, &door, tn(NOW + 1))),
        "record at"
    );
    // Both equal to the version's time: accepted.
    let c = key_check(&r1, good_verification(NOW), NOW);
    let (f, _) = checked_record(&r1, &c, &door, tn(NOW)).unwrap();
    rulebook_accepts(Some(&r1), &f, &o.record).unwrap();
}

#[test]
fn formats_17_1_versions_are_stamped_at_box_time_and_checks_strictly_after_their_predecessor() {
    let o = owner(1);
    let r1 = seq1(&o);
    let door = [DOOR_IP.to_string()];
    // A statement version takes box time when it is ahead.
    let (f, _) = next_record(
        &r1,
        &attach(&o, &r1.key_ref, tenant(), 2),
        None,
        tn(NOW + 99),
    )
    .unwrap();
    assert_eq!(f.record.at, NOW + 99);
    // Check version, box clock behind the predecessor: one millisecond after it.
    let c = key_check(&r1, good_verification(NOW), NOW);
    let (f, _) = checked_record(&r1, &c, &door, tn(NOW - 30_000)).unwrap();
    assert_eq!(f.record.at, r1.at + 1);
    rulebook_accepts(Some(&r1), &f, &o.record).unwrap();
    // The check record is later than box time: its time.
    let c = key_check(&r1, good_verification(NOW + 50), NOW + 50);
    let (f, _) = checked_record(&r1, &c, &door, tn(NOW + 10)).unwrap();
    assert_eq!(f.record.at, NOW + 50);
    rulebook_accepts(Some(&r1), &f, &o.record).unwrap();
    // Box time ahead of both: box time.
    let (f, _) = checked_record(&r1, &c, &door, tn(NOW + 70)).unwrap();
    assert_eq!(f.record.at, NOW + 70);
}

#[test]
fn formats_52_7_ip_lock_must_be_exactly_the_doors_ips() {
    // Security review: a lock list that merely includes a door IP leaves a leaked secret usable
    // from elsewhere. FORMATS 52.7: a reported list must be exactly the door's egress IPs.
    let o = owner(1);
    let r1 = seq1(&o);
    let doors = ["192.0.2.1".to_string(), DOOR_IP.to_string()];
    let status = |ip_restricted: Option<bool>, ips: &[&str], doors: &[String]| {
        let v = KeyVerification {
            source_ip_refused: false,
            ip_restricted,
            ip_locked_to: ips.iter().map(|s| s.to_string()).collect(),
            ..good_verification(NOW)
        };
        let c = key_check(&r1, v, NOW);
        checked_record(&r1, &c, doors, tn(NOW)).unwrap().0
    };
    // Exactly the door IPs, in any order: active (and box-rulebook agrees).
    let f = status(Some(true), &[DOOR_IP, "192.0.2.1"], &doors);
    assert_eq!(f.record.status, KeyStatus::Active);
    rulebook_accepts_with(Some(&r1), &f, &o.record, &doors).unwrap();
    // A door IP plus another address, a range, a wildcard, only some door IPs, junk: refused.
    for ips in [
        vec!["198.51.100.9", DOOR_IP, "192.0.2.1"],
        vec!["0.0.0.0/0", DOOR_IP, "192.0.2.1"],
        vec!["*", DOOR_IP, "192.0.2.1"],
        vec![DOOR_IP],
        vec!["not an ip"],
        // Duplicates, and another spelling of a door IP: box-rulebook compares texts (review N5).
        vec![DOOR_IP, DOOR_IP, "192.0.2.1"],
        vec!["203.0.113.007", "192.0.2.1"],
        vec!["::ffff:203.0.113.7", "192.0.2.1"],
    ] {
        let f = status(Some(true), &ips, &doors);
        assert!(
            matches!(f.record.status, KeyStatus::Refused { .. }),
            "{ips:?}"
        );
        rulebook_accepts_with(Some(&r1), &f, &o.record, &doors).unwrap();
    }
    // The exchange says the key is not IP-restricted: refused, whatever the list says.
    let f = status(Some(false), &[DOOR_IP, "192.0.2.1"], &doors);
    assert!(
        matches!(&f.record.status, KeyStatus::Refused { reason } if reason.contains("not IP-restricted"))
    );
    // Restricted, list not reported (e.g. Binance ipRestrict): active (FORMATS 52.7 as clarified).
    let f = status(Some(true), &[], &doors);
    assert_eq!(f.record.status, KeyStatus::Active);
    rulebook_accepts_with(Some(&r1), &f, &o.record, &doors).unwrap();
    // No IP data at all (e.g. Coinbase): active, and the record shows it was not verifiable.
    let f = status(None, &[], &doors);
    assert_eq!(f.record.status, KeyStatus::Active);
    let v = f.record.verification.as_ref().unwrap();
    assert!(v.ip_restricted.is_none() && v.ip_locked_to.is_empty());
    rulebook_accepts_with(Some(&r1), &f, &o.record, &doors).unwrap();
    // With no door IP configured nothing is ever active: no version is built at all (FORMATS 55.3).
    let c = key_check(&r1, good_verification(NOW), NOW);
    assert_eq!(
        checked_record(&r1, &c, &[], tn(NOW)).unwrap_err(),
        IntakeError::Refused(StatementRefusal::Internal)
    );
}

/// FORMATS 52.7 / 55.3: spec-tests' table for `ip_lock_acceptable` (tests/spec/tests/contract.rs),
/// with the door IPs of each case.
fn ip_lock_cases() -> Vec<(&'static str, KeyVerification, Vec<String>, bool)> {
    let kv = |restricted: Option<bool>, list: &[&str]| KeyVerification {
        source_ip_refused: false,
        ip_restricted: restricted,
        ip_locked_to: list.iter().map(|s| s.to_string()).collect(),
        ..good_verification(NOW)
    };
    let door = |ips: &[&str]| ips.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let one = door(&["198.51.100.7"]);
    let two = door(&["198.51.100.7", "198.51.100.8"]);
    let dup = door(&["198.51.100.7", "198.51.100.7"]);
    vec![
        (
            "exact list",
            kv(Some(true), &["198.51.100.7"]),
            one.clone(),
            true,
        ),
        (
            "exact list, flag not reported",
            kv(None, &["198.51.100.7"]),
            one.clone(),
            true,
        ),
        (
            "same set, other order",
            kv(Some(true), &["198.51.100.8", "198.51.100.7"]),
            two.clone(),
            true,
        ),
        (
            "restricted, list not reported (Binance)",
            kv(Some(true), &[]),
            one.clone(),
            true,
        ),
        (
            "no IP data (Coinbase, Deribit)",
            kv(None, &[]),
            one.clone(),
            true,
        ),
        (
            "reported unrestricted",
            kv(Some(false), &[]),
            one.clone(),
            false,
        ),
        (
            "unrestricted despite a list",
            kv(Some(false), &["198.51.100.7"]),
            one.clone(),
            false,
        ),
        (
            "door plus another address",
            kv(Some(true), &["198.51.100.7", "203.0.113.9"]),
            one.clone(),
            false,
        ),
        (
            "another address only",
            kv(Some(true), &["203.0.113.9"]),
            one.clone(),
            false,
        ),
        (
            "another address only, flag not reported",
            kv(None, &["203.0.113.9"]),
            one.clone(),
            false,
        ),
        (
            "raw strings: IPv6 letter case differs",
            kv(Some(true), &["2001:DB8::1"]),
            door(&["2001:db8::1"]),
            false,
        ),
        (
            "raw strings: the same IPv6 text",
            kv(Some(true), &["2001:db8::1"]),
            door(&["2001:db8::1"]),
            true,
        ),
        (
            "subset of the door set",
            kv(Some(true), &["198.51.100.7"]),
            two.clone(),
            false,
        ),
        (
            "duplicate in the reported list",
            kv(Some(true), &["198.51.100.7", "198.51.100.7"]),
            one.clone(),
            false,
        ),
        (
            "duplicate in the door list",
            kv(Some(true), &["198.51.100.7"]),
            dup.clone(),
            false,
        ),
        (
            "duplicate in the door list, no IP data reported",
            kv(None, &[]),
            dup.clone(),
            false,
        ),
        (
            "duplicate in the door list, restricted without a list",
            kv(Some(true), &[]),
            dup.clone(),
            false,
        ),
        (
            "raw strings, no normalisation",
            kv(Some(true), &["198.51.100.07"]),
            one.clone(),
            false,
        ),
        (
            "empty door list, restricted without a list",
            kv(Some(true), &[]),
            vec![],
            false,
        ),
        ("empty door list, no IP data", kv(None, &[]), vec![], false),
        (
            "empty door list, a reported list",
            kv(None, &["198.51.100.7"]),
            vec![],
            false,
        ),
    ]
}

#[test]
fn formats_55_3_keys_intake_agrees_with_ip_lock_acceptable_on_every_case() {
    use keys_intake::records::{door_ips_usable, verification_status};
    use pb_formats::keys::ip_lock_acceptable;
    let o = owner(1);
    let r1 = seq1(&o);
    let cases = ip_lock_cases();
    assert_eq!(cases.len(), 21);
    for (case, v, doors, allowed) in cases {
        assert_eq!(
            ip_lock_acceptable(&v, &doors),
            allowed,
            "{case}: the shared rule"
        );
        let active = verification_status(&v, &doors) == KeyStatus::Active;
        assert_eq!(active, allowed, "{case}: verification_status");
        let check = key_check(&r1, v.clone(), NOW + 5);
        match checked_record(&r1, &check, &doors, tn(NOW + 5)) {
            Ok((file, _)) => {
                assert!(door_ips_usable(&doors), "{case}: built a version");
                assert_eq!(file.record.status == KeyStatus::Active, allowed, "{case}");
                // box-rulebook's own check agrees with the file.
                rulebook_accepts_with(Some(&r1), &file, &o.record, &doors).unwrap();
            }
            Err(e) => {
                // Only a misconfigured door list builds nothing, and it never activates.
                assert!(!door_ips_usable(&doors) && !allowed, "{case}: {e:?}");
                assert_eq!(
                    e,
                    IntakeError::Refused(StatementRefusal::Internal),
                    "{case}"
                );
            }
        }
    }
}

#[test]
fn formats_55_3_a_misconfigured_door_list_is_named_as_such_never_blamed_on_the_key() {
    use keys_intake::records::verification_status;
    let v = good_verification(NOW);
    for doors in [vec![], vec![DOOR_IP.to_string(), DOOR_IP.to_string()]] {
        match verification_status(&v, &doors) {
            KeyStatus::Refused { reason } => assert!(reason.contains("door IP list"), "{reason}"),
            other => panic!("{doors:?}: {other:?}"),
        }
    }
    // A usable list keeps the key's own reasons.
    let v = KeyVerification {
        source_ip_refused: false,
        ip_locked_to: vec!["192.0.2.1".into()],
        ..good_verification(NOW)
    };
    match verification_status(&v, &[DOOR_IP.to_string()]) {
        KeyStatus::Refused { reason } => assert!(reason.contains("not locked"), "{reason}"),
        other => panic!("{other:?}"),
    }
}

/// FORMATS §71.121: a first-key statement's seq 1 is the same record as ConnectKey's, attached to the tenant its v1
/// creates (T = rulebook_hash), and box-rulebook's own check accepts it.
#[test]
fn spec_71_121_first_key_seq_1_is_attached_to_the_new_tenant() {
    let o = owner(1);
    let t = tenant();
    let signed = o.sign(
        StatementBody::ConnectKeyNewTenant {
            exchange_host: None,
            exchange: Exchange::Binance,
            intake: KeyIntake::Pasted,
            key_spec: KeySpec::HmacSha256,
            exchange_key_id: Some("pub-1".into()),
            label: None,
            rulebook_hash: t.clone(),
        },
        1,
    );
    let (file, _) = connect_record(&signed, ARN, None, None, tn(NOW)).unwrap();
    assert_eq!(file.record.tenant, Some(t));
    assert_eq!(file.record.seq, 1);
    assert_eq!(file.record.status, KeyStatus::PendingVerification);
    rulebook_accepts(None, &file, &o.record).unwrap();
}

// ------------------------------------------------------------------ FORMATS §71.125: bring-your-own in two steps

fn spki() -> Option<B64u> {
    Some(B64u::encode(b"spki-der"))
}

/// Seq 1 of a bring-your-own key: AwaitingKeyId, no id, its public key.
fn awaiting(o: &Owner) -> KeyRecord {
    let signed = o.sign(
        connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
        1,
    );
    let (file, _) = connect_record(&signed, ARN, None, spki(), tn(NOW)).unwrap();
    rulebook_accepts(None, &file, &o.record).unwrap();
    file.record
}

/// A SetExchangeKeyId record on top of `prev`, built by hand (as a forger would) for box-rulebook's own check.
fn forged_set(o: &Owner, prev: &KeyRecord, n: u8) -> pb_formats::keys::KeyRecordFile {
    let signed = o.sign(
        StatementBody::SetExchangeKeyId {
            key_ref: prev.key_ref.clone(),
            exchange_key_id: "XKEYID-9".into(),
        },
        n,
    );
    let mut r = prev.clone();
    r.seq += 1;
    r.prev_hash = Some(canonical_hash(prev).unwrap());
    r.cause = canonical_hash(&signed.statement).unwrap();
    r.at = prev.at + 1;
    r.exchange_key_id = Some("XKEYID-9".into());
    r.status = KeyStatus::PendingVerification;
    r.verification = None;
    pb_formats::keys::KeyRecordFile {
        box_signature: None,
        record: r,
        proof: pb_formats::keys::KeyProof::Statement { signed },
    }
}

#[test]
fn spec_71_125_records_bind_the_id_rules_and_the_public_key() {
    let o = owner(1);
    let r1 = awaiting(&o);
    assert_eq!(
        (&r1.status, r1.exchange_key_id.as_ref(), &r1.public_key),
        (&KeyStatus::AwaitingKeyId, None, &spki())
    );
    // A public key goes exactly with bring-your-own.
    let byo = o.sign(
        connect_body(Exchange::Binance, KeyIntake::BringYourOwn, KeySpec::Ed25519),
        2,
    );
    assert!(is_malformed(connect_record(&byo, ARN, None, None, tn(NOW))));
    let pasted = o.sign(
        connect_body(Exchange::Okx, KeyIntake::Pasted, KeySpec::HmacSha256),
        3,
    );
    assert!(is_malformed(connect_record(
        &pasted,
        ARN,
        None,
        spki(),
        tn(NOW)
    )));
    // box-rulebook accepts the honest step 2 and refuses it on anything but an awaiting bring-your-own key.
    rulebook_accepts(Some(&r1), &forged_set(&o, &r1, 4), &o.record).unwrap();
    let pasted_key = seq1(&o);
    assert!(rulebook_accepts(
        Some(&pasted_key),
        &forged_set(&o, &pasted_key, 5),
        &o.record
    )
    .is_err());
    for status in [KeyStatus::PendingVerification, KeyStatus::Active] {
        let mut prev = r1.clone();
        prev.exchange_key_id = Some("XKEYID-1".into());
        prev.status = status.clone();
        assert!(
            rulebook_accepts(Some(&prev), &forged_set(&o, &prev, 6), &o.record).is_err(),
            "{status:?}"
        );
    }
    // By another identity: refused by both.
    let stranger = owner(2);
    assert!(rulebook_accepts(Some(&r1), &forged_set(&stranger, &r1, 7), &o.record).is_err());
}

#[test]
fn spec_71_125_byo_replace_awaits_a_new_id_with_the_same_public_key_and_remove_works() {
    let o = owner(1);
    let r1 = awaiting(&o);
    let set = o.sign(
        StatementBody::SetExchangeKeyId {
            key_ref: r1.key_ref.clone(),
            exchange_key_id: "XKEYID-1".into(),
        },
        2,
    );
    let (f2, _) = next_record(&r1, &set, None, tn(NOW + 1)).unwrap();
    let r2 = f2.record;
    let replace = o.sign(
        StatementBody::ReplaceKey {
            key_ref: r1.key_ref.clone(),
            intake: KeyIntake::BringYourOwn,
            key_spec: KeySpec::Ed25519,
            exchange_key_id: None,
        },
        3,
    );
    let (f3, _) = next_record(&r2, &replace, None, tn(NOW + 2)).unwrap();
    assert_eq!(
        (
            &f3.record.status,
            f3.record.exchange_key_id.as_ref(),
            &f3.record.public_key,
            &f3.record.kms_key_arn
        ),
        (
            &KeyStatus::AwaitingKeyId,
            None,
            &r1.public_key,
            &r1.kms_key_arn
        )
    );
    rulebook_accepts(Some(&r2), &f3, &o.record).unwrap();
    // A bring-your-own replace naming an id is refused, as at connect.
    let with_id = o.sign(
        StatementBody::ReplaceKey {
            key_ref: r1.key_ref.clone(),
            intake: KeyIntake::BringYourOwn,
            key_spec: KeySpec::Ed25519,
            exchange_key_id: Some("XKEYID-2".into()),
        },
        4,
    );
    assert!(is_malformed(next_record(&r2, &with_id, None, tn(NOW + 2))));
    // RemoveKey while awaiting the id.
    let remove = o.sign(
        StatementBody::RemoveKey {
            key_ref: r1.key_ref.clone(),
        },
        5,
    );
    let (f4, _) = next_record(&f3.record, &remove, None, tn(NOW + 3)).unwrap();
    assert_eq!(f4.record.status, KeyStatus::Removed);
    rulebook_accepts(Some(&f3.record), &f4, &o.record).unwrap();
}

/// The contract vectors: connect_key_byo and set_exchange_key_id are accepted shapes; the old connect_key (bring-your-own
/// with an id) is refused since v0.53.
#[test]
fn spec_71_125_contract_vectors() {
    // The vectors pin encoding only and carry a label; the box refuses labels (§65.1), so it is cleared here.
    let body = |s: &str| -> StatementBody {
        let mut v: serde_json::Value = serde_json::from_str(s).unwrap();
        if v["object"]["body"].get("label").is_some() {
            v["object"]["body"]["label"] = serde_json::Value::Null;
        }
        serde_json::from_value(v["object"]["body"].clone()).unwrap()
    };
    let o = owner(1);
    let byo = o.sign(
        body(include_str!(
            "../../pb-formats/vectors/statement.connect_key_byo.json"
        )),
        1,
    );
    let (f, _) = connect_record(&byo, ARN, None, spki(), tn(NOW)).unwrap();
    assert_eq!(f.record.status, KeyStatus::AwaitingKeyId);
    let set = body(include_str!(
        "../../pb-formats/vectors/statement.set_exchange_key_id.json"
    ));
    assert!(matches!(set, StatementBody::SetExchangeKeyId { .. }));
    let old = o.sign(
        body(include_str!(
            "../../pb-formats/vectors/statement.connect_key.json"
        )),
        2,
    );
    assert!(is_malformed(connect_record(
        &old,
        ARN,
        None,
        spki(),
        tn(NOW)
    )));
}
