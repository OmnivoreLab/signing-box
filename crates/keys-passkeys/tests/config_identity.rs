//! FORMATS §71.127: canary identities from the measured box-config (`IdentityChain::from_config`).

mod common;

use common::*;
use keys_passkeys::identity::{config_identity_recovery_hash, ConfigIdentity};
use keys_passkeys::*;
use pb_formats::B64u;

/// A canary soft key: its credential id is the identity's 32 bytes (the canary signing form).
fn canary() -> (SoftKey, Vec<ConfigIdentity>) {
    let mut key = SoftKey::new(Alg::Es256);
    let id = key.identity();
    key.cred_id = hex::decode(&id.0).unwrap();
    let list = vec![ConfigIdentity {
        identity: id,
        cose_public_key: B64u::encode(&key.cose()),
    }];
    (key, list)
}

fn chain(list: &[ConfigIdentity]) -> Result<IdentityChain, Refusal> {
    IdentityChain::from_config(&cfg(), list, &list[0].identity, HOST)
}

#[test]
fn formats_71_127_canary_statement_verifies_with_the_config_key() {
    let (key, list) = canary();
    let ch = chain(&list).unwrap();
    assert!(ch.is_config_only());
    let rec = ch.newest();
    assert_eq!(
        (rec.seq, rec.identity.clone()),
        (1, list[0].identity.clone())
    );
    assert_eq!(
        rec.recovery_code_hash,
        config_identity_recovery_hash(&list[0].identity)
    );
    let st = statement(&list[0].identity, remove_key_body(), 1);
    verify(&AssertParts::new(&key, &st).sign(&key, &st), &ch).expect("canary statement");
}

#[test]
fn formats_71_127_another_key_cannot_sign_for_the_canary() {
    let (_, list) = canary();
    let ch = chain(&list).unwrap();
    let (other, _) = canary();
    let st = statement(&list[0].identity, remove_key_body(), 1);
    let mut parts = AssertParts::new(&other, &st);
    parts.cred_id = hex::decode(&list[0].identity.0).unwrap();
    assert!(verify(&parts.sign(&other, &st), &ch).is_err());
}

#[test]
fn formats_71_127_identity_not_in_the_config_is_unknown() {
    let (_, list) = canary();
    let other = SoftKey::new(Alg::Es256).identity();
    assert_eq!(
        IdentityChain::from_config(&cfg(), &list, &other, HOST).err(),
        Some(Refusal::UnknownIdentity)
    );
}

#[test]
fn formats_71_127_identity_must_be_the_hash_of_its_cose_key() {
    let (_, mut list) = canary();
    list[0].cose_public_key = B64u::encode(&SoftKey::new(Alg::Es256).cose());
    assert!(matches!(chain(&list), Err(Refusal::NotAllowed(_))));
}

#[test]
fn formats_71_127_cose_key_must_parse() {
    let (_, mut list) = canary();
    let junk = b"not a cose key".to_vec();
    list[0].identity = pb_formats::Hash32::of(&junk);
    list[0].cose_public_key = B64u::encode(&junk);
    assert!(chain(&list).is_err());
}

#[test]
fn formats_71_127_keys_host_must_be_served() {
    let (_, list) = canary();
    assert_eq!(
        IdentityChain::from_config(&cfg(), &list, &list[0].identity, "keys.elsewhere.example")
            .err(),
        Some(Refusal::KeysHostNotServed)
    );
}

#[test]
fn formats_71_127_config_chain_is_never_extended() {
    let (_, list) = canary();
    let mut ch = chain(&list).unwrap();
    let t = register_transition(&SoftKey::new(Alg::Es256));
    assert!(ch.extend(&cfg(), &t).is_err());
}

#[test]
fn formats_71_127_canary_takes_no_passkey_statement() {
    let (key, list) = canary();
    let ch = chain(&list).unwrap();
    let st = statement(&list[0].identity, remove_key_body(), 2);
    let signed = AssertParts::new(&key, &st).sign(&key, &st);
    assert!(matches!(
        submit_passkey_statement(&cfg(), &ch, &signed, None, tn(NOW), &Fresh),
        Err(Refusal::NotAllowed(_))
    ));
}

#[test]
fn formats_71_127_canary_has_no_recovery() {
    let (_, list) = canary();
    let ch = chain(&list).unwrap();
    let store = ChallengeStore::default();
    let req = recovery_request(
        ch.newest(),
        &store,
        &SoftKey::new(Alg::Es256),
        RECOVERY_CODE,
        NEW_CODE,
    );
    assert!(matches!(
        verify_recovery(&cfg(), &store, &ch, &req, tn(NOW)),
        Err(Refusal::NotAllowed(_))
    ));
}
