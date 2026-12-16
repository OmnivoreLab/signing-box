//! FORMATS 71.45: linking an already-registered passkey with a PB-issued link challenge.

mod common;
use common::*;
use keys_passkeys::*;
use pb_formats::{B64u, Hash32, FORMAT_VERSION};

fn issue(store: &ChallengeStore, link: bool) -> Vec<u8> {
    let ch = if link {
        store.issue_link(&cfg(), HOST, tn(NOW))
    } else {
        store.issue_pb(&cfg(), HOST, tn(NOW))
    };
    ch.unwrap().challenge.decode().unwrap()
}

fn link(
    store: &ChallengeStore,
    chain: &IdentityChain,
    identity: &pb_formats::IdentityId,
    ch: &[u8],
    a: &pb_formats::statement::WebAuthnAssertion,
) -> Result<B64u, Refusal> {
    verify_link(
        &cfg(),
        store,
        HOST,
        FORMAT_VERSION,
        identity,
        &B64u::encode(ch),
        a,
        chain,
        tn(NOW),
    )
}

#[test]
fn formats_71_45_an_existing_passkey_links_once_and_names_its_identity() {
    let key = SoftKey::new(Alg::Es256);
    let chain = register_chain(&key);
    let id = chain.newest().identity.clone();
    let store = ChallengeStore::new();
    let ch = issue(&store, true);
    assert_eq!(
        store.pb_status(&ch, &[0u8; 32], tn(NOW)),
        PbChallengeStatus::Pending
    );
    let a = AssertParts::for_challenge(&key, &ch, HOST).assertion(&key);
    let code = link(&store, &chain, &id, &ch, &a)
        .unwrap()
        .decode()
        .unwrap();
    assert_eq!(
        store.pb_status(&ch, &[0u8; 32], tn(NOW)),
        PbChallengeStatus::Pending
    );
    assert_eq!(
        store.pb_status(&ch, &code, tn(NOW)),
        PbChallengeStatus::Registered(ConsumedBy {
            identity: id.clone(),
            credential_id: B64u::encode(&key.cred_id),
            cose_public_key: chain.newest().credentials[0].cose_public_key.clone(),
        })
    );
    // Single use.
    assert_eq!(
        link(&store, &chain, &id, &ch, &a),
        Err(Refusal::ChallengeUnknownOrExpired)
    );
}

#[test]
fn formats_71_45_link_refuses_anything_else() {
    let key = SoftKey::new(Alg::Es256);
    let chain = register_chain(&key);
    let id = chain.newest().identity.clone();
    let store = ChallengeStore::new();
    // A registration challenge is not a link challenge (and is spent).
    let ch = issue(&store, false);
    let a = AssertParts::for_challenge(&key, &ch, HOST).assertion(&key);
    assert_eq!(
        link(&store, &chain, &id, &ch, &a),
        Err(Refusal::ChallengeWrongKind)
    );
    // Another identity than the chain's: no status.
    let ch = issue(&store, true);
    let a = AssertParts::for_challenge(&key, &ch, HOST).assertion(&key);
    assert_eq!(
        link(&store, &chain, &Hash32::of(b"other"), &ch, &a),
        Err(Refusal::UnknownIdentity)
    );
    assert_eq!(
        store.pb_status(&ch, &[0u8; 32], tn(NOW)),
        PbChallengeStatus::Pending
    );
    // A passkey that isn't the identity's.
    let other = SoftKey::new(Alg::Es256);
    let ch = issue(&store, true);
    let a = AssertParts::for_challenge(&other, &ch, HOST).assertion(&other);
    assert_eq!(
        link(&store, &chain, &id, &ch, &a),
        Err(Refusal::UnknownCredential)
    );
    // Over another challenge, from another origin.
    let ch = issue(&store, true);
    let a = AssertParts::for_challenge(&key, &[9u8; 32], HOST).assertion(&key);
    assert_eq!(
        link(&store, &chain, &id, &ch, &a),
        Err(Refusal::ChallengeMismatch)
    );
    let ch = issue(&store, true);
    let mut p = AssertParts::for_challenge(&key, &ch, HOST);
    p.origin = "https://docs.example.org".into();
    assert_eq!(
        link(&store, &chain, &id, &ch, &p.assertion(&key)),
        Err(Refusal::WrongOrigin)
    );
    // A link challenge never registers anyone.
    let ch = issue(&store, true);
    let reg = RegParts::new(&SoftKey::new(Alg::Es256), &ch).build();
    assert_eq!(
        verify_registration(&cfg(), &store, &reg, tn(NOW)).unwrap_err(),
        Refusal::ChallengeNotFromPb
    );
}

#[test]
fn formats_71_45_peek_checks_a_link_challenge_without_spending_it() {
    let store = ChallengeStore::new();
    let host = KeysHost::parse(HOST).unwrap();
    let ch = issue(&store, true);
    assert!(store.peek(&ch, &host, ChallengeSource::Link, tn(NOW)));
    assert!(
        store.peek(&ch, &host, ChallengeSource::Link, tn(NOW)),
        "peek doesn't spend"
    );
    assert!(!store.peek(&ch, &host, ChallengeSource::Pb, tn(NOW)));
    assert!(!store.peek(
        &ch,
        &host,
        ChallengeSource::Link,
        tn(NOW + keys_passkeys::challenge::CHALLENGE_TTL_MS)
    ));
    assert!(!store.peek(&[1u8; 32], &host, ChallengeSource::Link, tn(NOW)));
    let reg = issue(&store, false);
    assert!(!store.peek(&reg, &host, ChallengeSource::Link, tn(NOW)));
}
