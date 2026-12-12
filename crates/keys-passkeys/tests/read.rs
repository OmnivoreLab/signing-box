//! FORMATS 71.146: "my events": a signed `ReadMyEvents` over a one-time read challenge.

mod common;
use common::*;
use keys_passkeys::authdata::{FLAG_UP, FLAG_UV};
use keys_passkeys::*;
use pb_formats::statement::{SignedStatement, Statement, StatementBody};
use pb_formats::B64u;

const READER: [u8; 32] = [7u8; 32];

fn read_challenge(store: &ChallengeStore) -> Vec<u8> {
    store
        .issue_read(&cfg(), HOST, tn(NOW))
        .unwrap()
        .challenge
        .decode()
        .unwrap()
}

fn read_st(identity: &pb_formats::IdentityId, ch: &[u8]) -> Statement {
    statement(
        identity,
        StatementBody::ReadMyEvents {
            challenge: B64u::encode(ch),
            reader_pub: B64u::encode(&READER),
            before: None,
        },
        1,
    )
}

fn read(
    store: &ChallengeStore,
    signed: &SignedStatement,
    chain: &IdentityChain,
) -> Result<VerifiedRead, Refusal> {
    verify_read_my_events(&cfg(), store, HOST, signed, Some(chain), tn(NOW))
}

/// The challenge is spent: the honest read that would have passed is now refused.
fn assert_spent(store: &ChallengeStore, key: &SoftKey, chain: &IdentityChain, ch: &[u8]) {
    let st = read_st(&chain.newest().identity, ch);
    assert_eq!(
        read(store, &sign(key, &st), chain).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
}

#[test]
fn formats_71_146_a_read_by_the_identitys_own_passkey_is_granted_once() {
    for alg in ALL_ALGS {
        let key = SoftKey::new(alg);
        let chain = register_chain(&key);
        let store = ChallengeStore::new();
        let ch = read_challenge(&store);
        let st = read_st(&chain.newest().identity, &ch);
        let v = read(&store, &sign(&key, &st), &chain).unwrap();
        assert_eq!(v.identity(), &chain.newest().identity);
        assert_eq!(v.reader_pub(), &READER);
        assert_eq!(v.statement_hash(), &st.hash().unwrap());
        // Single use.
        assert_spent(&store, &key, &chain, &ch);
    }
}

#[test]
fn formats_71_146_the_challenge_burns_on_a_failed_attempt_too() {
    let key = SoftKey::new(Alg::Es256);
    let chain = register_chain(&key);
    let store = ChallengeStore::new();
    let ch = read_challenge(&store);
    let st = read_st(&chain.newest().identity, &ch);
    // Signed by a key that isn't the identity's: refused, and the challenge is gone.
    let stranger = SoftKey::new(Alg::Es256);
    let mut parts = AssertParts::new(&key, &st);
    parts.cred_id = key.cred_id.clone();
    let bad = parts.sign(&stranger, &st);
    assert!(read(&store, &bad, &chain).is_err());
    assert_spent(&store, &key, &chain, &ch);
}

#[test]
fn formats_71_146_a_credential_of_another_identity_is_refused() {
    let a = SoftKey::new(Alg::Es256);
    let b = SoftKey::new(Alg::Es256);
    let chain_a = register_chain(&a);
    let store = ChallengeStore::new();
    let ch = read_challenge(&store);
    // B's passkey signs a read for A.
    let st = read_st(&chain_a.newest().identity, &ch);
    assert_eq!(
        read(&store, &sign(&b, &st), &chain_a).unwrap_err(),
        Refusal::UnknownCredential
    );
}

#[test]
fn formats_71_146_origin_rp_id_up_and_uv_are_checked_sign_count_is_not() {
    let key = SoftKey::new(Alg::Es256);
    let chain = register_chain(&key);
    let id = chain.newest().identity.clone();
    type Edit = Box<dyn Fn(&mut AssertParts)>;
    let cases: [(&str, Edit); 5] = [
        (
            "origin",
            Box::new(|p| p.origin = format!("https://{OTHER_HOST}")),
        ),
        (
            "near-miss origin",
            Box::new(|p| p.origin = format!("https://{HOST}:443")),
        ),
        ("rpId", Box::new(|p| p.rp_host = OTHER_HOST.into())),
        ("no UP", Box::new(|p| p.flags &= !FLAG_UP)),
        ("no UV", Box::new(|p| p.flags &= !FLAG_UV)),
    ];
    for (what, tweak) in cases {
        let store = ChallengeStore::new();
        let ch = read_challenge(&store);
        let st = read_st(&id, &ch);
        let mut parts = AssertParts::new(&key, &st);
        tweak(&mut parts);
        assert!(
            read(&store, &parts.sign(&key, &st), &chain).is_err(),
            "{what}"
        );
        assert_spent(&store, &key, &chain, &ch);
    }
    // signCount 0 (synced passkeys) is accepted: the honest parts carry 0.
    let store = ChallengeStore::new();
    let ch = read_challenge(&store);
    assert!(read(&store, &sign(&key, &read_st(&id, &ch)), &chain).is_ok());
}

#[test]
fn formats_71_146_issued_at_is_within_5_minutes() {
    let key = SoftKey::new(Alg::Es256);
    let chain = register_chain(&key);
    let five = 5 * 60 * 1000;
    for (offset, ok) in [
        (-five, true),
        (five, true),
        (-five - 1, false),
        (five + 1, false),
    ] {
        let store = ChallengeStore::new();
        let ch = read_challenge(&store);
        let mut st = read_st(&chain.newest().identity, &ch);
        st.issued_at = NOW + offset;
        let r = read(&store, &sign(&key, &st), &chain);
        assert_eq!(r.is_ok(), ok, "offset {offset}: {r:?}");
        if !ok {
            assert_eq!(r.unwrap_err(), Refusal::StatementTime);
        }
    }
}

#[test]
fn formats_71_146_a_read_is_never_a_state_change_and_the_read_route_takes_nothing_else() {
    let key = SoftKey::new(Alg::Es256);
    let chain = register_chain(&key);
    let id = chain.newest().identity.clone();
    let store = ChallengeStore::new();
    // ReadMyEvents to the statement routes: refused (submission and KMS pre-flight).
    let ch = read_challenge(&store);
    let signed = sign(&key, &read_st(&id, &ch));
    assert!(matches!(
        verify(&signed, &chain),
        Err(Refusal::NotAllowed(_))
    ));
    assert!(matches!(
        verify_statement_preflight(&cfg(), &signed, &chain, tn(NOW)),
        Err(Refusal::NotAllowed(_))
    ));
    // A key statement to the read route: refused, and no read challenge is touched.
    let other = sign(&key, &statement(&id, remove_key_body(), 2));
    assert!(matches!(
        read(&store, &other, &chain),
        Err(Refusal::NotAllowed(_))
    ));
    assert!(read(&store, &signed, &chain).is_ok());
}

#[test]
fn formats_71_146_only_a_read_challenge_reads_and_another_kind_is_not_spent() {
    let key = SoftKey::new(Alg::Es256);
    let chain = register_chain(&key);
    let id = chain.newest().identity.clone();
    let store = ChallengeStore::new();
    for other in [
        store.issue_link(&cfg(), HOST, tn(NOW)).unwrap(),
        store.issue_pb(&cfg(), HOST, tn(NOW)).unwrap(),
        store.issue(&cfg(), HOST, tn(NOW)).unwrap(),
    ] {
        let ch = other.challenge.decode().unwrap();
        let r = read(&store, &sign(&key, &read_st(&id, &ch)), &chain);
        assert_eq!(r.unwrap_err(), Refusal::ChallengeWrongKind);
        let host = cfg().served_host(HOST).unwrap().clone();
        assert!(
            store.live_source(&ch, &host, tn(NOW)).is_some(),
            "not spent"
        );
    }
    // Unknown, and expired.
    let r = read(&store, &sign(&key, &read_st(&id, &[9u8; 32])), &chain);
    assert_eq!(r.unwrap_err(), Refusal::ChallengeUnknownOrExpired);
    let ch = read_challenge(&store);
    let late = verify_read_my_events(
        &cfg(),
        &store,
        HOST,
        &sign(&key, &read_st(&id, &ch)),
        Some(&chain),
        tn(NOW + 5 * 60 * 1000),
    );
    assert_eq!(late.unwrap_err(), Refusal::ChallengeUnknownOrExpired);
}

#[test]
fn formats_71_146_a_malformed_reader_key_or_unknown_identity_is_refused_and_burns() {
    let key = SoftKey::new(Alg::Es256);
    let chain = register_chain(&key);
    let id = chain.newest().identity.clone();
    for bad in [vec![7u8; 31], vec![7u8; 33]] {
        let store = ChallengeStore::new();
        let ch = read_challenge(&store);
        let mut st = read_st(&id, &ch);
        st.body = StatementBody::ReadMyEvents {
            challenge: B64u::encode(&ch),
            reader_pub: B64u::encode(&bad),
            before: None,
        };
        assert!(matches!(
            read(&store, &sign(&key, &st), &chain),
            Err(Refusal::Malformed(_))
        ));
        assert_spent(&store, &key, &chain, &ch);
    }
    let store = ChallengeStore::new();
    let ch = read_challenge(&store);
    let r = verify_read_my_events(
        &cfg(),
        &store,
        HOST,
        &sign(&key, &read_st(&id, &ch)),
        None,
        tn(NOW),
    );
    assert_eq!(r.unwrap_err(), Refusal::UnknownIdentity);
    assert_spent(&store, &key, &chain, &ch);
}

#[test]
fn formats_71_146_read_challenges_are_evicted_before_pb_challenges() {
    let store = ChallengeStore::new();
    let pb = store
        .issue_pb(&cfg(), HOST, tn(NOW))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    for _ in 0..challenge::MAX_OUTSTANDING {
        read_challenge(&store);
    }
    let host = cfg().served_host(HOST).unwrap().clone();
    assert_eq!(
        store.live_source(&pb, &host, tn(NOW)),
        Some(ChallengeSource::Pb)
    );
}

#[test]
fn formats_71_146_a_small_order_or_undecodable_reader_key_is_refused_and_burns() {
    let key = SoftKey::new(Alg::Es256);
    let chain = register_chain(&key);
    let id = chain.newest().identity.clone();
    let small = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // The same points with the top bit set (X25519 ignores it).
        "0000000000000000000000000000000000000000000000000000000000000080",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ];
    let mut bad: Vec<B64u> = small
        .iter()
        .map(|h| B64u::encode(&hex::decode(h).unwrap()))
        .collect();
    bad.push(B64u("not base64url!".into()));
    for reader_pub in bad {
        let store = ChallengeStore::new();
        let ch = read_challenge(&store);
        let mut st = read_st(&id, &ch);
        st.body = StatementBody::ReadMyEvents {
            challenge: B64u::encode(&ch),
            reader_pub: reader_pub.clone(),
            before: None,
        };
        assert!(
            matches!(
                read(&store, &sign(&key, &st), &chain),
                Err(Refusal::Malformed(_))
            ),
            "{reader_pub:?}"
        );
        assert_spent(&store, &key, &chain, &ch);
    }
}

#[test]
fn formats_71_146_read_and_recovery_challenges_never_cross() {
    let key = SoftKey::new(Alg::Es256);
    let chain = register_chain(&key);
    let id = chain.newest().identity.clone();
    let host = cfg().served_host(HOST).unwrap().clone();
    let store = ChallengeStore::new();
    // A recovery challenge on the read route: refused, not spent.
    let rec = store
        .issue_recovery(&cfg(), HOST, &id, tn(NOW))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    let r = read(&store, &sign(&key, &read_st(&id, &rec)), &chain);
    assert_eq!(r.unwrap_err(), Refusal::ChallengeWrongKind);
    assert_eq!(
        store.live_source(&rec, &host, tn(NOW)),
        Some(ChallengeSource::Recovery)
    );
    // A read challenge on the link route: refused, not spent; still good for a read.
    let ch = read_challenge(&store);
    let a = AssertParts::for_challenge(&key, &ch, HOST).assertion(&key);
    let linked = verify_link(
        &cfg(),
        &store,
        HOST,
        pb_formats::FORMAT_VERSION,
        &id,
        &B64u::encode(&ch),
        &a,
        &chain,
        tn(NOW),
    );
    assert_eq!(linked.unwrap_err(), Refusal::ChallengeWrongKind);
    assert!(read(&store, &sign(&key, &read_st(&id, &ch)), &chain).is_ok());
    // A read challenge is never a PB challenge for status.
    assert_eq!(
        store.pb_status(&ch, &[0u8; 32], tn(NOW)),
        PbChallengeStatus::Unknown
    );
}

#[test]
fn formats_71_146_the_keys_host_must_be_served_and_match() {
    let key = SoftKey::new(Alg::Es256);
    let chain = register_chain(&key);
    let id = chain.newest().identity.clone();
    let store = ChallengeStore::new();
    let ch = read_challenge(&store);
    let signed = sign(&key, &read_st(&id, &ch));
    // A host this box doesn't serve: refused before anything is spent.
    let r = verify_read_my_events(&cfg(), &store, OTHER_HOST, &signed, Some(&chain), tn(NOW));
    assert_eq!(r.unwrap_err(), Refusal::KeysHostNotServed);
    // The statement naming another keys host: refused (the challenge burns).
    let mut st = read_st(&id, &ch);
    st.keys_host = OTHER_HOST.into();
    assert!(read(&store, &sign(&key, &st), &chain).is_err());
    assert_spent(&store, &key, &chain, &ch);
}

fn paged_st(
    identity: &pb_formats::IdentityId,
    ch: &[u8],
    before: Option<std::collections::BTreeMap<String, u64>>,
) -> Statement {
    let mut st = read_st(identity, ch);
    st.body = StatementBody::ReadMyEvents {
        challenge: B64u::encode(ch),
        reader_pub: B64u::encode(&READER),
        before,
    };
    st
}

// FORMATS 71.149: "Show older" is a new signed read whose `before` the passkey approved; VerifiedRead hands it to the
// grant exactly as signed.
#[test]
fn formats_71_149_a_signed_page_cursor_is_verified_and_handed_to_the_grant() {
    let key = SoftKey::new(Alg::Es256);
    let chain = register_chain(&key);
    let id = chain.newest().identity.clone();
    let before: std::collections::BTreeMap<String, u64> = [
        (format!("identity:{}", id.0), 1),
        (format!("tenant:{}", "a".repeat(64)), 2001),
    ]
    .into();
    let store = ChallengeStore::new();
    let ch = read_challenge(&store);
    let st = paged_st(&id, &ch, Some(before.clone()));
    let v = read(&store, &sign(&key, &st), &chain).unwrap();
    assert_eq!(v.before(), Some(&before));
    assert_eq!(v.statement_hash(), &st.hash().unwrap());
    // The newest page: no cursor, and the statement hash is the pre-71.149 one (no `before` key at all).
    let ch = read_challenge(&store);
    let st = paged_st(&id, &ch, None);
    assert!(
        !String::from_utf8(pb_formats::canonical::canonical_bytes(&st).unwrap())
            .unwrap()
            .contains("before")
    );
    assert_eq!(
        read(&store, &sign(&key, &st), &chain).unwrap().before(),
        None
    );
}

// 71.149 negatives: 0, an empty cursor, another identity's stream, a malformed stream → refused, and
// the challenge burns; a page-2 read can't reuse page 1's challenge.
#[test]
fn formats_71_149_a_bad_cursor_is_refused_and_burns_and_page_2_needs_a_new_challenge() {
    let key = SoftKey::new(Alg::Es256);
    let chain = register_chain(&key);
    let id = chain.newest().identity.clone();
    let own = format!("identity:{}", id.0);
    let bads: Vec<std::collections::BTreeMap<String, u64>> = vec![
        [(own.clone(), 0)].into(),
        Default::default(),
        [(format!("identity:{}", "b".repeat(64)), 3)].into(),
        [(format!("tenant:{}", "A".repeat(64)), 3)].into(),
        [("tenant:acme".to_string(), 3)].into(),
        [("other:x".to_string(), 3)].into(),
    ];
    for bad in bads {
        let store = ChallengeStore::new();
        let ch = read_challenge(&store);
        let st = paged_st(&id, &ch, Some(bad.clone()));
        assert_eq!(
            read(&store, &sign(&key, &st), &chain).unwrap_err(),
            Refusal::Malformed("before"),
            "{bad:?}"
        );
        assert_spent(&store, &key, &chain, &ch);
    }
    // Replay: page 1's challenge, already spent, can't carry page 2's cursor.
    let store = ChallengeStore::new();
    let ch = read_challenge(&store);
    read(&store, &sign(&key, &paged_st(&id, &ch, None)), &chain).unwrap();
    let page2 = paged_st(&id, &ch, Some([(own, 5)].into()));
    assert_eq!(
        read(&store, &sign(&key, &page2), &chain).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
}

// 71.149: no count bound on the cursor here; the bound is the grant's streams (before_ok). 17 streams pass.
#[test]
fn formats_71_149_a_cursor_of_17_streams_is_not_refused_here() {
    let key = SoftKey::new(Alg::Es256);
    let chain = register_chain(&key);
    let id = chain.newest().identity.clone();
    let mut before: std::collections::BTreeMap<String, u64> =
        (0..16).map(|i| (format!("tenant:{:064x}", i), 2)).collect();
    before.insert(format!("identity:{}", id.0), 1);
    assert_eq!(before.len(), 17);
    let store = ChallengeStore::new();
    let ch = read_challenge(&store);
    let v = read(
        &store,
        &sign(&key, &paged_st(&id, &ch, Some(before.clone()))),
        &chain,
    )
    .unwrap();
    assert_eq!(v.before(), Some(&before));
    let granted: Vec<String> = before.keys().cloned().collect();
    assert!(pb_formats::record::before_ok(v.before(), &granted));
}
