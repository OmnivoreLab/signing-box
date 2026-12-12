//! FORMATS 71.42: the docs gate's related-origin assertion check.

// The box may never call it (clippy disallowed-methods); this test crate is the docs gate's stand-in.
#![allow(clippy::disallowed_methods)]

mod common;
use common::*;
use keys_passkeys::*;

const DOCS: &str = "docs.capcore.dev";

fn host() -> KeysHost {
    KeysHost::parse(HOST).unwrap()
}

fn docs() -> RelatedOrigin {
    RelatedOrigin::parse(DOCS, &[host()]).unwrap()
}

fn parts(key: &SoftKey) -> AssertParts {
    let mut p = AssertParts::for_challenge(key, &[7u8; 32], HOST);
    p.origin = format!("https://{DOCS}");
    p
}

#[test]
fn formats_71_42_related_origin_refuses_keys_hosts_and_non_hosts() {
    assert_eq!(docs().origin(), "https://docs.capcore.dev");
    assert_eq!(
        RelatedOrigin::parse(HOST, &[host()]),
        Err(ConfigError::RelatedOriginIsKeysHost(HOST.into()))
    );
    for bad in [
        "https://docs.capcore.dev",
        "Docs.capcore.dev",
        "docs.capcore.dev.",
        "docs.capcore.dev:443",
        "docs.capcore.dev/x",
        "192.0.2.1",
        "localhost",
        "",
    ] {
        assert!(RelatedOrigin::parse(bad, &[host()]).is_err(), "{bad}");
    }
}

#[test]
fn formats_71_42_related_origin_assertion_verifies() {
    for key in [
        SoftKey::new(Alg::Es256),
        SoftKey::new(Alg::EdDsa),
        SoftKey::new(Alg::Rs256),
    ] {
        let a = parts(&key).assertion(&key);
        assert_eq!(
            verify_related_origin_assertion(
                &host(),
                &docs(),
                &key.cred_id,
                &key.cose(),
                &a,
                &[7u8; 32]
            ),
            Ok(())
        );
    }
}

#[test]
fn formats_71_42_related_origin_assertion_refuses_anything_else() {
    let key = SoftKey::new(Alg::Es256);
    let ok = |p: AssertParts, challenge: &[u8]| {
        verify_related_origin_assertion(
            &host(),
            &docs(),
            &key.cred_id,
            &key.cose(),
            &p.assertion(&key),
            challenge,
        )
    };
    // The keys host's own origin is not the related origin (and vice versa for the box's verifier).
    let mut p = parts(&key);
    p.origin = format!("https://{HOST}");
    assert_eq!(ok(p, &[7u8; 32]), Err(Refusal::WrongOrigin));
    let mut p = parts(&key);
    p.origin = "https://evil.example".into();
    assert_eq!(ok(p, &[7u8; 32]), Err(Refusal::WrongOrigin));
    // rpIdHash stays the keys host's.
    let mut p = parts(&key);
    p.rp_host = DOCS.into();
    assert!(ok(p, &[7u8; 32]).is_err());
    // Another challenge, a create ceremony, a cross-origin frame.
    assert_eq!(ok(parts(&key), &[8u8; 32]), Err(Refusal::ChallengeMismatch));
    let mut p = parts(&key);
    p.typ = "webauthn.create".into();
    assert_eq!(ok(p, &[7u8; 32]), Err(Refusal::WrongCeremonyType));
    let mut p = parts(&key);
    p.cd_extra = ",\"crossOrigin\":true".into();
    assert_eq!(ok(p, &[7u8; 32]), Err(Refusal::CrossOrigin));
    // Another credential, another key, a malformed COSE key.
    let other = SoftKey::new(Alg::Es256);
    let a = parts(&key).assertion(&key);
    assert!(verify_related_origin_assertion(
        &host(),
        &docs(),
        &other.cred_id,
        &key.cose(),
        &a,
        &[7u8; 32]
    )
    .is_err());
    assert!(verify_related_origin_assertion(
        &host(),
        &docs(),
        &key.cred_id,
        &other.cose(),
        &a,
        &[7u8; 32]
    )
    .is_err());
    assert!(verify_related_origin_assertion(
        &host(),
        &docs(),
        &key.cred_id,
        b"\xa0",
        &a,
        &[7u8; 32]
    )
    .is_err());
}

#[test]
fn formats_71_42_a_related_origin_built_without_the_keys_host_list_is_still_refused() {
    let key = SoftKey::new(Alg::Es256);
    let same = RelatedOrigin::parse(HOST, &[]).unwrap();
    let a = AssertParts::for_challenge(&key, &[7u8; 32], HOST).assertion(&key);
    assert_eq!(
        verify_related_origin_assertion(&host(), &same, &key.cred_id, &key.cose(), &a, &[7u8; 32]),
        Err(Refusal::WrongOrigin)
    );
}
