//! Keys-host configuration (FORMATS 13.5), /.well-known/webauthn (SPEC "docs.example.org",
//! FORMATS 12) and registration challenges (FORMATS 4.1, 12).

mod common;
use common::*;
use keys_passkeys::config::{
    ConfigError, WELL_KNOWN_WEBAUTHN_CONTENT_TYPE, WELL_KNOWN_WEBAUTHN_PATH,
};
use keys_passkeys::*;
use pb_formats::api::WellKnownWebauthn;

#[test]
fn spec_docs_well_known_webauthn_lists_docs_site() {
    let body = cfg().well_known_webauthn();
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        r#"{"origins":["https://docs.example.org"]}"#
    );
    let parsed: WellKnownWebauthn = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed.origins, vec![DOCS_ORIGIN.to_string()]);
    assert_eq!(WELL_KNOWN_WEBAUTHN_PATH, "/.well-known/webauthn");
    assert_eq!(WELL_KNOWN_WEBAUTHN_CONTENT_TYPE, "application/json");
}

#[test]
fn formats_13_5_keys_hosts_are_configuration() {
    let c = PasskeyConfig::new(
        &["keys.caphub.app", "keys.tenant-example.com"],
        &[DOCS_ORIGIN],
    )
    .unwrap();
    assert!(c.served_host("keys.caphub.app").is_some());
    assert!(c.served_host("keys.tenant-example.com").is_some());
    assert!(c.served_host(HOST).is_none());
}

#[test]
fn formats_13_5_refuses_related_origin_that_is_a_keys_host() {
    let r = PasskeyConfig::new(&[HOST, "docs.example.org"], &[DOCS_ORIGIN]).unwrap_err();
    assert_eq!(r, ConfigError::RelatedOriginIsKeysHost(DOCS_ORIGIN.into()));
}

#[test]
fn formats_13_5_refuses_bad_hosts_and_origins() {
    for host in [
        "",
        "keys",
        "Keys.example.org",
        "keys.example.org.",
        "keys.example.org:443",
        "https://keys.example.org",
        "127.0.0.1",
        "-a.example.org",
        "a..b",
        "keys.example.org/x",
        "kéys.example.org",
    ] {
        assert!(
            matches!(
                PasskeyConfig::new(&[host], &[DOCS_ORIGIN]),
                Err(ConfigError::BadHost(_))
            ),
            "{host:?}"
        );
    }
    for origin in [
        "http://docs.example.org",
        "https://docs.example.org/",
        "https://docs.example.org:8443",
        "docs.example.org",
    ] {
        assert!(
            matches!(
                PasskeyConfig::new(&[HOST], &[origin]),
                Err(ConfigError::BadRelatedOrigin(_))
            ),
            "{origin:?}"
        );
    }
    let none: [&str; 0] = [];
    assert_eq!(
        PasskeyConfig::new(&none, &[DOCS_ORIGIN]).unwrap_err(),
        ConfigError::NoKeysHost
    );
}

#[test]
fn formats_4_1_challenges_are_32_random_bytes_expiring_in_5_minutes() {
    let store = ChallengeStore::new();
    let a = store.issue(&cfg(), HOST, tn(NOW)).unwrap();
    let b = store.issue(&cfg(), HOST, tn(NOW)).unwrap();
    assert_eq!(a.v, 1);
    assert_eq!(a.challenge.decode().unwrap().len(), 32);
    assert_ne!(a.challenge, b.challenge);
    assert_eq!(a.expires_at, NOW + 5 * 60 * 1000);
}

#[test]
fn formats_13_5_no_challenge_for_hosts_not_served() {
    let store = ChallengeStore::new();
    assert_eq!(
        store
            .issue(&cfg(), "docs.example.org", tn(NOW))
            .unwrap_err(),
        Refusal::KeysHostNotServed
    );
    assert_eq!(
        store.issue(&cfg(), OTHER_HOST, tn(NOW)).unwrap_err(),
        Refusal::KeysHostNotServed
    );
}

#[test]
fn formats_12_full_challenge_table_drops_the_oldest_and_keeps_issuing() {
    // Security review N5: a flood of challenge requests must never stop issuing altogether.
    use keys_passkeys::challenge::MAX_OUTSTANDING;
    let cfg = cfg();
    let store = ChallengeStore::new();
    let host = KeysHost::parse(HOST).unwrap();
    let first = store
        .issue(&cfg, HOST, tn(NOW))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    let second = store
        .issue(&cfg, HOST, tn(NOW))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    for _ in 2..MAX_OUTSTANDING {
        store.issue(&cfg, HOST, tn(NOW)).unwrap();
    }
    assert_eq!(store.outstanding(), MAX_OUTSTANDING);
    // Full: issuing still works, and only the oldest challenge is dropped.
    let newest = store
        .issue(&cfg, HOST, tn(NOW + 1))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    assert_eq!(store.outstanding(), MAX_OUTSTANDING);
    assert_eq!(
        store.take(&first, &host, tn(NOW + 2)).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
    store.take(&second, &host, tn(NOW + 2)).unwrap();
    store.take(&newest, &host, tn(NOW + 2)).unwrap();
}

#[test]
fn formats_4_1_challenge_take_refuses_wrong_length_and_unknown() {
    let store = ChallengeStore::new();
    let host = KeysHost::parse(HOST).unwrap();
    let ch = store
        .issue(&cfg(), HOST, tn(NOW))
        .unwrap()
        .challenge
        .decode()
        .unwrap();
    assert_eq!(
        store.take(&ch[..31], &host, tn(NOW)).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
    assert_eq!(
        store
            .take(&[ch.clone(), vec![0]].concat(), &host, tn(NOW))
            .unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
    assert_eq!(
        store.take(&[0; 32], &host, tn(NOW)).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
    // None of those consumed the real one.
    store.take(&ch, &host, tn(NOW)).unwrap();
    assert_eq!(
        store.take(&ch, &host, tn(NOW)).unwrap_err(),
        Refusal::ChallengeUnknownOrExpired
    );
}

#[test]
fn formats_13_5_refuses_overlong_dns_names() {
    let label = |n: usize| "a".repeat(n);
    // 63-character labels and 253-character names are the DNS limits and are accepted.
    let max_name = format!("{}.{}.{}.{}", label(63), label(63), label(63), label(61));
    assert_eq!(max_name.len(), 253);
    for ok in [
        format!("{}.example.org", label(63)),
        max_name.clone(),
        "xn--kys-8ma.example.org".to_string(),
    ] {
        assert!(KeysHost::parse(&ok).is_ok(), "{ok}");
    }
    for bad in [
        format!("{}.example.org", label(64)),
        format!("{max_name}a"),
        "keys-.example.org".to_string(),
        "keys.capcore.123".to_string(),
    ] {
        assert!(
            matches!(
                PasskeyConfig::new(&[bad.as_str()], &[DOCS_ORIGIN]),
                Err(ConfigError::BadHost(_))
            ),
            "{bad}"
        );
    }
    for origin in [
        "https://DOCS.example.org",
        "https://127.0.0.1",
        "https://docs.example.org.",
        "https://",
    ] {
        assert!(
            matches!(
                PasskeyConfig::new(&[HOST], &[origin]),
                Err(ConfigError::BadRelatedOrigin(_))
            ),
            "{origin}"
        );
    }
}
