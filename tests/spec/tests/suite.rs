//! level: contract
//! The suite checks itself: RULES.md is well-formed, every test names real rules, and (spec gate)
//! every automatable rule has a test.

use pb_spec_tests::catalog::{parse_rules, scan_tests_dir, Rule, TestRef, SUITE_TAG};
use std::collections::BTreeSet;
use std::path::Path;

fn rules() -> Vec<Rule> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("RULES.md");
    parse_rules(&std::fs::read_to_string(p).expect("RULES.md")).unwrap_or_else(|e| panic!("{e}"))
}

fn tests() -> Vec<TestRef> {
    scan_tests_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests"))
        .unwrap_or_else(|e| panic!("{e}"))
}

// covers: SPEC-TST-1
#[test]
fn rules_file_is_well_formed() {
    let r = rules();
    assert!(r.len() >= 150, "RULES.md has {} rules", r.len());
    for section in [
        "GEN", "AWS", "BOX", "KEY", "PK", "RB", "TLS", "REL", "ORD", "LED", "WAT", "HTZ", "TST",
        "LP", "FMT",
    ] {
        assert!(
            r.iter().any(|x| x.section == section),
            "section {section} missing"
        );
    }
}

// covers: SPEC-TST-1
#[test]
fn every_test_names_known_rules() {
    let ids: BTreeSet<String> = rules().into_iter().map(|r| r.id).collect();
    let ts = tests();
    assert!(ts.len() > 20);
    let mut problems = Vec::new();
    for t in &ts {
        if t.covers.is_empty() {
            problems.push(format!("{} has no `// covers:` line", t.qualified()));
        }
        for c in &t.covers {
            if c != SUITE_TAG && !ids.contains(c) {
                problems.push(format!("{} cites unknown rule {c}", t.qualified()));
            }
        }
    }
    // Bare names must be unique across files: COVERAGE.md matches results by test name.
    let mut names = BTreeSet::new();
    for t in &ts {
        if !names.insert(t.name.clone()) {
            problems.push(format!(
                "test name {} is used twice (names must be unique across tests/*.rs)",
                t.qualified()
            ));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

// covers: SUITE
#[test]
fn only_contract_and_suite_tests_run_in_plain_cargo_test() {
    // Component, stack and AWS tests depend on other sessions' work and the local stack. They run in
    // the spec gate (`make spec-test`, --include-ignored), so the workspace `cargo test` stays honest.
    let always = ["contract", "suite"];
    let bad: Vec<String> = tests()
        .iter()
        .filter(|t| !always.contains(&t.binary.as_str()) && !t.ignored)
        .map(|t| t.qualified())
        .collect();
    assert!(
        bad.is_empty(),
        "spec-gate tests must carry #[ignore = \"spec gate\"]: {bad:?}"
    );
    let ignored_always: Vec<String> = tests()
        .iter()
        .filter(|t| {
            always.contains(&t.binary.as_str())
                && t.ignored
                && t.name != "every_automatable_rule_has_a_test"
        })
        .map(|t| t.qualified())
        .collect();
    assert!(
        ignored_always.is_empty(),
        "contract tests must always run: {ignored_always:?}"
    );
}

// covers: SPEC-TST-1
#[test]
#[ignore = "spec gate: red until every automatable rule has a test"]
fn every_automatable_rule_has_a_test() {
    let covered: BTreeSet<String> = tests().into_iter().flat_map(|t| t.covers).collect();
    let missing: Vec<String> = rules()
        .into_iter()
        .filter(|r| !r.is_process_only() && !covered.contains(&r.id))
        .map(|r| format!("{} ({}; {})", r.id, r.levels.join(", "), r.owners))
        .collect();
    if !missing.is_empty() {
        // The suite's own backlog, not a component failure: COVERAGE.md lists them as UNCOVERED.
        pb_spec_tests::sut::pending(
            "spec-tests",
            &format!(
                "{} rules without a test:\n{}",
                missing.len(),
                missing.join("\n")
            ),
        );
    }
}

/// A local TLS server with a self-issued certificate, as the box serves; `pq` = X25519MLKEM768 only, else
/// classic X25519 only. Answers one request with `200 ok`. Returns (url, SHA-256 of its SPKI).
fn tls_server(pq: bool) -> (String, String) {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.der()).unwrap();
    let spki = hex::encode(Sha256::digest(parsed.public_key().raw));
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    let want = if pq {
        rustls::NamedGroup::X25519MLKEM768
    } else {
        rustls::NamedGroup::X25519
    };
    provider.kx_groups.retain(|g| g.name() == want);
    let cfg = std::sync::Arc::new(
        rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap(),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((tcp, _)) = listener.accept() {
            let conn = rustls::ServerConnection::new(cfg).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 4096];
            if tls.read(&mut buf).is_ok() {
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                );
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        }
    });
    (format!("https://localhost:{port}"), spki)
}

// covers: SUITE
#[test]
fn the_box_https_client_is_tls13_post_quantum_and_records_the_spki() {
    use pb_spec_tests::sut::box_https::BoxHttps;
    use pb_spec_tests::sut::boxapi::Transport;
    let (url, spki) = tls_server(true);
    let c = BoxHttps::new(&url).unwrap();
    let r = c.send("GET", "/v1/health", None);
    assert_eq!((r.status, r.body.as_slice()), (200, &b"ok"[..]));
    assert_eq!(
        c.spki_sha256.lock().unwrap().as_deref(),
        Some(spki.as_str()),
        "the server's SPKI hash is kept for the attestation check (BOX-19)"
    );
    // A server offering only classic key exchange is refused.
    let (url, _) = tls_server(false);
    let classic = std::panic::catch_unwind(|| BoxHttps::new(&url).unwrap().send("GET", "/", None));
    assert!(classic.is_err(), "no X25519MLKEM768: refused");
}
