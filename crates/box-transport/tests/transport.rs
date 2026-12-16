//! box-transport over loopback TCP (feature `loopback-tests`). Each test names the rule it covers:
//! - CC: SPEC "Connections and cryptography" (TLS 1.3; X25519MLKEM768 only on our links and the keys page; mutual
//!   TLS; 1-hour OpenBao certificates for servers; quantum-safe to KMS; classic allowed to STS/exchanges)
//! - DOOR: SPEC "The door" (vsock-proxy outbound to a fixed list of addresses; TCP only with `loopback-tests`)
//! - KEYS: SPEC "The sealed box" keys table (1-hour certificate renewed every hour; keys sealed until unsealed)
//! - F10: FORMATS §10 (tls_spki_sha256 = SHA-256 of the SPKI DER of the certificate on the connection)
//! - F1314: FORMATS §13.14 (caller cert: ≤ 1 h + 60 s, EKU clientAuth, SAN on the listener's allow-list)
//! - F1315: FORMATS §13.15 (old browsers: the box refuses the handshake, nothing more)
//! - D1: decision 7 Dec (box mTLS cert self-issued over the attested key; peers pin its SPKI)
//! - PIN: the box pins the OpenBao *issuing* CA; the leaf must be issued by it directly
//! - NORES: no resumption or 0-RTT anywhere, so every connection re-verifies its peer (CC "1-hour certificates")
//! - GUARD: post-handshake re-checks (TLS 1.3, X25519MLKEM768, full handshake) that catch a misbuilt config
//! - DOS: no SPEC rule; resource bounds (handshake / connect deadlines)
//!
//! Not testable here: the vsock paths (`BindAddr::Vsock`, `Via::VsockProxy`, door CID 3) need an enclave run.

mod common;

use std::sync::Arc;
use std::time::Duration;

use box_transport::connect::{Connector, Route, Via};
use box_transport::identity::{spki_sha256, CertSlot, TlsIdentity};
use box_transport::listen::Handshaker;
use box_transport::peer::{CallerPolicy, PolicyError, MAX_CALLER_CERT_LIFETIME};
use box_transport::{tls, Error};
use common::*;
use rcgen::ExtendedKeyUsagePurpose as Eku;
use rustls::{CertificateError, HandshakeKind, NamedGroup, PeerIncompatible};
use sha2::{Digest, Sha256};

struct MtlsBox {
    openbao: Ca,
    box_leaf: Leaf,
    hs: Handshaker,
}

fn mtls_box_with(openbao: Ca, policy: impl FnOnce(&Ca) -> CallerPolicy) -> MtlsBox {
    let box_leaf = box_leaf();
    let p = policy(&openbao);
    let server = tls::mtls_server_config(slot_with(&box_leaf), &p, sys()).unwrap();
    MtlsBox {
        openbao,
        box_leaf,
        hs: Handshaker::mutual(&server),
    }
}

fn mtls_box() -> MtlsBox {
    mtls_box_with(Ca::new("openbao-test-ca"), |ca| {
        CallerPolicy::new(vec![ca.cert.clone()], vec![PB_NAME.into()])
    })
}

fn pq() -> Kx {
    vec![X25519MLKEM768]
}

type Call = (Result<Option<NamedGroup>, String>, Saw);

async fn call_box(
    b: &MtlsBox,
    client: Option<&Leaf>,
    kx: Kx,
    v: &[&'static rustls::SupportedProtocolVersion],
) -> Call {
    let (addr, task) = serve(b.hs.clone(), 1).await;
    let client = dial(
        addr,
        caller_config(&b.box_leaf.spki(), client, kx, v),
        BOX_NAME,
    )
    .await;
    (client, one(task).await)
}

/// Both sides failed; returns the box-side error.
fn refused(r: Call) -> Saw {
    assert!(r.0.is_err(), "client should fail, got {:?}", r.0);
    assert!(r.1.is_err(), "box should refuse, got {:?}", r.1);
    r.1
}

fn no_kx_in_common(s: &Saw) -> bool {
    matches!(
        tls_err(s),
        rustls::Error::PeerIncompatible(PeerIncompatible::NoKxGroupsInCommon)
    )
}

// ---- PB → box: mutual TLS 1.3, X25519MLKEM768 only -------------------------------------------------------------

// CC (PB → box mutual TLS 1.3, X25519MLKEM768) + F1314 (valid OpenBao caller accepted; attributed to the SAN that
// matched).
#[tokio::test]
async fn mtls_pq_caller_with_openbao_cert_is_accepted() {
    let b = mtls_box();
    let pb = b.openbao.caller(PB_NAME);
    let (client, server) = call_box(&b, Some(&pb), pq(), TLS13).await;
    assert_eq!(client.unwrap(), Some(NamedGroup::X25519MLKEM768));
    let saw = server.unwrap();
    assert_eq!(saw.group, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(saw.kind, Some(HandshakeKind::Full));
    let peer = saw.peer.expect("verified caller");
    assert_eq!(peer.matched_name, PB_NAME);
    assert_eq!(peer.dns_names, vec![PB_NAME.to_string()]);
    assert_eq!(peer.spki_sha256, pb.spki());
}

// CC "refuse classic key exchange": classic groups, and PQ groups other than X25519MLKEM768, are refused.
#[tokio::test]
async fn mtls_non_hybrid_caller_is_refused() {
    for group in [X25519, SECP256R1, SECP384R1, MLKEM768, SECP256R1MLKEM768] {
        let b = mtls_box();
        let pb = b.openbao.caller(PB_NAME);
        let s = refused(call_box(&b, Some(&pb), vec![group], TLS13).await);
        assert!(no_kx_in_common(&s), "{:?}: {s:?}", group.name());
    }
}

// CC "TLS 1.3": a TLS 1.2-only caller is refused even with an otherwise valid certificate.
#[tokio::test]
async fn mtls_tls12_only_caller_is_refused() {
    let b = mtls_box();
    let pb = b.openbao.caller(PB_NAME);
    let s = refused(
        call_box(
            &b,
            Some(&pb),
            vec![X25519MLKEM768, X25519, SECP256R1],
            TLS12,
        )
        .await,
    );
    assert!(
        matches!(
            tls_err(&s),
            rustls::Error::PeerIncompatible(PeerIncompatible::Tls12NotOfferedOrEnabled)
        ),
        "{s:?}"
    );
}

// CC: a client that offers X25519 first but supports X25519MLKEM768 is moved to the hybrid group by a
// HelloRetryRequest; the box never settles on X25519.
#[tokio::test]
async fn mtls_client_preferring_classic_is_moved_to_hybrid() {
    let b = mtls_box();
    let pb = b.openbao.caller(PB_NAME);
    let (client, server) = call_box(&b, Some(&pb), vec![X25519, X25519MLKEM768], TLS13).await;
    assert_eq!(client.unwrap(), Some(NamedGroup::X25519MLKEM768));
    let saw = server.unwrap();
    assert_eq!(saw.group, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(saw.kind, Some(HandshakeKind::FullWithHelloRetryRequest));
}

// CC "mutual TLS": no caller certificate → refused.
#[tokio::test]
async fn mtls_caller_without_certificate_is_refused() {
    let b = mtls_box();
    let s = refused(call_box(&b, None, pq(), TLS13).await);
    assert!(
        matches!(tls_err(&s), rustls::Error::NoCertificatesPresented),
        "{s:?}"
    );
}

// PIN: certificates from any other CA are refused (same CN → signature check fails; other CN → unknown issuer).
#[tokio::test]
async fn mtls_caller_from_other_ca_is_refused() {
    let b = mtls_box();
    let same_cn = Ca::new("openbao-test-ca").caller(PB_NAME);
    assert_eq!(
        cert_err(&refused(call_box(&b, Some(&same_cn), pq(), TLS13).await)),
        &CertificateError::BadSignature
    );
    let b = mtls_box();
    let other_cn = Ca::new("someone-else").caller(PB_NAME);
    assert_eq!(
        cert_err(&refused(call_box(&b, Some(&other_cn), pq(), TLS13).await)),
        &CertificateError::UnknownIssuer
    );
}

// PIN: with the issuing intermediate pinned, a leaf alone or leaf + intermediate is accepted.
#[tokio::test]
async fn mtls_pinned_intermediate_accepts_leaf_with_or_without_chain() {
    let root = Ca::new("openbao-root");
    for send_chain in [false, true] {
        let b = mtls_box_with(root.intermediate("pki_int"), |ca| {
            CallerPolicy::new(vec![ca.cert.clone()], vec![PB_NAME.into()])
        });
        let pb = b.openbao.caller(PB_NAME);
        let pb = if send_chain { pb } else { pb.leaf_only() };
        let (c, s) = call_box(&b, Some(&pb), pq(), TLS13).await;
        assert!(
            c.is_ok() && s.is_ok(),
            "send_chain={send_chain}: {c:?} {s:?}"
        );
    }
}

// PIN: a leaf from a sub-CA under the pinned CA, a sibling intermediate, or a root pin with a
// caller-supplied chain is refused; caller-sent intermediates are never used.
#[tokio::test]
async fn mtls_caller_supplied_intermediates_are_ignored() {
    let root = Ca::new("openbao-root");
    let pki_int = root.intermediate("pki_int");
    let sub = pki_int.intermediate("sub-ca");
    let sibling = root.intermediate("other-int");
    for (label, leaf) in [
        ("sub-CA", sub.caller(PB_NAME)),
        ("sibling", sibling.caller(PB_NAME)),
    ] {
        let b = mtls_box_with(Ca::new("unused"), |_| {
            CallerPolicy::new(vec![pki_int.cert.clone()], vec![PB_NAME.into()])
        });
        let s = refused(call_box(&b, Some(&leaf), pq(), TLS13).await);
        assert_eq!(cert_err(&s), &CertificateError::UnknownIssuer, "{label}");
    }
    let b = mtls_box_with(Ca::new("unused"), |_| {
        CallerPolicy::new(vec![root.cert.clone()], vec![PB_NAME.into()])
    });
    let full_chain = pki_int.caller(PB_NAME);
    assert_eq!(full_chain.chain.len(), 2);
    let s = refused(call_box(&b, Some(&full_chain), pq(), TLS13).await);
    assert_eq!(cert_err(&s), &CertificateError::UnknownIssuer);
}

// CC "1-hour certificates": expired and not-yet-valid caller certificates are refused.
#[tokio::test]
async fn mtls_caller_outside_validity_is_refused() {
    let b = mtls_box();
    let old = b.openbao.issue(&[PB_NAME], &[Eku::ClientAuth], -7200, 3600);
    let s = refused(call_box(&b, Some(&old), pq(), TLS13).await);
    assert!(
        matches!(cert_err(&s), CertificateError::ExpiredContext { .. }),
        "{s:?}"
    );
    let b = mtls_box();
    let future = b.openbao.issue(&[PB_NAME], &[Eku::ClientAuth], 600, 3600);
    let s = refused(call_box(&b, Some(&future), pq(), TLS13).await);
    assert!(
        matches!(cert_err(&s), CertificateError::NotValidYetContext { .. }),
        "{s:?}"
    );
}

// F1314: lifetime ≤ 1 h + 60 s. Boundary accepted; one second more and a day refused by the policy layer.
#[tokio::test]
async fn mtls_caller_lifetime_limit() {
    let max = MAX_CALLER_CERT_LIFETIME.as_secs() as i64;
    let b = mtls_box();
    let edge = b.openbao.issue(&[PB_NAME], &[Eku::ClientAuth], -30, max);
    assert!(call_box(&b, Some(&edge), pq(), TLS13).await.1.is_ok());
    for lifetime in [max + 1, 86400] {
        let b = mtls_box();
        let long = b
            .openbao
            .issue(&[PB_NAME], &[Eku::ClientAuth], -30, lifetime);
        let s = refused(call_box(&b, Some(&long), pq(), TLS13).await);
        assert_eq!(
            policy_err(tls_err(&s)),
            PolicyError::LifetimeTooLong { seconds: lifetime }
        );
    }
}

// F1314: a stricter per-listener lifetime is honoured (the field is used, not only the constant).
#[tokio::test]
async fn mtls_policy_honours_stricter_lifetime() {
    let b = mtls_box_with(Ca::new("openbao-test-ca"), |ca| CallerPolicy {
        max_cert_lifetime: Duration::from_secs(600),
        ..CallerPolicy::new(vec![ca.cert.clone()], vec![PB_NAME.into()])
    });
    let pb = b.openbao.caller(PB_NAME);
    let s = refused(call_box(&b, Some(&pb), pq(), TLS13).await);
    assert_eq!(
        policy_err(tls_err(&s)),
        PolicyError::LifetimeTooLong { seconds: 3600 }
    );
}

// F1314: EKU clientAuth required. No EKU at all (webpki alone would accept it) is refused by the policy layer;
// serverAuth-only is refused by webpki first.
#[tokio::test]
async fn mtls_caller_without_client_auth_eku_is_refused() {
    let b = mtls_box();
    let none = b.openbao.issue(&[PB_NAME], &[], -30, 3600);
    let s = refused(call_box(&b, Some(&none), pq(), TLS13).await);
    assert_eq!(policy_err(tls_err(&s)), PolicyError::MissingClientAuthEku);
    let b = mtls_box();
    let server_only = b.openbao.issue(&[PB_NAME], &[Eku::ServerAuth], -30, 3600);
    let s = refused(call_box(&b, Some(&server_only), pq(), TLS13).await);
    assert!(
        matches!(cert_err(&s), CertificateError::InvalidPurposeContext { .. }),
        "{s:?}"
    );
}

// F1314 allow-list: another enrolled server's valid certificate is refused on the PB listener.
#[tokio::test]
async fn mtls_caller_not_on_allow_list_is_refused() {
    let b = mtls_box();
    let ledger = b.openbao.caller(LEDGER_NAME);
    let s = refused(call_box(&b, Some(&ledger), pq(), TLS13).await);
    assert_eq!(policy_err(tls_err(&s)), PolicyError::NameNotAllowed);
}

// F1314 allow-list: the CN is never used; only a DNS SAN admits a caller.
#[tokio::test]
async fn mtls_allowed_name_only_in_cn_is_refused() {
    for names in [&[LEDGER_NAME][..], &[]] {
        let b = mtls_box();
        let leaf = b
            .openbao
            .issue_with(names, &[Eku::ClientAuth], -30, 3600, |p| {
                p.distinguished_name = rcgen::DistinguishedName::new();
                p.distinguished_name
                    .push(rcgen::DnType::CommonName, PB_NAME);
            });
        let s = refused(call_box(&b, Some(&leaf), pq(), TLS13).await);
        assert_eq!(
            policy_err(tls_err(&s)),
            PolicyError::NameNotAllowed,
            "{names:?}"
        );
    }
}

// F1314 allow-list: entries and SANs compare case-insensitively after trimming; the matched name is reported.
#[tokio::test]
async fn mtls_allow_list_is_case_and_space_insensitive() {
    let b = mtls_box_with(Ca::new("openbao-test-ca"), |ca| {
        CallerPolicy::new(vec![ca.cert.clone()], vec![" PB-API.Example.Test ".into()])
    });
    let pb = b.openbao.caller("PB-API.EXAMPLE.TEST");
    let peer = call_box(&b, Some(&pb), pq(), TLS13)
        .await
        .1
        .unwrap()
        .peer
        .unwrap();
    assert_eq!(peer.matched_name, PB_NAME);
    assert_eq!(peer.dns_names, vec![PB_NAME.to_string()]);
}

// F1314: with several SANs, the caller is attributed to the allow-listed one, not the first.
#[tokio::test]
async fn mtls_peer_is_attributed_to_the_matched_san() {
    let b = mtls_box();
    let pb = b.openbao.issue(
        &["other.example.test", PB_NAME],
        &[Eku::ClientAuth],
        -30,
        3600,
    );
    let peer = call_box(&b, Some(&pb), pq(), TLS13)
        .await
        .1
        .unwrap()
        .peer
        .unwrap();
    assert_eq!(peer.matched_name, PB_NAME);
}

// F1314: a CA-signed certificate whose SAN extension does not parse is refused by the policy layer.
#[tokio::test]
async fn mtls_caller_with_malformed_san_is_refused() {
    let b = mtls_box();
    let leaf = b
        .openbao
        .issue_with(&[], &[Eku::ClientAuth], -30, 3600, |p| {
            p.custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[2, 5, 29, 17],
                    vec![0x30, 0x03, 0x82, 0x05, 0x61],
                ));
        });
    let s = refused(call_box(&b, Some(&leaf), pq(), TLS13).await);
    assert!(
        matches!(policy_err(tls_err(&s)), PolicyError::Unparseable(_)),
        "{s:?}"
    );
}

// D1 + F10: the box presents its self-issued cert; a caller pinning a different SPKI refuses the box.
#[tokio::test]
async fn caller_pinning_other_spki_refuses_the_box() {
    let b = mtls_box();
    let pb = b.openbao.caller(PB_NAME);
    let (addr, task) = serve(b.hs.clone(), 1).await;
    assert!(dial(
        addr,
        caller_config(&box_leaf().spki(), Some(&pb), pq(), TLS13),
        BOX_NAME
    )
    .await
    .is_err());
    let s = one(task).await;
    assert!(
        matches!(tls_err(&s), rustls::Error::AlertReceived(_)),
        "{s:?}"
    );
}

// NORES: no session resumption; every connection is a full handshake that re-verifies the caller certificate.
#[tokio::test]
async fn mtls_every_connection_is_a_full_handshake() {
    let b = mtls_box();
    let pb = b.openbao.caller(PB_NAME);
    let (addr, task) = serve(b.hs.clone(), 2).await;
    let cfg = caller_config(&b.box_leaf.spki(), Some(&pb), pq(), TLS13);
    dial(addr, cfg.clone(), BOX_NAME).await.unwrap();
    dial(addr, cfg, BOX_NAME).await.unwrap();
    for saw in tokio::time::timeout(T, task).await.unwrap().unwrap() {
        assert_eq!(saw.unwrap().kind, Some(HandshakeKind::Full));
    }
}

// KEYS (keys sealed until unsealed): an mTLS listener with an empty cert slot refuses every handshake.
#[tokio::test]
async fn mtls_empty_cert_slot_refuses() {
    let openbao = Ca::new("openbao-test-ca");
    let pb = openbao.caller(PB_NAME);
    let policy = CallerPolicy::new(vec![openbao.cert.clone()], vec![PB_NAME.into()]);
    let server = tls::mtls_server_config(CertSlot::new(), &policy, sys()).unwrap();
    let (addr, task) = serve(Handshaker::mutual(&server), 1).await;
    assert!(dial(
        addr,
        caller_config(&box_leaf().spki(), Some(&pb), pq(), TLS13),
        BOX_NAME
    )
    .await
    .is_err());
    assert_eq!(
        tls_err(&one(task).await),
        &rustls::Error::General("no server certificate chain resolved".into())
    );
}

#[test]
fn mtls_policy_must_name_a_ca_and_valid_callers() {
    let slot = CertSlot::new();
    let ca = Ca::new("ca");
    let ok = CallerPolicy::new(vec![ca.cert.clone()], vec![PB_NAME.into()]);
    let bad = [
        CallerPolicy::new(vec![], vec![PB_NAME.into()]),
        CallerPolicy::new(vec![ca.cert.clone()], vec![]),
        CallerPolicy::new(vec![ca.cert.clone()], vec![" ".into()]),
        CallerPolicy::new(vec![ca.cert.clone()], vec!["*.example.test".into()]),
        CallerPolicy::new(vec![ca.cert.clone()], vec!["pb-api.example.test.".into()]),
        CallerPolicy {
            max_cert_lifetime: MAX_CALLER_CERT_LIFETIME + Duration::from_secs(1),
            ..ok.clone()
        },
    ];
    for p in &bad {
        assert!(
            matches!(
                tls::mtls_server_config(slot.clone(), p, sys()),
                Err(Error::Config(_))
            ),
            "{p:?}"
        );
    }
    let garbage_ca = CallerPolicy::new(
        vec![rustls::pki_types::CertificateDer::from(vec![1, 2, 3])],
        vec![PB_NAME.into()],
    );
    assert!(matches!(
        tls::mtls_server_config(slot.clone(), &garbage_ca, sys()),
        Err(Error::Tls(_))
    ));
    assert!(tls::mtls_server_config(slot, &ok, sys()).is_ok());
}

// ---- Post-handshake guards (defence in depth against a misbuilt config) ---------------------------------------

fn plain_server_cfg(
    kx: Kx,
    v: &[&'static rustls::SupportedProtocolVersion],
    leaf: &Leaf,
) -> rustls::ServerConfig {
    rustls::ServerConfig::builder_with_provider(provider_with(kx))
        .with_protocol_versions(v)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(leaf.chain.clone(), leaf.key())
        .unwrap()
}

// GUARD (CC): a handshaker over a classic server config refuses the finished session.
#[tokio::test]
async fn guard_refuses_classic_session() {
    let leaf = box_leaf();
    let (addr, task) = serve(
        Handshaker::browser(Arc::new(plain_server_cfg(vec![X25519], TLS13, &leaf))),
        1,
    )
    .await;
    let _ = dial(
        addr,
        caller_config(&leaf.spki(), None, vec![X25519], TLS13),
        BOX_NAME,
    )
    .await;
    assert!(matches!(
        one(task).await,
        Err(Error::NotPostQuantum(Some(NamedGroup::X25519)))
    ));
}

// GUARD (CC "TLS 1.3"): a handshaker over a TLS 1.2 server config refuses the finished session.
#[tokio::test]
async fn guard_refuses_tls12_session() {
    let leaf = box_leaf();
    let (addr, task) = serve(
        Handshaker::browser(Arc::new(plain_server_cfg(vec![X25519], TLS12, &leaf))),
        1,
    )
    .await;
    let _ = dial(
        addr,
        caller_config(&leaf.spki(), None, vec![X25519], TLS12),
        BOX_NAME,
    )
    .await;
    assert!(matches!(one(task).await, Err(Error::NotTls13)));
}

// GUARD (NORES): a resumed session (from a config that issues tickets) is refused.
#[tokio::test]
async fn guard_refuses_resumed_session() {
    let acme = Ca::new("acme-test-ca");
    let leaf = acme.server(KEYS_HOST);
    let cfg = rustls::ServerConfig::builder_with_provider(tls::pq_only_provider())
        .with_protocol_versions(TLS13)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(leaf.chain.clone(), leaf.key())
        .unwrap();
    let (addr, task) = serve(Handshaker::browser(Arc::new(cfg)), 2).await;
    let client = browser_config(&acme, pq(), TLS13);
    dial(addr, client.clone(), KEYS_HOST).await.unwrap();
    let _ = dial(addr, client, KEYS_HOST).await;
    let results = tokio::time::timeout(T, task).await.unwrap().unwrap();
    assert!(results[0].is_ok());
    assert!(
        matches!(results[1], Err(Error::Resumed)),
        "{:?}",
        results[1]
    );
}

// DOS: a peer that never finishes the handshake is cut off; one that hangs up mid-handshake is an I/O error.
#[tokio::test]
async fn idle_or_vanishing_peer() {
    let b = mtls_box();
    let (addr, task) = serve(b.hs.clone().with_timeout(Duration::from_millis(200)), 1).await;
    let _hold = tokio::net::TcpStream::connect(addr).await.unwrap();
    assert!(matches!(one(task).await, Err(Error::HandshakeTimeout)));
    let (addr, task) = serve(b.hs.clone(), 1).await;
    drop(tokio::net::TcpStream::connect(addr).await.unwrap());
    let s = one(task).await;
    assert!(
        matches!(&s, Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof),
        "{s:?}"
    );
}

// ---- Browser → keys page: TLS 1.3, X25519MLKEM768 only (F1315: hard refusal) -----------------------------------

fn keys_page() -> (Ca, Handshaker) {
    let acme = Ca::new("acme-test-ca");
    let leaf = acme.server(KEYS_HOST);
    (
        acme,
        Handshaker::browser(tls::browser_server_config(slot_with(&leaf)).unwrap()),
    )
}

// CC "Browser → keys page: TLS 1.3, X25519MLKEM768 only".
#[tokio::test]
async fn browser_with_hybrid_kx_is_served() {
    let (acme, hs) = keys_page();
    let (addr, task) = serve(hs, 1).await;
    let g = dial(
        addr,
        browser_config(&acme, vec![X25519MLKEM768, X25519, SECP256R1], TLS13),
        KEYS_HOST,
    )
    .await;
    assert_eq!(g.unwrap(), Some(NamedGroup::X25519MLKEM768));
    let saw = one(task).await.unwrap();
    assert!(saw.peer.is_none());
    assert_eq!(saw.kind, Some(HandshakeKind::Full));
}

// CC: a browser offering X25519 first is moved to the hybrid group.
#[tokio::test]
async fn browser_preferring_classic_is_moved_to_hybrid() {
    let (acme, hs) = keys_page();
    let (addr, task) = serve(hs, 1).await;
    dial(
        addr,
        browser_config(&acme, vec![X25519, X25519MLKEM768], TLS13),
        KEYS_HOST,
    )
    .await
    .unwrap();
    assert_eq!(
        one(task).await.unwrap().kind,
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
}

// CC "older browsers are refused" + F1315: the box never completes a non-hybrid handshake.
#[tokio::test]
async fn browser_without_hybrid_kx_is_refused() {
    for kx in [
        vec![X25519],
        vec![X25519, SECP256R1, SECP384R1],
        vec![MLKEM768],
        vec![SECP256R1MLKEM768],
    ] {
        let (acme, hs) = keys_page();
        let (addr, task) = serve(hs, 1).await;
        assert!(dial(addr, browser_config(&acme, kx, TLS13), KEYS_HOST)
            .await
            .is_err());
        assert!(no_kx_in_common(&one(task).await));
    }
}

// CC "TLS 1.3": a TLS 1.2 browser is refused.
#[tokio::test]
async fn browser_tls12_is_refused() {
    let (acme, hs) = keys_page();
    let (addr, task) = serve(hs, 1).await;
    assert!(dial(
        addr,
        browser_config(&acme, vec![X25519MLKEM768, X25519], TLS12),
        KEYS_HOST
    )
    .await
    .is_err());
    let s = one(task).await;
    assert!(matches!(
        tls_err(&s),
        rustls::Error::PeerIncompatible(PeerIncompatible::Tls12NotOfferedOrEnabled)
    ));
}

// F1315: plain HTTP to the keys host gets no HTTP answer (refusing the handshake is the box's whole duty).
#[tokio::test]
async fn plain_http_gets_no_http_reply() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (_, hs) = keys_page();
    let (addr, task) = serve(hs, 1).await;
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: keys.example.org\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(T, s.read_to_end(&mut buf)).await;
    assert!(!buf.starts_with(b"HTTP/"));
    assert!(one(task).await.is_err());
}

// NORES: the browser server config never caches sessions, sends tickets or accepts 0-RTT (the mutual-TLS config
// is covered by `mtls_every_connection_is_a_full_handshake`).
#[test]
fn browser_config_disables_resumption_and_early_data() {
    let cfg = tls::browser_server_config(CertSlot::new()).unwrap();
    assert!(!cfg.session_storage.can_cache());
    assert_eq!(cfg.send_tls13_tickets, 0);
    assert_eq!(cfg.max_early_data_size, 0);
}

// ---- The box's own certificate: slot, rotation, SPKI ----------------------------------------------------------

// KEYS (sealed until unsealed): until box-main installs the unsealed key every handshake fails; then it serves.
#[tokio::test]
async fn empty_cert_slot_refuses_then_serves_after_install() {
    let acme = Ca::new("acme-test-ca");
    let slot = CertSlot::new();
    let hs = Handshaker::browser(tls::browser_server_config(slot.clone()).unwrap());
    let (addr, task) = serve(hs.clone(), 1).await;
    assert!(dial(addr, browser_config(&acme, pq(), TLS13), KEYS_HOST)
        .await
        .is_err());
    assert_eq!(
        tls_err(&one(task).await),
        &rustls::Error::General("no server certificate chain resolved".into())
    );

    slot.install_unattested(acme.server(KEYS_HOST).identity())
        .unwrap();
    let (addr, task) = serve(hs, 1).await;
    dial(addr, browser_config(&acme, pq(), TLS13), KEYS_HOST)
        .await
        .unwrap();
    assert!(one(task).await.is_ok());
}

// KEYS ("renewed every hour"): after install(B) new connections get B; a client still pinned to A refuses.
#[tokio::test]
async fn cert_rotation_takes_effect_for_new_connections() {
    let openbao = Ca::new("openbao-test-ca");
    let pb = openbao.caller(PB_NAME);
    let (a, bl) = (box_leaf(), box_leaf());
    let slot = slot_with(&a);
    let policy = CallerPolicy::new(vec![openbao.cert.clone()], vec![PB_NAME.into()]);
    let hs = Handshaker::mutual(&tls::mtls_server_config(slot.clone(), &policy, sys()).unwrap());
    assert_eq!(slot.install_unattested(bl.identity()).unwrap(), bl.spki());
    assert_eq!(slot.spki_sha256(), Some(bl.spki()));
    let (addr, task) = serve(hs, 2).await;
    assert!(dial(
        addr,
        caller_config(&a.spki(), Some(&pb), pq(), TLS13),
        BOX_NAME
    )
    .await
    .is_err());
    dial(
        addr,
        caller_config(&bl.spki(), Some(&pb), pq(), TLS13),
        BOX_NAME,
    )
    .await
    .unwrap();
    let results = tokio::time::timeout(T, task).await.unwrap().unwrap();
    assert!(results[0].is_err() && results[1].is_ok());
}

// KEYS: a failed install (key does not match) keeps the previous identity in service.
#[tokio::test]
async fn failed_install_keeps_previous_identity() {
    let (a, b) = (box_leaf(), box_leaf());
    let slot = slot_with(&a);
    let mismatched = TlsIdentity {
        cert_chain: vec![a.cert.clone()],
        key: b.key(),
    };
    assert!(matches!(
        slot.install_unattested(mismatched),
        Err(Error::Tls(rustls::Error::InconsistentKeys(
            rustls::InconsistentKeys::KeyMismatch
        )))
    ));
    assert_eq!(slot.spki_sha256(), Some(a.spki()));
    let (addr, task) = serve(
        Handshaker::browser(tls::browser_server_config(slot).unwrap()),
        1,
    )
    .await;
    dial(addr, caller_config(&a.spki(), None, pq(), TLS13), BOX_NAME)
        .await
        .unwrap();
    assert!(one(task).await.is_ok());
}

#[test]
fn install_refuses_empty_chain_and_garbage() {
    let a = box_leaf();
    let slot = CertSlot::new();
    assert!(matches!(
        slot.install_unattested(TlsIdentity {
            cert_chain: vec![],
            key: a.key()
        }),
        Err(Error::Config(_))
    ));
    let garbage_cert = rustls::pki_types::CertificateDer::from(vec![0x30, 0x01, 0x00]);
    let r = slot.install_unattested(TlsIdentity {
        cert_chain: vec![garbage_cert],
        key: a.key(),
    });
    assert!(matches!(r, Err(Error::BadCertificate(_))));
    let garbage_key = rustls::pki_types::PrivateKeyDer::Pkcs8(vec![1, 2, 3].into());
    let r = slot.install_unattested(TlsIdentity {
        cert_chain: vec![a.cert.clone()],
        key: garbage_key,
    });
    assert!(matches!(r, Err(Error::Tls(_))));
    assert_eq!(
        slot.spki_sha256(),
        None,
        "failed installs leave the slot empty"
    );
}

// KEYS + CC: the keys page serves its full chain (leaf + intermediate) to a browser that trusts only the root.
#[tokio::test]
async fn keys_page_serves_full_chain() {
    let root = Ca::new("acme-root");
    let int = root.intermediate("acme-int");
    let leaf = int.server(KEYS_HOST);
    let slot = CertSlot::new();
    assert_eq!(
        slot.install_unattested(leaf.identity()).unwrap(),
        leaf.spki()
    );
    let (addr, task) = serve(
        Handshaker::browser(tls::browser_server_config(slot).unwrap()),
        1,
    )
    .await;
    dial(addr, browser_config(&root, pq(), TLS13), KEYS_HOST)
        .await
        .unwrap();
    assert!(one(task).await.is_ok());
}

// F10: tls_spki_sha256 = SHA-256 over the whole SubjectPublicKeyInfo DER, checked against rcgen's own SPKI encoding
// of the key (independent of the certificate parser).
#[test]
fn spki_hash_is_over_the_whole_spki_der() {
    use rcgen::PublicKeyData;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = box_leaf_over(&key.serialize_der());
    let expected: String = Sha256::digest(key.subject_public_key_info())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(spki_sha256(&leaf.cert).unwrap().0, expected);
    assert_eq!(
        key.subject_public_key_info()[0],
        0x30,
        "SPKI DER starts with the SEQUENCE tag"
    );
    let mut trailing = leaf.cert.to_vec();
    trailing.push(0);
    assert!(matches!(
        spki_sha256(&trailing.into()),
        Err(Error::BadCertificate(_))
    ));
}

// D1 + F10: the keys-page certificate and the self-issued mTLS certificate over the same box key carry the same
// SPKI, so both match the one attested hash; install_attested accepts both and refuses any other key.
#[test]
fn both_box_certs_carry_the_attested_key() {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .unwrap()
        .serialize_der();
    let mtls = box_leaf_over(&key);
    let keys_page = Ca::new("acme-test-ca").server_over(KEYS_HOST, &key);
    let attested = mtls.spki();
    assert_eq!(keys_page.spki(), attested);
    let slot = CertSlot::new();
    assert_eq!(
        slot.install_attested(keys_page.identity(), &attested)
            .unwrap(),
        attested
    );
    assert_eq!(
        slot.install_attested(mtls.identity(), &attested).unwrap(),
        attested
    );
    assert!(matches!(
        slot.install_attested(box_leaf().identity(), &attested),
        Err(Error::BadCertificate(_))
    ));
    assert_eq!(slot.spki_sha256(), Some(attested));
}

// D1: the self-issued certificate's profile: EKU serverAuth + clientAuth, SAN = the box name, not a CA,
// digitalSignature, validity exactly as requested.
#[test]
fn self_issued_cert_profile() {
    use std::time::{SystemTime, UNIX_EPOCH};
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let nb = UNIX_EPOCH
        + Duration::from_secs(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        );
    let na = nb + Duration::from_secs(86400);
    let der =
        box_transport::identity::self_issued_cert(&key.serialize_der().into(), BOX_NAME, nb, na)
            .unwrap();
    let (_, c) = x509_parser::parse_x509_certificate(der.as_ref()).unwrap();
    let eku = c.extended_key_usage().unwrap().unwrap().value;
    assert!(eku.server_auth && eku.client_auth);
    let san = c.subject_alternative_name().unwrap().unwrap().value;
    assert_eq!(
        format!("{:?}", san.general_names),
        format!("[DNSName(\"{BOX_NAME}\")]")
    );
    assert!(!c
        .basic_constraints()
        .unwrap()
        .map(|b| b.value.ca)
        .unwrap_or(false));
    assert!(c.key_usage().unwrap().unwrap().value.digital_signature());
    let secs = |t: SystemTime| t.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    assert_eq!(c.validity().not_before.timestamp(), secs(nb));
    assert_eq!(c.validity().not_after.timestamp(), secs(na));
}

// ---- Outbound: fixed list, box → ledger mTLS, box → public peers -----------------------------------------------

fn roots_of(ca: &Ca) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.cert.clone()).unwrap();
    roots
}

fn route_to(host: &str, addr: std::net::SocketAddr) -> Connector {
    Connector::new([Route {
        host: host.into(),
        port: 443,
        via: Via::Tcp {
            addr: addr.to_string(),
        },
    }])
    .unwrap()
}

// DOOR "vsock-proxy outbound, to a fixed list of addresses": anything else is refused before a socket opens.
#[tokio::test]
async fn connector_refuses_unlisted_destinations_without_a_socket() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c = route_to("a.example", l.local_addr().unwrap());
    let cfg = tls::public_client_config(roots_of(&Ca::new("x")), sys()).unwrap();
    for (h, p) in [
        ("a.example", 444),
        ("b.example", 443),
        ("a.example.evil", 443),
        ("a.example.", 443),
        ("", 443),
    ] {
        match c.connect_public(h, p, cfg.clone()).await {
            Err(Error::DestinationNotAllowed { .. }) => {}
            other => panic!("{h}:{p} → {:?}", other.map(|_| ())),
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), l.accept())
            .await
            .is_err(),
        "a socket was opened"
    );
}

// DOOR: route hosts match case-insensitively (and are the TLS server name).
#[tokio::test]
async fn connector_matches_host_case_insensitively() {
    let ca = Ca::new("public-test-ca");
    let srv = serve_plain(
        Arc::new(plain_server_cfg(
            pq(),
            TLS13,
            &ca.server("api.exchange.test"),
        )),
        1,
    )
    .await;
    let c = route_to("API.Exchange.Test", srv.addr);
    let mut s = c
        .connect_public(
            "api.EXCHANGE.test",
            443,
            tls::public_client_config(roots_of(&ca), sys()).unwrap(),
        )
        .await
        .unwrap();
    assert!(read_ok(&mut s).await);
}

#[test]
fn connector_config_is_validated() {
    let r = |h: &str, port: u16, vp: u32| Route {
        host: h.into(),
        port,
        via: Via::VsockProxy { port: vp },
    };
    assert!(matches!(
        Connector::new([r("a.example", 443, 1), r("A.example", 443, 2)]),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        Connector::new([r("", 443, 1)]),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        Connector::new([r("bad host", 443, 1)]),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        Connector::new([r("a.example", 443, 0)]),
        Err(Error::Config(_))
    ));
    assert!(Connector::new([r("a.example", 443, 1), r("a.example", 8443, 2)]).is_ok());
}

/// A ledger-like server: `leaf` as its certificate, pins the box SPKI as its client.
fn ledger_cfg(leaf: &Leaf, box_spki: &pb_formats::Hash32, kx: Kx) -> rustls::ServerConfig {
    rustls::ServerConfig::builder_with_provider(provider_with(kx))
        .with_protocol_versions(TLS13)
        .unwrap()
        .with_client_cert_verifier(SpkiPin::new(box_spki.clone()))
        .with_single_cert(leaf.chain.clone(), leaf.key())
        .unwrap()
}

type LedgerSide = Result<(Option<pb_formats::Hash32>, Option<HandshakeKind>), rustls::Error>;

async fn box_to_ledger(
    openbao: &Ca,
    ledger_leaf: &Leaf,
    kx: Kx,
) -> (Result<bool, Error>, LedgerSide, Leaf) {
    let bx = box_leaf();
    let l = serve_plain(Arc::new(ledger_cfg(ledger_leaf, &bx.spki(), kx)), 1).await;
    let cfg = tls::mtls_client_config(std::slice::from_ref(&openbao.cert), slot_with(&bx), sys())
        .unwrap();
    let r = match route_to(LEDGER_NAME, l.addr)
        .connect_mtls(LEDGER_NAME, 443, cfg)
        .await
    {
        Ok(mut s) => Ok(read_ok(&mut s).await),
        Err(e) => Err(e),
    };
    (r, plain_result(l).await, bx)
}

fn box_cert_err<T: std::fmt::Debug>(r: &Result<T, Error>) -> &CertificateError {
    match r {
        Err(Error::Tls(rustls::Error::InvalidCertificate(c))) => c,
        other => panic!("expected the box to refuse the peer certificate, got {other:?}"),
    }
}

// CC "box → ledger: mutual TLS 1.3, X25519MLKEM768 only" + D1: the ledger sees the box's attested SPKI.
#[tokio::test]
async fn box_to_ledger_mtls_presents_attested_key() {
    let openbao = Ca::new("openbao-test-ca");
    let (r, ledger, bx) = box_to_ledger(&openbao, &openbao.server(LEDGER_NAME), pq()).await;
    assert!(r.unwrap());
    assert_eq!(
        ledger.unwrap(),
        (Some(bx.spki()), Some(HandshakeKind::Full))
    );
}

// CC "refuse classic key exchange": the box will not talk to a ledger that offers only classic groups.
#[tokio::test]
async fn box_to_classic_only_ledger_is_refused() {
    let openbao = Ca::new("openbao-test-ca");
    let (r, ledger, _) = box_to_ledger(
        &openbao,
        &openbao.server(LEDGER_NAME),
        vec![X25519, SECP256R1],
    )
    .await;
    assert!(r.is_err());
    assert_eq!(
        ledger,
        Err(rustls::Error::PeerIncompatible(
            PeerIncompatible::NoKxGroupsInCommon
        ))
    );
}

// PIN + CC: the ledger certificate must come from the pinned CA, name the ledger, and be issued directly by the CA.
#[tokio::test]
async fn box_verifies_ledger_certificate_chain_and_name() {
    let openbao = Ca::new("openbao-test-ca");
    let (r, _, _) = box_to_ledger(
        &openbao,
        &Ca::new("openbao-test-ca").server(LEDGER_NAME),
        pq(),
    )
    .await;
    assert_eq!(box_cert_err(&r), &CertificateError::BadSignature);
    let (r, _, _) = box_to_ledger(&openbao, &openbao.server(PB_NAME), pq()).await;
    assert!(
        matches!(
            box_cert_err(&r),
            CertificateError::NotValidForNameContext { .. }
        ),
        "{r:?}"
    );
    let sub = openbao.intermediate("sub-ca");
    let (r, _, _) = box_to_ledger(&openbao, &sub.server(LEDGER_NAME), pq()).await;
    assert_eq!(box_cert_err(&r), &CertificateError::UnknownIssuer);
}

// CC "1-hour from OpenBao for servers": the box refuses a ledger certificate longer than 1 h + 60 s or without
// serverAuth.
#[tokio::test]
async fn box_applies_service_policy_to_ledger_certificate() {
    let openbao = Ca::new("openbao-test-ca");
    let as_policy =
        |c: &CertificateError| policy_err(&rustls::Error::InvalidCertificate(c.clone()));
    let long = openbao.issue(&[LEDGER_NAME], &[Eku::ServerAuth], -30, 7200);
    let (r, _, _) = box_to_ledger(&openbao, &long, pq()).await;
    assert_eq!(
        as_policy(box_cert_err(&r)),
        PolicyError::LifetimeTooLong { seconds: 7200 }
    );
    let no_eku = openbao.issue(&[LEDGER_NAME], &[], -30, 3600);
    let (r, _, _) = box_to_ledger(&openbao, &no_eku, pq()).await;
    assert_eq!(
        as_policy(box_cert_err(&r)),
        PolicyError::MissingServerAuthEku
    );
}

// KEYS (fail closed): with no box key installed the box cannot authenticate to the ledger.
#[tokio::test]
async fn box_without_installed_key_cannot_reach_ledger() {
    let openbao = Ca::new("openbao-test-ca");
    let bx = box_leaf();
    let l = serve_plain(
        Arc::new(ledger_cfg(&openbao.server(LEDGER_NAME), &bx.spki(), pq())),
        1,
    )
    .await;
    let cfg = tls::mtls_client_config(std::slice::from_ref(&openbao.cert), CertSlot::new(), sys())
        .unwrap();
    let ok = match route_to(LEDGER_NAME, l.addr)
        .connect_mtls(LEDGER_NAME, 443, cfg)
        .await
    {
        Ok(mut s) => read_ok(&mut s).await,
        Err(_) => false,
    };
    assert!(!ok);
    assert_eq!(
        plain_result(l).await,
        Err(rustls::Error::NoCertificatesPresented)
    );
}

// NORES: the box's outbound configs never resume, even against servers that issue tickets and allow 0-RTT.
#[tokio::test]
async fn box_outbound_never_resumes() {
    let openbao = Ca::new("openbao-test-ca");
    let bx = box_leaf();
    let mut cfg = ledger_cfg(&openbao.server(LEDGER_NAME), &bx.spki(), pq());
    cfg.max_early_data_size = 16384;
    let l = serve_plain(Arc::new(cfg), 2).await;
    let client =
        tls::mtls_client_config(std::slice::from_ref(&openbao.cert), slot_with(&bx), sys())
            .unwrap();
    assert!(!client.config().enable_early_data);
    let conn = route_to(LEDGER_NAME, l.addr);
    for _ in 0..2 {
        let mut s = conn
            .connect_mtls(LEDGER_NAME, 443, client.clone())
            .await
            .unwrap();
        assert!(read_ok(&mut s).await);
    }
    assert_eq!(plain_result(l).await.unwrap().1, Some(HandshakeKind::Full));

    let ca = Ca::new("public-test-ca");
    let mut pcfg = plain_server_cfg(pq(), TLS13, &ca.server("api.exchange.test"));
    pcfg.max_early_data_size = 16384;
    let p = serve_plain(Arc::new(pcfg), 2).await;
    let public = tls::public_client_config(roots_of(&ca), sys()).unwrap();
    assert!(!public.enable_early_data);
    let conn = route_to("api.exchange.test", p.addr);
    for _ in 0..2 {
        let mut s = conn
            .connect_public("api.exchange.test", 443, public.clone())
            .await
            .unwrap();
        assert!(read_ok(&mut s).await);
    }
    assert_eq!(plain_result(p).await.unwrap().1, Some(HandshakeKind::Full));
}

// CC: what each outbound profile offers in its ClientHello: our links and KMS offer only X25519MLKEM768; public
// links offer it first with classic fallbacks.
#[tokio::test]
async fn outbound_profiles_offer_the_right_groups() {
    let ca = Ca::new("public-test-ca");
    let bx = box_leaf();
    let cases = [
        (
            tls::mtls_client_config(std::slice::from_ref(&ca.cert), slot_with(&bx), sys())
                .unwrap()
                .config()
                .clone(),
            vec![NamedGroup::X25519MLKEM768],
        ),
        (
            tls::pq_public_client_config(roots_of(&ca), sys()).unwrap(),
            vec![NamedGroup::X25519MLKEM768],
        ),
        (
            tls::public_client_config(roots_of(&ca), sys()).unwrap(),
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
            ],
        ),
    ];
    for (client, want) in cases {
        let resolver = RecordingResolver::new(&ca.server(LEDGER_NAME));
        let cfg = rustls::ServerConfig::builder_with_provider(tls::pq_only_provider())
            .with_protocol_versions(TLS13)
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(resolver.clone());
        let srv = serve_plain(Arc::new(cfg), 1).await;
        // Only the ClientHello matters here; the connection may or may not complete.
        let _ = route_to(LEDGER_NAME, srv.addr)
            .connect_public(LEDGER_NAME, 443, client)
            .await;
        let _ = tokio::time::timeout(T, srv.task).await;
        assert_eq!(
            resolver.offered.lock().unwrap().first().cloned(),
            Some(want)
        );
    }
}

// CC "Box → exchanges: quantum-safe if the exchange supports it"; "Box → STS, Roles Anywhere: classic TLS today".
#[tokio::test]
async fn public_link_prefers_hybrid_and_allows_classic() {
    let ca = Ca::new("public-test-ca");
    let cfg = tls::public_client_config(roots_of(&ca), sys()).unwrap();
    for (kx, want) in [
        (vec![X25519MLKEM768, X25519], NamedGroup::X25519MLKEM768),
        (vec![X25519], NamedGroup::X25519),
    ] {
        let srv = serve_plain(
            Arc::new(plain_server_cfg(kx, TLS13, &ca.server("api.exchange.test"))),
            1,
        )
        .await;
        let c = route_to("api.exchange.test", srv.addr);
        let mut s = c
            .connect_public("api.exchange.test", 443, cfg.clone())
            .await
            .unwrap();
        assert!(read_ok(&mut s).await);
        assert_eq!(
            s.get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(want)
        );
    }
}

// CC "Box → KMS: quantum-safe (KMS does)": the PQ public profile connects to a hybrid server and refuses a classic one.
#[tokio::test]
async fn kms_link_requires_hybrid() {
    let ca = Ca::new("public-test-ca");
    let cfg = tls::pq_public_client_config(roots_of(&ca), sys()).unwrap();
    let srv = serve_plain(
        Arc::new(plain_server_cfg(pq(), TLS13, &ca.server("kms.test"))),
        1,
    )
    .await;
    let mut s = route_to("kms.test", srv.addr)
        .connect_public_pq("kms.test", 443, cfg.clone())
        .await
        .unwrap();
    assert!(read_ok(&mut s).await);
    let srv = serve_plain(
        Arc::new(plain_server_cfg(
            vec![X25519],
            TLS13,
            &ca.server("kms.test"),
        )),
        1,
    )
    .await;
    assert!(route_to("kms.test", srv.addr)
        .connect_public_pq("kms.test", 443, cfg)
        .await
        .is_err());
    assert_eq!(
        plain_result(srv).await,
        Err(rustls::Error::PeerIncompatible(
            PeerIncompatible::NoKxGroupsInCommon
        ))
    );
}

// CC: public links still verify the server: wrong name and unknown CA are refused by the box.
#[tokio::test]
async fn public_link_verifies_server() {
    let ca = Ca::new("public-test-ca");
    let cfg = tls::public_client_config(roots_of(&ca), sys()).unwrap();
    let wrong_name = ca.server("other.exchange.test");
    let other_ca = Ca::new("public-test-ca").server("api.exchange.test");
    for (leaf, name_err) in [(wrong_name, true), (other_ca, false)] {
        let srv = serve_plain(Arc::new(plain_server_cfg(pq(), TLS13, &leaf)), 1).await;
        let r = route_to("api.exchange.test", srv.addr)
            .connect_public("api.exchange.test", 443, cfg.clone())
            .await;
        let c = box_cert_err(&r);
        if name_err {
            assert!(
                matches!(c, CertificateError::NotValidForNameContext { .. }),
                "{c:?}"
            );
        } else {
            assert_eq!(c, &CertificateError::BadSignature);
        }
    }
}

// GUARD (CC "TLS 1.3"): a client config that allows TLS 1.2 is caught after the handshake on public links; a
// classic config is caught on our links and on the KMS link.
#[tokio::test]
async fn outbound_guards_catch_misbuilt_client_configs() {
    let ca = Ca::new("public-test-ca");
    let leaf = ca.server("api.exchange.test");
    let tls12_ok = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider_with(vec![X25519]))
            .with_protocol_versions(TLS12_13)
            .unwrap()
            .with_root_certificates(roots_of(&ca))
            .with_no_client_auth(),
    );
    let srv = serve_plain(Arc::new(plain_server_cfg(vec![X25519], TLS12, &leaf)), 1).await;
    let r = route_to("api.exchange.test", srv.addr)
        .connect_public("api.exchange.test", 443, tls12_ok)
        .await;
    assert!(matches!(r, Err(Error::NotTls13)));

    // A classic config handed to the PQ-only link is caught after the handshake. `connect_mtls` takes only a
    // `tls::MtlsClient`, which is PQ-only by construction (a classic-only ledger is refused in
    // `box_to_classic_only_ledger_is_refused`).
    let classic = browser_config(&ca, vec![X25519], TLS13);
    let srv = serve_plain(Arc::new(plain_server_cfg(vec![X25519], TLS13, &leaf)), 1).await;
    let r = route_to("api.exchange.test", srv.addr)
        .connect_public_pq("api.exchange.test", 443, classic)
        .await;
    assert!(matches!(
        r,
        Err(Error::NotPostQuantum(Some(NamedGroup::X25519)))
    ));
}

// DOS: outbound handshakes have a deadline.
#[tokio::test]
async fn outbound_handshake_timeout() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let _hold = tokio::spawn(async move {
        let (s, _) = l.accept().await.unwrap();
        tokio::time::sleep(T).await;
        drop(s);
    });
    let c = route_to("api.exchange.test", addr)
        .with_timeouts(Duration::from_secs(5), Duration::from_millis(200));
    let cfg = tls::public_client_config(roots_of(&Ca::new("x")), sys()).unwrap();
    assert!(matches!(
        c.connect_public("api.exchange.test", 443, cfg).await,
        Err(Error::HandshakeTimeout)
    ));
}

// Config errors for every client profile.
#[test]
fn client_profiles_need_pinned_roots() {
    assert!(matches!(
        tls::mtls_client_config(&[], CertSlot::new(), sys()),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        tls::public_client_config(rustls::RootCertStore::empty(), sys()),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        tls::pq_public_client_config(rustls::RootCertStore::empty(), sys()),
        Err(Error::Config(_))
    ));
}

// ---- Mutation survivors -------------------------------------------------------------------

// F1314 + A4: with several allow-listed callers, a caller is attributed to the name its SAN matches.
#[tokio::test]
async fn mtls_attributes_second_allow_listed_caller() {
    let pb2 = "pb-api-2.example.test";
    let b = mtls_box_with(Ca::new("openbao-test-ca"), |ca| {
        CallerPolicy::new(vec![ca.cert.clone()], vec![PB_NAME.into(), pb2.into()])
    });
    let caller = b.openbao.caller(pb2);
    let peer = call_box(&b, Some(&caller), pq(), TLS13)
        .await
        .1
        .unwrap()
        .peer
        .unwrap();
    assert_eq!(peer.matched_name, pb2);
    let (_, c) = x509_parser::parse_x509_certificate(caller.cert.as_ref()).unwrap();
    assert_eq!(peer.not_after, c.validity().not_after.timestamp());
}

// CC "1-hour from OpenBao for servers": the ledger certificate limit is exactly 1 h + 60 s.
#[tokio::test]
async fn box_ledger_lifetime_boundary() {
    let openbao = Ca::new("openbao-test-ca");
    let max = MAX_CALLER_CERT_LIFETIME.as_secs() as i64;
    let edge = openbao.issue(&[LEDGER_NAME], &[Eku::ServerAuth], -30, max);
    assert!(box_to_ledger(&openbao, &edge, pq()).await.0.unwrap());
    let over = openbao.issue(&[LEDGER_NAME], &[Eku::ServerAuth], -30, max + 1);
    let (r, _, _) = box_to_ledger(&openbao, &over, pq()).await;
    let c = box_cert_err(&r).clone();
    assert_eq!(
        policy_err(&rustls::Error::InvalidCertificate(c)),
        PolicyError::LifetimeTooLong { seconds: max + 1 }
    );
}

// D1 + KEYS: the real ACME shape (leaf over the box key + intermediate) installs through install_attested.
#[test]
fn install_attested_accepts_leaf_plus_intermediate() {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .unwrap()
        .serialize_der();
    let int = Ca::new("acme-root").intermediate("acme-int");
    let keys_page = int.server_over(KEYS_HOST, &key);
    assert_eq!(keys_page.chain.len(), 2);
    let attested = box_leaf_over(&key).spki();
    let slot = CertSlot::new();
    assert_eq!(
        slot.install_attested(keys_page.identity(), &attested)
            .unwrap(),
        attested
    );
}

// DOS: the outbound connect has its own deadline (a destination that never answers the SYN). Linux: a listener
// with backlog 0 and one queued connection drops further SYNs.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn outbound_connect_timeout() {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let l = sock.listen(0).unwrap();
    let addr = l.local_addr().unwrap();
    let mut held = Vec::new();
    for _ in 0..4 {
        match tokio::time::timeout(
            Duration::from_millis(200),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        {
            Ok(Ok(s)) => held.push(s),
            _ => break,
        }
    }
    let c = route_to("api.exchange.test", addr)
        .with_timeouts(Duration::from_millis(300), Duration::from_secs(5));
    let cfg = tls::public_client_config(roots_of(&Ca::new("x")), sys()).unwrap();
    assert!(matches!(
        c.connect_public("api.exchange.test", 443, cfg).await,
        Err(Error::ConnectTimeout)
    ));
    drop(l);
}

// F1314 allow-list: label and length rules of DNS names.
#[test]
fn allow_list_rejects_bad_labels_and_lengths() {
    let ca = Ca::new("ca");
    let long_label = format!("{}.pb-tests", "a".repeat(64));
    let long_name = format!("{}.pb", "a.".repeat(126));
    assert!(long_name.len() > 253);
    for bad in [
        "pb-.local",
        "-pb.local",
        long_label.as_str(),
        long_name.as_str(),
    ] {
        let p = CallerPolicy::new(vec![ca.cert.clone()], vec![bad.into()]);
        assert!(
            matches!(
                tls::mtls_server_config(CertSlot::new(), &p, sys()),
                Err(Error::Config(_))
            ),
            "{bad:.30}"
        );
    }
    let ok = format!("{}.pb-tests", "a".repeat(63));
    let p = CallerPolicy::new(vec![ca.cert.clone()], vec![ok]);
    assert!(tls::mtls_server_config(CertSlot::new(), &p, sys()).is_ok());
}

// PIN: is_issuing_ca accepts an intermediate only.
#[test]
fn is_issuing_ca_cases() {
    use box_transport::peer::is_issuing_ca;
    let root = Ca::new("root");
    let int = root.intermediate("pki_int");
    let leaf = int.caller(PB_NAME);
    assert!(!is_issuing_ca(&root.cert).unwrap());
    assert!(is_issuing_ca(&int.cert).unwrap());
    assert!(!is_issuing_ca(&leaf.cert).unwrap());
    let mut trailing = int.cert.to_vec();
    trailing.push(0);
    assert!(matches!(
        is_issuing_ca(&trailing.into()),
        Err(Error::BadCertificate(_))
    ));
}

// FORMATS §63: the only plain dial is IMDS, through its own listed route; without that route it is refused like any
// unlisted destination.
#[tokio::test]
async fn imds_is_the_only_plain_dial_and_needs_its_route() {
    use box_transport::connect::{IMDS_HOST, IMDS_PORT};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.unwrap();
        s.write_all(&b).await.unwrap();
    });
    let c = Connector::new([Route {
        host: IMDS_HOST.into(),
        port: IMDS_PORT,
        via: Via::Tcp {
            addr: addr.to_string(),
        },
    }])
    .unwrap();
    let mut s = c.connect_imds().await.unwrap();
    s.write_all(b"ping").await.unwrap();
    let mut b = [0u8; 4];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"ping");

    let r = route_to("api.exchange.test", addr).connect_imds().await;
    assert!(
        matches!(r, Err(Error::DestinationNotAllowed { .. })),
        "{:?}",
        r.err()
    );
}

// ---- Rank 3 / FORMATS §47 + §64.2: caller certificate validity is judged by the box's trusted time ----------------

#[derive(Debug)]
struct FixedTime(Option<rustls::pki_types::UnixTime>);

impl rustls::time_provider::TimeProvider for FixedTime {
    fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
        self.0
    }
}

fn mtls_box_at(time: Option<rustls::pki_types::UnixTime>) -> MtlsBox {
    let openbao = Ca::new("openbao-test-ca");
    let box_leaf = box_leaf();
    let p = CallerPolicy::new(vec![openbao.cert.clone()], vec![PB_NAME.into()]);
    let server =
        tls::mtls_server_config(slot_with(&box_leaf), &p, Arc::new(FixedTime(time))).unwrap();
    MtlsBox {
        openbao,
        box_leaf,
        hs: Handshaker::mutual(&server),
    }
}

// The box's trusted time T is a day ahead of the system clock. A caller certificate valid by the system clock but
// expired at T is refused; one valid at T but not yet valid by the system clock is accepted (with its notBefore
// reported for the per-order re-check); with no trusted time every caller is refused.
#[tokio::test]
async fn caller_expiry_is_judged_by_trusted_time() {
    let sys_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let t = rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(sys_now + 86_400));

    let b = mtls_box_at(Some(t));
    let valid_by_system_clock = b.openbao.issue(&[PB_NAME], &[Eku::ClientAuth], -1800, 3600);
    let s = refused(call_box(&b, Some(&valid_by_system_clock), pq(), TLS13).await);
    assert!(
        matches!(cert_err(&s), CertificateError::ExpiredContext { .. }),
        "{s:?}"
    );

    let b = mtls_box_at(Some(t));
    let valid_at_t = b
        .openbao
        .issue(&[PB_NAME], &[Eku::ClientAuth], 86_400 - 1800, 3600);
    let (client, server) = call_box(&b, Some(&valid_at_t), pq(), TLS13).await;
    assert!(client.is_ok(), "{client:?}");
    let peer = server.unwrap().peer.expect("verified caller");
    assert!(peer.not_before > sys_now as i64 && peer.not_before <= (sys_now + 86_400) as i64);
    assert_eq!(peer.not_after - peer.not_before, 3600);

    let b = mtls_box_at(None);
    let ok = b.openbao.issue(&[PB_NAME], &[Eku::ClientAuth], -1800, 3600);
    let s = refused(call_box(&b, Some(&ok), pq(), TLS13).await);
    assert!(
        matches!(tls_err(&s), rustls::Error::FailedToGetCurrentTime),
        "{s:?}"
    );
}

fn days_ahead(days: u64) -> rustls::pki_types::UnixTime {
    let sys_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(sys_now + days * 86_400))
}

/// box → ledger with the box's mTLS client judging the ledger's certificate by `time`.
async fn box_to_ledger_at(
    openbao: &Ca,
    ledger_leaf: &Leaf,
    time: Option<rustls::pki_types::UnixTime>,
) -> Result<bool, Error> {
    let bx = box_leaf();
    let l = serve_plain(Arc::new(ledger_cfg(ledger_leaf, &bx.spki(), pq())), 1).await;
    let cfg = tls::mtls_client_config(
        std::slice::from_ref(&openbao.cert),
        slot_with(&bx),
        Arc::new(FixedTime(time)),
    )
    .unwrap();
    let r = match route_to(LEDGER_NAME, l.addr)
        .connect_mtls(LEDGER_NAME, 443, cfg)
        .await
    {
        Ok(mut s) => Ok(read_ok(&mut s).await),
        Err(e) => Err(e),
    };
    let _ = plain_result(l).await;
    r
}

// Rank 3 / FORMATS §47 + §64.2, the ledger half ("mTLS validity checks for PB callers AND the ledger use trusted
// now"): with trusted time a day ahead of the system clock, a ledger certificate valid by the system clock is expired;
// one valid at trusted time is accepted; with no trusted time the box reaches no ledger. Without this, an
// mtls_client_config that ignores `time` passes every test (they all pass the system clock).
#[tokio::test]
async fn ledger_expiry_is_judged_by_trusted_time() {
    let openbao = Ca::new("openbao-test-ca");
    let t = days_ahead(1);

    let r = box_to_ledger_at(&openbao, &openbao.server(LEDGER_NAME), Some(t)).await;
    assert!(
        matches!(box_cert_err(&r), CertificateError::ExpiredContext { .. }),
        "{r:?}"
    );

    let valid_at_t = openbao.issue(&[LEDGER_NAME], &[Eku::ServerAuth], 86_400 - 30, 3600);
    assert!(box_to_ledger_at(&openbao, &valid_at_t, Some(t))
        .await
        .unwrap());

    let r = box_to_ledger_at(&openbao, &openbao.server(LEDGER_NAME), None).await;
    assert!(
        matches!(r, Err(Error::Tls(rustls::Error::FailedToGetCurrentTime))),
        "{r:?}"
    );
}

// FORMATS §64.2, the AWS half: the public and KMS profiles judge server certificates by the time they are given
// (box-main gives PublicTlsTime: trusted time once any AWS reply has arrived). A certificate valid by the system clock
// is expired at trusted time a day ahead.
#[tokio::test]
async fn public_links_judge_expiry_by_the_given_time() {
    let ca = Ca::new("public-test-ca");
    let ahead = || -> Arc<dyn rustls::time_provider::TimeProvider> {
        Arc::new(FixedTime(Some(days_ahead(1))))
    };
    let srv = serve_plain(
        Arc::new(plain_server_cfg(
            pq(),
            TLS13,
            &ca.server("api.exchange.test"),
        )),
        1,
    )
    .await;
    let r = route_to("api.exchange.test", srv.addr)
        .connect_public(
            "api.exchange.test",
            443,
            tls::public_client_config(roots_of(&ca), ahead()).unwrap(),
        )
        .await;
    assert!(
        matches!(box_cert_err(&r), CertificateError::ExpiredContext { .. }),
        "public: {r:?}"
    );
    let srv = serve_plain(
        Arc::new(plain_server_cfg(pq(), TLS13, &ca.server("kms.test"))),
        1,
    )
    .await;
    let r = route_to("kms.test", srv.addr)
        .connect_public_pq(
            "kms.test",
            443,
            tls::pq_public_client_config(roots_of(&ca), ahead()).unwrap(),
        )
        .await;
    assert!(
        matches!(box_cert_err(&r), CertificateError::ExpiredContext { .. }),
        "kms: {r:?}"
    );
}

// FORMATS §71.39: the ledger is checked against its enrolled identity (`ledger.pb.internal`), not the host the box
// dialled. Its certificate must chain to the pinned CA and carry exactly that one DNS SAN. A certificate for the
// dialled host, or one with a second SAN, is refused.
#[tokio::test]
async fn ledger_is_checked_against_its_enrolled_identity() {
    use rcgen::ExtendedKeyUsagePurpose::ServerAuth;
    const ID: &str = "ledger.example.test";
    const ROUTE: &str = "ledger-door.pb-tests";
    let openbao = Ca::new("openbao-test-ca");
    for (names, ok) in [
        (vec![ID], true),
        (vec![ROUTE], false),
        (vec![ID, ROUTE], false),
    ] {
        let leaf = openbao.issue(&names, &[ServerAuth], -30, 3600);
        let bx = box_leaf();
        let l = serve_plain(Arc::new(ledger_cfg(&leaf, &bx.spki(), pq())), 1).await;
        let cfg = tls::mtls_client_config_for_peer(
            std::slice::from_ref(&openbao.cert),
            slot_with(&bx),
            sys(),
            ID,
        )
        .unwrap();
        let r = route_to(ROUTE, l.addr).connect_mtls(ROUTE, 443, cfg).await;
        assert_eq!(r.is_ok(), ok, "{names:?}: {:?}", r.as_ref().err());
        let _ = plain_result(l).await;
    }
    assert!(tls::mtls_client_config_for_peer(
        std::slice::from_ref(&openbao.cert),
        slot_with(&box_leaf()),
        sys(),
        "10.0.0.1"
    )
    .is_err());
}

// An exchange is reached only through the door's exchange port: without one nothing is dialled, a listed route is not a
// way around it, and vsock port 0 is refused.
#[tokio::test]
async fn an_exchange_needs_the_doors_exchange_port() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c = route_to("api.exchange.test", l.local_addr().unwrap());
    let cfg = tls::public_client_config(roots_of(&Ca::new("x")), sys()).unwrap();
    let r = c.connect_exchange("api.exchange.test", cfg).await;
    assert!(matches!(r, Err(Error::Config(_))), "{:?}", r.err());
    assert!(
        tokio::time::timeout(Duration::from_millis(100), l.accept())
            .await
            .is_err(),
        "a socket was opened"
    );
    assert!(matches!(
        c.with_exchange_proxy(Via::VsockProxy { port: 0 }),
        Err(Error::Config(_))
    ));
}
