//! FORMATS §71.146: the read grant's domain separation and shape.
use pb_formats::common::*;
use pb_formats::record::*;

#[test]
fn formats_71_146_record_key_prefixes_are_prefix_free_and_never_start_like_a_record() {
    let all = RECORD_KEY_SIGNING_PREFIXES;
    assert!(all.contains(&READ_GRANT_SIGNING_PREFIX) && all.contains(&BOX_FILE_SIGNING_PREFIX));
    for (i, a) in all.iter().enumerate() {
        assert!(
            !a.is_empty() && a[0] != b'{',
            "{:?}",
            String::from_utf8_lossy(a)
        );
        assert!(a.ends_with(b"\n"));
        for (j, b) in all.iter().enumerate() {
            if i != j {
                assert!(
                    !b.starts_with(a),
                    "{:?} prefixes {:?}",
                    String::from_utf8_lossy(a),
                    String::from_utf8_lossy(b)
                );
            }
        }
    }
}

fn grant() -> LedgerReadGrant {
    let id = Hash32("11".repeat(32));
    LedgerReadGrant {
        v: 1,
        log_id: "pb-ledger-dev".into(),
        identity: id.clone(),
        streams: vec![
            format!("identity:{}", id.0),
            format!("tenant:{}", "22".repeat(32)),
        ],
        scope: READ_GRANT_SCOPE.into(),
        nonce: B64u::encode(&[3u8; 32]),
        issued_at: 1_796_600_000_000,
        expires_at: 1_796_600_000_000 + READ_GRANT_MAX_TTL_MS,
        reader_pub: B64u::encode(&[4u8; 32]),
        before: None,
        record_key_id: Hash32("55".repeat(32)),
        sig: Some(B64u::encode(&[9u8; 8])),
    }
}

#[test]
fn formats_71_146_signing_bytes_are_the_prefix_then_jcs_with_sig_null() {
    let g = grant();
    let b = g.signing_bytes().unwrap();
    assert!(b.starts_with(READ_GRANT_SIGNING_PREFIX));
    let body = std::str::from_utf8(&b[READ_GRANT_SIGNING_PREFIX.len()..]).unwrap();
    assert!(
        body.starts_with('{') && body.contains("\"sig\":null"),
        "{body}"
    );
    // The signature itself never changes what is signed.
    let mut other = g.clone();
    other.sig = None;
    assert_eq!(other.signing_bytes().unwrap(), b);
}

#[test]
fn formats_71_146_grant_shape() {
    assert!(grant().shape_ok());
    let id = grant().identity.0;
    type Edit = Box<dyn Fn(&mut LedgerReadGrant)>;
    let bad: Vec<Edit> = vec![
        Box::new(|g| g.v = 2),
        Box::new(|g| g.scope = "read-all".into()),
        Box::new(|g| g.expires_at = g.issued_at + READ_GRANT_MAX_TTL_MS + 1),
        Box::new(|g| g.expires_at = g.issued_at),
        Box::new(|g| g.streams.retain(|s| s.starts_with("tenant:"))),
        Box::new(move |g| g.streams.push(format!("identity:{id}"))),
        Box::new(|g| g.streams.push(format!("identity:{}", "33".repeat(32)))),
        Box::new(|g| g.streams.push(format!("tenant:{}", "22".repeat(32)))),
        Box::new(|g| g.streams.push(format!("tenant:{}", "AB".repeat(32)))),
        Box::new(|g| g.streams.push("tenant:22".into())),
        Box::new(|g| {
            for i in 0..15u8 {
                g.streams
                    .push(format!("tenant:{}", format!("{i:02x}").repeat(32)));
            }
        }),
    ];
    for (i, f) in bad.iter().enumerate() {
        let mut g = grant();
        f(&mut g);
        assert!(!g.shape_ok(), "case {i}");
    }
    // Unknown fields are refused.
    let mut v = serde_json::to_value(grant()).unwrap();
    v["extra"] = 1.into();
    assert!(serde_json::from_value::<LedgerReadGrant>(v).is_err());
}

/// FORMATS §71.149: `before` only on granted streams, every value ≥ 1, never empty; absent keeps the encoding (and so
/// every existing signature) unchanged; present, it is signed.
#[test]
fn formats_71_149_before_shape_and_encoding() {
    use std::collections::BTreeMap;
    let g = grant();
    let plain = g.signing_bytes().unwrap();
    assert!(!String::from_utf8(plain.clone()).unwrap().contains("before"));
    let own = g.streams[0].clone();
    let ok = |b: BTreeMap<String, u64>| {
        let mut x = grant();
        x.before = Some(b);
        x
    };
    let paged = ok(BTreeMap::from([(own.clone(), 2001)]));
    assert!(paged.shape_ok());
    assert_ne!(paged.signing_bytes().unwrap(), plain, "before is signed");
    for (case, b) in [
        (
            "ungranted",
            BTreeMap::from([(format!("tenant:{}", "99".repeat(32)), 5)]),
        ),
        ("zero", BTreeMap::from([(own.clone(), 0)])),
        ("empty", BTreeMap::new()),
    ] {
        assert!(!ok(b).shape_ok(), "{case}");
    }
}
