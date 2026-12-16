use pb_formats::canonical::{canonical_bytes, canonical_hash, CanonicalError};
use pb_formats::*;
use std::fs;

fn check<T: serde::de::DeserializeOwned + serde::Serialize>(name: &str) {
    let path = format!("{}/vectors/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let obj: T = serde_json::from_value(v["object"].clone()).unwrap();
    assert_eq!(
        String::from_utf8(canonical_bytes(&obj).unwrap()).unwrap(),
        v["canonical"].as_str().unwrap(),
        "{name} canonical"
    );
    assert_eq!(
        canonical_hash(&obj).unwrap().0,
        v["sha256"].as_str().unwrap(),
        "{name} sha256"
    );
}

#[test]
fn vectors_are_stable() {
    check::<statement::Statement>("statement.connect_key");
    check::<rulebook::RuleBook>("rulebook.v1");
    check::<statement::Statement>("statement.connect_key_exchange_host");
    check::<statement::Statement>("statement.connect_key_new_tenant_exchange_host");
    check::<releaselog::LogEntry>("releaselog.off_switch");
    check::<releaselog::LogEntry>("releaselog.off_switch.signing_input");
    check::<record::BoxRecord>("record.kms_call.unsigned");
    check::<order::OrderRequest>("order.request");
    check::<releaselog::Pcr0AllowListV2>("releaselog.pcr0_allow_list_v2.empty");
    check::<releaselog::Pcr0AllowListV2>("releaselog.pcr0_allow_list_v2.multi");
}

#[test]
fn keys_sorted_no_whitespace() {
    let v = serde_json::json!({"b": 1, "a": {"d": [1, 2], "c": "x"}});
    assert_eq!(
        String::from_utf8(canonical_bytes(&v).unwrap()).unwrap(),
        r#"{"a":{"c":"x","d":[1,2]},"b":1}"#
    );
}

#[test]
fn floats_are_refused() {
    let v = serde_json::json!({"x": 1.5});
    assert!(matches!(canonical_bytes(&v), Err(CanonicalError::Float)));
}

#[test]
fn decimals_validate() {
    for ok in ["0", "64000", "0.01", "-3.5"] {
        assert!(Decimal(ok.into()).is_valid(), "{ok}");
    }
    for bad in ["", ".5", "1.", "1e5", "1,5", "abc", "--1"] {
        assert!(!Decimal(bad.into()).is_valid(), "{bad}");
    }
}

#[test]
fn log_entry_signing_bytes_exclude_signatures() {
    let path = format!(
        "{}/vectors/releaselog.off_switch.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let e: releaselog::LogEntry = serde_json::from_value(v["object"].clone()).unwrap();
    let s = String::from_utf8(e.signing_bytes().unwrap()).unwrap();
    assert!(s.contains("\"signatures\":[]"));
    assert_ne!(e.hash().unwrap(), Hash32::of(s.as_bytes()));
}

#[test]
fn hash_short_form() {
    let h = Hash32("ab12cd34ef567890".to_string() + &"0".repeat(48));
    assert!(h.is_valid());
    assert_eq!(h.short(), "ab12-cd34-ef56-7890");
}

#[test]
fn genesis_rulebook_gives_tenant_id() {
    let path = format!("{}/vectors/rulebook.v1.json", env!("CARGO_MANIFEST_DIR"));
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let rb: rulebook::RuleBook = serde_json::from_value(v["object"].clone()).unwrap();
    assert_eq!(
        rb.tenant_id_if_genesis().unwrap().unwrap().0,
        v["sha256"].as_str().unwrap()
    );
}

#[test]
fn envelope_round_trips_and_context_is_canonical() {
    use pb_formats::envelope::*;
    let ctx = EncryptionContext {
        kind: "rulebook".into(),
        tenant: Hash32::of(b"t"),
        seq: 2,
    };
    let e = EncryptedObject {
        v: FORMAT_VERSION,
        alg: "AES-256-GCM".into(),
        kms_key_arn: "arn:aws:kms:eu-central-1:111122223333:key/EXAMPLE".into(),
        encrypted_data_key: B64u::encode(b"k"),
        nonce: B64u::encode(&[0u8; 12]),
        context: ctx.clone(),
        ciphertext: B64u::encode(b"c"),
    };
    let back: EncryptedObject = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
    assert_eq!(back, e);
    let aad = String::from_utf8(canonical_bytes(&ctx).unwrap()).unwrap();
    assert!(aad.starts_with("{\"kind\":\"rulebook\",\"seq\":2,\"tenant\":"));
}

#[test]
fn pasted_secret_never_prints() {
    let p = pb_formats::api::PastedSecret {
        secret: "s3cr3t".into(),
        passphrase: Some("pp".into()),
    };
    let shown = format!("{:?}", p);
    assert!(!shown.contains("s3cr3t") && !shown.contains("pp"));
}

#[test]
fn refusal_serialises_with_reason_tag() {
    let o = pb_formats::api::StatementOutcome::Refused {
        refusal: pb_formats::api::StatementRefusal::OriginMismatch,
    };
    assert_eq!(
        serde_json::to_string(&o).unwrap(),
        r#"{"outcome":"refused","refusal":{"reason":"origin_mismatch"}}"#
    );
}

#[test]
fn unknown_fields_are_refused_everywhere() {
    fn with_extra(name: &str, path: &[&str]) -> serde_json::Value {
        let p = format!("{}/vectors/{name}.json", env!("CARGO_MANIFEST_DIR"));
        let mut v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        let mut o = &mut v["object"];
        for k in path {
            o = &mut o[*k];
        }
        o.as_object_mut()
            .unwrap()
            .insert("smuggled".into(), serde_json::json!("x"));
        v["object"].clone()
    }
    assert!(serde_json::from_value::<statement::Statement>(with_extra(
        "statement.connect_key",
        &[]
    ))
    .is_err());
    assert!(
        serde_json::from_value::<statement::Statement>(with_extra(
            "statement.connect_key",
            &["body"]
        ))
        .is_err(),
        "tagged enum body"
    );
    assert!(serde_json::from_value::<rulebook::RuleBook>(with_extra("rulebook.v1", &[])).is_err());
    assert!(
        serde_json::from_value::<rulebook::RuleBook>(with_extra("rulebook.v1", &["defaults"]))
            .is_err()
    );
    assert!(serde_json::from_value::<releaselog::LogEntry>(with_extra(
        "releaselog.off_switch",
        &[]
    ))
    .is_err());
    assert!(
        serde_json::from_value::<releaselog::LogEntry>(with_extra(
            "releaselog.off_switch",
            &["body"]
        ))
        .is_err(),
        "entry body"
    );
    assert!(serde_json::from_value::<record::BoxRecord>(with_extra(
        "record.kms_call.unsigned",
        &[]
    ))
    .is_err());
    assert!(
        serde_json::from_value::<record::BoxRecord>(with_extra(
            "record.kms_call.unsigned",
            &["body"]
        ))
        .is_err(),
        "record body"
    );
    assert!(
        serde_json::from_value::<order::OrderRequest>(with_extra("order.request", &[])).is_err()
    );
}

#[test]
fn ip_lock_acceptable_rule() {
    use pb_formats::keys::{ip_lock_acceptable, KeyVerification};
    let door = vec!["192.0.2.10".to_string()];
    let v = |r: Option<bool>, l: &[&str]| KeyVerification {
        source_ip_refused: false,
        trade_only: true,
        withdrawals_disabled: true,
        ip_restricted: r,
        ip_locked_to: l.iter().map(|s| s.to_string()).collect(),
        checked_at: 0,
    };
    assert!(ip_lock_acceptable(&v(None, &[]), &door)); // Coinbase, Deribit
    assert!(ip_lock_acceptable(&v(Some(true), &[]), &door)); // Binance flag only
    assert!(ip_lock_acceptable(&v(Some(true), &["192.0.2.10"]), &door));
    assert!(!ip_lock_acceptable(&v(Some(false), &[]), &door));
    assert!(!ip_lock_acceptable(
        &v(Some(true), &["192.0.2.10", "198.51.100.4"]),
        &door
    ));
    assert!(!ip_lock_acceptable(
        &v(Some(true), &["192.0.2.10", "192.0.2.10"]),
        &door
    ));
    assert!(!ip_lock_acceptable(&v(None, &["203.0.113.9"]), &door));
    assert!(!ip_lock_acceptable(&v(Some(true), &["192.0.2.10"]), &[]));
    assert!(!ip_lock_acceptable(&v(None, &[]), &[])); // no door IPs configured: fail closed
    assert!(!ip_lock_acceptable(&v(Some(true), &[]), &[]));
    let dup = vec!["192.0.2.10".to_string(), "192.0.2.10".to_string()];
    assert!(!ip_lock_acceptable(&v(None, &[]), &dup)); // duplicate door list: fail closed
}

#[test]
fn integers_beyond_2_53_are_refused() {
    use pb_formats::canonical::{canonical_bytes, CanonicalError};
    let ok = serde_json::json!({"a": 9007199254740991u64, "b": -9007199254740991i64});
    assert!(canonical_bytes(&ok).is_ok());
    for bad in [
        serde_json::json!({"a": 9007199254740992u64}),
        serde_json::json!({"a": -9007199254740992i64}),
        serde_json::json!({"a": u64::MAX}),
    ] {
        assert!(matches!(
            canonical_bytes(&bad),
            Err(CanonicalError::IntegerOutOfRange)
        ));
    }
}

#[test]
fn parse_refuses_out_of_range_integers() {
    use pb_formats::canonical::{from_slice_checked, CanonicalError};
    let v: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/vectors/order.request.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let mut obj = v["object"].clone();
    let ok: pb_formats::order::OrderRequest =
        from_slice_checked(obj.to_string().as_bytes()).unwrap();
    assert_eq!(ok.rulebook_version_seen, 14);
    obj["rulebook_version_seen"] = serde_json::json!(9007199254740992u64);
    let r: Result<pb_formats::order::OrderRequest, _> =
        from_slice_checked(obj.to_string().as_bytes());
    assert!(matches!(r, Err(CanonicalError::IntegerOutOfRange)));
}

#[test]
fn parse_refuses_duplicate_keys_and_floats() {
    use pb_formats::canonical::{from_slice_checked, CanonicalError};
    let dup = br#"{"a":1,"b":{"x":1,"x":2}}"#;
    assert!(matches!(
        from_slice_checked::<serde_json::Value>(dup),
        Err(CanonicalError::Json(_))
    ));
    let float = br#"{"a":[1,2.5]}"#;
    assert!(matches!(
        from_slice_checked::<serde_json::Value>(float),
        Err(CanonicalError::Float)
    ));
    let big_in_dup_first = br#"{"a":9007199254740992,"a":1}"#;
    assert!(from_slice_checked::<serde_json::Value>(big_in_dup_first).is_err());
    let trailing = br#"{"a":1} x"#;
    assert!(from_slice_checked::<serde_json::Value>(trailing).is_err());
}

#[cfg(feature = "vectors")]
#[test]
fn embedded_vectors_match_the_files() {
    for (name, body) in pb_formats::vectors::ALL {
        let on_disk =
            std::fs::read_to_string(format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR")))
                .unwrap();
        assert_eq!(*body, on_disk, "{name}");
    }
    let count = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors"))
        .unwrap()
        .count();
    assert_eq!(pb_formats::vectors::ALL.len(), count);
}

#[test]
fn formats_71_17_mode_a_list_rules() {
    use pb_formats::releaselog::{check_mode_a_kms_arns, is_kms_key_arn, ModeAListError};
    let a = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
        .to_string();
    let b = "arn:aws:kms:eu-central-1:111122223333:key/mrk-1234abcd12ab34cd56ef1234567890ab"
        .to_string();
    assert!(is_kms_key_arn(&a) && is_kms_key_arn(&b));
    for bad in [
        "arn:aws:kms:eu-central-1:111122223333:alias/pb/rulebook",
        "arn:aws-cn:kms:cn-north-1:111122223333:key/abc",
        "arn:aws:kms:eu-central-1:11112222333:key/abc",
        "arn:aws:kms:eu-central-1:111122223333:key/",
        "arn:aws:kms::111122223333:key/abc",
        "arn:aws:kms:eu-central-1:111122223333:key/1234ABCD-12ab-34cd-56ef-1234567890ab",
    ] {
        assert!(!is_kms_key_arn(bad), "{bad}");
    }
    assert_eq!(check_mode_a_kms_arns(&[], None), Err(ModeAListError::Empty));
    assert_eq!(
        check_mode_a_kms_arns(&[a.clone(), a.clone()], None),
        Err(ModeAListError::Duplicate(a.clone()))
    );
    assert_eq!(
        check_mode_a_kms_arns(&[a.clone(), b.clone()], Some(std::slice::from_ref(&a))),
        Ok(())
    );
    assert_eq!(
        check_mode_a_kms_arns(&[b.clone(), a.clone()], Some(std::slice::from_ref(&a))),
        Err(ModeAListError::DoesNotExtend)
    );
    assert_eq!(
        check_mode_a_kms_arns(std::slice::from_ref(&b), Some(std::slice::from_ref(&a))),
        Err(ModeAListError::DoesNotExtend)
    );
}

#[test]
fn formats_71_14_enforcing_version_without_arn_reencodes_identically() {
    use pb_formats::record::RecordBody;
    let old = r#"{"kind":"enforcing_version","rulebook_hash":"00","tenant":"t","version":1}"#;
    let body: RecordBody = serde_json::from_str(old).expect("old shape parses");
    let back = serde_json::to_value(&body).unwrap();
    assert_eq!(
        back,
        serde_json::from_str::<serde_json::Value>(old).unwrap()
    );
    assert!(
        back.get("rulebook_kms_key_arn").is_none(),
        "absent stays absent, never null"
    );
}

/// FORMATS 71.138 / 71.139 vectors: a KeyCheck with `source_ip_refused`, and one KeyCheckFailing per class. Built
/// from the kms_call vector's envelope; `PB_BLESS_VECTORS=1` (re)writes them, otherwise they are checked like the rest.
#[test]
fn formats_71_138_139_vectors() {
    let kr = "da824329568320eb7302c062a808a05696cb80ddc5698150c339f74786963e06";
    let failing = |class: &str| {
        serde_json::json!({"kind": "key_check_failing", "key_ref": kr, "checked_seq": 3,
            "exchange_key_id": "XOUSqW9bh5WzQ1ekEY", "class": class, "failures": 1})
    };
    let cases = [
        (
            "record.key_check.source_ip_refused",
            serde_json::json!({"kind": "key_check", "key_ref": kr, "exchange_key_id": "XOUSqW9bh5WzQ1ekEY",
                "checked_seq": 3, "verification": {"trade_only": false, "withdrawals_disabled": false,
                "ip_restricted": true, "ip_locked_to": [], "checked_at": 1796600000000u64,
                "source_ip_refused": true}}),
        ),
        (
            "record.key_check_failing.unavailable",
            failing("unavailable"),
        ),
        (
            "record.key_check_failing.rejected",
            failing("rejected:10010"),
        ),
        (
            "record.key_check_failing.internal_error",
            failing("internal"),
        ),
    ];
    let dir = format!("{}/vectors", env!("CARGO_MANIFEST_DIR"));
    let base: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(format!("{dir}/record.kms_call.unsigned.json")).unwrap(),
    )
    .unwrap();
    for (name, body) in cases {
        if std::env::var_os("PB_BLESS_VECTORS").is_some() {
            let mut object = base["object"].clone();
            object["body"] = body;
            let rec: record::BoxRecord = serde_json::from_value(object).unwrap();
            let out = serde_json::json!({
                "canonical": String::from_utf8(canonical_bytes(&rec).unwrap()).unwrap(),
                "sha256": canonical_hash(&rec).unwrap().0,
                "object": rec,
            });
            fs::write(
                format!("{dir}/{name}.json"),
                serde_json::to_string_pretty(&out).unwrap() + "\n",
            )
            .unwrap();
        }
        check::<record::BoxRecord>(name);
    }
    // A false flag is omitted: today's KeyCheck bytes are unchanged.
    let v: keys::KeyVerification = serde_json::from_value(serde_json::json!({"trade_only": true,
        "withdrawals_disabled": true, "ip_restricted": null, "ip_locked_to": [], "checked_at": 1}))
    .unwrap();
    assert!(!v.source_ip_refused);
    assert!(!String::from_utf8(canonical_bytes(&v).unwrap())
        .unwrap()
        .contains("source_ip_refused"));
    // The one class rule (box-records and verifiers share it).
    for ok in [
        "unavailable",
        "internal",
        "rejected:10010",
        "rejected:-2015",
        "rejected:401",
    ] {
        assert!(record::key_check_class_ok(ok), "{ok}");
    }
    for bad in [
        "",
        "rejected:",
        "rejected:abc",
        "rejected:10010 key=x",
        "rejected:1234567890123",
        "Unavailable",
        "rejected:-",
    ] {
        assert!(!record::key_check_class_ok(bad), "{bad}");
    }
}

/// FORMATS 71.140: `canary_role` is "G" | "W" | "X" | "N", omitted when None (existing statements and key records
/// encode exactly as before).
#[test]
fn formats_71_140_canary_role_encoding() {
    use pb_formats::keys::CanaryRole;
    let path = format!(
        "{}/vectors/statement.connect_key.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let st: statement::Statement = serde_json::from_value(v["object"].clone()).unwrap();
    assert!(!String::from_utf8(canonical_bytes(&st).unwrap())
        .unwrap()
        .contains("canary_role"));
    let mut g = st.clone();
    if let statement::StatementBody::ConnectKey { canary_role, .. } = &mut g.body {
        *canary_role = Some(CanaryRole::G);
    } else {
        panic!("not a connect");
    }
    let bytes = String::from_utf8(canonical_bytes(&g).unwrap()).unwrap();
    assert!(bytes.contains("\"canary_role\":\"G\""), "{bytes}");
    assert_eq!(
        serde_json::from_str::<statement::Statement>(&bytes).unwrap(),
        g
    );
    for (r, s) in [
        (CanaryRole::G, "\"G\""),
        (CanaryRole::W, "\"W\""),
        (CanaryRole::X, "\"X\""),
        (CanaryRole::N, "\"N\""),
    ] {
        assert_eq!(serde_json::to_string(&r).unwrap(), s);
    }
    assert!(serde_json::from_str::<CanaryRole>("\"g\"").is_err());
    assert!(!CanaryRole::expects_refused(Some(CanaryRole::G)));
    assert!(CanaryRole::expects_refused(None) && CanaryRole::expects_refused(Some(CanaryRole::N)));
}

/// The exchange server a key uses is named only in its connect statement: absent from statements that do not name one,
/// never part of a rule book or an order, and always a bare host name.
#[test]
fn exchange_host_encoding_and_syntax() {
    use pb_formats::common::is_exchange_host;
    let load = |name: &str| -> serde_json::Value {
        let path = format!("{}/vectors/{name}.json", env!("CARGO_MANIFEST_DIR"));
        let v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        v["object"].clone()
    };
    for old in ["statement.connect_key", "statement.connect_key_new_tenant"] {
        let st: statement::Statement = serde_json::from_value(load(old)).unwrap();
        let s = String::from_utf8(canonical_bytes(&st).unwrap()).unwrap();
        assert!(
            !s.contains("exchange_host") && !s.contains("\"tenant\""),
            "{s}"
        );
    }
    for (name, field) in [
        ("rulebook.v1", "/defaults"),
        ("rulebook.v1", ""),
        ("order.request", ""),
    ] {
        let mut v = load(name);
        let o = v.pointer_mut(field).unwrap().as_object_mut().unwrap();
        o.insert("exchange_host".into(), "api.bybit.example".into());
        let refused = match name {
            "order.request" => serde_json::from_value::<order::OrderRequest>(v).is_err(),
            _ => serde_json::from_value::<rulebook::RuleBook>(v).is_err(),
        };
        assert!(refused, "{name}{field} names a server");
    }
    for good in [
        "a.b",
        "api.bybit.example",
        "xn--bcher-kva.example",
        "1.2.3.a4",
    ] {
        assert!(is_exchange_host(good), "{good}");
    }
    let long = format!("{}.example", "a".repeat(64));
    for bad in [
        "",
        "localhost",
        "https://api.bybit.example",
        "api.bybit.example:443",
        "api.bybit.example/",
        "api.bybit.example.",
        ".api.bybit.example",
        "api..example",
        "API.bybit.example",
        "127.0.0.1",
        "0x7f.0x1",
        "0xa9.example",
        "[::1]",
        "::1",
        "user@api.bybit.example",
        "api.bybit.example ",
        "api_x.example",
        "-a.example",
        "a-.example",
        "b\u{fc}cher.example",
        "api.bybit.example\r\nx",
        "2130706433",
        &long,
    ] {
        assert!(!is_exchange_host(bad), "{bad:?}");
    }
}
