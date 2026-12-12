use std::collections::BTreeMap;

use pb_enroll::*;
use pb_formats::common::B64u;
use pb_formats::releaselog::EntryBody;
use pb_releaselog::{entry_key, EnrolledServer};
use pb_spec_tests::fixtures::releaselog::{KeyRing, LogBuilder};
use pb_spec_tests::fixtures::T0;
use serde_json::{json, Value};

fn cfg() -> Config {
    Config {
        pki_mount: "pki-enroll-t".into(),
        approle_mount: "approle-t".into(),
        sign_policy: "t-server-sign".into(),
        dns_suffix: "pb.example".into(),
        max_ttl_secs: 3600,
    }
}

fn spki() -> Vec<u8> {
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    let kp = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    let mut d = hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
    d.extend_from_slice(kp.public_key().as_ref());
    d
}

fn srv(seq: u64, ip: &str) -> EnrolledServer {
    EnrolledServer {
        seq,
        ip: ip.parse().unwrap(),
        spki_der: spki(),
        enrolled_at: 0,
    }
}

fn var<'a>(body: &'a Value, name: &str) -> &'a str {
    body["cel_program"]["variables"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap()["expression"]
        .as_str()
        .unwrap()
}

#[test]
fn plan_deletes_strays_first_then_puts_every_enrolled_server() {
    let mut enrolled = BTreeMap::new();
    enrolled.insert("ledger".to_string(), srv(2, "192.0.2.5"));
    enrolled.insert("watcher".to_string(), srv(3, "2001:db8::9"));
    let cur = Current {
        cel_roles: ["ledger.sign", "old.sign", "junk"].map(String::from).into(),
        approles: ["ledger", "old"].map(String::from).into(),
    };
    let lines: Vec<String> = plan(&cfg(), &enrolled, &cur)
        .iter()
        .map(|o| o.line().split(' ').take(2).collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(
        lines,
        [
            "delete pki-enroll-t/cel/roles/junk",
            "delete pki-enroll-t/cel/roles/old.sign",
            "delete auth/approle-t/role/old",
            "put pki-enroll-t/cel/roles/ledger.sign",
            "put auth/approle-t/role/ledger",
            "put pki-enroll-t/cel/roles/watcher.sign",
            "put auth/approle-t/role/watcher",
        ]
    );
}

#[test]
fn empty_enrolled_set_removes_everything() {
    let cur = Current {
        cel_roles: ["a.sign".to_string()].into(),
        approles: ["a".to_string()].into(),
    };
    let ops = plan(&cfg(), &BTreeMap::new(), &cur);
    assert!(ops.iter().all(|o| matches!(o, Op::Delete { .. })));
    assert_eq!(ops.len(), 2);
}

#[test]
fn cel_role_pins_the_enrolled_key_and_fixes_the_names() {
    let s = srv(7, "192.0.2.5");
    let b = cel_role_body(&cfg(), "ledger", &s);
    let pin = var(&b, "pin_ok");
    let want: String = s.spki_der.iter().map(|x| format!("\\x{x:02x}")).collect();
    assert_eq!(
        pin,
        format!("parsed_csr.RawSubjectPublicKeyInfo == b\"{want}\"")
    );
    assert_eq!(var(&b, "enrolled_seq"), "7u");
    let t = var(&b, "tmpl");
    assert!(t.contains(r#"CommonName: "ledger""#), "{t}");
    assert!(t.contains(r#"DNSNames: ["ledger.pb.example"]"#), "{t}");
    assert!(t.contains("ExtKeyUsage: [1, 2]"), "{t}");
    assert!(var(&b, "ttl_ok").contains(r#"duration("3600s")"#));
    assert_eq!(b["cel_program"]["expression"], "all_ok ? out : why");
}

#[test]
fn approle_binds_the_ip_and_only_the_sign_policy_as_strings() {
    let b4 = approle_body(&cfg(), "w", &srv(1, "192.0.2.5"));
    assert_eq!(
        b4,
        json!({"role_id": "w", "bind_secret_id": "false", "token_bound_cidrs": ["192.0.2.5/32"],
               "secret_id_bound_cidrs": ["192.0.2.5/32"],
               "token_policies": "t-server-sign", "token_no_default_policy": "true",
               "token_type": "service", "token_ttl": "300", "token_max_ttl": "300"})
    );
    let b6 = approle_body(&cfg(), "w", &srv(1, "2001:db8::9"));
    assert_eq!(b6["token_bound_cidrs"], json!(["2001:db8::9/128"]));
}

#[test]
fn list_keys_reads_openbao_list_and_404_bodies() {
    assert_eq!(
        list_keys(r#"{"data":{"keys":["a.sign","b.sign"]}}"#).unwrap(),
        ["a.sign", "b.sign"].map(String::from).into()
    );
    assert!(list_keys(r#"{"errors":[]}"#).unwrap().is_empty());
    assert!(list_keys(r#"{"errors":["permission denied"]}"#).is_err());
    assert!(list_keys("not json").is_err());
    for bad in ["a b", "a/b", "..", ".", "a?b", "a#b", "a%2fb", "a\\nb", ""] {
        let body = json!({"data": {"keys": [bad]}}).to_string();
        assert!(list_keys(&body).is_err(), "{bad:?}");
    }
    assert!(list_keys(r#"{"data":{"keys":[7]}}"#).is_err());
}

#[test]
fn config_is_checked() {
    assert!(cfg().check().is_ok());
    for bad in [
        Config {
            pki_mount: "a/b".into(),
            ..cfg()
        },
        Config {
            sign_policy: "".into(),
            ..cfg()
        },
        Config {
            dns_suffix: "PB.example".into(),
            ..cfg()
        },
        Config {
            dns_suffix: "pb..example".into(),
            ..cfg()
        },
        Config {
            max_ttl_secs: 3601,
            ..cfg()
        },
        Config {
            max_ttl_secs: 0,
            ..cfg()
        },
        Config {
            max_ttl_secs: 60,
            ..cfg()
        },
    ] {
        assert!(bad.check().is_err(), "{bad:?}");
    }
    assert!(parse_trust_root(&"a".repeat(64)).is_ok());
    assert!(parse_trust_root(&"A".repeat(64)).is_err());
    assert!(parse_trust_root("abc").is_err());
}

const NOW: i64 = T0 + 10_000;
const MAX_AGE: i64 = 600_000;

fn read(l: &Value, root: &pb_formats::common::Hash32) -> Result<pb_releaselog::LogReport, String> {
    report_from_listing(l, root, NOW, MAX_AGE)
}

fn listing(b: &LogBuilder) -> Value {
    let objects: Vec<Value> = b
        .objects
        .iter()
        .map(|o| {
            json!({"key": entry_key(o.key), "s3_stored_at": o.stored_at,
                   "versions_b64u": o.versions.iter().map(|v| B64u::encode(v).0).collect::<Vec<_>>(),
                   "delete_marker": o.delete_marker, "checksum": "ok", "fetchable": true})
        })
        .collect();
    json!({ "fetched_at": NOW, "objects": objects })
}

#[test]
fn listing_replays_to_the_enrolled_set() {
    let mut b = LogBuilder::new(KeyRing::standard("pb-enroll-plan"));
    let k = spki();
    b.push(
        EntryBody::ServerEnroll {
            server_id: "watcher".into(),
            ip: "192.0.2.10".into(),
            public_key: B64u::encode(&k),
        },
        &["engineer-1", "engineer-2"],
        T0 + 1,
    );
    let rep = read(&listing(&b), &b.trust_root()).unwrap();
    assert_eq!(rep.enrolled_servers["watcher"].spki_der, k);

    // Wrong trust root: nothing is trusted, so nothing is planned.
    assert!(read(&listing(&b), &parse_trust_root(&"0".repeat(64)).unwrap()).is_err());

    // A key that can't be fetched pauses the reader: an error, never a partial set.
    let mut l = listing(&b);
    l["objects"][1]["fetchable"] = json!(false);
    assert!(read(&l, &b.trust_root()).is_err());
    let mut l = listing(&b);
    l["objects"][1]["checksum"] = json!("bogus");
    assert!(read(&l, &b.trust_root()).is_err());
}

#[test]
fn stale_future_or_incomplete_listings_are_refused() {
    let mut b = LogBuilder::new(KeyRing::standard("pb-enroll-age"));
    b.push(
        EntryBody::ServerEnroll {
            server_id: "w".into(),
            ip: "192.0.2.1".into(),
            public_key: B64u::encode(&spki()),
        },
        &["engineer-1", "engineer-2"],
        T0 + 1,
    );
    let root = b.trust_root();
    let l = listing(&b);
    // Exactly at the age limit and at the skew limit: accepted.
    assert!(report_from_listing(&l, &root, NOW + MAX_AGE, MAX_AGE).is_ok());
    assert!(report_from_listing(&l, &root, NOW - FUTURE_SLACK_MS, MAX_AGE).is_ok());
    // One ms beyond either: refused (a stale listing could hide a server_revoke).
    let e = report_from_listing(&l, &root, NOW + MAX_AGE + 1, MAX_AGE).unwrap_err();
    assert!(e.contains("old"), "{e}");
    let e = report_from_listing(&l, &root, NOW - FUTURE_SLACK_MS - 1, MAX_AGE).unwrap_err();
    assert!(e.contains("future"), "{e}");
    // Every field is required: a missing one is never read as the lenient value.
    for field in [
        "checksum",
        "fetchable",
        "delete_marker",
        "s3_stored_at",
        "versions_b64u",
        "key",
    ] {
        let mut m = listing(&b);
        m["objects"][1].as_object_mut().unwrap().remove(field);
        assert!(read(&m, &root).is_err(), "{field}");
    }
    let mut m = listing(&b);
    m.as_object_mut().unwrap().remove("fetched_at");
    assert!(read(&m, &root).is_err());
}

// ---- further cases ----

#[test]
fn te_cel_role_every_check_gates_the_output() {
    let b = cel_role_body(&cfg(), "ledger", &srv(7, "192.0.2.5"));
    assert_eq!(
        var(&b, "all_ok"),
        "keys_ok && cn_ok && dns_ok && ttl_ok && pin_ok"
    );
    assert_eq!(
        var(&b, "allowed_keys"),
        r#"["role", "csr", "common_name", "alt_names", "ttl", "format"]"#
    );
    assert_eq!(var(&b, "keys_ok"), "size(bad_keys) == 0");
    let short = Config {
        max_ttl_secs: 600,
        ..cfg()
    };
    let b = cel_role_body(&short, "ledger", &srv(7, "192.0.2.5"));
    assert!(
        var(&b, "ttl_ok").ends_with(r#"<= duration("600s")"#),
        "{}",
        var(&b, "ttl_ok")
    );
    assert!(var(&b, "ttl_s").contains(r#""600s""#));
}

#[test]
fn te_listing_checksum_states_fail_closed() {
    let mut b = LogBuilder::new(KeyRing::standard("pb-enroll-plan"));
    b.push(
        EntryBody::ServerEnroll {
            server_id: "watcher".into(),
            ip: "192.0.2.10".into(),
            public_key: B64u::encode(&spki()),
        },
        &["engineer-1", "engineer-2"],
        T0 + 1,
    );
    let mut l = listing(&b);
    l["objects"][1]["checksum"] = json!("mismatch");
    assert!(read(&l, &b.trust_root()).is_err());
    let mut l = listing(&b);
    l["objects"][1]["checksum"] = json!("missing");
    let rep = read(&l, &b.trust_root()).unwrap();
    assert!(rep.enrolled_servers.is_empty());
}

#[test]
fn te_revoke_parked_beyond_a_gap_is_refused() {
    let mut b = LogBuilder::new(KeyRing::standard("pb-enroll-plan"));
    let k = spki();
    b.push(
        EntryBody::ServerEnroll {
            server_id: "watcher".into(),
            ip: "192.0.2.10".into(),
            public_key: B64u::encode(&k),
        },
        &["engineer-1", "engineer-2"],
        T0 + 1,
    );
    b.push(
        EntryBody::ServerRevoke {
            server_id: "nobody".into(),
        },
        &["engineer-1"],
        T0 + 2,
    );
    b.push(
        EntryBody::ServerRevoke {
            server_id: "watcher".into(),
        },
        &["engineer-1"],
        T0 + 3,
    );
    let mut l = listing(&b);
    l["objects"].as_array_mut().unwrap().remove(2); // key 3 missing: the log ends at key 2
    let r = read(&l, &b.trust_root());
    // A revoke parked beyond a gap is never silently skipped: the listing is refused.
    assert!(r.unwrap_err().contains("not read to its end"));
}

#[test]
fn cel_template_span_is_exactly_the_ttl_from_one_backdated_instant() {
    let b = cel_role_body(&cfg(), "ledger", &srv(7, "192.0.2.5"));
    // One instant, backdated 30 s; notAfter is that same instant + ttl, so the span is the ttl (<= max), never
    // ttl + 30 s (§71.33: peers refuse a span over 1 h).
    assert_eq!(var(&b, "nb"), r#"now - duration("30s")"#);
    let t = var(&b, "tmpl");
    assert!(t.contains("NotBefore: nb, NotAfter: nb + ttl_d,"), "{t}");
    assert!(
        !t.contains("now"),
        "template must not read `now` directly: {t}"
    );
    // CEL variables are evaluated in order: nb and ttl_d must come before tmpl.
    let names: Vec<&str> = b["cel_program"]["variables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["name"].as_str().unwrap())
        .collect();
    let pos = |n: &str| names.iter().position(|x| *x == n).unwrap();
    assert!(
        pos("nb") < pos("tmpl") && pos("ttl_d") < pos("tmpl"),
        "{names:?}"
    );
    // A ttl of a minute or less is refused: with the 30 s backdate it would be (nearly) expired at issue.
    assert!(
        var(&b, "ttl_ok").contains(r#"ttl_d > duration("60s")"#),
        "{}",
        var(&b, "ttl_ok")
    );
}
