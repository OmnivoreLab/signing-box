//! FORMATS §31.5: `Pcr0AllowList` v2 = §31.2's fields plus a REQUIRED `attestation_root_sha256`.
//! `parse_pcr0_allow_list_v2` is the one rule set (pb-ledger's Go port mirrors it). Every negative
//! asserts a refusal.
use pb_formats::releaselog::{
    parse_pcr0_allow_list_v2, Pcr0AllowList, Pcr0AllowListError, Pcr0AllowListV2,
    PCR0_ALLOW_LIST_V2,
};
use serde_json::{json, Value};

fn vector(name: &str) -> (String, Value) {
    let p = format!(
        "{}/vectors/releaselog.pcr0_allow_list_v2.{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    (
        v["canonical"].as_str().unwrap().to_string(),
        v["object"].clone(),
    )
}

/// Canonical bytes of an arbitrary JSON object (keys sorted, no whitespace), so a negative fails
/// for its own reason and not for being non-canonical.
fn canon(v: &Value) -> Vec<u8> {
    pb_formats::canonical::canonical_bytes(v).unwrap()
}

fn multi() -> Value {
    vector("multi").1
}

#[test]
fn spec_formats_31_5_v2_vectors_parse_and_carry_the_root() {
    for name in ["empty", "multi"] {
        let (canonical, obj) = vector(name);
        let l = parse_pcr0_allow_list_v2(canonical.as_bytes()).unwrap();
        assert_eq!(l.v, PCR0_ALLOW_LIST_V2, "{name}");
        assert!(l.attestation_root_sha256.is_valid(), "{name}");
        assert_eq!(serde_json::to_value(&l).unwrap(), obj, "{name}");
    }
}

#[test]
fn spec_formats_31_5_v2_without_the_root_is_refused() {
    let mut o = multi();
    o.as_object_mut().unwrap().remove("attestation_root_sha256");
    assert!(matches!(
        parse_pcr0_allow_list_v2(&canon(&o)),
        Err(Pcr0AllowListError::Parse(_))
    ));
    // serde alone refuses it too: the field has no default.
    assert!(serde_json::from_value::<Pcr0AllowListV2>(o).is_err());
}

#[test]
fn spec_formats_31_5_null_root_is_refused() {
    let mut o = multi();
    o["attestation_root_sha256"] = Value::Null;
    assert!(matches!(
        parse_pcr0_allow_list_v2(&canon(&o)),
        Err(Pcr0AllowListError::Parse(_))
    ));
}

#[test]
fn spec_formats_31_5_malformed_root_is_refused() {
    let good = multi()["attestation_root_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    for bad in [
        String::new(),
        good[..63].to_string(),
        format!("{good}0"),
        good.to_uppercase(),
        format!("{}g", &good[..63]),
    ] {
        let mut o = multi();
        o["attestation_root_sha256"] = json!(bad);
        assert!(
            matches!(
                parse_pcr0_allow_list_v2(&canon(&o)),
                Err(Pcr0AllowListError::BadHash("attestation_root_sha256"))
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn spec_formats_31_5_wrong_version_is_refused() {
    for v in [0, 1, 3] {
        let mut o = multi();
        o["v"] = json!(v);
        assert!(
            matches!(
                parse_pcr0_allow_list_v2(&canon(&o)),
                Err(Pcr0AllowListError::Version(x)) if x == v
            ),
            "v={v}"
        );
    }
}

#[test]
fn spec_formats_31_5_v1_list_is_not_a_v2_list() {
    // The published v1 vector (no root) parsed as v2: refused for the missing root.
    let p = format!(
        "{}/../pb-releaselog/vectors/releaselog.pcr0_allow_list.multi.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v1: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    assert!(parse_pcr0_allow_list_v2(v1["canonical"].as_str().unwrap().as_bytes()).is_err());
}

#[test]
fn spec_formats_31_5_v2_list_is_refused_by_a_v1_reader() {
    // A v1-only reader must not silently drop the root: v1's deny_unknown_fields refuses the field.
    let (canonical, _) = vector("multi");
    let e = pb_formats::canonical::from_slice_checked::<Pcr0AllowList>(canonical.as_bytes());
    assert!(e.is_err());
    assert!(format!("{:?}", e.unwrap_err()).contains("attestation_root_sha256"));
}

#[test]
fn spec_formats_31_5_unknown_field_is_refused() {
    let mut o = multi();
    o["extra"] = json!(1);
    assert!(matches!(
        parse_pcr0_allow_list_v2(&canon(&o)),
        Err(Pcr0AllowListError::Parse(_))
    ));
    let mut o = multi();
    o["entries"][0]["extra"] = json!(1);
    assert!(matches!(
        parse_pcr0_allow_list_v2(&canon(&o)),
        Err(Pcr0AllowListError::Parse(_))
    ));
}

#[test]
fn spec_formats_31_5_malformed_hashes_and_pcr0_are_refused() {
    for (field, want) in [("log_id", "log_id"), ("log_head_hash", "log_head_hash")] {
        let mut o = multi();
        o[field] = json!("ab");
        assert!(
            matches!(
                parse_pcr0_allow_list_v2(&canon(&o)),
                Err(Pcr0AllowListError::BadHash(n)) if n == want
            ),
            "{field}"
        );
    }
    for bad in ["5a".repeat(47), "5A".repeat(48), "5a".repeat(49)] {
        let mut o = multi();
        o["entries"][0]["pcr0"] = json!(bad);
        assert!(
            matches!(
                parse_pcr0_allow_list_v2(&canon(&o)),
                Err(Pcr0AllowListError::BadPcr0(0))
            ),
            "{bad}"
        );
    }
}

#[test]
fn spec_formats_31_5_unsorted_or_duplicate_entries_are_refused() {
    let mut o = multi();
    o["entries"].as_array_mut().unwrap().swap(0, 2);
    assert!(matches!(
        parse_pcr0_allow_list_v2(&canon(&o)),
        Err(Pcr0AllowListError::Unsorted)
    ));
    let mut o = multi();
    let first = o["entries"][0].clone();
    o["entries"].as_array_mut().unwrap().insert(0, first);
    assert!(matches!(
        parse_pcr0_allow_list_v2(&canon(&o)),
        Err(Pcr0AllowListError::Unsorted)
    ));
}

#[test]
fn spec_formats_31_5_non_canonical_bytes_are_refused() {
    let (canonical, obj) = vector("multi");
    let pretty = serde_json::to_vec_pretty(&obj).unwrap();
    assert!(matches!(
        parse_pcr0_allow_list_v2(&pretty),
        Err(Pcr0AllowListError::NotCanonical)
    ));
    let spaced = format!("{canonical} ");
    assert!(matches!(
        parse_pcr0_allow_list_v2(spaced.as_bytes()),
        Err(Pcr0AllowListError::NotCanonical)
    ));
}

#[test]
fn spec_formats_31_5_duplicate_key_and_garbage_are_refused() {
    let (canonical, _) = vector("empty");
    let dup = canonical.replacen("{", "{\"v\":2,", 1);
    assert!(matches!(
        parse_pcr0_allow_list_v2(dup.as_bytes()),
        Err(Pcr0AllowListError::Parse(_))
    ));
    for junk in [&b""[..], b"null", b"[]", b"{", b"not json"] {
        assert!(parse_pcr0_allow_list_v2(junk).is_err());
    }
}
