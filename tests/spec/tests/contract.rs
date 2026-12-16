//! level: contract
//! Contract-level spec tests: pb-formats types and encodings alone. These always run (plain
//! `cargo test`) and must be green on every branch.

use pb_formats::canonical::{canonical_bytes, canonical_hash, CanonicalError};
use pb_formats::*;
use pb_spec_tests::fixtures::mldsa::{self, MlDsaKey};
use pb_spec_tests::fixtures::recovery::{normalise, recovery_code_hash};
use pb_spec_tests::fixtures::rulebook::{default_rules, genesis, next, tenant_id};
use schemars::schema_for;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn pb_formats_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/pb-formats")
}

fn vector(name: &str) -> Value {
    let p = pb_formats_dir().join(format!("vectors/{name}.json"));
    serde_json::from_str(
        &std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())),
    )
    .expect("vector json")
}

fn vector_object<T: serde::de::DeserializeOwned>(name: &str) -> T {
    serde_json::from_value(vector(name)["object"].clone())
        .unwrap_or_else(|e| panic!("vector {name}: {e}"))
}

fn canon(v: &impl serde::Serialize) -> String {
    String::from_utf8(canonical_bytes(v).expect("canonical")).expect("utf8")
}

// covers: SPEC-FMT-1
#[test]
fn canonical_sorts_keys_by_utf16_code_units() {
    // U+10000 is the surrogate pair D800 DC00 in UTF-16, so it sorts before U+E000 (UTF-8 order is the reverse).
    let v = json!({"\u{e000}": 1, "\u{10000}": 2, "b": 3, "a": 4, "B": 5, "aa": 6});
    assert_eq!(
        canon(&v),
        "{\"B\":5,\"a\":4,\"aa\":6,\"b\":3,\"\u{10000}\":2,\"\u{e000}\":1}"
    );
}

// covers: SPEC-FMT-1
#[test]
fn canonical_has_no_whitespace_and_refuses_floats() {
    let v = json!({"a": [1, {"c": null, "b": true}], "d": "x y"});
    assert_eq!(canon(&v), r#"{"a":[1,{"b":true,"c":null}],"d":"x y"}"#);
    for f in [json!({"x": 1.5}), json!([0.1]), json!({"n": {"m": 1e3}})] {
        assert!(
            matches!(canonical_bytes(&f), Err(CanonicalError::Float)),
            "{f}"
        );
    }
    // F§1 (v0.27): integers within ±(2^53 - 1) only, so TypeScript and Go JCS (IEEE doubles) give the
    // same bytes; anything beyond is refused.
    assert_eq!(
        canon(&json!({"max": 9007199254740991i64, "min": -9007199254740991i64})),
        r#"{"max":9007199254740991,"min":-9007199254740991}"#
    );
    for big in [
        json!({"n": 9007199254740992i64}),
        json!({"n": -9007199254740992i64}),
        json!([-9007199254740993i64]),
        json!({"n": {"m": u64::MAX}}),
    ] {
        assert!(
            matches!(
                canonical_bytes(&big),
                Err(CanonicalError::IntegerOutOfRange)
            ),
            "{big}"
        );
    }
}

// covers: SPEC-FMT-1
#[test]
fn canonical_string_escaping_matches_serde_json() {
    for s in [
        "quote\"back\\slash",
        "ctl\u{1}\u{1f}",
        "tab\tnl\n",
        "unicode é ✓ 𐀀",
        "</script>",
    ] {
        let c = canon(&json!({ "k": s }));
        assert_eq!(
            c,
            format!("{{\"k\":{}}}", serde_json::to_string(s).unwrap()),
            "{s:?}"
        );
    }
}

// covers: SPEC-FMT-2
#[test]
fn rust_reproduces_every_pb_formats_vector() {
    fn check<T: serde::de::DeserializeOwned + serde::Serialize>(name: &str) {
        let v = vector(name);
        let obj: T =
            serde_json::from_value(v["object"].clone()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            canon(&obj),
            v["canonical"].as_str().unwrap(),
            "{name} canonical bytes"
        );
        assert_eq!(
            canonical_hash(&obj).unwrap().0,
            v["sha256"].as_str().unwrap(),
            "{name} sha256"
        );
        assert_eq!(
            Hash32::of(v["canonical"].as_str().unwrap().as_bytes()).0,
            v["sha256"].as_str().unwrap(),
            "{name}: sha256 is over the canonical bytes"
        );
    }
    let mut checked = 0;
    for entry in std::fs::read_dir(pb_formats_dir().join("vectors")).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        let Some(name) = name.strip_suffix(".json") else {
            continue;
        };
        if name.ends_with(".signed") {
            continue; // signed vectors: see signed_box_record_vector_verifies_with_an_independent_ml_dsa
        }
        if name.starts_with("releaselog.pcr0_allow_list_v2.") {
            check::<releaselog::Pcr0AllowListV2>(name); // FORMATS §31.5
            checked += 1;
            continue;
        }
        match name.split('.').next().unwrap() {
            "statement" => check::<statement::Statement>(name),
            "rulebook" => check::<rulebook::RuleBook>(name),
            "releaselog" => check::<releaselog::LogEntry>(name),
            "record" => check::<record::BoxRecord>(name),
            "order" => check::<order::OrderRequest>(name),
            other => {
                eprintln!("vector {name}: no type mapping for prefix {other:?} (pb-formats' own test covers it)");
                continue;
            }
        }
        checked += 1;
    }
    assert!(
        checked >= 6,
        "expected the contracts-v0 vectors, checked {checked}"
    );
}

// covers: SPEC-FMT-3
#[test]
fn decimals_are_strings_and_times_are_integer_millis() {
    for ok in ["0", "64000", "0.01", "-3.5", "50000.00000001"] {
        assert!(Decimal(ok.into()).is_valid(), "{ok}");
    }
    for bad in [
        "", ".5", "1.", "1e5", "1,5", "+1", " 1", "0x10", "NaN", "--1",
    ] {
        assert!(!Decimal(bad.into()).is_valid(), "{bad}");
    }
    let o: Value = vector("order.request")["object"].clone();
    assert!(
        o["qty"].is_string() && o["price"].is_string(),
        "decimals serialise as JSON strings"
    );
    let s: Value = vector("statement.connect_key")["object"].clone();
    assert!(
        s["issued_at"].is_i64(),
        "times are integer Unix milliseconds"
    );
    assert!(serde_json::from_value::<order::OrderRequest>(json!({"qty": 0.01})).is_err());
}

// covers: SPEC-FMT-4
#[test]
fn binary_is_base64url_unpadded_and_hashes_are_lowercase_hex() {
    assert_eq!(B64u::encode(&[0xfb, 0xff]).0, "-_8");
    assert_eq!(B64u::encode(&[0u8; 16]).0, "AAAAAAAAAAAAAAAAAAAAAA");
    assert!(
        B64u("AAAAAAAAAAAAAAAAAAAAAA==".into()).decode().is_err(),
        "padding refused"
    );
    assert!(
        B64u("+/8".into()).decode().is_err(),
        "standard alphabet refused"
    );
    let h = Hash32::of(b"x");
    assert!(h.is_valid() && h.0.len() == 64);
    assert!(!Hash32(h.0.to_uppercase()).is_valid());
    assert!(!Hash32(h.0[..63].into()).is_valid());
    let rec: record::BoxRecord = vector_object("record.kms_call.unsigned");
    assert_eq!(rec.box_pcr0.len(), 96);
    assert!(rec
        .box_pcr0
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
}

// covers: SPEC-FMT-5
#[test]
fn stored_and_signed_objects_carry_v() {
    // Top-level objects that are signed, stored or sent as requests carry `v`. Wrappers whose payload
    // carries it (SignedStatement → statement.v, RuleBookFile → rulebook.v), the outcome enums and
    // the W3C-shaped WellKnownWebauthn are checked through their payloads.
    let with_v = [
        (
            "Statement",
            serde_json::to_value(schema_for!(statement::Statement)).unwrap(),
        ),
        (
            "IdentityRecord",
            serde_json::to_value(schema_for!(identity::IdentityRecord)).unwrap(),
        ),
        (
            "IdentityRegistration",
            serde_json::to_value(schema_for!(identity::IdentityRegistration)).unwrap(),
        ),
        (
            "RecoveryRequest",
            serde_json::to_value(schema_for!(identity::RecoveryRequest)).unwrap(),
        ),
        (
            "KeyRecord",
            serde_json::to_value(schema_for!(keys::KeyRecord)).unwrap(),
        ),
        (
            "RuleBook",
            serde_json::to_value(schema_for!(rulebook::RuleBook)).unwrap(),
        ),
        (
            "LogEntry",
            serde_json::to_value(schema_for!(releaselog::LogEntry)).unwrap(),
        ),
        (
            "BoxRecord",
            serde_json::to_value(schema_for!(record::BoxRecord)).unwrap(),
        ),
        (
            "OrderRequest",
            serde_json::to_value(schema_for!(order::OrderRequest)).unwrap(),
        ),
        (
            "OrderResponse",
            serde_json::to_value(schema_for!(order::OrderResponse)).unwrap(),
        ),
        (
            "EncryptedObject",
            serde_json::to_value(schema_for!(envelope::EncryptedObject)).unwrap(),
        ),
        (
            "SubmitStatement",
            serde_json::to_value(schema_for!(api::SubmitStatement)).unwrap(),
        ),
        (
            "RegistrationChallengeRequest",
            serde_json::to_value(schema_for!(api::RegistrationChallengeRequest)).unwrap(),
        ),
        (
            "RegistrationChallenge",
            serde_json::to_value(schema_for!(api::RegistrationChallenge)).unwrap(),
        ),
        (
            "ApiError",
            serde_json::to_value(schema_for!(api::ApiError)).unwrap(),
        ),
        (
            "AttestationResponse",
            serde_json::to_value(schema_for!(attestation::AttestationResponse)).unwrap(),
        ),
    ];
    for (name, s) in with_v {
        let required: Vec<&str> = s["required"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        assert!(required.contains(&"v"), "{name} must require `v`");
    }
    assert_eq!(FORMAT_VERSION, 1);
}

// covers: SPEC-FMT-6
#[test]
fn identifier_derivations() {
    // TenantId = canonical hash of rule book version 1 (and only of version 1).
    let v1: rulebook::RuleBook = vector_object("rulebook.v1");
    let tid = v1.tenant_id_if_genesis().unwrap().unwrap();
    assert_eq!(tid, canonical_hash(&v1).unwrap());
    let v2 = next(&v1, &tid, v1.issued_at + 1);
    assert!(
        v2.tenant_id_if_genesis().is_none(),
        "only version 1 derives the tenant id"
    );
    let mut bad_v1 = v1.clone();
    bad_v1.tenant = Some(tid.clone());
    assert!(
        bad_v1.tenant_id_if_genesis().is_none(),
        "a v1 that names a tenant derives nothing"
    );
    // KeyRef = SHA-256 of the KMS key ARN (UTF-8): the vectors use the example ARN.
    let req: order::OrderRequest = vector_object("order.request");
    assert_eq!(
        req.key_ref,
        Hash32::of(b"arn:aws:kms:eu-central-1:111122223333:key/EXAMPLE")
    );
    // record_key_id = SHA-256 of the raw ML-DSA-65 public key.
    let pk = MlDsaKey::from_label("record").public_key();
    assert_eq!(pk.len(), mldsa::PUBLIC_KEY_LEN);
    assert!(Hash32::of(&pk).is_valid());
}

// covers: SPEC-FMT-8
#[test]
fn json_schemas_match_the_rust_types() {
    let expected: Vec<(&str, Value)> = vec![
        (
            "statement.SignedStatement",
            serde_json::to_value(schema_for!(statement::SignedStatement)).unwrap(),
        ),
        (
            "identity.IdentityRecord",
            serde_json::to_value(schema_for!(identity::IdentityRecord)).unwrap(),
        ),
        (
            "identity.IdentityRecordFile",
            serde_json::to_value(schema_for!(identity::IdentityRecordFile)).unwrap(),
        ),
        (
            "identity.IdentityRegistration",
            serde_json::to_value(schema_for!(identity::IdentityRegistration)).unwrap(),
        ),
        (
            "identity.RecoveryRequest",
            serde_json::to_value(schema_for!(identity::RecoveryRequest)).unwrap(),
        ),
        (
            "keys.KeyRecord",
            serde_json::to_value(schema_for!(keys::KeyRecord)).unwrap(),
        ),
        (
            "keys.KeyRecordFile",
            serde_json::to_value(schema_for!(keys::KeyRecordFile)).unwrap(),
        ),
        (
            "rulebook.RuleBookFile",
            serde_json::to_value(schema_for!(rulebook::RuleBookFile)).unwrap(),
        ),
        (
            "rulebook.EnforcedVersion",
            serde_json::to_value(schema_for!(rulebook::EnforcedVersion)).unwrap(),
        ),
        (
            "releaselog.LogEntry",
            serde_json::to_value(schema_for!(releaselog::LogEntry)).unwrap(),
        ),
        (
            "record.BoxRecord",
            serde_json::to_value(schema_for!(record::BoxRecord)).unwrap(),
        ),
        (
            "order.OrderRequest",
            serde_json::to_value(schema_for!(order::OrderRequest)).unwrap(),
        ),
        (
            "order.OrderResponse",
            serde_json::to_value(schema_for!(order::OrderResponse)).unwrap(),
        ),
        (
            "envelope.EncryptedObject",
            serde_json::to_value(schema_for!(envelope::EncryptedObject)).unwrap(),
        ),
        (
            "api.SubmitStatement",
            serde_json::to_value(schema_for!(api::SubmitStatement)).unwrap(),
        ),
        (
            "api.StatementOutcome",
            serde_json::to_value(schema_for!(api::StatementOutcome)).unwrap(),
        ),
        (
            "api.RegistrationChallenge",
            serde_json::to_value(schema_for!(api::RegistrationChallenge)).unwrap(),
        ),
        (
            "api.RegistrationOutcome",
            serde_json::to_value(schema_for!(api::RegistrationOutcome)).unwrap(),
        ),
        (
            "api.RuleBookOutcome",
            serde_json::to_value(schema_for!(api::RuleBookOutcome)).unwrap(),
        ),
        (
            "api.WellKnownWebauthn",
            serde_json::to_value(schema_for!(api::WellKnownWebauthn)).unwrap(),
        ),
        (
            "api.KeysHostsResponse",
            serde_json::to_value(schema_for!(api::KeysHostsResponse)).unwrap(),
        ),
        (
            "api.ApiError",
            serde_json::to_value(schema_for!(api::ApiError)).unwrap(),
        ),
        (
            "attestation.AttestationResponse",
            serde_json::to_value(schema_for!(attestation::AttestationResponse)).unwrap(),
        ),
        (
            "releaselog.Pcr0AllowListV2",
            serde_json::to_value(schema_for!(releaselog::Pcr0AllowListV2)).unwrap(),
        ),
    ];
    let mapped: Vec<String> = expected
        .iter()
        .map(|(n, _)| format!("{n}.schema.json"))
        .collect();
    for e in std::fs::read_dir(pb_formats_dir().join("schemas")).unwrap() {
        let f = e.unwrap().file_name().into_string().unwrap();
        if !mapped.contains(&f) {
            eprintln!(
                "schema {f}: not mapped in this test yet (pb-formats' own test still covers it)"
            );
        }
    }
    for (name, want) in expected {
        let p = pb_formats_dir().join(format!("schemas/{name}.schema.json"));
        let got: Value = serde_json::from_str(
            &std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())),
        )
        .unwrap();
        assert_eq!(
            got, want,
            "{name}: committed schema differs from the Rust type (regenerate with dump-schemas)"
        );
    }
}

fn all_schema_property_names() -> Vec<(String, String)> {
    fn walk(file: &str, v: &Value, out: &mut Vec<(String, String)>) {
        match v {
            Value::Object(m) => {
                if let Some(Value::Object(props)) = m.get("properties") {
                    out.extend(props.keys().map(|k| (file.to_string(), k.clone())));
                }
                m.values().for_each(|x| walk(file, x, out));
            }
            Value::Array(a) => a.iter().for_each(|x| walk(file, x, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    for e in std::fs::read_dir(pb_formats_dir().join("schemas")).unwrap() {
        let p = e.unwrap().path();
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        walk(&p.file_name().unwrap().to_string_lossy(), &v, &mut out);
    }
    out
}

// covers: SPEC-PK-2
#[test]
fn no_contract_type_has_a_personal_data_field() {
    const PERSONAL: &[&str] = &[
        "email",
        "e_mail",
        "user_id",
        "userid",
        "username",
        "user_name",
        "phone",
        "full_name",
        "first_name",
        "last_name",
        "display_name",
        "caphub_user",
        "caphub_user_id",
        "address",
        "birth_date",
    ];
    let props = all_schema_property_names();
    assert!(props.len() > 50, "schemas parsed");
    for (file, p) in &props {
        assert!(
            !PERSONAL.contains(&p.to_ascii_lowercase().as_str()),
            "{file}: field `{p}` would hold personal data"
        );
    }
    // The only `*name` fields: the tenant's own signed display name (encrypted with the rule book,
    // F§12) and the image name of a release.
    let names: Vec<&str> = props
        .iter()
        .map(|(_, p)| p.as_str())
        .filter(|p| p.contains("name"))
        .collect();
    assert!(
        names.iter().all(|n| *n == "tenant_name" || *n == "name"),
        "{names:?}"
    );
}

// covers: SPEC-FMT-10, SPEC-KEY-2, SPEC-KEY-16
#[test]
fn pasted_secret_lives_only_in_submit_statement_and_is_redacted() {
    let secret = "S3CR3T-EXCHANGE-KEY-not-real";
    let pp = "pass-PHRASE-not-real";
    let p = api::PastedSecret {
        secret: secret.into(),
        passphrase: Some(pp.into()),
    };
    let st: statement::Statement = vector_object("statement.connect_key");
    let ss = statement::SignedStatement {
        statement: st,
        assertion: statement::WebAuthnAssertion {
            credential_id: B64u::encode(b"c"),
            authenticator_data: B64u::encode(b"a"),
            client_data_json: B64u::encode(b"{}"),
            signature: B64u::encode(b"s"),
            user_handle: None,
        },
    };
    let sub = api::SubmitStatement {
        v: FORMAT_VERSION,
        signed: ss.clone(),
        pasted: Some(p),
        co_signature: None,
        rulebook: None,
    };
    let dbg = format!("{sub:?}");
    assert!(
        !dbg.contains(secret) && !dbg.contains(pp),
        "Debug output must redact the pasted secret"
    );
    let signed_bytes = String::from_utf8(canonical_bytes(&ss).unwrap()).unwrap();
    assert!(!signed_bytes.contains(secret));
    // No statement body, record or stored type has a field that could carry it in clear. The rule is
    // typed, not name-based:
    // - `pasted` (and the `secret` / `passphrase` inside it) only in api.SubmitStatement's PastedSecret,
    //   whose Debug is redacted (checked above);
    // - elsewhere `passphrase` only as a sealed envelope: its schema is exactly a `$ref` to
    //   SealedPassphrase (or `Option` of it), i.e. ciphertext only the box can open (F§42.1);
    // - `password`, `api_secret`, `private_key`, and `secret` outside PastedSecret: never.
    let violations = clear_secret_fields();
    assert!(
        violations.is_empty(),
        "fields that could carry a secret in clear: {violations:?}"
    );
}

/// (file, definition path, property) for every property that could carry a secret in clear.
fn clear_secret_fields() -> Vec<String> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(pb_formats_dir().join("schemas")).unwrap() {
        let p = e.unwrap().path();
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        out.extend(clear_secret_fields_in(
            &p.file_name().unwrap().to_string_lossy(),
            &v,
        ));
    }
    out
}

fn clear_secret_fields_in(file: &str, schema: &Value) -> Vec<String> {
    fn is_sealed_passphrase(schema: &Value) -> bool {
        let is_ref = |v: &Value| {
            v.get("$ref")
                .and_then(Value::as_str)
                .is_some_and(|r| r.ends_with("/SealedPassphrase"))
        };
        let only = |v: &Value, keys: &[&str]| {
            v.as_object()
                .is_some_and(|m| m.keys().all(|k| keys.contains(&k.as_str())))
        };
        if is_ref(schema) && only(schema, &["$ref", "description"]) {
            return true;
        }
        // Option<SealedPassphrase>: anyOf [ {$ref}, {type: null} ].
        let Some(any) = schema.get("anyOf").and_then(Value::as_array) else {
            return false;
        };
        only(schema, &["anyOf", "description"])
            && any.len() == 2
            && any.iter().any(|v| is_ref(v) && only(v, &["$ref"]))
            && any
                .iter()
                .any(|v| v.get("type") == Some(&Value::from("null")) && only(v, &["type"]))
    }
    fn walk(file: &str, path: &str, v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if let Some(Value::Object(props)) = m.get("properties") {
                    for (name, schema) in props {
                        const SUBMIT: &str = "api.SubmitStatement.schema.json";
                        // Exactly SubmitStatement's PastedSecret definition, nothing named like it.
                        let in_pasted = file == SUBMIT && path == "/definitions/PastedSecret";
                        let words: Vec<&str> = name.split('_').collect();
                        let has = |w: &str| words.contains(&w);
                        let bad = match name.as_str() {
                            "pasted" => !(file == SUBMIT && path.is_empty()),
                            "secret" => !in_pasted,
                            "passphrase" => !in_pasted && !is_sealed_passphrase(schema),
                            _ => {
                                ["secret", "password", "passphrase", "mnemonic", "seed"]
                                    .iter()
                                    .any(|w| has(w))
                                    || (has("private") && has("key"))
                            }
                        };
                        if bad {
                            out.push(format!("{file} {path}.{name}"));
                        }
                    }
                }
                for (k, x) in m {
                    let p = if path.ends_with("definitions") {
                        format!("{path}/{k}")
                    } else if k == "definitions" {
                        format!("{path}/definitions")
                    } else {
                        path.to_string()
                    };
                    walk(file, &p, x, out);
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(file, path, x, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(file, "", schema, &mut out);
    out
}

// covers: SUITE
#[test]
fn the_clear_secret_field_rule_is_typed_not_name_based() {
    // Self-check of clear_secret_fields' predicate on hand-made schemas.
    let sealed = json!({ "anyOf": [{ "$ref": "#/definitions/SealedPassphrase" }, { "type": "null" }], "description": "sealed" });
    let clear = json!({ "type": ["string", "null"] });
    let smuggled =
        json!({ "anyOf": [{ "$ref": "#/definitions/SealedPassphrase" }, { "type": "string" }] });
    let key_record = |p: &Value| json!({ "properties": { "passphrase": p } });
    assert!(
        clear_secret_fields_in("keys.KeyRecord.schema.json", &key_record(&sealed)).is_empty(),
        "a sealed passphrase is allowed"
    );
    assert_eq!(
        clear_secret_fields_in("keys.KeyRecord.schema.json", &key_record(&clear)).len(),
        1,
        "a clear passphrase is not"
    );
    assert_eq!(
        clear_secret_fields_in("keys.KeyRecord.schema.json", &key_record(&smuggled)).len(),
        1,
        "sealed-or-string is not sealed"
    );
    let submit = json!({
        "properties": { "pasted": { "$ref": "#/definitions/PastedSecret" } },
        "definitions": { "PastedSecret": { "properties": { "secret": clear, "passphrase": clear } } }
    });
    assert!(
        clear_secret_fields_in("api.SubmitStatement.schema.json", &submit).is_empty(),
        "the redacted PastedSecret may carry them"
    );
    assert_eq!(
        clear_secret_fields_in("record.BoxRecord.schema.json", &submit).len(),
        3,
        "the same shape anywhere else may not"
    );
    let other = json!({ "properties": { "password": clear }, "definitions": { "X": { "properties": { "secret": clear } } } });
    assert_eq!(
        clear_secret_fields_in("api.SubmitStatement.schema.json", &other).len(),
        2,
        "password never; secret only inside PastedSecret"
    );
    let lookalike =
        json!({ "definitions": { "NotPastedSecret": { "properties": { "secret": clear } } } });
    assert_eq!(
        clear_secret_fields_in("api.SubmitStatement.schema.json", &lookalike).len(),
        1,
        "only PastedSecret itself, not a definition named like it"
    );
    let shaped = json!({ "properties": { "client_secret": clear, "seed": clear, "signing_private_key": clear, "seq": clear, "key_ref": clear } });
    assert_eq!(
        clear_secret_fields_in("keys.KeyRecord.schema.json", &shaped).len(),
        3,
        "secret-shaped names, not every name with `key` in it"
    );
}

// covers: SPEC-FMT-11
#[test]
fn rule_book_hashes_are_over_the_plaintext_rule_book() {
    let v1: rulebook::RuleBook = vector_object("rulebook.v1");
    let file = rulebook::RuleBookFile {
        rulebook: v1.clone(),
        approvals: vec![],
        box_signature: None,
    };
    let tid = tenant_id(&v1);
    assert_eq!(tid, v1.hash().unwrap());
    assert_ne!(
        tid,
        canonical_hash(&file).unwrap(),
        "tenant id is over the RuleBook, not the RuleBookFile"
    );
    let v2 = next(&v1, &tid, v1.issued_at + 1);
    assert_eq!(
        v2.prev_hash,
        Some(v1.hash().unwrap()),
        "prev_hash is over the plaintext previous RuleBook"
    );
    let ctx = envelope::EncryptionContext {
        kind: "rulebook".into(),
        tenant: tid.clone(),
        seq: 2,
    };
    assert_eq!(
        canon(&ctx),
        format!(
            "{{\"kind\":\"rulebook\",\"seq\":2,\"tenant\":\"{}\"}}",
            tid.0
        ),
        "AAD = canonical EncryptionContext"
    );
}

// covers: SPEC-FMT-12
#[test]
fn unknown_fields_are_refused_everywhere() {
    fn refuses<T: serde::de::DeserializeOwned + serde::Serialize + std::fmt::Debug>(
        what: &str,
        obj: &T,
        paths: &[&[&str]],
    ) {
        let base = serde_json::to_value(obj).unwrap();
        assert!(
            serde_json::from_value::<T>(base.clone()).is_ok(),
            "{what}: baseline parses"
        );
        for path in paths {
            let mut v = base.clone();
            let mut cur = &mut v;
            for k in *path {
                cur = cur.get_mut(*k).unwrap_or_else(|| panic!("{what}: no {k}"));
            }
            cur.as_object_mut()
                .unwrap()
                .insert("x_smuggled".into(), json!("1"));
            assert!(
                serde_json::from_value::<T>(v).is_err(),
                "{what}: extra field at {path:?} must be refused"
            );
        }
    }
    let st: statement::Statement = vector_object("statement.connect_key");
    refuses("Statement", &st, &[&[], &["body"]]);
    let rb: rulebook::RuleBook = vector_object("rulebook.v1");
    refuses("RuleBook", &rb, &[&[], &["defaults"], &["approvers"]]);
    refuses(
        "RuleBookFile",
        &rulebook::RuleBookFile {
            rulebook: rb,
            approvals: vec![],
            box_signature: None,
        },
        &[&[], &["rulebook"]],
    );
    let le: releaselog::LogEntry = vector_object("releaselog.off_switch");
    refuses("LogEntry", &le, &[&[], &["body"], &["body", "scope"]]);
    let rec: record::BoxRecord = vector_object("record.kms_call.unsigned");
    refuses("BoxRecord", &rec, &[&[], &["body"]]);
    let req: order::OrderRequest = vector_object("order.request");
    refuses("OrderRequest", &req, &[&[]]);
    let reg = identity::IdentityRegistration {
        v: 1,
        keys_host: "k".into(),
        challenge: B64u::encode(b"c"),
        credential_id: B64u::encode(b"i"),
        attestation_object: B64u::encode(b"a"),
        client_data_json: B64u::encode(b"{}"),
        recovery_code_hash: Hash32::of(b"r"),
        possession: None,
        recovers: None,
    };
    refuses("IdentityRegistration", &reg, &[&[]]);
    refuses(
        "RecoveryRequest",
        &identity::RecoveryRequest {
            v: 1,
            identity: Hash32::of(b"i"),
            recovery_code: identity::RecoveryCode("c".into()),
            new_registration: reg,
        },
        &[&[], &["new_registration"]],
    );
    let ir = identity::IdentityRecord {
        v: 1,
        identity: Hash32::of(b"i"),
        seq: 1,
        prev_hash: None,
        keys_host: "k".into(),
        credentials: vec![],
        recovery_code_hash: Hash32::of(b"r"),
        cause: Hash32::of(b"c"),
        at: 0,
    };
    refuses("IdentityRecord", &ir, &[&[]]);
}

// covers: SPEC-RB-1
#[test]
fn rule_book_holds_every_limit_the_spec_names() {
    let rb = genesis("keys.example.test", &[Hash32::of(b"approver")], 1, 0);
    let v = serde_json::to_value(&rb).unwrap();
    for k in [
        "approvers",
        "accept_fast_lane",
        "keys_host",
        "defaults",
        "accounts",
        "tenant_name",
        "version",
        "prev_hash",
        "tenant",
    ] {
        assert!(v.get(k).is_some(), "rule book field {k}");
    }
    assert!(
        v["approvers"].get("threshold").is_some() && v["approvers"].get("identities").is_some()
    );
    let r = serde_json::to_value(default_rules()).unwrap();
    for k in [
        "markets",
        "max_order_notional_usd",
        "max_leverage",
        "daily_turnover_usd",
        "price_band_bps",
    ] {
        assert!(r.get(k).is_some(), "account rule {k}");
    }
}

// covers: SPEC-TLS-9, SPEC-LED-6
#[test]
fn box_record_ml_dsa_signature_covers_every_field_but_sig() {
    let key = MlDsaKey::from_label("box record key");
    let mut rec: record::BoxRecord = vector_object("record.kms_call.unsigned");
    rec.record_key_id = Hash32::of(&key.public_key());
    rec.sig = B64u::encode(&key.sign(&rec.signing_bytes().unwrap()));
    let sig = rec.sig.decode().unwrap();
    assert_eq!(sig.len(), mldsa::SIGNATURE_LEN);
    assert!(
        mldsa::verify(&key.public_key(), &rec.signing_bytes().unwrap(), &sig),
        "signing bytes clear `sig`, so a signed record re-verifies"
    );
    let mut tampered = rec.clone();
    tampered.seq += 1;
    assert!(
        !mldsa::verify(&key.public_key(), &tampered.signing_bytes().unwrap(), &sig),
        "seq is signed"
    );
    let mut tampered = rec.clone();
    tampered.boot_id = B64u::encode(&[0u8; 16]);
    assert!(
        !mldsa::verify(&key.public_key(), &tampered.signing_bytes().unwrap(), &sig),
        "boot_id is signed"
    );
    let ctx_sig = key.sign_with_context(&rec.signing_bytes().unwrap(), b"pb");
    assert!(
        !mldsa::verify(&key.public_key(), &rec.signing_bytes().unwrap(), &ctx_sig),
        "a non-empty context does not verify"
    );
    assert_ne!(
        rec.hash().unwrap(),
        Hash32::of(&rec.signing_bytes().unwrap()),
        "record hash includes the signature"
    );
}

// covers: SPEC-TLS-9, SPEC-LED-6, SPEC-FMT-2
#[test]
fn signed_box_record_vector_verifies_with_an_independent_ml_dsa() {
    // The vector is signed by the box-side implementation; RustCrypto ml-dsa (this suite) must verify it.
    let v = vector("record.kms_call.signed");
    let rec: record::BoxRecord = serde_json::from_value(v["object"].clone()).unwrap();
    assert_eq!(canon(&rec), v["canonical"].as_str().unwrap());
    assert_eq!(rec.hash().unwrap().0, v["record_hash"].as_str().unwrap());
    assert_eq!(
        String::from_utf8(rec.signing_bytes().unwrap()).unwrap(),
        v["signing_bytes"].as_str().unwrap()
    );
    // F§61.8: the vector holds public values only; its test seed is SHA-256 of a fixed label in
    // box-records' make_signed_vector example, derived here independently.
    let seed: [u8; 32] = {
        use sha2::{Digest, Sha256};
        Sha256::digest(b"caphub box-records test vector record key").into()
    };
    assert!(
        v.get("seed_hex").is_none(),
        "no seed in a committed vector (F§61.8)"
    );
    let pk = mldsa::public_key_from_seed(&seed);
    assert_eq!(
        rec.record_key_id,
        Hash32::of(&pk),
        "record_key_id = SHA-256(public key from the seed)"
    );
    let sig = rec.sig.decode().unwrap();
    assert!(
        mldsa::verify(&pk, &rec.signing_bytes().unwrap(), &sig),
        "box-side ML-DSA-65 signature verifies here"
    );
    assert!(
        rec.box_pcr0.bytes().any(|b| b != b'0'),
        "PCR0 is not all zeros"
    );
    let tampered: record::BoxRecord = serde_json::from_value(v["tampered_object"].clone()).unwrap();
    assert_eq!(v["tampered_expect"], "bad_signature");
    assert!(
        !mldsa::verify(
            &pk,
            &tampered.signing_bytes().unwrap(),
            &tampered.sig.decode().unwrap()
        ),
        "tampered record must not verify"
    );
}

// covers: SPEC-REL-8, SPEC-REL-10
#[test]
fn log_entry_signing_bytes_exclude_signatures_and_hash_includes_them() {
    let e: releaselog::LogEntry = vector_object("releaselog.off_switch");
    let signing = String::from_utf8(e.signing_bytes().unwrap()).unwrap();
    assert_eq!(
        signing,
        vector("releaselog.off_switch.signing_input")["canonical"]
            .as_str()
            .unwrap()
    );
    assert_eq!(
        e.hash().unwrap(),
        Hash32::of(&canonical_bytes(&e).unwrap()),
        "prev_hash of the next entry = SHA-256 of these stored bytes"
    );
    let mut other_sig = e.clone();
    other_sig.signatures[0].sig = B64u::encode(b"different");
    assert_eq!(
        other_sig.signing_bytes().unwrap(),
        e.signing_bytes().unwrap()
    );
    assert_ne!(
        other_sig.hash().unwrap(),
        e.hash().unwrap(),
        "the chain hash covers the signatures"
    );
}

// covers: SPEC-TLS-10
#[test]
fn hashes_are_sha256() {
    assert_eq!(
        Hash32::of(b"abc").0,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        Hash32::of(b"").0,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

// covers: SPEC-PK-25
#[test]
fn recovery_code_normalisation_vector() {
    // Cross-implementation vector (keys-ui and keys-passkeys must reproduce it): tests/spec/vectors/recovery_code.json
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/recovery_code.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    let want = v["normalised_sha256"].as_str().unwrap();
    let norm = v["normalised"].as_str().unwrap();
    assert_eq!(norm.len(), 26);
    assert_eq!(Hash32::of(norm.as_bytes()).0, want);
    for input in v["equivalent_inputs"].as_array().unwrap() {
        let input = input.as_str().unwrap();
        assert_eq!(normalise(input), norm, "{input:?}");
        assert_eq!(recovery_code_hash(input).0, want, "{input:?}");
    }
    for input in v["different_inputs"].as_array().unwrap() {
        assert_ne!(
            recovery_code_hash(input.as_str().unwrap()).0,
            want,
            "{input}"
        );
    }
}

// covers: SPEC-PK-26
#[test]
fn live_recovery_code_never_prints() {
    let code = "abcde-fghjk-mnpqr-stvwx-yz012-3";
    let req = identity::RecoveryRequest {
        v: FORMAT_VERSION,
        identity: Hash32::of(b"i"),
        recovery_code: identity::RecoveryCode(code.into()),
        new_registration: identity::IdentityRegistration {
            v: FORMAT_VERSION,
            keys_host: "keys.example.test".into(),
            challenge: B64u::encode(&[1u8; 32]),
            credential_id: B64u::encode(b"cred"),
            attestation_object: B64u::encode(b"a"),
            client_data_json: B64u::encode(b"{}"),
            recovery_code_hash: Hash32::of(b"next"),
            possession: None,
            recovers: Some(Hash32::of(b"i")),
        },
    };
    let shown = format!("{req:?}");
    assert!(
        !shown.contains(code) && !shown.contains("abcde"),
        "Debug must redact the live recovery code: {shown}"
    );
}

// covers: SPEC-BOX-26, SPEC-BOX-19
#[test]
fn shared_attestation_vectors_cover_accepts_and_every_refusal_class() {
    let p = pb_formats_dir().join("vectors/attestation.vectors.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    let accept = cases.iter().filter(|c| c["expect"] == "accept").count();
    assert!(
        accept >= 1 && cases.len() > accept,
        "both accept and refuse cases"
    );
    for c in cases {
        assert_eq!(
            c["check_time"], "document_timestamp",
            "{}: judged at the document's own time (F§25.2)",
            c["name"]
        );
        assert!(B64u(c["document_b64u"].as_str().unwrap().into())
            .decode()
            .is_ok());
        assert!(B64u(c["root_der_b64u"].as_str().unwrap().into())
            .decode()
            .is_ok());
    }
    let names: Vec<&str> = cases.iter().map(|c| c["name"].as_str().unwrap()).collect();
    for must in [
        "wrong_root",
        "bad_signature",
        "zero_pcr0",
        "expired_at_timestamp",
    ] {
        assert!(names.contains(&must), "the shared vectors refuse {must}");
    }
}

// covers: SPEC-LED-15
#[test]
fn no_box_record_field_name_trips_the_ledgers_secret_filter() {
    use pb_spec_tests::fixtures::ledger_names::{secret_name, valid_key};
    // Every field name reachable from the BoxRecord schema (all RecordBody kinds and everything they
    // contain), plus every key of the committed record vectors as serialised.
    let schema: Value = serde_json::from_str(
        &std::fs::read_to_string(pb_formats_dir().join("schemas/record.BoxRecord.schema.json"))
            .unwrap(),
    )
    .unwrap();
    let mut names = Vec::new();
    fn props(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if let Some(Value::Object(p)) = m.get("properties") {
                    out.extend(p.keys().cloned());
                }
                m.values().for_each(|x| props(x, out));
            }
            Value::Array(a) => a.iter().for_each(|x| props(x, out)),
            _ => {}
        }
    }
    fn keys(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                out.extend(m.keys().cloned());
                m.values().for_each(|x| keys(x, out));
            }
            Value::Array(a) => a.iter().for_each(|x| keys(x, out)),
            _ => {}
        }
    }
    props(&schema, &mut names);
    for name in ["record.kms_call.signed", "record.kms_call.unsigned"] {
        keys(&vector(name)["object"], &mut names);
    }
    names.sort();
    names.dedup();
    assert!(
        names.len() > 30 && names.contains(&"exchange_key_id".to_string()),
        "walked the record schema: {names:?}"
    );
    let bad: Vec<&String> = names
        .iter()
        .filter(|n| secret_name(n) || !valid_key(n))
        .collect();
    assert!(
        bad.is_empty(),
        "pb-ledger would refuse records with these field names: {bad:?}"
    );
}

// covers: SPEC-LED-20, SPEC-LED-21, SPEC-LED-23
#[test]
fn ledger_domains_and_probe_depth_are_the_specs() {
    use pb_formats::ledger::*;
    assert_eq!(
        TAGKEY_DOMAIN, b"pb-ledger-tagkey-v1",
        "F§49.3 tag-key commitment domain"
    );
    assert_eq!(LEAF_DOMAIN, b"pb-ledger-leaf-v1", "F§49.3 leaf domain");
    assert_eq!(
        ROOT_SIGNING_PREFIX, b"pb-ledger-root-v1\n",
        "F§49.6 epoch-root signing prefix"
    );
    assert_eq!(WITHHOLDING_LOOKAHEAD, 16, "F§49.4 withholding probe");
}

// covers: SPEC-BOX-36
#[test]
fn aws_settings_readout_is_bound_under_its_own_domain() {
    assert_eq!(
        pb_formats::attestation::AWS_SETTINGS_PREFIX,
        b"caphub-aws-settings-v1\n",
        "F§43.6: user_data = SHA-256(prefix ‖ canonical body)"
    );
    assert_ne!(
        pb_formats::attestation::AWS_SETTINGS_PREFIX,
        pb_formats::attestation::LOGIN_AUTHORITY_PREFIX,
        "a read-out can never pass as a login-authority attestation"
    );
}

// covers: SPEC-ORD-17
#[test]
fn order_decisions_carry_the_instrument() {
    let body = pb_formats::record::RecordBody::OrderDecision {
        request_id: "0190abcd-0000-7000-8000-000000000000".into(),
        tenant: Hash32::of(b"tenant"),
        key_ref: Hash32::of(b"key"),
        symbol: "linear:BTCUSDT".into(),
        rulebook_version: 1,
        order_hash: Hash32::of(b"order"),
        decision: pb_formats::record::Decision::Refused {
            refusal: pb_formats::order::RefusalReason::MarketNotAllowed,
        },
        change: None,
    };
    let mut v = serde_json::to_value(&body).unwrap();
    assert_eq!(
        v["symbol"], "linear:BTCUSDT",
        "F§52.6: the instrument travels with the decision"
    );
    v.as_object_mut().unwrap().remove("symbol");
    assert!(
        serde_json::from_value::<pb_formats::record::RecordBody>(v).is_err(),
        "a decision without its instrument is refused, never read as unknown"
    );
}

// covers: SPEC-KEY-20
#[test]
fn ip_lock_acceptable_is_the_one_activation_rule() {
    use pb_formats::keys::{ip_lock_acceptable, KeyVerification};
    let kv = |restricted: Option<bool>, list: &[&str]| KeyVerification {
        source_ip_refused: false,
        trade_only: true,
        withdrawals_disabled: true,
        ip_restricted: restricted,
        ip_locked_to: list.iter().map(|s| s.to_string()).collect(),
        checked_at: 0,
    };
    let door = |ips: &[&str]| ips.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let one = door(&["198.51.100.7"]);
    let two = door(&["198.51.100.7", "198.51.100.8"]);
    // (case, verification, door IPs, allowed) per F§52.7 and §55.3.
    let cases = [
        (
            "exact list",
            kv(Some(true), &["198.51.100.7"]),
            one.clone(),
            true,
        ),
        (
            "exact list, flag not reported",
            kv(None, &["198.51.100.7"]),
            one.clone(),
            true,
        ),
        (
            "same set, other order",
            kv(Some(true), &["198.51.100.8", "198.51.100.7"]),
            two.clone(),
            true,
        ),
        (
            "restricted, list not reported (Binance)",
            kv(Some(true), &[]),
            one.clone(),
            true,
        ),
        (
            "no IP data (Coinbase, Deribit)",
            kv(None, &[]),
            one.clone(),
            true,
        ),
        (
            "reported unrestricted",
            kv(Some(false), &[]),
            one.clone(),
            false,
        ),
        (
            "unrestricted despite a list",
            kv(Some(false), &["198.51.100.7"]),
            one.clone(),
            false,
        ),
        (
            "door plus another address",
            kv(Some(true), &["198.51.100.7", "203.0.113.9"]),
            one.clone(),
            false,
        ),
        (
            "another address only",
            kv(Some(true), &["203.0.113.9"]),
            one.clone(),
            false,
        ),
        (
            "another address only, flag not reported",
            kv(None, &["203.0.113.9"]),
            one.clone(),
            false,
        ),
        (
            "raw strings: IPv6 letter case differs",
            kv(Some(true), &["2001:DB8::1"]),
            door(&["2001:db8::1"]),
            false,
        ),
        (
            "raw strings: the same IPv6 text",
            kv(Some(true), &["2001:db8::1"]),
            door(&["2001:db8::1"]),
            true,
        ),
        (
            "subset of the door set",
            kv(Some(true), &["198.51.100.7"]),
            two.clone(),
            false,
        ),
        (
            "duplicate in the reported list",
            kv(Some(true), &["198.51.100.7", "198.51.100.7"]),
            one.clone(),
            false,
        ),
        (
            "duplicate in the door list",
            kv(Some(true), &["198.51.100.7"]),
            door(&["198.51.100.7", "198.51.100.7"]),
            false,
        ),
        (
            "duplicate in the door list, no IP data reported",
            kv(None, &[]),
            door(&["198.51.100.7", "198.51.100.7"]),
            false,
        ),
        (
            "duplicate in the door list, restricted without a list",
            kv(Some(true), &[]),
            door(&["198.51.100.7", "198.51.100.7"]),
            false,
        ),
        (
            "raw strings, no normalisation",
            kv(Some(true), &["198.51.100.07"]),
            one.clone(),
            false,
        ),
        // A misconfigured image with no door IPs activates nothing, whatever the exchange reports.
        (
            "empty door list, restricted without a list",
            kv(Some(true), &[]),
            vec![],
            false,
        ),
        ("empty door list, no IP data", kv(None, &[]), vec![], false),
        (
            "empty door list, a reported list",
            kv(None, &["198.51.100.7"]),
            vec![],
            false,
        ),
    ];
    for (case, v, door_ips, allowed) in cases {
        assert_eq!(
            ip_lock_acceptable(&v, &door_ips),
            allowed,
            "{case}: {v:?} vs door {door_ips:?}"
        );
    }
}

// covers: SPEC-KEY-25
#[test]
fn an_unreachable_exchange_is_its_own_api_error() {
    use pb_formats::api::ApiErrorCode;
    assert_eq!(
        serde_json::to_value(ApiErrorCode::ExchangeUnavailable).unwrap(),
        "exchange_unavailable",
        "F§55.2: a key check that can't reach the exchange is never reported as KMS"
    );
    assert_eq!(
        serde_json::from_value::<ApiErrorCode>(json!("exchange_unavailable")).unwrap(),
        ApiErrorCode::ExchangeUnavailable,
        "and it reads back as itself"
    );
}

// covers: SPEC-LED-26
#[test]
fn the_ledger_vectors_landed_in_pb_formats() {
    // F§59: pb-ledger's authoritative vectors, copied as-is (Rust passes vectors + tagcommit today; the
    // bundle, JSON-values and anchor files are consumed by `caphub verify stream` later, caphub-verify).
    for name in [
        "ledger.vectors.json",
        "ledger.anchor.json",
        "ledger.tagcommit.json",
        "ledger.bundle-cases.json",
        "ledger.json-values.json",
    ] {
        let path = pb_formats_dir().join("vectors").join(name);
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
        let v: Value =
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: not JSON: {e}"));
        assert!(
            v.is_object() || v.is_array(),
            "{name}: a vector set, not a scalar"
        );
    }
}

// covers: SPEC-FMT-1
#[test]
fn contract_json_from_outside_is_parsed_checked() {
    // F§1 (v0.27): JSON from outside is parsed with canonical::from_slice_checked, which refuses an
    // integer outside ±(2^53 - 1), any float and any duplicate key before deserialising.
    use pb_formats::canonical::from_slice_checked;
    let mut v =
        serde_json::to_value(vector_object::<order::OrderRequest>("order.request")).unwrap();
    let parse =
        |v: &Value| from_slice_checked::<order::OrderRequest>(&serde_json::to_vec(v).unwrap());
    v["rulebook_version_seen"] = json!(9007199254740991u64);
    assert!(parse(&v).is_ok(), "2^53 - 1 is in range");
    v["rulebook_version_seen"] = json!(9007199254740992u64);
    assert!(
        matches!(parse(&v), Err(CanonicalError::IntegerOutOfRange)),
        "2^53 is refused before deserialising"
    );
    assert!(
        serde_json::from_slice::<order::OrderRequest>(&serde_json::to_vec(&v).unwrap()).is_ok(),
        "plain serde would accept it: the checked parser is the contract"
    );
    v["rulebook_version_seen"] = json!(1.5);
    assert!(
        matches!(parse(&v), Err(CanonicalError::Float)),
        "a float is refused"
    );
    v["rulebook_version_seen"] = json!(14);
    let canonical = String::from_utf8(canonical_bytes(&v).unwrap()).unwrap();
    assert!(
        from_slice_checked::<order::OrderRequest>(canonical.as_bytes()).is_ok(),
        "the canonical form parses"
    );
    let duplicated = canonical.replacen('{', "{\"v\":1,", 1);
    // The checked parser itself refuses it (serde's derive would also catch this one top-level
    // field, so the error must be pb-formats' own).
    assert!(
        matches!(
            from_slice_checked::<order::OrderRequest>(duplicated.as_bytes()),
            Err(CanonicalError::Json(e)) if e.to_string().starts_with("pb-formats: duplicate key")
        ),
        "a duplicate key is refused by the checked parser (a Value would keep the last one silently)"
    );
}
