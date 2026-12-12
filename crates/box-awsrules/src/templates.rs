//! The image's AWS templates (FORMATS §43.1), compiled in so PCR0 covers them.
//! Source: `signing-box/aws-templates/` (shared with caphub-aws-infra, which deploys them).

pub const SEALING_KEY: &str = include_str!("../../../aws-templates/sealing-key.policy.json");
pub const PASSPHRASE_KEY: &str = include_str!("../../../aws-templates/passphrase-key.policy.json");
pub const RULEBOOK_KEY: &str = include_str!("../../../aws-templates/rulebook-key.policy.json");
pub const EXCHANGE_KEY: &str = include_str!("../../../aws-templates/exchange-key.policy.json");
pub const BOX_ROLE_TRUST: &str = include_str!("../../../aws-templates/box-role.trust.json");
/// The door EC2 instance role (FORMATS §63): assumable only by EC2.
pub const DOOR_ROLE_TRUST: &str = include_str!("../../../aws-templates/door-role.trust.json");
/// The door instance role's only permissions (FORMATS §63.7): S3 `sealed/` list, read, create-only put.
pub const DOOR_ROLE_PERMISSIONS: &str =
    include_str!("../../../aws-templates/door-role.permissions.json");
pub const BOX_ROLE_PERMISSIONS: &str =
    include_str!("../../../aws-templates/box-role.permissions.json");
/// The signing bucket's policy (FORMATS §71.10, §71.12): deny-only, every prefix.
pub const SIGNING_BUCKET: &str = include_str!("../../../aws-templates/signing-bucket.policy.json");
/// The release-log (ops) bucket's policy (FORMATS §67.3, §69.1, §71.8); checked by pb-watch.
pub const OPS_BUCKET: &str = include_str!("../../../aws-templates/ops-bucket.policy.json");

#[cfg(test)]
mod tests {
    //! What the templates themselves say. The check compares deployments with these files, so a
    //! bad edit here would pass every check test; these pin each rule from FORMATS §26.4, §42.1,
    //! §43, §50–§53 directly.
    use super::*;
    use crate::check::render_template;
    use crate::policy::Vars;
    use serde_json::{json, Value};

    const ALL: [&str; 8] = [
        DOOR_ROLE_TRUST,
        DOOR_ROLE_PERMISSIONS,
        SEALING_KEY,
        PASSPHRASE_KEY,
        RULEBOOK_KEY,
        EXCHANGE_KEY,
        BOX_ROLE_TRUST,
        BOX_ROLE_PERMISSIONS,
    ];
    const KEYS: [&str; 4] = [SEALING_KEY, PASSPHRASE_KEY, RULEBOOK_KEY, EXCHANGE_KEY];

    fn stmts(t: &str) -> Vec<Value> {
        serde_json::from_str::<Value>(t).unwrap()["Statement"]
            .as_array()
            .unwrap()
            .clone()
    }

    fn sid(t: &str, s: &str) -> Value {
        stmts(t)
            .into_iter()
            .find(|x| x["Sid"] == s)
            .unwrap_or_else(|| panic!("no Sid {s}"))
    }

    fn list(v: &Value) -> Vec<String> {
        match v {
            Value::String(a) => vec![a.clone()],
            Value::Array(a) => a.iter().map(|x| x.as_str().unwrap().to_string()).collect(),
            _ => vec![],
        }
    }

    fn acts(s: &Value) -> Vec<String> {
        list(&s["Action"])
    }

    /// IAM-style wildcard match (`*` only), case-insensitive as IAM action names are.
    fn matches(pattern: &str, action: &str) -> bool {
        let (p, a) = (pattern.to_ascii_lowercase(), action.to_ascii_lowercase());
        match p.split_once('*') {
            None => p == a,
            Some((pre, post)) => {
                a.starts_with(pre)
                    && a[pre.len()..].ends_with(post)
                    && a.len() >= pre.len() + post.len()
            }
        }
    }

    fn vars() -> Vars {
        Vars::default()
            .one("account", "111122223333")
            .one("region", "eu-central-1")
            .one("box_role_arn", "arn:aws:iam::111122223333:role/pb-box")
            .one("signing_bucket", "pb-signing")
            .one("ops_bucket", "pb-ops")
            .one(
                "key_admin_role_arn",
                "arn:aws:iam::111122223333:role/pb-key-admin",
            )
            .one("door_role_arn", "arn:aws:iam::111122223333:role/pb-door")
            .one("door_vpc_id", "vpc-0123456789abcdef0")
            .many(
                "door_vpce_ids",
                vec![
                    "vpce-0aaaaaaaaaaaaaaa1".to_string(),
                    "vpce-0bbbbbbbbbbbbbbb2".to_string(),
                ],
            )
            .one("tenant", "ab".repeat(32))
            .many("pcr0s", vec!["0a".repeat(48)])
            .many(
                "anchor_arns",
                vec!["arn:aws:rolesanywhere:eu-central-1:111122223333:trust-anchor/x".into()],
            )
    }

    // FORMATS §63.4: the sealing key grants the door role only GenerateDataKey/Decrypt, under exactly
    // the box's attested conditions plus its network pins; the door is named in no other template.
    #[test]
    fn formats_63_4_sealing_key_grants_the_door_role_only_gdk_and_decrypt_under_recipient() {
        let b = sid(SEALING_KEY, "AttestedBoxOnly");
        let d = sid(SEALING_KEY, "AttestedDoorUnseal");
        assert_eq!(d["Principal"], json!({"AWS": "{door_role_arn}"}));
        assert_eq!(acts(&d), ["kms:Decrypt", "kms:GenerateDataKey"]);
        let mut b2 = b.clone();
        b2["Sid"] = d["Sid"].clone();
        b2["Principal"] = d["Principal"].clone();
        let mut d2 = d.clone();
        let se = d2["Condition"]["StringEquals"].as_object_mut().unwrap();
        se.remove("aws:ec2InstanceSourceVPC");
        assert_eq!(
            d2, b2,
            "same actions and conditions as the box, apart from the network pins"
        );
        let door_statements = stmts(SEALING_KEY)
            .into_iter()
            .filter(|s| s["Principal"]["AWS"] == "{door_role_arn}")
            .count();
        assert_eq!(door_statements, 2);
        // §71.32: the only other door statement is read-only (find the key by alias, check it).
        let r = sid(SEALING_KEY, "DoorReadsKey");
        assert_eq!(r["Principal"], json!({"AWS": "{door_role_arn}"}));
        assert_eq!(acts(&r), ["kms:DescribeKey", "kms:GetKeyPolicy"]);
        assert_eq!(
            r["Condition"],
            json!({"StringEquals": {"aws:ec2InstanceSourceVPC": "{door_vpc_id}"}})
        );
        for t in [
            PASSPHRASE_KEY,
            RULEBOOK_KEY,
            EXCHANGE_KEY,
            BOX_ROLE_TRUST,
            BOX_ROLE_PERMISSIONS,
        ] {
            assert!(!t.contains("{door_role_arn}"));
        }
    }

    // FORMATS §67.2: the door's KMS and S3 grants require its VPC and its endpoints (copied credentials
    // get nothing elsewhere); the trust policy carries no such pin (it would lock the door out).
    #[test]
    fn formats_67_2_sourcevpc_and_sourcevpce_on_door_kms_and_s3_statements_not_trust() {
        let pinned = |s: &Value| {
            let se = &s["Condition"]["StringEquals"];
            se["aws:SourceVpc"] == "{door_vpc_id}" && se["aws:SourceVpce"] == "{door_vpce_ids}"
        };
        // Security review (§67 batch) finding 1: NOT in the sealing key policy. It can never be
        // re-policied, so a fixed endpoint id there would lock the door out of every existing
        // sealing key if the endpoint were ever recreated. The door role's IAM policy (repairable,
        // checked by box-awsrules) carries the pins; KMS needs both policies to allow.
        let d = sid(SEALING_KEY, "AttestedDoorUnseal");
        assert!(d["Condition"]["StringEquals"]
            .get("aws:SourceVpce")
            .is_none());
        assert!(d["Condition"]["StringEquals"]
            .get("aws:SourceVpc")
            .is_none());
        for s in stmts(DOOR_ROLE_PERMISSIONS)
            .iter()
            .filter(|s| s["Effect"] == "Allow")
        {
            assert!(pinned(s), "{}", s["Sid"]);
        }
        // §71.3:the sealing key policy and the bucket policy grant the door directly
        // (same account: no IAM allow needed), so IAM allows restrict nothing. Only explicit IAM
        // DENIES bind every path: one statement per key (conditions in a statement are ANDed, so a
        // combined one would deny only when both mismatch). A request with no such key (not via the
        // endpoints) is denied too.
        for (sid_name, key, var) in [
            ("OnlyFromTheDoorVpc", "aws:SourceVpc", "{door_vpc_id}"),
            (
                "OnlyThroughTheDoorEndpoints",
                "aws:SourceVpce",
                "{door_vpce_ids}",
            ),
        ] {
            let s = sid(DOOR_ROLE_PERMISSIONS, sid_name);
            assert_eq!(s["Effect"], "Deny");
            assert_eq!(acts(&s), ["kms:*", "s3:*"]);
            assert_eq!(s["Resource"], "*");
            assert_eq!(s["Condition"], json!({"StringNotEquals": {key: var}}));
        }
        for t in [DOOR_ROLE_TRUST, BOX_ROLE_TRUST] {
            assert!(
                !t.contains("SourceVpc")
                    && !t.contains("ec2InstanceSourceVPC")
                    && !t.contains("SourceIp")
            );
        }
        for t in ALL {
            assert!(
                !t.contains("aws:SourceIp"),
                "no SourceIp: endpoint requests lack it"
            );
        }
    }

    // FORMATS §63.3: no IfExists on any Recipient or encryption-context key (an absent key must fail).
    #[test]
    fn formats_63_3_no_ifexists_on_recipient_or_context_keys() {
        for t in ALL {
            for s in stmts(t) {
                for (op, keys) in s["Condition"].as_object().into_iter().flatten() {
                    if op.contains("IfExists") {
                        for k in keys.as_object().into_iter().flatten().map(|(k, _)| k) {
                            assert!(
                                !k.starts_with("kms:RecipientAttestation")
                                    && !k.starts_with("kms:EncryptionContext"),
                                "{op} on {k} in {}",
                                s["Sid"]
                            );
                        }
                    }
                }
            }
        }
    }

    // FORMATS §63.8: wherever the attested PCR0 and the context PCR0 are paired, they take the same
    // placeholder, and the sealing key renders a single PCR0 (check_own_key enforces "exactly own").
    #[test]
    fn formats_63_8_one_statement_per_pcr0_pinning_both_keys() {
        for t in ALL {
            for s in stmts(t).iter().filter(|s| s["Effect"] == "Allow") {
                let c = &s["Condition"]["StringEqualsIgnoreCase"];
                if !c["kms:EncryptionContext:pb:pcr0"].is_null() {
                    assert_eq!(
                        c["kms:EncryptionContext:pb:pcr0"], c["kms:RecipientAttestation:PCR0"],
                        "{}",
                        s["Sid"]
                    );
                }
            }
        }
        let rendered: Value = serde_json::from_str(
            &render_template(SEALING_KEY, &vars().many("pcr0s", vec!["0a".repeat(48)]))
                .unwrap()
                .to_string(),
        )
        .unwrap();
        for s in rendered["Statement"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["Effect"] == "Allow")
        {
            let c = &s["Condition"]["StringEqualsIgnoreCase"];
            if !c["kms:RecipientAttestation:PCR0"].is_null() {
                assert_eq!(list(&c["kms:RecipientAttestation:PCR0"]).len(), 1);
            }
        }
    }

    // FORMATS §63.7: the door's own policy is S3 sealed/ only: list with the prefix, read, and
    // redteam M1: the box role carries the door role's two endpoint Denies, identical (kms:* and s3:*, one
    // statement per key so either mismatch denies; IAM only, never a key policy: §71.3).
    #[test]
    fn box_role_only_through_the_door_endpoints() {
        for s in ["OnlyFromTheDoorVpc", "OnlyThroughTheDoorEndpoints"] {
            assert_eq!(
                sid(BOX_ROLE_PERMISSIONS, s),
                sid(DOOR_ROLE_PERMISSIONS, s),
                "{s}"
            );
        }
        for t in [SEALING_KEY, PASSPHRASE_KEY, RULEBOOK_KEY, EXCHANGE_KEY] {
            assert!(
                !t.contains("aws:SourceVpce"),
                "no endpoint pin in a key policy"
            );
        }
    }

    // create-only put; no KMS, no other prefix.
    #[test]
    fn formats_63_7_door_s3_is_list_get_and_create_only_put_on_sealed() {
        let all = stmts(DOOR_ROLE_PERMISSIONS);
        for s in all.iter().filter(|s| s["Effect"] == "Allow") {
            for a in acts(s) {
                assert!(a.starts_with("s3:"), "{a}");
            }
            let res: Vec<String> = match &s["Resource"] {
                Value::String(r) => vec![r.clone()],
                v => list(v),
            };
            for r in res {
                if r == "arn:aws:s3:::{signing_bucket}" {
                    assert_eq!(
                        s["Condition"]["StringLike"],
                        json!({"s3:prefix": "sealed/*"})
                    );
                } else {
                    assert!(
                        r == "arn:aws:s3:::{signing_bucket}/sealed/*"
                            || r == "arn:aws:s3:::{signing_bucket}/sealed/*/box-keys-*.json"
                            // §71.30: read-only on the ops bucket's eif/ (EifRead).
                            || (r == "arn:aws:s3:::{ops_bucket}/eif/*" && acts(s) == ["s3:GetObject"]),
                        "{r}"
                    );
                }
            }
        }
        for want in [
            "WritesNeedIfNoneMatch",
            "WritesOnlyIfNoneMatchStar",
            "NeverChangeOrDelete",
            "AttestationMandatoryForDecrypt",
            "NothingOutsideSealed",
        ] {
            assert_eq!(sid(DOOR_ROLE_PERMISSIONS, want)["Effect"], "Deny");
        }
        // Security review NOTE 2: the door's own IAM refuses Decrypt/GenerateDataKey without Recipient,
        // exactly as the box role's does.
        assert_eq!(
            sid(DOOR_ROLE_PERMISSIONS, "AttestationMandatoryForDecrypt"),
            sid(BOX_ROLE_PERMISSIONS, "AttestationMandatoryForDecrypt")
        );
        // NOTE 5: the door creates only sealed box-keys files.
        assert_eq!(
            sid(DOOR_ROLE_PERMISSIONS, "SealedCreateOnly")["Resource"],
            "arn:aws:s3:::{signing_bucket}/sealed/*/box-keys-*.json"
        );
        assert_eq!(
            sid(DOOR_ROLE_TRUST, "DoorInstanceOnly")["Principal"],
            json!({"Service": "ec2.amazonaws.com"})
        );
        // §71.30: EifRead carries the same network pins as SealedRead, and NothingOutsideSealed
        // carves out exactly the eif/ prefix (no other ops-bucket object).
        assert_eq!(
            sid(DOOR_ROLE_PERMISSIONS, "EifRead")["Condition"],
            sid(DOOR_ROLE_PERMISSIONS, "SealedRead")["Condition"]
        );
        assert_eq!(
            sid(DOOR_ROLE_PERMISSIONS, "NothingOutsideSealed")["NotResource"],
            json!([
                "arn:aws:s3:::{signing_bucket}",
                "arn:aws:s3:::{signing_bucket}/sealed/*",
                "arn:aws:s3:::{ops_bucket}/eif/*"
            ])
        );
    }

    // §43.1: every template renders with its own placeholders' values and has no duplicate keys.
    #[test]
    fn templates_render() {
        for t in ALL {
            render_template(t, &vars()).unwrap();
        }
    }

    // §50.8 / §53: no "kms:*" or "*" allows anywhere; the root holds reads only on every key.
    #[test]
    fn no_wildcard_allows_and_root_reads_only() {
        for t in ALL {
            for s in stmts(t).iter().filter(|s| s["Effect"] == "Allow") {
                for a in acts(s) {
                    assert!(
                        a != "*" && a != "kms:*" && a != "iam:*" && a != "s3:*",
                        "{a} allowed in {}",
                        s["Sid"]
                    );
                }
            }
        }
        for t in KEYS {
            let root = sid(t, "AccountRead");
            assert_eq!(root["Principal"]["AWS"], "arn:aws:iam::{account}:root");
            for a in acts(&root) {
                assert!(
                    [
                        "kms:DescribeKey",
                        "kms:GetKeyPolicy",
                        "kms:ListGrants",
                        "kms:ListResourceTags",
                        "kms:ListKeyPolicies"
                    ]
                    .contains(&a.as_str()),
                    "root may {a}"
                );
            }
        }
    }

    // §26.4 / §43.3: every key template denies Encrypt, ReEncrypt and grants to everyone, unconditionally.
    #[test]
    fn keys_deny_encrypt_reencrypt_grants() {
        for t in KEYS {
            let denied: Vec<String> = stmts(t)
                .iter()
                .filter(|s| {
                    s["Effect"] == "Deny" && s["Principal"] == "*" && s.get("Condition").is_none()
                })
                .flat_map(acts)
                .collect();
            for a in ["kms:Encrypt", "kms:ReEncrypt*", "kms:CreateGrant"] {
                assert!(
                    denied.contains(&a.to_string()),
                    "{a} not unconditionally denied"
                );
            }
        }
    }

    /// (principals allowed the action, unconditional deny-all?, conditioned deny exempting whom?)
    fn rule(t: &str, action: &str) -> (Vec<String>, bool, Option<String>) {
        let st = stmts(t);
        let allowed = st
            .iter()
            .filter(|s| s["Effect"] == "Allow" && acts(s).contains(&action.to_string()))
            .map(|s| s["Principal"]["AWS"].as_str().unwrap_or("?").to_string())
            .collect();
        let denies: Vec<&Value> = st
            .iter()
            .filter(|s| {
                s["Effect"] == "Deny"
                    && s["Principal"] == "*"
                    && acts(s).contains(&action.to_string())
            })
            .collect();
        let hard = denies.iter().any(|s| s.get("Condition").is_none());
        let except = denies.iter().find_map(|s| {
            s["Condition"]["ArnNotEquals"]["aws:PrincipalArn"]
                .as_str()
                .map(str::to_owned)
        });
        (allowed, hard, except)
    }

    // §50.8: PutKeyPolicy only key-admin on keys following the live PCR0 set; hard-denied on sealing and exchange keys.
    #[test]
    fn put_key_policy_rules() {
        let ka = "{key_admin_role_arn}".to_string();
        for t in [RULEBOOK_KEY, PASSPHRASE_KEY] {
            assert_eq!(
                rule(t, "kms:PutKeyPolicy"),
                (vec![ka.clone()], false, Some(ka.clone()))
            );
        }
        for t in [SEALING_KEY, EXCHANGE_KEY] {
            assert_eq!(rule(t, "kms:PutKeyPolicy"), (vec![], true, None));
        }
    }

    // §50.8 / §52.4: deletion hard-denied on rule-book and passphrase keys; sealing key only by
    // key-admin; exchange keys only by the box role with a window of at least 30 days.
    #[test]
    fn deletion_rules() {
        for t in [RULEBOOK_KEY, PASSPHRASE_KEY] {
            assert_eq!(rule(t, "kms:ScheduleKeyDeletion"), (vec![], true, None));
        }
        let ka = "{key_admin_role_arn}".to_string();
        assert_eq!(
            rule(SEALING_KEY, "kms:ScheduleKeyDeletion"),
            (vec![ka.clone()], false, Some(ka.clone()))
        );
        // §67.8: exchange keys: the box, and key-admin for orphans (§61.12), both with >= 30 days;
        // the deny exempts exactly those two roles.
        let br = "{box_role_arn}".to_string();
        assert_eq!(
            rule(EXCHANGE_KEY, "kms:ScheduleKeyDeletion"),
            (vec![br.clone(), ka.clone()], false, None)
        );
        assert_eq!(
            sid(EXCHANGE_KEY, "DeletionOnlyByBoxAfter30Days")["Condition"],
            json!({"ArnNotEquals": {"aws:PrincipalArn": [br, ka]}})
        );
        for s in ["BoxRetiresAfter30Days", "KeyAdminDeletesOrphans"] {
            assert_eq!(
                sid(EXCHANGE_KEY, s)["Condition"],
                json!({"NumericGreaterThanEquals": {"kms:ScheduleKeyDeletionPendingWindowInDays": "30"}}),
                "{s}"
            );
        }
    }

    // §26.4 / §42.1 / §50.6 / §50.9: the attested decrypt statement of each symmetric key.
    #[test]
    fn attested_box_only_statements() {
        let cases = [
            (SEALING_KEY, "box-seal", vec!["pb:kind", "pb:pcr0"], None),
            (
                PASSPHRASE_KEY,
                "passphrase",
                vec!["pb:kind", "pb:key_ref"],
                Some("kms:EncryptionContext:pb:key_ref"),
            ),
            (
                RULEBOOK_KEY,
                "rulebook",
                vec!["pb:kind", "pb:tenant", "pb:seq"],
                Some("kms:EncryptionContext:pb:seq"),
            ),
        ];
        for (t, kind, pinned, null_key) in cases {
            let s = sid(t, "AttestedBoxOnly");
            assert_eq!(s["Effect"], "Allow");
            assert_eq!(s["Principal"], json!({"AWS": "{box_role_arn}"}));
            assert_eq!(acts(&s), ["kms:Decrypt", "kms:GenerateDataKey"]);
            let c = &s["Condition"];
            assert_eq!(
                c["StringEqualsIgnoreCase"]["kms:RecipientAttestation:PCR0"],
                "{pcr0s}"
            );
            assert_eq!(c["StringEquals"]["kms:EncryptionContext:pb:kind"], kind);
            assert_eq!(
                list(&c["ForAllValues:StringEquals"]["kms:EncryptionContextKeys"]),
                pinned
            );
            if let Some(k) = null_key {
                assert_eq!(c["Null"][k], "false");
            }
            // No other statement lets anyone Decrypt or GenerateDataKey.
            let others = stmts(t).into_iter().filter(|x| {
                x["Effect"] == "Allow"
                    && x["Sid"] != "AttestedBoxOnly"
                    && !(t == SEALING_KEY && x["Sid"] == "AttestedDoorUnseal")
            });
            for o in others {
                assert!(
                    acts(&o)
                        .iter()
                        .all(|a| !matches(a, "kms:Decrypt") && !matches(a, "kms:GenerateDataKey")),
                    "{}",
                    o["Sid"]
                );
            }
        }
        // §50.1: the sealing key binds the same PCR0 list to both the attestation and the context.
        let s = sid(SEALING_KEY, "AttestedBoxOnly");
        assert_eq!(
            s["Condition"]["StringEqualsIgnoreCase"]["kms:EncryptionContext:pb:pcr0"],
            "{pcr0s}"
        );
        // §67.1: ONE rule-book key for all tenants: no tenant pinned, but pb:tenant and pb:seq must
        // be present (bound by the exact context keys).
        let rb = sid(RULEBOOK_KEY, "AttestedBoxOnly");
        assert!(rb["Condition"]["StringEquals"]["kms:EncryptionContext:pb:tenant"].is_null());
        assert_eq!(
            rb["Condition"]["Null"]["kms:EncryptionContext:pb:tenant"],
            "false"
        );
        assert!(!RULEBOOK_KEY.contains("{tenant}"));
    }

    // §67.1: the box creates no rule-book keys, aliases or tags: no CreateAlias or tenant TagResource
    // anywhere, no rule-book CreateKey in the box role, and CreateAlias is denied outright.
    #[test]
    fn rulebook_create_statements() {
        for t in [RULEBOOK_KEY, BOX_ROLE_PERMISSIONS] {
            for s in stmts(t).iter().filter(|s| s["Effect"] == "Allow") {
                for a in acts(s) {
                    assert!(!matches(&a, "kms:CreateAlias"), "{a} in {}", s["Sid"]);
                }
                let c = s["Condition"].to_string();
                assert!(
                    !(c.contains("aws:RequestTag/pb:tenant")
                        || (c.contains("aws:TagKeys") && c.contains("pb:tenant"))),
                    "no tenant tag or key creation: {}",
                    s["Sid"]
                );
            }
        }
        assert!(acts(&sid(BOX_ROLE_PERMISSIONS, "NeverChangeOrDelete"))
            .contains(&"kms:CreateAlias".to_string()));
        assert!(
            !RULEBOOK_KEY.contains("kms:AliasName")
                && !BOX_ROLE_PERMISSIONS.contains("kms:AliasName")
        );
    }

    // §67.9: every Recipient-bound key policy and both role policies deny the all-zero PCR0.
    // §71.32 follow-up:KMS needs CreateAlias allowed on the key itself so
    // infra can name it alias/pb/sealing/<pcr0>; the account root gets exactly that beyond its reads
    // (no kms:AliasName condition, §67.1), and the alias can never be moved off or deleted.
    #[test]
    fn sealing_key_alias_created_once_never_moved() {
        let root = "arn:aws:iam::{account}:root";
        let mut root_acts: Vec<String> = stmts(SEALING_KEY)
            .iter()
            .filter(|s| s["Effect"] == "Allow" && s["Principal"]["AWS"] == root)
            .flat_map(acts)
            .collect();
        root_acts.sort();
        assert_eq!(
            root_acts,
            [
                "kms:CreateAlias",
                "kms:DescribeKey",
                "kms:GetKeyPolicy",
                "kms:ListGrants",
                "kms:ListKeyPolicies",
                "kms:ListResourceTags"
            ]
        );
        let a = sid(SEALING_KEY, "AccountCreatesItsAlias");
        assert!(
            a.get("Condition").is_none(),
            "no kms:AliasName (not a real key)"
        );
        let d = acts(&sid(SEALING_KEY, "NeverEncryptGrantOrRepolicy"));
        assert!(
            d.contains(&"kms:UpdateAlias".to_string())
                && d.contains(&"kms:DeleteAlias".to_string())
        );
        assert_eq!(
            sid(SEALING_KEY, "NeverEncryptGrantOrRepolicy")["Principal"],
            "*"
        );
    }

    #[test]
    fn no_debug_enclave_anywhere() {
        // Test review gap 6: every template that conditions on a PCR0 must also carry the deny, so
        // a future template can't slip past the list below.
        for t in ALL {
            if t.contains("kms:RecipientAttestation:PCR0") {
                assert!(
                    stmts(t).iter().any(|s| s["Sid"] == "NoDebugEnclave"),
                    "PCR0-conditioned template without NoDebugEnclave"
                );
            }
        }
        let zero = "0".repeat(96);
        for t in [
            SEALING_KEY,
            PASSPHRASE_KEY,
            RULEBOOK_KEY,
            BOX_ROLE_PERMISSIONS,
            DOOR_ROLE_PERMISSIONS,
        ] {
            let s = sid(t, "NoDebugEnclave");
            assert_eq!(s["Effect"], "Deny");
            assert_eq!(acts(&s), ["kms:Decrypt", "kms:GenerateDataKey*"]);
            assert_eq!(
                s["Condition"],
                json!({"StringEqualsIgnoreCase": {"kms:RecipientAttestation:PCR0": zero}})
            );
        }
    }

    // §57.8 (amended): key policies must NOT condition key-admin on aws:MultiFactorAuthPresent.
    // AWS documents that AssumeRole credentials don't carry MFA context to resource-based policies
    // (IAM "Secure API access with MFA"), and the key is absent for federated sessions and role
    // chains, so such a condition risks locking key-admin out of PutKeyPolicy and restores with no
    // in-account recovery. MFA is enforced in key-admin's trust policy instead (§53.9).
    #[test]
    fn key_admin_statements_carry_no_mfa_condition() {
        for t in ALL {
            assert!(
                !t.to_ascii_lowercase().contains("multifactorauth"),
                "no MFA condition key in any key-policy or box-role template"
            );
        }
        let mut seen = 0;
        for t in KEYS {
            for s in stmts(t)
                .iter()
                .filter(|s| s["Principal"]["AWS"] == "{key_admin_role_arn}")
            {
                assert_eq!(s["Effect"], "Allow");
                // No MFA (or any session) condition; the only condition allowed is §67.8's
                // deletion window on orphan cleanup.
                match s.get("Condition") {
                    None => {}
                    Some(c) => assert_eq!(
                        c,
                        &json!({"NumericGreaterThanEquals": {"kms:ScheduleKeyDeletionPendingWindowInDays": "30"}}),
                        "{}",
                        s["Sid"]
                    ),
                }
                seen += 1;
            }
        }
        assert_eq!(
            seen, 5,
            "key-admin statements: one per key template, plus exchange orphan cleanup"
        );
    }

    // Invariant KeyAdminRestores relies on: nobody may DisableKey, so the only
    // way an exchange key becomes Disabled is CancelKeyDeletion, and key-admin's EnableKey can
    // only restore - never undo someone's deliberate disable.
    #[test]
    fn nobody_may_disable_keys() {
        for t in ALL {
            for s in stmts(t).iter().filter(|s| s["Effect"] == "Allow") {
                for a in acts(s) {
                    assert!(
                        !matches(&a, "kms:DisableKey"),
                        "{a} allows DisableKey in {}",
                        s["Sid"]
                    );
                }
            }
        }
        assert!(acts(&sid(BOX_ROLE_PERMISSIONS, "NeverChangeOrDelete"))
            .contains(&"kms:DisableKey".to_string()));
    }

    // §52.4 (G1): only key-admin may cancel an exchange key's deletion and re-enable it; nothing
    // else allows either action on any key.
    #[test]
    fn key_admin_restores_exchange_keys_only() {
        let r = sid(EXCHANGE_KEY, "KeyAdminRestores");
        assert_eq!(r["Effect"], "Allow");
        assert_eq!(r["Principal"], json!({"AWS": "{key_admin_role_arn}"}));
        assert_eq!(acts(&r), ["kms:CancelKeyDeletion", "kms:EnableKey"]);
        assert!(r.get("Condition").is_none());
        for t in [
            SEALING_KEY,
            PASSPHRASE_KEY,
            RULEBOOK_KEY,
            BOX_ROLE_PERMISSIONS,
        ] {
            for s in stmts(t).iter().filter(|s| s["Effect"] == "Allow") {
                for a in acts(s) {
                    assert!(
                        !matches(&a, "kms:CancelKeyDeletion") && !matches(&a, "kms:EnableKey"),
                        "{a} in {}",
                        s["Sid"]
                    );
                }
            }
        }
        let others: Vec<Value> = stmts(EXCHANGE_KEY)
            .into_iter()
            .filter(|s| s["Effect"] == "Allow" && s["Sid"] != "KeyAdminRestores")
            .collect();
        assert!(others.iter().all(|s| !acts(s)
            .iter()
            .any(|a| matches(a, "kms:CancelKeyDeletion") || matches(a, "kms:EnableKey"))));
    }

    // §50.3: the box uses exchange keys only to sign, MAC, read and import (never expiring).
    #[test]
    fn exchange_key_use() {
        let u = sid(EXCHANGE_KEY, "BoxUse");
        let mut a = acts(&u);
        a.sort();
        assert_eq!(
            a,
            [
                "kms:DescribeKey",
                "kms:GenerateMac",
                "kms:GetKeyPolicy",
                "kms:GetParametersForImport",
                "kms:GetPublicKey",
                "kms:ListGrants",
                "kms:ListResourceTags",
                "kms:Sign"
            ]
        );
        let i = sid(EXCHANGE_KEY, "BoxImportNeverExpires");
        assert_eq!(acts(&i), ["kms:ImportKeyMaterial"]);
        assert_eq!(
            i["Condition"]["StringEquals"]["kms:ExpirationModel"],
            "KEY_MATERIAL_DOES_NOT_EXPIRE"
        );
        let deny = sid(EXCHANGE_KEY, "NoOtherUse");
        assert!(deny.get("Condition").is_none());
        for x in [
            "kms:Decrypt",
            "kms:GenerateDataKey*",
            "kms:Verify",
            "kms:VerifyMac",
            "kms:Encrypt",
            "kms:ReplicateKey",
        ] {
            assert!(acts(&deny).contains(&x.to_string()), "{x} not denied");
        }
    }

    // B1: no Deny pattern in the role policy cancels an action the role is allowed.
    #[test]
    fn role_deny_never_cancels_an_allow() {
        let st = stmts(BOX_ROLE_PERMISSIONS);
        let allowed: Vec<String> = st
            .iter()
            .filter(|s| s["Effect"] == "Allow")
            .flat_map(acts)
            .collect();
        for d in st.iter().filter(|s| {
            s["Effect"] == "Deny" && s.get("Condition").is_none() && s.get("NotResource").is_none()
        }) {
            for p in acts(d) {
                for a in &allowed {
                    assert!(
                        !matches(&p, a),
                        "Deny {p} ({}) cancels allowed {a}",
                        d["Sid"]
                    );
                }
            }
        }
        // The check's own reads are allowed.
        for r in [
            "iam:GetRole",
            "iam:ListRolePolicies",
            "iam:GetRolePolicy",
            "iam:ListAttachedRolePolicies",
            "rolesanywhere:ListTrustAnchors",
            "rolesanywhere:ListProfiles",
            "rolesanywhere:GetProfile",
            "kms:GetKeyPolicy",
            "kms:ListGrants",
            "kms:DescribeKey",
            "kms:ListResourceTags",
        ] {
            assert!(allowed.contains(&r.to_string()), "{r} not allowed");
        }
    }

    // §53 (N1): any decrypt by the role needs an attestation; signing only on exchange-tagged keys.
    #[test]
    fn role_attestation_mandatory_and_signing_scoped() {
        let d = sid(BOX_ROLE_PERMISSIONS, "AttestationMandatoryForDecrypt");
        assert_eq!(d["Effect"], "Deny");
        assert_eq!(acts(&d), ["kms:Decrypt", "kms:GenerateDataKey*"]);
        assert_eq!(
            d["Condition"],
            json!({"Null": {"kms:RecipientAttestation:PCR0": "true"}})
        );
        // qa-lead F1: no IAM Allow grants signing, MAC, import or deletion. Those come only from
        // the exchange-key policy (a same-account key-policy grant suffices), so retagging any
        // other key (TagExchangeKeys) can never widen what the role may do with it.
        for s in stmts(BOX_ROLE_PERMISSIONS)
            .iter()
            .filter(|s| s["Effect"] == "Allow")
        {
            for a in acts(s) {
                for x in [
                    "kms:Sign",
                    "kms:GenerateMac",
                    "kms:GetParametersForImport",
                    "kms:ImportKeyMaterial",
                    "kms:ScheduleKeyDeletion",
                ] {
                    assert!(!matches(&a, x), "IAM allows {a} ({})", s["Sid"]);
                }
            }
        }
        let n = sid(BOX_ROLE_PERMISSIONS, "ImportNeverExpires");
        assert_eq!(n["Effect"], "Deny");
        assert_eq!(
            n["Condition"]["StringNotEquals"]["kms:ExpirationModel"],
            "KEY_MATERIAL_DOES_NOT_EXPIRE"
        );
    }

    // §50.9 / §50.10 / box-rulebook: CreateKey conditions; TagResource in its own statements.
    #[test]
    fn role_create_key_statements() {
        // §67.1: the box creates exchange keys only (no rule-book keys), tagged pb:purpose.
        let e = sid(BOX_ROLE_PERMISSIONS, "CreateExchangeKeysOnlyTagged");
        assert_eq!(acts(&e), ["kms:CreateKey"]);
        let c = &e["Condition"];
        assert_eq!(
            list(&c["StringEquals"]["kms:KeySpec"]),
            crate::check::EXCHANGE_KEY_SPECS
        );
        assert_eq!(
            list(&c["StringEquals"]["kms:KeyUsage"]),
            ["SIGN_VERIFY", "GENERATE_VERIFY_MAC"]
        );
        assert_eq!(
            list(&c["StringEquals"]["kms:KeyOrigin"]),
            ["AWS_KMS", "EXTERNAL"]
        );
        assert_eq!(
            c["StringEquals"]["aws:RequestTag/pb:purpose"],
            "exchange-key"
        );
        assert_eq!(
            c["Bool"],
            json!({"kms:BypassPolicyLockoutSafetyCheck": "true", "kms:MultiRegion": "false"})
        );
        let x = sid(BOX_ROLE_PERMISSIONS, "TagExchangeKeys");
        assert_eq!(acts(&x), ["kms:TagResource"]);
        assert_eq!(
            x["Condition"]["ForAllValues:StringEquals"]["aws:TagKeys"],
            "pb:purpose"
        );
        assert!(
            x["Condition"].get("Bool").is_none(),
            "TagResource requests carry no CreateKey keys"
        );
        let creates: Vec<_> = stmts(BOX_ROLE_PERMISSIONS)
            .into_iter()
            .filter(|s| {
                s["Effect"] == "Allow" && acts(s).iter().any(|a| matches(a, "kms:CreateKey"))
            })
            .map(|s| s["Sid"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            creates,
            ["CreateExchangeKeysOnlyTagged"],
            "no other CreateKey grant"
        );
    }

    // §15.4 / §50.10 (coverage rank 17): `ForAllValues` on aws:TagKeys is vacuously true when a request
    // carries no tags, so every Allow using it must also require the tag to be present.
    #[test]
    fn tag_key_sets_also_require_presence() {
        for t in ALL {
            for s in stmts(t).iter().filter(|s| s["Effect"] == "Allow") {
                let c = &s["Condition"];
                let tag_keys = &c["ForAllValues:StringEquals"]["aws:TagKeys"];
                if tag_keys.is_null() {
                    continue;
                }
                for k in list(tag_keys) {
                    let req = format!("aws:RequestTag/{k}");
                    let present = !c["StringEquals"][&req].is_null()
                        || !c["StringLike"][&req].is_null()
                        || c["Null"][&req] == "false";
                    assert!(
                        present,
                        "{} uses ForAllValues aws:TagKeys without requiring {req}",
                        s["Sid"]
                    );
                }
            }
        }
    }

    // §53.2 (coverage rank 17): the box role's Allow set is exactly this list; a new grant must be added
    // here on purpose (and reviewed).
    #[test]
    fn formats_53_2_the_iam_allow_set_is_exactly() {
        let mut got: Vec<String> = stmts(BOX_ROLE_PERMISSIONS)
            .iter()
            .filter(|s| s["Effect"] == "Allow")
            .flat_map(|s| {
                acts(s)
                    .into_iter()
                    .map(move |a| format!("{}:{a}", s["Sid"].as_str().unwrap()))
            })
            .collect();
        got.sort();
        let mut want = vec![
            "CreateExchangeKeysOnlyTagged:kms:CreateKey",
            "DecryptAnyConfiguredKeyUnderAttestation:kms:Decrypt",
            "DecryptAnyConfiguredKeyUnderAttestation:kms:GenerateDataKey",
            "ExtendRetention:s3:GetObjectRetention",
            "ExtendRetention:s3:PutObjectRetention",
            "ListVersions:s3:ListBucket",
            "ListVersions:s3:ListBucketVersions",
            "ReadReleaseLog:s3:GetObject",
            "ReadReleaseLog:s3:GetObjectVersion",
            "ReadSettings:iam:GetRole",
            "ReadSettings:iam:GetRolePolicy",
            "ReadSettings:iam:ListAttachedRolePolicies",
            "ReadSettings:iam:ListRolePolicies",
            "ReadSettings:kms:DescribeKey",
            "ReadSettings:kms:GetKeyPolicy",
            "ReadSettings:kms:ListAliases",
            "ReadSettings:kms:ListGrants",
            "ReadSettings:kms:ListResourceTags",
            "ReadSettings:rolesanywhere:GetProfile",
            "ReadSettings:rolesanywhere:GetTrustAnchor",
            "ReadSettings:rolesanywhere:ListProfiles",
            "ReadSettings:rolesanywhere:ListTrustAnchors",
            // FORMATS §71.10 / §71.12: read-only, bucket-level, the signing bucket only.
            "ReadSigningBucketSettings:s3:GetBucketObjectLockConfiguration",
            "ReadSigningBucketSettings:s3:GetBucketOwnershipControls",
            "ReadSigningBucketSettings:s3:GetBucketPolicy",
            "ReadSigningBucketSettings:s3:GetBucketVersioning",
            "ReadSigningBucketSettings:s3:GetEncryptionConfiguration",
            "ReadSigningBucketSettings:s3:GetLifecycleConfiguration",
            // FORMATS §71.27 (amends §70.7): read the sealed file's retention after the sealed-keys step.
            "ReadSealedRetention:s3:GetObjectRetention",
            "SigningObjects:s3:GetObject",
            "SigningObjects:s3:GetObjectVersion",
            "SigningObjects:s3:PutObject",
            "TagExchangeKeys:kms:TagResource",
        ];
        want.sort();
        assert_eq!(got, want);
        let rb = sid(BOX_ROLE_PERMISSIONS, "ReadSigningBucketSettings");
        assert_eq!(
            rb["Resource"], "arn:aws:s3:::{signing_bucket}",
            "bucket ARN only: no object ARNs, no other bucket"
        );
        // §71.27: read-only on sealed/* only; PutObjectRetention there stays denied (RetentionOnlyThere).
        let rs = sid(BOX_ROLE_PERMISSIONS, "ReadSealedRetention");
        assert_eq!(rs["Resource"], "arn:aws:s3:::{signing_bucket}/sealed/*");
        let deny = sid(BOX_ROLE_PERMISSIONS, "RetentionOnlyThere");
        assert_eq!(acts(&deny), ["s3:PutObjectRetention"]);
        assert!(!deny["NotResource"].to_string().contains("sealed/"));
    }

    // §52.4: the role may delete only exchange-tagged keys and only with a window of at least 30 days.
    #[test]
    fn role_deletion_rules() {
        // The grant itself lives in the exchange-key policy (BoxRetiresAfter30Days); IAM only denies.
        assert!(stmts(BOX_ROLE_PERMISSIONS)
            .iter()
            .all(|s| s["Sid"] != "RetireExchangeKeys"));
        assert_eq!(
            sid(BOX_ROLE_PERMISSIONS, "DeleteOnlyExchangeKeys")["Condition"]["StringNotEquals"]
                ["aws:ResourceTag/pb:purpose"],
            "exchange-key"
        );
        assert_eq!(
            sid(BOX_ROLE_PERMISSIONS, "DeleteOnlyAfter30Days")["Condition"]["NumericLessThan"]
                ["kms:ScheduleKeyDeletionPendingWindowInDays"],
            "30"
        );
    }

    // §50 / §51.5: S3 writes only with If-None-Match: * and only under the signing prefixes;
    // retention extension only there; deletes and governance bypass denied.
    #[test]
    fn role_s3_rules() {
        let prefixes = json!([
            "arn:aws:s3:::{signing_bucket}/identities/*",
            "arn:aws:s3:::{signing_bucket}/keys/*",
            "arn:aws:s3:::{signing_bucket}/rulebooks/*"
        ]);
        assert_eq!(
            sid(BOX_ROLE_PERMISSIONS, "ExtendRetention")["Resource"],
            prefixes
        );
        assert_eq!(
            sid(BOX_ROLE_PERMISSIONS, "RetentionOnlyThere")["NotResource"],
            prefixes
        );
        assert_eq!(
            sid(BOX_ROLE_PERMISSIONS, "WritesOnlyIfNoneMatchHeader")["Condition"]["Null"]
                ["s3:if-none-match"],
            "true"
        );
        assert_eq!(
            sid(BOX_ROLE_PERMISSIONS, "WritesOnlyIfNoneMatchStar")["Condition"]["StringNotEquals"]
                ["s3:if-none-match"],
            "*"
        );
        let w = sid(BOX_ROLE_PERMISSIONS, "SigningObjects");
        assert_eq!(list(&w["Resource"]).len(), 4);
        assert!(list(&w["Resource"])
            .iter()
            .all(|r| r.starts_with("arn:aws:s3:::{signing_bucket}/")));
        let deny = acts(&sid(BOX_ROLE_PERMISSIONS, "NeverChangeOrDelete"));
        for a in [
            "s3:Delete*",
            "s3:BypassGovernanceRetention",
            "s3:PutBucket*",
            "s3:PutObjectLegalHold",
        ] {
            assert!(deny.contains(&a.to_string()), "{a}");
        }
        assert_eq!(
            acts(&sid(BOX_ROLE_PERMISSIONS, "ReadReleaseLog")),
            ["s3:GetObject", "s3:GetObjectVersion"]
        );
    }

    // §43.4: the role trusts only Roles Anywhere from exactly the anchor set.
    #[test]
    fn trust_template() {
        let st = stmts(BOX_ROLE_TRUST);
        assert_eq!(st.len(), 1);
        let s = &st[0];
        assert_eq!(s["Effect"], "Allow");
        assert_eq!(
            s["Principal"],
            json!({"Service": "rolesanywhere.amazonaws.com"})
        );
        assert_eq!(
            acts(s),
            ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"]
        );
        assert_eq!(
            s["Condition"],
            json!({"ArnEquals": {"aws:SourceArn": "{anchor_arns}"}})
        );
    }

    #[test]
    fn wildcard_matcher() {
        assert!(matches("iam:Put*", "iam:PutRolePolicy"));
        assert!(!matches("iam:Put*", "iam:GetRole"));
        assert!(matches("kms:ReEncrypt*", "kms:ReEncryptFrom"));
        assert!(matches("s3:Delete*", "S3:DeleteObject"));
        assert!(!matches("kms:Decrypt", "kms:DecryptX"));
    }
}
