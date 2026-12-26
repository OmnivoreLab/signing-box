//! Bucket settings.
//!
//! One judgement for two buckets:
//! - the **signing bucket** (box account), read by the box in [`crate::check::check_box_settings`]: a
//!   mismatch refuses, because a door-planted archive-class object would stop every boot;
//! - the **ops bucket** (release log, operations account), read by pb-watch with its own read-only
//!   principal: a mismatch is an alarm, because every reader must be able to fetch every entry.
//!
//! Each must have exactly its template's bucket policy, `BucketOwnerEnforced` ownership (ACLs off),
//! SSE-S3 (`AES256`) default encryption only, versioning `Enabled`, the bucket owner paying for
//! requests, and no enabled lifecycle rule with a transition that could reach the guarded prefix.
//! A missing lifecycle configuration is fine; any other missing setting is a finding.

use crate::check::ReadError;
use crate::policy::{self, Vars};
use std::future::Future;

/// One lifecycle rule, as far as the judgement needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleRule {
    pub id: String,
    pub enabled: bool,
    /// The rule's prefix filter. `None` when it has no prefix restriction at all: no filter, an
    /// empty prefix, or a filter on tags or size only (all of which can reach any key).
    pub prefix: Option<String>,
    /// Any `Transition` or `NoncurrentVersionTransition`.
    pub transitions: bool,
    /// Any `Expiration` or `NoncurrentVersionExpiration`: once retention lapses these add delete
    /// markers or remove versions, so they count like transitions.
    pub expirations: bool,
}

/// What AWS says about a bucket. `None` means AWS answered that the setting is not configured
/// (e.g. `NoSuchBucketPolicy`); any other failure is a [`ReadError`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BucketSettings {
    /// GetBucketPolicy (JSON text).
    pub policy: Option<String>,
    /// GetBucketOwnershipControls `ObjectOwnership` values (one rule in practice).
    pub object_ownership: Option<Vec<String>>,
    /// GetBucketEncryption `SSEAlgorithm` of every rule.
    pub sse_algorithms: Option<Vec<String>>,
    /// GetBucketVersioning `Status` (`None` if never enabled).
    pub versioning: Option<String>,
    /// GetBucketRequestPayment `Payer`.
    pub request_payer: Option<String>,
    /// GetBucketLifecycleConfiguration rules.
    pub lifecycle: Option<Vec<LifecycleRule>>,
    /// GetObjectLockConfiguration (`None`: ObjectLockConfigurationNotFoundError).
    pub object_lock: Option<ObjectLock>,
}

/// A bucket's Object Lock configuration: whether it is enabled and its default retention, if any.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjectLock {
    pub enabled: bool,
    pub default_retention: Option<LockDefault>,
}

/// An Object Lock default retention: `COMPLIANCE` or `GOVERNANCE`, for whole days or years
/// (AWS allows exactly one of the two). Expected values come from the image configuration
/// (COMPLIANCE for at least 10 years on the prod log and at least 365 days
/// on other logs; GOVERNANCE is allowed off prod).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockDefault {
    pub mode: String,
    pub days: Option<u32>,
    pub years: Option<u32>,
}

/// Read-only bucket settings reads (s3:GetBucketPolicy, GetBucketOwnershipControls,
/// GetEncryptionConfiguration, GetBucketVersioning, GetBucketRequestPayment,
/// GetLifecycleConfiguration). Separate from [`crate::check::AwsReadPort`] so pb-watch implements
/// only this.
pub trait BucketReadPort: Send + Sync {
    /// `request_payment`: also read GetBucketRequestPayment (otherwise `request_payer` is `None`).
    fn s3_bucket_settings(
        &self,
        bucket: &str,
        request_payment: bool,
    ) -> impl Future<Output = Result<BucketSettings, ReadError>> + Send;
}

/// What a bucket is judged against.
#[derive(Debug, Clone)]
pub struct BucketRules<'a> {
    /// The bucket policy template (`templates::OPS_BUCKET` or `templates::SIGNING_BUCKET`).
    pub template: &'a str,
    pub vars: &'a Vars,
    /// Lifecycle transitions must not reach this prefix (`""`: the whole bucket).
    pub guarded_prefix: &'a str,
    /// Require the bucket owner to pay for requests (the public release log). The signing
    /// bucket belongs to the box's own account, so its reader skips this read and its permission.
    pub owner_pays: bool,
    /// The Object Lock the bucket must have: enabled, with exactly this default retention
    /// (the hard-delete protection the rollback rules rely on).
    pub object_lock: &'a LockDefault,
}

/// One way a bucket differs from its rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BucketFinding {
    Read(ReadError),
    /// A setting AWS says is not configured.
    Missing(&'static str),
    /// A setting with another value.
    Setting {
        what: &'static str,
        found: String,
    },
    PolicyMismatch {
        deployed_sha256: String,
        expected_sha256: String,
    },
    /// The deployed or rendered policy could not be normalized.
    Policy(String),
    /// An enabled lifecycle rule with a transition that can reach the guarded prefix.
    Lifecycle {
        rule: String,
    },
}

/// Whether a rule's prefix filter can match a key under `guarded`.
fn reaches(rule_prefix: Option<&str>, guarded: &str) -> bool {
    match rule_prefix {
        None => true,
        Some(p) => p.is_empty() || p.starts_with(guarded) || guarded.starts_with(p),
    }
}

/// Judge settings already read. Empty means compliant.
pub fn judge(s: &BucketSettings, r: &BucketRules<'_>) -> Vec<BucketFinding> {
    let mut out = vec![];
    match &s.policy {
        None => out.push(BucketFinding::Missing("bucket policy")),
        Some(doc) => {
            let digests = policy::normalize_str(doc)
                .and_then(|d| policy::digest(&d))
                .and_then(|d| {
                    let e = policy::render(r.template, r.vars).and_then(|e| policy::digest(&e))?;
                    Ok((d, e))
                });
            match digests {
                Ok((d, e)) if d == e => {}
                Ok((d, e)) => out.push(BucketFinding::PolicyMismatch {
                    deployed_sha256: d,
                    expected_sha256: e,
                }),
                Err(e) => out.push(BucketFinding::Policy(e.to_string())),
            }
        }
    }
    let exactly =
        |what: &'static str, v: &Option<Vec<String>>, want: &str, out: &mut Vec<_>| match v {
            None => out.push(BucketFinding::Missing(what)),
            Some(v) if !v.is_empty() && v.iter().all(|x| x == want) => {}
            Some(v) => out.push(BucketFinding::Setting {
                what,
                found: v.join(","),
            }),
        };
    exactly(
        "object ownership",
        &s.object_ownership,
        "BucketOwnerEnforced",
        &mut out,
    );
    exactly("default encryption", &s.sse_algorithms, "AES256", &mut out);
    let one = |what: &'static str, v: &Option<String>, want: &str, out: &mut Vec<_>| match v {
        None => out.push(BucketFinding::Missing(what)),
        Some(v) if v == want => {}
        Some(v) => out.push(BucketFinding::Setting {
            what,
            found: v.clone(),
        }),
    };
    one("versioning", &s.versioning, "Enabled", &mut out);
    if r.owner_pays {
        one("request payer", &s.request_payer, "BucketOwner", &mut out);
    }
    match &s.object_lock {
        None => out.push(BucketFinding::Missing("object lock")),
        Some(l) if !l.enabled => out.push(BucketFinding::Setting {
            what: "object lock",
            found: "disabled".into(),
        }),
        Some(l) if l.default_retention.as_ref() != Some(r.object_lock) => {
            out.push(BucketFinding::Setting {
                what: "object lock default retention",
                found: format!("{:?}", l.default_retention),
            })
        }
        Some(_) => {}
    }
    for rule in s.lifecycle.iter().flatten() {
        if rule.enabled
            && (rule.transitions || rule.expirations)
            && reaches(rule.prefix.as_deref(), r.guarded_prefix)
        {
            out.push(BucketFinding::Lifecycle {
                rule: rule.id.clone(),
            });
        }
    }
    out
}

impl LockDefault {
    /// A retention AWS can hold: COMPLIANCE or GOVERNANCE, exactly one of days or years, non-zero
    /// (the expectation comes from the image, still checked).
    pub fn is_valid(&self) -> bool {
        let one_period = match (self.days, self.years) {
            (Some(d), None) => d > 0,
            (None, Some(y)) => y > 0,
            _ => false,
        };
        (self.mode == "COMPLIANCE" || self.mode == "GOVERNANCE") && one_period
    }
}

/// `arn:aws:iam::<12 digits>:role/<path and name>` with no wildcard: IAM ARN conditions honour `*`
/// and `?`, so `arn:aws:iam::*:role/*` in the list would exempt every role.
///
fn exact_role_arn(a: &str) -> bool {
    let Some(rest) = a.strip_prefix("arn:aws:iam::") else {
        return false;
    };
    let Some((acct, role)) = rest.split_once(":role/") else {
        return false;
    };
    acct.len() == 12
        && acct.bytes().all(|b| b.is_ascii_digit())
        && !role.is_empty()
        && role
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-/".contains(&b))
}
/// Read and judge one bucket. A failed read is the only finding.
pub async fn check_bucket(
    port: &impl BucketReadPort,
    bucket: &str,
    rules: &BucketRules<'_>,
) -> Vec<BucketFinding> {
    if !rules.object_lock.is_valid() {
        return vec![BucketFinding::Missing("a valid expected object lock")];
    }
    match port.s3_bucket_settings(bucket, rules.owner_pays).await {
        Ok(s) => judge(&s, rules),
        Err(e) => vec![BucketFinding::Read(e)],
    }
}

/// The release-log (ops) bucket's check for pb-watch: its template, the
/// `entries/` guard and owner-pays. Findings are alarms for the caller, never a box refusal.
pub async fn check_ops_bucket(
    port: &impl BucketReadPort,
    ops_bucket: &str,
    release_publisher_role_arns: &[String],
    door_role_arn: &str,
    object_lock: &LockDefault,
) -> Vec<BucketFinding> {
    // The real ARNs come from infra; an empty list would render a policy nobody may publish
    // under, so it is a finding, not a pass.
    if release_publisher_role_arns.is_empty()
        || release_publisher_role_arns
            .iter()
            .any(|a| !exact_role_arn(a))
    {
        return vec![BucketFinding::Missing("release publisher role ARNs")];
    }
    // The door reads eif/ across accounts; an exact role ARN, never a wildcard.
    if !exact_role_arn(door_role_arn) {
        return vec![BucketFinding::Missing("door role ARN")];
    }
    let vars = Vars::default()
        .one("ops_bucket", ops_bucket)
        .one("door_role_arn", door_role_arn)
        .many(
            "release_publisher_role_arns",
            release_publisher_role_arns.to_vec(),
        );
    let rules = BucketRules {
        template: crate::templates::OPS_BUCKET,
        vars: &vars,
        guarded_prefix: "entries/",
        owner_pays: true,
        object_lock,
    };
    check_bucket(port, ops_bucket, &rules).await
}
#[cfg(test)]
const DOOR: &str = "arn:aws:iam::111122223333:role/pb-door";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::templates::{OPS_BUCKET, SIGNING_BUCKET};

    fn ops_vars() -> Vars {
        Vars::default()
            .one("ops_bucket", "pb-ops")
            .one("door_role_arn", DOOR)
            .many(
                "release_publisher_role_arns",
                vec!["arn:aws:iam::444455556666:role/pb-release-publisher".into()],
            )
    }

    fn lock() -> LockDefault {
        LockDefault {
            mode: "COMPLIANCE".into(),
            days: None,
            years: Some(10),
        }
    }

    fn good(template: &str, vars: &Vars) -> BucketSettings {
        BucketSettings {
            policy: Some(policy::render(template, vars).unwrap().to_string()),
            object_ownership: Some(vec!["BucketOwnerEnforced".into()]),
            sse_algorithms: Some(vec!["AES256".into()]),
            versioning: Some("Enabled".into()),
            request_payer: Some("BucketOwner".into()),
            lifecycle: None,
            object_lock: Some(ObjectLock {
                enabled: true,
                default_retention: Some(lock()),
            }),
        }
    }

    fn rule(prefix: Option<&str>, transitions: bool, enabled: bool) -> LifecycleRule {
        LifecycleRule {
            id: format!("{prefix:?}"),
            enabled,
            prefix: prefix.map(Into::into),
            transitions,
            expirations: false,
        }
    }

    // The ops bucket as deployed passes; each setting is judged on its own.
    #[test]
    fn ops_bucket_settings_judged() {
        let v = ops_vars();
        let r = BucketRules {
            template: OPS_BUCKET,
            vars: &v,
            guarded_prefix: "entries/",
            owner_pays: true,
            object_lock: Box::leak(Box::new(lock())),
        };
        assert_eq!(judge(&good(OPS_BUCKET, &v), &r), vec![]);
        let with = |f: &dyn Fn(&mut BucketSettings)| {
            let mut s = good(OPS_BUCKET, &v);
            f(&mut s);
            judge(&s, &r)
        };
        use BucketFinding::{Missing, Setting};
        let set = |what: &'static str, found: &str| Setting {
            what,
            found: found.into(),
        };
        let cases: Vec<(&str, Vec<BucketFinding>, BucketFinding)> = vec![
            (
                "no policy",
                with(&|s| s.policy = None),
                Missing("bucket policy"),
            ),
            (
                "no ownership",
                with(&|s| s.object_ownership = None),
                Missing("object ownership"),
            ),
            (
                "ACLs on",
                with(&|s| s.object_ownership = Some(vec!["ObjectWriter".into()])),
                set("object ownership", "ObjectWriter"),
            ),
            (
                "no encryption",
                with(&|s| s.sse_algorithms = None),
                Missing("default encryption"),
            ),
            (
                "KMS default",
                with(&|s| s.sse_algorithms = Some(vec!["aws:kms".into()])),
                set("default encryption", "aws:kms"),
            ),
            (
                "empty encryption",
                with(&|s| s.sse_algorithms = Some(vec![])),
                set("default encryption", ""),
            ),
            (
                "versioning suspended",
                with(&|s| s.versioning = Some("Suspended".into())),
                set("versioning", "Suspended"),
            ),
            (
                "versioning never",
                with(&|s| s.versioning = None),
                Missing("versioning"),
            ),
            (
                "requester pays",
                with(&|s| s.request_payer = Some("Requester".into())),
                set("request payer", "Requester"),
            ),
            (
                "payer unread",
                with(&|s| s.request_payer = None),
                Missing("request payer"),
            ),
        ];
        for (why, got, want) in cases {
            assert_eq!(got, vec![want], "{why}");
        }
        let mut other = good(OPS_BUCKET, &v);
        other.policy = Some(
            policy::render(OPS_BUCKET, &ops_vars().one("ops_bucket", "elsewhere"))
                .unwrap()
                .to_string(),
        );
        assert!(matches!(
            judge(&other, &r)[..],
            [BucketFinding::PolicyMismatch { .. }]
        ));
        let mut junk = good(OPS_BUCKET, &v);
        junk.policy = Some("{not json".into());
        assert!(matches!(judge(&junk, &r)[..], [BucketFinding::Policy(_)]));
    }

    // No lifecycle transition may reach entries/; rules elsewhere, disabled rules and
    // expiry-only rules are fine; a rule with no prefix restriction reaches everything.
    #[test]
    fn lifecycle_transitions_on_the_guarded_prefix() {
        let v = ops_vars();
        let r = BucketRules {
            template: OPS_BUCKET,
            vars: &v,
            guarded_prefix: "entries/",
            owner_pays: true,
            object_lock: Box::leak(Box::new(lock())),
        };
        let judged = |rules: Vec<LifecycleRule>| {
            let mut s = good(OPS_BUCKET, &v);
            s.lifecycle = Some(rules);
            judge(&s, &r).len()
        };
        assert_eq!(judged(vec![]), 0);
        assert_eq!(judged(vec![rule(Some("logs/"), true, true)]), 0);
        assert_eq!(
            judged(vec![rule(Some("entries/"), true, false)]),
            0,
            "disabled"
        );
        assert_eq!(
            judged(vec![rule(Some("entries/"), false, true)]),
            0,
            "neither transition nor expiration"
        );
        let mut exp_rule = rule(Some("entries/"), false, true);
        exp_rule.expirations = true;
        assert_eq!(
            judged(vec![exp_rule]),
            1,
            "an expiration reaching entries/ (NIT 3)"
        );
        for reaching in [
            None,
            Some(""),
            Some("e"),
            Some("entries/"),
            Some("entries/0000"),
        ] {
            assert_eq!(judged(vec![rule(reaching, true, true)]), 1, "{reaching:?}");
        }
        // The signing bucket guards the whole bucket.
        let sv = Vars::default()
            .one("signing_bucket", "pb-signing")
            .one("box_role_arn", "arn:aws:iam::111122223333:role/pb-box")
            .many("door_vpce_ids", vec!["vpce-0aaaaaaaaaaaaaaa1".into()]);
        let sr = BucketRules {
            template: SIGNING_BUCKET,
            vars: &sv,
            guarded_prefix: "",
            owner_pays: false,
            object_lock: Box::leak(Box::new(lock())),
        };
        let mut s = good(SIGNING_BUCKET, &sv);
        s.lifecycle = Some(vec![rule(Some("logs/"), true, true)]);
        assert!(matches!(
            judge(&s, &sr)[..],
            [BucketFinding::Lifecycle { .. }]
        ));
    }

    // The signing bucket's template refuses archive classes, SSE other than S3 and
    // SSE-C on every prefix, and keeps
    // s3:PutObjectRetention open for the box's retention extension.
    #[test]
    // "Present AND not equal" (StringNotEquals + Null false), never ...IfExists: with a Deny, AWS
    // evaluates a negated IfExists operator on an ABSENT key as true, so it would refuse every
    // normal write, which sends no storage-class or SSE header (local-stack review; IAM docs
    // "IfExists condition operators"). An absent header means STANDARD and the bucket default.
    fn signing_bucket_template_refuses_archive_and_foreign_encryption() {
        let p: serde_json::Value = serde_json::from_str(SIGNING_BUCKET).unwrap();
        let st = p["Statement"].as_array().unwrap();
        let by = |sid: &str| st.iter().find(|s| s["Sid"] == sid).unwrap().clone();
        assert!(
            st.iter().all(|s| s["Effect"] == "Deny"),
            "deny-only: IAM grants"
        );
        assert_eq!(
            by("StandardStorageOnly")["Condition"],
            serde_json::json!({"StringNotEquals": {"s3:x-amz-storage-class": "STANDARD"}, "Null": {"s3:x-amz-storage-class": "false"}})
        );
        assert_eq!(
            by("SseS3Only")["Condition"],
            serde_json::json!({"StringNotEquals": {"s3:x-amz-server-side-encryption": "AES256"}, "Null": {"s3:x-amz-server-side-encryption": "false"}})
        );
        assert_eq!(
            by("NoSseC")["Condition"],
            serde_json::json!({"Null": {"s3:x-amz-server-side-encryption-customer-algorithm": "false"}})
        );
        for sid in [
            "StandardStorageOnly",
            "SseS3Only",
            "NoSseC",
            "WritesNeedIfNoneMatch",
            "NoMultipart",
        ] {
            assert_eq!(
                by(sid)["Resource"],
                "arn:aws:s3:::{signing_bucket}/*",
                "{sid}: every prefix"
            );
        }
        // The conditional-write and multipart conditions themselves.
        assert_eq!(
            by("WritesNeedIfNoneMatch")["Condition"],
            serde_json::json!({"StringNotEquals": {"s3:if-none-match": "*"}, "Bool": {"s3:ObjectCreationOperation": "true"}})
        );
        assert_eq!(
            by("NoMultipart")["Condition"],
            serde_json::json!({"Bool": {"s3:ObjectCreationOperation": "false"}})
        );
        for t in [SIGNING_BUCKET, OPS_BUCKET] {
            assert!(
                !t.contains("IfExists"),
                "a negated IfExists Deny refuses absent headers"
            );
        }
        // security review M1: the box role reaches the signing bucket only through the door's endpoints.
        let m1 = by("BoxOnlyThroughTheDoorEndpoints");
        assert_eq!(
            m1["Principal"],
            serde_json::json!({"AWS": "{box_role_arn}"})
        );
        assert_eq!(m1["Action"], "s3:*");
        assert_eq!(
            m1["Condition"],
            serde_json::json!({"StringNotEquals": {"aws:SourceVpce": "{door_vpce_ids}"}})
        );
        assert!(!SIGNING_BUCKET.contains("s3:PutObjectRetention"));
        assert!(
            !SIGNING_BUCKET.contains("PutBucketPolicy"),
            "never lock the policy itself"
        );
        assert!(
            !OPS_BUCKET.contains("PutBucketPolicy"),
            "never lock the policy itself"
        );
    }

    /// Replication can neither plant objects, versions or delete markers in the signing bucket nor copy it
    /// out. Each action is denied for EVERY principal (no condition), the inbound ones on every object, the
    /// outbound ones on the bucket and its objects. No Allow is added (deny-only) and no new read for the box.
    #[test]
    fn signing_bucket_template_denies_replication_for_everyone() {
        let p: serde_json::Value = serde_json::from_str(SIGNING_BUCKET).unwrap();
        let st = p["Statement"].as_array().unwrap();
        let objects = serde_json::json!("arn:aws:s3:::{signing_bucket}/*");
        let both = serde_json::json!([
            "arn:aws:s3:::{signing_bucket}",
            "arn:aws:s3:::{signing_bucket}/*"
        ]);
        for (action, resource) in [
            ("s3:ReplicateObject", &objects),
            ("s3:ReplicateDelete", &objects),
            ("s3:ReplicateTags", &objects),
            ("s3:ObjectOwnerOverrideToBucketOwner", &objects),
            ("s3:InitiateReplication", &both),
            ("s3:PutReplicationConfiguration", &both),
        ] {
            let denying: Vec<&serde_json::Value> = st
                .iter()
                .filter(|s| {
                    s["Action"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|x| x == action))
                })
                .collect();
            assert_eq!(denying.len(), 1, "{action}: exactly one statement");
            let s = denying[0];
            assert_eq!(s["Effect"], "Deny", "{action}");
            assert_eq!(s["Principal"], "*", "{action}: every principal");
            assert!(s.get("Condition").is_none(), "{action}: unconditional");
            assert_eq!(&s["Resource"], resource, "{action}");
        }
        // Nothing else changed shape: still deny-only, no replication read for the box.
        assert!(st.iter().all(|s| s["Effect"] == "Deny"));
        assert!(!SIGNING_BUCKET.contains("GetReplicationConfiguration"));
    }

    const ATTESTATION_KEY: &str = concat!(
        "arn:aws:s3:::{ops_bucket}/attestations/",
        "????????????????????????????????????????????????",
        "????????????????????????????????????????????????",
        ".json"
    );

    #[test]
    fn both_bucket_templates_refuse_a_server_side_copy() {
        // A CopyObject (or UploadPartCopy) is s3:PutObject with the copy-source header. A copy is an
        // object-creating call that takes If-None-Match, so WritesNeedIfNoneMatch alone lets it through; the box,
        // the door and the publisher never copy. Present-only (Null false), never ...IfExists: a Deny keyed on an
        // absent header must not touch a normal create-only Put.
        for (name, t, bucket) in [
            ("signing", SIGNING_BUCKET, "{signing_bucket}"),
            ("ops", OPS_BUCKET, "{ops_bucket}"),
        ] {
            let p: serde_json::Value = serde_json::from_str(t).unwrap();
            let copies: Vec<_> = p["Statement"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|s| s.to_string().contains("x-amz-copy-source"))
                .cloned()
                .collect();
            assert_eq!(
                copies,
                vec![serde_json::json!({
                    "Sid": "NoServerSideCopy",
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:PutObject",
                    "Resource": format!("arn:aws:s3:::{bucket}/*"),
                    "Condition": {"Null": {"s3:x-amz-copy-source": "false"}}
                })],
                "{name} bucket: exactly one copy Deny, for every principal and prefix, with exactly this condition"
            );
        }
    }

    // Only the publisher may create entries, only under 12-character .json names; the
    // public may read and list entries/ only, and read attestations/<pcr0>.json by key.
    #[test]
    fn ops_bucket_template_shape() {
        let p: serde_json::Value = serde_json::from_str(OPS_BUCKET).unwrap();
        let st = p["Statement"].as_array().unwrap();
        let allows: Vec<_> = st.iter().filter(|s| s["Effect"] == "Allow").collect();
        // The five Allow statements include PublicReadAttestations.
        assert_eq!(allows.len(), 5);
        // The door, and only the door, reads eif/ (not public).
        let eif = st.iter().find(|s| s["Sid"] == "DoorReadsEif").unwrap();
        assert_eq!(
            eif["Principal"],
            serde_json::json!({"AWS": "{door_role_arn}"})
        );
        assert_eq!(
            (eif["Action"].as_str(), eif["Resource"].as_str()),
            (
                Some("s3:GetObject"),
                Some("arn:aws:s3:::{ops_bucket}/eif/*")
            )
        );
        let put = st
            .iter()
            .find(|s| s["Sid"] == "PublisherCreatesEntries")
            .unwrap();
        assert_eq!(
            put["Principal"],
            serde_json::json!({"AWS": "{release_publisher_role_arns}"})
        );
        assert_eq!(
            put["Resource"],
            serde_json::json!([
                "arn:aws:s3:::{ops_bucket}/entries/????????????.json",
                ATTESTATION_KEY,
                "arn:aws:s3:::{ops_bucket}/eif/*"
            ])
        );
        // Archived attestations, <pcr0>.json (96 hex). Public read by exact key only, no
        // listing (verifiers fetch by key); create-only like every write here.
        let att = st
            .iter()
            .find(|s| s["Sid"] == "PublicReadAttestations")
            .unwrap();
        assert_eq!(att["Principal"], "*");
        assert_eq!(att["Resource"], ATTESTATION_KEY);
        let read = serde_json::json!(["s3:GetObject", "s3:GetObjectVersion"]);
        assert_eq!(att["Action"], read);
        // Listing stays entries/ only (a broader prefix would list attestations/ too).
        let list = st.iter().find(|s| s["Sid"] == "PublicListEntries").unwrap();
        assert_eq!(
            list["Condition"],
            serde_json::json!({"StringLike": {"s3:prefix": "entries/*"}})
        );
        let entries = st.iter().find(|s| s["Sid"] == "PublicReadEntries").unwrap();
        assert_eq!(entries["Action"], read);
        assert_eq!(entries["Resource"], "arn:aws:s3:::{ops_bucket}/entries/*");
        // Only these three statements grant anything to the public.
        let public: Vec<_> = allows
            .iter()
            .filter(|s| s["Principal"] == "*")
            .map(|s| s["Sid"].as_str().unwrap())
            .collect();
        assert_eq!(
            public,
            [
                "PublicReadEntries",
                "PublicReadAttestations",
                "PublicListEntries"
            ]
        );
        // In the same account an identity-policy allow would
        // be enough, so only an explicit Deny makes the publisher the only writer.
        let only = st
            .iter()
            .find(|s| s["Sid"] == "OnlyThePublisherWrites")
            .unwrap();
        assert_eq!(only["Effect"], "Deny");
        assert_eq!(only["Resource"], "arn:aws:s3:::{ops_bucket}/*");
        assert_eq!(
            only["Condition"],
            serde_json::json!({"ArnNotEquals": {"aws:PrincipalArn": "{release_publisher_role_arns}"}})
        );
        let names = st.iter().find(|s| s["Sid"] == "OnlyEntryNames").unwrap();
        assert_eq!(names["NotResource"], put["Resource"]);
        for s in &allows {
            if s["Principal"] == "*" {
                let a = s["Action"].to_string();
                assert!(!a.contains("Put") && !a.contains("Delete"), "{a}");
            }
        }
    }
}

#[cfg(test)]
mod ops_entry_tests {
    use super::*;
    use std::sync::Mutex;

    struct Port {
        s: BucketSettings,
        asked: Mutex<Vec<(String, bool)>>,
    }
    impl BucketReadPort for Port {
        async fn s3_bucket_settings(
            &self,
            bucket: &str,
            request_payment: bool,
        ) -> Result<BucketSettings, ReadError> {
            self.asked
                .lock()
                .unwrap()
                .push((bucket.into(), request_payment));
            Ok(self.s.clone())
        }
    }

    fn lk() -> LockDefault {
        LockDefault {
            mode: "COMPLIANCE".into(),
            days: None,
            years: Some(10),
        }
    }

    fn block<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        match f
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("pended"),
        }
    }

    // pb-watch's entry point uses the ops template, guards entries/ and
    // reads (and requires) the payer.
    #[test]
    fn check_ops_bucket_wiring() {
        let pubr = "arn:aws:iam::444455556666:role/pb-release-publisher";
        let vars = Vars::default()
            .one("ops_bucket", "pb-ops")
            .one("door_role_arn", DOOR)
            .many("release_publisher_role_arns", vec![pubr.into()]);
        let good = BucketSettings {
            policy: Some(
                policy::render(crate::templates::OPS_BUCKET, &vars)
                    .unwrap()
                    .to_string(),
            ),
            object_ownership: Some(vec!["BucketOwnerEnforced".into()]),
            sse_algorithms: Some(vec!["AES256".into()]),
            versioning: Some("Enabled".into()),
            request_payer: Some("BucketOwner".into()),
            lifecycle: Some(vec![LifecycleRule {
                id: "logs".into(),
                enabled: true,
                prefix: Some("logs/".into()),
                transitions: true,
                expirations: false,
            }]),
            object_lock: Some(ObjectLock {
                enabled: true,
                default_retention: Some(lk()),
            }),
        };
        let p = Port {
            s: good.clone(),
            asked: Mutex::new(vec![]),
        };
        assert_eq!(
            block(check_ops_bucket(&p, "pb-ops", &[pubr.into()], DOOR, &lk())),
            vec![]
        );
        assert_eq!(p.asked.lock().unwrap()[..], [("pb-ops".to_string(), true)]);
        let mut bad = good.clone();
        bad.lifecycle.as_mut().unwrap()[0].prefix = Some("entries/".into());
        let p = Port {
            s: bad,
            asked: Mutex::new(vec![]),
        };
        assert_eq!(
            block(check_ops_bucket(&p, "pb-ops", &[pubr.into()], DOOR, &lk())),
            vec![BucketFinding::Lifecycle {
                rule: "logs".into()
            }]
        );
        // Another publisher in the deployed policy is a mismatch.
        let p = Port {
            s: good,
            asked: Mutex::new(vec![]),
        };
        assert!(matches!(
            block(check_ops_bucket(
                &p,
                "pb-ops",
                &["arn:aws:iam::444455556666:role/other".into()],
                DOOR,
                &lk()
            ))[..],
            [BucketFinding::PolicyMismatch { .. }]
        ));
    }

    fn ops_good(arns: &[String]) -> BucketSettings {
        let vars = Vars::default()
            .one("ops_bucket", "pb-ops")
            .one("door_role_arn", DOOR)
            .many("release_publisher_role_arns", arns.to_vec());
        BucketSettings {
            policy: Some(
                policy::render(crate::templates::OPS_BUCKET, &vars)
                    .unwrap()
                    .to_string(),
            ),
            object_ownership: Some(vec!["BucketOwnerEnforced".into()]),
            sse_algorithms: Some(vec!["AES256".into()]),
            versioning: Some("Enabled".into()),
            request_payer: Some("BucketOwner".into()),
            lifecycle: None,
            object_lock: Some(ObjectLock {
                enabled: true,
                default_retention: Some(lk()),
            }),
        }
    }

    // check_ops_bucket judges against the lock it is given.
    #[test]
    fn ops_check_uses_given_lock() {
        let arns = vec!["arn:aws:iam::444455556666:role/pb-release-publisher".to_string()];
        let p = Port {
            s: ops_good(&arns),
            asked: Mutex::new(vec![]),
        };
        let dev = LockDefault {
            mode: "GOVERNANCE".into(),
            days: Some(1),
            years: None,
        };
        assert!(matches!(
            block(check_ops_bucket(&p, "pb-ops", &arns, DOOR, &dev))[..],
            [BucketFinding::Setting {
                what: "object lock default retention",
                ..
            }]
        ));
    }

    // One bad ARN in a list refuses; two publishers render as arrays
    // in both the Principal and the ArnNotEquals Deny, and judge clean.
    #[test]
    fn ops_publisher_lists() {
        let a = "arn:aws:iam::444455556666:role/pb-release-publisher".to_string();
        let b = "arn:aws:iam::444455556666:role/pb-release-publisher-2".to_string();
        let p = Port {
            s: ops_good(std::slice::from_ref(&a)),
            asked: Mutex::new(vec![]),
        };
        assert_eq!(
            block(check_ops_bucket(
                &p,
                "pb-ops",
                &[a.clone(), "role/x".into()],
                DOOR,
                &lk()
            )),
            vec![BucketFinding::Missing("release publisher role ARNs")]
        );
        assert!(p.asked.lock().unwrap().is_empty(), "refused before reading");
        let two = [a.clone(), b.clone()];
        let p = Port {
            s: ops_good(&two),
            asked: Mutex::new(vec![]),
        };
        assert_eq!(
            block(check_ops_bucket(&p, "pb-ops", &two, DOOR, &lk())),
            vec![]
        );
        let doc: serde_json::Value = serde_json::from_str(p.s.policy.as_ref().unwrap()).unwrap();
        let st = doc["Statement"].as_array().unwrap();
        let by = |sid: &str| st.iter().find(|s| s["Sid"] == sid).unwrap().clone();
        assert_eq!(
            by("PublisherCreatesEntries")["Principal"]["AWS"],
            serde_json::json!([a, b])
        );
        assert_eq!(
            by("OnlyThePublisherWrites")["Condition"]["ArnNotEquals"]["aws:PrincipalArn"],
            serde_json::json!([a, b])
        );
    }
}

#[cfg(test)]
mod lock_tests {
    use super::*;

    fn lock(mode: &str, days: Option<u32>, years: Option<u32>) -> LockDefault {
        LockDefault {
            mode: mode.into(),
            days,
            years,
        }
    }

    // Object Lock enabled with exactly the expected default retention.
    #[test]
    fn object_lock_judged() {
        let want = lock("COMPLIANCE", None, Some(10));
        let vars = Vars::default()
            .one("signing_bucket", "pb-signing")
            .one("box_role_arn", "arn:aws:iam::111122223333:role/pb-box")
            .many("door_vpce_ids", vec!["vpce-0aaaaaaaaaaaaaaa1".into()]);
        let r = BucketRules {
            template: crate::templates::SIGNING_BUCKET,
            vars: &vars,
            guarded_prefix: "",
            owner_pays: false,
            object_lock: &want,
        };
        let with = |l: Option<ObjectLock>| {
            let s = BucketSettings {
                policy: Some(
                    policy::render(crate::templates::SIGNING_BUCKET, &vars)
                        .unwrap()
                        .to_string(),
                ),
                object_ownership: Some(vec!["BucketOwnerEnforced".into()]),
                sse_algorithms: Some(vec!["AES256".into()]),
                versioning: Some("Enabled".into()),
                request_payer: None,
                lifecycle: None,
                object_lock: l,
            };
            judge(&s, &r)
        };
        let on = |d: Option<LockDefault>| {
            Some(ObjectLock {
                enabled: true,
                default_retention: d,
            })
        };
        assert_eq!(with(on(Some(want.clone()))), vec![]);
        assert_eq!(with(None), vec![BucketFinding::Missing("object lock")]);
        assert!(matches!(
            with(Some(ObjectLock {
                enabled: false,
                default_retention: Some(want.clone())
            }))[..],
            [BucketFinding::Setting {
                what: "object lock",
                ..
            }]
        ));
        for (why, d) in [
            ("no default", None),
            ("governance", Some(lock("GOVERNANCE", None, Some(10)))),
            ("shorter", Some(lock("COMPLIANCE", None, Some(1)))),
            ("days not years", Some(lock("COMPLIANCE", Some(3650), None))),
        ] {
            assert!(
                matches!(
                    with(on(d))[..],
                    [BucketFinding::Setting {
                        what: "object lock default retention",
                        ..
                    }]
                ),
                "{why}"
            );
        }
    }

    struct Never;
    impl BucketReadPort for Never {
        async fn s3_bucket_settings(&self, _: &str, _: bool) -> Result<BucketSettings, ReadError> {
            panic!("must not read with no publisher roles")
        }
    }

    // An empty
    // or malformed list is a finding before any read.
    #[test]
    fn ops_check_refuses_empty_publisher_list() {
        let l = lock("COMPLIANCE", None, Some(10));
        let run = |arns: &[String]| {
            let mut f = std::pin::pin!(check_ops_bucket(&Never, "pb-ops", arns, DOOR, &l));
            match f
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
            {
                std::task::Poll::Ready(v) => v,
                std::task::Poll::Pending => panic!("pended"),
            }
        };
        for arns in [
            vec![],
            vec!["".to_string()],
            vec!["role/pb-release-publisher".to_string()],
        ] {
            assert_eq!(
                run(&arns),
                vec![BucketFinding::Missing("release publisher role ARNs")],
                "{arns:?}"
            );
        }
        // The door ARN must be an exact role ARN too, checked before reading.
        let pubs = ["arn:aws:iam::444455556666:role/pb-release-publisher".to_string()];
        for door in [
            "",
            "arn:aws:iam::*:role/*",
            "arn:aws:iam::111122223333:role/pb-*",
            "pb-door",
        ] {
            let mut f = std::pin::pin!(check_ops_bucket(&Never, "pb-ops", &pubs, door, &l));
            let got = match f
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
            {
                std::task::Poll::Ready(v) => v,
                std::task::Poll::Pending => panic!("pended"),
            };
            assert_eq!(
                got,
                vec![BucketFinding::Missing("door role ARN")],
                "{door:?}"
            );
        }
    }
}

#[cfg(test)]
mod validity_tests {
    use super::*;

    // Exact role ARNs only, no wildcards.
    #[test]
    fn exact_role_arns_only() {
        for ok in [
            "arn:aws:iam::444455556666:role/pb-release-publisher",
            "arn:aws:iam::444455556666:role/path/to/ReleasePublisher+x=y,z.@_-",
        ] {
            assert!(exact_role_arn(ok), "{ok}");
        }
        for bad in [
            "arn:aws:iam::*:role/*",
            "arn:aws:iam::444455556666:role/*",
            "arn:aws:iam::444455556666:role/pb-?",
            "arn:aws:iam::44445555666:role/x",
            "arn:aws:iam::444455556666:user/x",
            "arn:aws:iam::444455556666:role/",
            "arn:aws-cn:iam::444455556666:role/x",
            "",
        ] {
            assert!(!exact_role_arn(bad), "{bad}");
        }
    }

    // An impossible expected retention is never "matched".
    #[test]
    fn lock_default_validity() {
        let l = |m: &str, d: Option<u32>, y: Option<u32>| LockDefault {
            mode: m.into(),
            days: d,
            years: y,
        };
        assert!(l("COMPLIANCE", None, Some(10)).is_valid());
        assert!(l("GOVERNANCE", Some(1), None).is_valid());
        for bad in [
            l("compliance", None, Some(10)),
            l("COMPLIANCE", None, None),
            l("COMPLIANCE", Some(1), Some(1)),
            l("COMPLIANCE", Some(0), None),
            l("COMPLIANCE", None, Some(0)),
        ] {
            assert!(!bad.is_valid(), "{bad:?}");
        }
    }
}
