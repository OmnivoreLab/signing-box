//! The AWS settings check itself. Reads through [`AwsReadPort`] (implemented by
//! box-main over box-transport) and compares with the image's templates and configuration.
//! Any mismatch or failed read refuses; nothing is ever changed.

use crate::policy::{self, Vars};
use crate::templates;
use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;

/// A failed AWS read (any error, timeout or unexpected reply). Always a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadError {
    pub what: String,
    pub request_id: Option<String>,
}

/// `DescribeKey` metadata the check judges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub arn: String,
    pub enabled: bool,
    /// `KeyState`, e.g. `Enabled`, `PendingImport`.
    pub key_state: String,
    /// `KeyManager`: must be `CUSTOMER`.
    pub key_manager: String,
    /// `Origin`: `AWS_KMS` or `EXTERNAL`.
    pub origin: String,
    pub key_spec: String,
    pub key_usage: String,
    pub multi_region: bool,
    pub custom_key_store_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchorInfo {
    pub arn: String,
    pub enabled: bool,
    /// `source.sourceType`: only `CERTIFICATE_BUNDLE` is accepted.
    pub source_type: String,
    /// The registered CERTIFICATE_BUNDLE as DER certificates (PEM decoded by the port).
    pub bundle_der: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileInfo {
    pub arn: String,
    pub enabled: bool,
    pub role_arns: Vec<String>,
    pub managed_policy_arns: Vec<String>,
    pub session_policy: Option<String>,
    pub duration_seconds: u32,
}

/// IAM `GetRole`, as far as the check judges it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleInfo {
    /// The role's trust policy document (URL-decoded JSON text).
    pub trust_policy: String,
    /// `MaxSessionDuration` in seconds; `None` when the answer carries none (refused for the box role).
    pub max_session_duration: Option<u32>,
}

/// The box role's only allowed `MaxSessionDuration`: sessions of the box role (direct AssumeRole included) last
/// at most an hour, as the Roles Anywhere profile's.
pub const BOX_ROLE_MAX_SESSION_SECONDS: u32 = 3600;

/// Read-only view of the AWS APIs the check needs. Every method returns exactly what AWS says.
pub trait AwsReadPort: Send + Sync {
    fn kms_describe_key(
        &self,
        key_arn: &str,
    ) -> impl Future<Output = Result<KeyInfo, ReadError>> + Send;
    /// The key's `default` policy document (JSON text).
    fn kms_get_key_policy(
        &self,
        key_arn: &str,
    ) -> impl Future<Output = Result<String, ReadError>> + Send;
    /// Grant ids on the key (all pages).
    fn kms_list_grants(
        &self,
        key_arn: &str,
    ) -> impl Future<Output = Result<Vec<String>, ReadError>> + Send;
    /// Tags as (key, value) pairs (all pages).
    fn kms_list_resource_tags(
        &self,
        key_arn: &str,
    ) -> impl Future<Output = Result<Vec<(String, String)>, ReadError>> + Send;
    /// The role as IAM GetRole answers: its trust policy and MaxSessionDuration.
    fn iam_get_role(
        &self,
        role_name: &str,
    ) -> impl Future<Output = Result<RoleInfo, ReadError>> + Send;
    /// Inline policy names (all pages).
    fn iam_list_role_policies(
        &self,
        role_name: &str,
    ) -> impl Future<Output = Result<Vec<String>, ReadError>> + Send;
    /// One inline policy document (URL-decoded JSON text).
    fn iam_get_role_policy(
        &self,
        role_name: &str,
        policy_name: &str,
    ) -> impl Future<Output = Result<String, ReadError>> + Send;
    /// Attached managed policy ARNs (all pages).
    fn iam_list_attached_role_policies(
        &self,
        role_name: &str,
    ) -> impl Future<Output = Result<Vec<String>, ReadError>> + Send;
    /// Every trust anchor in the account (all pages).
    fn ra_list_trust_anchors(
        &self,
    ) -> impl Future<Output = Result<Vec<TrustAnchorInfo>, ReadError>> + Send;
    fn ra_get_profile(
        &self,
        profile_arn: &str,
    ) -> impl Future<Output = Result<ProfileInfo, ReadError>> + Send;
    /// Every profile in the account (all pages).
    fn ra_list_profiles(&self) -> impl Future<Output = Result<Vec<ProfileInfo>, ReadError>> + Send;
}

/// From the box image configuration, never from stored objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expectations {
    pub account: String,
    pub region: String,
    pub box_role_name: String,
    pub box_role_arn: String,
    pub sealing_key_arn: String,
    pub passphrase_key_arn: String,
    /// The one mode A rule-book key, from the image.
    pub rulebook_key_arn: String,
    /// The older mode A rule-book keys the image lists (oldest first; every entry but the encrypting last one).
    /// Rule books written under them are still decrypted with them, so the full check reads each of them as it
    /// reads `rulebook_key_arn`.
    pub older_rulebook_key_arns: Vec<String>,
    /// The box's own Roles Anywhere trust anchor: the ONLY one that may be enabled in the account.
    pub trust_anchor_arn: String,
    pub profile_arn: String,
    /// The inline policy name the box role's permission template is deployed under.
    pub role_policy_name: String,
    /// Signing-account bucket (identities/, keys/, rulebooks/, sealed/) and the ops bucket (release log).
    pub signing_bucket: String,
    /// The signing bucket's Object Lock default retention, from the image:
    /// COMPLIANCE for at least 10 years on the prod log and at least 365 days on other logs;
    /// GOVERNANCE is allowed off prod.
    pub signing_bucket_lock: crate::bucket::LockDefault,
    pub ops_bucket: String,
    /// The named key-admin role (activation tooling): the only principal allowed PutKeyPolicy on keys
    /// following the live PCR0 set, and deletion of a retired sealing key.
    pub key_admin_role_arn: String,
    /// The door EC2 instance role: named in the sealing-key policy for the sealed-keys
    /// step only, and checked to hold no KMS permission of its own.
    pub door_role_name: String,
    pub door_role_arn: String,
    /// The inline policy name the door role's permission template is deployed under.
    pub door_role_policy_name: String,
    /// The door instance's VPC: the door role's KMS and S3 grants require
    /// `aws:ec2InstanceSourceVPC` = this, so its credentials are useless on an instance elsewhere.
    pub door_vpc_id: String,
    /// The door VPC's KMS interface and S3 gateway endpoint ids: the door's KMS and
    /// S3 grants require `aws:SourceVpce` to be one of them, so copied credentials get nothing elsewhere.
    pub door_vpce_ids: Vec<String>,
}

/// What the release log says about box versions (supplied by box-freshness / pb-releaselog).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReleaseView {
    /// This box's own PCR0 (96 lowercase hex).
    pub own_pcr0: String,
    /// Activated and not switched off.
    pub live_pcr0s: BTreeSet<String>,
    /// Activated, then switched off.
    pub switched_off_pcr0s: BTreeSet<String>,
}

/// Why the box refuses to sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Read(ReadError),
    /// A document differs from the rendered template (digests of both, for the record).
    PolicyMismatch {
        kind: &'static str,
        arn: String,
        deployed_sha256: String,
        expected_sha256: String,
    },
    Policy {
        kind: &'static str,
        arn: String,
        reason: String,
    },
    Grants {
        arn: String,
        count: usize,
    },
    KeyDisabled(String),
    WrongAccount {
        arn: String,
    },
    /// Key metadata not allowed for this kind of key.
    KeyProperties {
        arn: String,
        reason: String,
    },
    /// A key policy lists a PCR0 that was never activated (unknown code would have access).
    UnknownPcr0 {
        arn: String,
        pcr0: String,
    },
    /// A key policy that must name this box's PCR0 does not.
    OwnPcr0Missing {
        arn: String,
    },
    RoleExtraPolicies {
        inline: Vec<String>,
        managed: Vec<String>,
    },
    TrustAnchor(String),
    Profile(String),
    /// The door instance role has a permission it must not have.
    DoorRole(String),
    /// The signing bucket's settings differ from the expected ones (policy, ownership,
    /// encryption, versioning or lifecycle).
    Bucket {
        bucket: String,
        findings: Vec<crate::bucket::BucketFinding>,
    },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AWS settings refused: {self:?}")
    }
}

impl std::error::Error for Refusal {}

/// Not a refusal, but watchers must hear about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Alarm {
    SwitchedOffPcr0Listed { arn: String, pcr0: String },
}

/// One document the check read, for the attested read-out.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Item {
    pub kind: &'static str,
    pub arn: String,
    /// SHA-256 of the canonical normalized document (or of the bundle / profile summary).
    pub document_sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub items: Vec<Item>,
    pub alarms: Vec<Alarm>,
}

fn read<T>(r: Result<T, ReadError>) -> Result<T, Refusal> {
    r.map_err(Refusal::Read)
}

fn account_of(arn: &str) -> Option<&str> {
    // arn:partition:service:region:account:resource
    arn.split(':').nth(4)
}

const PCR0_CONDITION: &str = "kms:RecipientAttestation:PCR0";

// Read-out item kinds (`AwsSettingsItem.kind`) and what each digest covers. A
// watcher reading the same setting computes the same SHA-256 over the same canonical JSON:
/// Normalized key policy (`policy::normalize`).
pub const KIND_KEY_POLICY: &str = "kms_key_policy";
/// JSON array of the key's grant ids, sorted (`[]` when the check passes).
pub const KIND_GRANTS: &str = "kms_grants";
/// Normalized role trust policy.
pub const KIND_TRUST_POLICY: &str = "iam_trust_policy";
/// Normalized inline role permission policy.
pub const KIND_ROLE_POLICY: &str = "iam_role_policy";
/// `{"arn", "enabled", "certificates": [base64url DER, ...]}` of the box's own trust anchor.
pub const KIND_TRUST_ANCHOR: &str = "ra_trust_anchor";
/// `{"arn", "enabled", "roleArns", "managedPolicyArns", "sessionPolicy", "durationSeconds"}`.
pub const KIND_PROFILE: &str = "ra_profile";

fn digest_json(v: &serde_json::Value) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(
        pb_formats::canonical::canonical_bytes(v).unwrap_or_default(),
    ))
}

fn grants_digest(grants: &[String]) -> String {
    let mut g = grants.to_vec();
    g.sort();
    digest_json(&serde_json::json!(g))
}

fn anchor_digest(a: &TrustAnchorInfo) -> String {
    let certs: Vec<String> = a
        .bundle_der
        .iter()
        .map(|d| pb_formats::B64u::encode(d).0)
        .collect();
    digest_json(&serde_json::json!({"arn": a.arn, "enabled": a.enabled, "certificates": certs}))
}

fn profile_digest(p: &ProfileInfo) -> String {
    digest_json(&serde_json::json!({
        "arn": p.arn, "enabled": p.enabled, "roleArns": p.role_arns,
        "managedPolicyArns": p.managed_policy_arns, "sessionPolicy": p.session_policy,
        "durationSeconds": p.duration_seconds,
    }))
}

/// PCR0 values listed under `kms:RecipientAttestation:PCR0` in any condition of the policy.
fn listed_pcr0s(doc: &serde_json::Value) -> Vec<String> {
    let mut out = BTreeSet::new();
    // Only Allow statements grant to a PCR0. The NoDebugEnclave Deny names the
    // all-zero PCR0 to refuse it; the template comparison still pins that statement exactly.
    for s in doc["Statement"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["Effect"] == "Allow")
    {
        for (_, keys) in s["Condition"].as_object().into_iter().flatten() {
            for v in keys[PCR0_CONDITION].as_array().into_iter().flatten() {
                if let Some(p) = v.as_str() {
                    out.insert(p.to_string());
                }
            }
        }
    }
    out.into_iter().collect()
}

/// Judges each listed PCR0 against the release log.
fn judge_pcr0s(
    arn: &str,
    listed: &[String],
    view: &ReleaseView,
    report: &mut Report,
) -> Result<(), Refusal> {
    let lower: Vec<String> = listed.iter().map(|p| p.to_ascii_lowercase()).collect();
    if !lower.contains(&view.own_pcr0) {
        return Err(Refusal::OwnPcr0Missing { arn: arn.into() });
    }
    for p in &lower {
        if view.live_pcr0s.contains(p) {
            continue;
        }
        if view.switched_off_pcr0s.contains(p) {
            report.alarms.push(Alarm::SwitchedOffPcr0Listed {
                arn: arn.into(),
                pcr0: p.clone(),
            });
            continue;
        }
        return Err(Refusal::UnknownPcr0 {
            arn: arn.into(),
            pcr0: p.clone(),
        });
    }
    Ok(())
}

fn compare(
    kind: &'static str,
    arn: &str,
    deployed: &serde_json::Value,
    expected: &serde_json::Value,
) -> Result<String, Refusal> {
    let d = policy::digest(deployed).map_err(|e| Refusal::Policy {
        kind,
        arn: arn.into(),
        reason: e.to_string(),
    })?;
    let e = policy::digest(expected).map_err(|e| Refusal::Policy {
        kind,
        arn: arn.into(),
        reason: e.to_string(),
    })?;
    if d != e {
        return Err(Refusal::PolicyMismatch {
            kind,
            arn: arn.into(),
            deployed_sha256: d,
            expected_sha256: e,
        });
    }
    Ok(d)
}

/// The door instance role is assumable only by EC2, has no managed policies, and
/// exactly one inline policy equal to the door-role template (S3 `sealed/` list, read and create-only
/// put; nothing else). Its only KMS access is the sealing-key policy's attested statement.
async fn check_door_role(
    port: &impl AwsReadPort,
    exp: &Expectations,
    report: &mut Report,
) -> Result<(), Refusal> {
    let arn = &exp.door_role_arn;
    // The role whose policies are read (by name) must be the role the
    // sealing-key policy grants (by ARN): `arn:aws:iam::{account}:role/[path/]{name}`.
    let ties = arn
        .strip_prefix(&format!("arn:aws:iam::{}:role/", exp.account))
        .is_some_and(|rest| {
            rest == exp.door_role_name || rest.ends_with(&format!("/{}", exp.door_role_name))
        });
    let vpc = exp.door_vpc_id.strip_prefix("vpc-").unwrap_or("");
    if !(8..=17).contains(&vpc.len())
        || !vpc
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Refusal::DoorRole(format!(
            "door VPC id {:?} is not vpc-<8..17 hex>",
            exp.door_vpc_id
        )));
    }
    let vpce_ok = |v: &String| {
        v.strip_prefix("vpce-").is_some_and(|h| {
            (8..=17).contains(&h.len())
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    };
    if exp.door_vpce_ids.is_empty() || !exp.door_vpce_ids.iter().all(vpce_ok) {
        return Err(Refusal::DoorRole(format!(
            "door endpoint ids {:?} are not vpce-<8..17 hex>",
            exp.door_vpce_ids
        )));
    }
    if !ties || exp.door_role_name.is_empty() || exp.door_role_name.contains('/') {
        return Err(Refusal::DoorRole(format!(
            "door role ARN {arn} does not name role {:?} in account {}",
            exp.door_role_name, exp.account
        )));
    }
    let pol = |kind: &'static str| {
        move |e: policy::PolicyError| Refusal::Policy {
            kind,
            arn: arn.clone(),
            reason: e.to_string(),
        }
    };
    let door = read(port.iam_get_role(&exp.door_role_name).await)?;
    let trust = policy::normalize_str(&door.trust_policy).map_err(pol("door-trust"))?;
    let want =
        render_template(templates::DOOR_ROLE_TRUST, &base_vars(exp)).map_err(pol("door-trust"))?;
    let d = compare("door-trust", arn, &trust, &want)?;
    report.items.push(Item {
        kind: KIND_TRUST_POLICY,
        arn: arn.clone(),
        document_sha256: d,
    });

    let inline = read(port.iam_list_role_policies(&exp.door_role_name).await)?;
    let managed = read(
        port.iam_list_attached_role_policies(&exp.door_role_name)
            .await,
    )?;
    if inline != [exp.door_role_policy_name.clone()] || !managed.is_empty() {
        return Err(Refusal::DoorRole(format!(
            "door role must have exactly the inline policy {:?} and nothing attached; has inline {inline:?}, managed {managed:?}",
            exp.door_role_policy_name
        )));
    }
    let perm = policy::normalize_str(&read(
        port.iam_get_role_policy(&exp.door_role_name, &exp.door_role_policy_name)
            .await,
    )?)
    .map_err(pol("door-permissions"))?;
    let want = render_template(templates::DOOR_ROLE_PERMISSIONS, &base_vars(exp))
        .map_err(pol("door-permissions"))?;
    let d = compare("door-permissions", arn, &perm, &want)?;
    report.items.push(Item {
        kind: KIND_ROLE_POLICY,
        arn: arn.clone(),
        document_sha256: d,
    });
    Ok(())
}

/// One image template and the variables its placeholders use. The names are
/// listed here, not read from the template, so a template that loses a placeholder is rendered
/// with a value nothing uses, which `policy::render` refuses.
#[derive(Debug)]
pub struct TemplateVars {
    /// The file name under `aws-templates/`.
    pub file: &'static str,
    pub template: &'static str,
    pub vars: &'static [&'static str],
}

impl TemplateVars {
    /// Exactly this template's variables out of `all` (a name missing from `all` stays missing,
    /// and rendering refuses it).
    pub fn select(&self, all: &Vars) -> Vars {
        Vars(
            all.0
                .iter()
                .filter(|(k, _)| self.vars.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        )
    }
}

/// Every template in `aws-templates/` with its variables.
pub const TEMPLATE_VARS: [TemplateVars; 10] = [
    TemplateVars {
        file: "box-role.permissions.json",
        template: templates::BOX_ROLE_PERMISSIONS,
        vars: &[
            "door_vpc_id",
            "door_vpce_ids",
            "ops_bucket",
            "signing_bucket",
        ],
    },
    TemplateVars {
        file: "box-role.trust.json",
        template: templates::BOX_ROLE_TRUST,
        vars: &["anchor_arns"],
    },
    TemplateVars {
        file: "door-role.permissions.json",
        template: templates::DOOR_ROLE_PERMISSIONS,
        vars: &[
            "door_vpc_id",
            "door_vpce_ids",
            "ops_bucket",
            "signing_bucket",
        ],
    },
    TemplateVars {
        file: "door-role.trust.json",
        template: templates::DOOR_ROLE_TRUST,
        vars: &[],
    },
    TemplateVars {
        file: "exchange-key.policy.json",
        template: templates::EXCHANGE_KEY,
        vars: &["account", "box_role_arn", "key_admin_role_arn"],
    },
    TemplateVars {
        file: "ops-bucket.policy.json",
        template: templates::OPS_BUCKET,
        vars: &["door_role_arn", "ops_bucket", "release_publisher_role_arns"],
    },
    TemplateVars {
        file: "passphrase-key.policy.json",
        template: templates::PASSPHRASE_KEY,
        vars: &["account", "box_role_arn", "key_admin_role_arn", "pcr0s"],
    },
    TemplateVars {
        file: "rulebook-key.policy.json",
        template: templates::RULEBOOK_KEY,
        vars: &["account", "box_role_arn", "key_admin_role_arn", "pcr0s"],
    },
    TemplateVars {
        file: "sealing-key.policy.json",
        template: templates::SEALING_KEY,
        vars: &[
            "account",
            "box_role_arn",
            "door_role_arn",
            "door_vpc_id",
            "key_admin_role_arn",
            "pcr0s",
        ],
    },
    TemplateVars {
        file: "signing-bucket.policy.json",
        template: templates::SIGNING_BUCKET,
        vars: &["box_role_arn", "door_vpce_ids", "signing_bucket"],
    },
];

/// The [`TEMPLATE_VARS`] entry of an image template.
pub fn template_vars(template: &str) -> Result<&'static TemplateVars, policy::PolicyError> {
    TEMPLATE_VARS
        .iter()
        .find(|t| t.template == template)
        .ok_or_else(|| policy::PolicyError::Template("template has no variable list".into()))
}

/// Render an image template with exactly its own variables taken from `all`.
pub fn render_template(
    template: &str,
    all: &Vars,
) -> Result<serde_json::Value, policy::PolicyError> {
    policy::render(template, &template_vars(template)?.select(all))
}

/// Every value the box's templates take from the expectations; each template is rendered with
/// only its own share ([`TEMPLATE_VARS`]).
fn base_vars(exp: &Expectations) -> Vars {
    Vars::default()
        .one("account", exp.account.clone())
        .one("region", exp.region.clone())
        .one("box_role_arn", exp.box_role_arn.clone())
        .one("signing_bucket", exp.signing_bucket.clone())
        .one("ops_bucket", exp.ops_bucket.clone())
        .one("key_admin_role_arn", exp.key_admin_role_arn.clone())
        .one("door_role_arn", exp.door_role_arn.clone())
        .one("door_vpc_id", exp.door_vpc_id.clone())
        .many("door_vpce_ids", exp.door_vpce_ids.clone())
}

/// Exchange-key specs, usages and origins.
pub const EXCHANGE_KEY_SPECS: [&str; 6] = [
    "ECC_NIST_EDWARDS25519",
    "ECC_NIST_P256",
    "RSA_2048",
    "RSA_4096",
    "HMAC_256",
    "HMAC_512",
];

/// Allowed key metadata: customer-managed, in KMS's own store, single-region; symmetric encrypt/decrypt keys
/// made by KMS for sealing, passphrase and rule-book keys; [`EXCHANGE_KEY_SPECS`] for exchange keys. A
/// multi-region replica or an external key store would let the key be used outside these checks.
fn check_key_properties(kind: &'static str, k: &KeyInfo) -> Result<(), Refusal> {
    let bad = |reason: String| {
        Err(Refusal::KeyProperties {
            arn: k.arn.clone(),
            reason,
        })
    };
    if k.key_manager != "CUSTOMER" {
        return bad(format!("KeyManager {}", k.key_manager));
    }
    if k.multi_region {
        return bad("multi-region key".into());
    }
    if let Some(s) = &k.custom_key_store_id {
        return bad(format!("custom key store {s}"));
    }
    if kind == "exchange-key" {
        if !EXCHANGE_KEY_SPECS.contains(&k.key_spec.as_str()) {
            return bad(format!("KeySpec {}", k.key_spec));
        }
        let want_usage = if k.key_spec.starts_with("HMAC_") {
            "GENERATE_VERIFY_MAC"
        } else {
            "SIGN_VERIFY"
        };
        if k.key_usage != want_usage {
            return bad(format!("KeyUsage {} for {}", k.key_usage, k.key_spec));
        }
        if k.origin != "AWS_KMS" && k.origin != "EXTERNAL" {
            return bad(format!("Origin {}", k.origin));
        }
    } else if k.origin != "AWS_KMS"
        || k.key_spec != "SYMMETRIC_DEFAULT"
        || k.key_usage != "ENCRYPT_DECRYPT"
    {
        return bad(format!("{} {} {}", k.origin, k.key_spec, k.key_usage));
    }
    Ok(())
}

/// Which key to check, against which template.
struct KeyTarget<'a> {
    kind: &'static str,
    arn: &'a str,
    template: &'a str,
    /// An EXTERNAL exchange key that has no material yet: state PendingImport is required.
    before_import: bool,
}

/// A KMS key in the box's account: enabled, no grants, policy == template (with `{pcr0s}` taken
/// from the deployed policy and judged against the release log when the template uses it).
async fn check_own_key(
    port: &impl AwsReadPort,
    exp: &Expectations,
    view: &ReleaseView,
    key: KeyTarget<'_>,
    extra: Vars,
    report: &mut Report,
) -> Result<(), Refusal> {
    let KeyTarget {
        kind,
        arn,
        template,
        before_import,
    } = key;
    if account_of(arn) != Some(exp.account.as_str()) {
        return Err(Refusal::WrongAccount { arn: arn.into() });
    }
    let info = read(port.kms_describe_key(arn).await)?;
    let state_ok = if before_import {
        // Before ImportKeyMaterial: an EXTERNAL key with no material yet, and nothing else.
        !info.enabled && info.key_state == "PendingImport" && info.origin == "EXTERNAL"
    } else {
        info.enabled && info.key_state == "Enabled"
    };
    if !state_ok || info.arn != arn {
        return Err(Refusal::KeyDisabled(arn.into()));
    }
    check_key_properties(kind, &info)?;
    let grants = read(port.kms_list_grants(arn).await)?;
    if !grants.is_empty() {
        return Err(Refusal::Grants {
            arn: arn.into(),
            count: grants.len(),
        });
    }
    let text = read(port.kms_get_key_policy(arn).await)?;
    let deployed = policy::normalize_str(&text).map_err(|e| Refusal::Policy {
        kind,
        arn: arn.into(),
        reason: e.to_string(),
    })?;
    let spec = template_vars(template).map_err(|e| Refusal::Policy {
        kind,
        arn: arn.into(),
        reason: e.to_string(),
    })?;
    let mut vars = base_vars(exp);
    for (k, v) in extra.0 {
        vars.0.insert(k, v);
    }
    if spec.vars.contains(&"pcr0s") {
        let listed = listed_pcr0s(&deployed);
        // The sealing key is per box version: exactly this box's PCR0. A second
        // PCR0 there would let that version decrypt this version's sealed keys.
        if kind == "sealing-key"
            && (listed.len() != 1 || listed[0].to_ascii_lowercase() != view.own_pcr0)
        {
            return Err(Refusal::Policy {
                kind,
                arn: arn.into(),
                reason: "sealing key must list exactly this box's PCR0".into(),
            });
        }
        judge_pcr0s(arn, &listed, view, report)?;
        vars = vars.many("pcr0s", listed);
    }
    let expected = policy::render(template, &spec.select(&vars)).map_err(|e| Refusal::Policy {
        kind,
        arn: arn.into(),
        reason: e.to_string(),
    })?;
    let d = compare(kind, arn, &deployed, &expected)?;
    report.items.push(Item {
        kind: KIND_KEY_POLICY,
        arn: arn.into(),
        document_sha256: d,
    });
    report.items.push(Item {
        kind: KIND_GRANTS,
        arn: arn.into(),
        document_sha256: grants_digest(&grants),
    });
    Ok(())
}

/// The box role: trust policy and permission policy equal the templates, nothing else attached.
async fn check_role(
    port: &impl AwsReadPort,
    exp: &Expectations,
    anchor_arns: &[String],
    report: &mut Report,
) -> Result<(), Refusal> {
    let vars = base_vars(exp).many("anchor_arns", anchor_arns.to_vec());
    let role = read(port.iam_get_role(&exp.box_role_name).await)?;
    // Box-role sessions last at most an hour on every path (a missing value is refused too).
    if role.max_session_duration != Some(BOX_ROLE_MAX_SESSION_SECONDS) {
        return Err(Refusal::Policy {
            kind: "role-session",
            arn: exp.box_role_arn.clone(),
            reason: format!(
                "MaxSessionDuration {:?}, must be exactly {BOX_ROLE_MAX_SESSION_SECONDS} s",
                role.max_session_duration
            ),
        });
    }
    let trust = policy::normalize_str(&role.trust_policy).map_err(|e| Refusal::Policy {
        kind: "role-trust",
        arn: exp.box_role_arn.clone(),
        reason: e.to_string(),
    })?;
    let want = render_template(templates::BOX_ROLE_TRUST, &vars).map_err(|e| Refusal::Policy {
        kind: "role-trust",
        arn: exp.box_role_arn.clone(),
        reason: e.to_string(),
    })?;
    let d = compare("role-trust", &exp.box_role_arn, &trust, &want)?;
    report.items.push(Item {
        kind: KIND_TRUST_POLICY,
        arn: exp.box_role_arn.clone(),
        document_sha256: d,
    });

    let inline = read(port.iam_list_role_policies(&exp.box_role_name).await)?;
    let managed = read(
        port.iam_list_attached_role_policies(&exp.box_role_name)
            .await,
    )?;
    if inline != [exp.role_policy_name.clone()] || !managed.is_empty() {
        return Err(Refusal::RoleExtraPolicies { inline, managed });
    }
    let perm = policy::normalize_str(&read(
        port.iam_get_role_policy(&exp.box_role_name, &exp.role_policy_name)
            .await,
    )?)
    .map_err(|e| Refusal::Policy {
        kind: "role-permissions",
        arn: exp.box_role_arn.clone(),
        reason: e.to_string(),
    })?;
    let want = render_template(templates::BOX_ROLE_PERMISSIONS, &base_vars(exp)).map_err(|e| {
        Refusal::Policy {
            kind: "role-permissions",
            arn: exp.box_role_arn.clone(),
            reason: e.to_string(),
        }
    })?;
    let d = compare("role-permissions", &exp.box_role_arn, &perm, &want)?;
    report.items.push(Item {
        kind: KIND_ROLE_POLICY,
        arn: exp.box_role_arn.clone(),
        document_sha256: d,
    });
    Ok(())
}

/// Roles Anywhere: exactly ONE enabled trust anchor, the box's own (the one its image config names), its bundle
/// byte-equal to the sealed CA; the profile as configured. Nothing is counted against the live versions: while
/// two versions are live (a switch, a way back), a second enabled anchor would be one whose bundle nothing
/// compares, so any second one is refused. Returns the one anchor ARN the role trust policy must name.
async fn check_roles_anywhere(
    port: &impl AwsReadPort,
    exp: &Expectations,
    own_ca_der: &[u8],
    report: &mut Report,
) -> Result<Vec<String>, Refusal> {
    let anchors = read(port.ra_list_trust_anchors().await)?;
    let own = anchors
        .iter()
        .find(|a| a.arn == exp.trust_anchor_arn)
        .ok_or_else(|| Refusal::TrustAnchor("own trust anchor not found".into()))?;
    if !own.enabled {
        return Err(Refusal::TrustAnchor("own trust anchor disabled".into()));
    }
    if own.bundle_der.len() != 1 || own.bundle_der[0] != own_ca_der {
        return Err(Refusal::TrustAnchor(
            "own trust anchor bundle is not the attested login authority".into(),
        ));
    }
    // Exactly one enabled anchor, the box's own: any other is refused, whatever its bundle.
    let enabled = anchors.iter().filter(|a| a.enabled).count();
    if enabled != 1 {
        let others: Vec<&str> = anchors
            .iter()
            .filter(|a| a.enabled && a.arn != exp.trust_anchor_arn)
            .map(|a| a.arn.as_str())
            .collect();
        return Err(Refusal::TrustAnchor(format!(
            "{enabled} enabled trust anchors; only the box's own may be enabled, not {others:?}"
        )));
    }
    // Only certificate bundles: an ACM-PCA-sourced anchor has no bundle the box could compare.
    if own.source_type != "CERTIFICATE_BUNDLE" {
        return Err(Refusal::TrustAnchor(format!(
            "trust anchor {} has source type {}",
            own.arn, own.source_type
        )));
    }
    // The one enabled anchor goes into the read-out.
    report.items.push(Item {
        kind: KIND_TRUST_ANCHOR,
        arn: own.arn.clone(),
        document_sha256: anchor_digest(own),
    });

    // No other enabled profile may name the box role (it could allow longer sessions).
    let profiles = read(port.ra_list_profiles().await)?;
    if let Some(o) = profiles
        .iter()
        .find(|o| o.enabled && o.arn != exp.profile_arn && o.role_arns.contains(&exp.box_role_arn))
    {
        return Err(Refusal::Profile(format!(
            "another profile names the box role: {}",
            o.arn
        )));
    }

    let p = read(port.ra_get_profile(&exp.profile_arn).await)?;
    let bad = |m: &str| Err(Refusal::Profile(m.into()));
    if p.arn != exp.profile_arn || !p.enabled {
        return bad("profile missing or disabled");
    }
    if p.role_arns != [exp.box_role_arn.clone()] {
        return bad("profile roleArns must be exactly the box role");
    }
    if !p.managed_policy_arns.is_empty() || p.session_policy.is_some() {
        return bad("profile must carry no managed or session policies");
    }
    if p.duration_seconds == 0 || p.duration_seconds > 3600 {
        return bad("profile session duration must be at most 3600 s");
    }
    report.items.push(Item {
        kind: KIND_PROFILE,
        arn: p.arn.clone(),
        document_sha256: profile_digest(&p),
    });
    Ok(vec![own.arn.clone()])
}

/// The signing bucket has exactly its policy template, ACLs off, SSE-S3
/// default encryption, versioning on, and no lifecycle transition anywhere. A door-planted
/// archive-class `sealed/` object would answer 403 InvalidObjectState, which unsealing never skips, so a
/// mismatch refuses. No read-out item: the read-out item kinds are unchanged.
async fn check_signing_bucket(
    port: &impl crate::bucket::BucketReadPort,
    exp: &Expectations,
) -> Result<(), Refusal> {
    // The template names the box role and the door endpoints too (security review M1).
    let vars = template_vars(templates::SIGNING_BUCKET)
        .map_err(|e| Refusal::Policy {
            kind: "signing-bucket",
            arn: exp.signing_bucket.clone(),
            reason: e.to_string(),
        })?
        .select(&base_vars(exp));
    let rules = crate::bucket::BucketRules {
        template: templates::SIGNING_BUCKET,
        vars: &vars,
        guarded_prefix: "",
        owner_pays: false,
        object_lock: &exp.signing_bucket_lock,
    };
    let findings = crate::bucket::check_bucket(port, &exp.signing_bucket, &rules).await;
    if let [crate::bucket::BucketFinding::Read(e)] = &findings[..] {
        return Err(Refusal::Read(e.clone()));
    }
    if findings.is_empty() {
        Ok(())
    } else {
        Err(Refusal::Bucket {
            bucket: exp.signing_bucket.clone(),
            findings,
        })
    }
}

/// The full check of the box's own AWS settings (sealing and passphrase keys, every mode A rule-book key
/// the image lists, box and door roles, Roles Anywhere, the signing bucket). Run at start and before
/// signing; per-use checks are [`check_rulebook_key`] and [`check_exchange_key`].
pub async fn check_box_settings(
    port: &impl AwsReadPort,
    signing_bucket: &impl crate::bucket::BucketReadPort,
    exp: &Expectations,
    view: &ReleaseView,
    own_ca_der: &[u8],
) -> Result<Report, Refusal> {
    let mut report = Report::default();
    check_own_key(
        port,
        exp,
        view,
        KeyTarget {
            kind: "sealing-key",
            arn: &exp.sealing_key_arn,
            template: templates::SEALING_KEY,
            before_import: false,
        },
        Vars::default(),
        &mut report,
    )
    .await?;
    check_own_key(
        port,
        exp,
        view,
        KeyTarget {
            kind: "passphrase-key",
            arn: &exp.passphrase_key_arn,
            template: templates::PASSPHRASE_KEY,
            before_import: false,
        },
        Vars::default(),
        &mut report,
    )
    .await?;
    check_own_key(
        port,
        exp,
        view,
        KeyTarget {
            kind: "rulebook-key",
            arn: &exp.rulebook_key_arn,
            template: templates::RULEBOOK_KEY,
            before_import: false,
        },
        Vars::default(),
        &mut report,
    )
    .await?;
    // Every older mode A key too: each still decrypts rule books, and its policy may change unseen otherwise.
    for arn in exp
        .older_rulebook_key_arns
        .iter()
        .filter(|a| **a != exp.rulebook_key_arn)
    {
        check_own_key(
            port,
            exp,
            view,
            KeyTarget {
                kind: "rulebook-key",
                arn,
                template: templates::RULEBOOK_KEY,
                before_import: false,
            },
            Vars::default(),
            &mut report,
        )
        .await?;
    }
    let anchors = check_roles_anywhere(port, exp, own_ca_der, &mut report).await?;
    check_role(port, exp, &anchors, &mut report).await?;
    check_door_role(port, exp, &mut report).await?;
    check_signing_bucket(signing_bucket, exp).await?;
    report.items.sort();
    Ok(report)
}

/// Finds this version's sealing key from its own attested PCR0, before the sealed-keys
/// step seals or unseals anything. The alias `alias/pb/sealing/<pcr0>` can be re-pointed, so the key
/// it names must be an enabled, single-region `AWS_KMS` `SYMMETRIC_DEFAULT` key (no imported
/// material, no custom key store) in the box's account and region, whose policy equals the rendered
/// sealing-key template for exactly this PCR0. Uses only DescribeKey and GetKeyPolicy, which the door
/// role is granted on the sealing key (no ListGrants: the full check, with grants, is
/// [`check_box_settings`]). Returns the key's ARN.
pub async fn find_sealing_key(
    port: &impl AwsReadPort,
    exp: &Expectations,
    own_pcr0: &str,
) -> Result<String, Refusal> {
    const KIND: &str = "sealing-key";
    if own_pcr0.len() != 96
        || !own_pcr0
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Refusal::Policy {
            kind: KIND,
            arn: String::new(),
            reason: "own PCR0 is not 96 lowercase hex".into(),
        });
    }
    let alias = format!("alias/pb/sealing/{own_pcr0}");
    let info = read(port.kms_describe_key(&alias).await)?;
    let arn = info.arn.clone();
    let prefix = format!("arn:aws:kms:{}:{}:key/", exp.region, exp.account);
    if !arn.starts_with(&prefix) || arn.len() == prefix.len() {
        return Err(Refusal::WrongAccount { arn });
    }
    if !info.enabled || info.key_state != "Enabled" {
        return Err(Refusal::KeyDisabled(arn));
    }
    check_key_properties(KIND, &info)?;
    let text = read(port.kms_get_key_policy(&arn).await)?;
    let deployed = policy::normalize_str(&text).map_err(|e| Refusal::Policy {
        kind: KIND,
        arn: arn.clone(),
        reason: e.to_string(),
    })?;
    let vars = base_vars(exp).many("pcr0s", vec![own_pcr0.to_string()]);
    let expected = render_template(templates::SEALING_KEY, &vars).map_err(|e| Refusal::Policy {
        kind: KIND,
        arn: arn.clone(),
        reason: e.to_string(),
    })?;
    compare(KIND, &arn, &deployed, &expected)?;
    Ok(arn)
}

/// The mode A rule-book key: ONE box-wide key whose ARN comes from the image, its
/// policy equal to the template (attested box only, context exactly {pb:kind=rulebook, pb:tenant,
/// pb:seq}), no grants. The box creates no rule-book keys, aliases or tags. Checked in
/// [`check_box_settings`] and again before each use.
pub async fn check_rulebook_key(
    port: &impl AwsReadPort,
    exp: &Expectations,
    view: &ReleaseView,
) -> Result<Report, Refusal> {
    let mut report = Report::default();
    check_own_key(
        port,
        exp,
        view,
        KeyTarget {
            kind: "rulebook-key",
            arn: &exp.rulebook_key_arn,
            template: templates::RULEBOOK_KEY,
            before_import: false,
        },
        Vars::default(),
        &mut report,
    )
    .await?;
    Ok(report)
}

/// An exchange key named by a box-signed KeyRecord: in the box's account, policy ==
/// template, no grants.
pub async fn check_exchange_key(
    port: &impl AwsReadPort,
    exp: &Expectations,
    view: &ReleaseView,
    arn: &str,
) -> Result<Report, Refusal> {
    let mut report = Report::default();
    check_own_key(
        port,
        exp,
        view,
        KeyTarget {
            kind: "exchange-key",
            arn,
            template: templates::EXCHANGE_KEY,
            before_import: false,
        },
        Vars::default(),
        &mut report,
    )
    .await?;
    Ok(report)
}

/// The same check for an EXTERNAL exchange key before ImportKeyMaterial (keys-intake):
/// state must be PendingImport with origin EXTERNAL; everything else as [`check_exchange_key`].
/// Run it right after CreateKey, before anything secret goes near the key; run the full check after
/// the import.
///
/// Passing proves the key's settings, not whose material ends up in it. Box-role credentials can
/// also import into a PendingImport key. Exchange keys are asymmetric or HMAC, whose material
/// cannot change after the first import (AWS KMS ImportKeyMaterial), so an import that succeeds
/// means the key holds exactly the caller's material. The caller (keys-intake) therefore:
/// - uses only the ARN its own `CreateKey` returned in the same attempt;
/// - on a refused import into that key, retires the statement and schedules the key's deletion
///   (one key per statement) — never adopts it; a transient failure may resume and re-import;
/// - as defence in depth, proves the material before writing the KeyRecord: `GetPublicKey` equals
///   the expected public key (asymmetric), or a known-answer `GenerateMac` matches (HMAC).
pub async fn check_exchange_key_before_import(
    port: &impl AwsReadPort,
    exp: &Expectations,
    view: &ReleaseView,
    arn: &str,
) -> Result<Report, Refusal> {
    let mut report = Report::default();
    check_own_key(
        port,
        exp,
        view,
        KeyTarget {
            kind: "exchange-key",
            arn,
            template: templates::EXCHANGE_KEY,
            before_import: true,
        },
        Vars::default(),
        &mut report,
    )
    .await?;
    Ok(report)
}

/// Mode C: the tenant's own key must come from configuration and must NOT be in the
/// box's account. Its policy is the tenant's and is not templated.
pub fn check_mode_c_key_arn(
    exp: &Expectations,
    configured: &[String],
    arn: &str,
) -> Result<(), Refusal> {
    if !configured.iter().any(|c| c == arn) {
        return Err(Refusal::Policy {
            kind: "mode-c-key",
            arn: arn.into(),
            reason: "not a configured mode C key".into(),
        });
    }
    match account_of(arn) {
        Some(a) if a != exp.account && !a.is_empty() => Ok(()),
        _ => Err(Refusal::WrongAccount { arn: arn.into() }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Vars;
    use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

    /// RefCell-shaped wrapper that is Sync (the port's futures must be Send).
    #[derive(Default)]
    struct RefCell<T>(RwLock<T>);

    impl<T> RefCell<T> {
        fn new(v: T) -> Self {
            Self(RwLock::new(v))
        }
        fn borrow(&self) -> RwLockReadGuard<'_, T> {
            self.0.read().unwrap()
        }
        fn borrow_mut(&self) -> RwLockWriteGuard<'_, T> {
            self.0.write().unwrap()
        }
    }

    /// Drive a check to completion: the fake port never pends.
    fn block<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        match f
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("fake port pended"),
        }
    }
    use std::collections::BTreeMap;

    const ACCT: &str = "111122223333";
    const ROLE: &str = "arn:aws:iam::111122223333:role/pb-box";
    const RB: &str = "arn:aws:kms:eu-central-1:111122223333:key/rb";
    const DOOR: &str = "arn:aws:iam::111122223333:role/pb-door";
    const SEAL: &str = "arn:aws:kms:eu-central-1:111122223333:key/seal";
    const PASS: &str = "arn:aws:kms:eu-central-1:111122223333:key/pass";
    const ANCHOR: &str = "arn:aws:rolesanywhere:eu-central-1:111122223333:trust-anchor/own";
    const PROFILE: &str = "arn:aws:rolesanywhere:eu-central-1:111122223333:profile/box";
    const CA: &[u8] = b"own-ca-der";

    fn own() -> String {
        "aa".repeat(48)
    }
    fn other() -> String {
        "bb".repeat(48)
    }

    fn exp() -> Expectations {
        Expectations {
            account: ACCT.into(),
            region: "eu-central-1".into(),
            box_role_name: "pb-box".into(),
            box_role_arn: ROLE.into(),
            sealing_key_arn: SEAL.into(),
            passphrase_key_arn: PASS.into(),
            rulebook_key_arn: RB.into(),
            older_rulebook_key_arns: vec![],
            trust_anchor_arn: ANCHOR.into(),
            profile_arn: PROFILE.into(),
            role_policy_name: "pb-box".into(),
            signing_bucket: "pb-signing".into(),
            signing_bucket_lock: crate::bucket::LockDefault {
                mode: "COMPLIANCE".into(),
                days: None,
                years: Some(10),
            },
            ops_bucket: "pb-ops".into(),
            key_admin_role_arn: "arn:aws:iam::111122223333:role/pb-key-admin".into(),
            door_role_name: "pb-door".into(),
            door_role_arn: DOOR.into(),
            door_role_policy_name: "pb-door".into(),
            door_vpc_id: "vpc-0123456789abcdef0".into(),
            door_vpce_ids: vec![
                "vpce-0aaaaaaaaaaaaaaa1".to_string(),
                "vpce-0bbbbbbbbbbbbbbb2".to_string(),
            ],
        }
    }

    fn view() -> ReleaseView {
        ReleaseView {
            own_pcr0: own(),
            live_pcr0s: [own(), other()].into(),
            switched_off_pcr0s: Default::default(),
        }
    }

    fn vars() -> Vars {
        Vars::default()
            .one("account", ACCT)
            .one("region", "eu-central-1")
            .one("box_role_arn", ROLE)
            .one("signing_bucket", "pb-signing")
            .one("ops_bucket", "pb-ops")
            .one(
                "key_admin_role_arn",
                "arn:aws:iam::111122223333:role/pb-key-admin",
            )
            .one("door_role_arn", DOOR)
            .one("door_vpc_id", "vpc-0123456789abcdef0")
            .many(
                "door_vpce_ids",
                vec![
                    "vpce-0aaaaaaaaaaaaaaa1".to_string(),
                    "vpce-0bbbbbbbbbbbbbbb2".to_string(),
                ],
            )
    }

    fn text(t: &str, v: &Vars) -> String {
        render_template(t, v).unwrap().to_string()
    }

    /// (enabled, policy, grant ids, tags) per key.
    type KeyEntry = (bool, String, Vec<String>, Vec<(String, String)>);

    /// A good symmetric customer-managed key as DescribeKey reports it.
    fn sym(arn: &str, enabled: bool) -> KeyInfo {
        KeyInfo {
            arn: arn.into(),
            enabled,
            key_state: if enabled {
                "Enabled".into()
            } else {
                "Disabled".into()
            },
            key_manager: "CUSTOMER".into(),
            origin: "AWS_KMS".into(),
            key_spec: "SYMMETRIC_DEFAULT".into(),
            key_usage: "ENCRYPT_DECRYPT".into(),
            multi_region: false,
            custom_key_store_id: None,
        }
    }

    /// A good exchange key (P-256 signing) as DescribeKey reports it.
    fn signing(arn: &str) -> KeyInfo {
        KeyInfo {
            key_spec: "ECC_NIST_P256".into(),
            key_usage: "SIGN_VERIFY".into(),
            ..sym(arn, true)
        }
    }

    /// A correct deployment, rendered from the templates; tests break one thing at a time.
    struct Fake {
        keys: RefCell<BTreeMap<String, KeyEntry>>,
        trust: RefCell<String>,
        /// GetRole's MaxSessionDuration (both roles); a good box role has 3600.
        max_session: RefCell<Option<u32>>,
        inline: RefCell<Vec<String>>,
        managed: RefCell<Vec<String>>,
        perm: RefCell<String>,
        anchors: RefCell<Vec<TrustAnchorInfo>>,
        profile: RefCell<ProfileInfo>,
        other_profiles: RefCell<Vec<ProfileInfo>>,
        /// DescribeKey overrides; default is a good symmetric customer key.
        props: RefCell<BTreeMap<String, KeyInfo>>,
        /// The door role: trust, inline (name, document), managed.
        door_trust: RefCell<String>,
        door_inline: RefCell<Vec<(String, String)>>,
        door_managed: RefCell<Vec<String>>,
        fail: RefCell<Option<&'static str>>,
        /// The signing bucket.
        bucket: RefCell<crate::bucket::BucketSettings>,
        /// KMS aliases: alias name → key ARN.
        aliases: RefCell<BTreeMap<String, String>>,
    }

    impl Fake {
        fn good() -> Self {
            let mut keys = BTreeMap::new();
            keys.insert(
                SEAL.to_string(),
                (
                    true,
                    text(templates::SEALING_KEY, &vars().many("pcr0s", vec![own()])),
                    vec![],
                    vec![],
                ),
            );
            keys.insert(
                RB.to_string(),
                (
                    true,
                    text(
                        templates::RULEBOOK_KEY,
                        &vars().many("pcr0s", vec![own(), other()]),
                    ),
                    vec![],
                    vec![],
                ),
            );
            keys.insert(
                PASS.to_string(),
                (
                    true,
                    text(
                        templates::PASSPHRASE_KEY,
                        &vars().many("pcr0s", vec![own(), other()]),
                    ),
                    vec![],
                    vec![],
                ),
            );
            Fake {
                keys: RefCell::new(keys),
                trust: RefCell::new(text(
                    templates::BOX_ROLE_TRUST,
                    &vars().many("anchor_arns", vec![ANCHOR.into()]),
                )),
                max_session: RefCell::new(Some(3600)),
                inline: RefCell::new(vec!["pb-box".into()]),
                managed: RefCell::new(vec![]),
                perm: RefCell::new(text(templates::BOX_ROLE_PERMISSIONS, &vars())),
                anchors: RefCell::new(vec![TrustAnchorInfo {
                    arn: ANCHOR.into(),
                    enabled: true,
                    source_type: "CERTIFICATE_BUNDLE".into(),
                    bundle_der: vec![CA.to_vec()],
                }]),
                profile: RefCell::new(ProfileInfo {
                    arn: PROFILE.into(),
                    enabled: true,
                    role_arns: vec![ROLE.into()],
                    managed_policy_arns: vec![],
                    session_policy: None,
                    duration_seconds: 3600,
                }),
                other_profiles: RefCell::new(vec![]),
                props: RefCell::new(BTreeMap::new()),
                fail: RefCell::new(None),
                aliases: RefCell::new(BTreeMap::from([(
                    format!("alias/pb/sealing/{}", own()),
                    SEAL.to_string(),
                )])),
                bucket: RefCell::new(crate::bucket::BucketSettings {
                    policy: Some(text(templates::SIGNING_BUCKET, &vars())),
                    object_ownership: Some(vec!["BucketOwnerEnforced".into()]),
                    sse_algorithms: Some(vec!["AES256".into()]),
                    versioning: Some("Enabled".into()),
                    request_payer: None,
                    lifecycle: None,
                    object_lock: Some(crate::bucket::ObjectLock {
                        enabled: true,
                        default_retention: Some(exp().signing_bucket_lock),
                    }),
                }),
                door_trust: RefCell::new(text(templates::DOOR_ROLE_TRUST, &vars())),
                door_inline: RefCell::new(vec![(
                    "pb-door".into(),
                    text(templates::DOOR_ROLE_PERMISSIONS, &vars()),
                )]),
                door_managed: RefCell::new(vec![]),
            }
        }
        fn gate(&self, what: &'static str) -> Result<(), ReadError> {
            if *self.fail.borrow() == Some(what) {
                return Err(ReadError {
                    what: what.into(),
                    request_id: Some("req-1".into()),
                });
            }
            Ok(())
        }
        fn key(&self, arn: &str) -> Result<KeyEntry, ReadError> {
            self.keys.borrow().get(arn).cloned().ok_or(ReadError {
                what: format!("NotFound {arn}"),
                request_id: None,
            })
        }
        fn set_policy(&self, arn: &str, p: String) {
            self.keys.borrow_mut().get_mut(arn).unwrap().1 = p;
        }
    }

    impl crate::bucket::BucketReadPort for Fake {
        async fn s3_bucket_settings(
            &self,
            bucket: &str,
            request_payment: bool,
        ) -> Result<crate::bucket::BucketSettings, ReadError> {
            self.gate("bucket")?;
            assert_eq!(bucket, "pb-signing");
            assert!(
                !request_payment,
                "the box never reads request payment (no permission)"
            );
            Ok(self.bucket.borrow().clone())
        }
    }

    impl AwsReadPort for Fake {
        async fn kms_describe_key(&self, a: &str) -> Result<KeyInfo, ReadError> {
            self.gate("describe")?;
            // An alias resolves to the key it names (unknown aliases fail like unknown keys).
            let resolved = self.aliases.borrow().get(a).cloned();
            let a = resolved.as_deref().unwrap_or(a);
            let enabled = self.key(a)?.0;
            if let Some(p) = self.props.borrow().get(a) {
                return Ok(p.clone());
            }
            Ok(sym(a, enabled))
        }
        async fn kms_get_key_policy(&self, a: &str) -> Result<String, ReadError> {
            self.gate("policy")?;
            Ok(self.key(a)?.1)
        }
        async fn kms_list_grants(&self, a: &str) -> Result<Vec<String>, ReadError> {
            self.gate("grants")?;
            Ok(self.key(a)?.2)
        }
        async fn kms_list_resource_tags(
            &self,
            a: &str,
        ) -> Result<Vec<(String, String)>, ReadError> {
            self.gate("tags")?;
            Ok(self.key(a)?.3)
        }
        async fn iam_get_role(&self, role: &str) -> Result<RoleInfo, ReadError> {
            self.gate("trust")?;
            let trust_policy = if role == "pb-door" {
                self.door_trust.borrow().clone()
            } else {
                self.trust.borrow().clone()
            };
            Ok(RoleInfo {
                trust_policy,
                max_session_duration: *self.max_session.borrow(),
            })
        }
        async fn iam_list_role_policies(&self, role: &str) -> Result<Vec<String>, ReadError> {
            self.gate("inline")?;
            if role == "pb-door" {
                return Ok(self
                    .door_inline
                    .borrow()
                    .iter()
                    .map(|(n, _)| n.clone())
                    .collect());
            }
            Ok(self.inline.borrow().clone())
        }
        async fn iam_get_role_policy(&self, role: &str, name: &str) -> Result<String, ReadError> {
            self.gate("perm")?;
            if role == "pb-door" {
                return self
                    .door_inline
                    .borrow()
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, d)| d.clone())
                    .ok_or(ReadError {
                        what: "no such policy".into(),
                        request_id: None,
                    });
            }
            Ok(self.perm.borrow().clone())
        }
        async fn iam_list_attached_role_policies(
            &self,
            role: &str,
        ) -> Result<Vec<String>, ReadError> {
            self.gate("managed")?;
            if role == "pb-door" {
                return Ok(self.door_managed.borrow().clone());
            }
            Ok(self.managed.borrow().clone())
        }
        async fn ra_list_trust_anchors(&self) -> Result<Vec<TrustAnchorInfo>, ReadError> {
            self.gate("anchors")?;
            Ok(self.anchors.borrow().clone())
        }
        async fn ra_get_profile(&self, _: &str) -> Result<ProfileInfo, ReadError> {
            self.gate("profile")?;
            Ok(self.profile.borrow().clone())
        }
        async fn ra_list_profiles(&self) -> Result<Vec<ProfileInfo>, ReadError> {
            self.gate("profiles")?;
            let mut all = vec![self.profile.borrow().clone()];
            all.extend(self.other_profiles.borrow().iter().cloned());
            Ok(all)
        }
    }

    fn run(f: &Fake) -> Result<Report, Refusal> {
        block(check_box_settings(f, f, &exp(), &view(), CA))
    }

    // AWS settings check: a deployment equal to the templates passes, with one item per document.
    #[test]
    fn correct_deployment_passes() {
        let r = run(&Fake::good()).unwrap();
        // Sorted by (kind, arn), with the read-out kind names.
        let kinds: Vec<(&str, &str)> = r.items.iter().map(|i| (i.kind, i.arn.as_str())).collect();
        assert_eq!(
            kinds,
            [
                (KIND_ROLE_POLICY, ROLE),
                (KIND_ROLE_POLICY, DOOR),
                (KIND_TRUST_POLICY, ROLE),
                (KIND_TRUST_POLICY, DOOR),
                (KIND_GRANTS, PASS),
                (KIND_GRANTS, RB),
                (KIND_GRANTS, SEAL),
                (KIND_KEY_POLICY, PASS),
                (KIND_KEY_POLICY, RB),
                (KIND_KEY_POLICY, SEAL),
                (KIND_PROFILE, PROFILE),
                (KIND_TRUST_ANCHOR, ANCHOR),
            ]
        );
        assert!(r.alarms.is_empty());
        assert!(r.items.iter().all(|i| i.document_sha256.len() == 64));
        // Digests are what a watcher recomputes from the same reads.
        let f = Fake::good();
        let pol = policy::normalize_str(&f.key(SEAL).unwrap().1).unwrap();
        let seal_policy = r
            .items
            .iter()
            .find(|i| i.kind == KIND_KEY_POLICY && i.arn == SEAL)
            .unwrap();
        assert_eq!(seal_policy.document_sha256, policy::digest(&pol).unwrap());
        let grants = r
            .items
            .iter()
            .find(|i| i.kind == KIND_GRANTS && i.arn == SEAL)
            .unwrap();
        assert_eq!(grants.document_sha256, digest_json(&serde_json::json!([])));
    }

    // AWS settings check: any failed read refuses.
    #[test]
    fn every_failed_read_refuses() {
        for what in [
            "describe", "policy", "grants", "trust", "inline", "perm", "managed", "anchors",
            "profile",
        ] {
            let f = Fake::good();
            *f.fail.borrow_mut() = Some(what);
            assert_eq!(
                run(&f),
                Err(Refusal::Read(ReadError {
                    what: what.into(),
                    request_id: Some("req-1".into())
                })),
                "{what}"
            );
        }
    }

    // Any grant refuses.
    #[test]
    fn grants_refused() {
        let f = Fake::good();
        f.keys.borrow_mut().get_mut(PASS).unwrap().2 = vec!["g-1".into()];
        assert_eq!(
            run(&f),
            Err(Refusal::Grants {
                arn: PASS.into(),
                count: 1
            })
        );
    }

    // Any policy edit (here: one extra allowed action) refuses with both digests.
    #[test]
    fn edited_policy_refused() {
        let f = Fake::good();
        let p = f.key(PASS).unwrap().1.replace(
            "\"kms:GenerateDataKey\"",
            "\"kms:GenerateDataKey\",\"kms:Encrypt\"",
        );
        f.set_policy(PASS, p);
        assert!(matches!(
            run(&f),
            Err(Refusal::PolicyMismatch {
                kind: "passphrase-key",
                ..
            })
        ));
    }

    // A never-activated PCR0 → refuse; switched-off → alarm only; own PCR0 required.
    #[test]
    fn pcr0_lists_judged_against_the_log() {
        let unknown = "cc".repeat(48);
        let f = Fake::good();
        f.set_policy(
            PASS,
            text(
                templates::PASSPHRASE_KEY,
                &vars().many("pcr0s", vec![own(), unknown.clone()]),
            ),
        );
        assert_eq!(
            run(&f),
            Err(Refusal::UnknownPcr0 {
                arn: PASS.into(),
                pcr0: unknown.clone()
            })
        );

        let f = Fake::good();
        f.set_policy(
            PASS,
            text(
                templates::PASSPHRASE_KEY,
                &vars().many("pcr0s", vec![other()]),
            ),
        );
        assert_eq!(run(&f), Err(Refusal::OwnPcr0Missing { arn: PASS.into() }));

        let f = Fake::good();
        f.set_policy(
            PASS,
            text(
                templates::PASSPHRASE_KEY,
                &vars().many("pcr0s", vec![own(), unknown.clone()]),
            ),
        );
        let mut v = view();
        v.switched_off_pcr0s.insert(unknown.clone());
        let r = block(check_box_settings(&f, &f, &exp(), &v, CA)).unwrap();
        assert_eq!(
            r.alarms,
            vec![Alarm::SwitchedOffPcr0Listed {
                arn: PASS.into(),
                pcr0: unknown
            }]
        );
    }

    // The per-version sealing key lists exactly this box's PCR0, nothing else.
    // The sealing key binds the attested PCR0 and the context pb:pcr0 to the same,
    // single value. A deployment listing another PCR0 in only one of the two is refused.
    #[test]
    fn sealing_key_binds_attestation_to_context() {
        let own_only = text(templates::SEALING_KEY, &vars().many("pcr0s", vec![own()]));
        let mut v: serde_json::Value = serde_json::from_str(&own_only).unwrap();
        for s in v["Statement"].as_array_mut().unwrap() {
            if let Some(c) = s["Condition"]["StringEqualsIgnoreCase"].as_object_mut() {
                c.insert(
                    "kms:EncryptionContext:pb:pcr0".into(),
                    serde_json::json!([own(), other()]),
                );
            }
        }
        let f = Fake::good();
        f.set_policy(SEAL, v.to_string());
        assert!(
            run(&f).is_err(),
            "context PCR0 widened alone must be refused"
        );
    }

    #[test]
    fn sealing_key_exactly_own_pcr0() {
        let f = Fake::good();
        f.set_policy(
            SEAL,
            text(
                templates::SEALING_KEY,
                &vars().many("pcr0s", vec![own(), other()]),
            ),
        );
        assert_eq!(
            run(&f),
            Err(Refusal::Policy {
                kind: "sealing-key",
                arn: SEAL.into(),
                reason: "sealing key must list exactly this box's PCR0".into()
            })
        );
    }

    // Own anchor byte-equal to the sealed CA; anchor set bounded by live versions.
    #[test]
    fn trust_anchor_rules() {
        let f = Fake::good();
        f.anchors.borrow_mut()[0].bundle_der = vec![b"other-ca".to_vec()];
        assert!(
            matches!(run(&f), Err(Refusal::TrustAnchor(m)) if m.contains("not the attested login authority"))
        );

        let f = Fake::good();
        f.anchors.borrow_mut()[0].bundle_der.push(b"extra".to_vec());
        assert!(matches!(run(&f), Err(Refusal::TrustAnchor(_))));

        let f = Fake::good();
        f.anchors.borrow_mut()[0].enabled = false;
        assert_eq!(
            run(&f),
            Err(Refusal::TrustAnchor("own trust anchor disabled".into()))
        );

        let f = Fake::good();
        f.anchors.borrow_mut().clear();
        assert_eq!(
            run(&f),
            Err(Refusal::TrustAnchor("own trust anchor not found".into()))
        );

        // Three enabled anchors with two live versions: refused.
        let f = Fake::good();
        for i in 0..2 {
            f.anchors.borrow_mut().push(TrustAnchorInfo {
                arn: format!("{ANCHOR}-{i}"),
                enabled: true,
                source_type: "CERTIFICATE_BUNDLE".into(),
                bundle_der: vec![],
            });
        }
        assert!(
            matches!(run(&f), Err(Refusal::TrustAnchor(m)) if m.contains("3 enabled trust anchors"))
        );
    }

    /// With two live versions (a switch, a way back), a second ENABLED anchor (here
    /// with the admin's own CA, and named by the trust policy too) is refused; only the box's own may be
    /// enabled. The box's own alone, with the same two live versions, passes.
    #[test]
    fn a_second_enabled_anchor_is_refused_even_with_two_live_versions() {
        assert_eq!(view().live_pcr0s.len(), 2, "two live versions");
        let second = format!("{ANCHOR}-admins-ca");
        let f = Fake::good();
        f.anchors.borrow_mut().push(TrustAnchorInfo {
            arn: second.clone(),
            enabled: true,
            source_type: "CERTIFICATE_BUNDLE".into(),
            bundle_der: vec![b"admins-ca".to_vec()],
        });
        *f.trust.borrow_mut() = text(
            templates::BOX_ROLE_TRUST,
            &vars().many("anchor_arns", vec![ANCHOR.into(), second.clone()]),
        );
        assert_eq!(
            run(&f),
            Err(Refusal::TrustAnchor(format!(
                "2 enabled trust anchors; only the box's own may be enabled, not [{second:?}]"
            )))
        );
        // The same anchor carrying the box's OWN CA is refused all the same: only the ARN in the config counts.
        f.anchors.borrow_mut()[1].bundle_der = vec![CA.to_vec()];
        assert!(matches!(run(&f), Err(Refusal::TrustAnchor(_))));
        // Disabled, it is left alone (the trust policy names only the own anchor again).
        f.anchors.borrow_mut()[1].enabled = false;
        *f.trust.borrow_mut() = text(
            templates::BOX_ROLE_TRUST,
            &vars().many("anchor_arns", vec![ANCHOR.into()]),
        );
        run(&f).unwrap();
        // The box's own anchor only, with two live versions: passes, and the read-out holds that one anchor.
        let r = run(&Fake::good()).unwrap();
        let anchors: Vec<&str> = r
            .items
            .iter()
            .filter(|i| i.kind == KIND_TRUST_ANCHOR)
            .map(|i| i.arn.as_str())
            .collect();
        assert_eq!(anchors, [ANCHOR]);
    }

    /// The one-anchor rule's own half: the box's own anchor (the config's ARN, by exact string equality) must
    /// itself be enabled and a CERTIFICATE_BUNDLE; zero enabled anchors never pass. An anchor whose ARN differs
    /// from the config's only in case, or by a suffix or a prefix, is not the box's own: it is "another anchor".
    #[test]
    fn the_own_anchor_is_the_configs_exact_arn_enabled_and_a_bundle() {
        // Own disabled, no other enabled: refused.
        let f = Fake::good();
        f.anchors.borrow_mut()[0].enabled = false;
        assert_eq!(
            run(&f),
            Err(Refusal::TrustAnchor("own trust anchor disabled".into()))
        );
        // Own enabled but not a certificate bundle: refused.
        let f = Fake::good();
        f.anchors.borrow_mut()[0].source_type = "AWS_ACM_PCA".into();
        assert_eq!(
            run(&f),
            Err(Refusal::TrustAnchor(format!(
                "trust anchor {ANCHOR} has source type AWS_ACM_PCA"
            )))
        );
        let near = [
            ANCHOR.to_uppercase(),
            format!("{ANCHOR}x"),
            format!("x{ANCHOR}"),
        ];
        for arn in &near {
            assert_ne!(arn, ANCHOR);
            // In place of the own anchor (same CA, enabled): the own anchor is missing.
            let f = Fake::good();
            f.anchors.borrow_mut()[0].arn = arn.clone();
            assert_eq!(
                run(&f),
                Err(Refusal::TrustAnchor("own trust anchor not found".into())),
                "{arn}"
            );
            // Beside the own anchor, enabled: another anchor, refused.
            let f = Fake::good();
            f.anchors.borrow_mut().push(TrustAnchorInfo {
                arn: arn.clone(),
                enabled: true,
                source_type: "CERTIFICATE_BUNDLE".into(),
                bundle_der: vec![CA.to_vec()],
            });
            assert_eq!(
                run(&f),
                Err(Refusal::TrustAnchor(format!(
                    "2 enabled trust anchors; only the box's own may be enabled, not [{arn:?}]"
                ))),
                "{arn}"
            );
        }
        // The read-out item names exactly the config's string.
        let r = run(&Fake::good()).unwrap();
        let item = r
            .items
            .iter()
            .find(|i| i.kind == KIND_TRUST_ANCHOR)
            .unwrap();
        assert_eq!(item.arn, exp().trust_anchor_arn);
    }

    /// The box role's MaxSessionDuration (GetRole) must be exactly 3600 s: 3600 passes; 43200 (the AWS
    /// maximum), anything else, or a GetRole answer without the field is refused before the trust comparison.
    #[test]
    fn the_box_roles_max_session_duration_must_be_3600() {
        let f = Fake::good();
        assert_eq!(*f.max_session.borrow(), Some(BOX_ROLE_MAX_SESSION_SECONDS));
        run(&f).unwrap();
        for (why, got) in [
            ("12 h", Some(43200)),
            ("one more", Some(3601)),
            ("shorter", Some(900)),
            ("missing", None),
        ] {
            let f = Fake::good();
            *f.max_session.borrow_mut() = got;
            assert_eq!(
                run(&f),
                Err(Refusal::Policy {
                    kind: "role-session",
                    arn: ROLE.into(),
                    reason: format!("MaxSessionDuration {got:?}, must be exactly 3600 s"),
                }),
                "{why}"
            );
        }
    }

    // The role trust policy's SourceArn set must be exactly the box's own anchor.
    #[test]
    fn trust_policy_must_match_enabled_anchors() {
        // A trust policy that names a second anchor ARN (enabled nowhere, or not yet): refused.
        let f = Fake::good();
        *f.trust.borrow_mut() = text(
            templates::BOX_ROLE_TRUST,
            &vars().many("anchor_arns", vec![ANCHOR.into(), format!("{ANCHOR}-2")]),
        );
        assert!(matches!(
            run(&f),
            Err(Refusal::PolicyMismatch {
                kind: "role-trust",
                ..
            })
        ));
        // A trust policy that names only another anchor: refused.
        let f = Fake::good();
        *f.trust.borrow_mut() = text(
            templates::BOX_ROLE_TRUST,
            &vars().many("anchor_arns", vec![format!("{ANCHOR}-2")]),
        );
        assert!(matches!(
            run(&f),
            Err(Refusal::PolicyMismatch {
                kind: "role-trust",
                ..
            })
        ));
        // Trust policy naming an anchor that isn't enabled.
        let f = Fake::good();
        *f.trust.borrow_mut() = text(
            templates::BOX_ROLE_TRUST,
            &vars().many("anchor_arns", vec![ANCHOR.into(), format!("{ANCHOR}-x")]),
        );
        assert!(matches!(
            run(&f),
            Err(Refusal::PolicyMismatch {
                kind: "role-trust",
                ..
            })
        ));
        // A second anchor that exists but is disabled, named by the trust policy: still refused.
        f.anchors.borrow_mut().push(TrustAnchorInfo {
            arn: format!("{ANCHOR}-x"),
            enabled: false,
            source_type: "CERTIFICATE_BUNDLE".into(),
            bundle_der: vec![],
        });
        assert!(matches!(
            run(&f),
            Err(Refusal::PolicyMismatch {
                kind: "role-trust",
                ..
            })
        ));
    }

    // A role has exactly its templated inline policy, nothing attached.
    // The door role is exactly its templates: EC2 trust, its one inline policy,
    // nothing attached; anything more is refused.
    #[test]
    fn door_role_exactly_its_templates() {
        let f = Fake::good();
        f.door_managed
            .borrow_mut()
            .push("arn:aws:iam::aws:policy/AdministratorAccess".into());
        assert!(matches!(run(&f), Err(Refusal::DoorRole(_))));
        let f = Fake::good();
        f.door_inline.borrow_mut().push((
            "extra".into(),
            r#"{"Version":"2012-10-17","Statement":[]}"#.into(),
        ));
        assert!(matches!(run(&f), Err(Refusal::DoorRole(_))));
        let f = Fake::good();
        let more = text(templates::DOOR_ROLE_PERMISSIONS, &vars()).replace(
            r#""Action":["s3:GetObject","s3:GetObjectVersion"]"#,
            r#""Action":["s3:GetObject","s3:GetObjectVersion","kms:Decrypt"]"#,
        );
        assert_ne!(
            more,
            text(templates::DOOR_ROLE_PERMISSIONS, &vars()),
            "the edit applied"
        );
        f.door_inline.borrow_mut()[0].1 = more;
        assert!(matches!(
            run(&f),
            Err(Refusal::PolicyMismatch {
                kind: "door-permissions",
                ..
            })
        ));
        let f = Fake::good();
        *f.door_trust.borrow_mut() = text(templates::DOOR_ROLE_TRUST, &vars())
            .replace("ec2.amazonaws.com", "lambda.amazonaws.com");
        assert!(matches!(
            run(&f),
            Err(Refusal::PolicyMismatch {
                kind: "door-trust",
                ..
            })
        ));
        // The name read must be the role the ARN (in the key policy) names.
        for (name, arn) in [
            ("pb-door", "arn:aws:iam::111122223333:role/other"),
            ("pb-door", "arn:aws:iam::999999999999:role/pb-door"),
            ("door", "arn:aws:iam::111122223333:role/pb-door"),
            ("", "arn:aws:iam::111122223333:role/"),
        ] {
            let mut e = exp();
            e.door_role_name = name.into();
            e.door_role_arn = arn.into();
            let r = block(check_door_role(&Fake::good(), &e, &mut Report::default()));
            assert!(matches!(r, Err(Refusal::DoorRole(_))), "{name} {arn}");
        }
        let mut e = exp();
        e.door_role_arn = "arn:aws:iam::111122223333:role/infra/pb-door".into();
        let r = block(check_door_role(&Fake::good(), &e, &mut Report::default()));
        assert!(
            !matches!(r, Err(Refusal::DoorRole(_))),
            "a role path is fine: {r:?}"
        );
    }

    // The endpoint ids the door is pinned to must look like
    // endpoint ids; an empty list would leave the SourceVpce pin matching nothing useful.
    #[test]
    fn door_vpce_ids_validated() {
        for bad in [
            vec![],
            vec!["vpc-0aaaaaaaaaaaaaaa1".to_string()],
            vec!["vpce-0AAAAAAAAAAAAAAA1".to_string()],
            vec!["vpce-1234567".to_string()],
            vec!["vpce-123456789abcdef012".to_string()],
            vec!["vpce-0aaaaaaaaaaaaaaa1".to_string(), "".to_string()],
        ] {
            let e = Expectations {
                door_vpce_ids: bad.clone(),
                ..exp()
            };
            let r = block(check_door_role(&Fake::good(), &e, &mut Report::default()));
            assert!(matches!(r, Err(Refusal::DoorRole(_))), "{bad:?}");
        }
        for ok in ["vpce-12345678", "vpce-0123456789abcdef0"] {
            let e = Expectations {
                door_vpce_ids: vec![ok.into()],
                ..exp()
            };
            let r = block(check_door_role(&Fake::good(), &e, &mut Report::default()));
            assert!(
                !matches!(&r, Err(Refusal::DoorRole(m)) if m.contains("endpoint ids")),
                "{ok}: {r:?}"
            );
        }
    }

    // The signing bucket is part of the box's settings; any drift refuses.
    #[test]
    fn signing_bucket_drift_refused() {
        run(&Fake::good()).unwrap();
        // A deployed policy from before the replication Denies (the template without them) is refused.
        let fk = Fake::good();
        let mut old: serde_json::Value =
            serde_json::from_str(fk.bucket.borrow().policy.as_deref().unwrap()).unwrap();
        let statements = old["Statement"].as_array_mut().unwrap();
        let n = statements.len();
        statements.retain(|s| s["Sid"] != "NoReplicationIn" && s["Sid"] != "NoReplicationOut");
        assert_eq!(statements.len() + 2, n, "the two statements were there");
        fk.bucket.borrow_mut().policy = Some(old.to_string());
        assert!(
            matches!(run(&fk), Err(Refusal::Bucket { .. })),
            "a policy without the replication Denies"
        );
        let drifted = |f: &dyn Fn(&mut crate::bucket::BucketSettings)| {
            let fk = Fake::good();
            f(&mut fk.bucket.borrow_mut());
            run(&fk)
        };
        for (why, r) in [
            (
                "archive transition",
                drifted(&|b| {
                    b.lifecycle = Some(vec![crate::bucket::LifecycleRule {
                        id: "glacier".into(),
                        enabled: true,
                        prefix: Some("sealed/".into()),
                        transitions: true,
                        expirations: false,
                    }])
                }),
            ),
            (
                "ACLs on",
                drifted(&|b| b.object_ownership = Some(vec!["ObjectWriter".into()])),
            ),
            (
                "policy edited",
                drifted(&|b| {
                    b.policy = Some(b.policy.clone().unwrap().replace("STANDARD", "GLACIER"))
                }),
            ),
            ("no policy", drifted(&|b| b.policy = None)),
        ] {
            assert!(
                matches!(&r, Err(Refusal::Bucket { bucket, .. }) if bucket == "pb-signing"),
                "{why}: {r:?}"
            );
        }
        let f = Fake::good();
        *f.fail.borrow_mut() = Some("bucket");
        assert!(matches!(run(&f), Err(Refusal::Read(_))));
    }

    // The expected Object Lock comes from Expectations, not a constant.
    #[test]
    fn signing_bucket_lock_from_expectations() {
        let dev = crate::bucket::LockDefault {
            mode: "GOVERNANCE".into(),
            days: Some(1),
            years: None,
        };
        let e = Expectations {
            signing_bucket_lock: dev.clone(),
            ..exp()
        };
        let f = Fake::good();
        let r = block(check_box_settings(&f, &f, &e, &view(), CA));
        assert!(
            matches!(&r, Err(Refusal::Bucket { findings, .. })
            if findings[..] == [crate::bucket::BucketFinding::Setting {
                what: "object lock default retention",
                found: format!("{:?}", Some(exp().signing_bucket_lock)),
            }]),
            "{r:?}"
        );
        f.bucket.borrow_mut().object_lock = Some(crate::bucket::ObjectLock {
            enabled: true,
            default_retention: Some(dev),
        });
        block(check_box_settings(&f, &f, &e, &view(), CA)).unwrap();
    }

    // The sealing key is found by alias from the box's own PCR0 and used only if it
    // is the right kind of key, in the right account and region, with exactly the template policy.
    #[test]
    fn find_sealing_key_by_alias() {
        let f = Fake::good();
        assert_eq!(block(find_sealing_key(&f, &exp(), &own())).unwrap(), SEAL);
        // An unknown alias (another PCR0) is a failed read.
        assert!(matches!(
            block(find_sealing_key(&f, &exp(), &"c".repeat(96))),
            Err(Refusal::Read(_))
        ));
        // Not 96 lowercase hex.
        for bad in ["", "AB", &own().to_ascii_uppercase()] {
            assert!(matches!(
                block(find_sealing_key(&f, &exp(), bad)),
                Err(Refusal::Policy { .. })
            ));
        }
        // A re-pointed alias: a key in another account or region.
        for foreign in [
            "arn:aws:kms:eu-central-1:999999999999:key/seal",
            "arn:aws:kms:us-east-1:111122223333:key/seal",
        ] {
            let f = Fake::good();
            let pol = f.key(SEAL).unwrap().1;
            f.keys
                .borrow_mut()
                .insert(foreign.into(), (true, pol, vec![], vec![]));
            f.aliases
                .borrow_mut()
                .insert(format!("alias/pb/sealing/{}", own()), foreign.into());
            assert!(
                matches!(
                    block(find_sealing_key(&f, &exp(), &own())),
                    Err(Refusal::WrongAccount { .. })
                ),
                "{foreign}"
            );
        }
        // Imported material, multi-region, a custom key store, disabled.
        let base = KeyInfo { ..sym(SEAL, true) };
        for (why, info) in [
            (
                "external",
                KeyInfo {
                    origin: "EXTERNAL".into(),
                    ..base.clone()
                },
            ),
            (
                "multi-region",
                KeyInfo {
                    multi_region: true,
                    ..base.clone()
                },
            ),
            (
                "custom store",
                KeyInfo {
                    custom_key_store_id: Some("cks-1".into()),
                    ..base.clone()
                },
            ),
            (
                "not symmetric",
                KeyInfo {
                    key_spec: "RSA_2048".into(),
                    ..base.clone()
                },
            ),
            (
                "disabled",
                KeyInfo {
                    enabled: false,
                    key_state: "Disabled".into(),
                    ..base.clone()
                },
            ),
        ] {
            let f = Fake::good();
            f.props.borrow_mut().insert(SEAL.into(), info);
            assert!(
                matches!(
                    block(find_sealing_key(&f, &exp(), &own())),
                    Err(Refusal::KeyProperties { .. } | Refusal::KeyDisabled(_))
                ),
                "{why}"
            );
        }
        // A policy listing another PCR0 too (or otherwise not the template) is refused.
        let f = Fake::good();
        f.set_policy(
            SEAL,
            text(
                templates::SEALING_KEY,
                &vars().many("pcr0s", vec![own(), other()]),
            ),
        );
        assert!(matches!(
            block(find_sealing_key(&f, &exp(), &own())),
            Err(Refusal::PolicyMismatch { .. })
        ));
    }

    #[test]
    fn role_extra_policies_refused() {
        let f = Fake::good();
        f.managed
            .borrow_mut()
            .push("arn:aws:iam::aws:policy/AdministratorAccess".into());
        assert!(matches!(run(&f), Err(Refusal::RoleExtraPolicies { .. })));
        let f = Fake::good();
        f.inline.borrow_mut().push("extra".into());
        assert!(matches!(run(&f), Err(Refusal::RoleExtraPolicies { .. })));
        let f = Fake::good();
        // Dropping a Deny (PutKeyPolicy) from the role policy must be caught.
        let edited = f.perm.borrow().replace("\"kms:PutKeyPolicy\",", "");
        assert_ne!(
            edited,
            *f.perm.borrow(),
            "the edit must change the document"
        );
        *f.perm.borrow_mut() = edited;
        assert!(matches!(
            run(&f),
            Err(Refusal::PolicyMismatch {
                kind: "role-permissions",
                ..
            })
        ));
    }

    // Roles Anywhere profile drift refuses.
    #[test]
    fn profile_rules() {
        type Edit = Box<dyn Fn(&mut ProfileInfo)>;
        let cases: Vec<(Edit, &str)> = vec![
            (
                Box::new(|p| p.enabled = false),
                "profile missing or disabled",
            ),
            (
                Box::new(|p| {
                    p.role_arns
                        .push("arn:aws:iam::111122223333:role/other".into())
                }),
                "profile roleArns must be exactly the box role",
            ),
            (
                Box::new(|p| p.managed_policy_arns.push("x".into())),
                "profile must carry no managed or session policies",
            ),
            (
                Box::new(|p| p.session_policy = Some("{}".into())),
                "profile must carry no managed or session policies",
            ),
            (
                Box::new(|p| p.duration_seconds = 43200),
                "profile session duration must be at most 3600 s",
            ),
        ];
        for (edit, want) in cases {
            let f = Fake::good();
            edit(&mut f.profile.borrow_mut());
            assert_eq!(run(&f), Err(Refusal::Profile(want.into())));
        }
    }

    #[test]
    fn disabled_or_foreign_keys_refused() {
        let f = Fake::good();
        f.keys.borrow_mut().get_mut(SEAL).unwrap().0 = false;
        assert_eq!(run(&f), Err(Refusal::KeyDisabled(SEAL.into())));
        let mut e = exp();
        e.passphrase_key_arn = "arn:aws:kms:eu-central-1:999999999999:key/pass".into();
        assert_eq!(
            block(check_box_settings(
                &Fake::good(),
                &Fake::good(),
                &e,
                &view(),
                CA
            )),
            Err(Refusal::WrongAccount {
                arn: e.passphrase_key_arn.clone()
            })
        );
    }

    // The mode A rule book uses ONE image-pinned rule-book key, checked in the full check and per use; its
    // policy is the template for the live PCR0s with no tenant pin, and no grants.
    #[test]
    fn rulebook_key_single_and_checked() {
        let f = Fake::good();
        block(check_rulebook_key(&f, &exp(), &view())).unwrap();
        // An old per-tenant policy (a tenant pinned in the context) no longer matches.
        let mut old: serde_json::Value = serde_json::from_str(&text(
            templates::RULEBOOK_KEY,
            &vars().many("pcr0s", vec![own(), other()]),
        ))
        .unwrap();
        for s in old["Statement"].as_array_mut().unwrap() {
            if s["Sid"] == "AttestedBoxOnly" {
                s["Condition"]["StringEquals"]["kms:EncryptionContext:pb:tenant"] =
                    serde_json::json!("ab".repeat(32));
            }
        }
        let old = old.to_string();
        assert_ne!(old, f.key(RB).unwrap().1, "the edit applied");
        f.set_policy(RB, old);
        assert!(matches!(
            block(check_rulebook_key(&f, &exp(), &view())),
            Err(Refusal::PolicyMismatch {
                kind: "rulebook-key",
                ..
            })
        ));
        assert!(matches!(
            run(&f),
            Err(Refusal::PolicyMismatch {
                kind: "rulebook-key",
                ..
            })
        ));
        // A grant, an unknown PCR0, and a failed read each refuse.
        let f = Fake::good();
        f.keys.borrow_mut().get_mut(RB).unwrap().2 = vec!["g".into()];
        assert_eq!(
            block(check_rulebook_key(&f, &exp(), &view())),
            Err(Refusal::Grants {
                arn: RB.into(),
                count: 1
            })
        );
        let f = Fake::good();
        f.set_policy(
            RB,
            text(
                templates::RULEBOOK_KEY,
                &vars().many("pcr0s", vec![own(), "ee".repeat(48)]),
            ),
        );
        assert!(matches!(
            block(check_rulebook_key(&f, &exp(), &view())),
            Err(Refusal::UnknownPcr0 { .. })
        ));
        let f = Fake::good();
        *f.fail.borrow_mut() = Some("policy");
        assert!(matches!(
            block(check_rulebook_key(&f, &exp(), &view())),
            Err(Refusal::Read(_))
        ));
    }

    /// Every mode A key the image lists is read in the full check, not only the newest.
    /// A grant, an edited policy or a failed read on an OLDER key refuses the round; each older key is in the
    /// read-out.
    #[test]
    fn every_listed_rulebook_key_is_checked_in_the_full_check() {
        const OLD: &str = "arn:aws:kms:eu-central-1:111122223333:key/rb-old";
        let e = Expectations {
            older_rulebook_key_arns: vec![OLD.into()],
            ..exp()
        };
        let good_old = |f: &Fake| {
            let p = f.key(RB).unwrap().1;
            f.keys
                .borrow_mut()
                .insert(OLD.into(), (true, p, vec![], vec![]));
        };
        let f = Fake::good();
        good_old(&f);
        let r = block(check_box_settings(&f, &f, &e, &view(), CA)).unwrap();
        for kind in [KIND_KEY_POLICY, KIND_GRANTS] {
            assert!(
                r.items.iter().any(|i| i.kind == kind && i.arn == OLD),
                "{kind}"
            );
        }
        // A grant on the older key.
        f.keys.borrow_mut().get_mut(OLD).unwrap().2 = vec!["g-old".into()];
        assert_eq!(
            block(check_box_settings(&f, &f, &e, &view(), CA)),
            Err(Refusal::Grants {
                arn: OLD.into(),
                count: 1
            })
        );
        // An extra Decrypt right on the older key's policy.
        let f = Fake::good();
        good_old(&f);
        let p = f
            .key(OLD)
            .unwrap()
            .1
            .replace("\"kms:Decrypt\"", "\"kms:Decrypt\",\"kms:ReEncryptFrom\"");
        assert_ne!(p, f.key(OLD).unwrap().1, "the edit applied");
        f.set_policy(OLD, p);
        assert!(matches!(
            block(check_box_settings(&f, &f, &e, &view(), CA)),
            Err(Refusal::PolicyMismatch {
                kind: "rulebook-key",
                ref arn,
                ..
            }) if arn == OLD
        ));
        // The older key can't be read (gone, or no right): refused.
        let f = Fake::good();
        assert!(matches!(
            block(check_box_settings(&f, &f, &e, &view(), CA)),
            Err(Refusal::Read(_))
        ));
    }

    #[test]
    fn exchange_key_checks() {
        let arn = "arn:aws:kms:eu-central-1:111122223333:key/ex";
        let f = Fake::good();
        f.keys.borrow_mut().insert(
            arn.into(),
            (true, text(templates::EXCHANGE_KEY, &vars()), vec![], vec![]),
        );
        f.props.borrow_mut().insert(arn.into(), signing(arn));
        block(check_exchange_key(&f, &exp(), &view(), arn)).unwrap();
        f.set_policy(
            arn,
            f.key(arn)
                .unwrap()
                .1
                .replace("\"kms:Sign\"", "\"kms:Sign\",\"kms:Decrypt\""),
        );
        assert!(matches!(
            block(check_exchange_key(&f, &exp(), &view(), arn)),
            Err(Refusal::PolicyMismatch {
                kind: "exchange-key",
                ..
            })
        ));
    }

    // Mode C keys come only from configuration and never in the box's account.
    #[test]
    fn mode_c_key_rules() {
        let theirs = "arn:aws:kms:eu-central-1:444455556666:key/t".to_string();
        let ours = "arn:aws:kms:eu-central-1:111122223333:key/t".to_string();
        check_mode_c_key_arn(&exp(), std::slice::from_ref(&theirs), &theirs).unwrap();
        assert!(matches!(
            check_mode_c_key_arn(&exp(), &[], &theirs),
            Err(Refusal::Policy { .. })
        ));
        assert_eq!(
            check_mode_c_key_arn(&exp(), std::slice::from_ref(&ours), &ours),
            Err(Refusal::WrongAccount { arn: ours })
        );
    }

    // ---- Review follow-ups (tests, security) ----

    // The attack the rule exists for - context PCR0 list wider than the attestation list.
    #[test]
    fn sealing_context_pcr0_mismatch_refused() {
        let f = Fake::good();
        let p = text(templates::SEALING_KEY, &vars().many("pcr0s", vec![own()]));
        let widened = p.replace(
            &format!("\"kms:EncryptionContext:pb:pcr0\":[\"{}\"]", own()),
            &format!(
                "\"kms:EncryptionContext:pb:pcr0\":[\"{}\",\"{}\"]",
                own(),
                other()
            ),
        );
        assert_ne!(widened, p, "the edit must apply");
        f.set_policy(SEAL, widened);
        assert!(matches!(
            run(&f),
            Err(Refusal::PolicyMismatch {
                kind: "sealing-key",
                ..
            })
        ));
    }

    // A switched-off PCR0 alongside a never-activated one still refuses (alarm can't hide it).
    #[test]
    fn switched_off_does_not_hide_unknown() {
        let (off, unknown) = ("cc".repeat(48), "dd".repeat(48));
        let f = Fake::good();
        f.set_policy(
            PASS,
            text(
                templates::PASSPHRASE_KEY,
                &vars().many("pcr0s", vec![own(), off.clone(), unknown.clone()]),
            ),
        );
        let mut v = view();
        v.switched_off_pcr0s.insert(off);
        assert_eq!(
            block(check_box_settings(&f, &f, &exp(), &v, CA)),
            Err(Refusal::UnknownPcr0 {
                arn: PASS.into(),
                pcr0: unknown
            })
        );
    }

    // Roles Anywhere edge cases: disabled extra anchors don't count; session bounds; profile ARN; other profiles;
    // CERTIFICATE_BUNDLE only; every enabled anchor in the read-out.
    #[test]
    fn roles_anywhere_edges() {
        let f = Fake::good();
        f.anchors.borrow_mut().push(TrustAnchorInfo {
            arn: format!("{ANCHOR}-off"),
            enabled: false,
            source_type: "CERTIFICATE_BUNDLE".into(),
            bundle_der: vec![],
        });
        run(&f).unwrap();

        for d in [3601, 0] {
            let f = Fake::good();
            f.profile.borrow_mut().duration_seconds = d;
            assert_eq!(
                run(&f),
                Err(Refusal::Profile(
                    "profile session duration must be at most 3600 s".into()
                )),
                "{d}"
            );
        }
        let f = Fake::good();
        // The configured profile is gone and an unexpected one names the box role: refused by the
        // other-profile rule before the own-profile read.
        f.profile.borrow_mut().arn = format!("{PROFILE}-x");
        assert_eq!(
            run(&f),
            Err(Refusal::Profile(format!(
                "another profile names the box role: {PROFILE}-x"
            )))
        );

        let f = Fake::good();
        f.other_profiles.borrow_mut().push(ProfileInfo {
            arn: format!("{PROFILE}-2"),
            enabled: true,
            role_arns: vec![ROLE.into()],
            managed_policy_arns: vec![],
            session_policy: None,
            duration_seconds: 43200,
        });
        assert!(
            matches!(run(&f), Err(Refusal::Profile(m)) if m.starts_with("another profile names the box role"))
        );
        // A disabled other profile, or one for another role, is fine.
        let f = Fake::good();
        f.other_profiles.borrow_mut().push(ProfileInfo {
            arn: format!("{PROFILE}-3"),
            enabled: false,
            role_arns: vec![ROLE.into()],
            managed_policy_arns: vec![],
            session_policy: None,
            duration_seconds: 3600,
        });
        f.other_profiles.borrow_mut().push(ProfileInfo {
            arn: format!("{PROFILE}-4"),
            enabled: true,
            role_arns: vec!["arn:aws:iam::111122223333:role/other".into()],
            managed_policy_arns: vec![],
            session_policy: None,
            duration_seconds: 3600,
        });
        run(&f).unwrap();

        let f = Fake::good();
        f.anchors.borrow_mut()[0].source_type = "AWS_ACM_PCA".into();
        assert!(
            matches!(run(&f), Err(Refusal::TrustAnchor(m)) if m.contains("source type AWS_ACM_PCA"))
        );

        let f = Fake::good();
        f.anchors.borrow_mut().push(TrustAnchorInfo {
            arn: format!("{ANCHOR}-2"),
            enabled: true,
            source_type: "CERTIFICATE_BUNDLE".into(),
            bundle_der: vec![b"b".to_vec()],
        });
        *f.trust.borrow_mut() = text(
            templates::BOX_ROLE_TRUST,
            &vars().many("anchor_arns", vec![ANCHOR.into(), format!("{ANCHOR}-2")]),
        );
        // A second enabled anchor is refused, even when the trust policy names both.
        assert!(
            matches!(run(&f), Err(Refusal::TrustAnchor(m)) if m.contains("2 enabled trust anchors"))
        );
    }

    // Allowed key metadata per kind of key.
    #[test]
    fn key_properties_refused() {
        type Edit = Box<dyn Fn(&mut KeyInfo)>;
        let cases: Vec<(Edit, &str)> = vec![
            (Box::new(|k| k.multi_region = true), "multi-region key"),
            (
                Box::new(|k| k.custom_key_store_id = Some("cks-1".into())),
                "custom key store cks-1",
            ),
            (Box::new(|k| k.key_manager = "AWS".into()), "KeyManager AWS"),
            (
                Box::new(|k| k.origin = "EXTERNAL".into()),
                "EXTERNAL SYMMETRIC_DEFAULT ENCRYPT_DECRYPT",
            ),
            (
                Box::new(|k| k.key_spec = "RSA_2048".into()),
                "AWS_KMS RSA_2048 ENCRYPT_DECRYPT",
            ),
        ];
        for (edit, reason) in cases {
            let f = Fake::good();
            let mut k = sym(PASS, true);
            edit(&mut k);
            f.props.borrow_mut().insert(PASS.into(), k);
            assert_eq!(
                run(&f),
                Err(Refusal::KeyProperties {
                    arn: PASS.into(),
                    reason: reason.into()
                })
            );
        }
        // State other than Enabled, or a described ARN that isn't the one asked for.
        let f = Fake::good();
        f.props.borrow_mut().insert(
            PASS.into(),
            KeyInfo {
                key_state: "PendingDeletion".into(),
                ..sym(PASS, true)
            },
        );
        assert_eq!(run(&f), Err(Refusal::KeyDisabled(PASS.into())));
        let f = Fake::good();
        f.props.borrow_mut().insert(PASS.into(), sym(SEAL, true));
        assert_eq!(run(&f), Err(Refusal::KeyDisabled(PASS.into())));
    }

    // Exchange keys: spec set, usage matching spec, origin; pending import refused.
    #[test]
    fn exchange_key_properties() {
        let arn = "arn:aws:kms:eu-central-1:111122223333:key/ex";
        let f = Fake::good();
        f.keys.borrow_mut().insert(
            arn.into(),
            (true, text(templates::EXCHANGE_KEY, &vars()), vec![], vec![]),
        );
        let ok = |k: KeyInfo| {
            f.props.borrow_mut().insert(arn.into(), k);
            block(check_exchange_key(&f, &exp(), &view(), arn))
        };
        ok(KeyInfo {
            key_spec: "HMAC_256".into(),
            key_usage: "GENERATE_VERIFY_MAC".into(),
            origin: "EXTERNAL".into(),
            ..signing(arn)
        })
        .unwrap();
        ok(KeyInfo {
            key_spec: "ECC_NIST_EDWARDS25519".into(),
            ..signing(arn)
        })
        .unwrap();
        assert!(
            matches!(ok(KeyInfo { key_spec: "ECC_SECG_P256K1".into(), ..signing(arn) }), Err(Refusal::KeyProperties { reason, .. }) if reason == "KeySpec ECC_SECG_P256K1")
        );
        assert!(
            matches!(ok(KeyInfo { key_spec: "HMAC_256".into(), ..signing(arn) }), Err(Refusal::KeyProperties { reason, .. }) if reason.starts_with("KeyUsage SIGN_VERIFY"))
        );
        assert!(
            matches!(ok(KeyInfo { origin: "AWS_CLOUDHSM".into(), ..signing(arn) }), Err(Refusal::KeyProperties { reason, .. }) if reason == "Origin AWS_CLOUDHSM")
        );
        // EXTERNAL before import reports PendingImport: refused (keys-intake checks after import).
        assert_eq!(
            ok(KeyInfo {
                origin: "EXTERNAL".into(),
                enabled: false,
                key_state: "PendingImport".into(),
                ..signing(arn)
            }),
            Err(Refusal::KeyDisabled(arn.into()))
        );
        // Any grant refuses for exchange keys too.
        f.props.borrow_mut().insert(arn.into(), signing(arn));
        f.keys.borrow_mut().get_mut(arn).unwrap().2 = vec!["g".into()];
        assert_eq!(
            block(check_exchange_key(&f, &exp(), &view(), arn)),
            Err(Refusal::Grants {
                arn: arn.into(),
                count: 1
            })
        );
    }

    #[test]
    fn foreign_account_rulebook_and_exchange_keys_refused() {
        let foreign = "arn:aws:kms:eu-central-1:999999999999:key/x";
        let f = Fake::good();
        f.keys
            .borrow_mut()
            .insert(foreign.into(), (true, String::new(), vec![], vec![]));
        assert_eq!(
            block(check_rulebook_key(
                &f,
                &Expectations {
                    rulebook_key_arn: foreign.into(),
                    ..exp()
                },
                &view()
            )),
            Err(Refusal::WrongAccount {
                arn: foreign.into()
            })
        );
        assert_eq!(
            block(check_exchange_key(&f, &exp(), &view(), foreign)),
            Err(Refusal::WrongAccount {
                arn: foreign.into()
            })
        );
    }

    // keys-intake G2: the pre-import variant accepts only PendingImport + EXTERNAL; the full
    // check refuses that state, and the pre-import check refuses an enabled key.
    #[test]
    fn exchange_key_before_import() {
        let arn = "arn:aws:kms:eu-central-1:111122223333:key/ex";
        let f = Fake::good();
        f.keys.borrow_mut().insert(
            arn.into(),
            (true, text(templates::EXCHANGE_KEY, &vars()), vec![], vec![]),
        );
        let pending = KeyInfo {
            origin: "EXTERNAL".into(),
            enabled: false,
            key_state: "PendingImport".into(),
            ..signing(arn)
        };
        f.props.borrow_mut().insert(arn.into(), pending.clone());
        block(check_exchange_key_before_import(&f, &exp(), &view(), arn)).unwrap();
        assert_eq!(
            block(check_exchange_key(&f, &exp(), &view(), arn)),
            Err(Refusal::KeyDisabled(arn.into()))
        );
        // Already imported (Enabled): the pre-import check refuses, the full one passes.
        f.props.borrow_mut().insert(
            arn.into(),
            KeyInfo {
                origin: "EXTERNAL".into(),
                ..signing(arn)
            },
        );
        assert_eq!(
            block(check_exchange_key_before_import(&f, &exp(), &view(), arn)),
            Err(Refusal::KeyDisabled(arn.into()))
        );
        block(check_exchange_key(&f, &exp(), &view(), arn)).unwrap();
        // PendingImport but not EXTERNAL, or any other pending state: refused.
        f.props.borrow_mut().insert(
            arn.into(),
            KeyInfo {
                origin: "AWS_KMS".into(),
                ..pending.clone()
            },
        );
        assert_eq!(
            block(check_exchange_key_before_import(&f, &exp(), &view(), arn)),
            Err(Refusal::KeyDisabled(arn.into()))
        );
        f.props.borrow_mut().insert(
            arn.into(),
            KeyInfo {
                key_state: "PendingDeletion".into(),
                ..pending.clone()
            },
        );
        assert_eq!(
            block(check_exchange_key_before_import(&f, &exp(), &view(), arn)),
            Err(Refusal::KeyDisabled(arn.into()))
        );
        // Every other rule still applies before import: grants, policy.
        f.props.borrow_mut().insert(arn.into(), pending);
        f.keys.borrow_mut().get_mut(arn).unwrap().2 = vec!["g".into()];
        assert_eq!(
            block(check_exchange_key_before_import(&f, &exp(), &view(), arn)),
            Err(Refusal::Grants {
                arn: arn.into(),
                count: 1
            })
        );
    }

    /// Every value any template takes, as the check passes them.
    fn all_template_vars() -> Vars {
        vars()
            .many("pcr0s", vec![own(), other()])
            .many("anchor_arns", vec![ANCHOR.into()])
            .many(
                "release_publisher_role_arns",
                vec!["arn:aws:iam::444455556666:role/pb-release-publisher".into()],
            )
    }

    /// The `{name}` placeholders in a template's string values.
    fn placeholders(v: &serde_json::Value, out: &mut BTreeSet<String>) {
        match v {
            serde_json::Value::String(s) => {
                let mut rest = s.as_str();
                while let Some(open) = rest.find('{') {
                    let close = rest[open..].find('}').expect("closed placeholder") + open;
                    out.insert(rest[open + 1..close].to_string());
                    rest = &rest[close + 1..];
                }
            }
            serde_json::Value::Array(a) => a.iter().for_each(|x| placeholders(x, out)),
            serde_json::Value::Object(o) => o.values().for_each(|x| placeholders(x, out)),
            _ => {}
        }
    }

    // For every template, removing all occurrences of one placeholder makes the
    // check's render of that template refuse the value nothing uses any more; a template with no
    // placeholders refuses any value.
    #[test]
    fn every_template_fails_when_it_loses_a_placeholder() {
        let all = all_template_vars();
        for t in &TEMPLATE_VARS {
            render_template(t.template, &all).unwrap_or_else(|e| panic!("{}: {e}", t.file));
            for name in t.vars {
                let lost = t.template.replace(&format!("{{{name}}}"), "removed");
                assert_ne!(lost, t.template, "{}: no {{{name}}}", t.file);
                assert_eq!(
                    policy::render(&lost, &t.select(&all)),
                    Err(policy::PolicyError::Unused(format!(
                        "no placeholder uses {{{name}}}"
                    ))),
                    "{} without {{{name}}}",
                    t.file
                );
            }
            if t.vars.is_empty() {
                assert_eq!(
                    policy::render(t.template, &Vars::default().one("account", ACCT)),
                    Err(policy::PolicyError::Unused(
                        "no placeholder uses {account}".into()
                    )),
                    "{}",
                    t.file
                );
            }
        }
        // The check itself: a sealing key template without its {door_vpc_id} refuses, so the
        // deployed policy is never compared against a template that rendered quietly.
        let spec = template_vars(templates::SEALING_KEY).unwrap();
        let lost = spec
            .template
            .replace("{door_vpc_id}", "vpc-0123456789abcdef0");
        assert!(matches!(
            policy::render(&lost, &spec.select(&all)),
            Err(policy::PolicyError::Unused(m)) if m.contains("{door_vpc_id}")
        ));
    }

    // The per-template variable lists are exactly the placeholders found in each
    // file under aws-templates/, and every file there has a list, so the table cannot drift.
    #[test]
    fn template_vars_are_exactly_each_templates_placeholders() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../aws-templates");
        let mut files: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".json"))
            .collect();
        files.sort();
        let listed: Vec<String> = TEMPLATE_VARS.iter().map(|t| t.file.to_string()).collect();
        assert_eq!(files, listed, "one entry per template file, in file order");
        for t in &TEMPLATE_VARS {
            let text = std::fs::read_to_string(format!("{dir}/{}", t.file)).unwrap();
            assert_eq!(t.template, text, "{}: compiled-in text", t.file);
            let mut found = BTreeSet::new();
            placeholders(&serde_json::from_str(&text).unwrap(), &mut found);
            let table: BTreeSet<String> = t.vars.iter().map(|v| v.to_string()).collect();
            assert_eq!(table.len(), t.vars.len(), "{}: duplicate name", t.file);
            assert_eq!(found, table, "{}", t.file);
        }
    }

    // Each template is rendered with exactly its own variables, never the
    // whole set.
    #[test]
    fn each_template_renders_with_exactly_its_own_variables() {
        let all = all_template_vars();
        for t in &TEMPLATE_VARS {
            let selected = t.select(&all);
            let got: Vec<&str> = selected.0.keys().map(String::as_str).collect();
            let mut want = t.vars.to_vec();
            want.sort();
            assert_eq!(got, want, "{}", t.file);
            assert!(
                policy::render(t.template, &all).is_err(),
                "{}: the whole set has values it does not use",
                t.file
            );
        }
        assert!(matches!(
            render_template("{}", &all),
            Err(policy::PolicyError::Template(_))
        ));
    }
}
