//! Box configuration. Baked into the box image (so covered by PCR0) and changed only through a box release.

use std::collections::BTreeSet;
use std::time::Duration;

use box_transport::connect::{Route, Via, IMDS_HOST, IMDS_PORT};
use box_transport::listen::BindAddr;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use serde::Deserialize;

/// The largest number of canary identities a config may name.
pub const MAX_CANARY_IDENTITIES: usize = 16;

/// The capdev services' domain. A staging or production config never carries a link callback on it (the
/// domain itself or any name under it, dot-anchored).
pub const DEV_DOMAIN: &str = "capcore.dev";

/// Whether `name` is [`DEV_DOMAIN`] or a name under it (dot-anchored: a name that merely ends with it does not count).
pub fn is_dev_domain(name: &str) -> bool {
    name == DEV_DOMAIN
        || name
            .strip_suffix(DEV_DOMAIN)
            .is_some_and(|p| p.ends_with('.'))
}

/// A canary identity named in the measured box-config.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryIdentity {
    pub identity: pb_formats::IdentityId,
    /// COSE_Key bytes (base64url), as in a passkey credential.
    pub cose_public_key: pb_formats::B64u,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoxConfig {
    /// Which release log this image belongs to: its configuration is `release/box-config.<log>.json`, baked
    /// into the image and measured in PCR0. In `prod` the signing bucket must be locked in COMPLIANCE mode.
    pub log: ReleaseLog,
    /// The keys host this box serves (mode A), e.g. `keys.caphub.app`.
    pub served_keys_host: String,
    /// Every keys host the box accepts in registrations and statements: the served host plus
    /// mode C tenant hosts. Must contain `served_keys_host`.
    pub keys_hosts: Vec<String>,
    /// Related origins named in `/.well-known/webauthn`: another site's origin. Never a keys host, and never on the
    /// site of anything of ours (keys hosts, link callbacks, the ledger, PB callers), a docs page there included.
    pub related_origins: Vec<String>,
    /// PB's link-handoff callback URLs the keys page may return to (served at `/.well-known/keys-page`). Empty: the
    /// page's built-in list. Each is `https://host/path` (http only for localhost), no userinfo, query or fragment.
    #[serde(default)]
    pub link_callbacks: Vec<String>,
    /// Live canary: box identity ids whose connected keys are EXPECTED to be refused (W/X/N cases).
    /// Their pasted keys are sealed even when the check refuses them, re-checked every 15 minutes, and never usable for
    /// orders. Absent or empty: no canary (fails closed: every identity is an ordinary one).
    /// Taking an identity OFF this list: remove its keys first (RemoveKey). A canary key the exchange reported acceptable
    /// is kept unwritten, so once its owner is ordinary its next check could make it Active.
    /// Each entry is a box identity with NO PB registration: its id and its one COSE public key
    /// (id = SHA-256 of the COSE bytes). The box verifies its statements with that key, never reads or writes its
    /// identity in S3, and lets it only connect, re-check and remove keys (never orders, rule books or tenants).
    #[serde(default)]
    pub canary_identities: Vec<CanaryIdentity>,
    /// The RFC 7638 JWK thumbprint (base64url, 43 chars) of the operator's ACME account
    /// key. The keys host answers a tls-alpn-01 validation only for this account; absent, never.
    #[serde(default)]
    pub acme_account_thumbprint: Option<String>,
    pub listeners: Listeners,
    /// DNS SANs of enrolled PB servers allowed to call the order API.
    pub pb_callers: Vec<String>,
    /// DNS SAN of the canary client's own certificate on the mutual-TLS listener (same pinned CA and lifetime rule as
    /// `pb_callers`, never one of them). It reaches only the canary's routes, only for `canary_identities`. Absent: no
    /// canary client is accepted.
    #[serde(default)]
    pub canary_caller: Option<String>,
    /// Pinned OpenBao issuing CA (pki_int), PEM.
    pub openbao_ca_pem: String,
    /// DNS SAN on the box's self-issued mTLS certificate.
    pub box_mtls_name: String,
    #[serde(default)]
    pub limits: Limits,
    /// The fixed outbound list (door vsock-proxy ports).
    pub outbound: Vec<OutboundRoute>,
    /// AWS accounts, endpoints and ARNs (from infra). Required: no field has a default and every one is checked
    /// for shape, so a missing, empty or malformed value refuses the whole config.
    pub aws: AwsConfig,
    /// The mode A rule-book KMS key ARNs, oldest first; the last one encrypts. Key ARNs only, never
    /// aliases, lowercase. They go to box-rulebook's TenantKms (`mode_a_arns()`); the build checks the release
    /// manifest carries the same list.
    pub rulebook_mode_a_kms_arns: Vec<String>,
    /// The exchanges this box can talk to, each with its own roots. Which server a key uses comes only from its
    /// signed rule book.
    pub exchanges: Vec<ExchangeConfig>,
    /// The door's exchange port: the box names an approved server there with HTTP CONNECT, always on 443. The fixed
    /// `outbound` routes never serve an exchange.
    pub exchange_proxy: ListenAddr,
    /// The servers of keys connected before connect statements named one. Absent: such a key has none.
    #[serde(default)]
    pub old_keys: Option<box_ex_core::host::OldKeys>,
    /// The ledger's box listener.
    pub ledger: LedgerConfig,
    /// The door's egress IP addresses: an exchange key's reported IP lock must equal this set.
    pub door_egress_ips: Vec<String>,
    /// Mode C rule-book keys per tenant keys host, handed to box-rulebook as its mode C map. This version ships it
    /// empty (absent means empty): a mode C envelope is then RuleBookUnavailable + alarm, and never a KMS call.
    #[serde(default)]
    pub rulebook_mode_c_keys: Vec<ModeCKeys>,
    /// The attestation root its documents must chain to (config-supplied on the `capdev` log
    /// only; see [`BoxConfig::attestation_trust_anchor`]).
    pub attestation: AttestationConfig,
    /// The release log's trust root (the canonical hash of the log's entry 1), 64 lowercase
    /// hex. Measured via PCR0 with the rest of this file. In a `dev-log` build it also selects the
    /// `dev-log` path: only the build's `capdev` log root (`crate::roots::DEV_LOG_TRUST_ROOTS`) lets the config supply AWS and
    /// attestation roots. A build without `dev-log` (staging/prod) has no `dev-log` path.
    pub release_log_trust_root_sha256: String,
}

/// The attestation root (public). The box always attests with the `/dev/nsm` device.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AttestationConfig {
    /// Exactly one PEM certificate: the root attestation documents must chain to. Required on the `capdev` log (its
    /// own root). Off the `dev-log` path (staging, prod, any unknown log) the box pins the compiled AWS Nitro root; this field
    /// is then absent or that same root (same DER), anything else is refused.
    #[serde(default)]
    pub root_pem: Option<String>,
}

/// One mode C keys host's rule-book key: one lowercase key ARN, never an alias (rotation comes with tenant-kit).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ModeCKeys {
    pub keys_host: String,
    pub kms_key_arn: String,
}

/// The ledger's box listener: dialled at `host:port` through an outbound route. Its certificate is
/// checked against `ca_pem` (the pinned pki_int) and the enrolled identity `ledger.pb.internal`, never `host`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LedgerConfig {
    pub host: String,
    pub port: u16,
    pub ca_pem: String,
    /// The ledger's root-key pin, exactly the JSON of
    /// `release/ledger-root-key.<channel>.json`, served on `/.well-known/keys-page` so the keys page checks the
    /// ML-DSA-65 epoch-root signatures of the user's records. Absent: the page offers no "My events".
    #[serde(default)]
    pub root_key_pin: Option<pb_formats::ledger::LedgerRootKeyPin>,
    /// The ledger explorer's epoch page prefix, e.g.
    /// `https://ledger.example.com/explorer/epoch/` (the page links `<prefix><n>.html`). Absent: text only.
    #[serde(default)]
    pub explorer_base: Option<String>,
    /// The anchor chain's tx page prefix, e.g. `https://amoy.polygonscan.com/tx/` (the page
    /// links `<prefix><tx>`). Absent: text only.
    #[serde(default)]
    pub anchor_tx_base: Option<String>,
    /// The ledger's `log_id` (`pb-ledger-<env>`), named in every my-events read grant. Absent: the
    /// my-events routes answer 503 (older configs stay valid).
    #[serde(default)]
    pub log_id: Option<String>,
}

impl LedgerConfig {
    /// The pin's shape, as the page and pb-ledger check it: v 1, a pb-ledger log id, keys from epoch 1
    /// with strictly increasing from_epoch, each a 1952-byte ML-DSA-65 key whose root_key_id is its SHA-256, distinct.
    /// The link prefixes: `https://host/…/` with no userinfo, port, query or fragment, ending in `/`, at most
    /// 200 characters of plain URL text; the page checks the same.
    pub fn check_link_bases(&self) -> Result<(), ConfigError> {
        for (name, base) in [
            ("ledger.explorer_base", &self.explorer_base),
            ("ledger.anchor_tx_base", &self.anchor_tx_base),
        ] {
            let Some(b) = base else { continue };
            let ok = b.len() <= 200
                && b.ends_with('/')
                && b.strip_prefix("https://").is_some_and(|rest| {
                    let host = rest.split('/').next().unwrap_or("");
                    // A DNS name: ≥2 labels, each 1–63 of [a-z0-9-], not starting or ending in '-'.
                    host.contains('.')
                        && host.split('.').all(|l| {
                            !l.is_empty()
                                && l.len() <= 63
                                && !l.starts_with('-')
                                && !l.ends_with('-')
                                && l.chars().all(|c| {
                                    c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'
                                })
                        })
                        // No dot segments or empty segments in the path (the page's URL check would drop them).
                        && rest
                            .trim_end_matches('/')
                            .split('/')
                            .skip(1)
                            .all(|s| !s.is_empty() && s != "." && s != "..")
                        && rest
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || "-._~/".contains(c))
                });
            if !ok {
                return err(format!(
                    "{name}: an https://host/path/ prefix (no userinfo, port, query or fragment)"
                ));
            }
        }
        Ok(())
    }

    pub fn check_root_key_pin(&self) -> Result<(), ConfigError> {
        let Some(p) = &self.root_key_pin else {
            return Ok(());
        };
        let id_ok = p.log_id.len() <= 41
            && p.log_id.strip_prefix("pb-ledger-").is_some_and(|r| {
                r.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                    && r.chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            });
        if p.v != 1 || !id_ok || p.keys.is_empty() || p.keys[0].from_epoch != 1 {
            return err("ledger.root_key_pin: v 1, a pb-ledger-* log_id, keys from epoch 1");
        }
        // The pin is the key of the ledger this box names (ledger.log_id), never another environment's.
        if self.log_id.as_deref().is_some_and(|l| l != p.log_id) {
            return err("ledger.root_key_pin: log_id differs from ledger.log_id");
        }
        let mut ids = BTreeSet::new();
        for (i, k) in p.keys.iter().enumerate() {
            if i > 0 && k.from_epoch <= p.keys[i - 1].from_epoch {
                return err("ledger.root_key_pin: from_epoch must strictly increase");
            }
            let pk = k.public_key.decode().map_err(|_| {
                ConfigError("ledger.root_key_pin: public_key is not base64url".into())
            })?;
            if pk.len() != 1952
                || k.root_key_id != pb_formats::Hash32::of(&pk)
                || !ids.insert(k.root_key_id.0.clone())
            {
                return err("ledger.root_key_pin: each key is a distinct 1952-byte ML-DSA-65 key named by its SHA-256");
            }
        }
        Ok(())
    }

    /// The pinned CA(s): issuing intermediates only.
    pub fn cas(&self) -> Result<Vec<CertificateDer<'static>>, ConfigError> {
        issuing_cas(&self.ca_pem, "ledger.ca_pem")
    }
}

/// PEM certificates that must all be issuing intermediates (no root, no leaf), at least one.
fn issuing_cas(pem: &str, field: &str) -> Result<Vec<CertificateDer<'static>>, ConfigError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|_| ConfigError(format!("{field} is not PEM certificates")))?;
    if certs.is_empty() {
        return err(format!("{field} holds no certificate"));
    }
    for c in &certs {
        match box_transport::peer::is_issuing_ca(c) {
            Ok(true) => {}
            Ok(false) => {
                return err(format!(
                    "{field} must hold only issuing intermediates (no root, no leaf)"
                ))
            }
            Err(e) => return err(format!("{field}: {e}")),
        }
    }
    Ok(certs)
}

/// One S3 bucket for box-aws `S3`/`PublicS3`: its endpoint, and its name for path-style requests (stand-in only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketEndpoint {
    pub endpoint: box_aws::client::Endpoint,
    pub path_style_bucket: Option<String>,
}

/// One exchange: the root CAs its servers' TLS chains must end in. These roots are for this
/// exchange only, never AWS or the ledger, and a CA change is a config release.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExchangeConfig {
    pub exchange: pb_formats::Exchange,
    /// PEM root certificates, at least one.
    pub roots_pem: String,
}

impl ExchangeConfig {
    /// The exchange's roots as DER.
    pub fn roots(&self) -> Result<Vec<CertificateDer<'static>>, ConfigError> {
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(self.roots_pem.as_bytes())
                .collect::<Result<_, _>>()
                .map_err(|_| {
                    ConfigError(format!(
                        "{:?} roots_pem is not PEM certificates",
                        self.exchange
                    ))
                })?;
        if certs.is_empty() {
            return err(format!(
                "{:?} roots_pem holds no certificate",
                self.exchange
            ));
        }
        Ok(certs)
    }
}

/// The release log an image's configuration belongs to.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ReleaseLog {
    Prod,
    Dev,
}

/// The box's AWS settings. Measured: part of the image config, so covered by
/// PCR0. TLS profiles follow from each endpoint's purpose, never from config: KMS requires X25519MLKEM768, the others
/// prefer it.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsConfig {
    /// e.g. `eu-central-1`.
    pub region: String,
    /// The box's own account (12 digits): its KMS keys, its role, the sealed-files bucket. It is the signing bucket's
    /// expected owner, sent on every request to it (box-aws `S3.expected_bucket_owner`).
    pub account_id: String,
    /// The operations account (12 digits) that owns the public release-log bucket; S3 checks it as the expected bucket
    /// owner on every anonymous read.
    pub operations_account_id: String,
    pub kms_host: String,
    pub roles_anywhere_host: String,
    /// IAM reads for the box's own settings checks (box-awsrules).
    pub iam_host: String,
    /// The signing bucket's host (sealed files, rule books, identity and key records): `<signing_bucket>.s3.<region>
    /// .amazonaws.com`. The sealing key is never configured: the box finds it
    /// from its own PCR0.
    pub sealed_bucket_host: String,
    /// The public release-log bucket's host, built the same way from `release_log_bucket`.
    pub release_log_bucket_host: String,
    /// The signing bucket's name (S3 naming rules).
    pub signing_bucket: String,
    /// The release-log bucket's name (in the operations account).
    pub release_log_bucket: String,
    /// IAM Roles Anywhere, in the box's account and region.
    pub trust_anchor_arn: String,
    pub profile_arn: String,
    pub role_arn: String,
    /// The inline policy name the box role's permission template is deployed under (box-awsrules checks it).
    pub role_policy_name: String,
    /// CreateSession duration: 900..=3600 seconds.
    pub session_duration_seconds: u32,
    /// The door EC2 instance role: its name (pinned in the IMDS role list), ARN, inline policy name, and the
    /// door's VPC. Passed to box-awsrules' settings check.
    pub door_role_name: String,
    pub door_role_arn: String,
    pub door_role_policy_name: String,
    pub door_vpc_id: String,
    /// The signing bucket's expected Object Lock default retention. It goes to box-awsrules' settings
    /// check as `Expectations.signing_bucket_lock`, which refuses a bucket that differs.
    pub signing_bucket_lock: BucketLock,
    /// The passphrase KMS key: a key ARN in the box's account and region.
    pub passphrase_key_arn: String,
    /// The key-admin role: an IAM role ARN in the box's account. Rendered into the exchange-key
    /// policy (box-awsrules' compiled-in template) and checked by box-awsrules.
    pub key_admin_role_arn: String,
    /// The door's VPC endpoint ids for KMS and S3: the door role's statements are pinned to them.
    pub door_vpce_ids: Vec<String>,
    /// The TLS roots for every AWS endpoint, a PEM bundle. Required on the `capdev` log and
    /// trusted exactly there. Off the `dev-log` path the box trusts the compiled Amazon Root CA 1–4 ([`crate::roots`]); this
    /// field is then absent or byte-equal to the compiled bundle, anything else is refused.
    #[serde(default)]
    pub roots_pem: Option<String>,
}

/// An Object Lock default retention (box-awsrules' `LockDefault`): `COMPLIANCE` or `GOVERNANCE`, for whole days or
/// years, exactly one of the two, as AWS allows. COMPLIANCE keeps objects at least 10 years, the minimum production requires.
/// Which mode a deployment uses is its measured release config's choice: the `prod` log requires COMPLIANCE for 10 years,
/// other logs may use a short GOVERNANCE period.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BucketLock {
    pub mode: String,
    #[serde(default)]
    pub days: Option<u32>,
    #[serde(default)]
    pub years: Option<u32>,
}

impl BucketLock {
    /// Structure only: one of days or years, above 0, and a known mode. The minimum COMPLIANCE length depends on the
    /// log ([`Self::compliance_long_enough`], checked by [`BoxConfig::validate`]).
    fn validate(&self) -> Result<(), ConfigError> {
        match (self.days, self.years) {
            (Some(d), None) if d > 0 => {}
            (None, Some(y)) if y > 0 => {}
            _ => return err("aws.signing_bucket_lock needs exactly one of days or years, above 0"),
        }
        match self.mode.as_str() {
            "COMPLIANCE" | "GOVERNANCE" => Ok(()),
            _ => err("aws.signing_bucket_lock.mode must be COMPLIANCE or GOVERNANCE"),
        }
    }

    /// A COMPLIANCE lock keeps objects at least 10 years (3650 days) on the prod log and
    /// at least 365 days on any other log. A year counts as 365 days. GOVERNANCE has no
    /// minimum and stays allowed on non-prod logs; the prod log refuses it ([`BoxConfig::validate`]).
    fn compliance_long_enough(&self, log: ReleaseLog) -> bool {
        let min_days: u64 = match log {
            ReleaseLog::Prod => 3650,
            ReleaseLog::Dev => 365,
        };
        let days = match (self.days, self.years) {
            (Some(d), None) => u64::from(d),
            (None, Some(y)) => u64::from(y) * 365,
            _ => return false,
        };
        days >= min_days
    }
}

impl AwsConfig {
    /// Every host must be the exact `*.amazonaws.com` one box-aws pins, with an outbound route on 443.
    pub fn validate(&self, outbound: &[OutboundRoute]) -> Result<(), ConfigError> {
        let (region, account) = (self.region.as_str(), self.account_id.as_str());
        if region.is_empty()
            || !region.contains('-')
            || !region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return err("aws.region must look like eu-central-1");
        }
        for (name, id) in [
            ("account_id", account),
            ("operations_account_id", self.operations_account_id.as_str()),
        ] {
            if id.len() != 12 || !id.bytes().all(|b| b.is_ascii_digit()) {
                return err(format!("aws.{name} must be 12 digits"));
            }
        }
        let mut seen = BTreeSet::new();
        for (name, host) in self.named_hosts() {
            if !is_dns_name(host) {
                return err(format!("aws.{name} must be a lowercase DNS name"));
            }
            // Only AWS endpoints feed trusted time.
            if !host.ends_with(".amazonaws.com") {
                return err(format!("aws.{name} must end in .amazonaws.com"));
            }
            if !seen.insert(host) {
                return err(format!("aws.{name} repeats another AWS host"));
            }
            if !outbound.iter().any(|r| r.host == host && r.port == 443) {
                return err(format!("aws.{name} has no outbound route on port 443"));
            }
        }
        // AWS service hosts exactly as box-aws pins them (no FIPS or VPC-endpoint names).
        for (name, host, want) in [
            (
                "kms_host",
                &self.kms_host,
                format!("kms.{region}.amazonaws.com"),
            ),
            (
                "roles_anywhere_host",
                &self.roles_anywhere_host,
                format!("rolesanywhere.{region}.amazonaws.com"),
            ),
            ("iam_host", &self.iam_host, "iam.amazonaws.com".to_string()),
        ] {
            if *host != want {
                return err(format!("aws.{name} must be {want}"));
            }
        }
        // Bucket names, and AWS hosts that are exactly `<bucket>.s3.<region>.amazonaws.com`.
        for (name, bucket, host) in [
            (
                "signing_bucket",
                &self.signing_bucket,
                &self.sealed_bucket_host,
            ),
            (
                "release_log_bucket",
                &self.release_log_bucket,
                &self.release_log_bucket_host,
            ),
        ] {
            let b = bucket.as_bytes();
            let ok = (3..=63).contains(&b.len())
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"-.".contains(c))
                && b[0].is_ascii_alphanumeric()
                && b[b.len() - 1].is_ascii_alphanumeric();
            if !ok {
                return err(format!("aws.{name} must be an S3 bucket name"));
            }
            if *host != format!("{bucket}.s3.{region}.amazonaws.com") {
                return err(format!(
                    "aws.{name}'s host must be {bucket}.s3.{region}.amazonaws.com"
                ));
            }
        }
        let arns = [
            (
                "trust_anchor_arn",
                &self.trust_anchor_arn,
                format!("arn:aws:rolesanywhere:{region}:{account}:trust-anchor/"),
            ),
            (
                "profile_arn",
                &self.profile_arn,
                format!("arn:aws:rolesanywhere:{region}:{account}:profile/"),
            ),
            (
                "role_arn",
                &self.role_arn,
                format!("arn:aws:iam::{account}:role/"),
            ),
            (
                "passphrase_key_arn",
                &self.passphrase_key_arn,
                format!("arn:aws:kms:{region}:{account}:key/"),
            ),
            (
                "key_admin_role_arn",
                &self.key_admin_role_arn,
                format!("arn:aws:iam::{account}:role/"),
            ),
        ];
        for (name, arn, prefix) in arns {
            let ok = arn.strip_prefix(&prefix).is_some_and(|id| {
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_+=,.@/".contains(&b))
            });
            if !ok {
                return err(format!(
                    "aws.{name} must be {prefix}<id> (this account and region)"
                ));
            }
        }
        // The sealed-keys step needs the door's IMDS for its bootstrap credentials.
        if !outbound
            .iter()
            .any(|r| r.host == IMDS_HOST && r.port == IMDS_PORT)
        {
            return err("the door's IMDS route (169.254.169.254:80) is missing");
        }
        let iam_name = |s: &str, max: usize| {
            (1..=max).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b))
        };
        if !iam_name(&self.role_policy_name, 128) {
            return err("aws.role_policy_name must be an IAM policy name");
        }
        if !iam_name(&self.door_role_name, 64) {
            return err("aws.door_role_name must be an IAM role name");
        }
        if self.door_role_arn != format!("arn:aws:iam::{account}:role/{}", self.door_role_name) {
            return err(
                "aws.door_role_arn must be arn:aws:iam::<account_id>:role/<door_role_name>",
            );
        }
        if !iam_name(&self.door_role_policy_name, 128) {
            return err("aws.door_role_policy_name must be an IAM policy name");
        }
        let vpc = self.door_vpc_id.strip_prefix("vpc-").unwrap_or("");
        if !matches!(vpc.len(), 8 | 17)
            || !vpc
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return err("aws.door_vpc_id must be vpc-<8 or 17 lowercase hex>");
        }
        if !(900..=3600).contains(&self.session_duration_seconds) {
            return err("aws.session_duration_seconds must be 900..=3600");
        }
        self.signing_bucket_lock.validate()?;
        // The KMS and S3 endpoints, as vpce-<8 or 17 lowercase hex>, no repeats.
        let mut vpces = BTreeSet::new();
        for id in &self.door_vpce_ids {
            let hex = id.strip_prefix("vpce-").unwrap_or("");
            if !(hex.len() == 8 || hex.len() == 17)
                || !hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || !vpces.insert(id.as_str())
            {
                return err("aws.door_vpce_ids must be distinct vpce-<8 or 17 lowercase hex>");
            }
        }
        if vpces.is_empty() {
            return err("aws.door_vpce_ids must name the door's KMS and S3 endpoints");
        }
        Ok(())
    }

    /// `roots_pem`'s certificates: present, at least one, every one a parsable certificate. Which roots the box
    /// actually trusts is [`crate::roots::aws_roots_for_config`].
    pub fn roots(&self) -> Result<Vec<CertificateDer<'static>>, ConfigError> {
        let pem = self
            .roots_pem
            .as_deref()
            .ok_or_else(|| ConfigError("aws.roots_pem is absent".into()))?;
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|_| ConfigError("aws.roots_pem is not PEM certificates".into()))?;
        if certs.is_empty() {
            return err("aws.roots_pem holds no certificate");
        }
        for c in &certs {
            if x509_parser::parse_x509_certificate(c.as_ref()).is_err() {
                return err("aws.roots_pem holds a certificate that does not parse");
            }
        }
        Ok(certs)
    }

    /// The signing bucket's S3 endpoint (sealed files, rule books, identity and key records).
    pub fn signing_bucket(&self) -> BucketEndpoint {
        self.bucket(&self.sealed_bucket_host)
    }

    /// The release-log bucket's S3 endpoint.
    pub fn release_log_bucket(&self) -> BucketEndpoint {
        self.bucket(&self.release_log_bucket_host)
    }

    fn bucket(&self, host: &str) -> BucketEndpoint {
        BucketEndpoint {
            endpoint: box_aws::client::Endpoint {
                host: host.to_string(),
                scope: box_aws::sigv4::Scope {
                    region: self.region.clone(),
                    service: "s3".into(),
                },
            },
            // Always virtual-hosted (`<bucket>.s3.<region>.amazonaws.com`).
            path_style_bucket: None,
        }
    }

    fn named_hosts(&self) -> [(&'static str, &str); 5] {
        [
            ("kms_host", self.kms_host.as_str()),
            ("roles_anywhere_host", self.roles_anywhere_host.as_str()),
            ("iam_host", self.iam_host.as_str()),
            ("sealed_bucket_host", self.sealed_bucket_host.as_str()),
            (
                "release_log_bucket_host",
                self.release_log_bucket_host.as_str(),
            ),
        ]
    }

    /// Every AWS host with its TLS profile, for the AWS client.
    pub fn hosts(&self) -> Vec<(String, crate::aws_http::AwsTls)> {
        use crate::aws_http::AwsTls;
        self.named_hosts()
            .into_iter()
            // Hosts are distinct (validated); keep the first profile if one ever repeats.
            .filter({
                let mut seen = BTreeSet::new();
                move |(_, host)| seen.insert(*host)
            })
            .map(|(name, host)| {
                let tls = if name == "kms_host" {
                    AwsTls::PqRequired
                } else {
                    AwsTls::PqPreferred
                };
                (host.to_owned(), tls)
            })
            .collect()
    }

    pub fn roles_anywhere(&self) -> box_attest_seal::login::RolesAnywhereConfig {
        box_attest_seal::login::RolesAnywhereConfig {
            region: self.region.clone(),
            host: self.roles_anywhere_host.clone(),
            trust_anchor_arn: self.trust_anchor_arn.clone(),
            profile_arn: self.profile_arn.clone(),
            role_arn: self.role_arn.clone(),
            duration_seconds: self.session_duration_seconds,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listeners {
    /// Browsers → keys page (TLS 1.3, X25519MLKEM768 only, no client cert).
    pub keys_page: ListenAddr,
    /// PB → order API (mutual TLS).
    pub orders: ListenAddr,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ListenAddr {
    /// The only kind: the box listens and dials over vsock only.
    Vsock { port: u32 },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundRoute {
    pub host: String,
    pub port: u16,
    pub via: ListenAddr,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub max_body_bytes: usize,
    pub header_timeout_ms: u64,
    pub request_timeout_ms: u64,
    pub connection_lifetime_ms: u64,
    pub handshake_timeout_ms: u64,
    pub max_connections_keys_page: usize,
    pub max_connections_orders: usize,
    /// Connections still in their TLS handshake (unauthenticated), per surface. Their own pool, so stalled handshakes
    /// never take the slots of established connections.
    pub max_handshakes_keys_page: usize,
    pub max_handshakes_orders: usize,
    /// State-changing requests still running per surface. They outlive a closed connection, so they get their own
    /// cap; beyond it the box answers 503 before doing anything.
    pub max_detached_keys_page: usize,
    /// Order requests not answered yet. This cap is first come, first served over all tenants, so it stays above
    /// `orders::max_held_orders`, where the tenants' lines decide who is refused; the rest is for duplicates that wait
    /// for the same answer.
    pub max_detached_orders: usize,
    /// Concurrent attestation requests (each one asks the NSM).
    pub attestation_concurrency: usize,
    /// `POST /v1/registration/challenge`: global token bucket and per-connection count.
    pub challenge_rate_per_sec: u32,
    pub challenge_burst: u32,
    pub challenges_per_connection: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_body_bytes: 64 * 1024,
            header_timeout_ms: 5_000,
            request_timeout_ms: 30_000,
            connection_lifetime_ms: 300_000,
            handshake_timeout_ms: 10_000,
            max_connections_keys_page: 256,
            max_connections_orders: 64,
            max_handshakes_keys_page: 64,
            max_handshakes_orders: 16,
            max_detached_keys_page: 256,
            max_detached_orders: 5120,
            attestation_concurrency: 4,
            challenge_rate_per_sec: 10,
            challenge_burst: 50,
            challenges_per_connection: 5,
        }
    }
}

impl Limits {
    pub fn header_timeout(&self) -> Duration {
        Duration::from_millis(self.header_timeout_ms)
    }
    pub fn request_timeout(&self) -> Duration {
        Duration::from_millis(self.request_timeout_ms)
    }
    pub fn connection_lifetime(&self) -> Duration {
        Duration::from_millis(self.connection_lifetime_ms)
    }
    pub fn handshake_timeout(&self) -> Duration {
        Duration::from_millis(self.handshake_timeout_ms)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "box config: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

fn err<T>(m: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(m.into()))
}

/// The DNS-name rule is box-transport's, so allow-lists, routes and config can never drift apart.
use box_transport::peer::is_dns_name;

impl ListenAddr {
    /// The vsock port a listener binds (any CID).
    pub fn to_bind(&self) -> Result<BindAddr, ConfigError> {
        match self {
            ListenAddr::Vsock { port } if *port > 0 => Ok(BindAddr::Vsock { port: *port }),
            ListenAddr::Vsock { .. } => err("vsock port 0"),
        }
    }

    /// The door's vsock-proxy port for an outbound route.
    fn to_via(&self) -> Result<Via, ConfigError> {
        match self {
            ListenAddr::Vsock { port } if *port > 0 => Ok(Via::VsockProxy { port: *port }),
            ListenAddr::Vsock { .. } => err("vsock port 0"),
        }
    }
}

/// A host's site, as browsers group hosts for same-site requests and cookies: its last two labels (one label as it
/// is). Stricter than the public suffix list where a suffix has more labels (it then joins more hosts, never fewer).
fn site_of(host: &str) -> String {
    let labels: Vec<&str> = host.rsplitn(3, '.').collect();
    match labels.as_slice() {
        [last, second, ..] => format!("{second}.{last}"),
        _ => host.to_owned(),
    }
}

/// The host of an `http(s)://host[:port]/…` URL, lower case; `None` when it has none.
fn url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit_once(':').map_or(authority, |(h, _)| h);
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

impl BoxConfig {
    /// What of ours lives on `site`, if anything: a keys host, a link callback (the app), the ledger or its
    /// explorer (the configured ones and the page's known ledger hosts), or a PB caller.
    fn own_site(&self, site: String) -> Option<&'static str> {
        let on = |h: &str| site_of(h) == site;
        if self.keys_hosts.iter().any(|h| on(h)) || on(&self.served_keys_host) {
            return Some("a keys host");
        }
        if self
            .link_callbacks
            .iter()
            .filter_map(|u| url_host(u))
            .any(|h| on(&h))
        {
            return Some("a link callback");
        }
        let explorer = self.ledger.explorer_base.as_deref().and_then(url_host);
        if on(&self.ledger.host)
            || explorer.is_some_and(|h| on(&h))
            || keys_ui::LEDGER_HOSTS.iter().any(|h| on(h))
        {
            return Some("the ledger");
        }
        if self.pb_callers.iter().any(|h| on(h)) {
            return Some("a PB caller");
        }
        None
    }

    /// The canary identity ids.
    pub fn canary_ids(&self) -> Vec<pb_formats::IdentityId> {
        self.canary_identities
            .iter()
            .map(|c| c.identity.clone())
            .collect()
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let cfg: BoxConfig =
            serde_json::from_slice(bytes).map_err(|e| ConfigError(format!("parse: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// No `dev-log` config can change what staging/prod trust. Off the `dev-log` path (every config in a build
    /// without the `dev-log` feature, i.e. every staging/prod build; in a `dev-log` build every config whose trust root
    /// is not the build's `capdev` log root) `attestation.root_pem` and `aws.roots_pem` are each absent or equal to the
    /// compiled root (attestation: same DER as the AWS Nitro root; AWS: byte-equal to Amazon Root CA 1–4), else the
    /// config is refused and the box does not start. Only a `dev-log` build has the `dev-log` path: there both are required
    /// and valid.
    pub fn check_trust_anchors(&self) -> Result<(), ConfigError> {
        use box_attest_seal::verify::TrustAnchor;
        #[cfg(feature = "dev-log")]
        if crate::roots::is_dev_log(self) {
            return self.check_dev_log_roots();
        }
        if let Some(pem) = self.attestation.root_pem.as_deref() {
            let a =
                TrustAnchor::from_pem(pem).map_err(|e| ConfigError(format!("attestation.{e}")))?;
            if a != TrustAnchor::aws_nitro() {
                return err(
                    "attestation.root_pem is not the compiled AWS Nitro root: a staging/prod box trusts only the \
                     compiled root",
                );
            }
        }
        if let Some(pem) = self.aws.roots_pem.as_deref() {
            if pem.as_bytes() != crate::roots::AMAZON_ROOTS_PEM {
                return err(
                    "aws.roots_pem is not the compiled Amazon Root CA 1-4 bundle: a staging/prod box trusts only \
                     the compiled roots",
                );
            }
        }
        Ok(())
    }

    /// Only in `dev-log` builds: on the `capdev` log both roots come from the config, so both are required.
    #[cfg(feature = "dev-log")]
    fn check_dev_log_roots(&self) -> Result<(), ConfigError> {
        let Some(pem) = self.attestation.root_pem.as_deref() else {
            return err("attestation.root_pem is required on the dev log (dev-log build)");
        };
        box_attest_seal::verify::TrustAnchor::from_pem(pem)
            .map_err(|e| ConfigError(format!("attestation.{e}")))?;
        if self.aws.roots_pem.is_none() {
            return err("aws.roots_pem is required on the dev log (dev-log build)");
        }
        self.aws.roots()?;
        Ok(())
    }

    /// The attestation root documents must chain to: the compiled AWS Nitro root off the `dev-log` path,
    /// the config's `attestation.root_pem` on the `capdev` log (`dev-log` builds only).
    pub fn attestation_trust_anchor(
        &self,
    ) -> Result<box_attest_seal::verify::TrustAnchor, ConfigError> {
        self.check_trust_anchors()?;
        #[cfg(feature = "dev-log")]
        if crate::roots::is_dev_log(self) {
            let Some(pem) = self.attestation.root_pem.as_deref() else {
                return err("attestation.root_pem is required on the dev log (dev-log build)");
            };
            return box_attest_seal::verify::TrustAnchor::from_pem(pem)
                .map_err(|e| ConfigError(format!("attestation.{e}")));
        }
        Ok(box_attest_seal::verify::TrustAnchor::aws_nitro())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        // The release log's trust root, then the AWS and attestation roots it selects.
        crate::trust_root::trust_root(self).map_err(ConfigError)?;
        self.check_trust_anchors()?;
        let mut hosts = BTreeSet::new();
        for h in &self.keys_hosts {
            if !is_dns_name(h) {
                return err(format!("keys host {h:?} is not a lowercase DNS name"));
            }
            if !hosts.insert(h.as_str()) {
                return err(format!("duplicate keys host {h}"));
            }
        }
        if !hosts.contains(self.served_keys_host.as_str()) {
            return err("served_keys_host must be one of keys_hosts");
        }
        self.ledger.check_root_key_pin()?;
        self.ledger.check_link_bases()?;
        if self.link_callbacks.len() > 16 {
            return err("at most 16 link_callbacks");
        }
        // The only source of the keys page's PB return addresses. https only, at most 16; a staging or
        // production config (every config off the `dev-log` path) refuses localhost, IP literals and `DEV_DOMAIN` origins.
        let dev_side = crate::roots::is_dev_log(self);
        for u in &self.link_callbacks {
            let host = u
                .strip_prefix("https://")
                .map(|r| r.split('/').next().unwrap_or(""))
                .unwrap_or("");
            // The keys page's own rule: a URL in normal form (lower-case host, no trailing dot, no default port, a
            // path), so the page's exact-string comparison and this check agree.
            let path_present = u.len() > "https://".len() + host.len();
            let ok = u.len() <= 256
                && !host.is_empty()
                && path_present
                && !u.contains(['?', '#', '@', ' ', '\\'])
                && !host.chars().any(|c| c.is_ascii_uppercase())
                && !host.split(':').next().unwrap_or("").ends_with('.')
                && !host.ends_with(":443")
                && !host.ends_with(':');
            if !ok {
                return err(format!("link callback {u:?} must be https://host/path in normal form with no query, fragment or userinfo (not an allowed PB origin)"));
            }
            let name = host.split(':').next().unwrap_or("");
            let local = name == "localhost"
                || name.ends_with(".localhost")
                || name.parse::<std::net::Ipv4Addr>().is_ok()
                || host.starts_with('[');
            if !dev_side && (local || is_dev_domain(name)) {
                return err(format!(
                    "link callback {u:?}: a staging or production config refuses localhost, IP and dev origins (not an allowed PB origin)"
                ));
            }
        }
        if self.canary_identities.len() > MAX_CANARY_IDENTITIES {
            return err(format!("at most {MAX_CANARY_IDENTITIES} canary identities"));
        }
        let mut canaries = BTreeSet::new();
        for c in &self.canary_identities {
            let id = &c.identity;
            if !id.is_valid() || !canaries.insert(id.0.as_str()) {
                return err(format!(
                    "canary identity {:?} is not a distinct identity id",
                    id.0
                ));
            }
            // The id is the hash of a COSE key the box can verify with.
            let cose = c.cose_public_key.decode().unwrap_or_default();
            if cose.is_empty()
                || cose.len() > 1024
                || pb_formats::Hash32::of(&cose) != *id
                || keys_passkeys::cose::CosePublicKey::parse(&cose).is_err()
            {
                return err(format!(
                    "canary identity {:?}: cose_public_key must be a supported COSE key whose SHA-256 is the id",
                    id.0
                ));
            }
        }
        if let Some(t) = &self.acme_account_thumbprint {
            let b64u = t
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if t.len() != 43 || !b64u {
                return err(
                    "acme_account_thumbprint must be a 43-char base64url SHA-256 JWK thumbprint",
                );
            }
        }
        for o in &self.related_origins {
            let Some(host) = o.strip_prefix("https://") else {
                return err(format!("related origin {o:?} must be https://<host>"));
            };
            if !is_dns_name(host) {
                return err(format!(
                    "related origin {o:?} must be https://<lowercase host> with no path or port"
                ));
            }
            // No overlap between keys hosts and related origins.
            if hosts.contains(host) {
                return err(format!("related origin {o} overlaps a keys host"));
            }
            // A related origin may ask for this box's passkeys on its own page, so none may be one of our own sites:
            // not on the site (the last two labels) of a keys host, a link callback (the app), the ledger or its
            // explorer, nor a PB caller. The docs and every other page on those sites fall under the same rule.
            if let Some(what) = self.own_site(site_of(host)) {
                return err(format!(
                    "related origin {o} is on the same site as {what}: a page there could ask for this box's passkeys"
                ));
            }
        }
        if self.pb_callers.is_empty() || !self.pb_callers.iter().all(|n| is_dns_name(n)) {
            return err("pb_callers must be a non-empty list of lowercase DNS names");
        }
        if let Some(c) = &self.canary_caller {
            if !is_dns_name(c) {
                return err("canary_caller must be a lowercase DNS name");
            }
            if self.pb_callers.contains(c) {
                return err("canary_caller must not be one of pb_callers");
            }
            if self.canary_identities.is_empty() {
                return err("canary_caller needs canary_identities");
            }
        }
        if !is_dns_name(&self.box_mtls_name) {
            return err("box_mtls_name must be a lowercase DNS name");
        }
        if self.listeners.keys_page == self.listeners.orders {
            return err("keys_page and orders listeners must differ");
        }
        self.listeners.keys_page.to_bind()?;
        self.listeners.orders.to_bind()?;
        self.routes()?;
        let l = &self.limits;
        if l.max_body_bytes == 0 || l.max_body_bytes > 1024 * 1024 {
            return err("limits.max_body_bytes must be 1..=1 MiB");
        }
        let counts = [
            l.max_connections_keys_page,
            l.max_connections_orders,
            l.max_handshakes_keys_page,
            l.max_handshakes_orders,
            l.max_detached_keys_page,
            l.max_detached_orders,
            l.attestation_concurrency,
        ];
        if counts.contains(&0) {
            return err("connection, task and attestation limits must be positive");
        }
        if l.challenge_rate_per_sec == 0
            || l.challenge_burst == 0
            || l.challenges_per_connection == 0
        {
            return err("challenge limits must be positive");
        }
        // keys-passkeys evicts the oldest challenge beyond its cap; the limits must make that unreachable.
        let per_lifetime =
            crate::ratelimit::challenges_per_lifetime(l.challenge_rate_per_sec, l.challenge_burst);
        if per_lifetime >= crate::ratelimit::CHALLENGE_STORE_CAP {
            return err("challenge rate x 5 min + burst must stay below the challenge store cap");
        }
        self.openbao_cas()?;
        // The ledger's host is a DNS name with an outbound route on its port; its CA is a pinned pki_int.
        if !is_dns_name(&self.ledger.host)
            || !self
                .outbound
                .iter()
                .any(|r| r.host == self.ledger.host && r.port == self.ledger.port)
        {
            return err(
                "ledger.host must be a lowercase DNS name with an outbound route on ledger.port",
            );
        }
        self.ledger.cas()?;
        self.aws.validate(&self.outbound)?;
        // Each mode C entry is one of keys_hosts (not the served host), once, with valid key ARNs.
        let mut mode_c = BTreeSet::new();
        for m in &self.rulebook_mode_c_keys {
            if !hosts.contains(m.keys_host.as_str())
                || m.keys_host == self.served_keys_host
                || !mode_c.insert(m.keys_host.as_str())
            {
                return err(format!(
                    "rulebook_mode_c_keys: {:?} must be a mode C keys host, listed once",
                    m.keys_host
                ));
            }
            pb_formats::releaselog::check_mode_a_kms_arns(
                std::slice::from_ref(&m.kms_key_arn),
                None,
            )
            .map_err(|e| ConfigError(format!("rulebook_mode_c_keys {}: {e:?}", m.keys_host)))?;
        }
        // The door's egress addresses, distinct IP literals, at least one.
        let mut ips = BTreeSet::new();
        for ip in &self.door_egress_ips {
            match ip.parse::<std::net::IpAddr>() {
                Ok(a) if a.to_string() == *ip && ips.insert(a) => {}
                _ => return err("door_egress_ips must be distinct IP addresses in canonical form"),
            }
        }
        if ips.is_empty() {
            return err("door_egress_ips must name the door's egress addresses (at least one, for the keys' IP lock)");
        }
        // One entry per exchange with its own roots, and one door port for all of them, shared with nothing else.
        let proxy = self.exchange_proxy.to_bind()?;
        if [&self.listeners.keys_page, &self.listeners.orders]
            .into_iter()
            .chain(self.outbound.iter().map(|r| &r.via))
            .any(|a| a.to_bind().is_ok_and(|b| b == proxy))
        {
            return err("exchange_proxy must have a vsock port of its own");
        }
        let mut exchanges = BTreeSet::new();
        for e in &self.exchanges {
            if !exchanges.insert(e.exchange) {
                return err(format!("exchange {:?} is listed twice", e.exchange));
            }
            e.roots()?;
        }
        if let Some(old) = &self.old_keys {
            old.check()
                .map_err(|e| ConfigError(format!("old_keys: {e}")))?;
            if let Some(s) = old
                .servers
                .iter()
                .find(|s| !exchanges.contains(&s.exchange))
            {
                return err(format!(
                    "old_keys: exchange {:?} is not configured",
                    s.exchange
                ));
            }
        }
        // The shared check (pb-formats), so the box, the build and pb-cli-release agree on one rule.
        pb_formats::releaselog::check_mode_a_kms_arns(&self.rulebook_mode_a_kms_arns, None)
            .map_err(|e| ConfigError(format!("rulebook_mode_a_kms_arns: {e:?}")))?;
        // A production box refuses a signing bucket that isn't locked in COMPLIANCE mode (≥ 10 years, checked
        // above); GOVERNANCE can be bypassed by the account, which could delete the sealed file and force a reseal.
        if self.log == ReleaseLog::Prod && self.aws.signing_bucket_lock.mode != "COMPLIANCE" {
            return err("log prod requires aws.signing_bucket_lock in COMPLIANCE mode (GOVERNANCE can be bypassed)");
        }
        if self.aws.signing_bucket_lock.mode == "COMPLIANCE"
            && !self
                .aws
                .signing_bucket_lock
                .compliance_long_enough(self.log)
        {
            return err(match self.log {
                ReleaseLog::Prod => {
                    "aws.signing_bucket_lock: COMPLIANCE must keep objects at least 10 years on the prod log"
                }
                ReleaseLog::Dev => {
                    "aws.signing_bucket_lock: COMPLIANCE must keep objects at least 365 days"
                }
            });
        }
        if [
            l.header_timeout_ms,
            l.request_timeout_ms,
            l.connection_lifetime_ms,
            l.handshake_timeout_ms,
        ]
        .contains(&0)
        {
            return err("timeouts must be positive");
        }
        Ok(())
    }

    pub fn routes(&self) -> Result<Vec<Route>, ConfigError> {
        self.outbound
            .iter()
            .map(|r| {
                // The one non-DNS route: the door's IMDS, at its fixed address and port.
                let imds = r.host == IMDS_HOST && r.port == IMDS_PORT;
                if !imds && !is_dns_name(&r.host) {
                    return err(format!(
                        "outbound host {:?} is not a lowercase DNS name",
                        r.host
                    ));
                }
                Ok(Route {
                    host: r.host.clone(),
                    port: r.port,
                    via: r.via.to_via()?,
                })
            })
            .collect()
    }

    /// The door's port for exchange servers.
    pub fn exchange_via(&self) -> Result<Via, ConfigError> {
        self.exchange_proxy.to_via()
    }

    /// The pinned OpenBao issuing CA(s). Each must be an intermediate (CA:true, not self-signed): pasting OpenBao's
    /// `ca_chain` (pki_int + root) would make the root a trust anchor again. During a pki_int
    /// rotation, list the old and the new intermediate.
    pub fn openbao_cas(&self) -> Result<Vec<CertificateDer<'static>>, ConfigError> {
        issuing_cas(&self.openbao_ca_pem, "openbao_ca_pem")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// (root PEM, intermediate PEM, leaf PEM) for config tests.
    fn pki() -> (String, String, String) {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        let ca = |cn: &str| {
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            p.distinguished_name.push(rcgen::DnType::CommonName, cn);
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p
        };
        let (rk, ik, lk) = (
            KeyPair::generate().unwrap(),
            KeyPair::generate().unwrap(),
            KeyPair::generate().unwrap(),
        );
        let rp = ca("root");
        let root = rp.self_signed(&rk).unwrap();
        let ip = ca("pki_int");
        let int = ip.signed_by(&ik, &Issuer::from_params(&rp, &rk)).unwrap();
        let leaf = CertificateParams::new(vec!["x.pb-tests".to_string()])
            .unwrap()
            .signed_by(&lk, &Issuer::from_params(&ip, &ik))
            .unwrap();
        (root.pem(), int.pem(), leaf.pem())
    }

    /// The sample as a validated config, for other modules' tests.
    pub(crate) fn sample_config() -> BoxConfig {
        BoxConfig::from_json(sample().to_string().as_bytes()).unwrap()
    }

    pub(crate) fn sample() -> serde_json::Value {
        serde_json::json!({
            "log": "dev",
            "served_keys_host": "keys.capcore.dev",
            "keys_hosts": ["keys.capcore.dev", "keys.tenant-c.example"],
            "related_origins": ["https://passkeys.example.net"],
            "listeners": { "keys_page": { "kind": "vsock", "port": 5000 }, "orders": { "kind": "vsock", "port": 5001 } },
            "pb_callers": ["pb-api.pb-tests"],
            "openbao_ca_pem": pki().1,
            "box_mtls_name": "box.pb-tests",
            "outbound": [
                { "host": "kms.eu-central-1.amazonaws.com", "port": 443, "via": { "kind": "vsock", "port": 8002 } },
                { "host": "rolesanywhere.eu-central-1.amazonaws.com", "port": 443, "via": { "kind": "vsock", "port": 8003 } },
                { "host": "iam.amazonaws.com", "port": 443, "via": { "kind": "vsock", "port": 8004 } },
                { "host": "pb-sealed.s3.eu-central-1.amazonaws.com", "port": 443, "via": { "kind": "vsock", "port": 8005 } },
                { "host": "pb-release-log.s3.eu-central-1.amazonaws.com", "port": 443, "via": { "kind": "vsock", "port": 8006 } },
                { "host": "169.254.169.254", "port": 80, "via": { "kind": "vsock", "port": 8007 } },
                { "host": "ledger.pb-tests", "port": 443, "via": { "kind": "vsock", "port": 8008 } }
            ],
            "ledger": { "host": "ledger.pb-tests", "port": 443, "ca_pem": pki().1 },
            "aws": aws_sample(),
            "door_egress_ips": ["203.0.113.10"],
            "exchanges": [
                { "exchange": "bybit", "roots_pem": pki().0 }
            ],
            "exchange_proxy": { "kind": "vsock", "port": 8001 },
            "rulebook_mode_a_kms_arns": [
                "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
                "arn:aws:kms:eu-central-1:111122223333:key/mrk-1234abcd12ab34cd56ef1234567890ab"
            ],
            "attestation": {
                "root_pem": box_attest_seal::verify::AWS_NITRO_ROOT_PEM
            },
            "release_log_trust_root_sha256": TEST_LOG_ROOT
        })
    }

    /// Amazon Root CA 1–4 (the test fixture the release check also uses).
    pub(crate) const AMAZON_ROOTS_PEM: &str =
        include_str!("../../../tests/fixtures/amazon-root-ca-1-4.pem");

    /// The sample's release log trust root (a placeholder, not any real log's).
    pub(crate) const TEST_LOG_ROOT: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// Placeholder AWS values: well-formed, never real.
    fn aws_sample() -> serde_json::Value {
        serde_json::json!({
            "region": "eu-central-1",
            "account_id": "111122223333",
            "operations_account_id": "444455556666",
            "kms_host": "kms.eu-central-1.amazonaws.com",
            "roles_anywhere_host": "rolesanywhere.eu-central-1.amazonaws.com",
            "iam_host": "iam.amazonaws.com",
            "sealed_bucket_host": "pb-sealed.s3.eu-central-1.amazonaws.com",
            "release_log_bucket_host": "pb-release-log.s3.eu-central-1.amazonaws.com",
            "signing_bucket": "pb-sealed",
            "release_log_bucket": "pb-release-log",
            "trust_anchor_arn": "arn:aws:rolesanywhere:eu-central-1:111122223333:trust-anchor/ta-placeholder",
            "profile_arn": "arn:aws:rolesanywhere:eu-central-1:111122223333:profile/profile-placeholder",
            "role_arn": "arn:aws:iam::111122223333:role/pb-box",
            "role_policy_name": "pb-box",
            "session_duration_seconds": 3600,
            "door_role_name": "pb-door",
            "door_role_arn": "arn:aws:iam::111122223333:role/pb-door",
            "door_role_policy_name": "pb-door-permissions",
            "door_vpc_id": "vpc-0123456789abcdef0",
            "signing_bucket_lock": { "mode": "COMPLIANCE", "years": 10 },
            "passphrase_key_arn": "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-4000-8000-000000000002",
            "key_admin_role_arn": "arn:aws:iam::111122223333:role/pb-key-admin",
            "door_vpce_ids": ["vpce-0123456789abcdef0", "vpce-0123456789abcdef1"],
            "roots_pem": AMAZON_ROOTS_PEM
        })
    }

    // Only issuing intermediates may be pinned; a root (alone or in the chain) or a leaf is refused.
    #[test]
    fn pinned_openbao_set_is_intermediates_only() {
        let (root, int, leaf) = pki();
        assert_eq!(
            with(|v| v["openbao_ca_pem"] = format!("{int}{int}").into())
                .unwrap()
                .openbao_cas()
                .unwrap()
                .len(),
            2
        );
        for bad in [
            root.clone(),
            format!("{int}{root}"),
            leaf,
            String::new(),
            "not pem".into(),
        ] {
            assert!(
                with(|v| v["openbao_ca_pem"] = bad.clone().into()).is_err(),
                "{bad:.40}"
            );
        }
    }

    // keys-passkeys agreement: challenge limits must keep the store from ever evicting a live challenge.
    #[test]
    fn challenge_limits_are_bounded() {
        assert!(
            with(|v| v["limits"] = serde_json::json!({ "challenge_rate_per_sec": 34 })).is_err()
        );
        assert!(
            with(|v| v["limits"] = serde_json::json!({ "challenge_rate_per_sec": 0 })).is_err()
        );
        assert!(
            with(|v| v["limits"] = serde_json::json!({ "max_detached_keys_page": 0 })).is_err()
        );
        assert!(with(|v| v["limits"] =
            serde_json::json!({ "challenge_rate_per_sec": 20, "challenge_burst": 100 }))
        .is_ok());
    }

    #[test]
    fn link_callbacks_are_optional_and_checked() {
        assert!(with(|_| {}).unwrap().link_callbacks.is_empty());
        let ok = "https://pb.example.com/box-link/callback";
        assert_eq!(
            with(|v| v["link_callbacks"] = serde_json::json!([ok]))
                .unwrap()
                .link_callbacks,
            vec![ok.to_string()]
        );
        for bad in [
            "http://pb.example/cb",
            "https://pb.example/cb?x=1",
            "https://pb.example/cb#f",
            "https://u@pb.example/cb",
            "javascript:alert(1)",
            "https://",
            "https://pb.example.com",
            "https://pb.example.com.:8443/cb",
            "https://pb.example.com./cb",
            "https://PB.example.com/cb",
            "https://pb.example.com:443/cb",
            "https://pb.example.com/cb?",
        ] {
            assert!(
                with(|v| v["link_callbacks"] = serde_json::json!([bad])).is_err(),
                "{bad}"
            );
        }
        // More than 16 is refused.
        let many: Vec<String> = (0..17)
            .map(|i| format!("https://pb{i}.example.com/cb"))
            .collect();
        assert!(with(|v| v["link_callbacks"] = serde_json::json!(many)).is_err());
    }

    // A staging or production config (here the sample's log and the staging log, `dev` and `prod`)
    // refuses http, localhost, IP and `DEV_DOMAIN` origins, in every build.
    #[test]
    fn staging_and_prod_refuse_local_and_dev_callbacks() {
        for root in [TEST_LOG_ROOT, STAGING_LOG_ROOT] {
            for log in ["dev", "prod"] {
                for bad in [
                    "http://localhost:5173/box-link/callback",
                    "http://pb.example.com/box-link/callback",
                    "https://localhost:5173/box-link/callback",
                    "https://app.localhost/box-link/callback",
                    "https://127.0.0.1/box-link/callback",
                    "https://[::1]/box-link/callback",
                    "https://dev.capcore.dev/box-link/callback",
                    "https://pb-temp.capcore.dev/box-link/callback",
                    "https://dev.capcore.dev:443/box-link/callback",
                    "https://pb.example.com\\@dev.capcore.dev/box-link/callback",
                    "https://pb.capcore.dev/box-link/callback",
                    "https://capcore.dev/box-link/callback",
                    "https://a.b.capcore.dev/box-link/callback",
                    "https://pb.capcore.dev:8443/box-link/callback",
                    "https://Dev.CapCore.dev/box-link/callback",
                    "https://dev.capcore.dev./box-link/callback",
                    "https://capcore.dev./box-link/callback",
                ] {
                    let r = with(|v| {
                        v["release_log_trust_root_sha256"] = root.into();
                        v["log"] = log.into();
                        if log == "prod" {
                            v["aws"]["signing_bucket_lock"] =
                                serde_json::json!({"mode": "COMPLIANCE", "years": 10});
                        }
                        v["link_callbacks"] =
                            serde_json::json!(["https://pb.example.com/box-link/callback", bad]);
                    });
                    assert!(
                        r.as_ref()
                            .is_err_and(|e| e.0.contains("not an allowed PB origin")),
                        "{root} {log} {bad}: {r:?}"
                    );
                }
                // The `DEV_DOMAIN` match is dot-anchored: a name that only ends in the same letters is not under it.
                for good in [
                    "https://pb-staging.caphub.app/box-link/callback",
                    "https://notcapcore.dev/box-link/callback",
                ] {
                    let r = with(|v| {
                        v["release_log_trust_root_sha256"] = root.into();
                        v["log"] = log.into();
                        if log == "prod" {
                            v["aws"]["signing_bucket_lock"] =
                                serde_json::json!({"mode": "COMPLIANCE", "years": 10});
                        }
                        v["link_callbacks"] = serde_json::json!([good]);
                    });
                    assert!(r.is_ok(), "{root} {log} {good}: {r:?}");
                }
            }
        }
        assert!(is_dev_domain("capcore.dev") && is_dev_domain("a.b.capcore.dev"));
        assert!(!is_dev_domain("xcapcore.dev") && !is_dev_domain("capcore.dev.example.com"));
    }

    // In `dev-log` builds, the capdev log's own config may name its dev-domain PB; http stays refused.
    #[cfg(feature = "dev-log")]
    #[test]
    fn capdev_config_may_name_its_dev_pb() {
        let mut v: serde_json::Value =
            serde_json::from_slice(include_bytes!("../tests/fixtures/box-config.capdev.json"))
                .unwrap();
        v["link_callbacks"] = serde_json::json!(["https://dev.capcore.dev/box-link/callback"]);
        assert!(BoxConfig::from_json(&serde_json::to_vec(&v).unwrap()).is_ok());
        v["link_callbacks"] = serde_json::json!(["http://localhost:5173/box-link/callback"]);
        assert!(BoxConfig::from_json(&serde_json::to_vec(&v).unwrap()).is_err());
    }

    // Canary identities are optional, distinct and bounded.
    #[test]
    fn canary_identities_are_optional_distinct_and_bounded() {
        assert!(
            with(|_| {}).unwrap().canary_identities.is_empty(),
            "absent: off"
        );
        // An Ed25519 COSE_Key (kty OKP, alg EdDSA, crv Ed25519, x) and the id that is its SHA-256.
        let cose = |n: u8| {
            let mut c = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
            c.extend([n; 32]);
            c
        };
        let id = |n: u8| {
            serde_json::json!({
                "identity": pb_formats::Hash32::of(&cose(n)).0,
                "cose_public_key": pb_formats::B64u::encode(&cose(n)).0,
            })
        };
        let cfg = with(|v| v["canary_identities"] = serde_json::json!([id(1), id(2)])).unwrap();
        assert_eq!(cfg.canary_identities.len(), 2);
        assert!(with(|v| v["canary_identities"] = serde_json::json!([]))
            .unwrap()
            .canary_identities
            .is_empty());
        assert!(
            with(|v| v["canary_identities"] = serde_json::json!([id(1), id(1)])).is_err(),
            "duplicate"
        );
        assert!(with(|v| v["canary_identities"] = serde_json::json!(["not-an-id"])).is_err());
        // The id must be the hash of a parseable COSE key, and a bare id (the old form) is refused.
        let mut wrong = id(1);
        wrong["identity"] = serde_json::json!(pb_formats::Hash32::of(&cose(2)).0);
        assert!(
            with(|v| v["canary_identities"] = serde_json::json!([wrong])).is_err(),
            "id is not the key's hash"
        );
        let junk = b"junk".to_vec();
        let bad = serde_json::json!({"identity": pb_formats::Hash32::of(&junk).0, "cose_public_key": pb_formats::B64u::encode(&junk).0});
        assert!(
            with(|v| v["canary_identities"] = serde_json::json!([bad])).is_err(),
            "not a COSE key"
        );
        assert!(
            with(|v| v["canary_identities"] = serde_json::json!([format!("{:064x}", 1)])).is_err(),
            "bare id"
        );
        let many: Vec<_> = (0..=MAX_CANARY_IDENTITIES as u8).map(id).collect();
        assert!(
            with(|v| v["canary_identities"] = serde_json::json!(many)).is_err(),
            "bounded"
        );
    }

    // The canary client is optional, has a name of its own and is of no use without a canary identity.
    #[test]
    fn canary_caller_is_optional_and_never_a_pb_caller() {
        assert_eq!(with(|_| {}).unwrap().canary_caller, None, "absent: none");
        // An Ed25519 COSE_Key and the id that is its SHA-256.
        let mut cose = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
        cose.extend([1; 32]);
        let canary = |caller: serde_json::Value| {
            with(|v| {
                v["canary_identities"] = serde_json::json!([{
                    "identity": pb_formats::Hash32::of(&cose).0,
                    "cose_public_key": pb_formats::B64u::encode(&cose).0,
                }]);
                v["canary_caller"] = caller;
            })
        };
        assert_eq!(
            canary("canary.pb-tests".into()).unwrap().canary_caller,
            Some("canary.pb-tests".to_string())
        );
        for bad in [
            "pb-api.pb-tests",
            "Canary.pb-tests",
            "*.pb-tests",
            "canary.pb-tests.",
            "",
        ] {
            assert!(canary(bad.into()).is_err(), "{bad:?}");
        }
        assert!(canary(serde_json::json!(["canary.pb-tests"])).is_err());
        assert!(
            with(|v| v["canary_caller"] = "canary.pb-tests".into()).is_err(),
            "no canary identity"
        );
    }

    // The ACME account thumbprint is optional and checked.
    #[test]
    fn acme_account_thumbprint_is_optional_and_checked() {
        assert!(with(|_| {}).unwrap().acme_account_thumbprint.is_none());
        let good = "9jg46WB3rR_AHD-EBXdN7cBkH1WOu0tA3M9fm21mqTI";
        let cfg = with(|v| v["acme_account_thumbprint"] = serde_json::json!(good)).unwrap();
        assert_eq!(cfg.acme_account_thumbprint.as_deref(), Some(good));
        for bad in [
            "short",
            "9jg46WB3rR_AHD-EBXdN7cBkH1WOu0tA3M9fm21mq==",
            &"a".repeat(44),
        ] {
            assert!(
                with(|v| v["acme_account_thumbprint"] = serde_json::json!(bad)).is_err(),
                "{bad}"
            );
        }
    }

    fn with(f: impl FnOnce(&mut serde_json::Value)) -> Result<BoxConfig, ConfigError> {
        let mut v = sample();
        f(&mut v);
        BoxConfig::from_json(v.to_string().as_bytes())
    }

    // A box config written by caphub-release's writer (`caphub sign pin box-config --log dev`, verify
    // release tool v0.29b) loads as-is: the measured file and BoxConfig agree on every field,
    // including `log` and `rulebook_mode_a_kms_arns`. The fixture's bytes are pinned. The fixture also carries `attestation`,
    // `release_log_trust_root_sha256` and `aws.roots_pem` (canonical JSON, keys sorted).
    /// The committed `dev` log box-config (the one the `LOG=dev` EIF bakes) loads and validates as box-main reads it.
    #[test]
    fn committed_release_box_config_dev_loads() {
        let c = BoxConfig::from_json(include_bytes!("../../../release/box-config.dev.json"))
            .expect("release/box-config.dev.json loads");
        c.validate().expect("release/box-config.dev.json validates");
        assert_eq!(c.log, ReleaseLog::Dev);
        // Without the ledger's log_id the my-events routes answer 503. The `dev-log` config names the
        // `pb-ledger-staging` ledger (pb-ledger's config/ledger.yaml.tmpl log_id).
        assert_eq!(c.ledger.log_id.as_deref(), Some("pb-ledger-staging"));
        // The keys page checks records under the staging ledger's pinned root key and links the explorer
        // and Amoy; the pin is exactly release/ledger-root-key.staging.json.
        let staging: pb_formats::ledger::LedgerRootKeyPin = serde_json::from_str(include_str!(
            "../../../release/ledger-root-key.staging.json"
        ))
        .unwrap();
        assert_eq!(c.ledger.root_key_pin.as_ref(), Some(&staging));
        assert_eq!(
            c.ledger.explorer_base.as_deref(),
            Some("https://ledger-staging.caphub.app/explorer/epoch/")
        );
        assert_eq!(
            c.ledger.anchor_tx_base.as_deref(),
            Some("https://amoy.polygonscan.com/tx/")
        );
    }

    // The `dev` log (EIF; staging) config repeats the compiled AWS Nitro root and Amazon Root CA 1–4.
    #[test]
    fn committed_release_box_configs_follow_71_192() {
        let dev =
            BoxConfig::from_json(include_bytes!("../../../release/box-config.dev.json")).unwrap();
        assert_eq!(
            dev.attestation_trust_anchor().unwrap(),
            box_attest_seal::verify::TrustAnchor::aws_nitro()
        );
        assert_eq!(dev.aws.roots_pem.as_deref(), Some(AMAZON_ROOTS_PEM));
        assert!(
            !crate::roots::is_dev_log(&dev),
            "staging is not on the dev side"
        );
    }

    // In `dev-log` builds, the capdev config pins its own attestation root and the gate's CA, with
    // the same vsock ports and real AWS host names. A build without `dev-log` refuses it
    // (capdev_root_refused_without_dev_log).
    #[cfg(feature = "dev-log")]
    #[test]
    fn committed_capdev_box_config_loads_in_a_dev_log_build() {
        let capdev =
            BoxConfig::from_json(include_bytes!("../tests/fixtures/box-config.capdev.json"))
                .unwrap();
        assert_ne!(
            capdev.attestation_trust_anchor().unwrap(),
            box_attest_seal::verify::TrustAnchor::aws_nitro()
        );
        assert!(
            crate::roots::is_dev_log(&capdev),
            "capdev is on the dev side"
        );
        assert_ne!(capdev.aws.roots_pem.as_deref(), Some(AMAZON_ROOTS_PEM));
        assert_eq!(capdev.aws.roots().unwrap().len(), 1);
        assert_eq!(
            capdev.listeners.keys_page.to_bind().unwrap(),
            BindAddr::Vsock { port: 5000 }
        );
        assert_eq!(
            capdev.listeners.orders.to_bind().unwrap(),
            BindAddr::Vsock { port: 5001 }
        );
        let ports: Vec<(String, u16, u32)> = capdev
            .routes()
            .unwrap()
            .into_iter()
            .map(|r| match r.via {
                Via::VsockProxy { port } => (r.host, r.port, port),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(ports.len(), 7);
        assert_eq!(
            capdev.exchange_proxy.to_bind().unwrap(),
            BindAddr::Vsock { port: 8001 }
        );
        assert!(ports.contains(&("kms.eu-central-1.amazonaws.com".into(), 443, 8002)));
        assert!(ports.contains(&("169.254.169.254".into(), 80, 8007)));
        assert!(ports.contains(&("ledger.example.com".into(), 8444, 8008)));
    }

    #[test]
    fn release_writer_box_config_loads() {
        use sha2::{Digest, Sha256};
        let bytes = include_bytes!("../tests/fixtures/box-config.dev.json");
        assert_eq!(
            hex::encode(Sha256::digest(bytes)),
            "a223d7c3da8af667a14ea0c1b416721f90354ed78677960d12f8e992894f4a66"
        );
        let c = BoxConfig::from_json(bytes).expect("the writer's file loads");
        assert_eq!(c.log, ReleaseLog::Dev);
        assert_eq!(c.rulebook_mode_a_kms_arns.len(), 2);
        assert!(
            c.rulebook_mode_a_kms_arns[1].ends_with("0000000000a2"),
            "the last encrypts"
        );
        assert_eq!(c.aws.door_vpce_ids.len(), 2);
        assert!(c.aws.passphrase_key_arn.starts_with("arn:aws:kms:"));
        assert_eq!(c.exchanges[0].roots().unwrap().len(), 1);
    }

    // Mode C keys are absent (empty); an entry names a mode C keys host (not the served one), once,
    // with valid key ARNs.
    #[test]
    fn mode_c_keys_follow_71_37() {
        assert!(with(|_| {}).unwrap().rulebook_mode_c_keys.is_empty());
        let k = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
        let entry = |host: &str, arns: serde_json::Value| serde_json::json!({ "keys_host": host, "kms_key_arn": arns });
        let ok = entry("keys.tenant-c.example", serde_json::json!(k));
        let c = with(|v| v["rulebook_mode_c_keys"] = serde_json::json!([ok.clone()])).unwrap();
        assert_eq!(c.rulebook_mode_c_keys[0].kms_key_arn, k);
        for bad in [
            serde_json::json!([entry("keys.capcore.dev", serde_json::json!(k))]),
            serde_json::json!([entry("keys.unknown.example", serde_json::json!(k))]),
            serde_json::json!([ok.clone(), ok.clone()]),
            serde_json::json!([entry("keys.tenant-c.example", serde_json::json!([k]))]),
            serde_json::json!([entry(
                "keys.tenant-c.example",
                serde_json::json!("arn:aws:kms:eu-central-1:111122223333:alias/c")
            )]),
        ] {
            assert!(
                with(|v| v["rulebook_mode_c_keys"] = bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    // The ledger needs a DNS host with an outbound route on its port and a pinned issuing CA (no root, no
    // leaf); unknown fields are refused.
    #[test]
    fn ledger_follows_71_39() {
        let c = with(|_| {}).unwrap();
        assert_eq!(c.ledger.cas().unwrap().len(), 1);
        let (root, _, leaf) = pki();
        let bad: Vec<(&str, serde_json::Value)> = vec![
            ("host", "10.0.0.1".into()),
            ("host", "ledger.elsewhere".into()),
            ("port", 8443.into()),
            ("ca_pem", root.into()),
            ("ca_pem", leaf.into()),
            ("ca_pem", "".into()),
            ("extra", 1.into()),
        ];
        for (f, value) in bad {
            assert!(
                with(|v| v["ledger"][f] = value.clone()).is_err(),
                "{f} = {value}"
            );
        }
        assert!(with(|v| {
            v.as_object_mut().unwrap().remove("ledger");
        })
        .is_err());
    }

    // The ledger.root_key_pin field is optional, exactly a release/ledger-root-key.*.json,
    // checked strictly.
    #[test]
    fn ledger_root_key_pin_is_optional_and_checked() {
        assert!(with(|_| {}).unwrap().ledger.root_key_pin.is_none());
        let pin: serde_json::Value =
            serde_json::from_str(include_str!("../../../release/ledger-root-key.dev.json"))
                .unwrap();
        let c = with(|v| v["ledger"]["root_key_pin"] = pin.clone()).unwrap();
        assert_eq!(
            c.ledger.root_key_pin.unwrap().keys.len(),
            pin["keys"].as_array().unwrap().len()
        );
        // Staging's pin (release/ledger-root-key.staging.json, from the live ledger) passes the same check.
        let staging: serde_json::Value = serde_json::from_str(include_str!(
            "../../../release/ledger-root-key.staging.json"
        ))
        .unwrap();
        assert!(with(|v| v["ledger"]["root_key_pin"] = staging.clone()).is_ok());
        // The pin must be the key of the ledger the box names: staging's log_id with the `dev` key is refused.
        assert!(with(|v| {
            v["ledger"]["log_id"] = "pb-ledger-staging".into();
            v["ledger"]["root_key_pin"] = staging.clone();
        })
        .is_ok());
        assert!(with(|v| {
            v["ledger"]["log_id"] = "pb-ledger-staging".into();
            v["ledger"]["root_key_pin"] = pin.clone();
        })
        .is_err());
        type PinEdit = (&'static str, fn(&mut serde_json::Value));
        let edits: [PinEdit; 7] = [
            ("v 2", |p| p["v"] = 2.into()),
            ("log id", |p| p["log_id"] = "ledger-x".into()),
            ("no keys", |p| p["keys"] = serde_json::json!([])),
            ("epoch 2 first", |p| p["keys"][0]["from_epoch"] = 2.into()),
            ("another key id", |p| {
                p["keys"][0]["root_key_id"] = "00".repeat(32).into()
            }),
            ("short key", |p| p["keys"][0]["public_key"] = "AAAA".into()),
            ("unknown field", |p| p["extra"] = 1.into()),
        ];
        for (name, edit) in edits {
            let mut bad = pin.clone();
            edit(&mut bad);
            assert!(
                with(|v| v["ledger"]["root_key_pin"] = bad.clone()).is_err(),
                "{name}"
            );
        }
    }

    // The explorer and anchor-tx link prefixes are optional https prefixes, checked strictly.
    #[test]
    fn ledger_link_bases_are_optional_https_prefixes() {
        let c = with(|_| {}).unwrap();
        assert!(c.ledger.explorer_base.is_none() && c.ledger.anchor_tx_base.is_none());
        let c = with(|v| {
            v["ledger"]["explorer_base"] = "https://ledger.example.com/explorer/epoch/".into();
            v["ledger"]["anchor_tx_base"] = "https://amoy.polygonscan.com/tx/".into();
        })
        .unwrap();
        assert_eq!(
            c.ledger.anchor_tx_base.as_deref(),
            Some("https://amoy.polygonscan.com/tx/")
        );
        for bad in [
            "javascript:alert(1)/",
            "http://ledger.example.com/explorer/epoch/",
            "https://u:p@ledger.example.com/explorer/epoch/",
            "https://ledger.example.com:8443/explorer/epoch/",
            "https://ledger.example.com/explorer/epoch",
            "https://ledger.example.com/explorer/epoch/?x=/",
            "https://ledger.example.com/explorer/epoch/#/",
            "https:///explorer/",
            "https://LEDGER.example.com/",
            "https://ledger.example.com/a/../",
            "https://ledger.example.com/./",
            "https://ledger.example.com//x/",
            "https://./",
            "https://-x.example.com/",
            "https://localhost/",
        ] {
            for field in ["explorer_base", "anchor_tx_base"] {
                assert!(
                    with(|v| v["ledger"][field] = bad.into()).is_err(),
                    "{field} {bad}"
                );
            }
        }
    }

    // The door_egress_ips field is required, non-empty, distinct canonical IP literals.
    #[test]
    fn door_egress_ips_follow_52_7() {
        let c = with(|v| v["door_egress_ips"] = serde_json::json!(["203.0.113.10", "2001:db8::1"]))
            .unwrap();
        assert_eq!(c.door_egress_ips.len(), 2);
        for bad in [
            serde_json::json!([]),
            serde_json::json!(["door.example"]),
            serde_json::json!(["203.0.113.10", "203.0.113.10"]),
            serde_json::json!(["2001:DB8::1"]),
            serde_json::json!(["203.0.113.010"]),
        ] {
            assert!(
                with(|v| v["door_egress_ips"] = bad.clone()).is_err(),
                "{bad}"
            );
        }
        assert!(with(|v| {
            v.as_object_mut().unwrap().remove("door_egress_ips");
        })
        .is_err());
    }

    // Buckets are named; on AWS their hosts are exactly <bucket>.s3.<region>.amazonaws.com and
    // virtual-hosted; the stand-in's one host is path-style with the bucket's name.
    #[test]
    fn buckets_are_named_and_hosted() {
        let c = with(|_| {}).unwrap();
        let s = c.aws.signing_bucket();
        assert_eq!(s.endpoint.host, "pb-sealed.s3.eu-central-1.amazonaws.com");
        assert_eq!(
            (s.endpoint.scope.service.as_str(), s.path_style_bucket),
            ("s3", None)
        );
        assert_eq!(
            c.aws.release_log_bucket().endpoint.host,
            "pb-release-log.s3.eu-central-1.amazonaws.com"
        );
        assert!(
            with(|v| v["aws"]["signing_bucket"] = "pb-other".into()).is_err(),
            "host must match"
        );
    }

    // Each exchange once with its own roots (PEM, at least one), and no address: a config that names one is refused.
    #[test]
    fn exchanges_have_roots_and_no_address() {
        let roots = pki().0;
        let ok = serde_json::json!({ "exchange": "bybit", "roots_pem": roots });
        let c = with(|v| v["exchanges"] = serde_json::json!([ok.clone()])).unwrap();
        assert_eq!(c.exchanges[0].roots().unwrap().len(), 1);
        let edit = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut e = ok.clone();
            f(&mut e);
            e
        };
        let bad = vec![
            serde_json::json!([ok.clone(), ok.clone()]),
            serde_json::json!([edit(&|e| e["exchange"] = "kraken".into())]),
            serde_json::json!([edit(&|e| e["base_url"] = "https://api.bybit.com".into())]),
            serde_json::json!([edit(&|e| e["host"] = "api.bybit.com".into())]),
            serde_json::json!([edit(&|e| e["roots_pem"] = "".into())]),
            serde_json::json!([edit(&|e| e["roots_pem"] = "not pem".into())]),
            serde_json::json!([edit(&|e| e["extra"] = 1.into())]),
        ];
        for b in bad {
            assert!(with(|v| v["exchanges"] = b.clone()).is_err(), "{b}");
        }
        assert!(with(|v| {
            v.as_object_mut().unwrap().remove("exchanges");
        })
        .is_err());
        // The door port is required, a real vsock port, and not a listener's or a route's.
        assert!(with(|v| {
            v.as_object_mut().unwrap().remove("exchange_proxy");
        })
        .is_err());
        for port in [0, 5000, 5001, 8002, 8007] {
            assert!(
                with(|v| v["exchange_proxy"] = serde_json::json!({ "kind": "vsock", "port": port }))
                    .is_err(),
                "{port}"
            );
        }
    }

    // The servers of older keys: optional, and refused as a whole if anything in the block is off.
    #[test]
    fn old_keys_are_optional_and_checked() {
        assert!(sample_config().old_keys.is_none());
        let ok = serde_json::json!({
            "boxes": ["ab".repeat(48)],
            "servers": [{ "exchange": "bybit", "host": "api.bybit.example" }]
        });
        let c = with(|v| v["old_keys"] = ok.clone()).unwrap();
        assert_eq!(c.old_keys.unwrap().servers[0].host, "api.bybit.example");
        for (field, bad) in [
            ("boxes", serde_json::json!([])),
            (
                "servers",
                serde_json::json!([{ "exchange": "bybit", "host": "https://api.bybit.example" }]),
            ),
            // The sample configures no OKX.
            (
                "servers",
                serde_json::json!([{ "exchange": "okx", "host": "www.okx.example" }]),
            ),
            ("extra", serde_json::json!(1)),
        ] {
            let mut block = ok.clone();
            block[field] = bad.clone();
            assert!(
                with(|v| v["old_keys"] = block.clone()).is_err(),
                "{field}: {bad}"
            );
        }
    }

    // The mode A key list is required and checked by pb-formats' shared rule: non-empty, key ARNs
    // only (no alias, lowercase), no duplicates.
    #[test]
    fn mode_a_key_list_follows_71_17() {
        let k = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
        let bad: Vec<serde_json::Value> = vec![
            serde_json::json!([]),
            serde_json::json!(["arn:aws:kms:eu-central-1:111122223333:alias/rulebook"]),
            serde_json::json!([k.to_uppercase()]),
            serde_json::json!([k, k]),
            serde_json::json!("not a list"),
        ];
        for b in bad {
            assert!(
                with(|v| v["rulebook_mode_a_kms_arns"] = b.clone()).is_err(),
                "{b}"
            );
        }
        assert!(with(|v| {
            v.as_object_mut()
                .unwrap()
                .remove("rulebook_mode_a_kms_arns");
        })
        .is_err());
        let c = with(|v| v["rulebook_mode_a_kms_arns"] = serde_json::json!([k])).unwrap();
        assert_eq!(c.rulebook_mode_a_kms_arns, [k]);
    }

    // The config names its release log (`prod` or `dev`; nothing else, and required). In prod the signing bucket's
    // lock must be COMPLIANCE: GOVERNANCE is refused there and accepted with log `dev`.
    #[test]
    fn prod_requires_a_compliance_signing_bucket() {
        let governance = serde_json::json!({ "mode": "GOVERNANCE", "days": 1 });
        let compliance = serde_json::json!({ "mode": "COMPLIANCE", "years": 10 });
        for (log, lock, ok) in [
            ("dev", &governance, true),
            ("dev", &compliance, true),
            ("prod", &compliance, true),
            ("prod", &governance, false),
        ] {
            let r = with(|v| {
                v["log"] = log.into();
                v["aws"]["signing_bucket_lock"] = lock.clone();
            });
            assert_eq!(r.is_ok(), ok, "{log} {lock}: {r:?}");
        }
        assert!(with(|v| v["log"] = "staging".into()).is_err());
        assert!(with(|v| v["log"] = "Prod".into()).is_err());
        assert!(with(|v| {
            v.as_object_mut().unwrap().remove("log");
        })
        .is_err());
    }

    // The AWS settings are typed and measured; every field but roots_pem is required (absent roots_pem = the compiled
    // Amazon roots off the `dev-log` path), and a missing or empty one refuses the config.
    #[test]
    fn aws_fields_are_required_and_non_empty() {
        let fields: Vec<String> = aws_sample().as_object().unwrap().keys().cloned().collect();
        assert_eq!(fields.len(), 24);
        for f in &fields {
            let required = f != "roots_pem";
            assert_eq!(
                with(|v| {
                    v["aws"].as_object_mut().unwrap().remove(f);
                })
                .is_err(),
                required,
                "missing {f}"
            );
            if aws_sample()[f].is_string() {
                assert!(with(|v| v["aws"][f] = "".into()).is_err(), "empty {f}");
            }
        }
        assert!(with(|v| {
            v.as_object_mut().unwrap().remove("aws");
        })
        .is_err());
        assert!(
            with(|v| v["aws"]["extra"] = "x".into()).is_err(),
            "unknown field"
        );
    }

    // Shapes: 12-digit accounts, a region, ARNs in the box's own account and region, hosts with an outbound route on
    // 443 and no repeats, a session of 900..=3600 s.
    #[test]
    fn aws_values_are_checked() {
        let bad: Vec<(&str, serde_json::Value)> = vec![
            ("account_id", "11112222333".into()),
            ("account_id", "11112222333a".into()),
            ("operations_account_id", "4444555566667".into()),
            ("region", "EU-CENTRAL-1".into()),
            ("region", "eucentral".into()),
            ("kms_host", "kms-fips.eu-central-1.amazonaws.com".into()),
            (
                "roles_anywhere_host",
                "rolesanywhere.eu-west-1.amazonaws.com".into(),
            ),
            ("iam_host", "iam.us-east-1.amazonaws.com".into()),
            ("signing_bucket", "Pb-Sealed".into()),
            ("signing_bucket", "pb".into()),
            ("signing_bucket", "other-bucket".into()),
            ("release_log_bucket", "-pb-release-log".into()),
            (
                "sealing_key_arn",
                "arn:aws:kms:eu-central-1:111122223333:key/".into(),
            ),
            (
                "sealing_key_arn",
                "arn:aws:kms:eu-central-1:111122223333:alias/k".into(),
            ),
            (
                "trust_anchor_arn",
                "arn:aws:rolesanywhere:eu-central-1:111122223333:profile/p".into(),
            ),
            (
                "profile_arn",
                "arn:aws:rolesanywhere:eu-central-1:777788889999:profile/p".into(),
            ),
            ("role_arn", "arn:aws:iam::777788889999:role/pb-box".into()),
            ("role_arn", "arn:aws:iam::111122223333:role/pb box".into()),
            ("kms_host", "KMS.eu-central-1.amazonaws.com".into()),
            ("kms_host", "kms.eu-west-1.amazonaws.com".into()),
            (
                "release_log_bucket_host",
                "pb-sealed.s3.eu-central-1.amazonaws.com".into(),
            ),
            ("session_duration_seconds", 899.into()),
            ("session_duration_seconds", 3601.into()),
            ("door_role_name", "pb door".into()),
            ("role_policy_name", "pb box".into()),
            (
                "door_role_arn",
                "arn:aws:iam::111122223333:role/other".into(),
            ),
            (
                "door_role_arn",
                "arn:aws:iam::777788889999:role/pb-door".into(),
            ),
            ("door_role_policy_name", "".into()),
            ("door_vpc_id", "vpc-0123".into()),
            ("door_vpc_id", "vpc-0123456789ABCDEF0".into()),
            ("door_vpc_id", "0123456789abcdef0".into()),
            (
                "passphrase_key_arn",
                "arn:aws:kms:eu-central-1:777788889999:key/k".into(),
            ),
            (
                "passphrase_key_arn",
                "arn:aws:kms:eu-central-1:111122223333:alias/k".into(),
            ),
            (
                "key_admin_role_arn",
                "arn:aws:iam::777788889999:role/pb-key-admin".into(),
            ),
            ("door_vpce_ids", serde_json::json!([])),
            (
                "door_vpce_ids",
                serde_json::json!(["vpc-0123456789abcdef0"]),
            ),
            (
                "door_vpce_ids",
                serde_json::json!(["vpce-0123456789ABCDEF0"]),
            ),
            (
                "door_vpce_ids",
                serde_json::json!(["vpce-0123456789abcdef0", "vpce-0123456789abcdef0"]),
            ),
            // COMPLIANCE or GOVERNANCE (exact spelling), exactly one positive period. The minimum
            // COMPLIANCE length per log is in compliance_length_depends_on_the_log.
            (
                "signing_bucket_lock",
                serde_json::json!({ "mode": "compliance", "years": 10 }),
            ),
            (
                "signing_bucket_lock",
                serde_json::json!({ "mode": "NONE", "years": 10 }),
            ),
            (
                "signing_bucket_lock",
                serde_json::json!({ "mode": "COMPLIANCE", "days": 3653, "years": 10 }),
            ),
            (
                "signing_bucket_lock",
                serde_json::json!({ "mode": "GOVERNANCE" }),
            ),
            (
                "signing_bucket_lock",
                serde_json::json!({ "mode": "GOVERNANCE", "days": 0 }),
            ),
            (
                "signing_bucket_lock",
                serde_json::json!({ "mode": "GOVERNANCE", "days": 1, "extra": 1 }),
            ),
        ];
        for (field, value) in bad {
            assert!(
                with(|v| v["aws"][field] = value.clone()).is_err(),
                "{field} = {value}"
            );
        }
        // A short GOVERNANCE period and COMPLIANCE in days are accepted.
        for lock in [
            serde_json::json!({ "mode": "GOVERNANCE", "days": 1 }),
            serde_json::json!({ "mode": "COMPLIANCE", "days": 3653 }),
        ] {
            assert!(
                with(|v| v["aws"]["signing_bucket_lock"] = lock.clone()).is_ok(),
                "{lock}"
            );
        }
        // IAM names allow `+=,.@_-`.
        assert!(with(|v| {
            v["aws"]["door_role_name"] = "pb_door@ops".into();
            v["aws"]["door_role_arn"] = "arn:aws:iam::111122223333:role/pb_door@ops".into();
        })
        .is_ok());
        let c = with(|_| {}).unwrap();
        let ra = c.aws.roles_anywhere();
        assert_eq!(
            (ra.host.as_str(), ra.duration_seconds),
            ("rolesanywhere.eu-central-1.amazonaws.com", 3600)
        );
        use crate::aws_http::AwsTls;
        let hosts = c.aws.hosts();
        assert_eq!(hosts.len(), 5);
        for (h, tls) in hosts {
            let want = if h.starts_with("kms.") {
                AwsTls::PqRequired
            } else {
                AwsTls::PqPreferred
            };
            assert_eq!(tls, want, "{h}");
        }
    }

    // The door's IMDS route is required, and it is the only IP host allowed, at exactly 169.254.169.254:80.
    #[test]
    fn imds_route_is_required_and_exact() {
        let without = |v: &mut serde_json::Value| {
            v["outbound"]
                .as_array_mut()
                .unwrap()
                .retain(|r| r["host"] != "169.254.169.254");
        };
        assert!(with(without).is_err(), "missing");
        for (host, port) in [
            ("169.254.169.254", 8080),
            ("10.0.0.1", 80),
            ("169.254.169.253", 80),
        ] {
            assert!(
                with(|v| {
                    v["outbound"]
                        .as_array_mut()
                        .unwrap()
                        .push(serde_json::json!({ "host": host, "port": port, "via": { "kind": "vsock", "port": 8100 } }));
                })
                .is_err(),
                "{host}:{port}"
            );
        }
    }

    // Every AWS host is the exact *.amazonaws.com one, even with a route; no other host is accepted.
    #[test]
    fn aws_hosts_are_aws() {
        fn routed(v: &mut serde_json::Value, host: &str) {
            v["outbound"].as_array_mut().unwrap().push(
                    serde_json::json!({ "host": host, "port": 443, "via": { "kind": "vsock", "port": 8200 } }),
                );
        }
        for (field, host) in [
            ("kms_host", "kms.example.com"),
            ("kms_host", "kms.us-east-1.amazonaws.com"),
            ("kms_host", "aws"),
            ("iam_host", "aws"),
            ("sealed_bucket_host", "aws"),
            (
                "release_log_bucket_host",
                "pb-release-log.s3.us-east-1.amazonaws.com",
            ),
        ] {
            assert!(
                with(|v| {
                    routed(v, host);
                    v["aws"][field] = host.into();
                })
                .is_err(),
                "{field} = {host}"
            );
        }
        let c = with(|_| {}).unwrap();
        assert_eq!(c.aws.hosts().len(), 5);
        assert_eq!(
            c.aws.signing_bucket().path_style_bucket,
            None,
            "always virtual-hosted"
        );
        assert_eq!(c.aws.release_log_bucket().path_style_bucket, None);
    }

    // The attestation block is exactly { root_pem }, one PEM certificate. Off the `dev-log` path the
    // root is the compiled AWS Nitro root (the config may repeat it; another root is refused); in a `dev-log` build, on the
    // `capdev` log, the root comes from it.
    #[test]
    fn attestation_root_from_config() {
        let c = with(|_| {}).unwrap();
        assert_eq!(
            c.attestation_trust_anchor().unwrap(),
            box_attest_seal::verify::TrustAnchor::aws_nitro()
        );
        let own = pki().0;
        assert!(with(|v| v["attestation"]["root_pem"] = own.clone().into()).is_err());
        #[cfg(feature = "dev-log")]
        {
            let c = with(|v| {
                v["release_log_trust_root_sha256"] = CAPDEV_LOG_ROOT.into();
                v["attestation"]["root_pem"] = own.clone().into();
            })
            .unwrap();
            let anchor = c.attestation_trust_anchor().unwrap();
            assert_ne!(
                anchor,
                box_attest_seal::verify::TrustAnchor::aws_nitro(),
                "the root comes from the config"
            );
            assert_eq!(
                anchor,
                box_attest_seal::verify::TrustAnchor::from_pem(&own).unwrap()
            );
        }
        type Edit = Box<dyn Fn(&mut serde_json::Value)>;
        fn edit(f: impl Fn(&mut serde_json::Value) + 'static) -> Edit {
            Box::new(f)
        }
        let cases: Vec<(&str, Edit)> = vec![
            (
                "missing",
                edit(|v| {
                    v.as_object_mut().unwrap().remove("attestation");
                }),
            ),
            (
                "source field",
                edit(|v| v["attestation"]["source"] = "device".into()),
            ),
            (
                "endpoint field",
                edit(|v| v["attestation"]["endpoint"] = "unix:/run/x.sock".into()),
            ),
            (
                "two roots",
                edit(|v| v["attestation"]["root_pem"] = format!("{}{}", pki().0, pki().0).into()),
            ),
            (
                "junk root",
                edit(|v| v["attestation"]["root_pem"] = "not pem".into()),
            ),
        ];
        for (why, f) in cases {
            assert!(with(|v| f(v)).is_err(), "{why}");
        }
    }

    // The release log's trust root comes from the config: required, 64 lowercase hex.
    #[test]
    fn release_log_trust_root_from_config() {
        let c = with(|_| {}).unwrap();
        assert_eq!(crate::trust_root::trust_root(&c).unwrap().0, TEST_LOG_ROOT);
        let other = "ab".repeat(32);
        let c = with(|v| v["release_log_trust_root_sha256"] = other.clone().into()).unwrap();
        assert_eq!(crate::trust_root::trust_root(&c).unwrap().0, other);
        for bad in [
            "",
            "AB".repeat(32).as_str(),
            "a".repeat(63).as_str(),
            "g".repeat(64).as_str(),
        ] {
            assert!(
                with(|v| v["release_log_trust_root_sha256"] = bad.into()).is_err(),
                "{bad}"
            );
        }
        assert!(with(|v| {
            v.as_object_mut()
                .unwrap()
                .remove("release_log_trust_root_sha256");
        })
        .is_err());
    }

    // Off the `dev-log` path aws.roots_pem is absent or the compiled bundle, byte for byte; in a
    // `dev-log` build, on the `capdev` log, it is required and trusted exactly (every certificate in it, nothing else).
    #[test]
    fn aws_roots_pem_is_required_and_checked() {
        assert!(with(|_| {}).is_ok());
        assert!(with(|v| {
            v["aws"].as_object_mut().unwrap().remove("roots_pem");
        })
        .is_ok());
        assert!(with(|v| v["aws"]["roots_pem"] = format!("{AMAZON_ROOTS_PEM}\n").into()).is_err());
        assert!(with(|v| v["aws"]["roots_pem"] = "".into()).is_err());
        assert!(with(|v| v["aws"]["roots_pem"] = "junk".into()).is_err());
        assert!(with(|v| v["aws"]["roots_pem"] = pki().0.into()).is_err());
        assert!(
            with(|v| v["aws"]["extra_ca_pem"] = pki().0.into()).is_err(),
            "no extra-CA field"
        );
        #[cfg(feature = "dev-log")]
        {
            let dev = |f: &dyn Fn(&mut serde_json::Value)| {
                with(|v| {
                    v["release_log_trust_root_sha256"] = CAPDEV_LOG_ROOT.into();
                    f(v)
                })
            };
            assert_eq!(dev(&|_| {}).unwrap().aws.roots().unwrap().len(), 4);
            let one = dev(&|v| v["aws"]["roots_pem"] = pki().0.into()).unwrap();
            assert_eq!(one.aws.roots().unwrap().len(), 1);
            assert!(dev(&|v| v["aws"]["roots_pem"] = "".into()).is_err());
            assert!(dev(&|v| v["aws"]["roots_pem"] = "junk".into()).is_err());
            assert!(dev(&|v| {
                v["aws"].as_object_mut().unwrap().remove("roots_pem");
            })
            .is_err());
            assert!(
                dev(&|v| v["aws"]["extra_ca_pem"] = pki().0.into()).is_err(),
                "no extra-CA field"
            );
        }
    }

    /// The capdev log's trust root (release/trust-root.capdev.sha256): the one log a `dev-log` build trusts config roots for.
    pub(crate) const CAPDEV_LOG_ROOT: &str =
        "37e1b1189c3215b0998eb602cee768b504b2ab6572a97c748b556d7b4f77a3b4";

    /// The staging log's trust root (release/trust-root.dev.sha256; staging continues the `dev` log).
    pub(crate) const STAGING_LOG_ROOT: &str =
        "f1402fc97f2adecbdf446f69bb8ccf0ec60003acd2c45a2d70732ae51b0f59b9";

    /// A staging-log sample with no roots in its config: the box uses the compiled ones.
    pub(crate) fn staging_without_roots() -> BoxConfig {
        with(|v| {
            v["release_log_trust_root_sha256"] = STAGING_LOG_ROOT.into();
            v["aws"].as_object_mut().unwrap().remove("roots_pem");
            v["attestation"].as_object_mut().unwrap().remove("root_pem");
        })
        .unwrap()
    }

    /// A capdev-log sample naming its own AWS root and attestation root (`dev-log` builds).
    #[cfg(feature = "dev-log")]
    pub(crate) fn capdev_with_own_roots() -> BoxConfig {
        with(|v| {
            v["release_log_trust_root_sha256"] = CAPDEV_LOG_ROOT.into();
            v["aws"]["roots_pem"] = pki().0.into();
            v["attestation"]["root_pem"] = pki().0.into();
        })
        .unwrap()
    }

    fn refusal(r: Result<BoxConfig, ConfigError>) -> String {
        match r {
            Err(ConfigError(m)) => m,
            Ok(_) => panic!("expected a refusal"),
        }
    }

    // ---- PERMANENT negatives: no `dev-log` config can change what staging/prod trust ----

    // A staging-log config naming a non-Amazon CA in aws.roots_pem (alone or added to Amazon's) is refused.
    #[test]
    fn staging_refuses_non_amazon_aws_roots() {
        for roots in [pki().0, format!("{AMAZON_ROOTS_PEM}{}", pki().0)] {
            let m = refusal(with(|v| {
                v["release_log_trust_root_sha256"] = STAGING_LOG_ROOT.into();
                v["aws"]["roots_pem"] = roots.clone().into();
            }));
            assert!(
                m.contains("aws.roots_pem") && m.contains("trusts only the compiled root"),
                "{m}"
            );
        }
    }

    // A staging-log config naming a non-Nitro attestation root is refused.
    #[test]
    fn staging_refuses_non_nitro_attestation_root() {
        let m = refusal(with(|v| {
            v["release_log_trust_root_sha256"] = STAGING_LOG_ROOT.into();
            v["attestation"]["root_pem"] = pki().0.into();
        }));
        assert!(
            m.contains("attestation.root_pem") && m.contains("trusts only the compiled root"),
            "{m}"
        );
    }

    // Fail closed: a trust root that is not on the `dev-log` path, even one nobody knows, cannot bring its own roots.
    #[test]
    fn unknown_log_refuses_config_roots() {
        let unknown = "ab".repeat(32);
        let m = refusal(with(|v| {
            v["release_log_trust_root_sha256"] = unknown.clone().into();
            v["aws"]["roots_pem"] = pki().0.into();
        }));
        assert!(
            m.contains("aws.roots_pem") && m.contains("trusts only the compiled root"),
            "{m}"
        );
        let m = refusal(with(|v| {
            v["release_log_trust_root_sha256"] = unknown.clone().into();
            v["attestation"]["root_pem"] = pki().0.into();
        }));
        assert!(
            m.contains("attestation.root_pem") && m.contains("trusts only the compiled root"),
            "{m}"
        );
        let m = refusal(with(|v| {
            v["release_log_trust_root_sha256"] = unknown.clone().into();
            v["attestation"]["root_pem"] = pki().0.into();
            v["aws"]["roots_pem"] = pki().0.into();
        }));
        assert!(m.contains("trusts only the compiled root"), "{m}");
    }

    // In every build (with or without `dev-log`): the capdev config's own roots and values, put under any log that is not
    // on the `dev-log` path (the staging log, or any other trust root), are refused whatever the rest of the config says.
    #[test]
    fn capdev_values_refused_off_the_dev_side() {
        let capdev: serde_json::Value =
            serde_json::from_slice(include_bytes!("../tests/fixtures/box-config.capdev.json"))
                .unwrap();
        for root in [
            STAGING_LOG_ROOT.to_owned(),
            "ab".repeat(32),
            CAPDEV_LOG_ROOT.to_uppercase(),
        ] {
            let mut v = capdev.clone();
            v["release_log_trust_root_sha256"] = root.clone().into();
            let m = refusal(BoxConfig::from_json(&serde_json::to_vec(&v).unwrap()));
            // An upper-case copy of the capdev root is not even a trust root (lower-case hex only): refused earlier.
            assert!(
                m.contains("trusts only the compiled root") || m.contains("64 lowercase hex"),
                "{root}: {m}"
            );
            for log in ["dev", "prod"] {
                v["log"] = log.into();
                let m = refusal(BoxConfig::from_json(&serde_json::to_vec(&v).unwrap()));
                assert!(
                    m.contains("trusts only the compiled root") || m.contains("64 lowercase hex"),
                    "{root} log={log}: {m}"
                );
            }
        }
    }

    // A staging-log config without roots gets the compiled Amazon roots and the compiled Nitro root.
    #[test]
    fn staging_without_roots_uses_compiled() {
        let c = staging_without_roots();
        assert_eq!(c.aws.roots_pem, None);
        assert_eq!(c.attestation.root_pem, None);
        assert_eq!(crate::roots::aws_roots_for_config(&c).unwrap().len(), 4);
        assert_eq!(
            c.attestation_trust_anchor().unwrap(),
            box_attest_seal::verify::TrustAnchor::aws_nitro()
        );
    }

    // Without `dev-log` (every staging/prod build) there is no `dev-log` path: a capdev-root config naming its own roots is
    // refused like any other, and so is the committed capdev config.
    #[cfg(not(feature = "dev-log"))]
    #[test]
    fn capdev_root_refused_without_dev_log() {
        assert!(!crate::roots::is_dev_log_root(CAPDEV_LOG_ROOT));
        let m = refusal(with(|v| {
            v["release_log_trust_root_sha256"] = CAPDEV_LOG_ROOT.into();
            v["aws"]["roots_pem"] = pki().0.into();
        }));
        assert!(
            m.contains("aws.roots_pem") && m.contains("trusts only the compiled root"),
            "{m}"
        );
        let m = refusal(with(|v| {
            v["release_log_trust_root_sha256"] = CAPDEV_LOG_ROOT.into();
            v["attestation"]["root_pem"] = pki().0.into();
        }));
        assert!(
            m.contains("attestation.root_pem") && m.contains("trusts only the compiled root"),
            "{m}"
        );
        let m = refusal(BoxConfig::from_json(include_bytes!(
            "../tests/fixtures/box-config.capdev.json"
        )));
        assert!(m.contains("trusts only the compiled root"), "{m}");
        // Its roots absent, a capdev-root config gets the compiled roots like any staging/prod one.
        let c = with(|v| {
            v["release_log_trust_root_sha256"] = CAPDEV_LOG_ROOT.into();
            v["aws"].as_object_mut().unwrap().remove("roots_pem");
            v["attestation"].as_object_mut().unwrap().remove("root_pem");
        })
        .unwrap();
        assert_eq!(crate::roots::aws_roots_for_config(&c).unwrap().len(), 4);
        assert_eq!(
            c.attestation_trust_anchor().unwrap(),
            box_attest_seal::verify::TrustAnchor::aws_nitro()
        );
    }

    // `dev-log` builds: a capdev-log config uses its own roots.
    #[cfg(feature = "dev-log")]
    #[test]
    fn capdev_uses_config_roots() {
        let own = pki().0;
        let c = with(|v| {
            v["release_log_trust_root_sha256"] = CAPDEV_LOG_ROOT.into();
            v["aws"]["roots_pem"] = pki().0.into();
            v["attestation"]["root_pem"] = own.clone().into();
        })
        .unwrap();
        assert_eq!(crate::roots::aws_roots_for_config(&c).unwrap().len(), 1);
        assert_eq!(
            c.attestation_trust_anchor().unwrap(),
            box_attest_seal::verify::TrustAnchor::from_pem(&own).unwrap()
        );
    }

    // `dev-log` builds: a capdev-log config without its roots is refused (no silent fallback either way).
    #[cfg(feature = "dev-log")]
    #[test]
    fn capdev_without_roots_is_refused() {
        let m = refusal(with(|v| {
            v["release_log_trust_root_sha256"] = CAPDEV_LOG_ROOT.into();
            v["aws"].as_object_mut().unwrap().remove("roots_pem");
        }));
        assert!(
            m.contains("aws.roots_pem is required") && m.contains("(dev-log build)"),
            "{m}"
        );
        let m = refusal(with(|v| {
            v["release_log_trust_root_sha256"] = CAPDEV_LOG_ROOT.into();
            v["attestation"].as_object_mut().unwrap().remove("root_pem");
        }));
        assert!(
            m.contains("attestation.root_pem is required") && m.contains("(dev-log build)"),
            "{m}"
        );
    }

    #[test]
    fn sample_is_valid() {
        let c = with(|_| {}).unwrap();
        assert_eq!(c.limits.max_body_bytes, 64 * 1024);
        assert_eq!(c.routes().unwrap().len(), 7, "with the ledger's route");
    }

    // The config refuses any overlap between keys hosts and related origins.
    #[test]
    fn related_origin_overlapping_a_keys_host_is_refused() {
        assert!(
            with(|v| v["related_origins"] = serde_json::json!(["https://keys.capcore.dev"]))
                .is_err()
        );
        assert!(with(
            |v| v["related_origins"] = serde_json::json!(["https://keys.tenant-c.example"])
        )
        .is_err());
    }

    #[test]
    fn a_related_origin_is_never_one_of_our_own_sites() {
        // The sample: keys hosts on the sites capcore.dev and tenant-c.example, the ledger on ledger.pb-tests, the PB
        // caller on pb-api.pb-tests (a site is the last two labels).
        for o in [
            "https://docs.capcore.dev",
            "https://pb.capcore.dev",
            "https://ledger.capcore.dev",
            "https://www.tenant-c.example",
            "https://explorer.ledger.pb-tests",
            "https://docs.pb-api.pb-tests",
            "https://pb-api.pb-tests",
            // The page's known ledger hosts, whatever this config names.
            "https://ledger-staging.caphub.app",
            "https://pb-staging.caphub.app",
        ] {
            assert!(
                with(|v| v["related_origins"] = serde_json::json!([o])).is_err(),
                "{o}"
            );
        }
        // The app's callback and the ledger explorer, wherever they are.
        assert!(with(|v| {
            v["link_callbacks"] = serde_json::json!(["https://app.example.org/box-link/callback"]);
            v["related_origins"] = serde_json::json!(["https://docs.example.org"]);
        })
        .is_err());
        assert!(with(|v| {
            v["ledger"]["explorer_base"] = "https://explorer.example.info/explorer/epoch/".into();
            v["related_origins"] = serde_json::json!(["https://docs.example.info"]);
        })
        .is_err());
        // Another site's origin is still a related origin.
        assert!(with(
            |v| v["related_origins"] = serde_json::json!(["https://passkeys.example.net"])
        )
        .is_ok());
        assert!(with(|v| v["related_origins"] = serde_json::json!([])).is_ok());
    }

    #[test]
    fn related_origin_must_be_bare_https_host() {
        for o in [
            "http://docs.capcore.dev",
            "https://docs.capcore.dev/",
            "https://docs.capcore.dev:443",
            "https://Docs.capcore.dev",
        ] {
            assert!(
                with(|v| v["related_origins"] = serde_json::json!([o])).is_err(),
                "{o}"
            );
        }
    }

    #[test]
    fn served_host_must_be_listed_and_hosts_well_formed() {
        assert!(with(|v| v["served_keys_host"] = "keys.other.dev".into()).is_err());
        assert!(with(
            |v| v["keys_hosts"] = serde_json::json!(["keys.capcore.dev", "KEYS.capcore.dev"])
        )
        .is_err());
        assert!(with(
            |v| v["keys_hosts"] = serde_json::json!(["keys.capcore.dev", "keys.capcore.dev"])
        )
        .is_err());
    }

    #[test]
    fn empty_pb_callers_and_unknown_fields_are_refused() {
        assert!(with(|v| v["pb_callers"] = serde_json::json!([])).is_err());
        assert!(with(|v| v["extra"] = 1.into()).is_err());
        assert!(with(|v| v["limits"] = serde_json::json!({ "max_body_bytes": 0 })).is_err());
    }

    #[test]
    fn listeners_must_differ() {
        assert!(with(|v| v["listeners"]["orders"] = v["listeners"]["keys_page"].clone()).is_err());
    }

    // Vsock only: a TCP listener or route is refused.
    #[test]
    fn tcp_is_refused() {
        assert!(with(|v| v["listeners"]["orders"] =
            serde_json::json!({ "kind": "tcp", "addr": "0.0.0.0:8443" }))
        .is_err());
        assert!(with(|v| v["outbound"][0]["via"] =
            serde_json::json!({ "kind": "tcp", "addr": "api.bybit.com:443" }))
        .is_err());
        let c = with(|_| {}).unwrap();
        assert_eq!(
            c.listeners.orders.to_bind().unwrap(),
            BindAddr::Vsock { port: 5001 }
        );
        assert!(c
            .routes()
            .unwrap()
            .iter()
            .all(|r| matches!(r.via, Via::VsockProxy { .. })));
    }

    // ---- proposed ----

    // Account and region shapes are checked on their own, not only through the ARNs built from them: each bad value
    // below comes with ARNs made consistent with it.
    #[test]
    fn account_and_region_shapes_stand_alone() {
        for (account, region) in [
            ("11112222333", "eu-central-1"),
            ("11112222333a", "eu-central-1"),
            ("111122223333", "EU-CENTRAL-1"),
            ("111122223333", "eucentral"),
        ] {
            let r = with(|v| {
                let a = &mut v["aws"];
                a["account_id"] = account.into();
                a["region"] = region.into();
                a["sealing_key_arn"] = format!("arn:aws:kms:{region}:{account}:key/k").into();
                a["trust_anchor_arn"] =
                    format!("arn:aws:rolesanywhere:{region}:{account}:trust-anchor/t").into();
                a["profile_arn"] =
                    format!("arn:aws:rolesanywhere:{region}:{account}:profile/p").into();
                a["role_arn"] = format!("arn:aws:iam::{account}:role/r").into();
            });
            assert!(r.is_err(), "{account} {region}");
        }
        assert!(with(|v| v["aws"]["session_duration_seconds"] = 900.into()).is_ok());
    }
    // COMPLIANCE keeps objects ≥ 10 years (3650 days) on the prod log, ≥ 365 days on any
    // other log.
    #[test]
    fn compliance_length_depends_on_the_log() {
        let lock = |log: &str, l: serde_json::Value| {
            with(|v| {
                v["log"] = log.into();
                v["aws"]["signing_bucket_lock"] = l;
            })
        };
        let c = |k: &str, n: u32| serde_json::json!({ "mode": "COMPLIANCE", k: n });
        // prod: 10 years.
        assert!(lock("prod", c("days", 365)).is_err(), "prod 365 days");
        assert!(lock("prod", c("years", 9)).is_err(), "prod 9 years");
        assert!(lock("prod", c("years", 10)).is_ok(), "prod 10 years");
        assert!(lock("prod", c("days", 3650)).is_ok(), "prod 3650 days");
        assert!(lock("prod", c("days", 3649)).is_err(), "prod 3649 days");
        // `dev`: 365 days.
        assert!(lock("dev", c("days", 365)).is_ok(), "dev 365 days");
        assert!(lock("dev", c("years", 1)).is_ok(), "dev 1 year");
        assert!(lock("dev", c("days", 364)).is_err(), "dev 364 days");
        // GOVERNANCE has no minimum; prod still refuses it.
        let g = serde_json::json!({ "mode": "GOVERNANCE", "days": 1 });
        assert!(lock("dev", g.clone()).is_ok());
        assert!(lock("prod", g).is_err());
    }
}

#[cfg(test)]
mod table_tests {
    use super::tests::sample;
    use super::*;

    type Mutation = Box<dyn Fn(&mut serde_json::Value)>;

    // Every validation rule refuses with a message that names what is wrong.
    #[test]
    fn each_rule_refuses_with_a_named_reason() {
        let cases: Vec<(&str, Mutation)> = vec![
            (
                "pb_callers",
                Box::new(|v| v["pb_callers"] = serde_json::json!(["PB.local"])),
            ),
            (
                "box_mtls_name",
                Box::new(|v| v["box_mtls_name"] = "box_.local".into()),
            ),
            (
                "vsock port 0",
                Box::new(|v| {
                    v["listeners"]["orders"] = serde_json::json!({"kind": "vsock", "port": 0})
                }),
            ),
            (
                "vsock port 0",
                Box::new(
                    |v| v["outbound"] = serde_json::json!([{"host": "a.example", "port": 443, "via": {"kind": "vsock", "port": 0}}]),
                ),
            ),
            (
                "outbound host",
                Box::new(
                    |v| v["outbound"] = serde_json::json!([{"host": "A.example", "port": 443, "via": {"kind": "vsock", "port": 1}}]),
                ),
            ),
            (
                "timeouts",
                Box::new(|v| v["limits"] = serde_json::json!({"header_timeout_ms": 0})),
            ),
            (
                "timeouts",
                Box::new(|v| v["limits"] = serde_json::json!({"request_timeout_ms": 0})),
            ),
            (
                "limits must be positive",
                Box::new(|v| v["limits"] = serde_json::json!({"max_connections_orders": 0})),
            ),
            (
                "limits must be positive",
                Box::new(|v| v["limits"] = serde_json::json!({"attestation_concurrency": 0})),
            ),
            (
                "max_body_bytes",
                Box::new(|v| v["limits"] = serde_json::json!({"max_body_bytes": 1024 * 1024 + 1})),
            ),
            (
                "keys host",
                Box::new(|v| v["keys_hosts"] = serde_json::json!(["keys.capcore.dev", "keys..x"])),
            ),
        ];
        for (want, f) in cases {
            let mut v = sample();
            f(&mut v);
            match BoxConfig::from_json(v.to_string().as_bytes()) {
                Err(ConfigError(m)) => assert!(m.contains(want), "expected {want:?} in {m:?}"),
                Ok(_) => panic!("expected refusal naming {want:?}"),
            }
        }
    }
}
