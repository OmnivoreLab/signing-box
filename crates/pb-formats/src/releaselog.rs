//! The public release log (operations account, S3 Object Lock). Entries are numbered and chained;
//! uploads only if the name is new. S3 key: `entries/<seq zero-padded to 12>.json`.
//! Signing input = canonical bytes of the entry with `signatures` set to an empty array.

use crate::common::*;
use crate::integration::Integration;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SigAlg {
    MlDsa65,
    /// Interim classic signatures only where a hardware key cannot do ML-DSA yet (open item L4).
    Ed25519,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EntrySignature {
    /// Role id from the key set, e.g. `engineer-1`, `manager-2`, `staging-runner`, `watcher-off`.
    pub signer: String,
    pub alg: SigAlg,
    pub sig: B64u,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Engineer,
    Manager,
    StagingRunner,
    /// Dev's test runner key Kd (FORMATS §71.161): may sign `dev_passed` only. Registering it in a
    /// staging key set is a trust change that needs the user's words.
    DevRunner,
    /// The watcher's robot key: may sign `off_switch` only.
    WatcherOff,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeySetMember {
    pub id: String,
    pub role: Role,
    pub alg: SigAlg,
    pub public_key: B64u,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImageRef {
    pub name: String,
    /// OCI image config digest `sha256:<hex>` of the reproducible container image. For the box it is the
    /// container nitro-cli takes as input; the .eif file itself is not reproducible, so PCR0–2 identify it
    /// (FORMATS §46.2).
    pub digest: String,
    /// The input fingerprint (FORMATS §46.1).
    pub inputs_sha256: Hash32,
}

/// SHA-384 measurements as 96 lowercase hex chars.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Pcrs {
    pub pcr0: String,
    pub pcr1: String,
    pub pcr2: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SwitchScope {
    All,
    Exchange {
        exchange: Exchange,
    },
    /// Opaque ids only (no names) so the log reveals nothing about tenants.
    Tenant {
        tenant: TenantId,
    },
    Account {
        key_ref: KeyRef,
    },
    /// An identity chain (contracts-v0.7).
    Identity {
        identity: IdentityId,
    },
    BoxVersion {
        pcr0: String,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EntryBody {
    /// Engineer entries may change only engineer keys; managers (2 of 3) may reset any key set.
    KeySet {
        set_version: u64,
        members: Vec<KeySetMember>,
    },
    Release {
        component: String,
        version: String,
        commit: String,
        source_sha256: Hash32,
        images: Vec<ImageRef>,
        pcrs: Option<Pcrs>,
        build_record: Option<String>,
        /// FORMATS §71.187: SHA-256 of the committed `release/box-config.<log>.json` this box Release
        /// runs (closes the line-1807 provenance gap). Box Releases only. Absent in pre-`box_main` entries,
        /// and omitted from the JSON when absent, so those entries keep their exact bytes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        box_config_sha256: Option<Hash32>,
        /// FORMATS §71.186: the box-main binary inside the box image. Box Releases only; absent in
        /// pre-`box_main` entries.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        box_main: Option<BoxMain>,
    },
    RunStaging {
        release_seq: u64,
    },
    RunProduction {
        release_seq: u64,
    },
    /// `release_seq` (here and in `run_staging`) names a release or an integration entry.
    StagingPassed {
        release_seq: u64,
        report_sha256: Hash32,
    },
    /// The gate into staging (FORMATS §71.161), written into the STAGING log by dev's runner (Kd).
    /// It names no release_seq: dev passes before the staging Release exists, so it matches a
    /// Release by content.
    DevPassed {
        /// Must equal the staging Release's `source_sha256`.
        source_sha256: Hash32,
        /// Without `box_main`: each image tested except the box and its sidecar; must
        /// equal the Release's images minus the stand-in ones (box, pb-box-client; §71.164).
        /// `box_main` present (§71.187): ALL images tested, box and pb-box-client included.
        images: Vec<ImageRef>,
        /// Pre-`box_main` only, informational (§71.160's box exception). Absent from `box_main` entries.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        box_standin_fingerprint: Option<String>,
        /// Pre-`box_main` only, informational: the box builds dev ran (§71.164). Absent
        /// from `box_main` entries.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        standin_images: Option<Vec<StandinImage>>,
        /// `box_main` (§71.186/187): the box-main binary dev tested. Present on every `box_main` entry; it
        /// marks the entry as a `box_main` one (no stand-in fields, `images` = all).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        box_main: Option<BoxMain>,
        dev_log_id: Hash32,
        /// The exact suite manifest run (includes the rejection cases and G/W/X/N, §71.75).
        suite_sha256: Hash32,
        counts: TestCounts,
    },
    /// Names only the code fingerprint. Normal: after 14 days (counted from S3's stored time) and staging passed.
    Activation {
        release_seq: u64,
        pcr0: String,
        fast_lane: bool,
        reason: Option<String>,
    },
    /// One exchange's integration facts. Takes effect only through an `integration_activation`.
    Integration {
        integration: Box<Integration>,
    },
    /// Makes an integration entry the one in force for its exchange, under the rules of `activation`: staging
    /// passed for it, and 14 days after it was visible or the fast lane with a reason. The newest activation of an
    /// exchange wins; for a fund that does not accept the fast lane, a fast-lane one
    /// counts fully 14 days later and until then can only make the one before it stricter.
    IntegrationActivation {
        integration_seq: u64,
        fast_lane: bool,
        reason: Option<String>,
    },
    /// Declares void an object of this log that too few keys signed and readers cannot read, so the signers go on
    /// without it. Changes nothing else; its 2 signatures are what settles the readers.
    VoidEntry {
        /// SHA-256 of that object's stored bytes: one of this log that did not apply.
        stored_sha256: Hash32,
        reason: String,
    },
    WatcherVersion {
        release_seq: u64,
    },
    /// Off: any one engineer, any one manager, or the watcher's off-only key.
    OffSwitch {
        scope: SwitchScope,
        reason_code: String,
    },
    /// On: 2 of 3 engineers.
    OnSwitch {
        scope: SwitchScope,
    },
    BreakGlass {
        server_id: String,
        minutes: u32,
        reason: String,
    },
    ServerEnroll {
        server_id: String,
        ip: String,
        public_key: B64u,
    },
    ServerRevoke {
        server_id: String,
    },
}

/// The box-main binary inside a box image (FORMATS §71.186). Each env's box EIF differs by its baked
/// config only; this names the binary itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BoxMain {
    /// SHA-256 of the box-main executable as extracted from the image.
    pub sha256: Hash32,
    /// Target triple it was built for: `aarch64-unknown-linux-gnu` (the EIF) or
    /// `x86_64-unknown-linux-gnu` (the dev stand-in on the dev server).
    pub arch: String,
    /// Fingerprint of the arch-independent build inputs (§46.1 style): source commit, Cargo.lock,
    /// resolved feature set and build definition. Equal across arch targets of one build definition.
    pub inputs_sha256: Hash32,
    /// box-main's enabled cargo features, sorted and unique. Identical in every environment (user
    /// rule 2026-12-12: no stand-in code in any build; only the arch differs); no name contains
    /// "standin".
    pub features: Vec<String>,
}

/// Pre-`box_main` only: an image dev ran in place of the promoted one (FORMATS §71.164).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StandinImage {
    pub name: String,
    /// OCI image config digest `sha256:<hex>`.
    pub digest: String,
}

/// Test counts of one dev run (FORMATS §71.161). All green, no skips: any non-zero `failed`,
/// `skipped` or `not_run` refuses the entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TestCounts {
    pub passed: u64,
    pub failed: u64,
    pub skipped: u64,
    pub not_run: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LogEntry {
    pub v: u16,
    /// 32 random bytes chosen at genesis and carried by every entry of that log (contracts-v0.10,
    /// FORMATS §24.2). Entries from any other log (a rehearsal or an abandoned genesis, for example) never apply.
    pub log_id: Hash32,
    /// Number of this entry among the log's VALID entries (FORMATS §24); not the S3 key number.
    pub seq: u64,
    /// Hash of the stored bytes of the previous VALID entry (including its signatures); None only for seq 1.
    pub prev_hash: Option<Hash32>,
    /// Signer's claim only; S3's stored time is authoritative for the 14 days.
    pub created_at: UnixMillis,
    pub body: EntryBody,
    pub signatures: Vec<EntrySignature>,
}

impl LogEntry {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, crate::canonical::CanonicalError> {
        let mut unsigned = self.clone();
        unsigned.signatures.clear();
        crate::canonical::canonical_bytes(&unsigned)
    }
    pub fn hash(&self) -> Result<Hash32, crate::canonical::CanonicalError> {
        crate::canonical::canonical_hash(self)
    }
}

/// The box versions pb-ledger accepts on its box listener (contracts-v0.15, FORMATS §31). Derived ONLY from
/// the verified release log by `caphub verify release`; never hand-edited.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Pcr0AllowList {
    pub v: u16,
    pub log_id: Hash32,
    /// Last valid release-log seq this list reflects, and that entry's stored-bytes hash.
    pub log_seq: u64,
    pub log_head_hash: Hash32,
    /// Sorted by pcr0.
    pub entries: Vec<Pcr0Allowed>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Pcr0Allowed {
    /// 96 lowercase hex characters.
    pub pcr0: String,
    pub activation_seq: u64,
}

/// `v` of a [`Pcr0AllowListV2`] (FORMATS §31.5).
pub const PCR0_ALLOW_LIST_V2: u16 = 2;

/// FORMATS §31.5: the PCR0 allow-list bound to an attestation root. §31.2's fields plus a REQUIRED
/// `attestation_root_sha256`. `caphub verify release --pcr0-allow-out` writes it; pb-ledger enforces a
/// list only when `v == 2` and its root equals the ledger's own configured root. v1 ([`Pcr0AllowList`])
/// keeps its bytes. Parse external bytes with [`parse_pcr0_allow_list_v2`], never with serde alone.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Pcr0AllowListV2 {
    /// Always [`PCR0_ALLOW_LIST_V2`].
    pub v: u16,
    pub log_id: Hash32,
    /// Last valid release-log seq this list reflects, and that entry's stored-bytes hash.
    pub log_seq: u64,
    pub log_head_hash: Hash32,
    /// SHA-256 of the DER of the attestation root that the activated release's signed box config pins,
    /// or of the AWS Nitro root when it pins none. Required: a list without it is refused.
    pub attestation_root_sha256: Hash32,
    /// Sorted by pcr0, strictly (no duplicates).
    pub entries: Vec<Pcr0Allowed>,
}

/// Why bytes are not a valid [`Pcr0AllowListV2`].
#[derive(Debug)]
pub enum Pcr0AllowListError {
    /// Not JSON, a missing or unknown field, a wrong type, or a §1 number/duplicate-key violation.
    Parse(crate::canonical::CanonicalError),
    /// `v` is not 2.
    Version(u16),
    /// The named hash is not 64 lowercase hex characters.
    BadHash(&'static str),
    /// Entry `i`'s pcr0 is not 96 lowercase hex characters.
    BadPcr0(usize),
    /// Entries are not strictly sorted by pcr0 (out of order or duplicated).
    Unsorted,
    /// The bytes are not the canonical form of the list they parse to.
    NotCanonical,
}

impl std::fmt::Display for Pcr0AllowListError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "pcr0 allow-list v2: {e:?}"),
            Self::Version(v) => write!(f, "pcr0 allow-list v2: v is {v}, not 2"),
            Self::BadHash(n) => write!(f, "pcr0 allow-list v2: {n} is not 64 lowercase hex"),
            Self::BadPcr0(i) => {
                write!(
                    f,
                    "pcr0 allow-list v2: entry {i} pcr0 is not 96 lowercase hex"
                )
            }
            Self::Unsorted => write!(f, "pcr0 allow-list v2: entries not strictly sorted by pcr0"),
            Self::NotCanonical => write!(f, "pcr0 allow-list v2: bytes are not canonical"),
        }
    }
}

impl std::error::Error for Pcr0AllowListError {}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// FORMATS §31.5: the one rule set for reading a v2 allow-list (pb-ledger's port mirrors it). Refuses a
/// missing or unknown field, `v != 2`, a malformed log id / head hash / root, a malformed pcr0, entries
/// not strictly sorted by pcr0, and bytes that are not the list's canonical form.
pub fn parse_pcr0_allow_list_v2(bytes: &[u8]) -> Result<Pcr0AllowListV2, Pcr0AllowListError> {
    let l: Pcr0AllowListV2 =
        crate::canonical::from_slice_checked(bytes).map_err(Pcr0AllowListError::Parse)?;
    if l.v != PCR0_ALLOW_LIST_V2 {
        return Err(Pcr0AllowListError::Version(l.v));
    }
    for (name, h) in [
        ("log_id", &l.log_id),
        ("log_head_hash", &l.log_head_hash),
        ("attestation_root_sha256", &l.attestation_root_sha256),
    ] {
        if !h.is_valid() {
            return Err(Pcr0AllowListError::BadHash(name));
        }
    }
    if let Some(i) = l.entries.iter().position(|e| !lower_hex(&e.pcr0, 96)) {
        return Err(Pcr0AllowListError::BadPcr0(i));
    }
    if !l.entries.windows(2).all(|w| w[0].pcr0 < w[1].pcr0) {
        return Err(Pcr0AllowListError::Unsorted);
    }
    match crate::canonical::canonical_bytes(&l) {
        Ok(c) if c == bytes => Ok(l),
        Ok(_) => Err(Pcr0AllowListError::NotCanonical),
        Err(e) => Err(Pcr0AllowListError::Parse(e)),
    }
}

/// `build-<log>.json` written by the reproducible build (CI) and read by `caphub verify rebuild` and
/// the release tooling (contracts-v0.24, FORMATS §46.3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BuildManifest {
    pub v: u16,
    pub image: String,
    /// `prod` (staging + production log) or `dev`.
    pub log: String,
    /// Git commit (40 hex) the build was made from.
    pub commit: String,
    pub trust_root_sha256: Hash32,
    pub input_fingerprint: Hash32,
    pub docker_image_id: String,
    pub pcrs: Pcrs,
    /// Build tools with their pinned versions and digests, sorted by name.
    pub tools: Vec<BuildTool>,
    /// SHA-256 of the committed `release/box-config.<log>.json` baked into the image (contracts-v0.29, FORMATS §71.18).
    pub box_config_sha256: Hash32,
    /// Every mode A rule-book key ARN, oldest first; the last is the encrypt key (FORMATS §71.17).
    /// Check with [`check_mode_a_kms_arns`].
    pub rulebook_mode_a_kms_arns: Vec<String>,
}

/// `release/historic-certs.<log>.json` (contracts-v0.29, FORMATS §71.19, §71.21): certificates covering a keys
/// host that `caphub verify cert` treats as known. Written only by the release tool.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HistoricCerts {
    pub v: u16,
    /// `prod` or `dev`, as in [`BuildManifest::log`].
    pub log: String,
    /// SHA-256 of each certificate's DER: sorted, unique, lowercase hex.
    pub cert_sha256: Vec<Hash32>,
}

/// One activated box version's attestation, archived at `attestations/<pcr0>.json` in the release-log bucket
/// (FORMATS §71.95): public-read, create-only. `document` is the only authority; the rest is checked against it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ArchivedAttestation {
    /// Always 1.
    pub v: u16,
    /// The release log's id.
    pub log_id: Hash32,
    /// 96 lowercase hex characters; equals the object key's pcr0 and the document's PCR0.
    pub pcr0: String,
    /// The Activation entry naming this pcr0 in the verified log.
    pub activation_seq: u64,
    /// The exact COSE_Sign1 attestation document bytes, as the box served them.
    pub document: B64u,
    /// SHA-256 of the decoded `document` bytes.
    pub document_sha256: Hash32,
    /// Informational only, never verified.
    pub captured_at: UnixMillis,
    /// Informational only ("activation" or "backfill pb-ledger §19.5"); at most 64 printable ASCII characters.
    pub captured_by: String,
}

/// True for a commercial-partition KMS **key** ARN `arn:aws:kms:<region>:<12 digits>:key/<id>` (FORMATS §71.18).
/// Aliases, other partitions and uppercase key ids are refused (one spelling per key, so string compares
/// are exact); `mrk-` multi-region ids pass.
pub fn is_kms_key_arn(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("arn:aws:kms:") else {
        return false;
    };
    let mut parts = rest.splitn(3, ':');
    let (Some(region), Some(account), Some(resource)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Some(id) = resource.strip_prefix("key/") else {
        return false;
    };
    !region.is_empty()
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && account.len() == 12
        && account.bytes().all(|b| b.is_ascii_digit())
        && !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Why a mode A key list is refused (FORMATS §71.17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModeAListError {
    Empty,
    NotAKeyArn(String),
    Duplicate(String),
    /// The previously activated release's list is not a prefix of the new one.
    DoesNotExtend,
}

/// Checks a mode A rule-book key list (FORMATS §71.17): non-empty, key ARNs only, no duplicates, and, when
/// `previous` is given (the last activated release's list), `previous` is a prefix of `list`.
pub fn check_mode_a_kms_arns(
    list: &[String],
    previous: Option<&[String]>,
) -> Result<(), ModeAListError> {
    if list.is_empty() {
        return Err(ModeAListError::Empty);
    }
    let mut seen = std::collections::BTreeSet::new();
    for arn in list {
        if !is_kms_key_arn(arn) {
            return Err(ModeAListError::NotAKeyArn(arn.clone()));
        }
        if !seen.insert(arn.as_str()) {
            return Err(ModeAListError::Duplicate(arn.clone()));
        }
    }
    if let Some(prev) = previous {
        if !list.starts_with(prev) {
            return Err(ModeAListError::DoesNotExtend);
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BuildTool {
    pub name: String,
    pub version: String,
    pub sha256: Hash32,
}
