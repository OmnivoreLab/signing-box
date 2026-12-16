//! Release-log validation (SPEC "Release flow"; FORMATS.md §3, §7, §13.1, §13.9–13.10, §18.2–18.5,
//! §19.2, §24). The one implementation shared by the box (box-freshness), the watcher and
//! `caphub verify`. No I/O: callers list S3 object versions and hand each key over as a
//! `StoredEntry`.
//!
//! §24, nothing anyone can write stops the log:
//! - Objects live at `entries/<k:012>.json`, k = 1, 2, 3, … dense. A reader walks k upward and
//!   reaches the end of the log at the first key with no versions.
//! - `seq` counts VALID entries only. An object applies only if it is ≤ 1 MiB, parses, is
//!   canonical, has `v == 1` and entry 1's `log_id`, `seq == last valid + 1`,
//!   `prev_hash == SHA-256(last valid stored bytes)`, threshold signatures for its kind under the
//!   key set in force, and its kind rules hold. Anything else is a no-op + alarm; a validly signed
//!   entry that equivocates (next seq with a wrong prev_hash, or a used seq with other content) is
//!   a high-severity `equivocation` alarm and still a no-op: first written wins.
//! - Entry 1 is the first object, in key order, whose stored-bytes hash is the trust root.
//! - The oldest version of a key is the object; extra versions and delete markers only alarm.
//! - A reader stops at the next entry in the chain when it is signed by 2 engineers or 2 managers in
//!   force but this build cannot read it (`Pause::ReaderTooOld`): it is genuine, and everything after it
//!   chains onto it, so skipping it could hide an off switch. Junk cannot cause this.
//! - Otherwise the only way a reader does not move forward is a transient pause: an object that cannot be
//!   fetched (or fails its checksum) and caller errors. Pauses never latch.
//!
//! The 14 days for a normal activation count from S3's stored time of the `release` entry, never
//! from `created_at`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use pb_formats::canonical::{canonical_bytes, from_slice_checked};
use pb_formats::common::{Exchange, Hash32, UnixMillis, FORMAT_VERSION};
use pb_formats::integration::{BadIntegration, Integration};
use pb_formats::releaselog::{
    BoxMain, EntryBody, EntrySignature, ImageRef, KeySetMember, LogEntry, Pcr0AllowList,
    Pcr0AllowListV2, Pcr0Allowed, Pcrs, Role, SigAlg, SwitchScope, PCR0_ALLOW_LIST_V2,
};
use serde::{Deserialize, Serialize};

pub mod sig;

pub const FOURTEEN_DAYS_MS: i64 = 14 * 24 * 60 * 60 * 1000;
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// Objects above this size are unparseable no-ops (§18.5).
pub const MAX_OBJECT_BYTES: usize = 1 << 20;
/// Alarms kept in full in the report; the total is always counted (bounds memory under a junk flood).
pub const MAX_ALARMS_KEPT: usize = 256;
/// Applied `break_glass` entries kept in full in [`LogReport::break_glass`] (newest last); every one is counted in
/// [`LogReport::break_glass_total`].
pub const MAX_BREAK_GLASS_KEPT: usize = 256;
/// `dev_passed` entries kept for [`LogReport::dev_gate`] (newest last). Older ones are dropped, so a
/// dropped one can only make the gate refuse.
pub const MAX_DEV_PASSED_KEPT: usize = 256;

/// One release-log key as S3's version listing reports it.
#[derive(Clone, Debug)]
pub struct StoredEntry {
    /// S3 key, `entries/<k:012>.json`.
    pub key: String,
    /// S3's stored time (LastModified) of the OLDEST version, Unix ms. Authoritative for the 14 days.
    pub stored_at: UnixMillis,
    /// Object versions under this key. 0 = no object (end of the log); more than 1 = alarm.
    pub versions: u32,
    /// Delete markers under this key: ignored, alarm (§24.4).
    pub delete_markers: u32,
    /// The OLDEST version's bytes exactly as fetched (with checksum mode on), or why they could
    /// not be used: a stored checksum that does not match the bytes, or a failed read, is `Err` (a
    /// transient pause). A MISSING or composite checksum is not an error: give the bytes and set
    /// `full_object_checksum = false` (a deterministic no-op, §34.1).
    pub bytes: Result<Vec<u8>, String>,
    /// The OLDEST version's stored metadata has a full-object `x-amz-checksum-sha256` (and the
    /// fetched bytes matched it). False (none, or a multipart composite checksum) = a deterministic
    /// no-op + alarm, the same for every reader (§34.1). A mismatch is `bytes: Err` (a pause).
    pub full_object_checksum: bool,
}

/// The reader cannot move forward. Never latches: push the same key again later (`ReaderTooOld` gives the
/// same answer every time; only a newer build reads on).
#[derive(Clone, Debug, thiserror::Error, PartialEq)]
pub enum Pause {
    #[error("cannot fetch {key}: {reason}")]
    Unfetchable { key: String, reason: String },
    #[error("{key} is not the next key to read ({expected})")]
    WrongKey { key: String, expected: String },
    #[error("{key} is listed more than once by the caller")]
    DuplicateListing { key: String },
    /// The next entry in the chain is genuine but newer than this build: it carries valid signatures of 2
    /// engineers or 2 managers in force over its exact bytes, and does not parse here. Not fresh, nothing
    /// after it is read: update this program.
    #[error("reader too old: {key} (seq {seq}) is validly signed but this build cannot read it: {reason}")]
    ReaderTooOld {
        key: String,
        seq: u64,
        reason: String,
    },
}

/// Why an object is a no-op.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Invalid {
    #[error("before entry 1 (its hash is not the trust root)")]
    BeforeGenesis,
    #[error("matches the trust root but is not a valid entry 1: {reason}")]
    BadGenesis { reason: String },
    #[error("not parseable as a release-log entry: {msg}")]
    Unparseable { msg: String },
    #[error("not in canonical form (extra fields, whitespace or key order)")]
    NonCanonical,
    #[error("object larger than 1 MiB")]
    TooLarge,
    #[error("no full-object x-amz-checksum-sha256 in the object's metadata")]
    MissingChecksum,
    #[error("unknown format version {v}")]
    UnknownVersion { v: u16 },
    #[error("log_id is not this log's")]
    ForeignLog,
    #[error("seq {found} is not the next valid seq {expected}")]
    SeqNotNext { found: u64, expected: u64 },
    #[error("prev_hash is not the hash of the last valid entry")]
    PrevHashMismatch,
    #[error("key set is malformed: {reason}")]
    BadKeySet { reason: String },
    #[error("signer {signer} is not in the key set in force")]
    UnknownSigner { signer: String },
    #[error("signer {signer} signed more than once")]
    RepeatedSigner { signer: String },
    #[error("bad signature by {signer}")]
    BadSignature { signer: String },
    #[error("the watcher's off-only key may sign off_switch only")]
    WatcherKeyMisuse,
    #[error("not enough signatures ({rule})")]
    Threshold { rule: &'static str },
    #[error("release_seq {release_seq} is not an earlier valid release entry")]
    NoSuchRelease { release_seq: u64 },
    #[error("activation of release {release_seq} without staging_passed")]
    StagingMissing { release_seq: u64 },
    #[error("activation only {elapsed_ms} ms after the release was stored (14 days required)")]
    TooEarly { elapsed_ms: i64 },
    #[error("fast-lane activation without a reason")]
    FastLaneNoReason,
    #[error("release has no PCRs, malformed PCRs or all-zero PCRs")]
    BadPcrs,
    #[error("activation pcr0 does not equal the release's pcr0")]
    Pcr0Mismatch,
    #[error("malformed switch scope")]
    BadScope,
    /// FORMATS §71.161: all green, no skips, and the suite provably ran.
    #[error("dev_passed is not all green (passed {passed}, failed {failed}, skipped {skipped}, not_run {not_run})")]
    DevNotAllGreen {
        passed: u64,
        failed: u64,
        skipped: u64,
        not_run: u64,
    },
    #[error("malformed dev_passed: {reason}")]
    BadDevPassed { reason: &'static str },
    #[error("integration refused: {reason}")]
    BadIntegration { reason: String },
    #[error("no valid integration entry at seq {integration_seq}")]
    NoSuchIntegration { integration_seq: u64 },
    #[error("integration {integration_seq} is older than {newest}, which was activated: going back needs the fast lane or a new entry")]
    OlderIntegration { integration_seq: u64, newest: u64 },
    #[error("void_entry refused: {reason}")]
    BadVoidEntry { reason: &'static str },
    #[error("malformed release: box_config_sha256 / box_main must be well-formed, come together, and only on a box release (§71.186/187)")]
    BadReleaseBoxFields,
    #[error("box release at seq {seq} lacks box_config_sha256 and box_main past this log's ceiling seq {ceiling} (§71.205)")]
    BoxFieldsMissing { seq: u64, ceiling: u64 },
    #[error("box_main lists the capdev-only feature dev-log on a log that is not the capdev log (§71.197)")]
    DevLogOffCapdev,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AlarmKind {
    /// The object took no effect.
    Ignored { reason: Invalid },
    /// HIGH SEVERITY: a validly signed entry for an existing position with other content, or the
    /// next seq with a wrong prev_hash, carrying valid signatures of at least 2 distinct keys
    /// (§69.6). People investigate. Still a no-op (first written wins).
    Equivocation { seq: u64, what: &'static str },
    /// The same fork signed by only one key (a 1-signer kind such as `off_switch`, §69.6): a
    /// normal alarm, grouped per signing key (only the first per signer is kept in `alarms`; the
    /// report counts all). Still a no-op.
    SingleSignerFork {
        seq: u64,
        what: &'static str,
        signer: String,
        /// SHA-256 of the signing public key: forks are grouped by this (§69.6 "per signing key"),
        /// whatever member id(s) the key is listed under.
        key_id: Hash32,
    },
    /// An entry signed by enough keys for its kind but refused on its content (too early, no
    /// staging, PCR0 mismatch, …), FORMATS §71.20/§71.22. `first` is true for the first entry with
    /// this signing input (what the signatures cover): the signers' own act. Later entries with
    /// the same signing input, however signed or encoded, are replays any uploader can make.
    /// Still a no-op.
    SignedRefused {
        reason: Invalid,
        signing_hash: Hash32,
        first: bool,
    },
    /// The next entry in the chain does not parse here but carries valid signatures of keys in force,
    /// fewer than `Pause::ReaderTooOld` needs (or of the wrong roles): never junk, since only a key holder can
    /// make it. Either a newer format of a 1-signer kind, or a misused key: update this program, or
    /// investigate. Still a no-op: one key must not be able to stop every reader.
    UnreadableSigned { seq: u64, reason: Invalid },
    /// Delete markers on a key (ignored, §24.4).
    DeleteMarkers { count: u32 },
    /// More than one version under a key; the oldest is the object (§24.4).
    ExtraVersions { count: u32 },
    /// A valid `server_enroll` or `server_revoke` that changed nothing in the enrolled set
    /// (FORMATS §71.26). The entry still counts in the log (seq numbering is unchanged); only its
    /// effect on enrolment is refused.
    EnrolRefused {
        seq: u64,
        server_id: String,
        reason: EnrolRefusal,
    },
}

/// Why a `server_enroll` / `server_revoke` had no effect on the enrolled set (FORMATS §71.26).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "why", rename_all = "snake_case")]
pub enum EnrolRefusal {
    /// Not a DNS label `[a-z][a-z0-9-]{0,62}` without a trailing `-` (it becomes
    /// `<server_id>.pb.internal`).
    BadServerId,
    /// `ip` is not an IP address in canonical text form (`std::net::IpAddr` round trip), or is an
    /// IPv4-mapped IPv6 address (enrol an IPv4 server by its IPv4 address).
    BadIp,
    /// `public_key` is not the DER SubjectPublicKeyInfo of a valid uncompressed P-256 point.
    BadPublicKey,
    /// The server is already enrolled: revoke it first (re-keying = `server_revoke`, then a new
    /// `server_enroll`).
    AlreadyEnrolled,
    /// Another enrolled server already has this key.
    KeyInUse { by: String },
    /// `server_revoke` of a server that is not enrolled.
    NotEnrolled,
}

/// Something watchers alarm on.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Alarm {
    /// The S3 key number k.
    pub key: u64,
    /// SHA-256 of the object's stored bytes, when there is one.
    pub stored_hash: Option<Hash32>,
    #[serde(flatten)]
    pub kind: AlarmKind,
}

impl Alarm {
    pub fn high_severity(&self) -> bool {
        matches!(self.kind, AlarmKind::Equivocation { .. })
    }
}

impl std::fmt::Display for Alarm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let k = &self.key;
        match &self.kind {
            AlarmKind::Ignored { reason } => write!(f, "key {k} ignored: {reason}"),
            AlarmKind::Equivocation { seq, what } => {
                write!(f, "EQUIVOCATION at key {k} (seq {seq}): {what}")
            }
            AlarmKind::SingleSignerFork {
                seq,
                what,
                signer,
                key_id,
            } => {
                write!(
                    f,
                    "key {k} (seq {seq}): {what}, signed by one key ({signer}, key {})",
                    key_id.0
                )
            }
            AlarmKind::SignedRefused { reason, first, .. } => {
                let which = if *first { "signed" } else { "replayed signed" };
                write!(f, "key {k}: {which} entry refused: {reason}")
            }
            AlarmKind::UnreadableSigned { seq, reason } => {
                write!(
                    f,
                    "key {k} (seq {seq}): signed by a key in force but this build cannot read it: {reason}"
                )
            }
            AlarmKind::DeleteMarkers { count } => {
                write!(f, "key {k}: {count} delete marker(s) ignored")
            }
            AlarmKind::ExtraVersions { count } => {
                write!(f, "key {k}: {count} versions, the oldest counts")
            }
            AlarmKind::EnrolRefused {
                seq,
                server_id,
                reason,
            } => {
                write!(
                    f,
                    "key {k} (seq {seq}): enrolment of {server_id} unchanged: {reason:?}"
                )
            }
        }
    }
}

/// What reading one key did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The object is the next valid entry.
    Applied,
    /// The object took no effect (see the alarms).
    Ignored,
    /// The key has no versions: the end of the log. The reader is caught up (fresh).
    EndOfLog,
}

/// Result of one push.
#[derive(Clone, Debug, PartialEq)]
pub struct Pushed {
    pub outcome: Outcome,
    /// Alarms raised by this key (also kept, bounded, in the report).
    pub alarms: Vec<Alarm>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Activation {
    pub seq: u64,
    pub release_seq: u64,
    pub pcr0: String,
    /// PCR0-2 of the activated release (FORMATS §10 compares all three).
    pub pcrs: Pcrs,
    pub fast_lane: bool,
    pub stored_at: UnixMillis,
}

/// An activated integration of one exchange.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct IntegrationInForce {
    /// The activation entry.
    pub seq: u64,
    pub integration_seq: u64,
    pub fast_lane: bool,
    /// The activation's visible time.
    pub stored_at: UnixMillis,
    pub integration: Box<Integration>,
}

/// The newest of an exchange's activated integrations that counts for every fund at `now`: activated normally, or by
/// the fast lane 14 days ago, as for a release.
fn for_everybody(activated: &[IntegrationInForce], now: Option<UnixMillis>) -> Option<usize> {
    activated.iter().rposition(|a| {
        !a.fast_lane || now.is_some_and(|n| n >= a.stored_at.saturating_add(FOURTEEN_DAYS_MS))
    })
}

/// The integration in force for a fund, from one exchange's list in [`LogReport::integrations`]. A fund that accepts
/// the fast lane gets the newest. Any other gets the newest that counts for everybody, made stricter by each younger
/// fast-lane one (`Integration::stricter`): what they take away is gone at once, what they add waits 14 days. None
/// when there is none yet, or nothing is left. `now` is the store's time, read after the request arrived; None when
/// it is not known. `seq` and `integration_seq` in the answer are the newest activation's.
pub fn integration_for(
    activated: &[IntegrationInForce],
    accept_fast_lane: bool,
    now: Option<UnixMillis>,
) -> Option<IntegrationInForce> {
    let newest = activated.last()?;
    if accept_fast_lane {
        return Some(newest.clone());
    }
    let (base, younger) = activated[for_everybody(activated, now)?..].split_first()?;
    let mut integration = (*base.integration).clone();
    for y in younger {
        integration = integration.stricter(&y.integration)?;
    }
    Some(IntegrationInForce {
        integration: Box::new(integration),
        ..newest.clone()
    })
}

/// The longest reason a `void_entry` may carry.
pub const MAX_VOID_REASON: usize = 1024;

/// What the log says at the last valid entry.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct LogReport {
    pub log_id: Hash32,
    /// seq of the last valid entry.
    pub head_seq: u64,
    /// SHA-256 of the last valid entry's stored bytes (the next entry's prev_hash).
    pub head_hash: Hash32,
    /// Keys read so far (valid or not).
    pub keys_read: u64,
    pub key_set_version: u64,
    pub activations: Vec<Activation>,
    /// The activated integrations of each exchange that may still be in force for someone, oldest first: the last
    /// is the newest activation; see [`integration_for`].
    pub integrations: BTreeMap<Exchange, Vec<IntegrationInForce>>,
    /// Off switches in force (an `on_switch` with an equal scope clears one).
    pub switched_off: Vec<SwitchScope>,
    /// The most recent MAX_ALARMS_KEPT alarms in full.
    pub alarms: Vec<Alarm>,
    pub alarms_total: u64,
    pub equivocations_total: u64,
    /// The first high-severity equivocation, kept however many alarms follow (§69.6).
    pub first_equivocation: Option<Alarm>,
    /// Single-signer forks per signing key (SHA-256 of the public key, hex; §69.6).
    pub single_signer_forks: BTreeMap<String, u64>,
    /// First occurrences of signed-but-refused entries (§71.20; replays are not counted here).
    pub signed_refused_first: u64,
    /// Keys under entries/ that are not entry keys (verify_log only).
    pub stray_keys: Vec<String>,
    /// Entry keys after the end of the log, i.e. after the first key with no versions (verify_log).
    pub beyond_end: Vec<String>,
    /// True if the reader reached the end of the log and is not paused.
    pub fresh: bool,
    /// pcr0 -> visible time (§36: latest S3 stored time up to its key) of its effective BoxVersion off_switch (the first one not later
    /// reversed by an on_switch, §34.3).
    pub box_versions_off: BTreeMap<String, UnixMillis>,
    /// pcr0 -> visible-time periods `[from, to)` in which the version was activated and not
    /// switched off (§69.8: box-file signatures count only for objects stored inside one);
    /// `to` is None while the period is still open.
    pub box_version_periods: BTreeMap<String, Vec<(UnixMillis, Option<UnixMillis>)>>,
    /// server_id -> its enrolment in force (FORMATS §71.26): what OpenBao may issue certificates
    /// for (pb-enroll). A `server_revoke` removes it.
    pub enrolled_servers: BTreeMap<String, EnrolledServer>,
    /// The newest [`MAX_BREAK_GLASS_KEPT`] applied `break_glass` entries, oldest first (report only; the door alarms on
    /// those naming it, §71.24).
    pub break_glass: Vec<BreakGlassSeen>,
    /// Every applied `break_glass` entry, including those no longer kept in [`LogReport::break_glass`].
    pub break_glass_total: u64,
    /// Valid releases by seq (for [`LogReport::dev_gate`]).
    pub releases: BTreeMap<u64, ReleaseSeen>,
    /// Applied `dev_passed` entries, oldest first (FORMATS §71.161): only the newest per (source,
    /// image set), at most [`MAX_DEV_PASSED_KEPT`].
    pub dev_passed: Vec<DevPassedSeen>,
    /// seq of the first key set that registered a dev runner (Kd), kept even if Kd is later removed
    /// (FORMATS §71.161). An installer requires [`LogReport::dev_gate`] for every activation after it: before
    /// it no dev_passed could exist in this log, and a log that never registers Kd (prod) never requires it.
    pub dev_runner_since: Option<u64>,
    /// seq of the newest applied off_switch with scope All.
    pub last_off_all: Option<u64>,
    /// pcr0 -> seq of the newest applied BoxVersion off_switch naming it.
    pub last_off_box_version: BTreeMap<String, u64>,
}

/// An applied, validly signed `break_glass` entry (report only; nothing in the log acts on it). Its text fields are
/// signed content: anything that prints them must pass them through alarm text cleaning first.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct BreakGlassSeen {
    /// seq of the `break_glass` entry.
    pub seq: u64,
    /// Exactly as signed, cut to [`MAX_ALARM_TEXT`] characters.
    pub server_id: String,
    pub minutes: u32,
    /// Cleaned like alarm text: control and invisible characters dropped, at most [`MAX_ALARM_TEXT`].
    pub reason: String,
    /// Visible time (§36), as for [`Activation::stored_at`].
    pub stored_at: UnixMillis,
}

/// One enrolled server (FORMATS §71.26), checked when its `server_enroll` applied.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct EnrolledServer {
    /// seq of the `server_enroll` entry.
    pub seq: u64,
    /// Canonical text form.
    pub ip: std::net::IpAddr,
    /// DER SubjectPublicKeyInfo of the server's mTLS key (P-256, 91 bytes).
    pub spki_der: Vec<u8>,
    /// Visible time (§36) of the `server_enroll` entry.
    pub enrolled_at: UnixMillis,
}

/// DER prefix of a P-256 SubjectPublicKeyInfo (id-ecPublicKey, prime256v1, BIT STRING of 66
/// bytes) up to the uncompressed point.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// `server_id` rule of FORMATS §71.26: one DNS label (it becomes `<server_id>.pb.internal`).
pub fn server_id_ok(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_lowercase()
        && b[b.len() - 1] != b'-'
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// The SPKI is exactly a P-256 key whose uncompressed point is on the curve.
pub fn p256_spki_ok(der: &[u8]) -> bool {
    der.len() == 91
        && der[..26] == P256_SPKI_PREFIX
        && der[26] == 0x04
        && aws_lc_rs::signature::ParsedPublicKey::new(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1,
            &der[26..],
        )
        .is_ok()
}

impl LogReport {
    /// FORMATS §31: box versions pb-ledger may accept. A PCR0 is allowed while a valid activation
    /// names it and no unreversed BoxVersion off_switch covers it. Entries sorted by pcr0, each
    /// with its latest activation seq.
    pub fn pcr0_allow_list(&self) -> Pcr0AllowList {
        Pcr0AllowList {
            v: FORMAT_VERSION,
            log_id: self.log_id.clone(),
            log_seq: self.head_seq,
            log_head_hash: self.head_hash.clone(),
            entries: self.pcr0_allowed(),
        }
    }

    /// FORMATS §31.5: the v2 list, the same entries as [`Self::pcr0_allow_list`] bound to an attestation
    /// root. The caller passes the root (the activated release's signed box config pins it, or the AWS
    /// Nitro root when it pins none); the log does not carry it.
    pub fn pcr0_allow_list_v2(&self, attestation_root_sha256: Hash32) -> Pcr0AllowListV2 {
        Pcr0AllowListV2 {
            v: PCR0_ALLOW_LIST_V2,
            log_id: self.log_id.clone(),
            log_seq: self.head_seq,
            log_head_hash: self.head_hash.clone(),
            attestation_root_sha256,
            entries: self.pcr0_allowed(),
        }
    }

    fn pcr0_allowed(&self) -> Vec<Pcr0Allowed> {
        let mut latest: BTreeMap<&str, u64> = BTreeMap::new();
        for a in &self.activations {
            let s = latest.entry(a.pcr0.as_str()).or_insert(a.seq);
            *s = (*s).max(a.seq);
        }
        latest
            .into_iter()
            .filter(|(p, _)| !self.box_versions_off.contains_key(*p))
            .map(|(p, s)| Pcr0Allowed {
                pcr0: p.to_string(),
                activation_seq: s,
            })
            .collect()
    }

    /// FORMATS §71.205 + §71.160 l.2135: the box the door rolls back to if the newest activated
    /// version `new_pcr0` fails. That is the newest OTHER activated version not switched off, as its newest
    /// activation. `Ok(None)`: there is none, either because the old versions were retired by a
    /// signed BoxVersion off_switch or because none was ever activated. `Ok(Some(seq))` is that
    /// activation, whose release signs its box config. A target whose release signs no
    /// `box_config_sha256` is refused: the door would not install it, so the switch would have no
    /// rollback. The release gate (release-next.sh, SWITCH) and verify call this one rule.
    pub fn rollback_target(&self, new_pcr0: &str) -> Result<Option<u64>, RollbackRefusal> {
        let on = |p: &str| !self.box_versions_off.contains_key(p);
        if !(self.activations.iter().any(|a| a.pcr0 == new_pcr0) && on(new_pcr0)) {
            return Err(RollbackRefusal::NotActivated {
                pcr0: new_pcr0.to_string(),
            });
        }
        let Some(prev) = self
            .activations
            .iter()
            .rev()
            .find(|a| a.pcr0 != new_pcr0 && on(&a.pcr0))
        else {
            return Ok(None);
        };
        match self
            .releases
            .get(&prev.release_seq)
            .and_then(|r| r.box_config_sha256.as_ref())
        {
            Some(_) => Ok(Some(prev.seq)),
            None => Err(RollbackRefusal::UnsignedConfig {
                pcr0: prev.pcr0.clone(),
                activation_seq: prev.seq,
                release_seq: prev.release_seq,
            }),
        }
    }

    /// FORMATS §71.161: may this log's release `release_seq` run in staging? Both the signers'
    /// release command (before signing `run_staging`) and staging's installer (before running)
    /// call this on the staging log. Returns the seq of the admitting `dev_passed`.
    ///
    /// A `dev_passed` admits the release when its `source_sha256` equals the release's and (the
    /// newest such entry counts):
    /// - pre-`box_main` entry: its images equal the release's images minus the stand-in ones
    ///   ([`PRE_DEV13_SKIPPED_IMAGES`]), as a set;
    /// - `box_main` entry (§71.186/187): every non-box image is digest-exact, and for a box release the
    ///   box-main matches under [`BOX_MAIN_RULE`] (each env's box image differs by its baked config,
    ///   which the release signs as `box_config_sha256`). A box release without those fields is
    ///   refused once `box_main` entries exist for its source.
    ///
    /// It is
    /// refused if, after it by log position, an off_switch with scope All, or BoxVersion naming
    /// the release's pcr0, was applied (as §71.108 c; a later on_switch does not undo that: dev
    /// must pass again).
    pub fn dev_gate(&self, release_seq: u64) -> Result<u64, DevGateRefusal> {
        let rel = self
            .releases
            .get(&release_seq)
            .ok_or(DevGateRefusal::NoSuchRelease { release_seq })?;
        if !box_image_ok(rel.pcr0.is_some(), &rel.images) {
            return Err(DevGateRefusal::BoxImage);
        }
        let is_box = rel.images.iter().any(|i| i.name == BOX_IMAGE_NAME);
        // `box_main` (§71.186/187): a box release must carry its signed config hash and box-main.
        if is_box && (rel.box_main.is_some() != rel.box_config_sha256.is_some()) {
            return Err(DevGateRefusal::BoxFields);
        }
        let same_source: Vec<&DevPassedSeen> = self
            .dev_passed
            .iter()
            .filter(|d| d.source_sha256 == rel.source_sha256)
            .collect();
        if same_source.is_empty() {
            return Err(DevGateRefusal::Missing);
        }
        // Once `box_main` dev_passed entries exist, a box release without the `box_main` fields is never
        // admitted (no quiet fallback to the stand-in comparison).
        if is_box && rel.box_main.is_none() && same_source.iter().any(|d| d.v2) {
            return Err(DevGateRefusal::BoxFields);
        }
        // pre-`box_main`: the release's images minus the stand-ins equal dev's, as a set.
        let want_v1: BTreeSet<_> = image_set(&rel.images)
            .into_iter()
            .filter(|(n, _, _)| !is_standin(n))
            .collect();
        // `box_main`: every non-box image digest-exact; the box by box-main (BOX_MAIN_RULE), since each
        // env's box image differs by its baked config (§71.186).
        let non_box = |imgs: &[ImageRef]| -> BTreeSet<(String, String, String)> {
            image_set(imgs)
                .into_iter()
                .filter(|(n, _, _)| *n != BOX_IMAGE_NAME)
                .map(|(n, d, i)| (n.to_string(), d.to_string(), i.to_string()))
                .collect()
        };
        if rel.box_main.as_ref().is_some_and(has_standin_feature) {
            return Err(DevGateRefusal::StandinFeature);
        }
        let want_v2 = non_box(&rel.images);
        let mut box_main_differs = false;
        let dev = same_source
            .into_iter()
            .rev()
            .find(|d| {
                if !d.v2 {
                    return rel.box_main.is_none() && image_set(&d.images) == want_v1;
                }
                if non_box(&d.images) != want_v2 {
                    return false;
                }
                match (&rel.box_main, &d.box_main) {
                    (None, None) => !is_box,
                    (Some(r), Some(dm)) => {
                        let ok = box_main_matches(BOX_MAIN_RULE, r, dm);
                        box_main_differs |= !ok;
                        ok
                    }
                    _ => false,
                }
            })
            .ok_or(if box_main_differs {
                DevGateRefusal::BoxMainMismatch
            } else {
                DevGateRefusal::ImageMismatch
            })?;
        let off_box = rel
            .pcr0
            .as_ref()
            .and_then(|p| self.last_off_box_version.get(p).copied());
        if let Some(off_seq) = [self.last_off_all, off_box]
            .into_iter()
            .flatten()
            .filter(|o| *o > dev.seq)
            .max()
        {
            return Err(DevGateRefusal::OffSwitchAfter {
                dev_seq: dev.seq,
                off_seq,
            });
        }
        Ok(dev.seq)
    }

    /// FORMATS §69.8 (refines §34.3): a box file signed by box version `pcr0` counts only if its
    /// S3 LastModified falls inside a period in which that version was activated and not switched
    /// off (visible times, §36): not before the first activation, and not during any off period,
    /// even one later reversed by an on_switch. A never-activated version's files never count.
    pub fn box_file_counts(&self, pcr0: &str, file_stored_at: UnixMillis) -> bool {
        self.box_version_periods.get(pcr0).is_some_and(|periods| {
            periods
                .iter()
                .any(|(from, to)| *from <= file_stored_at && to.is_none_or(|t| file_stored_at < t))
        })
    }
}

struct ReleaseInfo {
    pcrs: Option<Pcrs>,
    stored_at: UnixMillis,
    source_sha256: Hash32,
    images: Vec<ImageRef>,
    box_config_sha256: Option<Hash32>,
    box_main: Option<BoxMain>,
}

/// An applied `dev_passed` (FORMATS §71.161), kept for [`LogReport::dev_gate`].
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct DevPassedSeen {
    pub seq: u64,
    pub source_sha256: Hash32,
    pub images: Vec<ImageRef>,
    pub suite_sha256: Hash32,
    /// `box_main` entries only (§71.187); `None` = a pre-`box_main` entry (stand-ins left out of `images`).
    pub box_main: Option<BoxMain>,
    /// A `box_main` entry (§71.187): no stand-in fields, `images` = all.
    pub v2: bool,
}

/// A valid `release`, as [`LogReport::dev_gate`] compares it.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct ReleaseSeen {
    pub source_sha256: Hash32,
    pub images: Vec<ImageRef>,
    pub pcr0: Option<String>,
    /// §71.187, box Releases from `box_main` on.
    pub box_config_sha256: Option<Hash32>,
    /// §71.186, box Releases from `box_main` on.
    pub box_main: Option<BoxMain>,
}

/// How dev_gate compares the box-main binary of a staging Release with the one dev tested
/// (§71.186). ONE switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoxMainRule {
    /// The same executable: equal sha256, arch, build inputs and features (§71.186 as written).
    SameBinary,
    /// Arch ruling (1) + the 2026-12-12 rule ("no stand-in code in any component; every
    /// env runs identical code, the box differs only by arch"): one source and one build definition
    /// built for two arch targets. Equal arch-independent `inputs_sha256` (commit, Cargo.lock,
    /// resolved features, build definition) AND an identical `features` list; sha256 and arch may
    /// differ. `source_sha256` equality is checked by dev_gate for every release anyway.
    SameSourceTwoArch,
}

/// The rule in force. Change only with a FORMATS line.
pub const BOX_MAIN_RULE: BoxMainRule = BoxMainRule::SameSourceTwoArch;

/// §71.186: does the Release's box-main match the one dev tested, under `rule`? Never when either
/// side names a stand-in feature (user rule: no stand-in code in any build).
pub fn box_main_matches(rule: BoxMainRule, release: &BoxMain, dev: &BoxMain) -> bool {
    if has_standin_feature(release) || has_standin_feature(dev) {
        return false;
    }
    match rule {
        BoxMainRule::SameBinary => release == dev,
        BoxMainRule::SameSourceTwoArch => {
            release.inputs_sha256 == dev.inputs_sha256 && release.features == dev.features
        }
    }
}

/// A feature name that betrays stand-in code (any case).
pub fn has_standin_feature(b: &BoxMain) -> bool {
    b.features
        .iter()
        .any(|f| f.to_ascii_lowercase().contains("standin"))
}

/// Shape of a `BoxMain`: hashes valid; arch a non-empty target triple without spaces; features
/// sorted, unique, each a cargo feature name (1..=64 of [A-Za-z0-9_-]), at most 64 of them.
fn box_main_ok(b: &BoxMain) -> bool {
    let name_ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    };
    b.sha256.is_valid()
        && b.inputs_sha256.is_valid()
        && !b.arch.is_empty()
        && b.arch.len() <= 64
        && b.arch
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b'.')
        && b.features.len() <= 64
        && b.features.iter().all(|f| name_ok(f))
        && b.features.windows(2).all(|w| w[0] < w[1])
}

/// Why [`LogReport::rollback_target`] refuses a SWITCH (FORMATS §71.205 with §71.160 l.2135).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RollbackRefusal {
    #[error("the box version switched to ({pcr0}) is not activated")]
    NotActivated { pcr0: String },
    #[error("the rollback target {pcr0} (activation {activation_seq}, release {release_seq}) signs no box_config_sha256: sign a field-bearing rollback Release for it, or retire it with a BoxVersion off_switch")]
    UnsignedConfig {
        pcr0: String,
        activation_seq: u64,
        release_seq: u64,
    },
}

/// Why [`LogReport::dev_gate`] refuses to run a release in staging (FORMATS §71.161).
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum DevGateRefusal {
    #[error("release_seq {release_seq} is not a valid release entry")]
    NoSuchRelease { release_seq: u64 },
    #[error("release stand-in images malformed: PCRs need exactly one `box`, no PCRs allow none, at most one `pb-box-client`")]
    BoxImage,
    #[error("no dev_passed for this release's source_sha256")]
    Missing,
    #[error("dev_passed for this source tested other images")]
    ImageMismatch,
    #[error("off switch at seq {off_seq} after dev_passed at seq {dev_seq}")]
    OffSwitchAfter { dev_seq: u64, off_seq: u64 },
    #[error("box release without box_config_sha256 and box_main, or a non-box release carrying them (§71.186/187)")]
    BoxFields,
    #[error("dev_passed for this source tested another box-main build (§71.186)")]
    BoxMainMismatch,
    #[error("box-main names a stand-in cargo feature: no stand-in code ships in any build (user rule 2026-12-12)")]
    StandinFeature,
}

/// The image named exactly this in `Release.images` is the box (FORMATS §71.162).
pub const BOX_IMAGE_NAME: &str = "box";

/// PRE-`box_main` only (§71.164, kept so already-signed entries still replay; `box_main` entries compare
/// every image): the images a pre-`box_main` dev_passed left out of the comparison (the box and its
/// verifier sidecar). A fixed list, never taken from the entry, so Kd cannot widen it.
pub const PRE_DEV13_SKIPPED_IMAGES: [&str; 2] = [BOX_IMAGE_NAME, "pb-box-client"];

fn is_standin(name: &str) -> bool {
    PRE_DEV13_SKIPPED_IMAGES.contains(&name)
}

/// §71.162: a release with PCRs names exactly one image `box`, and one without PCRs names none (the
/// stand-in exception is for a measured box; an unmeasured `box` would skip the comparison
/// untested). At most one `pb-box-client`. Enforced where entries are
/// created ([`check_release_box_image`]) and in [`LogReport::dev_gate`], never in replay: as a
/// log-validity rule it would retroactively drop earlier box releases written without one and
/// shift every later seq.
fn box_image_ok(has_pcrs: bool, images: &[ImageRef]) -> bool {
    let count = |n: &str| images.iter().filter(|i| i.name == n).count();
    count(BOX_IMAGE_NAME) == usize::from(has_pcrs) && count("pb-box-client") <= 1
}

/// Why the release tool refuses a box configuration (FORMATS §71.185/187; user rule + FINAL box
/// design 2026-12-12: no stand-in code in any build; the box differs between envs by config VALUES
/// only, so every env's config has the same shape and dev differs only in roots, accounts, buckets).
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum BoxConfigRefusal {
    #[error("box config is not a JSON object")]
    NotAnObject,
    #[error("box config has a `standin` key at {path}: no stand-in settings exist in any build")]
    StandinKey { path: String },
    #[error("box config release_log_trust_root_sha256 must equal the log's trust root {trust_root} (got {got:?})")]
    WrongLogRoot {
        trust_root: String,
        got: Option<String>,
    },
    #[error("box config `attestation` must be {{\"root_pem\": <one PEM certificate>}} and nothing else: {why}")]
    AttestationShape { why: String },
    #[error("box config attestation.root_pem is not the AWS Nitro root, and the log is not the capdev log")]
    AttestationRootOffCapdev,
    #[error("box config {path} is not a vsock route ({{\"kind\":\"vsock\",\"port\":N}}, no `addr`): {why}")]
    NotVsock { path: String, why: String },
    #[error("box config sets aws.extra_ca_pem, which no longer exists")]
    ExtraCa,
    #[error("box config {path} = {value} is not an Amazon endpoint (*.amazonaws.com)")]
    NonAmazonEndpoint { path: String, value: String },
    #[error("box config aws.roots_pem must be one PEM bundle of certificates: {why}")]
    AwsRootsShape { why: String },
    #[error("box config aws.roots_pem is not exactly Amazon Root CA 1-4, and the log is not the capdev log")]
    AwsRootsOffCapdev,
    #[error(
        "box config pins a capdev-only root ({root}) at {path}, and the log is not the capdev log"
    )]
    CapdevRootOffCapdev { root: String, path: String },
}

/// FORMATS §71.197: no staging/prod build holds a capdev constant. The capdev release-log root exists
/// in a binary only with the `dev-log` feature, as the build input `CAPHUB_BOX_DEV_LOG_ROOT`
/// (release/trust-root.capdev.sha256; the build fails without it). Without the feature this crate
/// knows capdev roots only by these fingerprints, SHA-256 of their 64-hex text, which identify a
/// capdev root without containing one: the capdev release-log root, then ops' capdev attestation
/// root CA (DER SHA-256).
pub const CAPDEV_ROOT_FINGERPRINTS: [&str; 2] = [
    "b0a005d1917905aa34d202e38e3388dbf9c28f1779bedb33346a8cf63dbc3aae",
    "c6a3c513d4d5a1bd5dc90ae41b8e9ab0d0e650eddb79501835762bed522306d6",
];

/// Is `hex` (64 hex, any case) one of the capdev-only roots?
pub fn is_capdev_root(hex: &str) -> bool {
    hex.len() == 64
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && CAPDEV_ROOT_FINGERPRINTS
            .contains(&Hash32::of(hex.to_ascii_lowercase().as_bytes()).0.as_str())
}

#[cfg(feature = "dev-log")]
const DEV_LOG_ROOT: &str = env!("CAPHUB_BOX_DEV_LOG_ROOT");
#[cfg(feature = "dev-log")]
const _: () = {
    let b = DEV_LOG_ROOT.as_bytes();
    assert!(
        b.len() == 64,
        "CAPHUB_BOX_DEV_LOG_ROOT must be 64 lowercase hex (release/trust-root.capdev.sha256)"
    );
    let mut i = 0;
    while i < 64 {
        assert!(
            b[i].is_ascii_digit() || (b[i] >= b'a' && b[i] <= b'f'),
            "CAPHUB_BOX_DEV_LOG_ROOT must be 64 lowercase hex (release/trust-root.capdev.sha256)"
        );
        i += 1;
    }
};

/// Is `trust_root` the capdev log this `dev-log` build was made for? Always false without the
/// feature; with it, only the build input root, and only if that is the capdev release-log root (a
/// `dev-log` build pointed at any other log's root gets no capdev treatment).
pub fn is_dev_log(trust_root: &Hash32) -> bool {
    #[cfg(feature = "dev-log")]
    {
        trust_root.0 == DEV_LOG_ROOT
            && Hash32::of(DEV_LOG_ROOT.as_bytes()).0 == CAPDEV_ROOT_FINGERPRINTS[0]
    }
    #[cfg(not(feature = "dev-log"))]
    {
        let _ = trust_root;
        false
    }
}

/// Staging's release-log trust root: the committed `release/trust-root.dev.sha256`.
pub const STAGING_TRUST_ROOT: &str =
    "f1402fc97f2adecbdf446f69bb8ccf0ec60003acd2c45a2d70732ae51b0f59b9";

/// FORMATS §71.205: staging's log is complete at seq 44 with box entries written before
/// `box_config_sha256`/`box_main` existed (l.2441).
pub const STAGING_BOX_FIELDS_CEILING: u64 = 44;

/// FORMATS §71.205: the capdev log's head when `box_main` came in (seq 24, head a2dd3478…, read 2026-12-12 from a
/// trust-root-verified mirror).
pub const CAPDEV_BOX_FIELDS_CEILING: u64 = 24;

/// FORMATS §71.205: the last seq of a log at which a box release may lack `box_config_sha256` and
/// `box_main`. Past it every reader refuses such a release. Pinned per log by its trust root, never
/// a setting; every other log (prod, any new log) is 0, so the fields are always required there.
pub fn box_fields_ceiling(trust_root: &Hash32) -> u64 {
    if trust_root.0 == STAGING_TRUST_ROOT {
        STAGING_BOX_FIELDS_CEILING
    } else if is_dev_log(trust_root) {
        CAPDEV_BOX_FIELDS_CEILING
    } else {
        0
    }
}

/// SHA-256 of the DER of the AWS Nitro Enclaves root certificate (AWS_NitroEnclaves_Root-G1).
pub const AWS_NITRO_ROOT_DER_SHA256: &str =
    "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";

/// SHA-256 of the DER of Amazon Root CA 1, 2, 3 and 4 (box-main's roots/amazon-root-ca-1-4.pem):
/// the exact TLS root set a staging/prod box config's `aws.roots_pem` must carry.
pub const AMAZON_ROOT_CA_1_4_DER_SHA256: [&str; 4] = [
    "8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e",
    "1ba5b2aa8c65401a82960118f80bec4f62304d83cec4713a19c39c011ea46db4",
    "18ce6cfe7bf14e60b2e347b8dfe868cb31d02ebb3ada271569f50343b46db3a4",
    "e35d28419ed02025cfa69038cd623962458da5c695fbdea3c22b0bfb25897092",
];

/// Create-time check for `sign pin box-config` and `sign draft release --box-config`: ONE rule
/// shared by the release tool and verify (names: box, FINAL design 2026-12-12).
///
/// On EVERY log (capdev included; each a permanent negative test) it refuses: a key named `standin`
/// anywhere; `release_log_trust_root_sha256` other than `trust_root`; an `attestation` that is not
/// exactly `{"root_pem": <one PEM certificate>}`; a `listeners.<name>`, `outbound[].via` or `exchange_proxy` whose
/// kind is not `vsock` or that has an `addr` (the TCP form); `aws.extra_ca_pem`; an `aws.*_host`
/// that is not `*.amazonaws.com`; an `aws.roots_pem` that is missing or not a PEM bundle of
/// certificates. Off the capdev log ([`is_dev_log`]) it also refuses: a capdev-only root
/// ([`is_capdev_root`]) anywhere; `attestation.root_pem` other than the AWS Nitro root; and
/// `aws.roots_pem` whose certificate set is not exactly Amazon Root CA 1-4.
pub fn box_config_refusal(trust_root: &Hash32, config_json: &[u8]) -> Result<(), BoxConfigRefusal> {
    use serde_json::Value;
    let v: Value =
        serde_json::from_slice(config_json).map_err(|_| BoxConfigRefusal::NotAnObject)?;
    let obj = v.as_object().ok_or(BoxConfigRefusal::NotAnObject)?;
    let capdev = is_dev_log(trust_root);
    walk_box_config(&v, "$", capdev)?;
    // log binding
    let got = obj
        .get("release_log_trust_root_sha256")
        .and_then(|s| s.as_str());
    if got != Some(trust_root.0.as_str()) {
        return Err(BoxConfigRefusal::WrongLogRoot {
            trust_root: trust_root.0.clone(),
            got: got.map(str::to_string),
        });
    }
    // attestation: {root_pem} only
    let shape = |why: &str| BoxConfigRefusal::AttestationShape { why: why.into() };
    let att = obj
        .get("attestation")
        .ok_or_else(|| shape("missing"))?
        .as_object()
        .ok_or_else(|| shape("not an object"))?;
    if let Some(k) = att.keys().find(|k| *k != "root_pem") {
        return Err(shape(&format!("unexpected key `{k}`")));
    }
    let root_pem = att
        .get("root_pem")
        .ok_or_else(|| shape("root_pem missing"))?
        .as_str()
        .ok_or_else(|| shape("root_pem is not a string"))?;
    let att_root = match pem_certificates(root_pem).as_deref() {
        Some([der]) => Hash32::of(der).0,
        _ => return Err(shape("root_pem is not exactly one PEM certificate")),
    };
    if !capdev && att_root != AWS_NITRO_ROOT_DER_SHA256 {
        return Err(BoxConfigRefusal::AttestationRootOffCapdev);
    }
    // listeners and outbound routes: vsock only
    let vsock = |path: String, r: Option<&Value>| -> Result<(), BoxConfigRefusal> {
        let nv = |why: &str| BoxConfigRefusal::NotVsock {
            path: path.clone(),
            why: why.into(),
        };
        let r = r
            .and_then(|r| r.as_object())
            .ok_or_else(|| nv("not an object"))?;
        if r.get("kind").and_then(|k| k.as_str()) != Some("vsock") {
            return Err(nv("kind is not \"vsock\""));
        }
        if r.contains_key("addr") {
            return Err(nv("has an `addr` (TCP form)"));
        }
        Ok(())
    };
    if let Some(ls) = obj.get("listeners") {
        let ls = ls.as_object().ok_or(BoxConfigRefusal::NotVsock {
            path: "$.listeners".into(),
            why: "not an object".into(),
        })?;
        for (name, l) in ls {
            vsock(format!("$.listeners.{name}"), Some(l))?;
        }
    }
    if let Some(out) = obj.get("outbound") {
        let out = out.as_array().ok_or(BoxConfigRefusal::NotVsock {
            path: "$.outbound".into(),
            why: "not an array".into(),
        })?;
        for (i, o) in out.iter().enumerate() {
            vsock(format!("$.outbound[{i}].via"), o.get("via"))?;
        }
    }
    if let Some(p) = obj.get("exchange_proxy") {
        vsock("$.exchange_proxy".into(), Some(p))?;
    }
    // aws: no extra CA, Amazon hosts, the TLS root set
    let roots_shape = |why: &str| BoxConfigRefusal::AwsRootsShape { why: why.into() };
    let aws = obj
        .get("aws")
        .and_then(|a| a.as_object())
        .ok_or_else(|| roots_shape("no `aws` object"))?;
    if aws.contains_key("extra_ca_pem") {
        return Err(BoxConfigRefusal::ExtraCa);
    }
    for (k, x) in aws.iter().filter(|(k, _)| k.ends_with("_host")) {
        let h = x.as_str().unwrap_or("");
        let amazon = h.len() > ".amazonaws.com".len()
            && h.ends_with(".amazonaws.com")
            && !h.starts_with('.')
            && !h.contains("..")
            && h.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-');
        if !amazon {
            return Err(BoxConfigRefusal::NonAmazonEndpoint {
                path: format!("$.aws.{k}"),
                value: x.to_string(),
            });
        }
    }
    let bundle = aws
        .get("roots_pem")
        .ok_or_else(|| roots_shape("roots_pem missing"))?
        .as_str()
        .ok_or_else(|| roots_shape("roots_pem is not a string"))?;
    let ders = pem_certificates(bundle)
        .filter(|d| !d.is_empty())
        .ok_or_else(|| roots_shape("not a bundle of PEM certificates"))?;
    if !capdev {
        let got: BTreeSet<String> = ders.iter().map(|d| Hash32::of(d).0).collect();
        let want: BTreeSet<String> = AMAZON_ROOT_CA_1_4_DER_SHA256
            .iter()
            .map(|s| s.to_string())
            .collect();
        if got != want || ders.len() != want.len() {
            return Err(BoxConfigRefusal::AwsRootsOffCapdev);
        }
    }
    Ok(())
}

/// Every log: a key named `standin` anywhere. Off capdev: a capdev-only root anywhere.
fn walk_box_config(
    v: &serde_json::Value,
    path: &str,
    capdev: bool,
) -> Result<(), BoxConfigRefusal> {
    let pinned = |s: &str| {
        if capdev {
            return None;
        }
        // Every 64-character hex window, any case (a root embedded in a longer string included).
        s.as_bytes()
            .windows(64)
            .filter(|w| w.iter().all(u8::is_ascii_hexdigit))
            .filter_map(|w| std::str::from_utf8(w).ok())
            .find(|w| is_capdev_root(w))
            .map(str::to_ascii_lowercase)
    };
    let hit = |r: String, p: String| BoxConfigRefusal::CapdevRootOffCapdev { root: r, path: p };
    match v {
        serde_json::Value::String(s) => pinned(s).map_or(Ok(()), |r| Err(hit(r, path.into()))),
        serde_json::Value::Array(a) => a
            .iter()
            .enumerate()
            .try_for_each(|(i, x)| walk_box_config(x, &format!("{path}[{i}]"), capdev)),
        serde_json::Value::Object(o) => o.iter().try_for_each(|(k, x)| {
            let p = format!("{path}.{k}");
            if k.eq_ignore_ascii_case("standin") {
                return Err(BoxConfigRefusal::StandinKey { path: p });
            }
            match pinned(k) {
                Some(r) => Err(hit(r, p)),
                None => walk_box_config(x, &p, capdev),
            }
        }),
        _ => Ok(()),
    }
}

/// The DERs of a PEM bundle made only of `CERTIFICATE` blocks (strict standard base64, padding
/// required; whitespace only between and around blocks). None for anything else.
fn pem_certificates(pem: &str) -> Option<Vec<Vec<u8>>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut rest = pem.trim();
    let mut out = Vec::new();
    while !rest.is_empty() {
        let after = rest.strip_prefix(BEGIN)?;
        let end = after.find(END)?;
        let body = &after[..end];
        if body.contains("-----") {
            return None;
        }
        out.push(b64_strict(body)?);
        rest = after[end + END.len()..].trim_start();
    }
    Some(out)
}

fn b64_strict(body: &str) -> Option<Vec<u8>> {
    let b64: Vec<u8> = body.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    if b64.is_empty() || !b64.len().is_multiple_of(4) {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let n = b64.len() / 4;
    let mut out = Vec::with_capacity(n * 3);
    for (i, q) in b64.chunks(4).enumerate() {
        let pad = q.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && i + 1 != n) {
            return None;
        }
        let mut acc = 0u32;
        for &c in &q[..4 - pad] {
            acc = (acc << 6) | val(c)?;
        }
        acc <<= 6 * pad as u32;
        let bytes = [(acc >> 16) as u8, (acc >> 8) as u8, acc as u8];
        out.extend_from_slice(&bytes[..3 - pad]);
    }
    Some(out)
}

/// Create-time check for the release command: refuse to sign a `release` whose stand-in images
/// break [`box_image_ok`] (§71.162). Any other entry kind passes.
///
/// From `box_main` on (§71.186/187) every NEW `release` is also checked here: a box release carries
/// `box_config_sha256` and a well-formed `box_main`, and a non-box release carries neither. Old
/// entries are never re-checked by this (replay accepts their absence).
pub fn check_release_box_image(body: &EntryBody) -> Result<(), DevGateRefusal> {
    match body {
        EntryBody::Release { pcrs, images, .. } if !box_image_ok(pcrs.is_some(), images) => {
            Err(DevGateRefusal::BoxImage)
        }
        EntryBody::Release {
            images,
            box_config_sha256,
            box_main,
            ..
        } => {
            if box_main.as_ref().is_some_and(has_standin_feature) {
                return Err(DevGateRefusal::StandinFeature);
            }
            let is_box = images.iter().any(|i| i.name == BOX_IMAGE_NAME);
            let ok = if is_box {
                box_config_sha256.as_ref().is_some_and(|h| h.is_valid())
                    && box_main.as_ref().is_some_and(box_main_ok)
            } else {
                box_config_sha256.is_none() && box_main.is_none()
            };
            if ok {
                Ok(())
            } else {
                Err(DevGateRefusal::BoxFields)
            }
        }
        _ => Ok(()),
    }
}

fn image_set(images: &[ImageRef]) -> BTreeSet<(&str, &str, &str)> {
    images
        .iter()
        .map(|i| {
            (
                i.name.as_str(),
                i.digest.as_str(),
                i.inputs_sha256.0.as_str(),
            )
        })
        .collect()
}

struct State {
    log_id: Hash32,
    /// FORMATS §71.205: [`box_fields_ceiling`] of the trust root this log was read under.
    box_fields_ceiling: u64,
    /// FORMATS §71.197: [`is_dev_log`] of that trust root.
    dev_log: bool,
    members: Vec<KeySetMember>,
    /// (first seq it governs, members): every key set, for §34.2.
    key_sets: Vec<(u64, Vec<KeySetMember>)>,
    /// pcr0 -> visible time (§36) of its effective BoxVersion off_switch (§34.3).
    box_off: BTreeMap<String, UnixMillis>,
    /// pcr0 -> visible-time periods [from, to) during which the version was activated and not
    /// switched off (§69.8); `to` is None while still open.
    box_periods: BTreeMap<String, Vec<(UnixMillis, Option<UnixMillis>)>>,
    /// Signing inputs of entries signed enough but refused on content (§71.22).
    signed_refused_seen: HashMap<Hash32, Invalid>,
    set_version: u64,
    /// Stored-bytes hash of every valid entry, index seq - 1.
    valid_hashes: Vec<Hash32>,
    /// SHA-256 of each valid entry's signing bytes (signatures cleared), index seq - 1: "same
    /// content" for equivocation ignores signature order or extra signatures.
    valid_signing: Vec<Hash32>,
    releases: BTreeMap<u64, ReleaseInfo>,
    staging_passed: BTreeSet<u64>,
    dev_passed: Vec<DevPassedSeen>,
    /// A `box_main` dev_passed (with box_main) was applied: pre-`box_main` ones are refused after it (§71.187).
    dev_passed_v2_seen: bool,
    activations: Vec<Activation>,
    /// seq -> (visible time, integration) of every valid integration entry.
    integration_entries: BTreeMap<u64, (UnixMillis, Box<Integration>)>,
    integrations: BTreeMap<Exchange, Vec<IntegrationInForce>>,
    /// Stored-bytes hashes of the objects after entry 1 that did not apply (those too large excepted: not every
    /// reader has their bytes). Readers with the same head have the same set, whatever they could parse.
    not_applied: HashSet<[u8; 32]>,
    switched_off: Vec<SwitchScope>,
    /// seq of the first key set (entry 1 included) that registered a dev runner (Kd); never cleared.
    dev_runner_since: Option<u64>,
    /// Newest All / BoxVersion off_switch seqs (§71.161: refused when one follows the dev_passed).
    last_off_all: Option<u64>,
    last_off_box: BTreeMap<String, u64>,
    /// Every applied on_switch with its seq (FORMATS §27.2: stops clear by log position).
    on_switches: Vec<(SwitchScope, u64)>,
    /// Enrolled servers (FORMATS §71.26).
    servers: BTreeMap<String, EnrolledServer>,
    /// Set by `apply` when a valid enrol/revoke entry changed nothing; drained into an alarm.
    enrol_refused: Option<(u64, String, EnrolRefusal)>,
    /// Applied `break_glass` entries (bounded) and their count (report only).
    break_glass: VecDeque<BreakGlassSeen>,
    break_glass_total: u64,
}

/// S3 key for key number k.
pub fn entry_key(k: u64) -> String {
    format!("entries/{k:012}.json")
}

/// Key number k, if the key has exactly the `entries/<12 digits>.json` shape and k ≥ 1.
pub fn key_number(key: &str) -> Option<u64> {
    let n = key.strip_prefix("entries/")?.strip_suffix(".json")?;
    if n.len() != 12 || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Keys are numbered from 1: key 0 is never an entry key.
    n.parse().ok().filter(|&s| s >= 1)
}

/// Longest error text kept in an alarm. Parser errors quote the object, so they are cut and
/// stripped of control characters (bounded memory, nothing hostile reaches a terminal).
pub const MAX_ALARM_TEXT: usize = 200;

fn alarm_text(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !invisible_format(*c))
        .take(MAX_ALARM_TEXT)
        .collect()
}

/// Unicode format characters that reorder or hide text on screen (bidi overrides and isolates,
/// zero-width characters, BOM, soft hyphen, interlinear annotation, line/paragraph separators,
/// tag characters).
fn invisible_format(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}'
        | '\u{2028}' | '\u{2029}' | '\u{E0000}'..='\u{E007F}')
}

/// Parses stored bytes. The bytes must be exactly the entry's canonical encoding
/// (`canonical(parse(bytes)) == bytes`, §24.2), so nothing is dropped or reinterpreted.
pub fn parse_entry(bytes: &[u8]) -> Result<LogEntry, Invalid> {
    if bytes.len() > MAX_OBJECT_BYTES {
        return Err(Invalid::TooLarge);
    }
    // The one parse of log objects (contracts-v0.27, FORMATS §1, §62.5): integers beyond
    // ±(2^53−1), floats and duplicate keys at any depth are refused here, before the typed parse,
    // so values read from the verified log (seq, activation_seq, ...) need no later range check.
    let entry: LogEntry = from_slice_checked(bytes).map_err(|e| Invalid::Unparseable {
        msg: alarm_text(&e.to_string()),
    })?;
    match canonical_bytes(&entry) {
        Ok(c) if c == bytes => Ok(entry),
        _ => Err(Invalid::NonCanonical),
    }
}

fn is_pcr(s: &str) -> bool {
    s.len() == 96
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// PCRs usable for activation: all three well-formed and none all zeros (debug-mode enclave).
fn pcrs_ok(p: &Pcrs) -> bool {
    [&p.pcr0, &p.pcr1, &p.pcr2]
        .iter()
        .all(|s| is_pcr(s) && !s.bytes().all(|b| b == b'0'))
}

/// Ed25519 keys must be canonically encoded points of large order (§18.2): a small-order key
/// (e.g. the identity) verifies forged signatures.
fn ed25519_key_ok(pk: &[u8]) -> bool {
    let Ok(c) = curve25519_dalek::edwards::CompressedEdwardsY::from_slice(pk) else {
        return false;
    };
    match c.decompress() {
        Some(p) => p.is_torsion_free() && !p.is_small_order() && p.compress().as_bytes() == pk,
        None => false,
    }
}

/// Key-set shape (§13.10, §18.2): unique non-empty ids; raw keys of exact length; at least 2
/// engineers and 2 managers; a key is shared only by one engineer id and one manager id, never
/// reused for staging_runner / watcher_off and never twice in one role.
fn check_key_set(members: &[KeySetMember]) -> Result<(), Invalid> {
    let bad = |reason: String| Err(Invalid::BadKeySet { reason });
    let mut ids = HashSet::new();
    let mut roles_by_key: BTreeMap<Vec<u8>, Vec<Role>> = BTreeMap::new();
    for m in members {
        if m.id.is_empty() || !ids.insert(m.id.as_str()) {
            return bad(format!(
                "empty or repeated member id {:?}",
                alarm_text(&m.id)
            ));
        }
        // Raw keys only, exact length: aws-lc-rs also accepts DER, and two encodings of one key
        // must never count as two signers.
        let want = match m.alg {
            SigAlg::MlDsa65 => ML_DSA_65_PUBLIC_KEY_LEN,
            SigAlg::Ed25519 => ED25519_PUBLIC_KEY_LEN,
        };
        let pk = match m.public_key.decode() {
            Ok(k) if k.len() == want => k,
            _ => {
                return bad(format!(
                    "member {} public key is not a raw {:?} key",
                    alarm_text(&m.id),
                    m.alg
                ))
            }
        };
        if m.alg == SigAlg::Ed25519 && !ed25519_key_ok(&pk) {
            return bad(format!(
                "member {} Ed25519 key is small-order or non-canonical",
                alarm_text(&m.id)
            ));
        }
        roles_by_key.entry(pk).or_default().push(m.role);
    }
    for roles in roles_by_key.values() {
        let ok = match roles.as_slice() {
            [_] => true,
            [a, b] => matches!(
                (a, b),
                (Role::Engineer, Role::Manager) | (Role::Manager, Role::Engineer)
            ),
            _ => false,
        };
        if !ok {
            return bad(format!("a key is shared by {roles:?}; only one engineer id and one manager id may share a key"));
        }
    }
    let count = |r: Role| members.iter().filter(|m| m.role == r).count();
    if count(Role::Engineer) < 2 || count(Role::Manager) < 2 {
        return bad("a key set needs at least 2 engineers and 2 managers".into());
    }
    Ok(())
}

/// Switch scopes must name something that can match (§18.3).
fn check_scope(s: &SwitchScope) -> Result<(), Invalid> {
    let ok = match s {
        SwitchScope::All | SwitchScope::Exchange { .. } => true,
        SwitchScope::Tenant { tenant } => tenant.is_valid(),
        SwitchScope::Account { key_ref } => key_ref.is_valid(),
        SwitchScope::Identity { identity } => identity.is_valid(),
        SwitchScope::BoxVersion { pcr0 } => is_pcr(pcr0),
    };
    if ok {
        Ok(())
    } else {
        Err(Invalid::BadScope)
    }
}

#[derive(Default)]
struct Counts {
    engineer: usize,
    manager: usize,
    staging_runner: usize,
    dev_runner: usize,
    watcher_off: usize,
    /// Distinct public keys that signed, over all roles (§69.6).
    distinct: usize,
    /// The watcher's off key validly signed a kind other than off_switch (§71.20).
    watcher_misuse: bool,
}

/// Verifies every signature on `entry` against `members` and counts, per role, the distinct
/// public keys that signed (§13.10). Any unknown, repeated or invalid signature makes the entry
/// invalid. The watcher's off-only key may appear only on `off_switch`.
fn signer_counts(entry: &LogEntry, members: &[KeySetMember]) -> Result<Counts, Invalid> {
    let msg = entry.signing_bytes().map_err(|_| Invalid::NonCanonical)?;
    let is_off = matches!(entry.body, EntryBody::OffSwitch { .. });
    counts_over(&msg, &entry.signatures, is_off, members)
}

/// `signer_counts` over the signed bytes themselves, so the body need not be understood.
fn counts_over(
    msg: &[u8],
    signatures: &[EntrySignature],
    is_off: bool,
    members: &[KeySetMember],
) -> Result<Counts, Invalid> {
    let mut seen_ids = HashSet::new();
    let mut keys: [HashSet<Vec<u8>>; 5] = Default::default();
    let mut watcher_misuse = false;
    for s in signatures {
        if !seen_ids.insert(s.signer.as_str()) {
            return Err(Invalid::RepeatedSigner {
                signer: alarm_text(&s.signer),
            });
        }
        let m =
            members
                .iter()
                .find(|m| m.id == s.signer)
                .ok_or_else(|| Invalid::UnknownSigner {
                    signer: alarm_text(&s.signer),
                })?;
        // The watcher's off key on another kind is misuse, but only once its signature verifies
        // (below): an unverified "watcher-off" signature anyone can write is a bad signature.
        let misuse = m.role == Role::WatcherOff && !is_off;
        let bad = || Invalid::BadSignature {
            signer: alarm_text(&s.signer),
        };
        if m.alg != s.alg {
            return Err(bad());
        }
        let pk = m.public_key.decode().map_err(|_| bad())?;
        let sg = s.sig.decode().map_err(|_| bad())?;
        if !sig::verify(m.alg, &pk, msg, &sg) {
            return Err(bad());
        }
        if misuse {
            watcher_misuse = true;
            continue;
        }
        let slot = match m.role {
            Role::Engineer => 0,
            Role::Manager => 1,
            Role::StagingRunner => 2,
            Role::WatcherOff => 3,
            Role::DevRunner => 4,
        };
        keys[slot].insert(pk);
    }
    let distinct = keys.iter().flatten().collect::<HashSet<_>>().len();
    Ok(Counts {
        engineer: keys[0].len(),
        manager: keys[1].len(),
        staging_runner: keys[2].len(),
        watcher_off: keys[3].len(),
        dev_runner: keys[4].len(),
        distinct,
        watcher_misuse,
    })
}

/// The part of an entry every version keeps (FROZEN): its place in the chain, the signature list, and
/// the signed bytes, which are the entry's canonical JSON with `signatures` emptied. A new format may
/// change anything else. Other fields are ignored here: they are covered by the signatures.
#[derive(Deserialize)]
struct Envelope {
    log_id: Hash32,
    seq: u64,
    prev_hash: Option<Hash32>,
    signatures: Vec<EntrySignature>,
}

/// Who validly signed `bytes`, whatever its body says, if it is the next entry of this chain: over its exact
/// bytes, under `members`. None when it is not, or when any signature is invalid, unknown or repeated (as for
/// an entry that parses): then it is junk.
fn unread_signers(
    bytes: &[u8],
    log_id: &Hash32,
    next_seq: u64,
    head: &Hash32,
    members: &[KeySetMember],
) -> Option<Counts> {
    let mut raw = from_slice_checked::<serde_json::Value>(bytes).ok()?;
    if canonical_bytes(&raw).ok().as_deref() != Some(bytes) {
        return None;
    }
    // An entry is an object. Serde would also read the envelope from an array, which has no fields to empty below.
    if !raw.is_object() {
        return None;
    }
    let env = Envelope::deserialize(&raw).ok()?;
    // Only the one way of writing signatures down. Anyone can rewrite those of a known entry without changing what
    // was signed: an entry this build does read must not come back as one it cannot.
    if serde_json::to_value(&env.signatures).ok().as_ref() != Some(&raw["signatures"]) {
        return None;
    }
    if env.log_id != *log_id || env.seq != next_seq || env.prev_hash.as_ref() != Some(head) {
        return None;
    }
    let is_off = raw["body"]["kind"] == "off_switch";
    raw["signatures"] = serde_json::Value::Array(Vec::new());
    let msg = canonical_bytes(&raw).ok()?;
    counts_over(&msg, &env.signatures, is_off, members).ok()
}

fn hash_bytes(h: &Hash32) -> Option<[u8; 32]> {
    if !h.is_valid() {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(h.0.as_bytes().chunks_exact(2)) {
        *o = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// Members other than engineers, compared as a set.
fn non_engineers(ms: &[KeySetMember]) -> Vec<String> {
    let mut v: Vec<String> = ms
        .iter()
        .filter(|m| m.role != Role::Engineer)
        .map(|m| format!("{}|{:?}|{:?}|{}", m.id, m.role, m.alg, m.public_key.0))
        .collect();
    v.sort();
    v
}

fn need(ok: bool, rule: &'static str) -> Result<(), Invalid> {
    if ok {
        Ok(())
    } else {
        Err(Invalid::Threshold { rule })
    }
}

impl State {
    /// Opens an activated-and-on period for `pcr0` at `at` unless one is open (§69.8).
    fn open_period(&mut self, pcr0: &str, at: UnixMillis) {
        let p = self.box_periods.entry(pcr0.to_string()).or_default();
        if p.last().is_none_or(|l| l.1.is_some()) {
            p.push((at, None));
        }
    }

    fn release(&self, seq: u64, release_seq: u64) -> Result<&ReleaseInfo, Invalid> {
        if release_seq >= seq {
            return Err(Invalid::NoSuchRelease { release_seq });
        }
        self.releases
            .get(&release_seq)
            .ok_or(Invalid::NoSuchRelease { release_seq })
    }

    /// A release or an integration entry that staging can run and pass.
    fn staged_subject(&self, seq: u64, release_seq: u64) -> Result<(), Invalid> {
        if self.integration_entries.contains_key(&release_seq) {
            return Ok(());
        }
        self.release(seq, release_seq).map(|_| ())
    }

    /// Valid signatures from the key set in force, meeting the §7 threshold for the entry's kind.
    /// Also decides whether a conflicting validly signed entry raises an equivocation alarm (§24.2).
    fn signed_enough(&self, e: &LogEntry) -> Result<(), Invalid> {
        signed_enough_under(&self.members, e)
    }

    /// The key set that governed `seq` (§34.2: equivocation is judged under it).
    fn members_at(&self, seq: u64) -> &[KeySetMember] {
        self.key_sets
            .iter()
            .rev()
            .find(|(from, _)| *from <= seq)
            .map(|(_, m)| m.as_slice())
            .unwrap_or(&self.members)
    }
}

/// Valid signatures from `members` meeting the §7 threshold for the entry's kind.
fn signed_enough_under(members_in_force: &[KeySetMember], e: &LogEntry) -> Result<(), Invalid> {
    {
        let c = signer_counts(e, members_in_force)?;
        let (eng, mgr) = (c.engineer, c.manager);
        let r = match &e.body {
            EntryBody::KeySet { members, .. } => {
                if non_engineers(members) == non_engineers(members_in_force) {
                    need(
                        eng >= 2 || mgr >= 2,
                        "key_set changing engineer keys: 2 engineers or 2 managers",
                    )
                } else {
                    need(mgr >= 2, "key_set reset: 2 managers")
                }
            }
            EntryBody::Release { .. } => need(eng >= 2, "release: 2 engineers"),
            EntryBody::RunStaging { .. } | EntryBody::RunProduction { .. } => {
                need(eng >= 2, "run_staging / run_production: 2 engineers")
            }
            EntryBody::StagingPassed { .. } => {
                need(c.staging_runner >= 1, "staging_passed: the staging runner")
            }
            EntryBody::DevPassed { .. } => {
                need(c.dev_runner >= 1, "dev_passed: the dev runner (Kd)")
            }
            EntryBody::Activation {
                fast_lane: true, ..
            } => need(
                eng >= 2 && mgr >= 2,
                "fast-lane activation: 2 engineers and 2 managers",
            ),
            EntryBody::Activation {
                fast_lane: false, ..
            } => need(mgr >= 2, "activation: 2 managers"),
            EntryBody::WatcherVersion { .. } => need(mgr >= 2, "watcher_version: 2 managers"),
            EntryBody::Integration { .. } => need(eng >= 2, "integration: 2 engineers"),
            EntryBody::IntegrationActivation {
                fast_lane: true, ..
            } => need(
                eng >= 2 && mgr >= 2,
                "fast-lane integration_activation: 2 engineers and 2 managers",
            ),
            EntryBody::IntegrationActivation {
                fast_lane: false, ..
            } => need(mgr >= 2, "integration_activation: 2 managers"),
            EntryBody::VoidEntry { .. } => need(
                eng >= 2 || mgr >= 2,
                "void_entry: 2 engineers or 2 managers",
            ),
            EntryBody::OffSwitch { .. } => need(
                eng >= 1 || mgr >= 1 || c.watcher_off >= 1,
                "off_switch: 1 engineer, 1 manager or the watcher's off key",
            ),
            EntryBody::OnSwitch { .. } => need(eng >= 2, "on_switch: 2 engineers"),
            EntryBody::BreakGlass { .. } => need(eng >= 2, "break_glass: 2 engineers"),
            EntryBody::ServerEnroll { .. } => need(eng >= 2, "server_enroll: 2 engineers"),
            EntryBody::ServerRevoke { .. } => need(eng >= 1, "server_revoke: 1 engineer"),
        };
        r?;
        // Signed enough by the others, and the watcher's off key validly signed too: misuse of
        // that key, the signers' own act (§71.20), not junk.
        if c.watcher_misuse {
            return Err(Invalid::WatcherKeyMisuse);
        }
        Ok(())
    }
}

impl State {
    /// FORMATS §71.26. Called only once the entry is otherwise valid: a refusal changes the
    /// enrolled set, never the log.
    fn enrol(
        &mut self,
        seq: u64,
        server_id: &str,
        ip: &str,
        public_key: &pb_formats::common::B64u,
        stored_at: UnixMillis,
    ) -> Result<(), EnrolRefusal> {
        if !server_id_ok(server_id) {
            return Err(EnrolRefusal::BadServerId);
        }
        let ip_addr: std::net::IpAddr = ip.parse().map_err(|_| EnrolRefusal::BadIp)?;
        // Canonical text only, and an IPv4 server by its IPv4 address: "::ffff:a.b.c.d" would bind
        // the login to a /128 that an IPv4 client never matches.
        let mapped = matches!(ip_addr, std::net::IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
        if ip_addr.to_string() != ip || mapped {
            return Err(EnrolRefusal::BadIp);
        }
        let spki_der = public_key
            .decode()
            .ok()
            .filter(|d| p256_spki_ok(d))
            .ok_or(EnrolRefusal::BadPublicKey)?;
        if self.servers.contains_key(server_id) {
            return Err(EnrolRefusal::AlreadyEnrolled);
        }
        if let Some((by, _)) = self.servers.iter().find(|(_, s)| s.spki_der == spki_der) {
            return Err(EnrolRefusal::KeyInUse { by: by.clone() });
        }
        self.servers.insert(
            server_id.to_string(),
            EnrolledServer {
                seq,
                ip: ip_addr,
                spki_der,
                enrolled_at: stored_at,
            },
        );
        Ok(())
    }

    /// Applies a well-formed entry, or returns why it is a no-op. Checks everything before
    /// changing anything, so a no-op leaves the state untouched.
    fn apply(&mut self, e: &LogEntry, stored_at: UnixMillis) -> Result<(), Invalid> {
        // Only this entry's own refusal may reach push_inner (never one left by an earlier apply).
        self.enrol_refused = None;
        let seq = e.seq;
        self.signed_enough(e)?;
        match &e.body {
            EntryBody::KeySet {
                set_version,
                members,
            } => {
                check_key_set(members)?;
                if Some(*set_version) != self.set_version.checked_add(1) {
                    return Err(Invalid::BadKeySet {
                        reason: format!(
                            "set_version {set_version} does not follow {}",
                            self.set_version
                        ),
                    });
                }
                if self.dev_runner_since.is_none()
                    && members.iter().any(|m| m.role == Role::DevRunner)
                {
                    self.dev_runner_since = Some(seq);
                }
                self.members = members.clone();
                self.set_version = *set_version;
                self.key_sets.push((seq + 1, members.clone()));
            }
            EntryBody::Release {
                pcrs,
                source_sha256,
                images,
                box_config_sha256,
                box_main,
                ..
            } => {
                if let Some(p) = pcrs {
                    if ![&p.pcr0, &p.pcr1, &p.pcr2].iter().all(|s| is_pcr(s)) {
                        return Err(Invalid::BadPcrs);
                    }
                }
                // §71.186/187 fields: when present they must be well-formed and belong to a box
                // release, and they come together. A box release is one with PCRs or a `box` image
                // (the door installs by pcr0). §71.205: past this log's pinned ceiling a box release
                // without them is refused by every reader; at or below it (entries written before
                // the fields existed) absence stays valid.
                let is_box = pcrs.is_some() || images.iter().any(|i| i.name == BOX_IMAGE_NAME);
                let malformed = box_config_sha256.as_ref().is_some_and(|h| !h.is_valid())
                    || box_main.as_ref().is_some_and(|b| !box_main_ok(b))
                    || box_main.as_ref().is_some_and(has_standin_feature)
                    || box_config_sha256.is_some() != box_main.is_some()
                    || (!is_box && (box_main.is_some() || box_config_sha256.is_some()));
                if malformed {
                    return Err(Invalid::BadReleaseBoxFields);
                }
                // §71.197: a staging/prod box is never a dev-log build; only the capdev log may sign one.
                if !self.dev_log
                    && box_main
                        .as_ref()
                        .is_some_and(|b| b.features.iter().any(|f| f == "dev-log"))
                {
                    return Err(Invalid::DevLogOffCapdev);
                }
                if is_box
                    && seq > self.box_fields_ceiling
                    && (box_config_sha256.is_none() || box_main.is_none())
                {
                    return Err(Invalid::BoxFieldsMissing {
                        seq,
                        ceiling: self.box_fields_ceiling,
                    });
                }
                self.releases.insert(
                    seq,
                    ReleaseInfo {
                        pcrs: pcrs.clone(),
                        stored_at,
                        source_sha256: source_sha256.clone(),
                        images: images.clone(),
                        box_config_sha256: box_config_sha256.clone(),
                        box_main: box_main.clone(),
                    },
                );
            }
            EntryBody::DevPassed {
                source_sha256,
                images,
                dev_log_id,
                suite_sha256,
                counts,
                standin_images,
                box_standin_fingerprint,
                box_main,
            } => {
                if counts.passed == 0
                    || counts.failed != 0
                    || counts.skipped != 0
                    || counts.not_run != 0
                {
                    return Err(Invalid::DevNotAllGreen {
                        passed: counts.passed,
                        failed: counts.failed,
                        skipped: counts.skipped,
                        not_run: counts.not_run,
                    });
                }
                let bad = |reason| Err(Invalid::BadDevPassed { reason });
                if ![source_sha256, dev_log_id, suite_sha256]
                    .iter()
                    .all(|h| h.is_valid())
                {
                    return bad("a hash is not 64 lowercase hex");
                }
                // Kd's evidence is about dev's own log, never this one.
                if *dev_log_id == self.log_id {
                    return bad("dev_log_id is this log");
                }
                let mut names = HashSet::new();
                if !images.iter().all(|i| names.insert(i.name.as_str())) {
                    return bad("repeated image name");
                }
                // `box_main` (§71.187) = no stand-in fields: images = ALL (box and pb-box-client
                // included) and box_main names the box-main binary exactly when a box image is
                // listed. Pre-`box_main` entries always carry both stand-in fields.
                let v2 = match (standin_images, box_standin_fingerprint) {
                    (None, None) => true,
                    (Some(_), Some(_)) => false,
                    _ => {
                        return bad(
                            "stand-in fields come together (without box_main) or not at all",
                        )
                    }
                };
                if v2 {
                    let boxes = images.iter().filter(|i| i.name == BOX_IMAGE_NAME).count();
                    match (boxes, box_main) {
                        (0, None) => {}
                        (1, Some(b)) if box_main_ok(b) && !has_standin_feature(b) => {}
                        (1, Some(_)) => return bad("box_main is malformed"),
                        _ => return bad(
                            "a dev_passed without stand-in fields has box_main exactly when it lists one box image",
                        ),
                    }
                    self.dev_passed_v2_seen = true;
                } else {
                    if self.dev_passed_v2_seen {
                        return bad("a dev_passed with stand-in fields after one without");
                    }
                    if box_main.is_some() {
                        return bad("box_main does not go with stand-in fields");
                    }
                    if images.iter().any(|i| is_standin(&i.name)) {
                        return bad("a stand-in image is never in dev_passed.images");
                    }
                    if !standin_images.iter().flatten().all(|i| is_standin(&i.name)) {
                        return bad("standin_images names an image that is not a stand-in");
                    }
                }
                // Only the newest per (source, image set, box-main) can admit (dev_gate takes the
                // newest match), so older equal ones are dropped; and Kd is one software key, so
                // the rest is capped. Dropping the oldest can only refuse, never admit.
                let key = image_set(images);
                self.dev_passed.retain(|d| {
                    d.source_sha256 != *source_sha256
                        || image_set(&d.images) != key
                        || d.box_main != *box_main
                });
                if self.dev_passed.len() == MAX_DEV_PASSED_KEPT {
                    self.dev_passed.remove(0);
                }
                self.dev_passed.push(DevPassedSeen {
                    seq,
                    source_sha256: source_sha256.clone(),
                    images: images.clone(),
                    suite_sha256: suite_sha256.clone(),
                    box_main: box_main.clone(),
                    v2,
                });
            }
            EntryBody::RunStaging { release_seq } => self.staged_subject(seq, *release_seq)?,
            EntryBody::RunProduction { release_seq } => {
                self.release(seq, *release_seq)?;
            }
            EntryBody::StagingPassed { release_seq, .. } => {
                self.staged_subject(seq, *release_seq)?;
                self.staging_passed.insert(*release_seq);
            }
            EntryBody::Activation {
                release_seq,
                pcr0,
                fast_lane,
                reason,
            } => {
                if *fast_lane && reason.as_deref().map(str::trim).unwrap_or("").is_empty() {
                    return Err(Invalid::FastLaneNoReason);
                }
                let rel = self.release(seq, *release_seq)?;
                let pcrs = rel
                    .pcrs
                    .as_ref()
                    .filter(|p| pcrs_ok(p))
                    .ok_or(Invalid::BadPcrs)?;
                if &pcrs.pcr0 != pcr0 {
                    return Err(Invalid::Pcr0Mismatch);
                }
                if !self.staging_passed.contains(release_seq) {
                    return Err(Invalid::StagingMissing {
                        release_seq: *release_seq,
                    });
                }
                let elapsed_ms = stored_at.saturating_sub(rel.stored_at);
                if !*fast_lane && elapsed_ms < FOURTEEN_DAYS_MS {
                    return Err(Invalid::TooEarly { elapsed_ms });
                }
                self.activations.push(Activation {
                    seq,
                    release_seq: *release_seq,
                    pcr0: pcr0.clone(),
                    pcrs: pcrs.clone(),
                    fast_lane: *fast_lane,
                    stored_at,
                });
                if !self.box_off.contains_key(pcr0.as_str()) {
                    self.open_period(pcr0, stored_at);
                }
            }
            EntryBody::Integration { integration } => {
                integration
                    .check()
                    .map_err(|e: BadIntegration| Invalid::BadIntegration {
                        reason: alarm_text(&e.to_string()),
                    })?;
                self.integration_entries
                    .insert(seq, (stored_at, integration.clone()));
            }
            EntryBody::IntegrationActivation {
                integration_seq,
                fast_lane,
                reason,
            } => {
                if *fast_lane && reason.as_deref().map(str::trim).unwrap_or("").is_empty() {
                    return Err(Invalid::FastLaneNoReason);
                }
                let (visible_at, integration) = self
                    .integration_entries
                    .get(integration_seq)
                    .ok_or(Invalid::NoSuchIntegration {
                        integration_seq: *integration_seq,
                    })?;
                if !self.staging_passed.contains(integration_seq) {
                    return Err(Invalid::StagingMissing {
                        release_seq: *integration_seq,
                    });
                }
                let elapsed_ms = stored_at.saturating_sub(*visible_at);
                if !*fast_lane && elapsed_ms < FOURTEEN_DAYS_MS {
                    return Err(Invalid::TooEarly { elapsed_ms });
                }
                // The normal lane takes effect for everybody at once, so it never brings back what a newer one removed.
                let newest = self
                    .integrations
                    .get(&integration.exchange)
                    .and_then(|all| all.iter().map(|a| a.integration_seq).max());
                if let Some(newest) = newest.filter(|n| !*fast_lane && n > integration_seq) {
                    return Err(Invalid::OlderIntegration {
                        integration_seq: *integration_seq,
                        newest,
                    });
                }
                let new = IntegrationInForce {
                    seq,
                    integration_seq: *integration_seq,
                    fast_lane: *fast_lane,
                    stored_at,
                    integration: integration.clone(),
                };
                let all = self.integrations.entry(integration.exchange).or_default();
                // Nothing before the newest that counts for everybody matters to anyone.
                let gone = if *fast_lane {
                    for_everybody(all, Some(stored_at)).unwrap_or(0)
                } else {
                    all.len()
                };
                all.drain(..gone);
                all.push(new);
            }
            EntryBody::VoidEntry {
                stored_sha256,
                reason,
            } => {
                // Judged from the entry and this chain alone, so every reader gives the same answer.
                let bad = |reason| Err(Invalid::BadVoidEntry { reason });
                if !stored_sha256.is_valid() {
                    return bad("stored_sha256 is not 64 lowercase hex");
                }
                // A copy of a valid entry at a later key did not apply, yet its bytes are those of the valid one.
                if self.valid_hashes.contains(stored_sha256) {
                    return bad("it names a valid entry");
                }
                if !hash_bytes(stored_sha256).is_some_and(|h| self.not_applied.contains(&h)) {
                    return bad("it names no object of this log that did not apply");
                }
                if reason.trim().is_empty() || reason.len() > MAX_VOID_REASON {
                    return bad("no reason, or too long");
                }
            }
            EntryBody::WatcherVersion { release_seq } => {
                self.release(seq, *release_seq)?;
            }
            EntryBody::OffSwitch { scope, .. } => {
                check_scope(scope)?;
                if !self.switched_off.contains(scope) {
                    self.switched_off.push(scope.clone());
                }
                match scope {
                    SwitchScope::All => self.last_off_all = Some(seq),
                    SwitchScope::BoxVersion { pcr0 } => {
                        self.last_off_box.insert(pcr0.clone(), seq);
                    }
                    _ => {}
                }
                if let SwitchScope::BoxVersion { pcr0 } = scope {
                    self.box_off.entry(pcr0.clone()).or_insert(stored_at);
                    if let Some(p) = self.box_periods.get_mut(pcr0.as_str()) {
                        if let Some(last) = p.last_mut().filter(|l| l.1.is_none()) {
                            last.1 = Some(stored_at);
                        }
                    }
                }
            }
            EntryBody::OnSwitch { scope } => {
                check_scope(scope)?;
                self.switched_off.retain(|s| s != scope);
                self.on_switches.push((scope.clone(), seq));
                if let SwitchScope::BoxVersion { pcr0 } = scope {
                    self.box_off.remove(pcr0);
                    if self.activations.iter().any(|a| &a.pcr0 == pcr0) {
                        self.open_period(pcr0, stored_at);
                    }
                }
            }
            EntryBody::ServerEnroll {
                server_id,
                ip,
                public_key,
            } => {
                self.enrol_refused = self
                    .enrol(seq, server_id, ip, public_key, stored_at)
                    .err()
                    .map(|r| (seq, server_id.clone(), r));
            }
            EntryBody::ServerRevoke { server_id } => {
                if self.servers.remove(server_id).is_none() {
                    self.enrol_refused = Some((seq, server_id.clone(), EnrolRefusal::NotEnrolled));
                }
            }
            EntryBody::BreakGlass {
                server_id,
                minutes,
                reason,
            } => {
                // Report only (§71.24): recorded for consumers, honoured by nothing here.
                if self.break_glass.len() == MAX_BREAK_GLASS_KEPT {
                    self.break_glass.pop_front();
                }
                self.break_glass.push_back(BreakGlassSeen {
                    seq,
                    // Bounded memory (256 entries x small text): server_id is kept exactly up to
                    // MAX_ALARM_TEXT characters (longer ids never equal a real one); reason is alarm text.
                    server_id: server_id.chars().take(MAX_ALARM_TEXT).collect(),
                    minutes: *minutes,
                    reason: alarm_text(reason),
                    stored_at,
                });
                self.break_glass_total += 1;
            }
        }
        Ok(())
    }
}

/// SHA-256 of an entry's signing bytes (canonical, signatures cleared).
fn signing_hash(e: &LogEntry) -> Hash32 {
    Hash32::of(&e.signing_bytes().unwrap_or_default())
}

/// Checks an object whose hash is the trust root as entry 1 (§13.9, §18.2).
fn genesis(bytes: &[u8]) -> Result<State, Invalid> {
    let bad = |reason: String| Err(Invalid::BadGenesis { reason });
    let e = parse_entry(bytes).map_err(|i| Invalid::BadGenesis {
        reason: i.to_string(),
    })?;
    if e.v != FORMAT_VERSION {
        return bad(format!("format version {}", e.v));
    }
    if e.seq != 1 || e.prev_hash.is_some() {
        return bad("entry 1 must have seq 1 and no prev_hash".into());
    }
    if !e.log_id.is_valid() {
        return bad("log_id is not 64 lowercase hex".into());
    }
    let EntryBody::KeySet {
        set_version,
        members,
    } = &e.body
    else {
        return bad("entry 1 must be a key_set".into());
    };
    check_key_set(members).map_err(|i| Invalid::BadGenesis {
        reason: i.to_string(),
    })?;
    let c = signer_counts(&e, members).map_err(|i| Invalid::BadGenesis {
        reason: i.to_string(),
    })?;
    if c.watcher_misuse {
        return bad(Invalid::WatcherKeyMisuse.to_string());
    }
    if c.manager < 2 {
        return bad("entry 1 needs 2 of its own managers".into());
    }
    Ok(State {
        box_fields_ceiling: 0,
        dev_log: false,
        log_id: e.log_id.clone(),
        key_sets: vec![(1, members.clone())],
        box_off: BTreeMap::new(),
        box_periods: BTreeMap::new(),
        signed_refused_seen: HashMap::new(),
        members: members.clone(),
        set_version: *set_version,
        valid_hashes: vec![Hash32::of(bytes)],
        valid_signing: vec![signing_hash(&e)],
        releases: BTreeMap::new(),
        staging_passed: BTreeSet::new(),
        dev_passed: Vec::new(),
        dev_passed_v2_seen: false,
        activations: Vec::new(),
        integration_entries: BTreeMap::new(),
        integrations: BTreeMap::new(),
        not_applied: HashSet::new(),
        switched_off: Vec::new(),
        last_off_all: None,
        last_off_box: BTreeMap::new(),
        dev_runner_since: members
            .iter()
            .any(|m| m.role == Role::DevRunner)
            .then_some(1),
        on_switches: Vec::new(),
        servers: BTreeMap::new(),
        enrol_refused: None,
        break_glass: VecDeque::new(),
        break_glass_total: 0,
    })
}

/// Incremental reader. The box (box-freshness) keeps one, lists exactly `next_key()` and pushes
/// what it finds; `caphub verify` and the watcher replay a full listing through `verify_log`.
pub struct LogVerifier {
    trust_root: Hash32,
    state: Option<State>,
    /// Next key number to read.
    next_key: u64,
    /// The last push reached the end of the log.
    caught_up: bool,
    /// The last push paused.
    paused: Option<Pause>,
    alarms: VecDeque<Alarm>,
    alarms_total: u64,
    equivocations_total: u64,
    first_equivocation: Option<Alarm>,
    single_signer_forks: BTreeMap<String, u64>,
    signed_refused_first: u64,
    /// Delete markers already alarmed on (key, count): a polled end-of-log key alarms once.
    markers_alarmed: Option<(u64, u32)>,
    /// (seq, stored hash) of each unreadable entry signed by too few keys to stop the reader, oldest first, until a
    /// void_entry names it or a later one. It may be genuine, so what follows it may be unseen: not fresh.
    unsettled: Vec<(u64, Hash32)>,
    /// Latest S3 stored time of any object read so far (see push_inner).
    visible_at: UnixMillis,
}

impl LogVerifier {
    /// `trust_root` is the pinned SHA-256 of entry 1's stored bytes (release/trust-root.sha256).
    pub fn new(trust_root: Hash32) -> Self {
        LogVerifier {
            trust_root,
            state: None,
            next_key: 1,
            caught_up: false,
            paused: None,
            alarms: VecDeque::new(),
            alarms_total: 0,
            equivocations_total: 0,
            first_equivocation: None,
            single_signer_forks: BTreeMap::new(),
            signed_refused_first: 0,
            markers_alarmed: None,
            unsettled: Vec::new(),
            visible_at: UnixMillis::MIN,
        }
    }

    /// The S3 key to list next.
    pub fn next_key(&self) -> String {
        entry_key(self.next_key)
    }

    /// seq and stored-bytes hash of the last valid entry; None before entry 1.
    pub fn head(&self) -> Option<(u64, &Hash32)> {
        self.state.as_ref().map(|s| {
            (
                s.valid_hashes.len() as u64,
                s.valid_hashes.last().expect("entry 1 is always there"),
            )
        })
    }

    pub fn paused(&self) -> Option<&Pause> {
        self.paused.as_ref()
    }

    /// The seq at which an unreadable entry with a valid signature of a key in force (too few to stop the reader)
    /// left the view unsettled. Only a void_entry ends that: its 2 signers name the newest such entry they
    /// know of. Any other entry may have been signed before they saw it, and then says nothing about it. One key can
    /// therefore neither hide an entry nor stop the readers for good.
    pub fn unsettled(&self) -> Option<u64> {
        self.unsettled.first().map(|u| u.0)
    }

    /// (seq, stored hash) of each entry that leaves the view unsettled, oldest first. A void_entry naming the last
    /// one settles it.
    pub fn unsettled_entries(&self) -> &[(u64, Hash32)] {
        &self.unsettled
    }

    /// Entry 1 found, the end of the log reached by the newest push, not paused, and not unsettled. Anything
    /// else means a newer entry (e.g. an off switch) may be unread: act as stopped (§24.8).
    pub fn is_fresh(&self) -> bool {
        self.state.is_some() && self.caught_up && self.paused.is_none() && self.unsettled.is_empty()
    }

    /// FORMATS §27.2: true iff an applied `on_switch` with exactly this scope has seq > `after_seq`
    /// (the release-log seq a stop record carries). False unless fresh.
    pub fn on_switch_after(&self, scope: &SwitchScope, after_seq: u64) -> bool {
        self.is_fresh()
            && self.state.as_ref().is_some_and(|s| {
                s.on_switches
                    .iter()
                    .any(|(sc, seq)| sc == scope && *seq > after_seq)
            })
    }

    /// The integration in force for `exchange` and a fund, by [`integration_for`]'s rule, or None when there is none
    /// or the view is not fresh: then nothing may be sent to that exchange for that fund.
    pub fn integration(
        &self,
        exchange: Exchange,
        accept_fast_lane: bool,
        now: Option<UnixMillis>,
    ) -> Option<IntegrationInForce> {
        if !self.is_fresh() {
            return None;
        }
        integration_for(
            self.state.as_ref()?.integrations.get(&exchange)?,
            accept_fast_lane,
            now,
        )
    }

    /// Off switches in force, or None when not fresh (then the caller must stop everything).
    pub fn switched_off(&self) -> Option<&[SwitchScope]> {
        if !self.is_fresh() {
            return None;
        }
        self.state.as_ref().map(|s| s.switched_off.as_slice())
    }

    fn keep(&mut self, a: Alarm) {
        self.alarms_total += 1;
        if a.high_severity() {
            self.equivocations_total += 1;
            if self.first_equivocation.is_none() {
                self.first_equivocation = Some(a.clone());
            }
        }
        if matches!(a.kind, AlarmKind::SignedRefused { first: true, .. }) {
            self.signed_refused_first += 1;
        }
        if let AlarmKind::SingleSignerFork { key_id, .. } = &a.kind {
            let n = self
                .single_signer_forks
                .entry(key_id.0.clone())
                .or_insert(0);
            *n += 1;
            if *n > 1 {
                // Grouped per signing key: counted, not kept again.
                return;
            }
        }
        if self.alarms.len() == MAX_ALARMS_KEPT {
            self.alarms.pop_front();
        }
        self.alarms.push_back(a);
    }

    /// Reads key `next_key()`. Pauses (transient) leave the position unchanged.
    pub fn push(&mut self, se: &StoredEntry) -> Result<Pushed, Pause> {
        let k = self.next_key;
        let r = self.push_inner(k, se);
        match &r {
            Ok(p) => {
                self.paused = None;
                self.caught_up = p.outcome == Outcome::EndOfLog;
                for a in &p.alarms {
                    if let AlarmKind::UnreadableSigned { seq, .. } = a.kind {
                        let hash = a
                            .stored_hash
                            .clone()
                            .expect("an unreadable entry has bytes");
                        // Anyone can store the same bytes again: one void_entry must settle all copies.
                        if !self.unsettled.iter().any(|u| u.1 == hash) {
                            self.unsettled.push((seq, hash));
                        }
                    }
                    self.keep(a.clone());
                }
            }
            Err(p) => self.paused = Some(p.clone()),
        }
        r
    }

    fn push_inner(&mut self, k: u64, se: &StoredEntry) -> Result<Pushed, Pause> {
        if key_number(&se.key) != Some(k) {
            return Err(Pause::WrongKey {
                key: alarm_text(&se.key),
                expected: entry_key(k),
            });
        }
        // A pause must not consume anything: fetch first, record alarms only on success.
        let bytes = match (se.versions, se.bytes.as_ref()) {
            (0, _) => None,
            (_, Ok(b)) => Some(b),
            (_, Err(r)) => {
                return Err(Pause::Unfetchable {
                    key: se.key.clone(),
                    reason: alarm_text(r),
                })
            }
        };
        // Before anything is recorded or skipped: an entry that is genuine by its signatures but does not
        // parse here stops the reader (2 engineers or 2 managers), or is never called junk (any other valid
        // signature). Only with a full-object checksum (without one it is a no-op, §34.1).
        let mut unreadable_signed = None;
        if let (Some(b), Some(st), true) = (bytes, self.state.as_ref(), se.full_object_checksum) {
            let unread = match parse_entry(b) {
                Err(Invalid::TooLarge) => None,
                Err(reason) => Some(reason),
                Ok(e) if e.v != FORMAT_VERSION => Some(Invalid::UnknownVersion { v: e.v }),
                Ok(_) => None,
            };
            if let Some(reason) = unread {
                let next_seq = st.valid_hashes.len() as u64 + 1;
                let head = st.valid_hashes.last().expect("entry 1 is always there");
                match unread_signers(b, &st.log_id, next_seq, head, &st.members) {
                    Some(c) if c.engineer >= 2 || c.manager >= 2 => {
                        return Err(Pause::ReaderTooOld {
                            key: se.key.clone(),
                            seq: next_seq,
                            reason: reason.to_string(),
                        });
                    }
                    Some(c) if c.distinct > 0 || c.watcher_misuse => {
                        unreadable_signed = Some((next_seq, reason));
                    }
                    _ => {}
                }
            }
        }
        let mut alarms = Vec::new();
        // The box polls the end-of-log key repeatedly: alarm on a key's markers once per count.
        if se.delete_markers > 0 && self.markers_alarmed != Some((k, se.delete_markers)) {
            self.markers_alarmed = Some((k, se.delete_markers));
            alarms.push(Alarm {
                key: k,
                stored_hash: None,
                kind: AlarmKind::DeleteMarkers {
                    count: se.delete_markers,
                },
            });
        }
        let Some(bytes) = bytes else {
            return Ok(Pushed {
                outcome: Outcome::EndOfLog,
                alarms,
            });
        };
        // The earliest moment this object could have been visible to a reader walking keys in
        // order: the latest stored time of any key up to it. A release parked beyond the end of
        // the log does not start its 14 days until the gap before it is filled.
        self.visible_at = self.visible_at.max(se.stored_at);
        if se.versions > 1 {
            alarms.push(Alarm {
                key: k,
                stored_hash: None,
                kind: AlarmKind::ExtraVersions { count: se.versions },
            });
        }
        let stored_hash = Hash32::of(bytes);
        // §34.1: decided from metadata alone, so every reader gives the same verdict.
        if !se.full_object_checksum {
            alarms.push(Alarm {
                key: k,
                stored_hash: Some(stored_hash),
                kind: AlarmKind::Ignored {
                    reason: Invalid::MissingChecksum,
                },
            });
            self.next_key = k + 1;
            return Ok(Pushed {
                outcome: Outcome::Ignored,
                alarms,
            });
        }
        let outcome = match self.consider(bytes, &stored_hash, self.visible_at) {
            Ok(voided) => {
                // The one named, and what its signers could see before it.
                if let Some(i) = voided.and_then(|h| self.unsettled.iter().position(|u| u.1 == h)) {
                    self.unsettled.drain(..=i);
                }
                let st = self.state.as_mut().expect("applied, so entry 1 is there");
                if let Some((seq, server_id, reason)) = st.enrol_refused.take() {
                    alarms.push(Alarm {
                        key: k,
                        stored_hash: Some(stored_hash),
                        kind: AlarmKind::EnrolRefused {
                            seq,
                            server_id: alarm_text(&server_id),
                            reason,
                        },
                    });
                }
                Outcome::Applied
            }
            Err(kind) => {
                let kind = match unreadable_signed {
                    Some((seq, reason)) => AlarmKind::UnreadableSigned { seq, reason },
                    None => kind,
                };
                // A refused entry enrols nothing: drop anything its apply may have recorded.
                if let Some(st) = self.state.as_mut() {
                    let too_large = matches!(
                        kind,
                        AlarmKind::Ignored {
                            reason: Invalid::TooLarge
                        }
                    );
                    if let (false, Some(h)) = (too_large, hash_bytes(&stored_hash)) {
                        st.not_applied.insert(h);
                    }
                    st.enrol_refused = None;
                }
                alarms.push(Alarm {
                    key: k,
                    stored_hash: Some(stored_hash),
                    kind,
                });
                Outcome::Ignored
            }
        };
        self.next_key = k + 1;
        Ok(Pushed { outcome, alarms })
    }

    /// Applies the object (Ok: the hash it voids, if it is a void_entry) or says why it is a no-op (§24.2, in
    /// that order).
    fn consider(
        &mut self,
        bytes: &[u8],
        stored_hash: &Hash32,
        stored_at: UnixMillis,
    ) -> Result<Option<Hash32>, AlarmKind> {
        let ignored = |reason| AlarmKind::Ignored { reason };
        let Some(state) = self.state.as_mut() else {
            if *stored_hash != self.trust_root {
                return Err(ignored(Invalid::BeforeGenesis));
            }
            // FORMATS §71.197: a build without `dev-log` reads no capdev log at all (fail closed).
            if is_capdev_root(&self.trust_root.0) && !is_dev_log(&self.trust_root) {
                return Err(ignored(Invalid::BadGenesis {
                    reason: "a capdev log; only a dev-log build reads it (FORMATS §71.197)".into(),
                }));
            }
            let mut st = genesis(bytes).map_err(ignored)?;
            st.box_fields_ceiling = box_fields_ceiling(&self.trust_root);
            st.dev_log = is_dev_log(&self.trust_root);
            self.state = Some(st);
            return Ok(None);
        };
        let e = parse_entry(bytes).map_err(ignored)?;
        if e.v != FORMAT_VERSION {
            return Err(ignored(Invalid::UnknownVersion { v: e.v }));
        }
        if e.log_id != state.log_id {
            return Err(ignored(Invalid::ForeignLog));
        }
        let last = state.valid_hashes.len() as u64;
        let head = state
            .valid_hashes
            .last()
            .expect("entry 1 is always there")
            .clone();
        if e.seq != last + 1 {
            let reused = e.seq >= 1
                && e.seq <= last
                && state.valid_signing[(e.seq - 1) as usize] != signing_hash(&e);
            if reused {
                // A replay of an entry already refused on content (its seq since taken by the
                // next valid entry) is the same replay as at the head, not an equivocation
                // (§71.22): only the signers wrote it, and they did so once, before.
                let h = signing_hash(&e);
                // Only a copy that is itself signed enough: junk signatures stay junk (as at the
                // head).
                let signed_copy = matches!(
                    signed_enough_under(state.members_at(e.seq), &e),
                    Ok(()) | Err(Invalid::WatcherKeyMisuse)
                );
                if let Some(reason) = state.signed_refused_seen.get(&h).filter(|_| signed_copy) {
                    return Err(AlarmKind::SignedRefused {
                        reason: reason.clone(),
                        signing_hash: h,
                        first: false,
                    });
                }
                if let Some(a) = fork_alarm(
                    state.members_at(e.seq),
                    &e,
                    "validly signed entry for a used seq with other content",
                ) {
                    return Err(a);
                }
            }
            return Err(ignored(Invalid::SeqNotNext {
                found: e.seq,
                expected: last + 1,
            }));
        }
        if e.prev_hash.as_ref() != Some(&head) {
            if let Some(a) = fork_alarm(
                &state.members,
                &e,
                "validly signed next entry with a wrong prev_hash",
            ) {
                return Err(a);
            }
            return Err(ignored(Invalid::PrevHashMismatch));
        }
        // §71.20/§71.22: an entry signed enough but refused on content is the signers' own act
        // the first time its signing input is seen; later copies are replays.
        // A verified watcher-key misuse is reported only once the others meet the threshold.
        let signed = matches!(
            state.signed_enough(&e),
            Ok(()) | Err(Invalid::WatcherKeyMisuse)
        );
        if let Err(reason) = state.apply(&e, stored_at) {
            if !signed {
                // Below the threshold it stays junk, but a VERIFIED watcher-off signature on another
                // kind still names the misuse: only that key's holder can have made it.
                let misuse = signer_counts(&e, &state.members).is_ok_and(|c| c.watcher_misuse);
                return Err(ignored(if misuse {
                    Invalid::WatcherKeyMisuse
                } else {
                    reason
                }));
            }
            let signing_hash = signing_hash(&e);
            let first = !state.signed_refused_seen.contains_key(&signing_hash);
            if first {
                state
                    .signed_refused_seen
                    .insert(signing_hash.clone(), reason.clone());
            }
            return Err(AlarmKind::SignedRefused {
                reason,
                signing_hash,
                first,
            });
        }
        state.valid_hashes.push(stored_hash.clone());
        state.valid_signing.push(signing_hash(&e));
        Ok(match e.body {
            EntryBody::VoidEntry { stored_sha256, .. } => Some(stored_sha256),
            _ => None,
        })
    }

    /// Summary at the last valid entry; None until entry 1 has been found.
    pub fn report(&self) -> Option<LogReport> {
        let st = self.state.as_ref()?;
        Some(LogReport {
            log_id: st.log_id.clone(),
            head_seq: st.valid_hashes.len() as u64,
            head_hash: st
                .valid_hashes
                .last()
                .expect("entry 1 is always there")
                .clone(),
            keys_read: self.next_key - 1,
            key_set_version: st.set_version,
            activations: st.activations.clone(),
            integrations: st.integrations.clone(),
            switched_off: st.switched_off.clone(),
            alarms: self.alarms.iter().cloned().collect(),
            alarms_total: self.alarms_total,
            equivocations_total: self.equivocations_total,
            first_equivocation: self.first_equivocation.clone(),
            single_signer_forks: self.single_signer_forks.clone(),
            signed_refused_first: self.signed_refused_first,
            stray_keys: Vec::new(),
            beyond_end: Vec::new(),
            fresh: self.is_fresh(),
            box_versions_off: st.box_off.clone(),
            box_version_periods: st.box_periods.clone(),
            enrolled_servers: st.servers.clone(),
            break_glass: st.break_glass.iter().cloned().collect(),
            break_glass_total: st.break_glass_total,
            releases: st
                .releases
                .iter()
                .map(|(s, r)| {
                    (
                        *s,
                        ReleaseSeen {
                            source_sha256: r.source_sha256.clone(),
                            images: r.images.clone(),
                            pcr0: r.pcrs.as_ref().map(|p| p.pcr0.clone()),
                            box_config_sha256: r.box_config_sha256.clone(),
                            box_main: r.box_main.clone(),
                        },
                    )
                })
                .collect(),
            dev_passed: st.dev_passed.clone(),
            dev_runner_since: st.dev_runner_since,
            last_off_all: st.last_off_all,
            last_off_box_version: st.last_off_box.clone(),
        })
    }
}

/// Why a full replay produced no report.
#[derive(Clone, Debug, thiserror::Error, PartialEq)]
pub enum ReplayError {
    #[error("paused: {0}")]
    Paused(Pause),
    /// No object's hash is the trust root (or it is not a valid entry 1): nothing is trusted.
    #[error("entry 1 (the trust root) is not in the log, or is not a valid entry 1")]
    NoGenesis { alarms: Vec<Alarm> },
}

/// Replays a full listing (one item per key) from key 1 to the end of the log: the first entry
/// key with no item or no versions. Keys that are not entry keys are `stray_keys`; entry keys after
/// the end are `beyond_end` (watchers alarm on both). The box uses `LogVerifier` directly.
pub fn verify_log(entries: &[StoredEntry], trust_root: &Hash32) -> Result<LogReport, ReplayError> {
    let mut stray = Vec::new();
    let mut by_k: BTreeMap<u64, &StoredEntry> = BTreeMap::new();
    for se in entries {
        match key_number(&se.key) {
            Some(k) => {
                if by_k.insert(k, se).is_some() {
                    return Err(ReplayError::Paused(Pause::DuplicateListing {
                        key: se.key.clone(),
                    }));
                }
            }
            None => stray.push(alarm_text(&se.key)),
        }
    }
    let mut v = LogVerifier::new(trust_root.clone());
    let mut k = 1u64;
    loop {
        let end = StoredEntry {
            full_object_checksum: true,
            key: entry_key(k),
            stored_at: 0,
            versions: 0,
            delete_markers: 0,
            bytes: Err("absent".into()),
        };
        let se = by_k.get(&k).copied().unwrap_or(&end);
        let p = v.push(se).map_err(ReplayError::Paused)?;
        if p.outcome == Outcome::EndOfLog {
            break;
        }
        k += 1;
    }
    let Some(mut rep) = v.report() else {
        return Err(ReplayError::NoGenesis {
            alarms: v.alarms.iter().cloned().collect(),
        });
    };
    stray.sort();
    rep.stray_keys = stray;
    rep.beyond_end = by_k.range(k + 1..).map(|(n, _)| entry_key(*n)).collect();
    // Entries parked after the end are invisible to incremental readers: not a settled view.
    rep.fresh = rep.fresh && rep.beyond_end.is_empty();
    Ok(rep)
}

/// A validly signed fork (§24.2, §69.6): high-severity `Equivocation` when it carries valid
/// signatures of at least 2 distinct keys, otherwise a `SingleSignerFork` of its one signer.
/// `None` when it is not signed enough under `members` (then a plain no-op).
fn fork_alarm(members: &[KeySetMember], e: &LogEntry, what: &'static str) -> Option<AlarmKind> {
    signed_enough_under(members, e).ok()?;
    let c = signer_counts(e, members).ok()?;
    Some(if c.distinct >= 2 {
        AlarmKind::Equivocation { seq: e.seq, what }
    } else {
        // signer_counts accepted every signature, so the first signer is a member with a valid key.
        let id = e
            .signatures
            .first()
            .map(|s| s.signer.as_str())
            .unwrap_or("");
        let pk = members
            .iter()
            .find(|m| m.id == id)
            .and_then(|m| m.public_key.decode().ok())
            .unwrap_or_default();
        AlarmKind::SingleSignerFork {
            seq: e.seq,
            what,
            signer: alarm_text(id),
            key_id: Hash32::of(&pk),
        }
    })
}
