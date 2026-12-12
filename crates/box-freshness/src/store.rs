//! The S3 port box-main implements (agreed with caphub-box-transport): exact-key version listings
//! and checksum-verified reads of the release-log bucket, read anonymously through the public
//! endpoint. Rule-book keys are box-rulebook's, through its own port (FORMATS 45.5). The client
//! lives in box-main; this crate only decides what the answers mean.

use pb_formats::UnixMillis;
use std::future::Future;

/// Which bucket a key lives in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bucket {
    /// The public release log (operations account). The only bucket this crate reads.
    ReleaseLog,
}

/// One object version under a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub version_id: String,
    /// S3's LastModified (second precision), Unix ms.
    pub last_modified: UnixMillis,
}

/// `ListObjectVersions` for exactly one key (longer keys under the same prefix are not included).
///
/// box-main pages through **all** versions to the oldest (FORMATS 45.4); it keeps the newest few,
/// the single oldest, and exact counts. `truncated` is never set (if it is, the reader pauses).
/// Delete markers are NOT versions: `versions`, `oldest` and `total_versions` count object
/// versions only; markers are counted in `delete_markers` alone (FORMATS 24.4, 35.1).
/// Keep `StoreError` reason strings short: they are kept in alarms.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyListing {
    /// The newest versions (at most a handful), in S3's listing order.
    pub versions: Vec<Version>,
    /// The oldest version: the object, if any (FORMATS 24.4, first written wins). It is the LAST
    /// object-version row for this key in S3's own `ListObjectVersions` order, exactly as every
    /// other reader takes it (FORMATS 69.4): never chosen by `last_modified` (second precision,
    /// ties) and never re-sorted.
    pub oldest: Option<Version>,
    pub total_versions: u64,
    pub delete_markers: u64,
    /// Longer keys exist under this key as a prefix (junk): alarm only.
    pub junk_under_prefix: bool,
    pub truncated: bool,
    /// S3's `Date` header on this response, ONLY from a TLS-authenticated response inside the
    /// enclave. box-main folds it into the box's trusted "now" (FORMATS 47: the running maximum of
    /// AWS response times); the follower keeps its own maximum for the fast-lane rule, which can
    /// only be older, so it errs towards refusing. Always `None` = fast-lane versions never trade.
    pub server_time: Option<UnixMillis>,
}

/// What a read returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fetched {
    /// The bytes, and whether a full-object `x-amz-checksum-sha256` is stored and matched them
    /// (FORMATS 34.1). `true` ONLY when S3 answered `x-amz-checksum-type: FULL_OBJECT` and the
    /// SHA-256 checksum matched; a checksum without that header (e.g. a multipart COMPOSITE one)
    /// or no checksum is `false`, and the entry is a no-op (FORMATS 69.4).
    Body {
        bytes: Vec<u8>,
        full_object_checksum: bool,
    },
    /// Larger than `max_bytes` (decided from Content-Length; not downloaded).
    TooLarge { size: u64 },
}

/// A read that did not succeed. Every kind means "cannot tell": the box stops or pauses; the kinds
/// only make the alarm precise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// Timeout, 5xx, reset, throttling.
    Unavailable(String),
    /// 403: policy or credentials (a misconfiguration).
    Denied(String),
    /// A stored checksum that does not match the bytes (FORMATS 24.5: transient).
    ChecksumMismatch,
    /// A version id from the listing then returned 404.
    NotFound,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Unavailable(d) => write!(f, "S3 unavailable: {d}"),
            StoreError::Denied(d) => write!(f, "S3 denied: {d}"),
            StoreError::ChecksumMismatch => f.write_str("S3 checksum mismatch"),
            StoreError::NotFound => f.write_str("S3 version not found"),
        }
    }
}
impl std::error::Error for StoreError {}

/// box-main's S3 client. Each call carries its own deadline on box-main's side.
pub trait ObjectStore: Send + Sync {
    fn list_key(
        &self,
        bucket: Bucket,
        key: &str,
    ) -> impl Future<Output = Result<KeyListing, StoreError>> + Send;

    fn get_version(
        &self,
        bucket: Bucket,
        key: &str,
        version_id: &str,
        max_bytes: u64,
    ) -> impl Future<Output = Result<Fetched, StoreError>> + Send;
}
