//! box-freshness's `ObjectStore` over box-aws `PublicS3`: the public release-log bucket, read anonymously with the
//! operations account as expected bucket owner (box-freshness's port contract).
//!
//! - `list_key`: ListObjectVersions for one exact key, every page down to the oldest version (s3list's fold: exact
//!   counts, newest few kept, delete markers counted apart, never truncated; an impossible listing is refused).
//!   `server_time` is the last page's `Date`, from a TLS-authenticated response (box-aws parses it per reply).
//! - `get_version`: a checksum-mode GET of one version. `full_object_checksum` holds only if the stored checksum is a
//!   SHA-256, its type is exactly `FULL_OBJECT`, and it equals base64(SHA-256(body)). A stored full-object SHA-256
//!   that does not match is `ChecksumMismatch` (transient). A declared size over the cap is
//!   `Fetched::TooLarge`; a body over the cap with no declared size is a pause (`Unavailable`).
//! - Errors are short (they end up in alarms): 403 → `Denied`, 404 → `NotFound`, everything else → `Unavailable`.

use std::future::Future;
use std::time::Duration;

use aws_lc_rs::digest::{digest, SHA256};
use base64::Engine;
use box_aws::http::{AwsHttp, CallError, TransportError};
use box_aws::s3::{EntryKind, PublicS3};
use box_freshness::follower::{RefreshState, ReleaseLogFollower};
use box_freshness::store::{Bucket, Fetched, KeyListing, ObjectStore, StoreError, Version};

use crate::s3list::{Entry, Limit, ListingFold, Progress, Step};

/// The box's one constructor of a release-log follower: the order path's (shared with the boot, `main.rs`) and the
/// AWS settings loop's own (`settings_watch::LoopFollower`) both come from here, so they apply the same trust root and
/// pb-releaselog's freshness and signature rules and can't drift.
pub fn new_follower(trust_root: pb_formats::Hash32) -> ReleaseLogFollower {
    ReleaseLogFollower::new(trust_root)
}

/// How long [`read_to_end`] goes on.
#[derive(Clone, Copy, Debug)]
pub struct WalkLimits {
    /// The wait after a failed read, doubled while the same key keeps failing.
    pub first_wait: Duration,
    /// Attempts at one key.
    pub attempts: u32,
    /// The whole walk, waits included.
    pub total: Duration,
}

/// The boot's: one key is given up after about 6 s of waits, the walk after 10 minutes.
pub const BOOT_WALK: WalkLimits = WalkLimits {
    first_wait: Duration::from_millis(200),
    attempts: 6,
    total: Duration::from_secs(600),
};

/// Reads the release log to its end, trying a key again when its read fails. What was read before is kept: each attempt
/// goes on at the key that failed. Over either limit the answer is the pause, and the log counts as not read.
pub async fn read_to_end<S, W, F>(
    log: &ReleaseLogFollower,
    store: &S,
    limits: WalkLimits,
    mut sleep: W,
) -> RefreshState
where
    S: ObjectStore,
    W: FnMut(Duration) -> F,
    F: Future<Output = ()>,
{
    let deadline = tokio::time::Instant::now() + limits.total;
    let mut failing: Option<String> = None;
    let (mut attempts, mut wait) = (0, limits.first_wait);
    loop {
        let Ok(state) = tokio::time::timeout_at(deadline, log.refresh(store)).await else {
            return RefreshState::Paused(format!(
                "not read to its end within {} s",
                limits.total.as_secs()
            ));
        };
        if !matches!(state, RefreshState::Paused(_)) {
            return state;
        }
        let key = Some(log.next_key());
        if key != failing {
            (failing, attempts, wait) = (key, 0, limits.first_wait);
        }
        attempts += 1;
        if attempts >= limits.attempts || tokio::time::Instant::now() + wait >= deadline {
            return state;
        }
        sleep(wait).await;
        wait = wait.saturating_mul(2);
    }
}

pub struct ReleaseLogStore<'a, H> {
    pub s3: PublicS3<'a, H>,
}

fn store_error(e: &CallError) -> StoreError {
    match e {
        CallError::Aws(a) if a.status == 403 => StoreError::Denied(a.code.clone()),
        CallError::Aws(a) if a.status == 404 => StoreError::NotFound,
        CallError::Aws(a) => StoreError::Unavailable(format!("HTTP {} {}", a.status, a.code)),
        CallError::Transport(TransportError::NotSent(_)) => {
            StoreError::Unavailable("not sent".into())
        }
        CallError::Transport(TransportError::MaybeSent(_)) => {
            StoreError::Unavailable("no answer".into())
        }
        CallError::Transport(TransportError::TooLarge { .. }) => {
            StoreError::Unavailable("reply too large".into())
        }
        CallError::Malformed { .. } => StoreError::Unavailable("malformed reply".into()),
        CallError::Sign(_) => StoreError::Unavailable("request refused locally".into()),
    }
}

/// `full_object_checksum` (box-aws review duty): present, `FULL_OBJECT` exactly, and equal to the body's SHA-256.
/// `Err` when a stored full-object SHA-256 does not match the bytes.
fn full_object_checksum(
    body: &[u8],
    sha256_b64: Option<&str>,
    kind: Option<&str>,
) -> Result<bool, StoreError> {
    match (sha256_b64, kind) {
        (Some(stored), Some("FULL_OBJECT")) => {
            let ours = base64::engine::general_purpose::STANDARD.encode(digest(&SHA256, body));
            if stored == ours {
                Ok(true)
            } else {
                Err(StoreError::ChecksumMismatch)
            }
        }
        _ => Ok(false),
    }
}

impl<H: AwsHttp> ObjectStore for ReleaseLogStore<'_, H> {
    async fn list_key(&self, bucket: Bucket, key: &str) -> Result<KeyListing, StoreError> {
        let Bucket::ReleaseLog = bucket;
        let mut fold = ListingFold::new(key, Limit::All);
        let mut progress = Progress::default();
        let mut from = None;
        let mut server_time;
        loop {
            let page = self
                .s3
                .list_key_versions_page(key, from.as_ref())
                .await
                .map_err(|e| store_error(&e))?;
            server_time = page.meta.server_time_ms;
            let entries: Vec<Entry> = page
                .entries
                .iter()
                .map(|e| Entry {
                    key: e.key.clone(),
                    version_id: e.version_id.clone(),
                    last_modified_ms: e.last_modified_ms,
                    delete_marker: e.kind == EntryKind::DeleteMarker,
                })
                .collect();
            let more = page.next.is_some();
            match fold.page(&entries, more) {
                Ok(Step::Done) => break,
                Ok(Step::NextPage) => match page.next {
                    // A repeated marker or an empty truncated page ends the listing as a failure.
                    Some(m) => {
                        progress
                            .next(entries.len(), &m.key_marker, &m.version_id_marker)
                            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
                        from = Some(m);
                    }
                    None => break,
                },
                Err(e) => return Err(StoreError::Unavailable(format!("listing refused: {e:?}"))),
            }
        }
        let l = fold
            .finish()
            .map_err(|e| StoreError::Unavailable(format!("listing refused: {e:?}")))?;
        let version = |v: crate::s3list::Version| Version {
            version_id: v.version_id,
            last_modified: v.last_modified_ms,
        };
        Ok(KeyListing {
            versions: l.versions.into_iter().map(version).collect(),
            oldest: l.oldest.map(version),
            total_versions: l.total_versions,
            delete_markers: l.delete_markers,
            junk_under_prefix: l.junk_under_prefix,
            truncated: l.truncated,
            server_time,
        })
    }

    async fn get_version(
        &self,
        bucket: Bucket,
        key: &str,
        version_id: &str,
        max_bytes: u64,
    ) -> Result<Fetched, StoreError> {
        let Bucket::ReleaseLog = bucket;
        let max = usize::try_from(max_bytes).unwrap_or(usize::MAX);
        match self.s3.get(key, Some(version_id), max).await {
            Ok(o) => {
                let full = full_object_checksum(
                    &o.body,
                    o.checksum_sha256.as_deref(),
                    o.checksum_type.as_deref(),
                )?;
                Ok(Fetched::Body {
                    bytes: o.body,
                    full_object_checksum: full,
                })
            }
            Err(CallError::Transport(TransportError::TooLarge {
                declared: Some(size),
            })) => Ok(Fetched::TooLarge { size }),
            Err(e) => Err(store_error(&e)),
        }
    }
}
