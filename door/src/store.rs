//! The door's read-only view of the operations bucket: release-log entries (through box-freshness's follower, which
//! feeds pb-releaselog's verifier) and the small `eif/<pcr0>.*` files. Anonymous reads only (public-read bucket,
//! FORMATS §24), with `x-amz-expected-bucket-owner` (box-aws `PublicS3`).

use aws_lc_rs::digest::{digest, SHA256};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use box_aws::client::Endpoint;
use box_aws::http::{AwsHttp, CallError, TransportError};
use box_aws::s3::{EntryKind, PageMarker, PublicS3};
use box_freshness::{Bucket, Fetched, KeyListing, ObjectStore, StoreError, Version};
use box_main::s3list::{Entry, Limit, ListingFold, Step};

pub struct OpsBucket<H> {
    pub http: H,
    pub endpoint: Endpoint,
    /// `Some(bucket)` for path-style (local stack), `None` for virtual-hosted.
    pub path_style_bucket: Option<String>,
    /// The operations account (12 digits).
    pub owner: String,
}

fn store_err(e: CallError) -> StoreError {
    match e {
        CallError::Aws(a) if a.status == 403 => StoreError::Denied(a.code),
        CallError::Aws(a) if a.status == 404 => StoreError::NotFound,
        CallError::Aws(a) => StoreError::Unavailable(format!("{} {}", a.status, a.code)),
        CallError::Transport(t) => StoreError::Unavailable(short(&t.to_string())),
        other => StoreError::Unavailable(short(&format!("{other:?}"))),
    }
}

fn short(s: &str) -> String {
    s.chars().take(120).collect()
}

impl<H: AwsHttp> OpsBucket<H> {
    fn s3(&self) -> PublicS3<'_, H> {
        PublicS3 {
            http: &self.http,
            endpoint: &self.endpoint,
            path_style_bucket: self.path_style_bucket.as_deref(),
            expected_bucket_owner: &self.owner,
        }
    }
}

impl<H: AwsHttp> ObjectStore for OpsBucket<H> {
    async fn list_key(&self, bucket: Bucket, key: &str) -> Result<KeyListing, StoreError> {
        let Bucket::ReleaseLog = bucket;
        let mut fold = ListingFold::new(key, Limit::All);
        let mut marker: Option<PageMarker> = None;
        loop {
            let page = self
                .s3()
                .list_key_versions_page(key, marker.as_ref())
                .await
                .map_err(store_err)?;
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
                Ok(Step::NextPage) => marker = page.next,
                Err(e) => return Err(StoreError::Unavailable(format!("listing refused: {e:?}"))),
            }
        }
        let l = fold
            .finish()
            .map_err(|e| StoreError::Unavailable(format!("listing refused: {e:?}")))?;
        let v = |x: &box_main::s3list::Version| Version {
            version_id: x.version_id.clone(),
            last_modified: (x.last_modified_ms),
        };
        Ok(KeyListing {
            versions: l.versions.iter().map(v).collect(),
            oldest: l.oldest.as_ref().map(v),
            total_versions: l.total_versions,
            delete_markers: l.delete_markers,
            junk_under_prefix: l.junk_under_prefix,
            truncated: l.truncated,
            // The door's clock is not the box's trusted time (§47): never offered.
            server_time: None,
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
        let o = match self.s3().get(key, Some(version_id), max).await {
            Ok(o) => o,
            Err(CallError::Transport(TransportError::TooLarge { declared })) => {
                return Ok(Fetched::TooLarge {
                    size: declared.unwrap_or(max_bytes.saturating_add(1)),
                })
            }
            Err(e) => return Err(store_err(e)),
        };
        let full_object_checksum = match (&o.checksum_sha256, o.checksum_type.as_deref()) {
            (Some(c), Some("FULL_OBJECT")) => {
                if *c != B64.encode(digest(&SHA256, &o.body)) {
                    return Err(StoreError::ChecksumMismatch);
                }
                true
            }
            _ => false,
        };
        Ok(Fetched::Body {
            bytes: o.body,
            full_object_checksum,
        })
    }
}
