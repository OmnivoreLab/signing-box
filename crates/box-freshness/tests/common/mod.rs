//! Shared test support: S3 served from caphub-spec-tests release-log scenarios.
#![allow(dead_code)]
use box_freshness::*;
use pb_formats::B64u;

use serde_json::Value;
use std::collections::BTreeMap;
use std::future::Future;

pub struct Obj {
    /// Oldest first.
    pub versions: Vec<Vec<u8>>,
    pub delete_marker: bool,
    pub fetchable: bool,
    pub checksum: String,
    pub stored_at: i64,
}

/// S3 as a scenario describes it, answering like box-main's client (FORMATS 45.4: full paging).
pub struct VectorStore {
    /// The S3 `Date` header every listing reports (FORMATS 47); None = each key's stored time.
    pub now: Option<i64>,
    pub objects: BTreeMap<String, Obj>,
}

impl VectorStore {
    pub fn from(s: &Value) -> Self {
        let mut objects = BTreeMap::new();
        for o in s["objects"].as_array().unwrap() {
            let versions = o["versions_b64u"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| B64u(v.as_str().unwrap().into()).decode().unwrap())
                .collect();
            objects.insert(
                o["key"].as_str().unwrap().to_owned(),
                Obj {
                    versions,
                    delete_marker: o["delete_marker"].as_bool().unwrap(),
                    fetchable: o["fetchable"].as_bool().unwrap(),
                    checksum: o["checksum"].as_str().unwrap_or("ok").to_owned(),
                    stored_at: o["s3_stored_at"].as_i64().unwrap(),
                },
            );
        }
        VectorStore { objects, now: None }
    }
}

impl ObjectStore for VectorStore {
    fn list_key(
        &self,
        bucket: Bucket,
        key: &str,
    ) -> impl Future<Output = Result<KeyListing, StoreError>> + Send {
        assert_eq!(bucket, Bucket::ReleaseLog);
        let listing = match self.objects.get(key) {
            None => KeyListing {
                server_time: self.now,
                ..KeyListing::default()
            },
            Some(o) => {
                let n = o.versions.len();
                let version = |i: usize| Version {
                    version_id: format!("v{i}"),
                    last_modified: o.stored_at + i as i64,
                };
                KeyListing {
                    versions: (0..n).rev().take(16).map(version).collect(),
                    oldest: (n > 0).then(|| version(0)),
                    total_versions: n as u64,
                    delete_markers: u64::from(o.delete_marker),
                    junk_under_prefix: false,
                    truncated: false,
                    server_time: self.now.or(Some(o.stored_at)),
                }
            }
        };
        std::future::ready(Ok(listing))
    }

    fn get_version(
        &self,
        _: Bucket,
        key: &str,
        version_id: &str,
        max_bytes: u64,
    ) -> impl Future<Output = Result<Fetched, StoreError>> + Send {
        let r = (|| {
            let o = self.objects.get(key).ok_or(StoreError::NotFound)?;
            assert_eq!(
                version_id, "v0",
                "the follower reads the oldest version (FORMATS 24.4)"
            );
            if !o.fetchable {
                return Err(StoreError::Unavailable("not fetchable".into()));
            }
            if o.checksum == "mismatch" {
                return Err(StoreError::ChecksumMismatch);
            }
            let bytes = o.versions[0].clone();
            if bytes.len() as u64 > max_bytes {
                return Ok(Fetched::TooLarge {
                    size: bytes.len() as u64,
                });
            }
            Ok(Fetched::Body {
                bytes,
                full_object_checksum: o.checksum != "missing",
            })
        })();
        std::future::ready(r)
    }
}

pub fn scenarios() -> Vec<(String, Value)> {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../pb-releaselog/tests/vectors/spec"
    );
    let mut out: Vec<(String, Value)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| {
            let s: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
            (p.file_name().unwrap().to_string_lossy().into_owned(), s)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Counts list calls, to show every order reads S3 again (FORMATS 45.3).
pub struct Counting<'a> {
    pub inner: &'a VectorStore,
    pub lists: std::sync::atomic::AtomicUsize,
}

impl ObjectStore for Counting<'_> {
    fn list_key(
        &self,
        bucket: Bucket,
        key: &str,
    ) -> impl Future<Output = Result<KeyListing, StoreError>> + Send {
        self.lists.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.list_key(bucket, key)
    }
    fn get_version(
        &self,
        bucket: Bucket,
        key: &str,
        version_id: &str,
        max_bytes: u64,
    ) -> impl Future<Output = Result<Fetched, StoreError>> + Send {
        self.inner.get_version(bucket, key, version_id, max_bytes)
    }
}
