//! Version listings for numbered chains (FORMATS §3, §13.1). Every chain read goes through here:
//! a delete marker, a second object version, a gap or an unexpected name is a problem, whatever
//! the bucket policy claims to prevent.

use crate::paths::parse_number;
use crate::ports::{ObjectStore, ObjectVersion, StoreError};
use pb_formats::UnixMillis;
use std::collections::BTreeMap;

/// One number in a chain: its key, the id of its single object version and S3's time for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    pub n: u64,
    pub key: String,
    pub version_id: String,
    pub last_modified: UnixMillis,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanProblem {
    Gap { missing: u64 },
    Duplicate { n: u64 },
    Deleted { n: u64 },
    BadName { key: String },
}

/// Group a listing by key. Errors on the first problem in number order.
fn slots(prefix: &str, versions: Vec<ObjectVersion>) -> Result<BTreeMap<u64, Slot>, ScanProblem> {
    let mut by_key: BTreeMap<String, Vec<ObjectVersion>> = BTreeMap::new();
    for v in versions {
        by_key.entry(v.key.clone()).or_default().push(v);
    }
    let mut parsed = Vec::with_capacity(by_key.len());
    for (key, vs) in by_key {
        let n =
            parse_number(prefix, &key).ok_or_else(|| ScanProblem::BadName { key: key.clone() })?;
        parsed.push((n, key, vs));
    }
    parsed.sort_by_key(|(n, _, _)| *n);
    let mut out = BTreeMap::new();
    for (n, key, vs) in parsed {
        if vs.iter().any(|v| v.delete_marker) {
            return Err(ScanProblem::Deleted { n });
        }
        if vs.len() > 1 {
            return Err(ScanProblem::Duplicate { n });
        }
        out.insert(
            n,
            Slot {
                n,
                key,
                version_id: vs[0].version_id.clone(),
                last_modified: vs[0].last_modified,
            },
        );
    }
    Ok(out)
}

/// The whole chain under `prefix`: numbers 1..=N, each with exactly one object version and no
/// delete marker. Empty = no chain.
pub async fn scan_chain<S: ObjectStore>(
    store: &S,
    prefix: &str,
) -> Result<Result<Vec<Slot>, ScanProblem>, StoreError> {
    let listed = store.list_versions(prefix).await?;
    Ok(slots(prefix, listed).and_then(|m| {
        let mut out = Vec::with_capacity(m.len());
        for (i, (n, s)) in m.into_iter().enumerate() {
            let expected = i as u64 + 1;
            if n != expected {
                return Err(ScanProblem::Gap { missing: expected });
            }
            out.push(s);
        }
        Ok(out)
    }))
}

/// One number only: `ListObjectVersions` with prefix = the exact key (§13.1), so a delete marker
/// hiding a newer version is seen. `Ok(Ok(None))` = absent.
pub async fn probe<S: ObjectStore>(
    store: &S,
    prefix: &str,
    key: &str,
) -> Result<Result<Option<Slot>, ScanProblem>, StoreError> {
    let listed: Vec<ObjectVersion> = store
        .list_versions(key)
        .await?
        .into_iter()
        .filter(|v| v.key == key)
        .collect();
    Ok(slots(prefix, listed).map(|m| m.into_values().next()))
}
