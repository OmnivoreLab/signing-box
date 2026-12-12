//! Folding S3 `ListObjectVersions` pages (prefix = one exact key) into the listing box-freshness asks for
//! (agreed with box-freshness, 7 Dec; FORMATS §24.4, §35.1, §45.4).
//!
//! S3 lists keys in binary order and, within a key, versions newest first; delete markers are interleaved in the same
//! order. A prefix listing also returns longer keys that merely start with the key (`…json.junk`): those sort after
//! the exact key, so the fold stops at the first different key and only flags them. An entry outside the prefix is refused
//! ([`ListError`]). There is no page cap (§45.4 "no cap, no pause"; review L-4). Memory stays constant: the newest
//! [`KEEP_NEWEST`] versions and the single oldest are kept, everything else is counted.
//!
//! Limits per bucket (§45.4):
//! - release log: every version of the key down to the oldest, never truncated, so every reader at any time sees the
//!   same §24.4 object (a capped answer could change later and make prev_hash diverge);
//! - signing bucket (the rule book's next key): two entries decide (a second version or any delete marker stops the
//!   tenant); `truncated` says whether anything follows them.

/// One entry of a `ListObjectVersions` page, in S3's order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub key: String,
    pub version_id: String,
    /// S3 `LastModified`, Unix milliseconds (second precision in practice).
    pub last_modified_ms: i64,
    pub delete_marker: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub version_id: String,
    pub last_modified_ms: i64,
}

/// What one exact key holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyListing {
    /// Newest first, at most [`KEEP_NEWEST`].
    pub versions: Vec<Version>,
    /// The oldest version seen (the §24.4 object for the release log).
    pub oldest: Option<Version>,
    pub total_versions: u64,
    pub delete_markers: u64,
    /// Longer keys share the prefix (alarm only).
    pub junk_under_prefix: bool,
    /// Only with [`Limit::Entries`]: more entries of this key exist beyond the limit.
    pub truncated: bool,
}

pub const KEEP_NEWEST: usize = 16;

/// How far to read one key (§45.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    /// Release log: all versions down to the oldest; never truncated.
    All,
    /// Signing bucket: at most this many entries (versions + delete markers); `truncated` if more exist.
    Entries(u64),
}

/// Whether to fetch another page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    NextPage,
    Done,
}

/// A listing that cannot be a true S3 answer for this prefix: refused, never read as "nothing there"
/// (for the signing bucket an empty listing would mean "no next rule book").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListError {
    /// An entry whose key does not start with the listed key: a prefix listing cannot contain it.
    OutsidePrefix,
}

/// Feed pages in order with [`ListingFold::page`] until it returns [`Step::Done`] or an error, then take
/// [`ListingFold::finish`].
#[derive(Debug)]
pub struct ListingFold {
    key: String,
    limit: Limit,
    out: KeyListing,
    entries: u64,
    done: bool,
    error: Option<ListError>,
}

impl ListingFold {
    pub fn new(key: impl Into<String>, limit: Limit) -> Self {
        ListingFold {
            key: key.into(),
            limit,
            out: KeyListing::default(),
            entries: 0,
            done: false,
            error: None,
        }
    }

    fn full(&self) -> bool {
        matches!(self.limit, Limit::Entries(n) if self.entries >= n)
    }

    fn fail(&mut self, e: ListError) -> Result<Step, ListError> {
        self.error = Some(e);
        self.done = true;
        Err(e)
    }

    /// One page of entries in S3 order; `more` = S3's `IsTruncated` for this page.
    pub fn page(&mut self, entries: &[Entry], more: bool) -> Result<Step, ListError> {
        if let Some(e) = self.error {
            return Err(e);
        }
        if self.done {
            return Ok(Step::Done);
        }
        for e in entries {
            if e.key != self.key {
                if !e.key.starts_with(&self.key) {
                    return self.fail(ListError::OutsidePrefix);
                }
                // A longer key under the prefix sorts after the exact key: nothing more of ours follows.
                self.out.junk_under_prefix = true;
                self.done = true;
                return Ok(Step::Done);
            }
            if self.full() {
                // One more entry of our key exists beyond the limit.
                self.out.truncated = true;
                self.done = true;
                return Ok(Step::Done);
            }
            self.entries += 1;
            if e.delete_marker {
                self.out.delete_markers += 1;
                continue;
            }
            self.out.total_versions += 1;
            let v = Version {
                version_id: e.version_id.clone(),
                last_modified_ms: e.last_modified_ms,
            };
            if self.out.versions.len() < KEEP_NEWEST {
                self.out.versions.push(v.clone());
            }
            // Newest first: the last version seen is the oldest so far.
            self.out.oldest = Some(v);
        }
        if !more {
            self.done = true;
            return Ok(Step::Done);
        }
        // At the limit with more pages: the next page's first entry decides `truncated`.
        Ok(Step::NextPage)
    }

    pub fn finish(self) -> Result<KeyListing, ListError> {
        match self.error {
            Some(e) => Err(e),
            None => Ok(self.out),
        }
    }
}

/// §68.3: listings have no page cap, so the only guard is progress. A truncated page that adds
/// nothing, or a continuation marker this listing already followed (a loop of any length), ends the listing as a
/// failure, retried later; a partial listing is never returned as complete.
#[derive(Debug, Default)]
pub struct Progress(std::collections::HashSet<(String, String)>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoProgress;

impl std::fmt::Display for NoProgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the listing made no progress (§68.3)")
    }
}

impl Progress {
    /// Before following a truncated page's continuation marker; `entries` is how many entries that page had.
    pub fn next(
        &mut self,
        entries: usize,
        key_marker: &str,
        version_id_marker: &str,
    ) -> Result<(), NoProgress> {
        if entries == 0
            || !self
                .0
                .insert((key_marker.to_string(), version_id_marker.to_string()))
        {
            return Err(NoProgress);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: &str = "entries/000000000001.json";

    fn v(key: &str, id: &str, t: i64) -> Entry {
        Entry {
            key: key.into(),
            version_id: id.into(),
            last_modified_ms: t,
            delete_marker: false,
        }
    }
    fn dm(key: &str, id: &str, t: i64) -> Entry {
        Entry {
            key: key.into(),
            version_id: id.into(),
            last_modified_ms: t,
            delete_marker: true,
        }
    }
    fn try_fold(
        limit: Limit,
        pages: &[(Vec<Entry>, bool)],
    ) -> Result<(KeyListing, usize), ListError> {
        let mut f = ListingFold::new(K, limit);
        let mut fed = 0;
        for (p, more) in pages {
            fed += 1;
            if f.page(p, *more)? == Step::Done {
                break;
            }
        }
        Ok((f.finish()?, fed))
    }
    // §68.3: a marker already followed (also two pages back: a loop) or a truncated page with no
    // entries is no progress; new markers are.
    #[test]
    fn progress_refuses_repeats_and_empty_pages() {
        let mut p = Progress::default();
        assert_eq!(p.next(1, "a", "1"), Ok(()));
        assert_eq!(p.next(1, "b", "1"), Ok(()));
        assert_eq!(p.next(1, "a", "2"), Ok(()), "same key, another version");
        assert_eq!(p.next(1, "a", "1"), Err(NoProgress), "a loop");
        assert_eq!(Progress::default().next(0, "z", "9"), Err(NoProgress));
    }

    fn fold(limit: Limit, pages: &[(Vec<Entry>, bool)]) -> (KeyListing, usize) {
        try_fold(limit, pages).expect("valid listing")
    }

    #[test]
    fn single_version() {
        let (l, _) = fold(Limit::All, &[(vec![v(K, "a", 10)], false)]);
        assert_eq!(l.total_versions, 1);
        assert_eq!(
            l.oldest,
            Some(Version {
                version_id: "a".into(),
                last_modified_ms: 10
            })
        );
        assert_eq!(l.versions.len(), 1);
        assert!(!l.truncated && !l.junk_under_prefix && l.delete_markers == 0);
    }

    // §35.1: a key with only a delete marker has no versions.
    #[test]
    fn delete_marker_only() {
        let (l, _) = fold(Limit::All, &[(vec![dm(K, "m", 20)], false)]);
        assert_eq!(
            (l.total_versions, l.delete_markers, l.oldest.clone()),
            (0, 1, None)
        );
    }

    // §24.4 + §45.4: the release log reads every version (no page cap, never truncated); the OLDEST (last listed) is
    // the object; the newest 16 are kept; all are counted.
    #[test]
    fn release_log_reads_all_pages_and_keeps_the_oldest() {
        let pages: Vec<(Vec<Entry>, bool)> = (0..12)
            .map(|p| {
                (
                    (p * 1000..(p + 1) * 1000)
                        .map(|i| v(K, &format!("v{i}"), 1_000_000 - i))
                        .collect(),
                    p < 11,
                )
            })
            .collect();
        let (l, fed) = fold(Limit::All, &pages);
        assert_eq!(fed, 12);
        assert_eq!(l.total_versions, 12_000);
        assert_eq!(l.versions.len(), KEEP_NEWEST);
        assert_eq!(l.versions[0].version_id, "v0");
        assert_eq!(l.oldest.unwrap().version_id, "v11999");
        assert!(!l.truncated);
    }

    // Same-second versions: list order (newest first) decides, not the timestamp.
    #[test]
    fn same_timestamp_uses_list_order() {
        let (l, _) = fold(Limit::All, &[(vec![v(K, "new", 5), v(K, "old", 5)], false)]);
        assert_eq!(l.oldest.unwrap().version_id, "old");
    }

    // Junk keys under the prefix sort after the exact key: flagged, and listing stops there (no more pages fetched).
    #[test]
    fn junk_under_prefix_stops_the_listing() {
        let junk = format!("{K}.junk");
        let (l, fed) = fold(
            Limit::All,
            &[
                (vec![v(K, "a", 9), v(&junk, "j", 99)], true),
                (vec![v(&junk, "j2", 1)], true),
            ],
        );
        assert_eq!(fed, 1, "no page after the first different key");
        assert!(l.junk_under_prefix);
        assert_eq!(l.total_versions, 1);
    }

    // §45.4 signing bucket: two entries decide; truncated only if a third entry of the key exists.
    #[test]
    fn signing_bucket_caps_at_two() {
        let (l, _) = fold(Limit::Entries(2), &[(vec![v(K, "a", 2)], false)]);
        assert_eq!((l.total_versions, l.truncated), (1, false));
        let (l, _) = fold(
            Limit::Entries(2),
            &[(vec![v(K, "b", 2), v(K, "a", 1)], false)],
        );
        assert_eq!((l.total_versions, l.truncated), (2, false));
        let (l, _) = fold(
            Limit::Entries(2),
            &[(vec![v(K, "c", 3), v(K, "b", 2), v(K, "a", 1)], false)],
        );
        assert_eq!((l.total_versions, l.truncated), (2, true));
        let (l, _) = fold(
            Limit::Entries(2),
            &[(vec![dm(K, "m", 3), v(K, "a", 1)], false)],
        );
        assert_eq!(
            (l.total_versions, l.delete_markers, l.truncated),
            (1, 1, false)
        );
    }

    // The entry after the limit may be on the next page: our key → truncated; another key → not truncated.
    #[test]
    fn signing_bucket_peeks_across_pages() {
        let two = vec![v(K, "b", 2), v(K, "a", 1)];
        let (l, fed) = fold(
            Limit::Entries(2),
            &[(two.clone(), true), (vec![v(K, "z", 0)], false)],
        );
        assert_eq!((fed, l.truncated), (2, true));
        let junk = format!("{K}.junk");
        let (l, fed) = fold(
            Limit::Entries(2),
            &[(two.clone(), true), (vec![v(&junk, "j", 0)], false)],
        );
        assert_eq!((fed, l.truncated, l.junk_under_prefix), (2, false, true));
        let (l, _) = fold(Limit::Entries(2), &[(two, true), (vec![], false)]);
        assert!(!l.truncated, "an empty last page means nothing followed");
    }

    // A key that is not even under the prefix cannot come from S3 for this listing. It is refused,
    // never read as an empty listing ("no next rule book"), wherever it appears; the fold stays refused.
    #[test]
    fn key_outside_the_prefix_is_refused() {
        let other = v("entries/000000000002.json", "x", 1);
        assert_eq!(
            try_fold(Limit::All, &[(vec![other.clone()], true)]),
            Err(ListError::OutsidePrefix)
        );
        assert_eq!(
            try_fold(
                Limit::Entries(2),
                &[(vec![v(K, "a", 2), other.clone()], false)]
            ),
            Err(ListError::OutsidePrefix)
        );
        let mut f = ListingFold::new(K, Limit::All);
        assert!(f.page(&[other], true).is_err());
        assert_eq!(
            f.page(&[v(K, "a", 2)], false),
            Err(ListError::OutsidePrefix)
        );
        assert_eq!(f.finish(), Err(ListError::OutsidePrefix));
    }

    // §45.4 + review L-4: no page cap. A listing longer than any former cap (300 pages) folds to the oldest version.
    #[test]
    fn long_listings_have_no_page_cap() {
        let mut f = ListingFold::new(K, Limit::All);
        for p in 0..300 {
            let step = f
                .page(&[v(K, &format!("v{p}"), 1_000_000 - p)], p < 299)
                .unwrap();
            assert_eq!(step, if p < 299 { Step::NextPage } else { Step::Done });
        }
        let l = f.finish().unwrap();
        assert_eq!(l.total_versions, 300);
        assert_eq!(l.oldest.unwrap().version_id, "v299");
    }

    // §45.4: delete markers count toward the signing bucket's two entries.
    #[test]
    fn delete_markers_count_toward_the_limit() {
        let (l, _) = fold(
            Limit::Entries(2),
            &[(vec![dm(K, "m", 3), v(K, "b", 2), v(K, "a", 1)], false)],
        );
        assert_eq!(
            (l.total_versions, l.delete_markers, l.truncated),
            (1, 1, true)
        );
    }
}
