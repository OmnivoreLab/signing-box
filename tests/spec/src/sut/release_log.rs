//! Release-log readers (F§7, F§13.9–13.10, F§24). Several components read the log (box-freshness in the
//! box, `caphub verify`, `caphub watch`, the door installer) and must agree on every scenario, so the
//! scenarios run against each wired reader. Readers in the `verify` repo use the JSON scenario vectors
//! (`tests/spec/vectors/releaselog/`, written by `spec-test.sh --vectors`).

use super::pending;
use crate::fixtures::releaselog::StoredObject;
use pb_formats::Hash32;
use serde::Serialize;

/// What a reader did with the object at one key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// The next valid entry: it takes effect.
    Applied,
    /// Anything else (junk, non-canonical, oversized, other log, wrong seq or prev_hash, too few or bad
    /// signatures, kind rules broken, before entry 1): no effect + alarm (F§24.2).
    NoOp,
}

/// A reader's view of the listing: the effect of every key it read, in key order, and where it paused.
/// Nothing anyone writes stops the log (F§24). `paused_at = Some(k)` only for a transient read failure
/// at key k (unreadable, checksum missing or wrong); keys from k on are not read yet. The listing ends
/// at the first key with no versions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Reading {
    pub effects: Vec<(u64, Effect)>,
    pub paused_at: Option<u64>,
    /// Keys that raised the high-severity `equivocation` alarm (F§24.2): a validly signed entry with
    /// the next seq but a wrong `prev_hash`, or with an already-used seq and different content.
    pub equivocations: Vec<u64>,
}

pub struct Input<'a> {
    /// SHA-256 of entry 1's stored bytes, pinned out of band (F§13.9, F§16).
    pub trust_root: &'a Hash32,
    /// The listing, in key order.
    pub objects: &'a [StoredObject],
}

pub type Reader = fn(&Input) -> Reading;

/// Every wired reader. Add an adapter here when a reader crate lands on `integration`.
/// (`caphub verify` and `caphub watch` call pb-releaselog too, and run the JSON vectors themselves.)
pub fn readers() -> Vec<(&'static str, Reader)> {
    vec![("pb-releaselog", pb_releaselog_reader)]
}

/// pb-releaselog's `LogVerifier`, fed key by key the way box-freshness feeds it from an S3 listing.
fn pb_releaselog_reader(input: &Input) -> Reading {
    use crate::fixtures::releaselog::Checksum;
    use pb_releaselog::{entry_key, AlarmKind, LogVerifier, Outcome, StoredEntry};
    let mut v = LogVerifier::new(input.trust_root.clone());
    let mut reading = Reading {
        effects: Vec::new(),
        paused_at: None,
        equivocations: Vec::new(),
    };
    for k in 1u64.. {
        let se = match input.objects.iter().find(|o| o.key == k) {
            None => StoredEntry {
                key: entry_key(k),
                stored_at: 0,
                versions: 0,
                delete_markers: 0,
                full_object_checksum: false,
                bytes: Err("no such key".into()),
            },
            // F§34.1: a checksum mismatch or failed read is a transient pause (Err); a missing
            // full-object checksum is a deterministic no-op (bytes, full_object_checksum = false).
            Some(o) => StoredEntry {
                key: o.key_name(),
                stored_at: o.stored_at,
                versions: o.versions.len() as u32,
                delete_markers: u32::from(o.delete_marker),
                full_object_checksum: o.checksum != Checksum::Missing,
                bytes: if !o.fetchable || o.checksum == Checksum::Mismatch {
                    Err(format!("{:?}", o.checksum))
                } else {
                    o.versions
                        .first()
                        .cloned()
                        .ok_or_else(|| "no version".to_string())
                },
            },
        };
        match v.push(&se) {
            Err(_) => {
                reading.paused_at = Some(k);
                return reading;
            }
            Ok(p) => {
                if p.alarms
                    .iter()
                    .any(|a| matches!(a.kind, AlarmKind::Equivocation { .. }))
                {
                    reading.equivocations.push(k);
                }
                match p.outcome {
                    Outcome::Applied => reading.effects.push((k, Effect::Applied)),
                    Outcome::Ignored => reading.effects.push((k, Effect::NoOp)),
                    Outcome::EndOfLog => return reading,
                }
            }
        }
    }
    reading
}

/// Runs `input` through every wired reader and asserts each returns `expected`.
#[track_caller]
pub fn assert_all_read(input: &Input, expected: &Reading) {
    let rs = readers();
    if rs.is_empty() {
        pending(
            "box-freshness",
            "no release-log reader wired yet (box-freshness; caphub-verify and pb-watch use the vectors)",
        );
    }
    for (name, read) in rs {
        assert_eq!(&read(input), expected, "release-log reader `{name}`");
    }
}
