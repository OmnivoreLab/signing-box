//! box-records' `VersionStatus` over the release log (FORMATS §34, §61.4, §67.12, §67.15): which box versions are
//! switched off, at one release-log head. Owner: box-transport.
//!
//! A snapshot is one consistent view: the head seq is read before and after the switch list, and if a refresh landed
//! in between there is no snapshot (the caller retries or fails closed). Not fresh means no snapshot. Only
//! `BoxVersion` switches name a version; other scopes (exchange, tenant, account, identity, all) are box-limits' and
//! box-main's order checks, not a signer's status.

use box_records::{VersionSnapshot, VersionStatus};
use pb_formats::releaselog::SwitchScope;

/// The release-log reads a snapshot needs (a seam for tests; [`box_freshness::follower::ReleaseLogFollower`] is the
/// real one).
pub trait LogView: Send + Sync {
    /// The head seq, or `None` while not fresh.
    fn head_seq(&self) -> Option<u64>;
    /// The switched-off scopes at the head, or `None` while not fresh.
    fn switched_off(&self) -> Option<Vec<SwitchScope>>;
}

impl LogView for box_freshness::follower::ReleaseLogFollower {
    fn head_seq(&self) -> Option<u64> {
        box_freshness::follower::ReleaseLogFollower::head_seq(self)
    }
    fn switched_off(&self) -> Option<Vec<SwitchScope>> {
        box_freshness::follower::ReleaseLogFollower::switched_off(self)
    }
}

/// box-main's `VersionStatus`: the one place outside box-records that makes a `VersionSnapshot`.
pub struct ReleaseLogVersions<L>(pub L);

impl<L: LogView> VersionStatus for ReleaseLogVersions<L> {
    // §71.13: listed in scripts/gated-constructors.list (owner: box-transport).
    #[allow(clippy::disallowed_methods)]
    fn snapshot(&self) -> Option<VersionSnapshot> {
        let seq = self.0.head_seq()?;
        let off = self.0.switched_off()?;
        // A refresh between the two reads would mix two heads: no snapshot.
        if self.0.head_seq()? != seq {
            return None;
        }
        Some(VersionSnapshot::new(
            seq,
            off.into_iter().filter_map(|s| match s {
                SwitchScope::BoxVersion { pcr0 } => Some(pcr0),
                _ => None,
            }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Head seqs answered in turn, and one switch list.
    struct Log {
        seqs: Mutex<Vec<Option<u64>>>,
        off: Option<Vec<SwitchScope>>,
    }

    impl LogView for Log {
        fn head_seq(&self) -> Option<u64> {
            self.seqs.lock().unwrap().remove(0)
        }
        fn switched_off(&self) -> Option<Vec<SwitchScope>> {
            self.off.clone()
        }
    }

    fn log(seqs: &[Option<u64>], off: Option<Vec<SwitchScope>>) -> ReleaseLogVersions<Log> {
        ReleaseLogVersions(Log {
            seqs: Mutex::new(seqs.to_vec()),
            off,
        })
    }

    // §34 + §67.12: a fresh, unchanged head gives a snapshot of exactly the switched-off box versions at that seq.
    #[test]
    fn snapshot_names_switched_off_box_versions() {
        let off = vec![
            SwitchScope::BoxVersion { pcr0: "aa".into() },
            SwitchScope::All,
            SwitchScope::BoxVersion { pcr0: "bb".into() },
        ];
        let s = log(&[Some(7), Some(7)], Some(off)).snapshot().unwrap();
        assert_eq!(s.log_seq(), 7);
        assert!(s.switched_off("aa") && s.switched_off("bb"));
        assert!(!s.switched_off("cc"));
    }

    // §61.4: not fresh (either read), or a refresh between the reads, gives no snapshot: the caller fails closed.
    #[test]
    fn stale_or_moving_log_gives_no_snapshot() {
        assert!(log(&[None], Some(vec![])).snapshot().is_none());
        assert!(log(&[Some(7)], None).snapshot().is_none());
        assert!(log(&[Some(7), Some(8)], Some(vec![])).snapshot().is_none());
        assert!(log(&[Some(7), None], Some(vec![])).snapshot().is_none());
    }
}
