//! Which box version the door runs (FORMATS §71.24).
//!
//! At 00:00 UTC the door runs the newest activation visible before that midnight that has no off switch. An off
//! switch for the running version moves the door at once to the newest version still on, under the same midnight
//! cutoff (a version activated today still waits for tonight). One function gives both: the version for "now" uses
//! the most recent midnight as the cutoff, and the controller swaps whenever it differs from what runs.

use pb_formats::common::UnixMillis;
use pb_releaselog::{Activation, LogReport};

pub const DAY_MS: i64 = 86_400_000;

/// The most recent 00:00 UTC at or before `now`.
pub fn last_midnight(now: UnixMillis) -> UnixMillis {
    now.div_euclid(DAY_MS) * DAY_MS
}

/// The version the door should run at `now`, or None if no activated version is on.
/// `failed` lists PCR0s that failed their health check since the last midnight; they are skipped until then.
/// `running_pcr0`: the version this door started and runs; it is kept while activated, on and not failed.
/// `box_running`: a version is running. Only then does the midnight cutoff apply (§71.24: a running version hands over
/// at a turnover-day boundary). With no box running there is nothing to hand over, so the newest activation without
/// an off switch starts at once (§71.78: first install, every version switched off, running activation missing).
pub fn desired<'a>(
    report: &'a LogReport,
    now: UnixMillis,
    failed: &[String],
    box_running: bool,
    running_pcr0: Option<&str>,
) -> Option<&'a Activation> {
    let cutoff = if box_running {
        last_midnight(now)
    } else {
        UnixMillis::MAX
    };
    report
        .activations
        .iter()
        // The running version stays a candidate whatever its time (§71.78 may have started it today): without this the
        // next tick would stop it, or swap back to an older version, mid-day. Off switches and failures still apply,
        // and a newer activation from before the last midnight still takes over (highest seq wins).
        .filter(|a| a.stored_at < cutoff || running_pcr0 == Some(a.pcr0.as_str()))
        .filter(|a| !report.box_versions_off.contains_key(&a.pcr0))
        .filter(|a| !failed.contains(&a.pcr0))
        .max_by_key(|a| a.seq)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_formats::common::Hash32;
    use pb_formats::releaselog::Pcrs;
    use std::collections::BTreeMap;

    const D: i64 = 20_000 * DAY_MS; // some midnight

    fn act(seq: u64, pcr0: &str, stored_at: i64) -> Activation {
        Activation {
            seq,
            release_seq: seq - 1,
            pcr0: pcr0.into(),
            pcrs: Pcrs {
                pcr0: pcr0.into(),
                pcr1: "1".into(),
                pcr2: "2".into(),
            },
            fast_lane: false,
            stored_at: (stored_at),
        }
    }

    fn report(acts: Vec<Activation>, off: &[&str]) -> LogReport {
        let h = Hash32("00".repeat(32));
        LogReport {
            integrations: Default::default(),
            log_id: h.clone(),
            head_seq: 0,
            head_hash: h,
            keys_read: 0,
            key_set_version: 1,
            activations: acts,
            switched_off: vec![],
            alarms: vec![],
            alarms_total: 0,
            equivocations_total: 0,
            first_equivocation: None,
            single_signer_forks: BTreeMap::new(),
            signed_refused_first: 0,
            enrolled_servers: BTreeMap::new(),
            break_glass: vec![],
            break_glass_total: 0,
            stray_keys: vec![],
            beyond_end: vec![],
            fresh: true,
            box_versions_off: off.iter().map(|p| (p.to_string(), D)).collect(),
            box_version_periods: BTreeMap::new(),
            releases: BTreeMap::new(),
            dev_passed: vec![],
            dev_runner_since: None,
            last_off_all: None,
            last_off_box_version: BTreeMap::new(),
        }
    }

    #[test]
    fn midnight_floor() {
        assert_eq!(last_midnight(D + 5), D);
        assert_eq!(last_midnight(D), D);
        assert_eq!(last_midnight(D - 1), D - DAY_MS);
    }

    #[test]
    fn s71_24_activation_waits_for_midnight() {
        let r = report(vec![act(2, "a", D - DAY_MS), act(4, "b", D + 1_000)], &[]);
        // Visible today: still "a" until the next 00:00 UTC.
        assert_eq!(
            desired(&r, D + 3_600_000, &[], true, None).unwrap().pcr0,
            "a"
        );
        assert_eq!(desired(&r, D + DAY_MS, &[], true, None).unwrap().pcr0, "b");
        // Visible exactly at midnight is not "before" it.
        let r = report(vec![act(2, "a", D - DAY_MS), act(4, "b", D)], &[]);
        assert_eq!(desired(&r, D + 1, &[], true, None).unwrap().pcr0, "a");
    }

    #[test]
    fn s71_24_newest_activation_wins_including_rollback() {
        // Rolling back is a newer activation naming an older version.
        let r = report(
            vec![
                act(2, "a", D - 3 * DAY_MS),
                act(4, "b", D - 2 * DAY_MS),
                act(6, "a", D - DAY_MS),
            ],
            &[],
        );
        assert_eq!(desired(&r, D + 1, &[], true, None).unwrap().seq, 6);
    }

    #[test]
    fn s71_24_off_switch_moves_at_once_to_newest_still_on() {
        let r = report(
            vec![act(2, "a", D - 2 * DAY_MS), act(4, "b", D - DAY_MS)],
            &["b"],
        );
        assert_eq!(desired(&r, D + 60_000, &[], true, None).unwrap().pcr0, "a");
    }

    #[test]
    fn s71_24_nothing_on_runs_nothing() {
        let r = report(vec![act(2, "a", D - DAY_MS)], &["a"]);
        assert!(desired(&r, D + 1, &[], true, None).is_none());
        assert!(desired(&report(vec![], &[]), D, &[], true, None).is_none());
    }

    #[test]
    fn s71_24_failed_version_skipped_until_midnight() {
        let r = report(
            vec![act(2, "a", D - 2 * DAY_MS), act(4, "b", D - DAY_MS)],
            &[],
        );
        assert_eq!(
            desired(&r, D + 1, &["b".into()], true, None).unwrap().pcr0,
            "a"
        );
    }

    #[test]
    fn s71_78_nothing_running_starts_newest_activation_at_once() {
        // Visible only since today: with no box running it starts now, not at midnight.
        let r = report(vec![act(2, "a", D + 1_000)], &[]);
        assert_eq!(desired(&r, D + 60_000, &[], false, None).unwrap().pcr0, "a");
        let r = report(vec![act(2, "a", D - DAY_MS), act(4, "b", D + 1_000)], &[]);
        assert_eq!(desired(&r, D + 60_000, &[], false, None).unwrap().pcr0, "b");
    }

    #[test]
    fn s71_78_a_running_version_still_waits_for_midnight() {
        let r = report(vec![act(2, "a", D - DAY_MS), act(4, "b", D + 1_000)], &[]);
        assert_eq!(desired(&r, D + 60_000, &[], true, None).unwrap().pcr0, "a");
    }

    #[test]
    fn s71_78_switched_off_or_failed_never_started_and_none_stays_none() {
        let r = report(
            vec![act(2, "a", D - DAY_MS), act(4, "b", D + 1_000)],
            &["b"],
        );
        assert_eq!(desired(&r, D + 60_000, &[], false, None).unwrap().pcr0, "a");
        let r = report(vec![act(4, "b", D + 1_000)], &["b"]);
        assert!(desired(&r, D + 60_000, &[], false, None).is_none());
        let r = report(vec![act(4, "b", D + 1_000)], &[]);
        assert!(desired(&r, D + 60_000, &["b".into()], false, None).is_none());
        assert!(desired(&report(vec![], &[]), D, &[], false, None).is_none());
    }
}
