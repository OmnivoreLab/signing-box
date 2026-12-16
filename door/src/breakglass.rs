//! Break-glass entries naming this door (FORMATS §71.24): the door has no shell path, so such an entry is never
//! honoured; it is raised as an alarm in the journal, once per entry.

use pb_releaselog::LogReport;

/// What the door has already alarmed on.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Seen {
    /// Highest break-glass seq already handled (any server).
    pub last_seq: u64,
    /// `break_glass_total` at the last check.
    pub total: u64,
    /// At least one check has run since the door started (the first one has no baseline).
    pub initialised: bool,
}

/// Printable ASCII only, at most 120 characters: the fields are signed content, but still text from the log.
fn clean(s: &str) -> String {
    s.chars()
        // No quote either: the reason is shown inside quotes and must not be able to end them.
        .filter(|c| (c.is_ascii_graphic() && *c != '"') || *c == ' ')
        .take(120)
        .collect()
}

/// Alarms for break-glass entries naming `server_id` that are new since `seen`, and the updated `seen`.
/// If the report dropped entries the door never saw (more new ones than it lists), that is an alarm too.
pub fn check(report: &LogReport, server_id: &str, seen: &Seen) -> (Vec<String>, Seen) {
    let mut alarms = Vec::new();
    let new: Vec<_> = report
        .break_glass
        .iter()
        .filter(|b| b.seq > seen.last_seq)
        .collect();
    let new_total = report.break_glass_total.saturating_sub(seen.total);
    // The first check after a start has no baseline: entries dropped before the door ran are not news.
    let first = !seen.initialised;
    if !first && new_total > new.len() as u64 {
        alarms.push(format!(
            "{} break-glass entries were not listed by the log report; check the release log",
            new_total - new.len() as u64
        ));
    }
    for b in &new {
        if b.server_id == server_id {
            alarms.push(format!(
                "break-glass entry seq {} names this door ({} min, reason \"{}\"): not honoured, the door has no shell path",
                b.seq,
                b.minutes,
                clean(&b.reason)
            ));
        }
    }
    let next = Seen {
        last_seq: new.iter().map(|b| b.seq).max().unwrap_or(seen.last_seq),
        total: report.break_glass_total.max(seen.total),
        initialised: true,
    };
    (alarms, next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_formats::common::Hash32;
    use pb_releaselog::BreakGlassSeen;
    use std::collections::BTreeMap;

    fn report(entries: &[(u64, &str)], total: u64) -> LogReport {
        LogReport {
            integrations: Default::default(),
            log_id: Hash32("00".repeat(32)),
            head_seq: 0,
            head_hash: Hash32("00".repeat(32)),
            keys_read: 0,
            key_set_version: 1,
            activations: vec![],
            switched_off: vec![],
            alarms: vec![],
            alarms_total: 0,
            equivocations_total: 0,
            first_equivocation: None,
            single_signer_forks: BTreeMap::new(),
            signed_refused_first: 0,
            stray_keys: vec![],
            beyond_end: vec![],
            fresh: true,
            box_versions_off: BTreeMap::new(),
            box_version_periods: BTreeMap::new(),
            releases: BTreeMap::new(),
            dev_passed: vec![],
            dev_runner_since: None,
            last_off_all: None,
            last_off_box_version: BTreeMap::new(),
            enrolled_servers: BTreeMap::new(),
            break_glass: entries
                .iter()
                .map(|(seq, id)| BreakGlassSeen {
                    seq: *seq,
                    server_id: id.to_string(),
                    minutes: 60,
                    reason: "fix\u{1b}[31m disk".into(),
                    stored_at: 0,
                })
                .collect(),
            break_glass_total: total,
        }
    }

    #[test]
    fn s71_24_break_glass_naming_the_door_alarms_once_and_is_cleaned() {
        let r = report(&[(5, "door-dev-1"), (6, "watch-1")], 2);
        let (a, seen) = check(&r, "door-dev-1", &Seen::default());
        assert_eq!(a.len(), 1);
        assert!(a[0].contains("seq 5") && a[0].contains("not honoured"));
        assert!(!a[0].contains('\u{1b}'), "control characters are dropped");
        assert_eq!(
            seen,
            Seen {
                last_seq: 6,
                total: 2,
                initialised: true
            }
        );
        // The next check with nothing new raises nothing.
        assert!(check(&r, "door-dev-1", &seen).0.is_empty());
    }

    #[test]
    fn s71_24_other_servers_raise_nothing() {
        let r = report(&[(5, "watch-1")], 1);
        assert!(check(&r, "door-dev-1", &Seen::default()).0.is_empty());
    }

    #[test]
    fn s71_24_entries_dropped_from_the_report_are_an_alarm() {
        // 300 applied since the last check, but only 256 listed.
        let listed: Vec<(u64, &str)> = (45..=300).map(|s| (s, "watch-1")).collect();
        let r = report(&listed, 300);
        let seen = Seen {
            last_seq: 1,
            total: 1,
            initialised: true,
        };
        let (a, _) = check(&r, "door-dev-1", &seen);
        assert!(a
            .iter()
            .any(|m| m.contains("43 break-glass entries were not listed")));
    }

    #[test]
    fn s71_24_first_check_after_a_restart_has_no_false_dropped_alarm() {
        let mut listed: Vec<(u64, &str)> = (45..=299).map(|s| (s, "watch-1")).collect();
        listed.push((300, "door-dev-1"));
        let (a, seen) = check(&report(&listed, 300), "door-dev-1", &Seen::default());
        assert_eq!(a.len(), 1, "{a:?}");
        assert!(a[0].contains("seq 300"));
        assert_eq!(
            seen,
            Seen {
                last_seq: 300,
                total: 300,
                initialised: true
            }
        );
    }

    #[test]
    fn s71_24_later_check_alarms_only_on_entries_after_the_last_seen() {
        let (_, seen) = check(
            &report(&[(5, "door-dev-1")], 1),
            "door-dev-1",
            &Seen::default(),
        );
        let r = report(&[(5, "door-dev-1"), (9, "watch-1"), (12, "door-dev-1")], 3);
        let (a, seen) = check(&r, "door-dev-1", &seen);
        assert_eq!(a.len(), 1, "{a:?}");
        assert!(a[0].contains("seq 12"));
        assert_eq!(
            seen,
            Seen {
                last_seq: 12,
                total: 3,
                initialised: true
            }
        );
    }

    #[test]
    fn s71_24_dropped_count_is_relative_to_the_last_check() {
        let seen = Seen {
            last_seq: 6,
            total: 2,
            initialised: true,
        };
        // 298 applied since (seq 7..=304), only the newest 256 listed: 42 never seen.
        let listed: Vec<(u64, &str)> = (49..=304).map(|s| (s, "watch-1")).collect();
        let (a, next) = check(&report(&listed, 300), "door-dev-1", &seen);
        assert_eq!(
            a,
            vec![
                "42 break-glass entries were not listed by the log report; check the release log"
                    .to_string()
            ]
        );
        assert_eq!(
            next,
            Seen {
                last_seq: 304,
                total: 300,
                initialised: true
            }
        );
        // Everything new is listed: no dropped-entries alarm.
        let (a, _) = check(&report(&[(7, "watch-1")], 3), "door-dev-1", &seen);
        assert!(a.is_empty(), "{a:?}");
    }

    #[test]
    fn s71_24_reason_is_printable_ascii_and_bounded() {
        let mut r = report(&[(5, "door-dev-1")], 1);
        r.break_glass[0].reason = format!("\u{e9}\n\t\"{}", "x".repeat(500));
        let (a, _) = check(&r, "door-dev-1", &Seen::default());
        assert!(a[0].chars().all(|c| c.is_ascii_graphic() || c == ' '));
        assert!(a[0].contains(&format!("\"{}\"", "x".repeat(120))));
        assert!(!a[0].contains(&"x".repeat(121)));
    }

    #[test]
    fn s71_24_server_id_must_match_exactly() {
        let r = report(&[(5, "door-dev-10"), (6, "DOOR-DEV-1"), (7, "door-dev")], 3);
        assert!(check(&r, "door-dev-1", &Seen::default()).0.is_empty());
    }

    #[test]
    fn s71_24_burst_after_an_empty_start_still_reports_dropped_entries() {
        // Nothing at start: the first check sets the baseline even with an empty report.
        let (a, seen) = check(&report(&[], 0), "door-dev-1", &Seen::default());
        assert!(a.is_empty());
        assert!(seen.initialised);
        // 300 arrive within one tick, only 256 listed: 44 never seen.
        let listed: Vec<(u64, &str)> = (45..=300).map(|s| (s, "watch-1")).collect();
        let (a, _) = check(&report(&listed, 300), "door-dev-1", &seen);
        assert!(
            a.iter()
                .any(|m| m.contains("44 break-glass entries were not listed")),
            "{a:?}"
        );
    }
}
