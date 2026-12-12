//! Opening box-records' statement replay set at start (FORMATS §5.6, §13.2, §20.3, §21.4).
//!
//! The set starts closed (every claim → `ReplayUnavailable`). box-records opens it either after seeding this box's own
//! `StatementAccepted` records, or on a deployment's first boot. Neither input is available safely here: no ledger
//! query returns this box's `StatementAccepted` records across identity streams, and `box-boots/latest` can't vouch
//! for a first boot (§71: any answer means "no previous boot, unverified").
//!
//! So the box seeds with **no** records and a window starting at **this boot's trusted now**. A claim then needs
//! `not_before >= boot`, i.e. `issued_at >= boot + 5 min`. Every statement an earlier boot accepted was issued before
//! this boot, so none can be claimed again: no replay across a restart. The cost is that for about five minutes
//! after each start, statements answer 503 (`ReplayUnavailable`), fail closed, until fresh ones clear the window.

use box_records::{Clock, LedgerWriter, Recorder};
use pb_formats::record::BoxRecord;

/// Open the replay set for statements issued after this boot (see the module docs). `false` (the set stays closed,
/// fail closed) only if box-records refuses, e.g. it was already opened.
pub fn open_after_boot<W: LedgerWriter, C: Clock>(
    recorder: &Recorder<W, C>,
    boot_trusted_now_ms: i64,
) -> bool {
    recorder
        .seed_accepted_statements(std::iter::empty::<&BoxRecord>(), boot_trusted_now_ms)
        .is_ok()
        && recorder.mark_replay_ready_after_seed().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use box_records::testing::{FixedClock, MemoryLedger};
    use box_records::RecordKey;
    use pb_formats::Hash32;
    use std::sync::Arc;

    const T0: i64 = 1_796_600_000_123;

    fn recorder() -> Recorder<Arc<MemoryLedger>, FixedClock> {
        Recorder::with_clock(
            RecordKey::from_seed(&[7u8; 32]).unwrap(),
            "a1".repeat(48),
            Arc::new(MemoryLedger::new()),
            FixedClock::at(T0),
        )
        .unwrap()
    }

    // §21.4 + §13.2: before the set is opened every claim fails closed; once opened at boot, a statement issued
    // before this boot (not_before < boot) can't be claimed (it may have been accepted by the previous boot), a fresh
    // one is claimed exactly once.
    #[test]
    fn formats_21_4_no_statement_from_before_this_boot_is_claimable() {
        let r = recorder();
        let id = Hash32::of(b"identity");
        let (old, fresh) = (Hash32::of(b"old"), Hash32::of(b"fresh"));
        assert!(
            r.claim_statement(&id, &fresh, T0).is_err(),
            "closed until opened"
        );
        assert!(open_after_boot(&r, T0));
        assert!(
            r.claim_statement(&id, &old, T0 - 1).is_err(),
            "issued before boot"
        );
        assert_eq!(r.claim_statement(&id, &fresh, T0).ok(), Some(true));
        assert_eq!(
            r.claim_statement(&id, &fresh, T0).ok(),
            Some(false),
            "replay"
        );
        assert!(!open_after_boot(&r, T0), "opened once");
    }
}
