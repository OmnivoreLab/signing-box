//! Whether an earlier attempt of a request can have left PB's side before this one.
//!
//! The box can say that nothing of a request id was ever signed or sent as far as it has seen, but not that no earlier
//! copy of the request is still on its way to it. This sidecar is where the copies leave from, so it remembers the ids
//! it handed over. It has no lasting memory: for an id made before it started it vouches for nothing. An id's own time
//! (UUIDv7) says when it was made; PB makes its ids on this sidecar's clock.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::order::uuid_v7_millis;

/// A memory ceiling. When it is reached everything is forgotten, as by a restart.
const MAX_IDS: usize = 65_536;

pub struct Attempts(Mutex<Seen>);

struct Seen {
    /// Nothing is known about ids made up to this time, Unix ms.
    since_ms: i64,
    /// Attempts of each id that may have left something behind, the running ones included.
    ids: HashMap<String, u32>,
    max: usize,
}

impl Seen {
    /// The id was made while this memory was kept.
    fn covers(&self, id: &str, now_ms: i64) -> bool {
        uuid_v7_millis(id).is_some_and(|t| self.since_ms < t && t <= now_ms)
    }
}

impl Attempts {
    /// `now_ms`: when this sidecar starts.
    pub fn new(now_ms: i64) -> Self {
        Self::with_max(now_ms, MAX_IDS)
    }

    fn with_max(now_ms: i64, max: usize) -> Self {
        Attempts(Mutex::new(Seen {
            since_ms: now_ms,
            ids: HashMap::new(),
            max,
        }))
    }

    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Certainly no attempt of this id was handed over before.
    pub fn never_tried(&self, id: &str, now_ms: i64) -> bool {
        let s = self.seen();
        s.covers(id, now_ms) && !s.ids.contains_key(id)
    }

    /// Before an attempt is handed over. Returns [`Self::never_tried`]. An attempt that is never finished stays.
    pub fn begin(&self, id: &str, now_ms: i64) -> bool {
        let mut s = self.seen();
        if s.ids.len() >= s.max && !s.ids.contains_key(id) {
            // Nothing forgotten here may count as never tried later, whatever time its id carries.
            let newest = s.ids.keys().filter_map(|i| uuid_v7_millis(i)).max();
            s.since_ms = s.since_ms.max(now_ms).max(newest.unwrap_or(now_ms));
            s.ids.clear();
        }
        let first = s.covers(id, now_ms) && !s.ids.contains_key(id);
        *s.ids.entry(id.to_owned()).or_insert(0) += 1;
        first
    }

    /// After an attempt. `first`: what [`Self::begin`] returned. `nothing_left`: this attempt is over and left nothing
    /// behind. True when both hold and no other attempt began meanwhile: then no attempt of the id can be live, and
    /// the id counts as never tried again.
    pub fn finish(&self, id: &str, now_ms: i64, first: bool, nothing_left: bool) -> bool {
        let mut s = self.seen();
        let certain = first && nothing_left && s.covers(id, now_ms) && s.ids.get(id) == Some(&1);
        if certain {
            s.ids.remove(id);
        }
        certain
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: i64 = 0x019a_fc3e_0000;

    /// The `n`th id made at `ms`.
    fn id(ms: i64, n: u32) -> String {
        let h = format!("{ms:012x}");
        format!("{}-{}-7000-8000-{n:012x}", &h[..8], &h[8..])
    }

    #[test]
    fn only_a_sole_attempt_that_left_nothing_is_certain() {
        let (a, now) = (Attempts::new(START), START + 10);
        let x = id(START + 1, 1);
        // Over with nothing left: the next attempt is as good as the first.
        for _ in 0..2 {
            let first = a.begin(&x, now);
            assert!(first);
            assert!(a.finish(&x, now, first, true));
        }
        // Lost once: in doubt for good.
        let first = a.begin(&x, now);
        assert!(!a.finish(&x, now, first, false));
        for _ in 0..2 {
            let first = a.begin(&x, now);
            assert!(!first);
            assert!(!a.finish(&x, now, first, true));
        }
        assert!(!a.never_tried(&x, now));
        assert!(a.never_tried(&id(START + 1, 2), now));
    }

    #[test]
    fn a_second_attempt_at_the_same_time_puts_both_in_doubt() {
        let (a, now) = (Attempts::new(START), START + 10);
        let x = id(START + 1, 1);
        let (one, two) = (a.begin(&x, now), a.begin(&x, now));
        assert!(one && !two);
        assert!(!a.finish(&x, now, one, true));
        assert!(!a.finish(&x, now, two, true));
    }

    #[test]
    fn an_id_from_before_the_start_or_from_the_future_is_in_doubt() {
        let (a, now) = (Attempts::new(START), START + 10);
        for ms in [START - 1, START, now + 1] {
            let x = id(ms, 1);
            let first = a.begin(&x, now);
            assert!(!first, "{ms}");
            assert!(!a.finish(&x, now, first, true), "{ms}");
        }
        assert!(!a.begin("not an id", now));
    }

    #[test]
    fn a_full_memory_forgets_like_a_restart() {
        let (a, now) = (Attempts::with_max(START, 2), START + 10);
        // One made ahead of the clock.
        let (x, ahead) = (id(START + 1, 1), id(START + 50, 2));
        let first = a.begin(&x, now);
        a.begin(&ahead, now);
        assert!(!a.begin(&id(START + 2, 3), now), "made before it forgot");
        assert!(!a.finish(&x, now, first, true));
        assert!(!a.never_tried(&x, now));
        assert!(!a.never_tried(&ahead, START + 60));
        assert!(a.never_tried(&id(START + 51, 4), START + 60));
    }
}
