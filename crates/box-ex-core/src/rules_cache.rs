//! The adapters' cache of instrument rules (tick, lot step, minimum). Rules are read on first use and kept. When an
//! order does not fit the kept steps they are read once more, because the exchange may have changed them; the order
//! itself is never changed.

use crate::adapter::{OrderPlan, PlanRefusal};
use crate::error::AdapterError;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// At most one re-read per instrument in this time, however many orders do not fit: callers cannot turn refusals
/// into a flood of requests to the exchange.
pub const REREAD_INTERVAL: Duration = Duration::from_secs(60);

struct Entry<T> {
    value: T,
    /// When the last re-read was started, successful or not.
    reread_at: Option<Instant>,
}

/// What an adapter keeps per instrument, by qualified symbol. Only instruments the exchange answered for get an entry,
/// and the re-read times live in the entries.
pub struct RulesCache<T> {
    entries: Mutex<HashMap<String, Entry<T>>>,
}

impl<T> Default for RulesCache<T> {
    fn default() -> Self {
        RulesCache {
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl<T: Clone> RulesCache<T> {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Entry<T>>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn get(&self, key: &str) -> Option<T> {
        self.lock().get(key).map(|e| e.value.clone())
    }

    /// Stores `value`, keeping the time of the last re-read.
    fn put(&self, key: &str, value: T) {
        let mut entries = self.lock();
        let reread_at = entries.get(key).and_then(|e| e.reread_at);
        entries.insert(key.to_string(), Entry { value, reread_at });
    }

    /// Whether a re-read may start at `now`. A `true` uses up the interval, also when the read then fails.
    fn claim_reread(&self, key: &str, now: Instant) -> bool {
        let mut entries = self.lock();
        let Some(e) = entries.get_mut(key) else {
            return false;
        };
        if e.reread_at
            .is_some_and(|t| now.saturating_duration_since(t) < REREAD_INTERVAL)
        {
            return false;
        }
        e.reread_at = Some(now);
        true
    }

    /// The kept value, or `read`'s, which is then kept. `read` is not started when there is a kept value.
    pub async fn get_or_read(
        &self,
        key: &str,
        read: impl Future<Output = Result<T, AdapterError>>,
    ) -> Result<T, AdapterError> {
        if let Some(v) = self.get(key) {
            return Ok(v);
        }
        let v = read.await?;
        self.put(key, v.clone());
        Ok(v)
    }

    /// Plans an order with the kept value, or with `read`'s when there is none. If the kept steps refuse the order,
    /// `read` runs (at most once per [`REREAD_INTERVAL`]), its answer replaces the kept value and the order is planned
    /// once more. When it may not run or fails, the first refusal stands and the kept value stays.
    pub async fn plan(
        &self,
        key: &str,
        read: impl Future<Output = Result<T, AdapterError>>,
        plan: impl Fn(&T) -> Result<OrderPlan, PlanRefusal>,
    ) -> Result<OrderPlan, AdapterError> {
        let Some(kept) = self.get(key) else {
            let v = read.await?;
            self.put(key, v.clone());
            return plan(&v).map_err(AdapterError::from);
        };
        let refusal = match plan(&kept) {
            Err(PlanRefusal::StepMismatch(e)) => e,
            other => return other.map_err(AdapterError::from),
        };
        if !self.claim_reread(key, Instant::now()) {
            return Err(refusal);
        }
        match read.await {
            Ok(fresh) => {
                self.put(key, fresh.clone());
                plan(&fresh).map_err(AdapterError::from)
            }
            Err(_) => Err(refusal),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One re-read per instrument and interval; a new value does not reset the interval; an instrument that was
    /// never read has nothing to re-read and gets no entry.
    #[test]
    fn rereads_are_limited_per_instrument() {
        let c = RulesCache::default();
        let t = Instant::now();
        assert!(!c.claim_reread("a", t), "never read");
        assert!(c.lock().is_empty());
        c.put("a", 1);
        c.put("b", 1);
        assert!(c.claim_reread("a", t));
        c.put("a", 2);
        assert_eq!(c.get("a"), Some(2));
        assert!(!c.claim_reread("a", t));
        assert!(!c.claim_reread("a", t + REREAD_INTERVAL - Duration::from_millis(1)));
        assert!(c.claim_reread("b", t), "another instrument");
        assert!(c.claim_reread("a", t + REREAD_INTERVAL));
        assert!(!c.claim_reread("a", t + REREAD_INTERVAL));
    }
}
