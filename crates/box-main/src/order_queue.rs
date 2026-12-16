//! The fair queue in front of the order path: one line per tenant.
//!
//! - A tenant's orders start one after the other, first in, first out. An order keeps its tenant's [`Turn`] from its
//!   start until its approval is recorded (or it is answered without one); sending and everything after it run without
//!   the turn. The turn is also what makes checks plus approved write exclusive per tenant.
//! - Every tenant has its own turn, and tenants share nothing they could wait for. So the first order in each line
//!   starts at once, however long the other lines are: there is no shared place to hand round.
//! - A waiting order starts only before its deadline. [`Lane::next`] is the only place where an order starts; it runs
//!   under the queue's lock and passes over orders past their deadline. [`FairQueue::withdraw`] takes an order out under the
//!   same lock. So an order that was answered "not started" never starts.
//! - `max_held` bounds memory, not trading; see [`crate::orders::OrderConfig::max_held_orders`].

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use pb_formats::TenantId;
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::orders::OrderKey;

pub(crate) struct FairQueue {
    max_held: usize,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    lanes: HashMap<TenantId, Lane>,
    /// Orders with a [`Place`], waiting or running, over all tenants.
    held: usize,
    next_id: u64,
}

/// One tenant's line. It exists only while the tenant has an order with a [`Place`].
#[derive(Default)]
struct Lane {
    held: usize,
    /// The order that has the tenant's turn. `None` only while nobody waits who may still start.
    turn: Option<u64>,
    /// In order of arrival, so ids and deadlines only grow from front to back.
    waiting: VecDeque<Waiter>,
}

struct Waiter {
    id: u64,
    deadline: Instant,
    /// Sent: the order has started. Dropped: it never will.
    start: oneshot::Sender<()>,
}

impl Lane {
    /// Ends the current turn and starts the next waiting order whose deadline has not passed. One past its deadline
    /// stays in the line until its own task or caller takes it out, and so learns that it never started.
    ///
    /// A per-account rate limit belongs here: pass over a waiter whose exchange account has no allowance left now,
    /// leave it in its place, and call this again when the allowance is back.
    fn next(&mut self, now: Instant) {
        self.turn = None;
        while let Some(i) = self.waiting.iter().position(|w| now < w.deadline) {
            let Some(w) = self.waiting.remove(i) else {
                return;
            };
            if w.start.send(()).is_ok() {
                self.turn = Some(w.id);
                return;
            }
        }
    }

    /// Takes a waiting order out of the line; false if it is not waiting.
    fn remove(&mut self, id: u64) -> bool {
        match self.waiting.binary_search_by_key(&id, |w| w.id) {
            Ok(i) => self.waiting.remove(i).is_some(),
            Err(_) => false,
        }
    }
}

impl State {
    /// Whether one more order of `tenant` may be held. Below 7/8 of `max`: always. Above it the tenant that holds the
    /// most orders gets no more, so the last eighth is for the others (also when all orders of the largest one are
    /// running and none can be taken back). At `max` the longest line loses its newest order to a tenant with a
    /// shorter one. The scans run only under that pressure.
    fn make_room(&mut self, tenant: &TenantId, max: usize) -> bool {
        if self.held < max - max / 8 {
            return true;
        }
        let (held, waiting) = self
            .lanes
            .get(tenant)
            .map_or((0, 0), |l| (l.held, l.waiting.len()));
        let most_held_by_another = self
            .lanes
            .iter()
            .filter(|(t, _)| *t != tenant)
            .map(|(_, l)| l.held)
            .max()
            .unwrap_or(0);
        if held >= most_held_by_another {
            return false;
        }
        if self.held < max {
            return true;
        }
        match self.lanes.values_mut().max_by_key(|l| l.waiting.len()) {
            // Never the same tenant: its line is not longer than itself plus one.
            Some(longest) if longest.waiting.len() > waiting + 1 => {
                // Its task wakes, answers "not started" and gives its place back.
                longest.waiting.pop_back();
                true
            }
            _ => false,
        }
    }
}

impl FairQueue {
    pub(crate) fn new(max_held: usize) -> Arc<Self> {
        Arc::new(FairQueue {
            max_held,
            state: Mutex::new(State::default()),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Puts an order at the end of its tenant's line. `None`: the memory ceiling is reached and this tenant is the one
    /// to refuse.
    pub(crate) fn join(
        self: &Arc<Self>,
        key: &Arc<OrderKey>,
        deadline: Instant,
    ) -> Option<(Place, oneshot::Receiver<()>)> {
        let mut guard = self.lock();
        let s = &mut *guard;
        if !s.make_room(&key.tenant, self.max_held) {
            return None;
        }
        let id = s.next_id;
        s.next_id += 1;
        s.held += 1;
        let (start, started) = oneshot::channel();
        let lane = s.lanes.entry(key.tenant.clone()).or_default();
        lane.held += 1;
        lane.waiting.push_back(Waiter {
            id,
            deadline,
            start,
        });
        if lane.turn.is_none() {
            lane.next(Instant::now());
        }
        let place = Place {
            queue: self.clone(),
            key: key.clone(),
            id,
            deadline,
        };
        Some((place, started))
    }

    /// Takes a waiting order out of its line: true means it has not started and never will.
    pub(crate) fn withdraw(&self, tenant: &TenantId, id: u64) -> bool {
        self.lock()
            .lanes
            .get_mut(tenant)
            .is_some_and(|l| l.remove(id))
    }

    /// Tenants with an order waiting or running.
    pub(crate) fn tenants(&self) -> usize {
        self.lock().lanes.len()
    }
}

/// An order's place in the queue, from its arrival until its task ends (also by panic).
pub(crate) struct Place {
    queue: Arc<FairQueue>,
    key: Arc<OrderKey>,
    id: u64,
    deadline: Instant,
}

impl Place {
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// Waits for the tenant's turn. `None`: the order has not started and never will.
    pub(crate) async fn turn(&self, mut started: oneshot::Receiver<()>) -> Option<Turn<'_>> {
        let granted = match tokio::time::timeout_at(self.deadline, &mut started).await {
            Ok(r) => r.is_ok(),
            // Not in the line any more: it was started or dropped just before, and `started` already says which.
            Err(_) => !self.queue.withdraw(&self.key.tenant, self.id) && started.await.is_ok(),
        };
        granted.then(|| Turn { place: self })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut guard = self.queue.lock();
        let s = &mut *guard;
        let Some(lane) = s.lanes.get_mut(&self.key.tenant) else {
            return;
        };
        lane.remove(self.id);
        // Started, but the task ended before it took the turn.
        if lane.turn == Some(self.id) {
            lane.next(Instant::now());
        }
        lane.held -= 1;
        s.held -= 1;
        if lane.held == 0 {
            s.lanes.remove(&self.key.tenant);
        }
    }
}

/// The tenant's turn. Dropping it starts the tenant's next order.
pub(crate) struct Turn<'a> {
    place: &'a Place,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut guard = self.place.queue.lock();
        if let Some(lane) = guard.lanes.get_mut(&self.place.key.tenant) {
            if lane.turn == Some(self.place.id) {
                lane.next(Instant::now());
            }
        }
    }
}
