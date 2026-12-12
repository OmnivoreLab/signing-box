//! Statement replay claims (FORMATS 5.6, 13.2, 20.3): clock steps, freshness at claim time,
//! seeding windows, cap.

use box_records::testing::{block_on, FixedClock, MemoryLedger};
use box_records::*;
use pb_formats::record::{BoxRecord, RecordHead};
use pb_formats::{Hash32, UnixMillis};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

const SEED: [u8; 32] = [7u8; 32];
const PCR0: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const T0: UnixMillis = 1_796_600_000_000;

fn h(s: &str) -> Hash32 {
    Hash32::of(s.as_bytes())
}

struct Shared(Arc<FixedClock>);
impl Clock for Shared {
    fn now(&self) -> pb_formats::time::TrustedNow {
        self.0.now()
    }
}

type R = Recorder<Arc<MemoryLedger>, Shared>;

fn recorder() -> (R, Arc<MemoryLedger>, Arc<FixedClock>) {
    let ledger = Arc::new(MemoryLedger::new());
    let clock = Arc::new(FixedClock::at(T0));
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        ledger.clone(),
        Shared(clock.clone()),
    )
    .unwrap();
    (r, ledger, clock)
}

/// First boot of a deployment: ready, nothing to seed.
fn ready() -> (R, Arc<MemoryLedger>, Arc<FixedClock>) {
    let (r, l, c) = recorder();
    r.mark_replay_ready_first_boot();
    (r, l, c)
}

/// `not_before` for a statement issued at `issued_at`.
fn nb(issued_at: UnixMillis) -> UnixMillis {
    issued_at - FRESHNESS_MS
}

fn now(c: &FixedClock) -> UnixMillis {
    c.now().ms() as UnixMillis
}

// ---------- claims ----------

#[test]
fn formats_13_2_a_statement_is_claimed_once() {
    let (r, _, _) = ready();
    assert_eq!(r.claim_statement(&h("id"), &h("st"), nb(T0)), Ok(true));
    assert_eq!(r.claim_statement(&h("id"), &h("st"), nb(T0)), Ok(false));
    // The key is (identity, statement_hash).
    assert_eq!(
        r.claim_statement(&h("other id"), &h("st"), nb(T0)),
        Ok(true)
    );
    assert_eq!(
        r.claim_statement(&h("id"), &h("other st"), nb(T0)),
        Ok(true)
    );
}

#[test]
fn formats_13_2_concurrent_claims_succeed_exactly_once() {
    let (r, _, _) = ready();
    let wins = AtomicUsize::new(0);
    let start = Barrier::new(16);
    std::thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| {
                start.wait();
                if r.claim_statement(&h("id"), &h("st"), nb(T0)) == Ok(true) {
                    wins.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(wins.load(Ordering::SeqCst), 1);
}

#[test]
fn formats_13_2_a_claim_blocks_while_its_statement_can_still_pass_freshness() {
    let (r, _, c) = ready();
    assert_eq!(r.claim_statement(&h("id"), &h("st"), nb(T0)), Ok(true));
    // At the last moment the statement is fresh (issued_at + 5 min), the claim still blocks.
    c.advance(FRESHNESS_MS);
    assert_eq!(r.claim_statement(&h("id"), &h("st"), nb(T0)), Ok(false));
    // One ms later the statement is stale: refused as not fresh, never accepted again.
    c.advance(1);
    assert_eq!(
        r.claim_statement(&h("id"), &h("st"), nb(T0)),
        Err(ReplayUnavailable)
    );
}

#[test]
fn formats_5_6_claims_recheck_freshness_with_their_own_clock_reading() {
    let (r, _, _) = ready();
    // issued 5 min + 1 ms ago, or 5 min + 1 ms in the future.
    assert_eq!(
        r.claim_statement(&h("id"), &h("a"), nb(T0 - FRESHNESS_MS - 1)),
        Err(ReplayUnavailable)
    );
    assert_eq!(
        r.claim_statement(&h("id"), &h("b"), nb(T0 + FRESHNESS_MS + 1)),
        Err(ReplayUnavailable)
    );
    assert_eq!(
        r.claim_statement(&h("id"), &h("c"), nb(T0 - FRESHNESS_MS)),
        Ok(true)
    );
    assert_eq!(
        r.claim_statement(&h("id"), &h("d"), nb(T0 + FRESHNESS_MS)),
        Ok(true)
    );
}

#[test]
fn formats_13_2_a_clock_stepped_forward_then_back_cannot_replay_a_statement() {
    // Security review HIGH-1: step forward to prune, step back to resubmit.
    let (r, _, c) = ready();
    assert_eq!(r.claim_statement(&h("id"), &h("st"), nb(T0)), Ok(true));
    c.advance(11 * 60 * 1000);
    let fresh_then = now(&c);
    let _ = r.claim_statement(&h("id"), &h("other"), nb(fresh_then));
    c.0.store(T0 + 60_000, Ordering::SeqCst);
    assert_eq!(
        r.claim_statement(&h("id"), &h("st"), nb(T0)),
        Err(ReplayUnavailable)
    );
    // A small step back (within tolerance) is fine.
    let (r, _, c) = ready();
    assert_eq!(r.claim_statement(&h("id"), &h("st"), nb(T0)), Ok(true));
    c.0.store(T0 - CLOCK_STEP_BACK_TOLERANCE_MS, Ordering::SeqCst);
    assert_eq!(r.claim_statement(&h("id"), &h("st"), nb(T0)), Ok(false));
}

#[test]
fn formats_21_1_release_gives_back_only_that_claim() {
    let (r, _, _) = ready();
    assert_eq!(r.claim_statement(&h("id"), &h("a"), nb(T0)), Ok(true));
    assert_eq!(r.claim_statement(&h("id"), &h("b"), nb(T0)), Ok(true));
    r.release_statement(&h("id"), &h("a"));
    r.release_statement(&h("other id"), &h("b"));
    assert_eq!(r.claim_statement(&h("id"), &h("a"), nb(T0)), Ok(true));
    assert_eq!(r.claim_statement(&h("id"), &h("b"), nb(T0)), Ok(false));
}

#[test]
fn formats_13_2_the_claim_set_is_capped_and_fails_closed() {
    let (r, _, _) = ready();
    for i in 0..MAX_REPLAY_CLAIMS {
        assert_eq!(
            r.claim_statement(&h("id"), &Hash32::of(&i.to_le_bytes()), nb(T0)),
            Ok(true)
        );
    }
    assert_eq!(
        r.claim_statement(&h("id"), &h("one more"), nb(T0)),
        Err(ReplayUnavailable)
    );
    // Existing claims still answer.
    assert_eq!(
        r.claim_statement(&h("id"), &Hash32::of(&0usize.to_le_bytes()), nb(T0)),
        Ok(false)
    );
}

// ---------- when the box cannot tell ----------

#[test]
fn formats_20_3_claims_are_refused_until_the_set_is_ready() {
    let (r, _, _) = recorder();
    assert_eq!(
        r.claim_statement(&h("id"), &h("st"), nb(T0)),
        Err(ReplayUnavailable)
    );
}

#[test]
fn formats_20_3_a_restart_that_skips_seeding_cannot_open_the_set() {
    // Security review MEDIUM-2.
    let (r, _, _) = recorder();
    assert_eq!(r.mark_replay_ready_after_seed(), Err(ReplayUnavailable));
    assert_eq!(
        r.claim_statement(&h("id"), &h("st"), nb(T0)),
        Err(ReplayUnavailable)
    );
}

#[test]
fn formats_21_1_claims_are_refused_while_the_recorder_is_halted() {
    let (r, ledger, _) = ready();
    ledger.refuse_seq(1, LedgerError::Refused { status: 422 });
    let _ = block_on(r.balance(h("k"), "USDT", pb_formats::Decimal("1".into()), None));
    assert!(r.health().halted);
    assert_eq!(
        r.claim_statement(&h("id"), &h("st"), nb(T0)),
        Err(ReplayUnavailable)
    );
}

#[test]
fn formats_20_3_first_boot_covers_one_window_before_boot() {
    let (r, _, _) = ready();
    // not_before at exactly boot − 10 min is the oldest a fresh statement can have.
    assert_eq!(
        r.claim_statement(&h("id"), &h("st"), T0 - REPLAY_WINDOW_MS),
        Ok(true)
    );
}

// ---------- seeding after a restart ----------

/// Signed StatementAccepted records from a previous boot, accepted at the given times; odd ones
/// are backfilled.
fn previous_boot_statements(at: &[UnixMillis]) -> Vec<BoxRecord> {
    at.iter()
        .enumerate()
        .map(|(i, t)| {
            let ledger = Arc::new(MemoryLedger::new());
            let prev = Recorder::with_clock(
                RecordKey::from_seed(&SEED).unwrap(),
                PCR0.into(),
                ledger.clone(),
                FixedClock::at(*t),
            )
            .unwrap();
            let head = RecordHead {
                chain: "key".into(),
                id: h("k"),
                seq: 1 + i as u64,
            };
            let st = h(&format!("st{i}"));
            if i % 2 == 0 {
                block_on(prev.statement_accepted(st, h("id"), "connect_key", None, Some(head)))
                    .unwrap();
            } else {
                block_on(prev.statement_backfilled(st, h("id"), "connect_key", None, head))
                    .unwrap();
            }
            ledger.records()[0].0.clone()
        })
        .collect()
}

#[test]
fn formats_20_3_restart_seeds_accepted_statements_inside_the_window() {
    let window_start = T0 - REPLAY_WINDOW_MS;
    // st0 live and st1 backfilled inside the window (st1 exactly at its start); st2 before it.
    let recs = previous_boot_statements(&[T0 - 60_000, window_start, window_start - 1]);
    let (r, _, _) = recorder();
    // Other record kinds are ignored; duplicates count once.
    let (other, other_ledger, _) = recorder();
    block_on(other.balance(h("k"), "USDT", pb_formats::Decimal("1".into()), None)).unwrap();
    let balance = other_ledger.records()[0].0.clone();
    let input: Vec<&BoxRecord> = recs
        .iter()
        .chain(recs.iter())
        .chain(std::iter::once(&balance))
        .collect();
    assert_eq!(r.seed_accepted_statements(input, window_start), Ok(2));
    r.mark_replay_ready_after_seed().unwrap();
    assert_eq!(
        r.claim_statement(&h("id"), &h("st0"), nb(T0)),
        Ok(false),
        "live acceptance"
    );
    assert_eq!(
        r.claim_statement(&h("id"), &h("st1"), nb(T0)),
        Ok(false),
        "backfilled, at window start"
    );
    assert_eq!(
        r.claim_statement(&h("id"), &h("st2"), nb(T0)),
        Ok(true),
        "before the window"
    );
}

#[test]
fn formats_20_3_seeded_entries_expire_ten_minutes_after_their_acceptance() {
    let accepted = T0 - 60_000;
    let recs = previous_boot_statements(&[accepted]);
    let (r, _, c) = recorder();
    r.seed_accepted_statements(recs.iter(), T0 - REPLAY_WINDOW_MS)
        .unwrap();
    r.mark_replay_ready_after_seed().unwrap();
    // Still fresh at accepted + 10 min for a statement issued at accepted + 5 min.
    c.0.store(accepted + REPLAY_WINDOW_MS, Ordering::SeqCst);
    assert_eq!(
        r.claim_statement(&h("id"), &h("st0"), nb(accepted + FRESHNESS_MS)),
        Ok(false)
    );
}

#[test]
fn formats_20_3_repeated_seeding_vouches_only_from_the_latest_window_start() {
    // Security review MEDIUM-1: never claim coverage a seed call did not provide.
    let (r, _, _) = recorder();
    let early = T0 - REPLAY_WINDOW_MS;
    let late = early + 60_000;
    r.seed_accepted_statements(std::iter::empty::<&BoxRecord>(), early)
        .unwrap();
    r.seed_accepted_statements(std::iter::empty::<&BoxRecord>(), late)
        .unwrap();
    r.mark_replay_ready_after_seed().unwrap();
    assert_eq!(
        r.claim_statement(&h("id"), &h("a"), late),
        Ok(true),
        "not_before exactly at the latest window start is covered"
    );
    // Fresh statements whose not_before is at or after `late` are fine.
    assert_eq!(r.claim_statement(&h("id"), &h("b"), nb(T0)), Ok(true));
    assert_eq!(
        r.claim_statement(&h("id"), &h("c"), late - 1),
        Err(ReplayUnavailable)
    );
}

#[test]
fn formats_20_3_seeding_after_ready_is_refused() {
    let (r, _, _) = ready();
    assert_eq!(
        r.seed_accepted_statements(std::iter::empty::<&BoxRecord>(), T0 - REPLAY_WINDOW_MS),
        Err(ReplayUnavailable)
    );
}

#[test]
fn formats_21_1_a_seeded_acceptance_is_never_released() {
    let recs = previous_boot_statements(&[T0 - 60_000]);
    let (r, _, _) = recorder();
    r.seed_accepted_statements(recs.iter(), T0 - REPLAY_WINDOW_MS)
        .unwrap();
    r.mark_replay_ready_after_seed().unwrap();
    r.release_statement(&h("id"), &h("st0"));
    assert_eq!(r.claim_statement(&h("id"), &h("st0"), nb(T0)), Ok(false));
}

#[test]
fn formats_13_2_pruning_never_drops_a_claim_an_accepted_clock_reading_still_needs() {
    // qa-lead repro: prune at a later reading, then claim again from an earlier reading that is
    // still inside the step-back tolerance.
    let (r, _, c) = ready();
    let issued_at = T0 - FRESHNESS_MS + 1_000; // fresh until T0 + 1 s
    assert_eq!(
        r.claim_statement(&h("id"), &h("st"), nb(issued_at)),
        Ok(true)
    );
    c.0.store(T0 + 1_500, Ordering::SeqCst);
    assert_eq!(
        r.claim_statement(&h("id"), &h("other"), nb(T0 + 1_500)),
        Ok(true)
    );
    c.0.store(T0, Ordering::SeqCst); // 1.5 s back: within tolerance
    assert_eq!(
        r.claim_statement(&h("id"), &h("st"), nb(issued_at)),
        Ok(false)
    );
}

// ---------- across a restart (security re-check of e1b13bd) ----------

fn boot_at(t: UnixMillis) -> (R, Arc<MemoryLedger>, Arc<FixedClock>) {
    let ledger = Arc::new(MemoryLedger::new());
    let clock = Arc::new(FixedClock::at(t));
    let r = Recorder::with_clock(
        RecordKey::from_seed(&SEED).unwrap(),
        PCR0.into(),
        ledger.clone(),
        Shared(clock.clone()),
    )
    .unwrap();
    (r, ledger, clock)
}

fn head() -> RecordHead {
    RecordHead {
        chain: "key".into(),
        id: h("k"),
        seq: 1,
    }
}
#[test]
fn formats_20_3_a_clock_step_back_before_the_record_cannot_replay_across_a_restart() {
    let issued = T0;
    let (r1, l1, c1) = boot_at(T0);
    r1.mark_replay_ready_first_boot();
    assert_eq!(r1.claim_statement(&h("id"), &h("st"), nb(issued)), Ok(true));
    // host steps clock back 1 h while the S3 write is in flight; record signed with stepped clock
    c1.0.store(T0 - 3_600_000, Ordering::SeqCst);
    block_on(r1.statement_accepted(h("st"), h("id"), "connect_key", None, Some(head()))).unwrap();
    let rec = l1.records()[0].0.clone();
    // restart within the window
    let (r2, _, c2) = boot_at(T0 + 60_000);
    let ws = now(&c2) - REPLAY_WINDOW_MS;
    r2.seed_accepted_statements([&rec], ws).unwrap();
    r2.mark_replay_ready_after_seed().unwrap();
    assert_eq!(
        r2.claim_statement(&h("id"), &h("st"), nb(issued)),
        Ok(false),
        "REPLAYED"
    );
}

#[test]
fn formats_20_3_a_small_step_back_before_the_record_cannot_replay_across_a_restart() {
    let issued = T0;
    let c_claim = issued - FRESHNESS_MS; // earliest fresh reading
    let (r1, l1, c1) = boot_at(c_claim);
    r1.mark_replay_ready_first_boot();
    assert_eq!(r1.claim_statement(&h("id"), &h("st"), nb(issued)), Ok(true));
    c1.0.store(c_claim - 1_500, Ordering::SeqCst);
    block_on(r1.statement_accepted(h("st"), h("id"), "connect_key", None, Some(head()))).unwrap();
    let rec = l1.records()[0].0.clone();
    let (r2, _, c2) = boot_at(issued + FRESHNESS_MS);
    let ws = now(&c2) - REPLAY_WINDOW_MS;
    r2.seed_accepted_statements([&rec], ws).unwrap();
    r2.mark_replay_ready_after_seed().unwrap();
    assert_eq!(
        r2.claim_statement(&h("id"), &h("st"), nb(issued)),
        Ok(false),
        "REPLAYED"
    );
}

#[test]
fn formats_20_3_a_seeded_acceptance_never_expires_before_its_statement() {
    // record at = claim reading - 1.5 s; seeded expiry at + 10 min is 1.5 s short of issued + 5 min.
    let issued = T0;
    let c_claim = issued - FRESHNESS_MS;
    let (r1, l1, c1) = boot_at(c_claim);
    r1.mark_replay_ready_first_boot();
    assert_eq!(r1.claim_statement(&h("id"), &h("st"), nb(issued)), Ok(true));
    c1.0.store(c_claim - 1_500, Ordering::SeqCst);
    block_on(r1.statement_accepted(h("st"), h("id"), "connect_key", None, Some(head()))).unwrap();
    let rec = l1.records()[0].0.clone();
    // boot 2 seeds early enough that the record is inside the window
    let (r2, _, c2) = boot_at(issued);
    r2.seed_accepted_statements([&rec], now(&c2) - REPLAY_WINDOW_MS)
        .ok();
    r2.mark_replay_ready_after_seed().unwrap();
    // advance past expiry via another claim, then step back within tolerance to a fresh reading
    c2.0.store(issued + FRESHNESS_MS + 600, Ordering::SeqCst);
    assert_eq!(
        r2.claim_statement(&h("id"), &h("x"), nb(issued + FRESHNESS_MS)),
        Ok(true)
    );
    c2.0.store(issued + FRESHNESS_MS - 500, Ordering::SeqCst);
    assert_eq!(
        r2.claim_statement(&h("id"), &h("st"), nb(issued)),
        Ok(false),
        "REPLAYED"
    );
}

#[test]
fn formats_13_2_randomized_clock_and_claims_never_double_accept() {
    // xorshift
    let mut s: u64 = 0x9E3779B97F4A7C15;
    let mut rnd = move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    for round in 0..300 {
        let (r, _, c) = ready();
        let keys: Vec<(String, UnixMillis)> = (0..6)
            .map(|i| (format!("k{i}"), T0 + (rnd() % 600_000) as i64 - 300_000))
            .collect();
        let mut held = vec![false; keys.len()];
        for step in 0..4000 {
            let op = rnd() % 10;
            match op {
                0..=2 => {
                    let d = (rnd() % 20_000) as i64;
                    c.advance(d);
                }
                3..=4 => {
                    let d = (rnd() % 2_500) as i64;
                    c.advance(-d);
                }
                5 => {
                    let d = (rnd() % 200_000) as i64;
                    c.advance(-d);
                }
                6 => {
                    let i = (rnd() % keys.len() as u64) as usize;
                    if held[i] && rnd() % 4 == 0 {
                        r.release_statement(&h("id"), &h(&keys[i].0));
                        held[i] = false;
                    }
                }
                _ => {
                    let i = (rnd() % keys.len() as u64) as usize;
                    let t = now(&c);
                    let res = r.claim_statement(&h("id"), &h(&keys[i].0), nb(keys[i].1));
                    if res == Ok(true) {
                        assert!((t - keys[i].1).abs() <= FRESHNESS_MS, "accepted stale");
                        // a previous un-released acceptance only matters if it could still be fresh;
                        // since both readings are fresh for the same issued_at, any held key is a replay.
                        assert!(
                            !held[i],
                            "DOUBLE ACCEPT round {round} step {step} key {i} t={t}"
                        );
                        held[i] = true;
                    }
                }
            }
            // keys stop mattering once the clock has passed issued+F for good? no: clock can go back,
            // so keep `held` forever (claims only matter while fresh, checked above).
        }
        // keep clock around issued range
        let _ = round;
    }
}
