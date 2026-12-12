//! dev.13 boot carry-over (FORMATS §71.153): once the box serves, every tenant in the store is refreshed, so each
//! enforcing record a previous box signed is re-attested under this box's key while the previous release is still in
//! the release log. Passes repeat with backoff until every tenant is current, stopped or stranded (§71.158); each
//! tenant's class is logged once per boot and each pass logs one summary line (`caphub sign check-carryover` is the
//! release gate that reads the result from the ledger).

use std::future::Future;
use std::time::Duration;

use box_rulebook::CarryOver;

/// First wait before a pass is repeated, doubling up to [`MAX_RETRY`].
pub const FIRST_RETRY: Duration = Duration::from_secs(30);
pub const MAX_RETRY: Duration = Duration::from_secs(10 * 60);
/// Longest error text kept per failing tenant in the summary line.
const MAX_ERROR_CHARS: usize = 200;

/// Most failing tenants named in one summary line.
const MAX_FAILING_LISTED: usize = 20;

/// The summary line of one pass: counts, then each failing tenant (first 8 hex) with its error.
pub fn summary(c: &CarryOver) -> String {
    let mut s = format!(
        "caphub-box: carry-over: {} current, {} stopped, {} stranded, {} failing",
        c.current.len(),
        c.stopped.len(),
        c.stranded.len(),
        c.failing.len()
    );
    // Bounded line: at most MAX_FAILING_LISTED tenants named, each error cut to MAX_ERROR_CHARS.
    for (t, e) in c.failing.iter().take(MAX_FAILING_LISTED) {
        let e: String = e.chars().take(MAX_ERROR_CHARS).collect();
        s.push_str(&format!("; {}: {e}", t.short()));
    }
    if c.failing.len() > MAX_FAILING_LISTED {
        s.push_str(&format!("; +{} more", c.failing.len() - MAX_FAILING_LISTED));
    }
    s
}

/// A tenant id's first 8 hex, as the bucket listing (`rulebooks/<tenant>/`) shows it.
fn hex8(t: &pb_formats::TenantId) -> String {
    t.0.chars().take(8).collect()
}

/// Run passes until one is done. `pass` is one carry-over (`Err`: it could not run, e.g. no trusted time or the store
/// can't be listed); `sleep` waits between passes; `log` takes each summary line.
pub async fn walk<P, PF, S, SF>(mut pass: P, mut sleep: S, log: &(dyn Fn(&str) + Send + Sync))
where
    P: FnMut() -> PF,
    PF: Future<Output = Result<CarryOver, String>>,
    S: FnMut(Duration) -> SF,
    SF: Future<Output = ()>,
{
    let mut wait = FIRST_RETRY;
    // FORMATS §71.158: each tenant's classification is logged once per boot, when first classified (bounded by the
    // tenant count), so the console reader can compare the sets against the bucket listing.
    let mut classified = std::collections::BTreeSet::new();
    loop {
        match pass().await {
            Ok(c) => {
                for t in &c.current {
                    if classified.insert(t.clone()) {
                        log(&format!("caphub-box: carry-over: current {}", hex8(t)));
                    }
                }
                for t in &c.stopped {
                    if classified.insert(t.clone()) {
                        log(&format!("caphub-box: carry-over: stopped {}", hex8(t)));
                    }
                }
                for (t, signer) in &c.stranded {
                    if classified.insert(t.clone()) {
                        let signer: String = signer.chars().take(16).collect();
                        log(&format!(
                            "caphub-box: carry-over: stranded {} signer={signer}",
                            hex8(t)
                        ));
                    }
                }
                log(&summary(&c));
                if c.done() {
                    return;
                }
            }
            Err(e) => log(&format!("caphub-box: carry-over: pass not run: {e}")),
        }
        sleep(wait).await;
        wait = (wait * 2).min(MAX_RETRY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_formats::Hash32;
    use std::sync::{Arc, Mutex};

    fn t(b: u8) -> Hash32 {
        Hash32(format!("{b:02x}").repeat(32))
    }

    // covers: FORMATS-71.153, FORMATS-71.158
    #[test]
    fn formats_71_158_carry_over_repeats_with_backoff_and_classifies_each_tenant_once() {
        let sig = "e2".repeat(48);
        let passes = Arc::new(Mutex::new(vec![
            Err("no trusted time yet".to_string()),
            // t1 current, t5 stopped, t2 stranded, t3 transient.
            Ok(CarryOver {
                current: vec![t(1)],
                stopped: vec![t(5)],
                stranded: vec![(t(2), sig.clone())],
                failing: vec![(t(3), "LedgerUnavailable(\"x\")".into())],
            }),
            // The retry: t3 is now current; t1, t5 and t2 are not logged again.
            Ok(CarryOver {
                current: vec![t(1), t(3)],
                stopped: vec![t(5)],
                stranded: vec![(t(2), sig.clone())],
                failing: vec![],
            }),
        ]));
        let waits = Arc::new(Mutex::new(Vec::new()));
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let (p, w, l) = (passes.clone(), waits.clone(), lines.clone());
        box_rulebook::testing::block_on(walk(
            move || {
                let r = p.lock().unwrap().remove(0);
                async move { r }
            },
            move |d| {
                w.lock().unwrap().push(d);
                async {}
            },
            &move |s: &str| l.lock().unwrap().push(s.to_string()),
        ));
        assert!(
            passes.lock().unwrap().is_empty(),
            "stopped after the done pass"
        );
        assert_eq!(*waits.lock().unwrap(), vec![FIRST_RETRY, FIRST_RETRY * 2]);
        let want = vec![
            "caphub-box: carry-over: pass not run: no trusted time yet".to_string(),
            "caphub-box: carry-over: current 01010101".to_string(),
            "caphub-box: carry-over: stopped 05050505".to_string(),
            format!(
                "caphub-box: carry-over: stranded 02020202 signer={}",
                "e2".repeat(8)
            ),
            format!(
                "caphub-box: carry-over: 1 current, 1 stopped, 1 stranded, 1 failing; {}: LedgerUnavailable(\"x\")",
                t(3).short()
            ),
            "caphub-box: carry-over: current 03030303".to_string(),
            "caphub-box: carry-over: 2 current, 1 stopped, 1 stranded, 0 failing".to_string(),
        ];
        assert_eq!(*lines.lock().unwrap(), want);
    }

    #[test]
    fn the_backoff_is_capped() {
        let mut w = FIRST_RETRY;
        for _ in 0..20 {
            w = (w * 2).min(MAX_RETRY);
        }
        assert_eq!(w, MAX_RETRY);
    }

    #[test]
    fn the_summary_line_is_bounded() {
        let c = CarryOver {
            failing: (0..30u8).map(|i| (t(i), "x".repeat(500))).collect(),
            ..Default::default()
        };
        let s = summary(&c);
        assert!(s.ends_with("; +10 more"), "{s}");
        assert!(s.len() < 30 * MAX_ERROR_CHARS, "{}", s.len());
    }
}
