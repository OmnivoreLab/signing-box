//! The start-up half of key intake (FORMATS §71.55, §70.10): load the one-key-per-statement guard's seed, retrying
//! with backoff until it loads (ConnectKey answers Busy meanwhile), then re-drive every deletion it knows of. `main`
//! runs [`seed_then_redrive`] in a background task, so serving never waits on it.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use crate::adapters::intake::{RedriveReport, SeedReport};
use crate::adapters::AlarmSink;

/// First wait after a failed seed load; each later one doubles, up to [`MAX_BACKOFF`].
pub const FIRST_BACKOFF: Duration = Duration::from_secs(1);
pub const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// The alarm source for re-drive problems.
pub const REDRIVE_ALARM: &str = "keys-intake §70.10";

/// Load the seed (never giving up: backoff [`FIRST_BACKOFF`] doubling to [`MAX_BACKOFF`]), then re-drive once. Raises
/// an alarm when the re-drive reports alarms or failures, or dies. `sleep` is `tokio::time::sleep` in production.
///
/// `load_seed` and `redrive` are closures over key intake (`main` builds them over the concrete `IntakeApi`, whose
/// futures name the KMS client's lifetime and so can't sit behind a generic trait bound inside `tokio::spawn`).
pub async fn seed_then_redrive<L, LF, R, RF, S, F>(
    mut load_seed: L,
    redrive: R,
    alarms: Arc<dyn AlarmSink>,
    mut sleep: S,
) -> (SeedReport, Option<RedriveReport>)
where
    L: FnMut() -> LF,
    LF: Future<Output = Result<SeedReport, String>>,
    R: FnOnce() -> RF,
    RF: Future<Output = Result<RedriveReport, String>>,
    S: FnMut(Duration) -> F,
    F: Future<Output = ()>,
{
    let mut wait = FIRST_BACKOFF;
    let seed = loop {
        match load_seed().await {
            Ok(r) => break r,
            Err(e) => {
                eprintln!("caphub-box: intake seed not loaded, retrying in {wait:?}: {e:?}");
                sleep(wait).await;
                wait = (wait * 2).min(MAX_BACKOFF);
            }
        }
    };
    eprintln!("caphub-box: intake seed loaded: {seed:?}");
    match redrive().await {
        Ok(r) => {
            eprintln!("caphub-box: deletion re-drive: {r:?}");
            if r.alarms > 0 || r.failed > 0 {
                alarms.alarm(REDRIVE_ALARM, &format!("{r:?}"));
            }
            (seed, Some(r))
        }
        Err(e) => {
            alarms.alarm(REDRIVE_ALARM, &format!("re-drive task: {e}"));
            (seed, None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Fake {
        seeds: Mutex<Vec<Result<SeedReport, String>>>,
        redrive: Result<RedriveReport, String>,
        redrives: Mutex<usize>,
    }

    impl Fake {
        fn load_seed(&self) -> Result<SeedReport, String> {
            self.seeds.lock().unwrap().remove(0)
        }
        fn redrive(&self) -> Result<RedriveReport, String> {
            *self.redrives.lock().unwrap() += 1;
            self.redrive.clone()
        }
    }

    #[derive(Default)]
    struct Alarms(Mutex<Vec<(&'static str, String)>>);
    impl AlarmSink for Alarms {
        fn alarm(&self, source: &'static str, detail: &str) {
            self.0.lock().unwrap().push((source, detail.to_string()));
        }
    }

    fn fake(fails: usize, redrive: Result<RedriveReport, String>) -> Fake {
        let mut seeds: Vec<_> = (0..fails).map(|i| Err(format!("down {i}"))).collect();
        seeds.push(Ok(SeedReport {
            claims: 2,
            ..Default::default()
        }));
        Fake {
            seeds: Mutex::new(seeds),
            redrive,
            redrives: Mutex::new(0),
        }
    }

    async fn run(
        f: &Arc<Fake>,
        a: &Arc<Alarms>,
    ) -> (SeedReport, Option<RedriveReport>, Vec<Duration>) {
        let waits = Mutex::new(Vec::new());
        let (s, r) = seed_then_redrive(
            || std::future::ready(f.load_seed()),
            || std::future::ready(f.redrive()),
            a.clone() as Arc<dyn AlarmSink>,
            |d| {
                waits.lock().unwrap().push(d);
                std::future::ready(())
            },
        )
        .await;
        (s, r, waits.into_inner().unwrap())
    }

    // §71.55: a failed seed load is retried (never given up), backoff 1 s doubling to 60 s; the re-drive runs only
    // after the seed has loaded, exactly once.
    #[tokio::test]
    async fn formats_71_55_seed_is_retried_with_capped_backoff_before_the_redrive() {
        let f = Arc::new(fake(8, Ok(RedriveReport::default())));
        let a = Arc::new(Alarms::default());
        let (seed, r, waits) = run(&f, &a).await;
        assert_eq!(seed.claims, 2);
        assert_eq!(r, Some(RedriveReport::default()));
        let secs: Vec<u64> = waits.iter().map(|d| d.as_secs()).collect();
        assert_eq!(secs, [1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(*f.redrives.lock().unwrap(), 1);
        assert!(a.0.lock().unwrap().is_empty());
    }

    // §70.10: a clean re-drive raises no alarm; one with alarms or failures does, and so does a re-drive that died.
    #[tokio::test]
    async fn formats_70_10_redrive_problems_raise_an_alarm() {
        let clean = RedriveReport {
            done: 1,
            retired: 2,
            ..Default::default()
        };
        let cases = [
            ("clean", Ok(clean), 0),
            (
                "alarms",
                Ok(RedriveReport {
                    alarms: 1,
                    ..Default::default()
                }),
                1,
            ),
            (
                "failed",
                Ok(RedriveReport {
                    failed: 1,
                    ..Default::default()
                }),
                1,
            ),
            ("died", Err("panicked".to_string()), 1),
        ];
        for (case, redrive, want) in cases {
            let f = Arc::new(fake(0, redrive));
            let a = Arc::new(Alarms::default());
            let (_, _, waits) = run(&f, &a).await;
            assert!(waits.is_empty(), "{case}");
            let got = a.0.lock().unwrap();
            assert_eq!(got.len(), want, "{case}");
            assert!(got.iter().all(|(s, _)| *s == REDRIVE_ALARM), "{case}");
        }
    }
}
