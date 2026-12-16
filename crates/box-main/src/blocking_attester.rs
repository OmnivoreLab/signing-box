//! The enclave's attester, kept off the async workers (on a 1-vCPU enclave the first runtime NSM
//! attestation plus the KMS Recipient envelope can starve the single tokio worker for up to ~55 s, and every TLS handshake
//! and order on both listeners then fails).
//!
//! NSM calls (`/dev/nsm` ioctls) are synchronous and can be slow. Every caller in box-main reaches the attester through
//! this wrapper, which runs `attest` and `pcrs` under `tokio::task::block_in_place` on a multi-thread runtime: the
//! runtime hands this worker's other tasks to another thread for the duration, so handshakes and orders keep running.
//! On a current-thread runtime (tests) or outside a runtime it calls through directly (`block_in_place` would panic
//! there).

use std::sync::Arc;

use box_attest_seal::attest::{AttestError, AttestRequest, Attester, PcrSet};

/// Wraps the enclave's attester so its synchronous calls never hold an async worker.
pub struct BlockingAttester(pub Arc<dyn Attester + Send + Sync>);

fn off_the_worker<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

impl Attester for BlockingAttester {
    fn attest(&self, req: &AttestRequest<'_>) -> Result<Vec<u8>, AttestError> {
        off_the_worker(|| self.0.attest(req))
    }
    fn pcrs(&self) -> Result<PcrSet, AttestError> {
        off_the_worker(|| self.0.pcrs())
    }
}

/// Worker threads for the box's runtime: at least 2, so a worker blocked in a synchronous call (NSM, a slow crypto
/// step) never leaves the listeners without one, even on a 1-vCPU enclave.
pub fn worker_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    struct Slow;
    impl Attester for Slow {
        fn attest(&self, _: &AttestRequest<'_>) -> Result<Vec<u8>, AttestError> {
            std::thread::sleep(Duration::from_millis(800));
            Ok(b"doc".to_vec())
        }
        fn pcrs(&self) -> Result<PcrSet, AttestError> {
            Ok(PcrSet(Default::default()))
        }
    }

    // First-real-boot stall: on a ONE-worker multi-thread runtime (the 1-vCPU enclave without this fix), a slow
    // synchronous attest through BlockingAttester does not stop other tasks (a TLS handshake, an order) from running:
    // a concurrent task finishes long before the attest does.
    #[test]
    fn a_slow_attest_does_not_stall_other_tasks_on_a_single_worker() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let a = Arc::new(BlockingAttester(Arc::new(Slow)));
            let started = Instant::now();
            let attest = tokio::spawn({
                let a = a.clone();
                async move {
                    let req = AttestRequest {
                        user_data: b"u",
                        nonce: [0; 32],
                        public_key: None,
                    };
                    a.attest(&req).unwrap();
                    started.elapsed()
                }
            });
            tokio::time::sleep(Duration::from_millis(50)).await; // the attest is now running
            let other = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                started.elapsed()
            });
            let other = other.await.unwrap();
            let attest = attest.await.unwrap();
            assert!(
                other < Duration::from_millis(400),
                "other task waited {other:?}"
            );
            assert!(attest >= Duration::from_millis(800));
        });
    }

    // The runtime always gets at least two workers, even on one CPU.
    #[test]
    fn the_runtime_has_at_least_two_workers() {
        assert!(worker_threads() >= 2);
    }
}
