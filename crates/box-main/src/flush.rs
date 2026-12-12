//! box-records' flush-driver timer over tokio (box-records' duty for box-main).

use std::time::Duration;

/// `sleep` is tokio's; `now_ms` is monotonic from creation.
pub struct TokioTimer(tokio::time::Instant);

impl TokioTimer {
    pub fn new() -> Self {
        TokioTimer(tokio::time::Instant::now())
    }
}

impl Default for TokioTimer {
    fn default() -> Self {
        Self::new()
    }
}

impl box_records::Timer for TokioTimer {
    async fn sleep(&self, ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await
    }
    fn now_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}
