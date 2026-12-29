//! Asynchronous reservation-based token bucket rate limiter shared across connections.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio_util::sync::CancellationToken;

use crate::error::TransportError;

/// Conversion factor from kilobits per second (`kbps`) to bytes per second (`1000 / 8 = 125`).
pub const BYTES_PER_SEC_PER_KBPS: u64 = 125;

const MIN_DEFAULT_BURST_BYTES: u64 = 1024;
const MAX_DEFAULT_BURST_BYTES: u64 = 64 * 1024;

#[derive(Debug)]
struct BucketState {
    rate_bytes_per_sec: u64,
    burst_bytes: f64,
    tokens: f64,
    last_refill: Instant,
}

impl BucketState {
    fn new(rate_bytes_per_sec: u64, burst_bytes: u64) -> Self {
        let burst = burst_bytes as f64;
        Self {
            rate_bytes_per_sec,
            burst_bytes: burst,
            tokens: burst,
            last_refill: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        if self.rate_bytes_per_sec == 0 {
            self.last_refill = now;
            return;
        }
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            let added = elapsed * (self.rate_bytes_per_sec as f64);
            self.tokens = (self.tokens + added).min(self.burst_bytes);
            self.last_refill = now;
        }
    }
}

/// Computes a smooth default burst window (~100ms of throughput, clamped to `[1 KiB, 64 KiB]`).
fn default_burst_for_rate(rate_bytes_per_sec: u64) -> u64 {
    if rate_bytes_per_sec == 0 {
        return 0;
    }
    (rate_bytes_per_sec / 10).clamp(MIN_DEFAULT_BURST_BYTES, MAX_DEFAULT_BURST_BYTES)
}

/// Shared asynchronous token bucket limiter keyed by identity/tunnel bandwidth quota.
///
/// - `bandwidth_limit_kbps == 0` disables throttling (lock-free fast path).
/// - Uses a reservation model so multiple concurrent TCP/UDP streams sharing one
///   `Arc<TokenBucket>` converge smoothly to the exact aggregate rate without busy spinning
///   or deadlocking on chunks larger than the burst window.
/// - Fully cancellable via [`CancellationToken`], refunding unused reserved tokens on cancel.
#[derive(Debug)]
pub struct TokenBucket {
    /// Mirrored atomic rate for a lock-free unlimited fast path (`0` = unlimited).
    rate_bytes_per_sec: AtomicU64,
    state: Mutex<BucketState>,
}

impl TokenBucket {
    /// Creates an unlimited token bucket (`bandwidth_limit_kbps = 0`).
    pub fn unlimited() -> Self {
        Self::from_bytes_per_sec(0)
    }

    /// Creates a token bucket configured in kilobits per second (`1 kbps = 125 bytes/sec`).
    ///
    /// Passing `0` disables rate limiting.
    pub fn from_kbps(bandwidth_limit_kbps: u64) -> Self {
        let rate = bandwidth_limit_kbps.saturating_mul(BYTES_PER_SEC_PER_KBPS);
        Self::from_bytes_per_sec(rate)
    }

    /// Creates a token bucket configured directly in bytes per second (`0` = unlimited).
    pub fn from_bytes_per_sec(rate_bytes_per_sec: u64) -> Self {
        let burst = default_burst_for_rate(rate_bytes_per_sec);
        Self::with_burst_bytes(rate_bytes_per_sec, burst)
    }

    /// Creates a token bucket with explicit rate and burst capacity (both in bytes).
    pub fn with_burst_bytes(rate_bytes_per_sec: u64, burst_bytes: u64) -> Self {
        let effective_burst = if rate_bytes_per_sec == 0 {
            0
        } else {
            burst_bytes.max(1)
        };
        Self {
            rate_bytes_per_sec: AtomicU64::new(rate_bytes_per_sec),
            state: Mutex::new(BucketState::new(rate_bytes_per_sec, effective_burst)),
        }
    }

    /// Returns `true` when rate limiting is disabled (`rate == 0`).
    #[inline]
    pub fn is_unlimited(&self) -> bool {
        self.rate_bytes_per_sec.load(Ordering::Relaxed) == 0
    }

    /// Returns the configured rate in bytes per second (`0` = unlimited).
    #[inline]
    pub fn bytes_per_sec(&self) -> u64 {
        self.rate_bytes_per_sec.load(Ordering::Relaxed)
    }

    /// Returns the configured rate in kilobits per second (`0` = unlimited).
    #[inline]
    pub fn limit_kbps(&self) -> u64 {
        self.bytes_per_sec() / BYTES_PER_SEC_PER_KBPS
    }

    /// Dynamically updates the bandwidth limit in kilobits per second (`0` disables limiting).
    pub fn set_limit_kbps(&self, bandwidth_limit_kbps: u64) {
        let rate = bandwidth_limit_kbps.saturating_mul(BYTES_PER_SEC_PER_KBPS);
        let burst = default_burst_for_rate(rate);
        let mut guard = self.state.lock();
        let now = Instant::now();
        guard.refill(now);
        guard.rate_bytes_per_sec = rate;
        guard.burst_bytes = burst as f64;
        if rate == 0 {
            guard.tokens = 0.0;
        } else {
            guard.tokens = guard.tokens.min(guard.burst_bytes);
        }
        self.rate_bytes_per_sec.store(rate, Ordering::Release);
    }

    /// Suggests a smooth read/write chunk size (in bytes) capped by `default_max`
    /// so low-rate connections pace smoothly instead of stalling in multi-second bursts.
    pub fn suggested_chunk_size(&self, default_max: usize) -> usize {
        let rate = self.bytes_per_sec();
        if rate == 0 || default_max == 0 {
            return default_max;
        }
        let smooth = (rate / 10).clamp(1024, default_max as u64) as usize;
        smooth.min(default_max)
    }

    /// Non-blocking check: consumes `bytes` immediately if available tokens permit,
    /// returning `true` if allowed or `false` if the bucket is currently depleted.
    pub fn try_acquire(&self, bytes: usize) -> bool {
        if bytes == 0 || self.is_unlimited() {
            return true;
        }
        let mut guard = self.state.lock();
        if guard.rate_bytes_per_sec == 0 {
            return true;
        }
        guard.refill(Instant::now());
        let cost = bytes as f64;
        if guard.tokens >= cost {
            guard.tokens -= cost;
            true
        } else {
            false
        }
    }

    /// Reserves `bytes` tokens and asynchronously waits until the reservation matures,
    /// or returns `Err(TransportError::Cancelled)` immediately if `cancel` is triggered.
    pub async fn acquire(
        &self,
        bytes: usize,
        cancel: &CancellationToken,
    ) -> Result<(), TransportError> {
        if bytes == 0 || self.is_unlimited() {
            return Ok(());
        }
        if cancel.is_cancelled() {
            return Err(TransportError::Cancelled);
        }

        let wait_duration = {
            let mut guard = self.state.lock();
            if guard.rate_bytes_per_sec == 0 {
                Duration::ZERO
            } else {
                guard.refill(Instant::now());
                guard.tokens -= bytes as f64;
                if guard.tokens >= 0.0 {
                    Duration::ZERO
                } else {
                    let deficit = -guard.tokens;
                    let secs = deficit / (guard.rate_bytes_per_sec as f64);
                    Duration::from_secs_f64(secs)
                }
            }
        };

        if wait_duration.is_zero() {
            return Ok(());
        }

        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                self.refund(bytes);
                Err(TransportError::Cancelled)
            }
            _ = tokio::time::sleep(wait_duration) => Ok(()),
        }
    }

    fn refund(&self, bytes: usize) {
        let mut guard = self.state.lock();
        if guard.rate_bytes_per_sec == 0 {
            return;
        }
        guard.refill(Instant::now());
        guard.tokens = (guard.tokens + bytes as f64).min(guard.burst_bytes);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[tokio::test]
    async fn unlimited_bucket_returns_immediately() {
        let bucket = TokenBucket::from_kbps(0);
        assert!(bucket.is_unlimited());
        let cancel = CancellationToken::new();
        let start = Instant::now();
        for _ in 0..100 {
            bucket.acquire(32 * 1024, &cancel).await.unwrap();
        }
        assert!(start.elapsed() < Duration::from_millis(50));
    }

    #[tokio::test]
    async fn shared_bucket_enforces_aggregate_rate_and_cancels_promptly() {
        // 800 kbps = 100,000 bytes/sec, burst = 10,000 bytes.
        // Transferring 80,000 bytes across 2 tasks needs ~0.70s after burst.
        let bucket = Arc::new(TokenBucket::from_kbps(800));
        let cancel = CancellationToken::new();
        let start = Instant::now();

        let mut handles = Vec::new();
        for _ in 0..2 {
            let b = Arc::clone(&bucket);
            let c = cancel.clone();
            handles.push(tokio::spawn(async move {
                for _ in 0..10 {
                    b.acquire(4_000, &c).await.unwrap();
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(550),
            "expected throttled duration >= 550ms, got {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(1600),
            "expected throttled duration < 1600ms, got {elapsed:?}"
        );

        // Verify cancellation wakes a slow reservation immediately.
        let slow_bucket = Arc::new(TokenBucket::from_kbps(8)); // 1,000 bytes/sec
        let cancel2 = CancellationToken::new();
        let c2 = cancel2.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            c2.cancel();
        });
        let t0 = Instant::now();
        let res = slow_bucket.acquire(50_000, &cancel2).await;
        assert!(matches!(res, Err(TransportError::Cancelled)));
        assert!(t0.elapsed() < Duration::from_millis(250));
    }
}
