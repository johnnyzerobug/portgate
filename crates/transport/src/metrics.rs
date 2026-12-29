//! Lock-free atomic traffic accounting and RAII active connection tracking.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Point-in-time snapshot of a [`TrafficCounter`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrafficSnapshot {
    /// Cumulative inbound bytes (external -> private LAN target).
    pub bytes_in: u64,
    /// Cumulative outbound bytes (private LAN target -> external).
    pub bytes_out: u64,
    /// Current number of active TCP connections or active flows.
    pub active_conns: u64,
    /// Cumulative number of dropped UDP packets (e.g., payload > 1350 bytes or rejected).
    pub dropped_udp_packets: u64,
}

/// Atomic byte and active-connection counter shared across relay tasks.
#[derive(Debug, Default)]
pub struct TrafficCounter {
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    active_conns: AtomicU64,
    dropped_udp_packets: AtomicU64,
}

impl TrafficCounter {
    /// Creates a new zero-initialized [`TrafficCounter`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new `Arc`-wrapped [`TrafficCounter`].
    pub fn new_shared() -> Arc<Self> {
        Arc::new(Self::new())
    }

    /// Adds `n` inbound bytes (external -> internal).
    #[inline]
    pub fn add_bytes_in(&self, n: u64) {
        self.bytes_in.fetch_add(n, Ordering::Relaxed);
    }

    /// Adds `n` outbound bytes (internal -> external).
    #[inline]
    pub fn add_bytes_out(&self, n: u64) {
        self.bytes_out.fetch_add(n, Ordering::Relaxed);
    }

    /// Increments the dropped UDP packet counter by `1`.
    #[inline]
    pub fn inc_dropped_udp_packets(&self) {
        self.dropped_udp_packets.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns cumulative inbound bytes.
    #[inline]
    pub fn bytes_in(&self) -> u64 {
        self.bytes_in.load(Ordering::Relaxed)
    }

    /// Returns cumulative outbound bytes.
    #[inline]
    pub fn bytes_out(&self) -> u64 {
        self.bytes_out.load(Ordering::Relaxed)
    }

    /// Returns the current active connection count.
    #[inline]
    pub fn active_conns(&self) -> u64 {
        self.active_conns.load(Ordering::Acquire)
    }

    /// Returns cumulative dropped UDP packets.
    #[inline]
    pub fn dropped_udp_packets(&self) -> u64 {
        self.dropped_udp_packets.load(Ordering::Relaxed)
    }

    /// Atomically increments `active_conns` and returns an RAII [`ActiveConnGuard`]
    /// that decrements `active_conns` on drop (even under cancellation or panic).
    pub fn track_connection(self: &Arc<Self>) -> ActiveConnGuard {
        self.active_conns.fetch_add(1, Ordering::AcqRel);
        ActiveConnGuard {
            counter: Arc::clone(self),
        }
    }

    /// Captures a consistent snapshot of all counters.
    pub fn snapshot(&self) -> TrafficSnapshot {
        TrafficSnapshot {
            bytes_in: self.bytes_in(),
            bytes_out: self.bytes_out(),
            active_conns: self.active_conns(),
            dropped_udp_packets: self.dropped_udp_packets(),
        }
    }
}

/// RAII guard that decrements [`TrafficCounter::active_conns`] when dropped.
#[derive(Debug)]
pub struct ActiveConnGuard {
    counter: Arc<TrafficCounter>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counter.active_conns.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raii_guard_decrements_even_on_panic() {
        let counter = TrafficCounter::new_shared();
        assert_eq!(counter.active_conns(), 0);

        {
            let _g1 = counter.track_connection();
            let _g2 = counter.track_connection();
            assert_eq!(counter.active_conns(), 2);
        }
        assert_eq!(counter.active_conns(), 0);

        let c_clone = Arc::clone(&counter);
        let result = std::panic::catch_unwind(move || {
            let _g = c_clone.track_connection();
            assert_eq!(c_clone.active_conns(), 1);
            panic!("simulated abnormal exit");
        });
        assert!(result.is_err());
        assert_eq!(counter.active_conns(), 0);
    }

    #[test]
    fn byte_and_drop_counters_accumulate() {
        let counter = TrafficCounter::new();
        counter.add_bytes_in(1024);
        counter.add_bytes_out(2048);
        counter.inc_dropped_udp_packets();
        let snap = counter.snapshot();
        assert_eq!(snap.bytes_in, 1024);
        assert_eq!(snap.bytes_out, 2048);
        assert_eq!(snap.dropped_udp_packets, 1);
        assert_eq!(snap.active_conns, 0);
    }
}
