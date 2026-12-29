//! UDP 8-byte compact datagram relay, bounded 2048-entry LRU/TTL NAT flow table,
//! server public-UDP <-> tunnel router, and bounded client-side local UDP socket pool.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::DashMap;
use lru::LruCache;
use parking_lot::Mutex;
use portgate_protocol::{UdpDatagramFrame, MAX_UDP_PAYLOAD_LEN};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace};

use crate::error::TransportError;
use crate::metrics::TrafficCounter;
use crate::mux::TunnelSession;
use crate::rate_limit::TokenBucket;

/// Hard upper bound on NAT flow table entries and client local UDP sockets (`2048`, LLD §3.3.2).
pub const DEFAULT_UDP_NAT_MAX_ENTRIES: usize = 2048;

/// Default idle TTL for NAT entries and client local UDP sockets (`60s`, LLD §3.3.2).
pub const DEFAULT_UDP_NAT_IDLE_TTL: Duration = Duration::from_secs(60);

/// Receive buffer size (`2048` bytes > `1350`) so any oversized UDP packet (`1351..=65535`)
/// returns `n > MAX_UDP_PAYLOAD_LEN` and is reliably detected and dropped with low memory overhead.
const UDP_RECV_BUF_SIZE: usize = 2048;

const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

// ============================================================================
// Bounded 2048-entry LRU/TTL Bidirectional NAT Flow Table (`UdpNatTable`)
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct NatEntry {
    flow_id: u32,
    last_active: Instant,
}

/// Bounded LRU + idle-TTL bidirectional NAT table mapping external `SocketAddr <-> virtual_flow_id`.
///
/// Guarantees:
/// - Hard upper bound `len() <= max_entries` (default `2048`) at every point in time.
/// - Idle entries expire after `idle_ttl` (default `60s`).
/// - When full, expired tail entries are reclaimed first before LRU eviction.
/// - Deterministic `_at(now)` variants allow zero-sleep testing of exact 60s expiration.
#[derive(Debug)]
pub struct UdpNatTable {
    max_entries: usize,
    idle_ttl: Duration,
    next_flow_id: u32,
    by_addr: LruCache<SocketAddr, NatEntry>,
    by_flow: HashMap<u32, SocketAddr>,
    lru_evictions: u64,
    expired_evictions: u64,
}

impl Default for UdpNatTable {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpNatTable {
    /// Creates a NAT table with specification defaults (`2048` max entries, `60s` idle TTL).
    pub fn new() -> Self {
        Self::with_config(DEFAULT_UDP_NAT_MAX_ENTRIES, DEFAULT_UDP_NAT_IDLE_TTL)
    }

    /// Creates a NAT table with explicit capacity and idle TTL bounds.
    pub fn with_config(max_entries: usize, idle_ttl: Duration) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            idle_ttl,
            next_flow_id: 1,
            by_addr: LruCache::unbounded(),
            by_flow: HashMap::with_capacity(cap.min(256)),
            lru_evictions: 0,
            expired_evictions: 0,
        }
    }

    /// Returns the existing `virtual_flow_id` for `addr` (refreshing TTL & LRU order)
    /// or allocates a new one, enforcing `max_entries` via expired-first + LRU eviction.
    pub fn get_or_insert(&mut self, addr: SocketAddr) -> u32 {
        self.get_or_insert_at(addr, Instant::now())
    }

    /// Deterministic-clock variant of [`Self::get_or_insert`].
    pub fn get_or_insert_at(&mut self, addr: SocketAddr, now: Instant) -> u32 {
        if let Some(entry) = self.by_addr.get_mut(&addr) {
            if now.saturating_duration_since(entry.last_active) < self.idle_ttl {
                entry.last_active = now;
                return entry.flow_id;
            }
            // Existing entry expired; remove and allocate fresh flow_id below.
            let expired_flow = entry.flow_id;
            self.by_addr.pop(&addr);
            self.by_flow.remove(&expired_flow);
            self.expired_evictions = self.expired_evictions.saturating_add(1);
        }

        if self.by_addr.len() >= self.max_entries {
            self.evict_expired_at(now);
        }
        while self.by_addr.len() >= self.max_entries {
            if let Some((_, evicted)) = self.by_addr.pop_lru() {
                self.by_flow.remove(&evicted.flow_id);
                self.lru_evictions = self.lru_evictions.saturating_add(1);
            } else {
                break;
            }
        }

        let flow_id = self.allocate_flow_id();
        self.by_addr.put(
            addr,
            NatEntry {
                flow_id,
                last_active: now,
            },
        );
        self.by_flow.insert(flow_id, addr);
        debug_assert!(self.by_addr.len() <= self.max_entries);
        debug_assert_eq!(self.by_addr.len(), self.by_flow.len());
        flow_id
    }

    /// Looks up the external `SocketAddr` for `virtual_flow_id`, refreshing TTL & LRU order.
    pub fn lookup_addr(&mut self, flow_id: u32) -> Option<SocketAddr> {
        self.lookup_addr_at(flow_id, Instant::now())
    }

    /// Deterministic-clock variant of [`Self::lookup_addr`].
    pub fn lookup_addr_at(&mut self, flow_id: u32, now: Instant) -> Option<SocketAddr> {
        let addr = *self.by_flow.get(&flow_id)?;
        let expired = match self.by_addr.get_mut(&addr) {
            Some(entry) => {
                if now.saturating_duration_since(entry.last_active) >= self.idle_ttl {
                    true
                } else {
                    entry.last_active = now;
                    false
                }
            }
            None => {
                self.by_flow.remove(&flow_id);
                return None;
            }
        };

        if expired {
            self.by_addr.pop(&addr);
            self.by_flow.remove(&flow_id);
            self.expired_evictions = self.expired_evictions.saturating_add(1);
            None
        } else {
            Some(addr)
        }
    }

    /// Looks up the active `virtual_flow_id` for `addr` without creating a new entry.
    pub fn lookup_flow_id(&mut self, addr: &SocketAddr) -> Option<u32> {
        self.lookup_flow_id_at(addr, Instant::now())
    }

    /// Deterministic-clock variant of [`Self::lookup_flow_id`].
    pub fn lookup_flow_id_at(&mut self, addr: &SocketAddr, now: Instant) -> Option<u32> {
        let (flow_id, expired) = match self.by_addr.get_mut(addr) {
            Some(entry) => {
                if now.saturating_duration_since(entry.last_active) >= self.idle_ttl {
                    (entry.flow_id, true)
                } else {
                    entry.last_active = now;
                    (entry.flow_id, false)
                }
            }
            None => return None,
        };

        if expired {
            self.by_addr.pop(addr);
            self.by_flow.remove(&flow_id);
            self.expired_evictions = self.expired_evictions.saturating_add(1);
            None
        } else {
            Some(flow_id)
        }
    }

    /// Evicts all entries whose idle duration has reached or exceeded `idle_ttl`,
    /// returning the count of evicted entries.
    pub fn evict_expired(&mut self) -> usize {
        self.evict_expired_at(Instant::now())
    }

    /// Deterministic-clock variant of [`Self::evict_expired`].
    pub fn evict_expired_at(&mut self, now: Instant) -> usize {
        let mut evicted_count = 0usize;
        while let Some((_, tail)) = self.by_addr.peek_lru() {
            if now.saturating_duration_since(tail.last_active) >= self.idle_ttl {
                if let Some((_, entry)) = self.by_addr.pop_lru() {
                    self.by_flow.remove(&entry.flow_id);
                    self.expired_evictions = self.expired_evictions.saturating_add(1);
                    evicted_count += 1;
                }
            } else {
                break;
            }
        }
        evicted_count
    }

    /// Clears all entries and resets internal storage.
    pub fn clear(&mut self) {
        self.by_addr.clear();
        self.by_flow.clear();
    }

    /// Current number of live NAT flow entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.by_addr.len()
    }

    /// Returns `true` when no NAT flow entries are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.by_addr.is_empty()
    }

    /// Configured hard maximum entry capacity.
    #[inline]
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Configured idle TTL.
    #[inline]
    pub fn idle_ttl(&self) -> Duration {
        self.idle_ttl
    }

    /// Cumulative entries evicted due to hitting `max_entries` capacity.
    #[inline]
    pub fn lru_evictions(&self) -> u64 {
        self.lru_evictions
    }

    /// Cumulative entries evicted due to idle TTL expiration.
    #[inline]
    pub fn expired_evictions(&self) -> u64 {
        self.expired_evictions
    }

    fn allocate_flow_id(&mut self) -> u32 {
        loop {
            let candidate = self.next_flow_id;
            self.next_flow_id = self.next_flow_id.wrapping_add(1);
            if self.next_flow_id == 0 {
                self.next_flow_id = 1;
            }
            if candidate != 0 && !self.by_flow.contains_key(&candidate) {
                return candidate;
            }
        }
    }
}

// ============================================================================
// Server Public UDP Listener <-> TunnelSession Router & Relay
// ============================================================================

/// Configuration for a single server-side public UDP mapping.
#[derive(Clone)]
pub struct ServerUdpMappingConfig {
    pub mapping_slot: u16,
    pub nat_max_entries: usize,
    pub nat_idle_ttl: Duration,
    pub sweep_interval: Duration,
    pub traffic: Option<Arc<TrafficCounter>>,
    pub rate_limiter: Option<Arc<TokenBucket>>,
}

impl ServerUdpMappingConfig {
    /// Creates a config for `mapping_slot` with specification defaults (`2048` entries, `60s` TTL).
    pub fn new(mapping_slot: u16) -> Self {
        Self {
            mapping_slot,
            nat_max_entries: DEFAULT_UDP_NAT_MAX_ENTRIES,
            nat_idle_ttl: DEFAULT_UDP_NAT_IDLE_TTL,
            sweep_interval: DEFAULT_SWEEP_INTERVAL,
            traffic: None,
            rate_limiter: None,
        }
    }

    fn effective_sweep_interval(&self) -> Duration {
        let half_ttl = self.nat_idle_ttl / 2;
        self.sweep_interval
            .min(half_ttl.max(Duration::from_millis(25)))
            .max(Duration::from_millis(25))
    }
}

struct ServerUdpSlot {
    socket: Arc<UdpSocket>,
    nat: Arc<Mutex<UdpNatTable>>,
    traffic: Option<Arc<TrafficCounter>>,
    rate_limiter: Option<Arc<TokenBucket>>,
    cancel: CancellationToken,
}

/// Handle for inspecting or cancelling a registered server UDP mapping slot.
#[derive(Clone)]
pub struct ServerUdpMappingHandle {
    mapping_slot: u16,
    nat: Arc<Mutex<UdpNatTable>>,
    cancel: CancellationToken,
}

impl ServerUdpMappingHandle {
    pub fn mapping_slot(&self) -> u16 {
        self.mapping_slot
    }

    pub fn nat_len(&self) -> usize {
        self.nat.lock().len()
    }

    pub fn evict_expired(&self) -> usize {
        self.nat.lock().evict_expired()
    }

    pub fn evict_expired_at(&self, now: Instant) -> usize {
        self.nat.lock().evict_expired_at(now)
    }

    pub fn cancel(&self) {
        self.cancel.cancel();
    }
}

/// Multi-mapping server UDP router multiplexing one or more public UDP listeners over
/// a single [`TunnelSession`]'s datagram channel.
#[derive(Clone, Default)]
pub struct ServerUdpRouter {
    slots: Arc<DashMap<u16, Arc<ServerUdpSlot>>>,
}

impl ServerUdpRouter {
    /// Creates an empty [`ServerUdpRouter`] for a tunnel session.
    pub fn new() -> Self {
        Self {
            slots: Arc::new(DashMap::new()),
        }
    }

    /// Registers a public UDP listener for `config.mapping_slot` and spawns its inbound
    /// forwarding + periodic NAT TTL eviction tasks.
    pub fn register_mapping<F>(
        &self,
        session: TunnelSession,
        public_socket: Arc<UdpSocket>,
        config: ServerUdpMappingConfig,
        allow_source: F,
        parent_cancel: &CancellationToken,
    ) -> ServerUdpMappingHandle
    where
        F: Fn(IpAddr) -> bool + Send + Sync + 'static,
    {
        let nat = Arc::new(Mutex::new(UdpNatTable::with_config(
            config.nat_max_entries,
            config.nat_idle_ttl,
        )));
        self.register_mapping_with_nat(
            session,
            public_socket,
            config,
            nat,
            allow_source,
            parent_cancel,
        )
    }

    /// Same as [`Self::register_mapping`], using a caller-supplied [`UdpNatTable`] (useful for
    /// metrics inspection and deterministic TTL tests).
    pub fn register_mapping_with_nat<F>(
        &self,
        session: TunnelSession,
        public_socket: Arc<UdpSocket>,
        config: ServerUdpMappingConfig,
        nat: Arc<Mutex<UdpNatTable>>,
        allow_source: F,
        parent_cancel: &CancellationToken,
    ) -> ServerUdpMappingHandle
    where
        F: Fn(IpAddr) -> bool + Send + Sync + 'static,
    {
        let slot_cancel = parent_cancel.child_token();
        let mapping_slot = config.mapping_slot;
        let sweep_interval = config.effective_sweep_interval();

        let slot = Arc::new(ServerUdpSlot {
            socket: Arc::clone(&public_socket),
            nat: Arc::clone(&nat),
            traffic: config.traffic.clone(),
            rate_limiter: config.rate_limiter.clone(),
            cancel: slot_cancel.clone(),
        });

        if let Some(prev) = self.slots.insert(mapping_slot, Arc::clone(&slot)) {
            prev.cancel.cancel();
        }

        let handle = ServerUdpMappingHandle {
            mapping_slot,
            nat: Arc::clone(&nat),
            cancel: slot_cancel.clone(),
        };

        let slots_ref = Arc::clone(&self.slots);
        tokio::spawn(async move {
            run_public_udp_inbound_loop(
                session,
                public_socket,
                mapping_slot,
                nat,
                config.traffic,
                config.rate_limiter,
                sweep_interval,
                allow_source,
                slot_cancel.clone(),
            )
            .await;

            // Only remove our own slot entry (avoid removing a newer replacement for same slot).
            if let Some(current) = slots_ref.get(&mapping_slot) {
                if Arc::ptr_eq(current.value(), &slot) {
                    drop(current);
                    slots_ref.remove(&mapping_slot);
                }
            }
        });

        handle
    }

    /// Stops and removes the UDP mapping associated with `mapping_slot`.
    pub fn unregister_mapping(&self, mapping_slot: u16) {
        if let Some((_, slot)) = self.slots.remove(&mapping_slot) {
            slot.cancel.cancel();
            slot.nat.lock().clear();
        }
    }

    /// Cancels all registered mappings and clears all NAT tables.
    pub fn clear(&self) {
        let keys: Vec<u16> = self.slots.iter().map(|e| *e.key()).collect();
        for key in keys {
            self.unregister_mapping(key);
        }
    }

    /// Number of currently registered UDP mapping slots.
    pub fn mapping_count(&self) -> usize {
        self.slots.len()
    }

    /// Runs the session-wide outbound dispatch loop (`TunnelSession` -> public UDP sockets)
    /// until `cancel` triggers or the tunnel session closes.
    pub async fn run_outbound_dispatch(
        &self,
        session: &TunnelSession,
        cancel: CancellationToken,
    ) -> Result<(), TransportError> {
        loop {
            let frame_res = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Ok(()),
                res = session.recv_datagram() => res,
            };

            let frame = match frame_res {
                Ok(frame) => frame,
                Err(TransportError::SessionClosed) | Err(TransportError::Cancelled) => {
                    return Ok(());
                }
                Err(TransportError::Protocol(err)) => {
                    debug!(error = %err, "dropping malformed inbound tunnel UDP datagram");
                    continue;
                }
                Err(err) => return Err(err),
            };

            if frame.payload.len() > MAX_UDP_PAYLOAD_LEN {
                if let Some(slot) = self.slots.get(&frame.mapping_slot) {
                    if let Some(counter) = &slot.traffic {
                        counter.inc_dropped_udp_packets();
                    }
                }
                continue;
            }

            let slot = match self.slots.get(&frame.mapping_slot) {
                Some(entry) => Arc::clone(entry.value()),
                None => {
                    trace!(
                        mapping_slot = frame.mapping_slot,
                        "dropping UDP return datagram for unknown mapping slot"
                    );
                    continue;
                }
            };

            let dst_addr = slot.nat.lock().lookup_addr(frame.virtual_flow_id);
            let Some(dst_addr) = dst_addr else {
                trace!(
                    mapping_slot = frame.mapping_slot,
                    flow_id = frame.virtual_flow_id,
                    "dropping UDP return datagram for expired/unknown flow"
                );
                continue;
            };

            if let Some(bucket) = &slot.rate_limiter {
                if bucket.acquire(frame.payload.len(), &slot.cancel).await.is_err() {
                    continue;
                }
            }

            if slot.socket.send_to(&frame.payload, dst_addr).await.is_ok() {
                if let Some(counter) = &slot.traffic {
                    counter.add_bytes_out(frame.payload.len() as u64);
                }
            }
        }
    }
}

/// Standalone single-mapping server UDP relay running inbound (public -> tunnel),
/// outbound (tunnel -> public), and periodic NAT TTL eviction until cancelled.
pub async fn relay_server_udp_mapping<F>(
    session: TunnelSession,
    public_socket: Arc<UdpSocket>,
    config: ServerUdpMappingConfig,
    allow_source: F,
    cancel: CancellationToken,
) -> Result<(), TransportError>
where
    F: Fn(IpAddr) -> bool + Send + Sync + 'static,
{
    let nat = Arc::new(Mutex::new(UdpNatTable::with_config(
        config.nat_max_entries,
        config.nat_idle_ttl,
    )));
    relay_server_udp_mapping_with_nat(session, public_socket, config, nat, allow_source, cancel)
        .await
}

/// Same as [`relay_server_udp_mapping`] with an externally inspectable [`UdpNatTable`].
pub async fn relay_server_udp_mapping_with_nat<F>(
    session: TunnelSession,
    public_socket: Arc<UdpSocket>,
    config: ServerUdpMappingConfig,
    nat: Arc<Mutex<UdpNatTable>>,
    allow_source: F,
    cancel: CancellationToken,
) -> Result<(), TransportError>
where
    F: Fn(IpAddr) -> bool + Send + Sync + 'static,
{
    let router = ServerUdpRouter::new();
    let _handle = router.register_mapping_with_nat(
        session.clone(),
        public_socket,
        config,
        nat,
        allow_source,
        &cancel,
    );
    let res = router.run_outbound_dispatch(&session, cancel.clone()).await;
    router.clear();
    res
}

#[allow(clippy::too_many_arguments)]
async fn run_public_udp_inbound_loop<F>(
    session: TunnelSession,
    public_socket: Arc<UdpSocket>,
    mapping_slot: u16,
    nat: Arc<Mutex<UdpNatTable>>,
    traffic: Option<Arc<TrafficCounter>>,
    rate_limiter: Option<Arc<TokenBucket>>,
    sweep_interval: Duration,
    allow_source: F,
    cancel: CancellationToken,
) where
    F: Fn(IpAddr) -> bool + Send + Sync + 'static,
{
    let mut buf = vec![0u8; UDP_RECV_BUF_SIZE];
    let mut sweep_tick = tokio::time::interval(sweep_interval);
    sweep_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = sweep_tick.tick() => {
                nat.lock().evict_expired();
            }
            recv_res = public_socket.recv_from(&mut buf) => {
                let (n, src_addr) = match recv_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        debug!(mapping_slot, error = %err, "public UDP recv_from error");
                        continue;
                    }
                };

                if n > MAX_UDP_PAYLOAD_LEN {
                    if let Some(counter) = &traffic {
                        counter.inc_dropped_udp_packets();
                    }
                    trace!(mapping_slot, len = n, "dropped oversized public UDP datagram");
                    continue;
                }

                if !allow_source(src_addr.ip()) {
                    if let Some(counter) = &traffic {
                        counter.inc_dropped_udp_packets();
                    }
                    trace!(mapping_slot, src_ip = %src_addr.ip(), "dropped UDP datagram rejected by whitelist");
                    continue;
                }

                if let Some(bucket) = &rate_limiter {
                    if bucket.acquire(n, &cancel).await.is_err() {
                        break;
                    }
                }

                let virtual_flow_id = nat.lock().get_or_insert(src_addr);
                let frame = match UdpDatagramFrame::new(
                    mapping_slot,
                    virtual_flow_id,
                    Bytes::copy_from_slice(&buf[..n]),
                ) {
                    Ok(f) => f,
                    Err(_) => {
                        if let Some(counter) = &traffic {
                            counter.inc_dropped_udp_packets();
                        }
                        continue;
                    }
                };

                match session.send_datagram(&frame).await {
                    Ok(()) => {
                        if let Some(counter) = &traffic {
                            counter.add_bytes_in(n as u64);
                        }
                    }
                    Err(TransportError::SessionClosed) => break,
                    Err(err) => {
                        if let Some(counter) = &traffic {
                            counter.inc_dropped_udp_packets();
                        }
                        debug!(mapping_slot, error = %err, "failed to send UDP datagram into tunnel");
                    }
                }
            }
        }
    }
}

// ============================================================================
// Client Bounded Local UDP Socket Pool (`ClientUdpPool`, Max 2048 Sockets, 60s TTL)
// ============================================================================

/// Composite key identifying one remote caller flow on a specific client UDP mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientUdpFlowKey {
    pub mapping_slot: u16,
    pub virtual_flow_id: u32,
}

struct ClientUdpEntry {
    socket: Arc<UdpSocket>,
    target_addr: SocketAddr,
    last_active: Instant,
    entry_cancel: CancellationToken,
}

struct ClientUdpPoolInner {
    max_entries: usize,
    idle_ttl: Duration,
    entries: LruCache<ClientUdpFlowKey, ClientUdpEntry>,
    lru_evictions: u64,
    expired_evictions: u64,
}

/// Bounded client-side pool of local UDP sockets (default `2048` max sockets, `60s` idle TTL).
///
/// Each `(mapping_slot, virtual_flow_id)` pair gets a dedicated connected local UDP socket
/// forwarding to the configured private LAN target and asynchronously relaying return
/// datagrams back through the [`TunnelSession`] with the same `(mapping_slot, virtual_flow_id)`.
pub struct ClientUdpPool {
    inner: Arc<Mutex<ClientUdpPoolInner>>,
    root_cancel: CancellationToken,
    dropped_oversized: Arc<AtomicU64>,
}

impl Default for ClientUdpPool {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientUdpPool {
    /// Creates a client UDP socket pool with specification defaults (`2048` sockets, `60s` TTL).
    pub fn new() -> Self {
        Self::with_config(DEFAULT_UDP_NAT_MAX_ENTRIES, DEFAULT_UDP_NAT_IDLE_TTL)
    }

    /// Creates a client UDP socket pool with explicit capacity and idle TTL bounds.
    pub fn with_config(max_entries: usize, idle_ttl: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ClientUdpPoolInner {
                max_entries: max_entries.max(1),
                idle_ttl,
                entries: LruCache::unbounded(),
                lru_evictions: 0,
                expired_evictions: 0,
            })),
            root_cancel: CancellationToken::new(),
            dropped_oversized: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Forwards an inbound tunnel UDP payload for `(mapping_slot, virtual_flow_id)` to
    /// `target_addr` via a bounded per-flow local UDP socket, spawning a reverse reader task
    /// that relays target responses back into `session`.
    pub async fn forward_datagram(
        &self,
        session: &TunnelSession,
        mapping_slot: u16,
        virtual_flow_id: u32,
        target_addr: SocketAddr,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        self.forward_datagram_at(
            session,
            mapping_slot,
            virtual_flow_id,
            target_addr,
            payload,
            Instant::now(),
        )
        .await
    }

    /// Deterministic-clock variant of [`Self::forward_datagram`].
    pub async fn forward_datagram_at(
        &self,
        session: &TunnelSession,
        mapping_slot: u16,
        virtual_flow_id: u32,
        target_addr: SocketAddr,
        payload: &[u8],
        now: Instant,
    ) -> Result<(), TransportError> {
        if payload.len() > MAX_UDP_PAYLOAD_LEN {
            self.dropped_oversized.fetch_add(1, Ordering::Relaxed);
            return Err(TransportError::UdpPayloadTooLarge {
                len: payload.len(),
                max: MAX_UDP_PAYLOAD_LEN,
            });
        }

        let key = ClientUdpFlowKey {
            mapping_slot,
            virtual_flow_id,
        };

        // Fast path: reuse existing live local UDP socket if target matches and entry is fresh.
        let existing_socket = {
            let mut guard = self.inner.lock();
            let idle_ttl = guard.idle_ttl;
            if let Some(entry) = guard.entries.get_mut(&key) {
                let expired = now.saturating_duration_since(entry.last_active) >= idle_ttl;
                if !expired && entry.target_addr == target_addr {
                    entry.last_active = now;
                    Some(Arc::clone(&entry.socket))
                } else {
                    if let Some(old) = guard.entries.pop(&key) {
                        old.entry_cancel.cancel();
                        if expired {
                            guard.expired_evictions = guard.expired_evictions.saturating_add(1);
                        }
                    }
                    None
                }
            } else {
                None
            }
        };

        let socket = match existing_socket {
            Some(sock) => sock,
            None => {
                // Bind and connect outside the pool mutex so socket syscalls never block peers.
                let bind_addr = match target_addr.ip() {
                    IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                };
                let sock = UdpSocket::bind(bind_addr).await.map_err(TransportError::Io)?;
                sock.connect(target_addr).await.map_err(TransportError::Io)?;
                let sock = Arc::new(sock);

                let (chosen_socket, spawn_info) = {
                    let mut guard = self.inner.lock();
                    let idle_ttl = guard.idle_ttl;
                    if let Some(entry) = guard.entries.get_mut(&key) {
                        if entry.target_addr == target_addr
                            && now.saturating_duration_since(entry.last_active) < idle_ttl
                        {
                            entry.last_active = now;
                            (Arc::clone(&entry.socket), None)
                        } else {
                            if let Some(old) = guard.entries.pop(&key) {
                                old.entry_cancel.cancel();
                            }
                            let cancel = self.insert_entry_locked(
                                &mut guard,
                                key,
                                Arc::clone(&sock),
                                target_addr,
                                now,
                            );
                            (Arc::clone(&sock), Some((sock, cancel)))
                        }
                    } else {
                        let cancel = self.insert_entry_locked(
                            &mut guard,
                            key,
                            Arc::clone(&sock),
                            target_addr,
                            now,
                        );
                        (Arc::clone(&sock), Some((sock, cancel)))
                    }
                };

                if let Some((reader_sock, entry_cancel)) = spawn_info {
                    self.spawn_return_reader(
                        session.clone(),
                        key,
                        reader_sock,
                        entry_cancel,
                    );
                }

                chosen_socket
            }
        };

        socket.send(payload).await.map_err(TransportError::Io)?;
        Ok(())
    }

    /// Convenience client loop: continuously receives [`UdpDatagramFrame`]s from `session`,
    /// resolves `mapping_slot` via `resolve_target` (rejecting unknown/paused slots),
    /// forwards to the LAN UDP target via this bounded pool, and periodically reclaims idle sockets.
    pub async fn run_client_udp_loop<R>(
        &self,
        session: &TunnelSession,
        resolve_target: R,
        cancel: CancellationToken,
    ) -> Result<(), TransportError>
    where
        R: Fn(u16) -> Option<SocketAddr> + Send + Sync,
    {
        let sweep_interval = {
            let ttl = self.inner.lock().idle_ttl;
            DEFAULT_SWEEP_INTERVAL
                .min((ttl / 2).max(Duration::from_millis(25)))
                .max(Duration::from_millis(25))
        };
        let mut sweep_tick = tokio::time::interval(sweep_interval);
        sweep_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    self.close();
                    return Ok(());
                }
                _ = sweep_tick.tick() => {
                    self.evict_expired();
                }
                res = session.recv_datagram() => {
                    match res {
                        Ok(frame) => {
                            let Some(target_addr) = resolve_target(frame.mapping_slot) else {
                                trace!(
                                    mapping_slot = frame.mapping_slot,
                                    "ignoring UDP datagram for unknown or inactive mapping slot"
                                );
                                continue;
                            };
                            if let Err(err) = self
                                .forward_datagram(
                                    session,
                                    frame.mapping_slot,
                                    frame.virtual_flow_id,
                                    target_addr,
                                    &frame.payload,
                                )
                                .await
                            {
                                debug!(
                                    mapping_slot = frame.mapping_slot,
                                    error = %err,
                                    "failed to forward UDP datagram to private target"
                                );
                            }
                        }
                        Err(TransportError::SessionClosed) | Err(TransportError::Cancelled) => {
                            self.close();
                            return Ok(());
                        }
                        Err(TransportError::Protocol(err)) => {
                            self.dropped_oversized.fetch_add(1, Ordering::Relaxed);
                            debug!(error = %err, "dropping invalid tunnel UDP datagram");
                        }
                        Err(err) => {
                            self.close();
                            return Err(err);
                        }
                    }
                }
            }
        }
    }

    /// Evicts all local UDP sockets idle for at least `idle_ttl` and cancels their reader tasks.
    pub fn evict_expired(&self) -> usize {
        self.evict_expired_at(Instant::now())
    }

    /// Deterministic-clock variant of [`Self::evict_expired`].
    pub fn evict_expired_at(&self, now: Instant) -> usize {
        let mut guard = self.inner.lock();
        evict_expired_locked(&mut guard, now)
    }

    /// Removes and closes all local UDP sockets belonging to `mapping_slot`.
    pub fn remove_mapping(&self, mapping_slot: u16) -> usize {
        let mut guard = self.inner.lock();
        let keys: Vec<ClientUdpFlowKey> = guard
            .entries
            .iter()
            .filter_map(|(k, _)| (k.mapping_slot == mapping_slot).then_some(*k))
            .collect();
        let mut removed = 0usize;
        for key in keys {
            if let Some(entry) = guard.entries.pop(&key) {
                entry.entry_cancel.cancel();
                removed += 1;
            }
        }
        removed
    }

    /// Closes all active local UDP sockets and stops all background return-reader tasks.
    pub fn close(&self) {
        self.root_cancel.cancel();
        let mut guard = self.inner.lock();
        while let Some((_, entry)) = guard.entries.pop_lru() {
            entry.entry_cancel.cancel();
        }
    }

    /// Current number of active local UDP sockets held by this pool.
    pub fn len(&self) -> usize {
        self.inner.lock().entries.len()
    }

    /// Returns `true` when no local UDP sockets are held.
    pub fn is_empty(&self) -> bool {
        self.inner.lock().entries.is_empty()
    }

    /// Cumulative oversized UDP packets dropped (`> 1350` bytes).
    pub fn dropped_oversized(&self) -> u64 {
        self.dropped_oversized.load(Ordering::Relaxed)
    }

    /// Cumulative LRU evictions triggered by hitting `max_entries`.
    pub fn lru_evictions(&self) -> u64 {
        self.inner.lock().lru_evictions
    }

    fn insert_entry_locked(
        &self,
        guard: &mut ClientUdpPoolInner,
        key: ClientUdpFlowKey,
        socket: Arc<UdpSocket>,
        target_addr: SocketAddr,
        now: Instant,
    ) -> CancellationToken {
        if guard.entries.len() >= guard.max_entries {
            evict_expired_locked(guard, now);
        }
        while guard.entries.len() >= guard.max_entries {
            if let Some((_, evicted)) = guard.entries.pop_lru() {
                evicted.entry_cancel.cancel();
                guard.lru_evictions = guard.lru_evictions.saturating_add(1);
            } else {
                break;
            }
        }

        let entry_cancel = self.root_cancel.child_token();
        guard.entries.put(
            key,
            ClientUdpEntry {
                socket,
                target_addr,
                last_active: now,
                entry_cancel: entry_cancel.clone(),
            },
        );
        debug_assert!(guard.entries.len() <= guard.max_entries);
        entry_cancel
    }

    fn spawn_return_reader(
        &self,
        session: TunnelSession,
        key: ClientUdpFlowKey,
        socket: Arc<UdpSocket>,
        entry_cancel: CancellationToken,
    ) {
        let inner = Arc::clone(&self.inner);
        let dropped_oversized = Arc::clone(&self.dropped_oversized);

        tokio::spawn(async move {
            let mut buf = [0u8; UDP_RECV_BUF_SIZE];
            loop {
                let recv_res = tokio::select! {
                    biased;
                    _ = entry_cancel.cancelled() => break,
                    res = socket.recv(&mut buf) => res,
                };

                let n = match recv_res {
                    Ok(n) => n,
                    Err(err) => {
                        trace!(
                            mapping_slot = key.mapping_slot,
                            flow_id = key.virtual_flow_id,
                            error = %err,
                            "client local UDP socket recv error"
                        );
                        continue;
                    }
                };

                if n > MAX_UDP_PAYLOAD_LEN {
                    dropped_oversized.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                // Refresh last_active timestamp & LRU position on return traffic.
                {
                    let mut guard = inner.lock();
                    if let Some(entry) = guard.entries.get_mut(&key) {
                        entry.last_active = Instant::now();
                    }
                }

                let frame = match UdpDatagramFrame::new(
                    key.mapping_slot,
                    key.virtual_flow_id,
                    Bytes::copy_from_slice(&buf[..n]),
                ) {
                    Ok(f) => f,
                    Err(_) => {
                        dropped_oversized.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                };

                if let Err(TransportError::SessionClosed) = session.send_datagram(&frame).await {
                    break;
                }
            }
        });
    }
}

impl Drop for ClientUdpPool {
    fn drop(&mut self) {
        self.root_cancel.cancel();
    }
}

fn evict_expired_locked(guard: &mut ClientUdpPoolInner, now: Instant) -> usize {
    let mut count = 0usize;
    while let Some((_, tail)) = guard.entries.peek_lru() {
        if now.saturating_duration_since(tail.last_active) >= guard.idle_ttl {
            if let Some((_, entry)) = guard.entries.pop_lru() {
                entry.entry_cancel.cancel();
                guard.expired_evictions = guard.expired_evictions.saturating_add(1);
                count += 1;
            }
        } else {
            break;
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    use super::*;

    #[test]
    fn nat_table_flood_5000_random_sources_stays_bounded_and_evicts_to_zero() {
        let mut table = UdpNatTable::new();
        assert_eq!(table.max_entries(), 2048);
        assert_eq!(table.idle_ttl(), Duration::from_secs(60));

        let mut rng = StdRng::seed_from_u64(0x504F_5254_4741_5445);
        let t0 = Instant::now();
        let mut last_addrs = Vec::new();

        for i in 0..5500usize {
            let ip = Ipv4Addr::new(
                rng.gen_range(1..=223),
                rng.gen(),
                rng.gen(),
                rng.gen_range(1..=254),
            );
            let port = rng.gen_range(1024..=65535);
            let addr = SocketAddr::new(IpAddr::V4(ip), port);
            let now = t0 + Duration::from_millis(i as u64);
            let flow_id = table.get_or_insert_at(addr, now);
            assert!(table.len() <= 2048, "NAT table exceeded 2048 at step {i}");
            assert_eq!(table.lookup_addr_at(flow_id, now), Some(addr));
            if i >= 5400 {
                last_addrs.push((addr, flow_id));
            }
        }

        assert_eq!(table.len(), 2048);
        assert!(table.lru_evictions() >= 5500 - 2048);

        // Most recently inserted addresses must still be present before TTL expires.
        let t_check = t0 + Duration::from_millis(6000);
        for (addr, flow_id) in &last_addrs {
            assert_eq!(table.lookup_addr_at(*flow_id, t_check), Some(*addr));
        }

        // Advancing past 60s idle TTL must evict every single entry down to 0.
        let t_expired = t_check + Duration::from_secs(61);
        let evicted = table.evict_expired_at(t_expired);
        assert_eq!(evicted, 2048);
        assert_eq!(table.len(), 0);
        assert!(table.is_empty());
    }
}
