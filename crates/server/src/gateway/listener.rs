//! Data-plane public TCP/UDP dynamic listener gateway implementing Wave 1B's
//! [`ListenerSpawner`] trait with lock-free 3-tier CIDR whitelist enforcement,
//! shared per-identity token-bucket rate limiting, live traffic counter bridging,
//! and zero-TOCTOU pre-bound socket handoff.

use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use parking_lot::Mutex;
use portgate_protocol::TcpOpenHeader;
use portgate_transport::{
    open_tcp_data_stream, relay_tcp_stream, ServerUdpMappingConfig, ServerUdpRouter, TokenBucket,
    TrafficCounter, TunnelSession, DEFAULT_TCP_OPEN_ACK_TIMEOUT,
};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace, warn};

use crate::domain::{
    normalize_ip, BoundSocket, ListenerActivation, ListenerSpawner, MappingRuntimeState,
    WhitelistEngine,
};

/// Interval at which per-mapping `TrafficCounter` byte deltas and UDP active flows
/// are synchronized into [`MappingRuntimeState`] for real-time `traffic.tick` reporting.
const COUNTER_SYNC_INTERVAL: Duration = Duration::from_millis(250);

/// Live multiplexed tunnel transport attached to an authenticated session.
pub struct LiveTunnelSession {
    pub session_id: String,
    pub tunnel: TunnelSession,
    pub udp_router: ServerUdpRouter,
    udp_dispatch_cancel: CancellationToken,
}

impl std::fmt::Debug for LiveTunnelSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveTunnelSession")
            .field("session_id", &self.session_id)
            .field("transport", &self.tunnel.transport_kind())
            .field("closed", &self.tunnel.is_closed())
            .finish()
    }
}

impl LiveTunnelSession {
    /// Stops UDP routing tasks associated with this transport instance.
    pub fn stop_udp_router(&self) {
        self.udp_dispatch_cancel.cancel();
        self.udp_router.clear();
    }
}

/// Process-wide registry mapping active `session_id`s to their live [`TunnelSession`]s
/// and per-identity shared [`TokenBucket`] rate limiters.
///
/// Uses a `tokio::sync::watch` slot per session so listeners spawned inside
/// `TunnelOrchestrator::handle_hello` (on seamless session resume) wake up immediately
/// the instant `tunnel.rs` attaches the new [`TunnelSession`].
pub struct DataPlaneHub {
    whitelist: WhitelistEngine,
    rt_handle: tokio::runtime::Handle,
    slots: DashMap<String, watch::Sender<Option<Arc<LiveTunnelSession>>>>,
    rate_limiters: DashMap<String, Arc<TokenBucket>>,
}

impl std::fmt::Debug for DataPlaneHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataPlaneHub")
            .field("tracked_slots", &self.slots.len())
            .field("rate_limiters", &self.rate_limiters.len())
            .finish()
    }
}

impl DataPlaneHub {
    pub fn new(whitelist: WhitelistEngine, rt_handle: tokio::runtime::Handle) -> Arc<Self> {
        Arc::new(Self {
            whitelist,
            rt_handle,
            slots: DashMap::new(),
            rate_limiters: DashMap::new(),
        })
    }

    pub fn whitelist(&self) -> &WhitelistEngine {
        &self.whitelist
    }

    pub fn rt_handle(&self) -> &tokio::runtime::Handle {
        &self.rt_handle
    }

    /// Attaches a newly authenticated (or resumed) [`TunnelSession`] to `session_id`
    /// and starts its session-wide UDP outbound dispatch loop.
    pub fn attach_session(
        &self,
        session_id: &str,
        tunnel: TunnelSession,
    ) -> Arc<LiveTunnelSession> {
        let udp_router = ServerUdpRouter::new();
        let udp_dispatch_cancel = CancellationToken::new();

        let live = Arc::new(LiveTunnelSession {
            session_id: session_id.to_owned(),
            tunnel: tunnel.clone(),
            udp_router: udp_router.clone(),
            udp_dispatch_cancel: udp_dispatch_cancel.clone(),
        });

        // Spawn session-wide outbound UDP dispatch loop (tunnel -> public UDP sockets).
        let dispatch_sid = session_id.to_owned();
        self.rt_handle.spawn(async move {
            if let Err(err) = udp_router
                .run_outbound_dispatch(&tunnel, udp_dispatch_cancel)
                .await
            {
                debug!(
                    session_id = %dispatch_sid,
                    error = %err,
                    "UDP outbound dispatch loop ended with error"
                );
            }
        });

        let tx = self
            .slots
            .entry(session_id.to_owned())
            .or_insert_with(|| watch::channel(None).0)
            .value()
            .clone();

        let previous = tx.send_replace(Some(Arc::clone(&live)));
        if let Some(prev) = previous {
            prev.stop_udp_router();
        }

        live
    }

    /// Returns `true` if `expected` is still the current live transport for `session_id`.
    pub fn is_current_session(&self, session_id: &str, expected: &Arc<LiveTunnelSession>) -> bool {
        self.slots.get(session_id).is_some_and(|entry| {
            entry
                .value()
                .borrow()
                .as_ref()
                .is_some_and(|cur| Arc::ptr_eq(cur, expected))
        })
    }

    /// Detaches `expected` only if it is still the active transport for `session_id`,
    /// guaranteeing a stale dropped connection never clobbers a newly resumed connection.
    pub fn detach_session(&self, session_id: &str, expected: &Arc<LiveTunnelSession>) {
        expected.stop_udp_router();

        if let Some(entry) = self.slots.get(session_id) {
            let tx = entry.value().clone();
            drop(entry);
            tx.send_if_modified(|current| {
                if current
                    .as_ref()
                    .is_some_and(|cur| Arc::ptr_eq(cur, expected))
                {
                    *current = None;
                    true
                } else {
                    false
                }
            });
            // Clean up empty slots with no active watchers to keep memory bounded.
            if tx.receiver_count() == 0 && tx.borrow().is_none() {
                self.slots
                    .remove_if(session_id, |_, s| s.receiver_count() == 0 && s.borrow().is_none());
            }
        }
    }

    /// Returns the list of all `session_id`s that currently have a live attached transport.
    pub fn connected_session_ids(&self) -> Vec<String> {
        self.slots
            .iter()
            .filter_map(|entry| {
                entry
                    .value()
                    .borrow()
                    .as_ref()
                    .filter(|live| !live.tunnel.is_closed())
                    .map(|_| entry.key().clone())
            })
            .collect()
    }

    /// Waits until a live non-closed [`LiveTunnelSession`] is attached for `session_id`
    /// or `cancel` fires.
    pub async fn wait_for_session(
        &self,
        session_id: &str,
        cancel: &CancellationToken,
    ) -> Option<Arc<LiveTunnelSession>> {
        let tx = self
            .slots
            .entry(session_id.to_owned())
            .or_insert_with(|| watch::channel(None).0)
            .value()
            .clone();
        let mut rx = tx.subscribe();

        loop {
            if cancel.is_cancelled() {
                return None;
            }
            if let Some(live) = rx.borrow_and_update().clone() {
                if !live.tunnel.is_closed() {
                    return Some(live);
                }
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return None,
                changed = rx.changed() => {
                    if changed.is_err() {
                        return None;
                    }
                }
            }
        }
    }

    /// Gets or creates the shared [`TokenBucket`] for `identity_id` and synchronizes
    /// its bandwidth quota (`0` = unlimited).
    pub fn get_or_update_rate_limiter(
        &self,
        identity_id: &str,
        bandwidth_limit_kbps: u64,
    ) -> Arc<TokenBucket> {
        let bucket = self
            .rate_limiters
            .entry(identity_id.to_owned())
            .or_insert_with(|| Arc::new(TokenBucket::from_kbps(bandwidth_limit_kbps)))
            .value()
            .clone();
        bucket.set_limit_kbps(bandwidth_limit_kbps);
        bucket
    }

    /// Dynamically updates an identity's shared [`TokenBucket`] rate limit if present.
    pub fn update_rate_limiter(&self, identity_id: &str, bandwidth_limit_kbps: u64) {
        if let Some(bucket) = self.rate_limiters.get(identity_id) {
            bucket.set_limit_kbps(bandwidth_limit_kbps);
        }
    }

    /// Stops UDP routers and closes all attached tunnel transports during shutdown.
    pub async fn close_all_sessions(&self) {
        let active: Vec<Arc<LiveTunnelSession>> = self
            .slots
            .iter()
            .filter_map(|e| e.value().borrow().clone())
            .collect();
        for live in active {
            live.stop_udp_router();
            let _ = live.tunnel.close().await;
        }
    }
}

/// Wave 2A data-plane [`ListenerSpawner`] implementation injected into [`crate::domain::RuntimeRegistry`].
pub struct DataPlaneListenerSpawner {
    hub: Arc<DataPlaneHub>,
}

impl std::fmt::Debug for DataPlaneListenerSpawner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataPlaneListenerSpawner")
            .field("hub", &self.hub)
            .finish()
    }
}

impl DataPlaneListenerSpawner {
    pub fn new(hub: Arc<DataPlaneHub>) -> Self {
        Self { hub }
    }
}

impl ListenerSpawner for DataPlaneListenerSpawner {
    fn spawn_listener(&self, activation: ListenerActivation) {
        let hub = Arc::clone(&self.hub);
        let rate_limiter = hub
            .get_or_update_rate_limiter(&activation.identity_id, activation.bandwidth_limit_kbps);

        match activation.socket {
            BoundSocket::Tcp(_) => {
                hub.rt_handle().spawn(run_tcp_mapping_listener(
                    hub.clone(),
                    activation.session_id,
                    activation.mapping,
                    activation.socket,
                    rate_limiter,
                ));
            }
            BoundSocket::Udp(_) => {
                hub.rt_handle().spawn(run_udp_mapping_listener(
                    hub.clone(),
                    activation.session_id,
                    activation.mapping,
                    activation.socket,
                    rate_limiter,
                ));
            }
        }
    }
}

/// RAII guard keeping `MappingRuntimeState::active_conns` strictly balanced on every exit path.
struct MappingConnGuard {
    mapping: Arc<MappingRuntimeState>,
}

impl MappingConnGuard {
    fn acquire(mapping: &Arc<MappingRuntimeState>) -> Self {
        mapping.inc_active_conns();
        Self {
            mapping: Arc::clone(mapping),
        }
    }
}

impl Drop for MappingConnGuard {
    fn drop(&mut self) {
        self.mapping.dec_active_conns();
    }
}

/// Synchronizes cumulative byte deltas from a [`TrafficCounter`] into [`MappingRuntimeState`].
fn sync_bytes_to_mapping(
    counter: &TrafficCounter,
    synced: &Mutex<(u64, u64)>,
    mapping: &MappingRuntimeState,
) {
    let cur_in = counter.bytes_in();
    let cur_out = counter.bytes_out();
    let (din, dout) = {
        let mut guard = synced.lock();
        let din = cur_in.saturating_sub(guard.0);
        let dout = cur_out.saturating_sub(guard.1);
        guard.0 = cur_in;
        guard.1 = cur_out;
        (din, dout)
    };
    mapping.add_bytes(din, dout);
}

async fn run_tcp_mapping_listener(
    hub: Arc<DataPlaneHub>,
    session_id: String,
    mapping: Arc<MappingRuntimeState>,
    socket: BoundSocket,
    rate_limiter: Arc<TokenBucket>,
) {
    let listener = match socket.into_tokio_tcp() {
        Ok(l) => l,
        Err(err) => {
            warn!(
                session_id = %session_id,
                mapping_id = %mapping.mapping_id,
                public_port = mapping.public_port,
                error = %err,
                "failed to convert pre-bound TCP listener to tokio"
            );
            return;
        }
    };

    let listener_cancel = mapping.listener_cancel.clone();
    let counter = TrafficCounter::new_shared();
    let synced = Arc::new(Mutex::new((0u64, 0u64)));
    let mut sync_tick = tokio::time::interval(COUNTER_SYNC_INTERVAL);
    sync_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    debug!(
        session_id = %session_id,
        mapping_id = %mapping.mapping_id,
        mapping_slot = mapping.mapping_slot,
        public_port = mapping.public_port,
        "public TCP mapping listener started"
    );

    loop {
        tokio::select! {
            biased;
            _ = listener_cancel.cancelled() => break,
            _ = sync_tick.tick() => {
                sync_bytes_to_mapping(&counter, &synced, &mapping);
            }
            accept_res = listener.accept() => {
                let (inbound, peer_addr) = match accept_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        debug!(
                            session_id = %session_id,
                            mapping_id = %mapping.mapping_id,
                            error = %err,
                            "public TCP accept error"
                        );
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                };

                let src_ip = normalize_ip(peer_addr.ip());
                if !hub.whitelist().is_allowed(&mapping.mapping_id, &session_id, src_ip) {
                    trace!(
                        session_id = %session_id,
                        mapping_id = %mapping.mapping_id,
                        src_ip = %src_ip,
                        "dropped public TCP connection rejected by CIDR whitelist"
                    );
                    drop(inbound);
                    continue;
                }

                let Some(live) = hub.wait_for_session(&session_id, &listener_cancel).await else {
                    drop(inbound);
                    break;
                };

                let _ = inbound.set_nodelay(true);
                let conn_cancel = mapping.current_conn_cancel();
                let mapping_ref = Arc::clone(&mapping);
                let counter_ref = Arc::clone(&counter);
                let synced_ref = Arc::clone(&synced);
                let limiter_ref = Arc::clone(&rate_limiter);
                let sid = session_id.clone();

                tokio::spawn(async move {
                    let _conn_guard = MappingConnGuard::acquire(&mapping_ref);
                    let header = TcpOpenHeader::new(
                        mapping_ref.mapping_slot,
                        src_ip,
                        peer_addr.port(),
                    );
                    let tunnel_stream = match open_tcp_data_stream(
                        &live.tunnel,
                        header,
                        DEFAULT_TCP_OPEN_ACK_TIMEOUT,
                        &conn_cancel,
                    )
                    .await
                    {
                        Ok(s) => s,
                        Err(err) => {
                            debug!(
                                session_id = %sid,
                                mapping_id = %mapping_ref.mapping_id,
                                src_ip = %src_ip,
                                error = %err,
                                "failed to open tunnel TCP data substream"
                            );
                            return;
                        }
                    };

                    if let Err(err) = relay_tcp_stream(
                        inbound,
                        tunnel_stream,
                        conn_cancel,
                        Some(limiter_ref),
                        Some(Arc::clone(&counter_ref)),
                    )
                    .await
                    {
                        debug!(
                            session_id = %sid,
                            mapping_id = %mapping_ref.mapping_id,
                            error = %err,
                            "TCP stream relay ended with error"
                        );
                    }
                    sync_bytes_to_mapping(&counter_ref, &synced_ref, &mapping_ref);
                });
            }
        }
    }

    sync_bytes_to_mapping(&counter, &synced, &mapping);
    debug!(
        session_id = %session_id,
        mapping_id = %mapping.mapping_id,
        public_port = mapping.public_port,
        "public TCP mapping listener stopped"
    );
}

async fn run_udp_mapping_listener(
    hub: Arc<DataPlaneHub>,
    session_id: String,
    mapping: Arc<MappingRuntimeState>,
    socket: BoundSocket,
    rate_limiter: Arc<TokenBucket>,
) {
    let udp_socket = match socket.into_tokio_udp() {
        Ok(s) => Arc::new(s),
        Err(err) => {
            warn!(
                session_id = %session_id,
                mapping_id = %mapping.mapping_id,
                public_port = mapping.public_port,
                error = %err,
                "failed to convert pre-bound UDP socket to tokio"
            );
            return;
        }
    };

    let listener_cancel = mapping.listener_cancel.clone();
    let counter = TrafficCounter::new_shared();
    let synced = Mutex::new((0u64, 0u64));

    debug!(
        session_id = %session_id,
        mapping_id = %mapping.mapping_id,
        mapping_slot = mapping.mapping_slot,
        public_port = mapping.public_port,
        "public UDP mapping listener started"
    );

    // Outer loop allows seamless re-attachment if a client half-open reconnect replaces
    // the underlying TunnelSession while this sticky UDP listener remains alive.
    while !listener_cancel.is_cancelled() {
        let Some(live) = hub.wait_for_session(&session_id, &listener_cancel).await else {
            break;
        };

        // Proactively establish the dedicated 0x20 UDP multiplexing substream on TLS/Yamux
        // (no-op on QUIC where native datagrams are always available).
        if let Err(err) = live.tunnel.open_udp_stream().await {
            debug!(
                session_id = %session_id,
                mapping_id = %mapping.mapping_id,
                error = %err,
                "failed to proactively open TLS 0x20 UDP substream"
            );
        }

        let mut cfg = ServerUdpMappingConfig::new(mapping.mapping_slot);
        cfg.traffic = Some(Arc::clone(&counter));
        cfg.rate_limiter = Some(Arc::clone(&rate_limiter));

        let wl = hub.whitelist().clone();
        let mid = mapping.mapping_id.clone();
        let sid = session_id.clone();
        let allow_source = move |src_ip: IpAddr| wl.is_allowed(&mid, &sid, normalize_ip(src_ip));

        let cycle_cancel = mapping.current_conn_cancel();
        let udp_handle = live.udp_router.register_mapping(
            live.tunnel.clone(),
            Arc::clone(&udp_socket),
            cfg,
            allow_source,
            &cycle_cancel,
        );

        let mut sync_tick = tokio::time::interval(COUNTER_SYNC_INTERVAL);
        sync_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                biased;
                _ = listener_cancel.cancelled() => break,
                _ = cycle_cancel.cancelled() => break,
                _ = sync_tick.tick() => {
                    sync_bytes_to_mapping(&counter, &synced, &mapping);
                    mapping
                        .active_conns
                        .store(udp_handle.nat_len() as u64, Ordering::Relaxed);
                    if live.tunnel.is_closed() || !hub.is_current_session(&session_id, &live) {
                        break;
                    }
                }
            }
        }

        udp_handle.cancel();
        live.udp_router.unregister_mapping(mapping.mapping_slot);
        sync_bytes_to_mapping(&counter, &synced, &mapping);
        mapping.active_conns.store(0, Ordering::Relaxed);
    }

    sync_bytes_to_mapping(&counter, &synced, &mapping);
    mapping.active_conns.store(0, Ordering::Relaxed);

    debug!(
        session_id = %session_id,
        mapping_id = %mapping.mapping_id,
        public_port = mapping.public_port,
        "public UDP mapping listener stopped"
    );
}
