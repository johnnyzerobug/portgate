//! In-memory active session & mapping runtime registry, listener handoff hook,
//! cancellation tokens, and atomic traffic counters.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwap;
use dashmap::DashMap;
use parking_lot::Mutex;
use portgate_protocol::{ControlMessage, MappingProtocol, SessionTerminatePush, StateSnapshot};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::domain::events::{ServerEventKind, TrafficTickMapping, TrafficTickSession};
use crate::domain::port_pool::BoundSocket;

/// Payload handed to the data-plane [`ListenerSpawner`] after a port allocation transaction commits.
pub struct ListenerActivation {
    pub session_id: String,
    pub identity_id: String,
    pub bandwidth_limit_kbps: u64,
    pub mapping: Arc<MappingRuntimeState>,
    pub socket: BoundSocket,
}

impl std::fmt::Debug for ListenerActivation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListenerActivation")
            .field("session_id", &self.session_id)
            .field("identity_id", &self.identity_id)
            .field("mapping_id", &self.mapping.mapping_id)
            .field("public_port", &self.mapping.public_port)
            .field("protocol", &self.mapping.protocol)
            .finish()
    }
}

/// Bridge trait implemented by Wave 2A's data-plane gateway to launch TCP/UDP accept loops
/// using pre-bound [`BoundSocket`]s with zero TOCTOU race.
pub trait ListenerSpawner: Send + Sync {
    fn spawn_listener(&self, activation: ListenerActivation);
}

/// Default [`ListenerSpawner`] that keeps the pre-bound OS socket alive inside
/// [`MappingRuntimeState`] until the mapping is stopped/released (deterministic for unit tests).
#[derive(Debug, Default)]
pub struct HoldSocketListenerSpawner;

impl ListenerSpawner for HoldSocketListenerSpawner {
    fn spawn_listener(&self, activation: ListenerActivation) {
        activation.mapping.hold_socket(activation.socket);
    }
}

/// Live runtime state and atomic counters for a single listening mapping.
pub struct MappingRuntimeState {
    pub mapping_id: String,
    pub local_rule_id: String,
    pub mapping_slot: u16,
    pub protocol: MappingProtocol,
    pub public_port: u16,
    target: ArcSwap<(String, u16)>,
    pub listener_cancel: CancellationToken,
    conn_cancel: ArcSwap<CancellationToken>,
    pub active_conns: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    last_tick_in: AtomicU64,
    last_tick_out: AtomicU64,
    held_socket: Mutex<Option<BoundSocket>>,
}

impl std::fmt::Debug for MappingRuntimeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let target = self.current_target();
        f.debug_struct("MappingRuntimeState")
            .field("mapping_id", &self.mapping_id)
            .field("mapping_slot", &self.mapping_slot)
            .field("protocol", &self.protocol)
            .field("public_port", &self.public_port)
            .field("target", &target)
            .finish()
    }
}

impl MappingRuntimeState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mapping_id: String,
        local_rule_id: String,
        mapping_slot: u16,
        protocol: MappingProtocol,
        public_port: u16,
        target_ip: String,
        target_port: u16,
        session_cancel: &CancellationToken,
    ) -> Self {
        Self::with_initial_bytes(
            mapping_id,
            local_rule_id,
            mapping_slot,
            protocol,
            public_port,
            target_ip,
            target_port,
            0,
            0,
            session_cancel,
        )
    }

    /// Creates a live runtime state seeded with historical cumulative `(bytes_in, bytes_out)`
    /// from SQLite so pause/resume and disconnect/reconnect preserve cumulative totals without
    /// causing a rate spike on the first `traffic.tick`.
    #[allow(clippy::too_many_arguments)]
    pub fn with_initial_bytes(
        mapping_id: String,
        local_rule_id: String,
        mapping_slot: u16,
        protocol: MappingProtocol,
        public_port: u16,
        target_ip: String,
        target_port: u16,
        initial_bytes_in: u64,
        initial_bytes_out: u64,
        session_cancel: &CancellationToken,
    ) -> Self {
        let listener_cancel = session_cancel.child_token();
        let conn_cancel = listener_cancel.child_token();
        Self {
            mapping_id,
            local_rule_id,
            mapping_slot,
            protocol,
            public_port,
            target: ArcSwap::from_pointee((target_ip, target_port)),
            listener_cancel,
            conn_cancel: ArcSwap::from_pointee(conn_cancel),
            active_conns: AtomicU64::new(0),
            bytes_in: AtomicU64::new(initial_bytes_in),
            bytes_out: AtomicU64::new(initial_bytes_out),
            last_tick_in: AtomicU64::new(initial_bytes_in),
            last_tick_out: AtomicU64::new(initial_bytes_out),
            held_socket: Mutex::new(None),
        }
    }

    /// Reads the current LAN `(target_ip, target_port)` without locking.
    pub fn current_target(&self) -> (String, u16) {
        (**self.target.load()).clone()
    }

    /// Returns the current connection cancellation token (for newly accepted streams).
    pub fn current_conn_cancel(&self) -> CancellationToken {
        (**self.conn_cancel.load()).clone()
    }

    /// Hot-swaps the LAN forwarding target while keeping the public listener alive on the
    /// same sticky port, and cancels existing forwarded connections to the old target.
    pub fn hot_swap_target(&self, new_ip: String, new_port: u16) {
        self.target.store(Arc::new((new_ip, new_port)));
        let next_cancel = self.listener_cancel.child_token();
        let prev = self.conn_cancel.swap(Arc::new(next_cancel));
        prev.cancel();
    }

    /// Stops the public listener and all forwarded connections immediately, releasing any held OS socket.
    pub fn stop(&self) {
        self.listener_cancel.cancel();
        self.conn_cancel.load().cancel();
        self.held_socket.lock().take();
        self.active_conns.store(0, Ordering::Relaxed);
    }

    pub fn hold_socket(&self, socket: BoundSocket) {
        *self.held_socket.lock() = Some(socket);
    }

    pub fn has_held_socket(&self) -> bool {
        self.held_socket.lock().is_some()
    }

    pub fn snapshot_counters(&self) -> (u64, u64, u64) {
        (
            self.active_conns.load(Ordering::Relaxed),
            self.bytes_in.load(Ordering::Relaxed),
            self.bytes_out.load(Ordering::Relaxed),
        )
    }

    pub fn inc_active_conns(&self) {
        self.active_conns.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_active_conns(&self) {
        let _ = self
            .active_conns
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
    }

    pub fn add_bytes(&self, bytes_in: u64, bytes_out: u64) {
        if bytes_in > 0 {
            self.bytes_in.fetch_add(bytes_in, Ordering::Relaxed);
        }
        if bytes_out > 0 {
            self.bytes_out.fetch_add(bytes_out, Ordering::Relaxed);
        }
    }

    /// Snapshots `(active_conns, bytes_in, bytes_out)` and computes `(delta_in, delta_out)`
    /// since the previous `traffic.tick`, advancing the per-mapping tick baseline.
    pub fn sample_tick_delta(&self) -> (u64, u64, u64, u64, u64) {
        let conns = self.active_conns.load(Ordering::Relaxed);
        let bin = self.bytes_in.load(Ordering::Relaxed);
        let bout = self.bytes_out.load(Ordering::Relaxed);
        let prev_in = self.last_tick_in.swap(bin, Ordering::Relaxed);
        let prev_out = self.last_tick_out.swap(bout, Ordering::Relaxed);
        let delta_in = bin.saturating_sub(prev_in);
        let delta_out = bout.saturating_sub(prev_out);
        (conns, bin, bout, delta_in, delta_out)
    }
}

/// Live runtime handle for a connected (or reconnecting) client session.
pub struct SessionRuntimeHandle {
    pub session_id: String,
    pub identity_id: String,
    pub cancel_token: CancellationToken,
    control_tx: ArcSwap<Option<mpsc::Sender<ControlMessage>>>,
    pub rtt_ms: AtomicU64,
    pub mappings: DashMap<String, Arc<MappingRuntimeState>>,
}

impl std::fmt::Debug for SessionRuntimeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionRuntimeHandle")
            .field("session_id", &self.session_id)
            .field("identity_id", &self.identity_id)
            .field("mappings_count", &self.mappings.len())
            .finish()
    }
}

impl SessionRuntimeHandle {
    pub fn new(
        session_id: String,
        identity_id: String,
        control_tx: mpsc::Sender<ControlMessage>,
    ) -> Self {
        Self {
            session_id,
            identity_id,
            cancel_token: CancellationToken::new(),
            control_tx: ArcSwap::from_pointee(Some(control_tx)),
            rtt_ms: AtomicU64::new(0),
            mappings: DashMap::new(),
        }
    }

    /// Replaces the control push channel (e.g., when a client reconnects and resumes the session).
    pub fn set_control_tx(&self, tx: mpsc::Sender<ControlMessage>) {
        self.control_tx.store(Arc::new(Some(tx)));
    }

    /// Detaches the control channel when transport drops (while preserving mapping metadata if needed).
    pub fn clear_control_tx(&self) {
        self.control_tx.store(Arc::new(None));
    }

    /// Best-effort non-blocking push of a control message to the live tunnel control loop.
    pub fn try_push_control(&self, msg: ControlMessage) -> bool {
        if let Some(ref tx) = **self.control_tx.load() {
            tx.try_send(msg).is_ok()
        } else {
            false
        }
    }

    pub fn push_snapshot(&self, snapshot: StateSnapshot) -> bool {
        self.try_push_control(ControlMessage::StateSnapshotPush(snapshot))
    }

    pub fn push_terminate(&self, terminate: SessionTerminatePush) -> bool {
        self.try_push_control(ControlMessage::SessionTerminatePush(terminate))
    }

    pub fn set_rtt_ms(&self, rtt_ms: u64) {
        self.rtt_ms.store(rtt_ms, Ordering::Relaxed);
    }

    pub fn rtt_ms(&self) -> u64 {
        self.rtt_ms.load(Ordering::Relaxed)
    }

    /// Stops all active mapping listeners and cancels the session cancellation token.
    pub fn cancel_all(&self) {
        for entry in self.mappings.iter() {
            entry.value().stop();
        }
        self.mappings.clear();
        self.cancel_token.cancel();
    }
}

#[derive(Debug, Default)]
struct TrafficBaseline {
    last_rx_bps: u64,
    last_tx_bps: u64,
}

/// Process-wide registry of all online sessions, listeners, and live traffic metrics.
#[derive(Clone)]
pub struct RuntimeRegistry {
    sessions: Arc<DashMap<String, Arc<SessionRuntimeHandle>>>,
    spawner: Arc<ArcSwap<Arc<dyn ListenerSpawner>>>,
    traffic_baseline: Arc<Mutex<TrafficBaseline>>,
}

impl std::fmt::Debug for RuntimeRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeRegistry")
            .field("active_sessions", &self.sessions.len())
            .finish()
    }
}

impl Default for RuntimeRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeRegistry {
    /// Creates a new registry with the default [`HoldSocketListenerSpawner`].
    pub fn new() -> Self {
        let default_spawner: Arc<dyn ListenerSpawner> = Arc::new(HoldSocketListenerSpawner);
        Self {
            sessions: Arc::new(DashMap::new()),
            spawner: Arc::new(ArcSwap::from_pointee(default_spawner)),
            traffic_baseline: Arc::new(Mutex::new(TrafficBaseline::default())),
        }
    }

    /// Installs the Wave 2A data-plane [`ListenerSpawner`].
    pub fn set_listener_spawner(&self, spawner: Arc<dyn ListenerSpawner>) {
        self.spawner.store(Arc::new(spawner));
    }

    /// Registers a newly connected session or re-attaches a reconnecting session's control channel.
    pub fn register_or_attach_session(
        &self,
        session_id: &str,
        identity_id: &str,
        control_tx: mpsc::Sender<ControlMessage>,
    ) -> Arc<SessionRuntimeHandle> {
        if let Some(existing) = self.sessions.get(session_id) {
            if !existing.cancel_token.is_cancelled() {
                existing.set_control_tx(control_tx);
                return Arc::clone(existing.value());
            }
        }
        let handle = Arc::new(SessionRuntimeHandle::new(
            session_id.to_owned(),
            identity_id.to_owned(),
            control_tx,
        ));
        self.sessions
            .insert(session_id.to_owned(), Arc::clone(&handle));
        handle
    }

    /// Looks up a live session handle.
    pub fn get_session(&self, session_id: &str) -> Option<Arc<SessionRuntimeHandle>> {
        self.sessions.get(session_id).map(|e| Arc::clone(e.value()))
    }

    /// Returns whether a mapping currently has a live listener registered in memory.
    pub fn has_live_mapping(&self, session_id: &str, mapping_id: &str) -> bool {
        self.sessions
            .get(session_id)
            .is_some_and(|s| s.mappings.contains_key(mapping_id))
    }

    /// Registers a newly activated (or resumed) mapping seeded with its historical cumulative
    /// `(initial_bytes_in, initial_bytes_out)` counters and hands its pre-bound socket to the [`ListenerSpawner`].
    #[allow(clippy::too_many_arguments)]
    pub fn activate_mapping(
        &self,
        session_id: &str,
        identity_id: &str,
        bandwidth_limit_kbps: u64,
        mapping_id: String,
        local_rule_id: String,
        mapping_slot: u16,
        protocol: MappingProtocol,
        public_port: u16,
        target_ip: String,
        target_port: u16,
        initial_bytes_in: u64,
        initial_bytes_out: u64,
        socket: BoundSocket,
    ) -> Option<Arc<MappingRuntimeState>> {
        let session = self.sessions.get(session_id).map(|e| Arc::clone(e.value()))?;
        let state = Arc::new(MappingRuntimeState::with_initial_bytes(
            mapping_id.clone(),
            local_rule_id,
            mapping_slot,
            protocol,
            public_port,
            target_ip,
            target_port,
            initial_bytes_in,
            initial_bytes_out,
            &session.cancel_token,
        ));
        session.mappings.insert(mapping_id, Arc::clone(&state));
        let spawner = self.spawner.load();
        spawner.spawn_listener(ListenerActivation {
            session_id: session_id.to_owned(),
            identity_id: identity_id.to_owned(),
            bandwidth_limit_kbps,
            mapping: Arc::clone(&state),
            socket,
        });
        Some(state)
    }

    /// Hot-swaps a running mapping's LAN target and cuts old forwarded connections
    /// while leaving the public listener running on the sticky port.
    pub fn hot_swap_mapping_target(
        &self,
        session_id: &str,
        mapping_id: &str,
        new_target_ip: String,
        new_target_port: u16,
    ) -> bool {
        if let Some(session) = self.sessions.get(session_id) {
            if let Some(mapping) = session.mappings.get(mapping_id) {
                mapping.hot_swap_target(new_target_ip, new_target_port);
                return true;
            }
        }
        false
    }

    /// Stops a single mapping's listener & forwarded streams immediately and returns its
    /// final counters `(active_conns, bytes_in, bytes_out)` if present.
    pub fn stop_mapping(&self, session_id: &str, mapping_id: &str) -> Option<(u64, u64, u64)> {
        let session = self.sessions.get(session_id)?;
        let (_, mapping) = session.mappings.remove(mapping_id)?;
        let counters = mapping.snapshot_counters();
        mapping.stop();
        Some(counters)
    }

    /// Detaches transport on unexpected drop (`reconnecting`): clears control channel and
    /// cancels active forwarding streams without terminating the DB session.
    pub fn mark_session_transport_lost(&self, session_id: &str) {
        if let Some((_, session)) = self.sessions.remove(session_id) {
            session.clear_control_tx();
            session.cancel_all();
        }
    }

    /// Immediately cancels all listeners and streams for a session, optionally sends a
    /// [`SessionTerminatePush`] beforehand, and removes the handle from the registry.
    pub fn terminate_session(
        &self,
        session_id: &str,
        terminate_push: Option<SessionTerminatePush>,
    ) -> Vec<(String, u64, u64, u64)> {
        let mut final_stats = Vec::new();
        if let Some((_, session)) = self.sessions.remove(session_id) {
            if let Some(push) = terminate_push {
                let _ = session.push_terminate(push);
            }
            for entry in session.mappings.iter() {
                let (conns, bin, bout) = entry.value().snapshot_counters();
                final_stats.push((entry.key().clone(), conns, bin, bout));
            }
            session.cancel_all();
        }
        final_stats
    }

    /// Pushes an authoritative [`StateSnapshot`] to the connected client if online.
    pub fn push_snapshot(&self, session_id: &str, snapshot: StateSnapshot) -> bool {
        self.sessions
            .get(session_id)
            .is_some_and(|s| s.push_snapshot(snapshot))
    }

    /// Reads live counters `(active_conns, bytes_in, bytes_out)` for a mapping if registered.
    pub fn mapping_live_counters(
        &self,
        session_id: &str,
        mapping_id: &str,
    ) -> Option<(u64, u64, u64)> {
        let session = self.sessions.get(session_id)?;
        let mapping = session.mappings.get(mapping_id)?;
        Some(mapping.snapshot_counters())
    }

    /// Returns the most recently computed `(rx_bps, tx_bps)` global rates.
    pub fn current_global_bps(&self) -> (u64, u64) {
        let guard = self.traffic_baseline.lock();
        (guard.last_rx_bps, guard.last_tx_bps)
    }

    /// Aggregates live traffic metrics across all active sessions over `interval_ms`
    /// and returns a `ServerEventKind::TrafficTick` if any session has active connections
    /// or byte delta (per Spec §3.9: no tick sent when completely idle).
    pub fn collect_traffic_tick(
        &self,
        now_ms: u64,
        interval_ms: u64,
    ) -> Option<ServerEventKind> {
        let mut baseline = self.traffic_baseline.lock();
        let mut total_delta_in = 0u64;
        let mut total_delta_out = 0u64;
        let mut has_activity = false;
        let mut tick_sessions = Vec::new();

        for s_entry in self.sessions.iter() {
            let session = s_entry.value();
            let mut session_conns = 0u64;
            let mut tick_mappings = Vec::new();

            for m_entry in session.mappings.iter() {
                let m = m_entry.value();
                let (conns, bin, bout, delta_in, delta_out) = m.sample_tick_delta();
                total_delta_in = total_delta_in.saturating_add(delta_in);
                total_delta_out = total_delta_out.saturating_add(delta_out);
                session_conns = session_conns.saturating_add(conns);

                if conns > 0 || delta_in > 0 || delta_out > 0 {
                    has_activity = true;
                }

                tick_mappings.push(TrafficTickMapping {
                    mapping_id: m.mapping_id.clone(),
                    active_conns: conns,
                    bytes_in: bin,
                    bytes_out: bout,
                });
            }

            if !tick_mappings.is_empty() {
                tick_sessions.push(TrafficTickSession {
                    session_id: session.session_id.clone(),
                    rtt_ms: session.rtt_ms(),
                    active_conns: session_conns,
                    mappings: tick_mappings,
                });
            }
        }

        let secs_ms = interval_ms.max(1);
        let rx_bps = total_delta_in.saturating_mul(8_000) / secs_ms;
        let tx_bps = total_delta_out.saturating_mul(8_000) / secs_ms;
        baseline.last_rx_bps = rx_bps;
        baseline.last_tx_bps = tx_bps;

        if !has_activity {
            return None;
        }

        Some(ServerEventKind::TrafficTick {
            server_now_ms: now_ms,
            global_rx_bps: rx_bps,
            global_tx_bps: tx_bps,
            sessions: tick_sessions,
        })
    }
}
