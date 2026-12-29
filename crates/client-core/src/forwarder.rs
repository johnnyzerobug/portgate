//! Strict zero-reverse-control TCP & UDP data-plane forwarder and throttled
//! `TargetHealthReport` emitter (`docs/api-and-protocol.md` §2.3.7 & §2.4).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use portgate_protocol::{
    validate_port, validate_target_ip, ControlFrame, ControlMessage, MappingProtocol,
    MappingStatus, StateSnapshot, TargetHealth, TargetHealthReport, TcpOpenAck,
};
use portgate_transport::{
    dial_tcp_target_and_ack, relay_tcp_stream, respond_tcp_open_ack, ClientUdpPool, ControlSender,
    IncomingDataStream, TcpDialOutcome, TunnelSession, TunnelStream,
};
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use crate::logging::RingLogBuffer;

/// Default throttle window for deduplicating identical `TargetHealthReport` messages (`15s`).
pub const DEFAULT_HEALTH_REPORT_THROTTLE: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
struct ActiveSlot {
    mapping_id: String,
    local_rule_id: String,
    protocol: MappingProtocol,
    target_addr: SocketAddr,
    cancel: CancellationToken,
}

#[derive(Debug, Clone)]
struct HealthThrottleState {
    last_health: TargetHealth,
    last_error: Option<String>,
    last_reported_at: Instant,
}

/// Per-mapping 15-second throttle preventing `TargetHealthReport` flooding when a LAN
/// target is repeatedly dialed while unreachable.
#[derive(Debug)]
pub struct HealthReportThrottle {
    window: Duration,
    entries: Mutex<HashMap<String, HealthThrottleState>>,
}

impl HealthReportThrottle {
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` if an `Unreachable` report with `error_msg` should be transmitted now.
    pub fn should_report_unreachable(&self, mapping_id: &str, error_msg: &str) -> bool {
        self.should_report_unreachable_at(mapping_id, error_msg, Instant::now())
    }

    /// Deterministic-clock variant of [`Self::should_report_unreachable`].
    pub fn should_report_unreachable_at(
        &self,
        mapping_id: &str,
        error_msg: &str,
        now: Instant,
    ) -> bool {
        let mut guard = self.entries.lock();
        if let Some(prev) = guard.get_mut(mapping_id) {
            if prev.last_health == TargetHealth::Unreachable
                && prev.last_error.as_deref() == Some(error_msg)
                && now.saturating_duration_since(prev.last_reported_at) < self.window
            {
                return false;
            }
            prev.last_health = TargetHealth::Unreachable;
            prev.last_error = Some(error_msg.to_owned());
            prev.last_reported_at = now;
            true
        } else {
            guard.insert(
                mapping_id.to_owned(),
                HealthThrottleState {
                    last_health: TargetHealth::Unreachable,
                    last_error: Some(error_msg.to_owned()),
                    last_reported_at: now,
                },
            );
            true
        }
    }

    /// Returns `true` if a recovery (`Ok`) report should be transmitted after a previous failure.
    pub fn should_report_ok(&self, mapping_id: &str) -> bool {
        self.should_report_ok_at(mapping_id, Instant::now())
    }

    /// Deterministic-clock variant of [`Self::should_report_ok`].
    pub fn should_report_ok_at(&self, mapping_id: &str, now: Instant) -> bool {
        let mut guard = self.entries.lock();
        if let Some(prev) = guard.get_mut(mapping_id) {
            if prev.last_health == TargetHealth::Unreachable {
                prev.last_health = TargetHealth::Ok;
                prev.last_error = None;
                prev.last_reported_at = now;
                return true;
            }
        }
        false
    }

    pub fn clear(&self) {
        self.entries.lock().clear();
    }
}

/// Strict zero-reverse-control forwarding table and data-plane dispatcher.
///
/// Only `mapping_slot` entries explicitly confirmed as `MappingStatus::Listening` in the
/// server's latest authoritative [`StateSnapshot`] are permitted to dial local LAN targets.
pub struct DataForwarder {
    slots: RwLock<HashMap<u16, ActiveSlot>>,
    udp_pool: RwLock<Option<Arc<ClientUdpPool>>>,
    health_throttle: HealthReportThrottle,
}

impl DataForwarder {
    pub fn new(health_throttle_window: Duration) -> Self {
        Self {
            slots: RwLock::new(HashMap::new()),
            udp_pool: RwLock::new(None),
            health_throttle: HealthReportThrottle::new(health_throttle_window),
        }
    }

    /// Synchronizes the active forwarding table strictly from an authoritative server snapshot.
    ///
    /// - Only `MappingStatus::Listening` rules with valid IP literals & ports enter the table.
    /// - Unchanged active mappings keep their existing cancellation tokens (zero traffic disruption).
    /// - Removed, paused, or target-changed mappings immediately cancel their old streams/UDP flows.
    pub fn apply_snapshot(&self, snapshot: &StateSnapshot, session_cancel: &CancellationToken) {
        let mut desired: HashMap<u16, (String, String, MappingProtocol, SocketAddr)> =
            HashMap::new();

        for m in &snapshot.mappings {
            if m.status != MappingStatus::Listening {
                continue;
            }
            let Ok(ip) = validate_target_ip(&m.target_ip) else {
                continue;
            };
            let Ok(port) = validate_port(m.target_port) else {
                continue;
            };
            desired.insert(
                m.mapping_slot,
                (
                    m.mapping_id.clone(),
                    m.local_rule_id.clone(),
                    m.protocol,
                    SocketAddr::new(ip, port),
                ),
            );
        }

        let mut cancelled_udp_slots = Vec::new();
        {
            let mut guard = self.slots.write();

            // Cancel and remove slots no longer present or whose identity/protocol/target changed.
            let existing_keys: Vec<u16> = guard.keys().copied().collect();
            for slot_key in existing_keys {
                let keep = match (guard.get(&slot_key), desired.get(&slot_key)) {
                    (Some(cur), Some((mid, _rule, proto, addr))) => {
                        cur.mapping_id == *mid
                            && cur.protocol == *proto
                            && cur.target_addr == *addr
                    }
                    _ => false,
                };
                if !keep {
                    if let Some(old) = guard.remove(&slot_key) {
                        old.cancel.cancel();
                        if old.protocol == MappingProtocol::Udp {
                            cancelled_udp_slots.push(slot_key);
                        }
                    }
                }
            }

            // Insert newly active or changed slots.
            for (slot_key, (mapping_id, local_rule_id, protocol, target_addr)) in desired {
                guard.entry(slot_key).or_insert_with(|| ActiveSlot {
                    mapping_id,
                    local_rule_id,
                    protocol,
                    target_addr,
                    cancel: session_cancel.child_token(),
                });
            }
        }

        if !cancelled_udp_slots.is_empty() {
            if let Some(pool) = self.udp_pool.read().clone() {
                for slot_key in cancelled_udp_slots {
                    pool.remove_mapping(slot_key);
                }
            }
        }
    }

    /// Clears all active forwarding slots and closes all UDP sockets.
    pub fn clear(&self) {
        {
            let mut guard = self.slots.write();
            for (_, slot) in guard.drain() {
                slot.cancel.cancel();
            }
        }
        if let Some(pool) = self.udp_pool.write().take() {
            pool.close();
        }
        self.health_throttle.clear();
    }

    /// Returns the number of currently active listening mapping slots.
    pub fn active_count(&self) -> usize {
        self.slots.read().len()
    }

    /// Starts the TCP substream accept loop and bounded UDP datagram loop for an established session.
    pub fn spawn_session_loops(
        self: &Arc<Self>,
        session: TunnelSession,
        control_tx: ControlSender,
        dial_timeout: Duration,
        logs: Arc<RingLogBuffer>,
        session_cancel: CancellationToken,
    ) {
        // Install a fresh bounded ClientUdpPool (2048 sockets, 60s idle TTL) per session.
        let udp_pool = Arc::new(ClientUdpPool::new());
        if let Some(prev) = self.udp_pool.write().replace(Arc::clone(&udp_pool)) {
            prev.close();
        }

        // 1. Server-initiated data substream accept loop (`0x10` TCP & `0x20` TLS UDP fallback).
        {
            let forwarder = Arc::clone(self);
            let session = session.clone();
            let control_tx = control_tx.clone();
            let logs = Arc::clone(&logs);
            let cancel = session_cancel.clone();

            tokio::spawn(async move {
                loop {
                    let incoming = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        res = session.accept_data_stream() => res,
                    };

                    match incoming {
                        Ok(IncomingDataStream::Udp(udp_stream)) => {
                            session.attach_udp_stream(udp_stream);
                            logs.info("forwarder", "attached TLS 0x20 UDP multiplexing substream");
                        }
                        Ok(IncomingDataStream::Tcp { header, stream }) => {
                            let fwd = Arc::clone(&forwarder);
                            let ctrl = control_tx.clone();
                            let logs_clone = Arc::clone(&logs);
                            tokio::spawn(async move {
                                fwd.handle_tcp_stream(
                                    header.mapping_slot,
                                    header.src_ip,
                                    header.src_port,
                                    stream,
                                    ctrl,
                                    dial_timeout,
                                    logs_clone,
                                )
                                .await;
                            });
                        }
                        Err(portgate_transport::TransportError::SessionClosed)
                        | Err(portgate_transport::TransportError::Cancelled) => break,
                        Err(err) => {
                            if !cancel.is_cancelled() {
                                logs.warn(
                                    "forwarder",
                                    format!("data substream accept loop ended: {err}"),
                                );
                            }
                            break;
                        }
                    }
                }
            });
        }

        // 2. UDP datagram forwarding loop (works identically over QUIC Datagram & TLS 0x20 stream).
        {
            let forwarder = Arc::clone(self);
            let session = session.clone();
            let cancel = session_cancel.clone();
            let logs = Arc::clone(&logs);

            tokio::spawn(async move {
                let res = udp_pool
                    .run_client_udp_loop(
                        &session,
                        move |mapping_slot| forwarder.resolve_udp_target(mapping_slot),
                        cancel.clone(),
                    )
                    .await;
                if let Err(err) = res {
                    if !cancel.is_cancelled() {
                        logs.warn("forwarder", format!("UDP datagram loop ended: {err}"));
                    }
                }
            });
        }
    }

    fn resolve_tcp_slot(&self, mapping_slot: u16) -> Option<ActiveSlot> {
        self.slots
            .read()
            .get(&mapping_slot)
            .filter(|entry| entry.protocol == MappingProtocol::Tcp)
            .cloned()
    }

    fn resolve_udp_target(&self, mapping_slot: u16) -> Option<SocketAddr> {
        self.slots
            .read()
            .get(&mapping_slot)
            .filter(|entry| entry.protocol == MappingProtocol::Udp)
            .map(|entry| entry.target_addr)
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_tcp_stream(
        &self,
        mapping_slot: u16,
        src_ip: std::net::IpAddr,
        src_port: u16,
        mut stream: TunnelStream,
        control_tx: ControlSender,
        dial_timeout: Duration,
        logs: Arc<RingLogBuffer>,
    ) {
        let Some(slot) = self.resolve_tcp_slot(mapping_slot) else {
            logs.warn(
                "forwarder",
                format!(
                    "rejected TCP substream for undeclared or inactive mapping_slot={mapping_slot} from {src_ip}:{src_port}"
                ),
            );
            let _ = respond_tcp_open_ack(&mut stream, TcpOpenAck::InvalidMapping).await;
            let _ = stream.shutdown().await;
            return;
        };

        match dial_tcp_target_and_ack(&mut stream, slot.target_addr, dial_timeout, &slot.cancel)
            .await
        {
            Ok(TcpDialOutcome::Connected(target_tcp)) => {
                if self.health_throttle.should_report_ok(&slot.mapping_id) {
                    let frame = ControlFrame::new(
                        0,
                        ControlMessage::TargetHealthReport(TargetHealthReport {
                            mapping_id: slot.mapping_id.clone(),
                            health: TargetHealth::Ok,
                            error_msg: None,
                        }),
                    );
                    let _ = control_tx.enqueue_frame(frame).await;
                }
                let _ = relay_tcp_stream(stream, target_tcp, slot.cancel.clone(), None, None).await;
            }
            Ok(TcpDialOutcome::Unreachable(io_err)) => {
                let err_msg = io_err.to_string();
                logs.warn(
                    "forwarder",
                    format!(
                        "TCP target {} unreachable for rule '{}' (slot {}): {}",
                        slot.target_addr, slot.local_rule_id, mapping_slot, err_msg
                    ),
                );
                if self
                    .health_throttle
                    .should_report_unreachable(&slot.mapping_id, &err_msg)
                {
                    let frame = ControlFrame::new(
                        0,
                        ControlMessage::TargetHealthReport(TargetHealthReport {
                            mapping_id: slot.mapping_id.clone(),
                            health: TargetHealth::Unreachable,
                            error_msg: Some(err_msg),
                        }),
                    );
                    let _ = control_tx.enqueue_frame(frame).await;
                }
            }
            Err(_) => {
                let _ = stream.shutdown().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_report_throttle_deduplicates_within_15s_window_and_allows_recovery() {
        let throttle = HealthReportThrottle::new(Duration::from_secs(15));
        let t0 = Instant::now();

        assert!(throttle.should_report_unreachable_at("m1", "connection refused", t0));
        assert!(!throttle.should_report_unreachable_at(
            "m1",
            "connection refused",
            t0 + Duration::from_secs(1)
        ));
        assert!(!throttle.should_report_unreachable_at(
            "m1",
            "connection refused",
            t0 + Duration::from_secs(14)
        ));
        // Distinct error message passes immediately.
        assert!(throttle.should_report_unreachable_at(
            "m1",
            "timed out",
            t0 + Duration::from_secs(14)
        ));
        // Same message allowed again after >= 15s.
        assert!(throttle.should_report_unreachable_at(
            "m1",
            "timed out",
            t0 + Duration::from_secs(29)
        ));
        // Recovery to Ok fires once, then suppresses duplicate Ok reports.
        assert!(throttle.should_report_ok_at("m1", t0 + Duration::from_secs(30)));
        assert!(!throttle.should_report_ok_at("m1", t0 + Duration::from_secs(31)));
    }
}
