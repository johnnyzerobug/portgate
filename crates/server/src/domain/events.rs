//! Real-time Server-Sent Events (SSE) broadcast bus covering all 6 canonical event types
//! from `docs/api-and-protocol.md` §3.9.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use portgate_protocol::{
    ApprovalStatus, ApprovalType, MappingStatus, SessionStatus, TargetHealth,
};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::db::MapNode;

const DEFAULT_BUS_CAPACITY: usize = 1024;

/// Per-mapping traffic stats nested inside `traffic.tick`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficTickMapping {
    pub mapping_id: String,
    pub active_conns: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// Per-session traffic summary nested inside `traffic.tick`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficTickSession {
    pub session_id: String,
    pub rtt_ms: u64,
    pub active_conns: u64,
    pub mappings: Vec<TrafficTickMapping>,
}

/// All 6 canonical SSE event payloads (`docs/api-and-protocol.md` §3.9).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ServerEventKind {
    Connected {
        server_now_ms: u64,
        pending_approval_count: u64,
    },
    ApprovalCreated {
        approval_id: String,
        request_type: ApprovalType,
        identity_id: String,
        identity_name: String,
        session_id: String,
        pending_approval_count: u64,
    },
    ApprovalDecided {
        approval_id: String,
        status: ApprovalStatus,
        session_id: String,
        pending_approval_count: u64,
    },
    SessionUpdated {
        map_node: MapNode,
        session_status: SessionStatus,
        terminate_reason: String,
    },
    MappingUpdated {
        session_id: String,
        mapping_id: String,
        status: MappingStatus,
        public_port: Option<u16>,
        target_health: TargetHealth,
    },
    TrafficTick {
        server_now_ms: u64,
        global_rx_bps: u64,
        global_tx_bps: u64,
        sessions: Vec<TrafficTickSession>,
    },
}

impl ServerEventKind {
    /// Canonical SSE `event:` field name.
    pub const fn event_name(&self) -> &'static str {
        match self {
            Self::Connected { .. } => "connected",
            Self::ApprovalCreated { .. } => "approval.created",
            Self::ApprovalDecided { .. } => "approval.decided",
            Self::SessionUpdated { .. } => "session.updated",
            Self::MappingUpdated { .. } => "mapping.updated",
            Self::TrafficTick { .. } => "traffic.tick",
        }
    }

    /// Serializes the event payload as a JSON string for the SSE `data:` field.
    pub fn to_json_string(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_owned())
    }
}

/// Enveloped SSE event carrying a strictly monotonic sequence ID.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerEvent {
    pub id: u64,
    pub event: ServerEventKind,
}

impl ServerEvent {
    pub const fn event_name(&self) -> &'static str {
        self.event.event_name()
    }

    pub fn data_json(&self) -> String {
        self.event.to_json_string()
    }
}

/// Lock-free broadcast event bus for SSE subscribers.
#[derive(Clone, Debug)]
pub struct EventBus {
    next_id: Arc<AtomicU64>,
    tx: broadcast::Sender<ServerEvent>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new(DEFAULT_BUS_CAPACITY)
    }
}

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            tx,
        }
    }

    /// Allocates the next monotonic SSE event ID.
    pub fn next_event_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Builds a `connected` handshake event with a fresh monotonic ID (for initial SSE stream open).
    pub fn make_connected_event(
        &self,
        server_now_ms: u64,
        pending_approval_count: u64,
    ) -> ServerEvent {
        ServerEvent {
            id: self.next_event_id(),
            event: ServerEventKind::Connected {
                server_now_ms,
                pending_approval_count,
            },
        }
    }

    /// Publishes an event to all live SSE subscribers and returns its assigned monotonic ID.
    pub fn publish(&self, kind: ServerEventKind) -> u64 {
        let id = self.next_event_id();
        let _ = self.tx.send(ServerEvent { id, event: kind });
        id
    }

    /// Subscribes to live SSE events.
    pub fn subscribe(&self) -> broadcast::Receiver<ServerEvent> {
        self.tx.subscribe()
    }

    /// Current active subscriber count.
    pub fn receiver_count(&self) -> usize {
        self.tx.receiver_count()
    }
}
