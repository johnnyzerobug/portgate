//! Shared configuration, authority snapshot, Linux IPC, and REST API models.
//!
//! Field names strictly follow `docs/api-and-protocol.md` §§2–5.

use serde::{Deserialize, Serialize};

use crate::enums::{
    AllowedProtocols, ApprovalMode, ApprovalType, ConnectionPhase, LogLevel, MappingProtocol,
    MappingStatus, RenewSessionResult, SessionStatus, SyncMappingsResult, TargetHealth,
    TerminateReason, TransportKind,
};
use crate::error::{ErrorCode, ValidationError};
use crate::validation::validate_bootstrap_config;

/// Current schema version of `portgate-bootstrap.json`.
pub const BOOTSTRAP_SCHEMA_VERSION: u32 = 1;

/// Default server port in `portgate-bootstrap.json`.
pub const DEFAULT_SERVER_PORT: u16 = 443;

/// Threshold (seconds) below which `ClientSessionSnapshot::expiring_soon` is `true` (15 minutes).
pub const EXPIRING_SOON_THRESHOLD_SEC: u64 = 15 * 60;

const fn default_true() -> bool {
    true
}

const fn default_server_port() -> u16 {
    DEFAULT_SERVER_PORT
}

// ============================================================================
// Bootstrap Config (`portgate-bootstrap.json`, Spec §5.1.1)
// ============================================================================

/// Delivery bootstrap configuration bundled alongside signed client binaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapConfig {
    pub schema_version: u32,
    pub server_host: String,
    #[serde(default = "default_server_port")]
    pub server_port: u16,
    #[serde(default = "default_true")]
    pub enable_quic: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert_sha256: Option<String>,
    pub identity_id: String,
    pub identity_name: String,
    pub identity_secret: String,
}

impl BootstrapConfig {
    /// Validates every field of this bootstrap configuration against spec §5.1.1 and §1.2.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_bootstrap_config(self)
    }

    /// Formats `server_host:server_port` cleanly (wrapping IPv6 literals in brackets).
    pub fn server_addr(&self) -> String {
        if self.server_host.contains(':') && !self.server_host.starts_with('[') {
            format!("[{}]:{}", self.server_host, self.server_port)
        } else {
            format!("{}:{}", self.server_host, self.server_port)
        }
    }
}

// ============================================================================
// Wire & Authority State Snapshot Models (Spec §2.3)
// ============================================================================

/// Quota summary granted to an identity (`HelloResp.quota` & `ClientIdentitySnapshot.quota`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityQuota {
    pub max_mappings_per_session: u32,
    pub allowed_protocols: AllowedProtocols,
    pub max_single_duration_sec: u64,
    pub max_total_duration_sec: u64,
    pub bandwidth_limit_kbps: u64,
}

/// Desired mapping item submitted by a client in `SyncMappingsReq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappingRuleInput {
    pub local_rule_id: String,
    pub protocol: MappingProtocol,
    pub target_ip: String,
    pub target_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remark: Option<String>,
}

/// Compact summary of an in-flight approval ticket attached to a session snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApprovalSummary {
    pub approval_id: String,
    pub request_type: ApprovalType,
    pub created_at_ms: u64,
}

/// Authoritative per-mapping snapshot pushed by the server (`StateSnapshot.mappings[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappingSnapshot {
    pub mapping_id: String,
    pub local_rule_id: String,
    pub mapping_slot: u16,
    pub protocol: MappingProtocol,
    pub target_ip: String,
    pub target_port: u16,
    #[serde(default)]
    pub remark: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_port: Option<u16>,
    pub status: MappingStatus,
    #[serde(default)]
    pub target_health: TargetHealth,
    #[serde(default)]
    pub active_conns: u64,
    #[serde(default)]
    pub bytes_in: u64,
    #[serde(default)]
    pub bytes_out: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_note: Option<String>,
}

/// Authoritative session snapshot sent over the tunnel control channel (`0x07 StateSnapshotPush`
/// and embedded in `HelloResp` / `SyncMappingsResp` / `RenewSessionResp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSnapshot {
    pub server_now_ms: u64,
    pub session_id: String,
    pub session_status: SessionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    pub public_host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_approval: Option<PendingApprovalSummary>,
    #[serde(default)]
    pub mappings: Vec<MappingSnapshot>,
}

impl StateSnapshot {
    /// Computes authoritative remaining seconds from `server_now_ms` and `expires_at_ms`.
    pub fn remaining_sec(&self) -> Option<u64> {
        self.expires_at_ms
            .map(|exp| exp.saturating_sub(self.server_now_ms) / 1000)
    }
}

// ============================================================================
// Client State Snapshot & Log Event (Spec §5.2.2 & §5.2.3)
// ============================================================================

/// Identity section of [`ClientStateSnapshot`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientIdentitySnapshot {
    pub loaded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_mode: Option<ApprovalMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<IdentityQuota>,
}

/// Connection section of [`ClientStateSnapshot`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientConnectionSnapshot {
    pub phase: ConnectionPhase,
    pub transport: TransportKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconnect_in_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_code: Option<ErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_msg: Option<String>,
}

/// Session section of [`ClientStateSnapshot`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientSessionSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default)]
    pub session_remark: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<SessionStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_approval: Option<PendingApprovalSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminate_reason: Option<TerminateReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminate_msg: Option<String>,
    #[serde(default)]
    pub expiring_soon: bool,
}

/// Per-mapping item inside [`ClientStateSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientMappingSnapshot {
    pub local_rule_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_id: Option<String>,
    pub protocol: MappingProtocol,
    pub target_ip: String,
    pub target_port: u16,
    #[serde(default)]
    pub remark: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_addr: Option<String>,
    pub status: MappingStatus,
    #[serde(default)]
    pub target_health: TargetHealth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_error: Option<String>,
    #[serde(default)]
    pub active_conns: u64,
    #[serde(default)]
    pub bytes_in: u64,
    #[serde(default)]
    pub bytes_out: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_note: Option<String>,
}

/// Full client-side state snapshot shared by Linux IPC (`status`) and C-ABI (`state_cb` / `pg_core_get_snapshot`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientStateSnapshot {
    pub identity: ClientIdentitySnapshot,
    pub connection: ClientConnectionSnapshot,
    pub session: ClientSessionSnapshot,
    #[serde(default)]
    pub mappings: Vec<ClientMappingSnapshot>,
}

/// Structured sanitized log entry emitted by `client-core` / `client-ffi` (`log_cb`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEvent {
    pub ts_ms: u64,
    pub level: LogLevel,
    pub module: String,
    pub message: String,
}

// ============================================================================
// Linux Local Unix-Socket IPC Protocol (Spec §4)
// ============================================================================

/// Empty parameter object for parameterless IPC commands (e.g., `status`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcEmptyParams {}

/// Parameters for the `reload` IPC command.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcReloadParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
}

/// Result data returned by the `reload` IPC command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcReloadData {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub sync_result: SyncMappingsResult,
    pub snapshot: ClientStateSnapshot,
}

/// Parameters for the `renew` IPC command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcRenewParams {
    pub extend_duration_sec: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Result data returned by the `renew` IPC command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcRenewData {
    pub result: RenewSessionResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_expires_at_ms: Option<u64>,
    pub message: String,
}

/// Single target entry for local connectivity probing (`probe` IPC & FFI `pg_core_probe_targets`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcProbeTarget {
    pub local_rule_id: String,
    pub protocol: MappingProtocol,
    pub target_ip: String,
    pub target_port: u16,
}

/// Parameters for the `probe` IPC command.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcProbeParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets: Option<Vec<IpcProbeTarget>>,
}

/// Single target probe outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcProbeResult {
    pub local_rule_id: String,
    pub protocol: MappingProtocol,
    pub target_ip: String,
    pub target_port: u16,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_msg: Option<String>,
}

/// Result data returned by the `probe` IPC command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcProbeData {
    pub results: Vec<IpcProbeResult>,
}

/// Parameters for the `export_logs` IPC command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcExportLogsParams {
    pub output_path: String,
}

/// Result data returned by the `export_logs` IPC command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcExportLogsData {
    pub output_path: String,
    pub file_size: u64,
    pub log_entries_count: usize,
}

/// NDJSON request envelope sent from Linux CLI to the running PortGate daemon (`$XDG_RUNTIME_DIR/portgate.sock`).
///
/// Always serializes with canonical `{"cmd": "...", "params": {...}}` structure, and
/// gracefully accepts omitted or `null` `params` for parameter-optional commands (`status`, `reload`, `probe`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "cmd", content = "params", rename_all = "snake_case")]
pub enum IpcRequest {
    Status(IpcEmptyParams),
    Reload(IpcReloadParams),
    Renew(IpcRenewParams),
    Probe(IpcProbeParams),
    ExportLogs(IpcExportLogsParams),
}

impl<'de> Deserialize<'de> for IpcRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawIpcRequest {
            cmd: String,
            #[serde(default)]
            params: Option<serde_json::Value>,
        }

        let raw = RawIpcRequest::deserialize(deserializer)?;
        let params = raw
            .params
            .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()));
        let params = if params.is_null() {
            serde_json::Value::Object(serde_json::Map::new())
        } else {
            params
        };

        match raw.cmd.as_str() {
            "status" => Ok(Self::Status(
                serde_json::from_value(params).map_err(serde::de::Error::custom)?,
            )),
            "reload" => Ok(Self::Reload(
                serde_json::from_value(params).map_err(serde::de::Error::custom)?,
            )),
            "renew" => Ok(Self::Renew(
                serde_json::from_value(params).map_err(serde::de::Error::custom)?,
            )),
            "probe" => Ok(Self::Probe(
                serde_json::from_value(params).map_err(serde::de::Error::custom)?,
            )),
            "export_logs" => Ok(Self::ExportLogs(
                serde_json::from_value(params).map_err(serde::de::Error::custom)?,
            )),
            other => Err(serde::de::Error::unknown_variant(
                other,
                &["status", "reload", "renew", "probe", "export_logs"],
            )),
        }
    }
}

impl IpcRequest {
    /// Convenience constructor for `status`.
    pub fn status() -> Self {
        Self::Status(IpcEmptyParams {})
    }
}

/// Unified response envelope used by Linux IPC (§4) and C-ABI JSON returns (§5.2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcResponse<T = serde_json::Value> {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<ErrorCode>,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
}

impl<T> IpcResponse<T> {
    pub fn ok(data: T) -> Self {
        Self {
            ok: true,
            code: None,
            message: String::new(),
            data: Some(data),
        }
    }

    pub fn ok_with_message(data: T, message: impl Into<String>) -> Self {
        Self {
            ok: true,
            code: None,
            message: message.into(),
            data: Some(data),
        }
    }

    pub fn err(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            code: Some(code),
            message: message.into(),
            data: None,
        }
    }
}

/// Alias highlighting that C-ABI JSON return envelopes share the identical schema.
pub type FfiResponse<T = serde_json::Value> = IpcResponse<T>;

// ============================================================================
// HTTP REST Common Envelopes (Spec §3.1)
// ============================================================================

/// Standard HTTP REST success envelope (`{ "data": ..., "trace_id": "..." }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiResponse<T> {
    pub data: T,
    pub trace_id: String,
}

impl<T> ApiResponse<T> {
    pub fn new(data: T, trace_id: impl Into<String>) -> Self {
        Self {
            data,
            trace_id: trace_id.into(),
        }
    }
}

/// Field-level validation error detail attached to [`ApiErrorBody`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldErrorDetail {
    pub field: String,
    pub message: String,
}

/// Standard HTTP REST error envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub code: ErrorCode,
    pub message: String,
    pub trace_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Vec<FieldErrorDetail>>,
}

impl ApiErrorBody {
    pub fn new(code: ErrorCode, message: impl Into<String>, trace_id: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            trace_id: trace_id.into(),
            details: None,
        }
    }

    pub fn from_code(code: ErrorCode, trace_id: impl Into<String>) -> Self {
        Self::new(code, code.default_message(), trace_id)
    }

    pub fn with_details(mut self, details: Vec<FieldErrorDetail>) -> Self {
        if !details.is_empty() {
            self.details = Some(details);
        }
        self
    }
}

/// Standard paginated list payload returned inside `ApiResponse<Paginated<T>>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Paginated<T> {
    pub items: Vec<T>,
    pub total: u64,
    pub page: u32,
    pub page_size: u32,
}

impl<T> Paginated<T> {
    pub fn new(items: Vec<T>, total: u64, page: u32, page_size: u32) -> Self {
        Self {
            items,
            total,
            page,
            page_size,
        }
    }
}

/// Standard pagination query parameters (`page` defaults to 1, `page_size` defaults to 20, max 100).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaginationQuery {
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub page_size: Option<u32>,
    #[serde(default)]
    pub keyword: Option<String>,
}

impl PaginationQuery {
    pub const DEFAULT_PAGE: u32 = 1;
    pub const DEFAULT_PAGE_SIZE: u32 = 20;
    pub const MAX_PAGE_SIZE: u32 = 100;

    /// Returns `(page, page_size, offset)` clamped to specification bounds.
    pub fn normalized(&self) -> (u32, u32, u64) {
        let page = self.page.unwrap_or(Self::DEFAULT_PAGE).max(1);
        let page_size = self
            .page_size
            .unwrap_or(Self::DEFAULT_PAGE_SIZE)
            .clamp(1, Self::MAX_PAGE_SIZE);
        let offset = u64::from(page - 1) * u64::from(page_size);
        (page, page_size, offset)
    }
}
