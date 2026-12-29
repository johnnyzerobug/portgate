//! Strongly typed database records, query filters, settings models, and composite DTOs
//! covering all 11 business tables in `migrations/0001_initial_schema.sql`.

use portgate_protocol::{
    AllowedProtocols, ApprovalMode, ApprovalStatus, ApprovalType, Arch, GeoSource, GeoipCityStatus,
    IdentityQuota, IdentityStatus, LeaseStatus, MappingProtocol, MappingRuleInput, MappingStatus,
    Platform, ScopeType, SessionStatus, TargetHealth,
};
use serde::{Deserialize, Serialize};

// ============================================================================
// Table 1 & 2: Admin Users & Sessions
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminUserRecord {
    pub id: String,
    pub username: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub failed_attempts: u32,
    pub locked_until_ms: Option<i64>,
    pub last_login_at_ms: Option<i64>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSummary {
    pub id: String,
    pub username: String,
    pub last_login_at_ms: Option<i64>,
}

impl From<&AdminUserRecord> for AdminSummary {
    fn from(u: &AdminUserRecord) -> Self {
        Self {
            id: u.id.clone(),
            username: u.username.clone(),
            last_login_at_ms: u.last_login_at_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSessionRecord {
    pub id: String,
    pub admin_id: String,
    #[serde(skip_serializing)]
    pub token_hash: String,
    pub remote_ip: String,
    pub user_agent: String,
    pub expires_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
    pub created_at_ms: i64,
}

// ============================================================================
// Table 3: Identities
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRecord {
    pub id: String,
    pub name: String,
    pub group_tag: String,
    pub remark: String,
    #[serde(skip_serializing)]
    pub secret_hash: String,
    pub secret_version: u32,
    pub approval_mode: ApprovalMode,
    pub max_concurrent_sessions: u32,
    pub max_mappings_per_session: u32,
    pub allowed_protocols: AllowedProtocols,
    pub max_single_duration_sec: u64,
    pub max_total_duration_sec: u64,
    pub bandwidth_limit_kbps: u64,
    pub total_expires_at_ms: Option<i64>,
    pub status: IdentityStatus,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

impl IdentityRecord {
    pub fn quota(&self) -> IdentityQuota {
        IdentityQuota {
            max_mappings_per_session: self.max_mappings_per_session,
            allowed_protocols: self.allowed_protocols,
            max_single_duration_sec: self.max_single_duration_sec,
            max_total_duration_sec: self.max_total_duration_sec,
            bandwidth_limit_kbps: self.bandwidth_limit_kbps,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityListItem {
    #[serde(flatten)]
    pub identity: IdentityRecord,
    pub online_session_count: u64,
    pub active_mapping_count: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IdentityFilter {
    pub keyword: Option<String>,
    pub group_tag: Option<String>,
    pub approval_mode: Option<ApprovalMode>,
    pub status: Option<IdentityStatus>,
}

// ============================================================================
// Table 4: Sessions
// ============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: String,
    pub identity_id: String,
    pub instance_id: String,
    pub secret_version: u32,
    pub session_remark: String,
    pub hostname: String,
    pub platform: Platform,
    pub arch: Arch,
    pub client_version: String,
    pub remote_ip: String,
    pub geo_source: GeoSource,
    pub geo_country_code: String,
    pub geo_country: String,
    pub geo_city: String,
    pub geo_lat: Option<f64>,
    pub geo_lng: Option<f64>,
    pub status: SessionStatus,
    pub expires_at_ms: Option<i64>,
    pub renew_count: u32,
    pub total_granted_sec: u64,
    pub last_heartbeat_at_ms: i64,
    pub rtt_ms: u64,
    pub grace_until_ms: Option<i64>,
    pub terminate_reason: String,
    pub created_at_ms: i64,
    pub closed_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionListItem {
    #[serde(flatten)]
    pub session: SessionRecord,
    pub identity_name: String,
    pub active_mapping_count: u64,
    pub active_conns: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionFilter {
    pub identity_id: Option<String>,
    pub status: Option<SessionStatus>,
    pub platform: Option<Platform>,
    pub keyword: Option<String>,
}

// ============================================================================
// Table 5: Socket Mappings
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketMappingRecord {
    pub id: String,
    pub session_id: String,
    pub local_rule_id: String,
    pub mapping_slot: u16,
    pub protocol: MappingProtocol,
    pub target_ip: String,
    pub target_port: u16,
    pub remark: String,
    pub public_port: Option<u16>,
    pub status: MappingStatus,
    pub target_health: TargetHealth,
    pub target_health_msg: String,
    pub active_conns: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

// ============================================================================
// Table 6: Approval Requests & Structured Payloads
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub id: String,
    pub identity_id: String,
    pub session_id: String,
    pub request_type: ApprovalType,
    pub payload_json: String,
    pub requested_duration_sec: Option<u64>,
    pub granted_duration_sec: Option<u64>,
    pub status: ApprovalStatus,
    pub decision_note: String,
    pub created_at_ms: i64,
    pub decided_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalListItem {
    #[serde(flatten)]
    pub approval: ApprovalRecord,
    pub identity_name: String,
    pub session_remark: String,
    pub hostname: String,
    pub remote_ip: String,
    pub geo_source: GeoSource,
    pub geo_country_code: String,
    pub geo_country: String,
    pub geo_city: String,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApprovalFilter {
    pub status: Option<ApprovalStatus>,
    pub request_type: Option<ApprovalType>,
    pub identity_id: Option<String>,
}

/// Structured target-change proposal inside `ApprovalPayload::MappingDelta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappingTargetChangeProposal {
    pub mapping_id: String,
    pub local_rule_id: String,
    pub protocol: MappingProtocol,
    pub public_port: Option<u16>,
    pub old_target_ip: String,
    pub old_target_port: u16,
    pub new_target_ip: String,
    pub new_target_port: u16,
    pub new_remark: String,
}

/// Structured protocol-change proposal inside `ApprovalPayload::MappingDelta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappingReprotoProposal {
    pub old_mapping_id: String,
    pub local_rule_id: String,
    pub old_protocol: MappingProtocol,
    pub old_public_port: Option<u16>,
    pub new_protocol: MappingProtocol,
    pub new_target_ip: String,
    pub new_target_port: u16,
    pub new_remark: String,
}

/// Structured pending-added mapping entry inside `ApprovalPayload::MappingDelta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappingAddedProposal {
    pub mapping_id: String,
    pub local_rule_id: String,
    pub protocol: MappingProtocol,
    pub target_ip: String,
    pub target_port: u16,
    pub remark: String,
}

/// Typed approval ticket payload serialized into `approval_requests.payload_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalPayload {
    NewSession {
        session_remark: String,
        mappings: Vec<MappingRuleInput>,
    },
    MappingDelta {
        added: Vec<MappingAddedProposal>,
        target_changed: Vec<MappingTargetChangeProposal>,
        reproto: Vec<MappingReprotoProposal>,
    },
    SessionRenew {
        reason: String,
        current_expires_at_ms: i64,
        current_total_granted_sec: u64,
    },
}

// ============================================================================
// Table 7: Port Leases & Port Pool Config
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortLeaseRecord {
    pub port: u16,
    pub protocol: MappingProtocol,
    pub status: LeaseStatus,
    pub mapping_id: Option<String>,
    pub session_id: Option<String>,
    pub identity_id: String,
    pub allocated_at_ms: i64,
    pub released_at_ms: Option<i64>,
    pub cooldown_until_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortLeaseListItem {
    #[serde(flatten)]
    pub lease: PortLeaseRecord,
    pub identity_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortLeaseFilter {
    pub status: Option<LeaseStatus>,
    pub protocol: Option<MappingProtocol>,
    pub identity_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortPoolConfig {
    pub ranges: Vec<PortRange>,
    pub reserved_ports: Vec<u16>,
    pub cooldown_sec: u64,
}

impl Default for PortPoolConfig {
    fn default() -> Self {
        Self {
            ranges: vec![PortRange {
                start: 20000,
                end: 29999,
            }],
            reserved_ports: vec![22, 80, 443, 8080, 8443],
            cooldown_sec: 600,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortPoolStats {
    pub total: u64,
    pub allocated: u64,
    pub cooling: u64,
    pub available: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortPoolConfigView {
    pub ranges: Vec<PortRange>,
    pub reserved_ports: Vec<u16>,
    pub cooldown_sec: u64,
    pub stats: PortPoolStats,
}

// ============================================================================
// Table 8: Access Rules
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRuleRecord {
    pub id: String,
    pub scope_type: ScopeType,
    pub scope_id: String,
    pub cidr: String,
    pub enabled: bool,
    pub remark: String,
    pub created_at_ms: i64,
}

// ============================================================================
// Table 9: Audit Logs
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub id: String,
    pub event_type: String,
    pub actor_type: portgate_protocol::ActorType,
    pub actor_name: String,
    pub identity_id: Option<String>,
    pub session_id: Option<String>,
    pub mapping_id: Option<String>,
    pub remote_ip: String,
    pub detail_json: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditLogFilter {
    pub identity_id: Option<String>,
    pub event_type: Option<String>,
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    pub keyword: Option<String>,
}

// ============================================================================
// Table 10a & 10b: System Settings & Client Artifacts
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemSettingsRecord {
    pub public_host: String,
    pub server_port: u16,
    pub trusted_proxy_headers: Vec<String>,
    pub enable_quic: bool,
    pub geoip_city_status: GeoipCityStatus,
    pub geoip_city_path: Option<String>,
    pub geoip_updated_at_ms: Option<i64>,
}

impl Default for SystemSettingsRecord {
    fn default() -> Self {
        Self {
            public_host: "127.0.0.1".to_owned(),
            server_port: portgate_protocol::DEFAULT_SERVER_PORT,
            trusted_proxy_headers: Vec::new(),
            enable_quic: true,
            geoip_city_status: GeoipCityStatus::EmbeddedOnly,
            geoip_city_path: None,
            geoip_updated_at_ms: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientArtifactRecord {
    pub id: String,
    pub platform: Platform,
    pub arch: Arch,
    pub version: String,
    pub file_path: String,
    pub file_size: u64,
    pub sha256: String,
    pub is_active: bool,
    pub uploaded_at_ms: i64,
}

// ============================================================================
// Overview & Map Node Composite Models (Spec §3.3 & §3.9)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MapNode {
    pub session_id: String,
    pub identity_id: String,
    pub identity_name: String,
    pub session_remark: String,
    pub status: SessionStatus,
    pub remote_ip: String,
    pub geo_source: GeoSource,
    pub country_code: String,
    pub country: String,
    pub city: String,
    pub lat: Option<f64>,
    pub lng: Option<f64>,
    pub active_mappings: u64,
    pub active_conns: u64,
    pub expires_at_ms: Option<i64>,
    pub rtt_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerNodeInfo {
    pub public_host: String,
    pub geo_source: GeoSource,
    pub country_code: String,
    pub country: String,
    pub city: String,
    pub lat: Option<f64>,
    pub lng: Option<f64>,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewSummary {
    pub identity_total: u64,
    pub online_sessions: u64,
    pub pending_approvals: u64,
    pub active_mappings: u64,
    pub active_conns: u64,
    pub port_pool_used: u64,
    pub port_pool_total: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub bytes_in_total: u64,
    pub bytes_out_total: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OverviewData {
    pub summary: OverviewSummary,
    pub server_node: ServerNodeInfo,
    pub map_nodes: Vec<MapNode>,
}
