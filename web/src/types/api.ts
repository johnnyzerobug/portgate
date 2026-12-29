import type {
  ActorType,
  AdjustTtlMode,
  AllowedProtocols,
  ApprovalMode,
  ApprovalStatus,
  ApprovalType,
  Arch,
  AuditEventType,
  ErrorCode,
  GeoSource,
  GeoipCityStatus,
  IdentityStatus,
  LeaseStatus,
  MappingProtocol,
  MappingStatus,
  Platform,
  ScopeType,
  SessionStatus,
  TargetHealth,
  TerminateReason,
} from './protocol';

// ============================================================================
// Common HTTP REST Envelopes (docs/api-and-protocol.md §3.1)
// ============================================================================

export interface ApiResponse<T> {
  data: T;
  trace_id: string;
}

export interface FieldErrorDetail {
  field: string;
  message: string;
}

export interface ApiErrorBody {
  code: ErrorCode | string;
  message: string;
  trace_id: string;
  details?: FieldErrorDetail[];
}

export interface Paginated<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface PaginationParams {
  page?: number;
  page_size?: number;
  keyword?: string;
}

// ============================================================================
// Auth Domain (§3.2)
// ============================================================================

export interface AdminProfile {
  id: string;
  username: string;
  last_login_at_ms: number | null;
}

export interface AuthStatusResponse {
  initialized: boolean;
  authenticated: boolean;
  admin: AdminProfile | null;
  csrf_token: string | null;
}

export interface SetupRequest {
  username: string;
  password: string;
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface AuthSessionResponse {
  admin: AdminProfile;
  csrf_token?: string;
}

export interface ChangePasswordRequest {
  current_password: string;
  new_password: string;
}

// ============================================================================
// Overview & Offline Topology Map Domain (§3.3)
// ============================================================================

export interface OverviewSummary {
  identity_total: number;
  online_sessions: number;
  pending_approvals: number;
  active_mappings: number;
  active_conns: number;
  port_pool_used: number;
  port_pool_total: number;
  rx_bps: number;
  tx_bps: number;
  bytes_in_total: number;
  bytes_out_total: number;
}

export interface ServerNodeInfo {
  public_host: string;
  version: string;
  geo_source: GeoSource;
  country_code?: string;
  country?: string;
  city?: string;
  lat: number | null;
  lng: number | null;
}

export interface MapSessionNode {
  session_id: string;
  identity_id: string;
  identity_name: string;
  session_remark: string;
  status: SessionStatus;
  remote_ip: string;
  geo_source: GeoSource;
  country_code: string;
  country: string;
  city: string;
  lat: number | null;
  lng: number | null;
  active_mappings: number;
  active_conns: number;
  expires_at_ms: number | null;
  rtt_ms: number;
}

export interface OverviewResponse {
  summary: OverviewSummary;
  server_node: ServerNodeInfo;
  map_nodes: MapSessionNode[];
}

// ============================================================================
// Identity & Client Delivery Domain (§3.4)
// ============================================================================

export interface IdentityItem {
  id: string;
  name: string;
  group_tag: string;
  remark: string;
  secret_version: number;
  approval_mode: ApprovalMode;
  max_concurrent_sessions: number;
  max_mappings_per_session: number;
  allowed_protocols: AllowedProtocols;
  max_single_duration_sec: number;
  max_total_duration_sec: number;
  bandwidth_limit_kbps: number;
  total_expires_at_ms: number | null;
  status: IdentityStatus;
  online_session_count: number;
  active_mapping_count: number;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface AvailableArtifact {
  platform: Platform;
  arch: Arch;
  version: string;
  file_size?: number;
  sha256?: string;
  uploaded_at_ms?: number;
}

export interface IdentitySessionSummary {
  id: string;
  instance_id: string;
  session_remark: string;
  hostname: string;
  platform: Platform;
  arch: Arch;
  client_version: string;
  remote_ip: string;
  geo_source: GeoSource;
  geo_country: string;
  geo_city: string;
  status: SessionStatus;
  expires_at_ms: number | null;
  rtt_ms: number;
  active_mappings: number;
  active_conns: number;
  created_at_ms: number;
}

export interface IdentityDetail extends IdentityItem {
  active_sessions: IdentitySessionSummary[];
  available_artifacts: AvailableArtifact[];
}

export interface IdentityQueryParams extends PaginationParams {
  group_tag?: string;
  approval_mode?: ApprovalMode;
  status?: IdentityStatus;
}

export interface IdentityMutationRequest {
  name: string;
  group_tag: string;
  remark: string;
  approval_mode: ApprovalMode;
  max_concurrent_sessions: number;
  max_mappings_per_session: number;
  allowed_protocols: AllowedProtocols;
  max_single_duration_sec: number;
  max_total_duration_sec: number;
  bandwidth_limit_kbps: number;
  total_expires_at_ms: number | null;
}

export interface ToggleIdentityRequest {
  status: IdentityStatus;
}

export interface ToggleIdentityResponse {
  id: string;
  status: IdentityStatus;
  disconnected_sessions: number;
}

export interface RotateSecretResponse {
  id: string;
  secret_version: number;
  disconnected_sessions: number;
}

export interface DeleteIdentityResponse {
  disconnected_sessions: number;
}

export interface LinuxBootstrapRequest {
  arch: 'amd64' | 'arm64';
}

export interface LinuxBootstrapResponse {
  command: string;
  download_url: string;
  expires_at_ms: number;
}

// ============================================================================
// Approvals Domain (§3.5)
// ============================================================================

export interface ApprovalMappingSpec {
  local_rule_id?: string;
  protocol: MappingProtocol;
  target_ip: string;
  target_port: number;
  remark?: string;
  public_port?: number | null;
}

export interface ApprovalMappingModified {
  local_rule_id?: string;
  before: ApprovalMappingSpec;
  after: ApprovalMappingSpec;
}

export interface ApprovalPayload {
  /** For `new_session` */
  mappings?: ApprovalMappingSpec[];
  /** For `mapping_delta` */
  added?: ApprovalMappingSpec[];
  removed?: ApprovalMappingSpec[];
  modified?: ApprovalMappingModified[];
  /** Alternate field names some handlers may use */
  updated?: ApprovalMappingModified[];
  /** For `session_renew` */
  extend_duration_sec?: number;
  reason?: string;
  current_expires_at_ms?: number | null;
  session_remark?: string;
}

export interface ApprovalRequestItem {
  id: string;
  identity_id: string;
  identity_name: string;
  session_id: string;
  session_remark: string;
  hostname: string;
  remote_ip: string;
  geo_source: GeoSource;
  geo_country: string;
  geo_city: string;
  request_type: ApprovalType;
  status: ApprovalStatus;
  requested_duration_sec: number | null;
  granted_duration_sec: number | null;
  decision_note: string;
  payload: ApprovalPayload;
  payload_json?: string;
  created_at_ms: number;
  decided_at_ms: number | null;
}

export interface ApprovalsQueryParams extends PaginationParams {
  status?: ApprovalStatus;
  request_type?: ApprovalType;
  identity_id?: string;
}

export interface ApproveApprovalRequest {
  granted_duration_sec?: number;
  decision_note?: string;
}

export interface RejectApprovalRequest {
  decision_note?: string;
}

// ============================================================================
// Sessions & Mappings Domain (§3.6)
// ============================================================================

export interface SocketMappingItem {
  id: string;
  session_id: string;
  local_rule_id: string;
  mapping_slot: number;
  protocol: MappingProtocol;
  target_ip: string;
  target_port: number;
  remark: string;
  public_port: number | null;
  status: MappingStatus;
  target_health: TargetHealth;
  target_health_msg: string;
  active_conns: number;
  bytes_in: number;
  bytes_out: number;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface SessionItem {
  id: string;
  identity_id: string;
  identity_name: string;
  instance_id: string;
  secret_version: number;
  session_remark: string;
  hostname: string;
  platform: Platform;
  arch: Arch;
  client_version: string;
  remote_ip: string;
  geo_source: GeoSource;
  geo_country_code: string;
  geo_country: string;
  geo_city: string;
  geo_lat: number | null;
  geo_lng: number | null;
  status: SessionStatus;
  expires_at_ms: number | null;
  renew_count: number;
  total_granted_sec: number;
  last_heartbeat_at_ms: number;
  rtt_ms: number;
  terminate_reason: TerminateReason | '';
  active_mappings: number;
  active_conns: number;
  bytes_in?: number;
  bytes_out?: number;
  created_at_ms: number;
  closed_at_ms: number | null;
}

export interface SessionDetail extends SessionItem {
  public_host?: string;
  mappings: SocketMappingItem[];
  access_rules: AccessRuleItem[];
  approvals: ApprovalRequestItem[];
}

export interface SessionsQueryParams extends PaginationParams {
  identity_id?: string;
  status?: SessionStatus;
  platform?: Platform;
}

export interface DisconnectSessionRequest {
  reason?: string;
}

export interface DisconnectSessionResponse {
  released_ports_count: number;
}

export interface AdjustTtlRequest {
  mode: AdjustTtlMode;
  value: number;
  note?: string;
}

export interface AdjustTtlResponse {
  expires_at_ms: number;
}

export interface ToggleMappingRequest {
  paused: boolean;
}

// ============================================================================
// Port Pool & Access Rules Domain (§3.7)
// ============================================================================

export interface PortRange {
  start: number;
  end: number;
}

export interface PortPoolStats {
  total: number;
  allocated: number;
  cooling: number;
  available: number;
}

export interface PortPoolConfig {
  ranges: PortRange[];
  reserved_ports: number[];
  cooldown_sec: number;
  stats: PortPoolStats;
}

export interface UpdatePortPoolConfigRequest {
  ranges: PortRange[];
  reserved_ports: number[];
  cooldown_sec: number;
}

export interface PortLeaseItem {
  port: number;
  protocol: MappingProtocol;
  status: LeaseStatus;
  mapping_id: string | null;
  session_id: string | null;
  identity_id: string;
  identity_name?: string;
  allocated_at_ms: number;
  released_at_ms: number | null;
  cooldown_until_ms: number | null;
}

export interface PortLeasesQueryParams extends PaginationParams {
  status?: LeaseStatus;
  protocol?: MappingProtocol;
  identity_id?: string;
}

export interface AccessRuleItem {
  id: string;
  scope_type: ScopeType;
  scope_id: string;
  cidr: string;
  enabled: boolean;
  remark: string;
  created_at_ms: number;
}

export interface AccessRulesQueryParams {
  scope_type?: ScopeType;
  scope_id?: string;
}

export interface CreateAccessRuleRequest {
  scope_type: ScopeType;
  scope_id?: string;
  cidr: string;
  remark?: string;
}

// ============================================================================
// Audit Logs & System Settings / Artifacts Domain (§3.8)
// ============================================================================

export interface AuditLogItem {
  id: string;
  event_type: AuditEventType;
  actor_type: ActorType;
  actor_name: string;
  identity_id: string | null;
  identity_name?: string;
  session_id: string | null;
  mapping_id: string | null;
  remote_ip: string;
  detail_json: string;
  created_at_ms: number;
}

export interface AuditLogsQueryParams extends PaginationParams {
  identity_id?: string;
  event_type?: AuditEventType;
  from_ms?: number;
  to_ms?: number;
}

export interface SystemSettings {
  public_host: string;
  trusted_proxy_headers: string[];
  enable_quic: boolean;
  geoip_city_status: GeoipCityStatus;
  geoip_updated_at_ms: number | null;
}

export interface UpdateSystemSettingsRequest {
  public_host: string;
  trusted_proxy_headers: string[];
  enable_quic: boolean;
}

export interface GeoipUploadResponse {
  geoip_city_status: GeoipCityStatus;
  geoip_updated_at_ms: number;
  database_type?: string;
  build_epoch?: number;
}

export interface ClientArtifactItem {
  id: string;
  platform: Platform;
  arch: Arch;
  version: string;
  file_size: number;
  sha256: string;
  is_active: boolean;
  uploaded_at_ms: number;
}

// ============================================================================
// SSE Real-Time Event Payloads (§3.9)
// ============================================================================

export interface SseConnectedEvent {
  server_now_ms: number;
  pending_approval_count: number;
}

export interface SseApprovalCreatedEvent {
  approval_id: string;
  request_type: ApprovalType;
  identity_id: string;
  identity_name: string;
  session_id: string;
  pending_approval_count: number;
}

export interface SseApprovalDecidedEvent {
  approval_id: string;
  status: ApprovalStatus;
  session_id: string;
  pending_approval_count: number;
}

export interface SseSessionUpdatedEvent {
  map_node: MapSessionNode;
  session_status: SessionStatus;
  terminate_reason?: TerminateReason | '';
}

export interface SseMappingUpdatedEvent {
  session_id: string;
  mapping_id: string;
  status: MappingStatus;
  public_port: number | null;
  target_health: TargetHealth;
}

export interface SseTrafficTickMapping {
  mapping_id: string;
  active_conns: number;
  bytes_in: number;
  bytes_out: number;
}

export interface SseTrafficTickSession {
  session_id: string;
  rtt_ms: number;
  active_conns: number;
  mappings: SseTrafficTickMapping[];
}

export interface SseTrafficTickEvent {
  server_now_ms: number;
  global_rx_bps: number;
  global_tx_bps: number;
  sessions: SseTrafficTickSession[];
}
