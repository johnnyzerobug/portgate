/**
 * PortGate Frozen Protocol Enums, Audit Event Codes & 34 Unified Error Codes.
 * Strictly aligned with `docs/api-and-protocol.md` §§1, 3, 6 and `crates/protocol/src/{enums,error}.rs`.
 */

// ============================================================================
// 14 Global Enum Groups (Protocol & API Spec §1.1)
// ============================================================================

export const APPROVAL_MODES = ['auto', 'manual'] as const;
export type ApprovalMode = (typeof APPROVAL_MODES)[number];

export const MAPPING_PROTOCOLS = ['tcp', 'udp'] as const;
export type MappingProtocol = (typeof MAPPING_PROTOCOLS)[number];

export const ALLOWED_PROTOCOLS = ['tcp', 'udp', 'both'] as const;
export type AllowedProtocols = (typeof ALLOWED_PROTOCOLS)[number];

export const IDENTITY_STATUSES = ['enabled', 'disabled'] as const;
export type IdentityStatus = (typeof IDENTITY_STATUSES)[number];

export const SESSION_STATUSES = [
  'pending_approval',
  'active',
  'pending_renewal',
  'reconnecting',
  'expired',
  'rejected',
  'force_closed',
  'closed',
] as const;
export type SessionStatus = (typeof SESSION_STATUSES)[number];

export const MAPPING_STATUSES = [
  'pending_approval',
  'listening',
  'paused_by_admin',
  'rejected',
  'released',
] as const;
export type MappingStatus = (typeof MAPPING_STATUSES)[number];

export const TARGET_HEALTH_STATES = ['unknown', 'ok', 'unreachable'] as const;
export type TargetHealth = (typeof TARGET_HEALTH_STATES)[number];

export const APPROVAL_TYPES = ['new_session', 'mapping_delta', 'session_renew'] as const;
export type ApprovalType = (typeof APPROVAL_TYPES)[number];

export const APPROVAL_STATUSES = ['pending', 'approved', 'rejected', 'cancelled'] as const;
export type ApprovalStatus = (typeof APPROVAL_STATUSES)[number];

export const LEASE_STATUSES = ['allocated', 'cooling'] as const;
export type LeaseStatus = (typeof LEASE_STATUSES)[number];

export const SCOPE_TYPES = ['global', 'session', 'mapping'] as const;
export type ScopeType = (typeof SCOPE_TYPES)[number];

export const GEO_SOURCES = ['geoip', 'lan', 'unknown'] as const;
export type GeoSource = (typeof GEO_SOURCES)[number];

export const TERMINATE_REASONS = [
  'expired',
  'admin_force_close',
  'identity_disabled',
  'secret_rotated',
  'server_shutdown',
  'client_closed',
] as const;
export type TerminateReason = (typeof TERMINATE_REASONS)[number];

export const PLATFORMS = ['linux', 'macos', 'windows'] as const;
export type Platform = (typeof PLATFORMS)[number];

export const ARCHS = ['amd64', 'arm64', 'universal'] as const;
export type Arch = (typeof ARCHS)[number];

// ============================================================================
// Auxiliary & Audit Enums
// ============================================================================

export const ACTOR_TYPES = ['admin', 'identity', 'system'] as const;
export type ActorType = (typeof ACTOR_TYPES)[number];

export const GEOIP_CITY_STATUSES = ['embedded_only', 'active', 'failed'] as const;
export type GeoipCityStatus = (typeof GEOIP_CITY_STATUSES)[number];

export const ADJUST_TTL_MODES = ['extend_sec', 'set_expires_at_ms'] as const;
export type AdjustTtlMode = (typeof ADJUST_TTL_MODES)[number];

/** All 16 canonical audit log event codes (docs/detailed-design.md §4.5). */
export const AUDIT_EVENT_TYPES = [
  'admin.login_success',
  'admin.login_failed',
  'admin.password_changed',
  'identity.created',
  'identity.updated',
  'identity.disabled',
  'identity.secret_rotated',
  'identity.package_downloaded',
  'session.connected',
  'session.resumed',
  'session.expired',
  'session.force_closed',
  'session.closed',
  'approval.approved',
  'approval.rejected',
  'mapping.changed',
] as const;
export type AuditEventType = (typeof AUDIT_EVENT_TYPES)[number];

// ============================================================================
// All 34 Unified Error Codes (docs/api-and-protocol.md §6 + §3.6–§3.8)
// ============================================================================

export const ERROR_CODES = [
  'VALIDATION_FAILED',
  'AUTH_UNAUTHORIZED',
  'AUTH_INVALID_CREDENTIALS',
  'AUTH_ACCOUNT_LOCKED',
  'AUTH_ALREADY_INITIALIZED',
  'AUTH_CSRF_INVALID',
  'IDENTITY_NOT_FOUND',
  'IDENTITY_NAME_EXISTS',
  'IDENTITY_DISABLED',
  'IDENTITY_EXPIRED',
  'IDENTITY_SECRET_ROTATED',
  'QUOTA_MAX_SESSIONS_EXCEEDED',
  'QUOTA_MAX_MAPPINGS_EXCEEDED',
  'QUOTA_PROTOCOL_NOT_ALLOWED',
  'QUOTA_DURATION_EXCEEDED',
  'APPROVAL_NOT_FOUND',
  'APPROVAL_ALREADY_DECIDED',
  'SESSION_NOT_FOUND',
  'SESSION_NOT_ACTIVE',
  'SESSION_EXPIRED',
  'MAPPING_NOT_FOUND',
  'PORT_POOL_EXHAUSTED',
  'CIDR_INVALID',
  'ARTIFACT_NOT_AVAILABLE',
  'GEOIP_INVALID_DATABASE',
  'TOKEN_INVALID_OR_EXPIRED',
  'PROTOCOL_VERSION_UNSUPPORTED',
  'RATE_LIMITED',
  'INTERNAL_ERROR',
  'SESSION_ALREADY_CLOSED',
  'RULE_ALREADY_EXISTS',
  'ACCESS_RULE_NOT_FOUND',
  'PAYLOAD_TOO_LARGE',
  'ARTIFACT_INVALID_PACKAGE',
] as const;
export type ErrorCode = (typeof ERROR_CODES)[number];

export const ERROR_CODE_DEFAULT_MESSAGES: Record<ErrorCode, string> = {
  VALIDATION_FAILED: '请求参数校验失败，请检查输入格式与范围',
  AUTH_UNAUTHORIZED: '未登录或管理会话已过期，请重新登录',
  AUTH_INVALID_CREDENTIALS: '用户名/密码错误或标识凭证无效',
  AUTH_ACCOUNT_LOCKED: '连续登录失败次数过多，账户已临时锁定',
  AUTH_ALREADY_INITIALIZED: '系统已完成管理员初始化，禁止重复创建',
  AUTH_CSRF_INVALID: '缺少或无效的防 CSRF 校验令牌',
  IDENTITY_NOT_FOUND: '指定标识不存在或已被删除',
  IDENTITY_NAME_EXISTS: '标识名称已存在，请更换名称',
  IDENTITY_DISABLED: '该标识已被管理员禁用，请联系管理员',
  IDENTITY_EXPIRED: '该标识已超过总有效期',
  IDENTITY_SECRET_ROTATED: '该标识凭证已轮换，请重新下载最新交付包',
  QUOTA_MAX_SESSIONS_EXCEEDED: '该标识当前并行在线会话数已达上限',
  QUOTA_MAX_MAPPINGS_EXCEEDED: '单会话 Socket 映射条数超出配额上限',
  QUOTA_PROTOCOL_NOT_ALLOWED: '该标识策略不允许使用所选传输协议',
  QUOTA_DURATION_EXCEEDED: '申请或续期时长超出单次或累计最长上限',
  APPROVAL_NOT_FOUND: '审批工单不存在',
  APPROVAL_ALREADY_DECIDED: '该审批工单已被处理或自动取消',
  SESSION_NOT_FOUND: '指定会话不存在',
  SESSION_NOT_ACTIVE: '会话当前非活跃状态，无法执行此操作',
  SESSION_EXPIRED: '会话已到达统一到期时间',
  MAPPING_NOT_FOUND: '指定 Socket 映射不存在',
  PORT_POOL_EXHAUSTED: '公网端口池已耗尽，暂无可用非冷却端口',
  CIDR_INVALID: '来源白名单 CIDR 格式非法',
  ARTIFACT_NOT_AVAILABLE: '尚未上传对应平台架构的预签名客户端制品',
  GEOIP_INVALID_DATABASE: '离线 GeoIP 数据库文件损坏或不符合 MaxMindDB 格式',
  TOKEN_INVALID_OR_EXPIRED: '一次性引导下载令牌无效或已过期',
  PROTOCOL_VERSION_UNSUPPORTED: '客户端隧道协议版本与服务端不兼容，请升级客户端',
  RATE_LIMITED: '请求过于频繁，触发限流保护，请稍后重试',
  INTERNAL_ERROR: '服务端内部异常，请根据追踪号排查日志',
  SESSION_ALREADY_CLOSED: '会话已经关闭，无需重复断开',
  RULE_ALREADY_EXISTS: '相同作用域下已存在该 CIDR 白名单规则',
  ACCESS_RULE_NOT_FOUND: '指定来源白名单规则不存在',
  PAYLOAD_TOO_LARGE: '上传载荷超过允许的最大体积限制',
  ARTIFACT_INVALID_PACKAGE: '上传的客户端制品包格式非法或校验失败',
};

// ============================================================================
// Human-Readable Chinese Labels
// ============================================================================

export const APPROVAL_MODE_LABELS: Record<ApprovalMode, string> = {
  auto: '自动通过',
  manual: '需要审批',
};

export const ALLOWED_PROTOCOL_LABELS: Record<AllowedProtocols, string> = {
  tcp: '仅 TCP',
  udp: '仅 UDP',
  both: 'TCP + UDP',
};

export const IDENTITY_STATUS_LABELS: Record<IdentityStatus, string> = {
  enabled: '启用',
  disabled: '禁用',
};

export const SESSION_STATUS_LABELS: Record<SessionStatus, string> = {
  pending_approval: '待首次审批',
  active: '运行中',
  pending_renewal: '待续期审批',
  reconnecting: '断线重连中',
  expired: '已到期',
  rejected: '已拒绝',
  force_closed: '管理员强断',
  closed: '已关闭',
};

export const MAPPING_STATUS_LABELS: Record<MappingStatus, string> = {
  pending_approval: '待审批',
  listening: '监听中',
  paused_by_admin: '已停用',
  rejected: '已拒绝',
  released: '已回收',
};

export const TARGET_HEALTH_LABELS: Record<TargetHealth, string> = {
  unknown: '未探测',
  ok: '目标可达',
  unreachable: '目标不可达',
};

export const APPROVAL_TYPE_LABELS: Record<ApprovalType, string> = {
  new_session: '新建会话',
  mapping_delta: '映射变更',
  session_renew: '会话续期',
};

export const APPROVAL_STATUS_LABELS: Record<ApprovalStatus, string> = {
  pending: '待审批',
  approved: '已批准',
  rejected: '已拒绝',
  cancelled: '已取消',
};

export const LEASE_STATUS_LABELS: Record<LeaseStatus, string> = {
  allocated: '已分配',
  cooling: '冷却隔离中',
};

export const SCOPE_TYPE_LABELS: Record<ScopeType, string> = {
  global: '全局默认',
  session: '会话级',
  mapping: '单映射级',
};

export const TERMINATE_REASON_LABELS: Record<TerminateReason, string> = {
  expired: '到期熔断',
  admin_force_close: '管理员强断',
  identity_disabled: '标识被禁用',
  secret_rotated: '凭证已轮换',
  server_shutdown: '服务端维护重启',
  client_closed: '客户端优雅关闭',
};

export const PLATFORM_LABELS: Record<Platform, string> = {
  linux: 'Linux',
  macos: 'macOS',
  windows: 'Windows',
};

export const ARCH_LABELS: Record<Arch, string> = {
  amd64: 'x86_64 (amd64)',
  arm64: 'ARM64 (arm64)',
  universal: 'Universal (Apple Silicon + Intel)',
};

export const AUDIT_EVENT_LABELS: Record<AuditEventType, string> = {
  'admin.login_success': '管理员登录成功',
  'admin.login_failed': '管理员登录失败',
  'admin.password_changed': '管理员修改密码',
  'identity.created': '创建标识',
  'identity.updated': '更新标识策略',
  'identity.disabled': '禁用标识',
  'identity.secret_rotated': '轮换标识凭证',
  'identity.package_downloaded': '下载带标识交付包',
  'session.connected': '会话建立上线',
  'session.resumed': '会话断网恢复',
  'session.expired': '会话到期熔断',
  'session.force_closed': '管理员强断会话',
  'session.closed': '客户端优雅断开',
  'approval.approved': '审批通过',
  'approval.rejected': '审批拒绝',
  'mapping.changed': 'Socket 映射变更',
};

export const GEOIP_STATUS_LABELS: Record<GeoipCityStatus, string> = {
  embedded_only: '仅内置国家级库',
  active: '城市级离线库生效中',
  failed: '城市库加载失败（已回退国家库）',
};

export function isSessionOnline(status: SessionStatus): boolean {
  return status === 'active' || status === 'pending_renewal';
}

export function isSessionNonTerminal(status: SessionStatus): boolean {
  return (
    status === 'pending_approval' ||
    status === 'active' ||
    status === 'pending_renewal' ||
    status === 'reconnecting'
  );
}
