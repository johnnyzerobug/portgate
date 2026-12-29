import Foundation

// MARK: - Canonical Wire Enums (aligned with crates/protocol/src/enums.rs)

public enum ApprovalMode: String, Codable, Hashable, Sendable {
    case auto = "auto"
    case manual = "manual"

    public var displayLabel: String {
        switch self {
        case .auto: return "自动通过"
        case .manual: return "需要审批"
        }
    }
}

public enum MappingProtocol: String, Codable, Hashable, CaseIterable, Identifiable, Sendable {
    case tcp = "tcp"
    case udp = "udp"

    public var id: String { rawValue }

    public var displayLabel: String {
        rawValue.uppercased()
    }
}

public enum AllowedProtocols: String, Codable, Hashable, Sendable {
    case tcp = "tcp"
    case udp = "udp"
    case both = "both"

    public func allows(_ proto: MappingProtocol) -> Bool {
        switch (self, proto) {
        case (.both, _): return true
        case (.tcp, .tcp): return true
        case (.udp, .udp): return true
        default: return false
        }
    }

    public var displayLabel: String {
        switch self {
        case .tcp: return "仅 TCP"
        case .udp: return "仅 UDP"
        case .both: return "TCP / UDP"
        }
    }
}

public enum SessionStatus: String, Codable, Hashable, Sendable {
    case pendingApproval = "pending_approval"
    case active = "active"
    case pendingRenewal = "pending_renewal"
    case reconnecting = "reconnecting"
    case expired = "expired"
    case rejected = "rejected"
    case forceClosed = "force_closed"
    case closed = "closed"

    public var isTerminal: Bool {
        switch self {
        case .expired, .rejected, .forceClosed, .closed:
            return true
        case .pendingApproval, .active, .pendingRenewal, .reconnecting:
            return false
        }
    }

    public var isForwardingEligible: Bool {
        self == .active || self == .pendingRenewal
    }

    public var displayLabel: String {
        switch self {
        case .pendingApproval: return "待首次审批"
        case .active: return "运行中"
        case .pendingRenewal: return "待续期审批"
        case .reconnecting: return "断线重连中"
        case .expired: return "已到期"
        case .rejected: return "审批被拒绝"
        case .forceClosed: return "管理员强断"
        case .closed: return "已优雅关闭"
        }
    }
}

public enum MappingStatus: String, Codable, Hashable, Sendable {
    case pendingApproval = "pending_approval"
    case listening = "listening"
    case pausedByAdmin = "paused_by_admin"
    case rejected = "rejected"
    case released = "released"

    public var displayLabel: String {
        switch self {
        case .pendingApproval: return "待审批"
        case .listening: return "监听中"
        case .pausedByAdmin: return "管理员停用"
        case .rejected: return "已拒绝"
        case .released: return "已释放"
        }
    }
}

public enum TargetHealth: String, Codable, Hashable, Sendable {
    case unknown = "unknown"
    case ok = "ok"
    case unreachable = "unreachable"

    public var displayLabel: String {
        switch self {
        case .unknown: return "未探测"
        case .ok: return "可达"
        case .unreachable: return "不可达"
        }
    }
}

public enum ApprovalType: String, Codable, Hashable, Sendable {
    case newSession = "new_session"
    case mappingDelta = "mapping_delta"
    case sessionRenew = "session_renew"

    public var displayLabel: String {
        switch self {
        case .newSession: return "新建会话审批"
        case .mappingDelta: return "映射变更审批"
        case .sessionRenew: return "会话续期审批"
        }
    }
}

public enum TerminateReason: String, Codable, Hashable, Sendable {
    case expired = "expired"
    case adminForceClose = "admin_force_close"
    case identityDisabled = "identity_disabled"
    case secretRotated = "secret_rotated"
    case serverShutdown = "server_shutdown"
    case clientClosed = "client_closed"

    public var displayLabel: String {
        switch self {
        case .expired: return "会话已到期"
        case .adminForceClose: return "管理员强制断开"
        case .identityDisabled: return "标识已被禁用"
        case .secretRotated: return "标识凭证已轮换"
        case .serverShutdown: return "服务端维护重启"
        case .clientClosed: return "客户端主动关闭"
        }
    }

    public var requiresNewBootstrap: Bool {
        self == .secretRotated || self == .identityDisabled
    }
}

public enum ConnectionPhase: String, Codable, Hashable, Sendable {
    case disconnected = "disconnected"
    case connecting = "connecting"
    case connected = "connected"
    case reconnecting = "reconnecting"
    case terminated = "terminated"

    public var displayLabel: String {
        switch self {
        case .disconnected: return "未连接"
        case .connecting: return "连接中"
        case .connected: return "已连接"
        case .reconnecting: return "重连中"
        case .terminated: return "已终止"
        }
    }
}

public enum TransportKind: String, Codable, Hashable, Sendable {
    case quic = "quic"
    case tls = "tls"
    case none = "none"

    public var displayLabel: String {
        switch self {
        case .quic: return "QUIC"
        case .tls: return "TLS"
        case .none: return "—"
        }
    }
}

public enum LogLevel: String, Codable, Hashable, CaseIterable, Identifiable, Sendable {
    case info = "info"
    case warn = "warn"
    case error = "error"

    public var id: String { rawValue }

    public var displayLabel: String {
        rawValue.uppercased()
    }
}

// MARK: - Unified Error Codes (aligned with crates/protocol/src/error.rs)

public enum PortGateErrorCode: Equatable, Hashable, Sendable, Codable {
    case validationFailed
    case authUnauthorized
    case authInvalidCredentials
    case authAccountLocked
    case authAlreadyInitialized
    case authCsrfInvalid
    case identityNotFound
    case identityNameExists
    case identityDisabled
    case identityExpired
    case identitySecretRotated
    case quotaMaxSessionsExceeded
    case quotaMaxMappingsExceeded
    case quotaProtocolNotAllowed
    case quotaDurationExceeded
    case approvalNotFound
    case approvalAlreadyDecided
    case sessionNotFound
    case sessionNotActive
    case sessionExpired
    case mappingNotFound
    case portPoolExhausted
    case cidrInvalid
    case artifactNotAvailable
    case geoipInvalidDatabase
    case tokenInvalidOrExpired
    case protocolVersionUnsupported
    case rateLimited
    case internalError
    case sessionAlreadyClosed
    case ruleAlreadyExists
    case accessRuleNotFound
    case payloadTooLarge
    case artifactInvalidPackage
    case unknown(String)

    public var rawValue: String {
        switch self {
        case .validationFailed: return "VALIDATION_FAILED"
        case .authUnauthorized: return "AUTH_UNAUTHORIZED"
        case .authInvalidCredentials: return "AUTH_INVALID_CREDENTIALS"
        case .authAccountLocked: return "AUTH_ACCOUNT_LOCKED"
        case .authAlreadyInitialized: return "AUTH_ALREADY_INITIALIZED"
        case .authCsrfInvalid: return "AUTH_CSRF_INVALID"
        case .identityNotFound: return "IDENTITY_NOT_FOUND"
        case .identityNameExists: return "IDENTITY_NAME_EXISTS"
        case .identityDisabled: return "IDENTITY_DISABLED"
        case .identityExpired: return "IDENTITY_EXPIRED"
        case .identitySecretRotated: return "IDENTITY_SECRET_ROTATED"
        case .quotaMaxSessionsExceeded: return "QUOTA_MAX_SESSIONS_EXCEEDED"
        case .quotaMaxMappingsExceeded: return "QUOTA_MAX_MAPPINGS_EXCEEDED"
        case .quotaProtocolNotAllowed: return "QUOTA_PROTOCOL_NOT_ALLOWED"
        case .quotaDurationExceeded: return "QUOTA_DURATION_EXCEEDED"
        case .approvalNotFound: return "APPROVAL_NOT_FOUND"
        case .approvalAlreadyDecided: return "APPROVAL_ALREADY_DECIDED"
        case .sessionNotFound: return "SESSION_NOT_FOUND"
        case .sessionNotActive: return "SESSION_NOT_ACTIVE"
        case .sessionExpired: return "SESSION_EXPIRED"
        case .mappingNotFound: return "MAPPING_NOT_FOUND"
        case .portPoolExhausted: return "PORT_POOL_EXHAUSTED"
        case .cidrInvalid: return "CIDR_INVALID"
        case .artifactNotAvailable: return "ARTIFACT_NOT_AVAILABLE"
        case .geoipInvalidDatabase: return "GEOIP_INVALID_DATABASE"
        case .tokenInvalidOrExpired: return "TOKEN_INVALID_OR_EXPIRED"
        case .protocolVersionUnsupported: return "PROTOCOL_VERSION_UNSUPPORTED"
        case .rateLimited: return "RATE_LIMITED"
        case .internalError: return "INTERNAL_ERROR"
        case .sessionAlreadyClosed: return "SESSION_ALREADY_CLOSED"
        case .ruleAlreadyExists: return "RULE_ALREADY_EXISTS"
        case .accessRuleNotFound: return "ACCESS_RULE_NOT_FOUND"
        case .payloadTooLarge: return "PAYLOAD_TOO_LARGE"
        case .artifactInvalidPackage: return "ARTIFACT_INVALID_PACKAGE"
        case .unknown(let code): return code
        }
    }

    public init(rawCode: String) {
        switch rawCode {
        case "VALIDATION_FAILED": self = .validationFailed
        case "AUTH_UNAUTHORIZED": self = .authUnauthorized
        case "AUTH_INVALID_CREDENTIALS": self = .authInvalidCredentials
        case "AUTH_ACCOUNT_LOCKED": self = .authAccountLocked
        case "AUTH_ALREADY_INITIALIZED": self = .authAlreadyInitialized
        case "AUTH_CSRF_INVALID": self = .authCsrfInvalid
        case "IDENTITY_NOT_FOUND": self = .identityNotFound
        case "IDENTITY_NAME_EXISTS": self = .identityNameExists
        case "IDENTITY_DISABLED": self = .identityDisabled
        case "IDENTITY_EXPIRED": self = .identityExpired
        case "IDENTITY_SECRET_ROTATED": self = .identitySecretRotated
        case "QUOTA_MAX_SESSIONS_EXCEEDED": self = .quotaMaxSessionsExceeded
        case "QUOTA_MAX_MAPPINGS_EXCEEDED": self = .quotaMaxMappingsExceeded
        case "QUOTA_PROTOCOL_NOT_ALLOWED": self = .quotaProtocolNotAllowed
        case "QUOTA_DURATION_EXCEEDED": self = .quotaDurationExceeded
        case "APPROVAL_NOT_FOUND": self = .approvalNotFound
        case "APPROVAL_ALREADY_DECIDED": self = .approvalAlreadyDecided
        case "SESSION_NOT_FOUND": self = .sessionNotFound
        case "SESSION_NOT_ACTIVE": self = .sessionNotActive
        case "SESSION_EXPIRED": self = .sessionExpired
        case "MAPPING_NOT_FOUND": self = .mappingNotFound
        case "PORT_POOL_EXHAUSTED": self = .portPoolExhausted
        case "CIDR_INVALID": self = .cidrInvalid
        case "ARTIFACT_NOT_AVAILABLE": self = .artifactNotAvailable
        case "GEOIP_INVALID_DATABASE": self = .geoipInvalidDatabase
        case "TOKEN_INVALID_OR_EXPIRED": self = .tokenInvalidOrExpired
        case "PROTOCOL_VERSION_UNSUPPORTED": self = .protocolVersionUnsupported
        case "RATE_LIMITED": self = .rateLimited
        case "INTERNAL_ERROR": self = .internalError
        case "SESSION_ALREADY_CLOSED": self = .sessionAlreadyClosed
        case "RULE_ALREADY_EXISTS": self = .ruleAlreadyExists
        case "ACCESS_RULE_NOT_FOUND": self = .accessRuleNotFound
        case "PAYLOAD_TOO_LARGE": self = .payloadTooLarge
        case "ARTIFACT_INVALID_PACKAGE": self = .artifactInvalidPackage
        default: self = .unknown(rawCode)
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        self.init(rawCode: raw)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }

    public var localizedGuidance: String {
        switch self {
        case .validationFailed: return "输入参数校验失败，请检查 IP 地址、端口和备注格式"
        case .authInvalidCredentials: return "标识凭证无效，请重新导入最新的交付包配置"
        case .identityDisabled: return "该标识已被管理员禁用，请联系管理员"
        case .identityExpired: return "该标识已超过总有效期"
        case .identitySecretRotated: return "标识凭证已轮换，请重新下载并导入最新交付包"
        case .quotaMaxSessionsExceeded: return "当前标识并发会话数已达上限"
        case .quotaMaxMappingsExceeded: return "单会话 Socket 映射条数超出配额上限"
        case .quotaProtocolNotAllowed: return "该标识策略不允许所选传输协议"
        case .quotaDurationExceeded: return "申请或续期时长超出单次或累计最长上限"
        case .sessionNotActive: return "当前会话未处于活跃状态"
        case .sessionExpired: return "会话已到达统一到期时间"
        case .portPoolExhausted: return "公网端口池已满，请联系管理员扩容或释放闲置会话"
        case .protocolVersionUnsupported: return "客户端协议版本不兼容，请升级客户端"
        default: return rawValue
        }
    }
}

// MARK: - Snapshot & Command Payload Models (aligned with crates/protocol/src/models.rs)

public struct IdentityQuota: Codable, Equatable, Sendable {
    public let maxMappingsPerSession: UInt32
    public let allowedProtocols: AllowedProtocols
    public let maxSingleDurationSec: UInt64
    public let maxTotalDurationSec: UInt64
    public let bandwidthLimitKbps: UInt64

    public init(
        maxMappingsPerSession: UInt32,
        allowedProtocols: AllowedProtocols,
        maxSingleDurationSec: UInt64,
        maxTotalDurationSec: UInt64,
        bandwidthLimitKbps: UInt64
    ) {
        self.maxMappingsPerSession = maxMappingsPerSession
        self.allowedProtocols = allowedProtocols
        self.maxSingleDurationSec = maxSingleDurationSec
        self.maxTotalDurationSec = maxTotalDurationSec
        self.bandwidthLimitKbps = bandwidthLimitKbps
    }

    enum CodingKeys: String, CodingKey {
        case maxMappingsPerSession = "max_mappings_per_session"
        case allowedProtocols = "allowed_protocols"
        case maxSingleDurationSec = "max_single_duration_sec"
        case maxTotalDurationSec = "max_total_duration_sec"
        case bandwidthLimitKbps = "bandwidth_limit_kbps"
    }
}

public struct MappingRuleInput: Codable, Equatable, Sendable {
    public let localRuleId: String
    public let `protocol`: MappingProtocol
    public let targetIp: String
    public let targetPort: UInt16
    public let remark: String?

    public init(
        localRuleId: String,
        protocol: MappingProtocol,
        targetIp: String,
        targetPort: UInt16,
        remark: String? = nil
    ) {
        self.localRuleId = localRuleId
        self.protocol = `protocol`
        self.targetIp = targetIp
        self.targetPort = targetPort
        self.remark = remark
    }

    enum CodingKeys: String, CodingKey {
        case localRuleId = "local_rule_id"
        case `protocol` = "protocol"
        case targetIp = "target_ip"
        case targetPort = "target_port"
        case remark = "remark"
    }
}

public struct PendingApprovalSummary: Codable, Equatable, Sendable {
    public let approvalId: String
    public let requestType: ApprovalType
    public let createdAtMs: UInt64

    public init(approvalId: String, requestType: ApprovalType, createdAtMs: UInt64) {
        self.approvalId = approvalId
        self.requestType = requestType
        self.createdAtMs = createdAtMs
    }

    enum CodingKeys: String, CodingKey {
        case approvalId = "approval_id"
        case requestType = "request_type"
        case createdAtMs = "created_at_ms"
    }
}

public struct ClientIdentitySnapshot: Codable, Equatable, Sendable {
    public let loaded: Bool
    public let identityId: String?
    public let identityName: String?
    public let serverAddr: String?
    public let approvalMode: ApprovalMode?
    public let quota: IdentityQuota?

    public static let empty = ClientIdentitySnapshot(
        loaded: false,
        identityId: nil,
        identityName: nil,
        serverAddr: nil,
        approvalMode: nil,
        quota: nil
    )

    public init(
        loaded: Bool,
        identityId: String? = nil,
        identityName: String? = nil,
        serverAddr: String? = nil,
        approvalMode: ApprovalMode? = nil,
        quota: IdentityQuota? = nil
    ) {
        self.loaded = loaded
        self.identityId = identityId
        self.identityName = identityName
        self.serverAddr = serverAddr
        self.approvalMode = approvalMode
        self.quota = quota
    }

    enum CodingKeys: String, CodingKey {
        case loaded = "loaded"
        case identityId = "identity_id"
        case identityName = "identity_name"
        case serverAddr = "server_addr"
        case approvalMode = "approval_mode"
        case quota = "quota"
    }
}

public struct ClientConnectionSnapshot: Codable, Equatable, Sendable {
    public let phase: ConnectionPhase
    public let transport: TransportKind
    public let rttMs: UInt64?
    public let reconnectInSec: UInt64?
    public let lastErrorCode: PortGateErrorCode?
    public let lastErrorMsg: String?

    public static let empty = ClientConnectionSnapshot(
        phase: .disconnected,
        transport: .none,
        rttMs: nil,
        reconnectInSec: nil,
        lastErrorCode: nil,
        lastErrorMsg: nil
    )

    public init(
        phase: ConnectionPhase = .disconnected,
        transport: TransportKind = .none,
        rttMs: UInt64? = nil,
        reconnectInSec: UInt64? = nil,
        lastErrorCode: PortGateErrorCode? = nil,
        lastErrorMsg: String? = nil
    ) {
        self.phase = phase
        self.transport = transport
        self.rttMs = rttMs
        self.reconnectInSec = reconnectInSec
        self.lastErrorCode = lastErrorCode
        self.lastErrorMsg = lastErrorMsg
    }

    enum CodingKeys: String, CodingKey {
        case phase = "phase"
        case transport = "transport"
        case rttMs = "rtt_ms"
        case reconnectInSec = "reconnect_in_sec"
        case lastErrorCode = "last_error_code"
        case lastErrorMsg = "last_error_msg"
    }
}

public struct ClientSessionSnapshot: Codable, Equatable, Sendable {
    public let sessionId: String?
    public let sessionRemark: String
    public let status: SessionStatus?
    public let remainingSec: UInt64?
    public let expiresAtMs: UInt64?
    public let pendingApproval: PendingApprovalSummary?
    public let terminateReason: TerminateReason?
    public let terminateMsg: String?
    public let expiringSoon: Bool

    public static let empty = ClientSessionSnapshot()

    public init(
        sessionId: String? = nil,
        sessionRemark: String = "",
        status: SessionStatus? = nil,
        remainingSec: UInt64? = nil,
        expiresAtMs: UInt64? = nil,
        pendingApproval: PendingApprovalSummary? = nil,
        terminateReason: TerminateReason? = nil,
        terminateMsg: String? = nil,
        expiringSoon: Bool = false
    ) {
        self.sessionId = sessionId
        self.sessionRemark = sessionRemark
        self.status = status
        self.remainingSec = remainingSec
        self.expiresAtMs = expiresAtMs
        self.pendingApproval = pendingApproval
        self.terminateReason = terminateReason
        self.terminateMsg = terminateMsg
        self.expiringSoon = expiringSoon
    }

    enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case sessionRemark = "session_remark"
        case status = "status"
        case remainingSec = "remaining_sec"
        case expiresAtMs = "expires_at_ms"
        case pendingApproval = "pending_approval"
        case terminateReason = "terminate_reason"
        case terminateMsg = "terminate_msg"
        case expiringSoon = "expiring_soon"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        sessionId = try c.decodeIfPresent(String.self, forKey: .sessionId)
        sessionRemark = try c.decodeIfPresent(String.self, forKey: .sessionRemark) ?? ""
        status = try c.decodeIfPresent(SessionStatus.self, forKey: .status)
        remainingSec = try c.decodeIfPresent(UInt64.self, forKey: .remainingSec)
        expiresAtMs = try c.decodeIfPresent(UInt64.self, forKey: .expiresAtMs)
        pendingApproval = try c.decodeIfPresent(PendingApprovalSummary.self, forKey: .pendingApproval)
        terminateReason = try c.decodeIfPresent(TerminateReason.self, forKey: .terminateReason)
        terminateMsg = try c.decodeIfPresent(String.self, forKey: .terminateMsg)
        expiringSoon = try c.decodeIfPresent(Bool.self, forKey: .expiringSoon) ?? false
    }
}

public struct ClientMappingSnapshot: Codable, Equatable, Sendable {
    public let localRuleId: String
    public let mappingId: String?
    public let `protocol`: MappingProtocol
    public let targetIp: String
    public let targetPort: UInt16
    public let remark: String
    public let publicAddr: String?
    public let status: MappingStatus
    public let targetHealth: TargetHealth
    public let probeRttMs: UInt64?
    public let probeError: String?
    public let activeConns: UInt64
    public let bytesIn: UInt64
    public let bytesOut: UInt64
    public let decisionNote: String?

    public init(
        localRuleId: String,
        mappingId: String? = nil,
        protocol: MappingProtocol,
        targetIp: String,
        targetPort: UInt16,
        remark: String = "",
        publicAddr: String? = nil,
        status: MappingStatus = .pendingApproval,
        targetHealth: TargetHealth = .unknown,
        probeRttMs: UInt64? = nil,
        probeError: String? = nil,
        activeConns: UInt64 = 0,
        bytesIn: UInt64 = 0,
        bytesOut: UInt64 = 0,
        decisionNote: String? = nil
    ) {
        self.localRuleId = localRuleId
        self.mappingId = mappingId
        self.protocol = `protocol`
        self.targetIp = targetIp
        self.targetPort = targetPort
        self.remark = remark
        self.publicAddr = publicAddr
        self.status = status
        self.targetHealth = targetHealth
        self.probeRttMs = probeRttMs
        self.probeError = probeError
        self.activeConns = activeConns
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.decisionNote = decisionNote
    }

    enum CodingKeys: String, CodingKey {
        case localRuleId = "local_rule_id"
        case mappingId = "mapping_id"
        case `protocol` = "protocol"
        case targetIp = "target_ip"
        case targetPort = "target_port"
        case remark = "remark"
        case publicAddr = "public_addr"
        case status = "status"
        case targetHealth = "target_health"
        case probeRttMs = "probe_rtt_ms"
        case probeError = "probe_error"
        case activeConns = "active_conns"
        case bytesIn = "bytes_in"
        case bytesOut = "bytes_out"
        case decisionNote = "decision_note"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        localRuleId = try c.decode(String.self, forKey: .localRuleId)
        mappingId = try c.decodeIfPresent(String.self, forKey: .mappingId)
        `protocol` = try c.decode(MappingProtocol.self, forKey: .protocol)
        targetIp = try c.decode(String.self, forKey: .targetIp)
        targetPort = try c.decode(UInt16.self, forKey: .targetPort)
        remark = try c.decodeIfPresent(String.self, forKey: .remark) ?? ""
        publicAddr = try c.decodeIfPresent(String.self, forKey: .publicAddr)
        status = try c.decode(MappingStatus.self, forKey: .status)
        targetHealth = try c.decodeIfPresent(TargetHealth.self, forKey: .targetHealth) ?? .unknown
        probeRttMs = try c.decodeIfPresent(UInt64.self, forKey: .probeRttMs)
        probeError = try c.decodeIfPresent(String.self, forKey: .probeError)
        activeConns = try c.decodeIfPresent(UInt64.self, forKey: .activeConns) ?? 0
        bytesIn = try c.decodeIfPresent(UInt64.self, forKey: .bytesIn) ?? 0
        bytesOut = try c.decodeIfPresent(UInt64.self, forKey: .bytesOut) ?? 0
        decisionNote = try c.decodeIfPresent(String.self, forKey: .decisionNote)
    }

    public var formattedTarget: String {
        if targetIp.contains(":") {
            return "[\(targetIp)]:\(targetPort)"
        }
        return "\(targetIp):\(targetPort)"
    }
}

public struct ClientStateSnapshot: Codable, Equatable, Sendable {
    public let identity: ClientIdentitySnapshot
    public let connection: ClientConnectionSnapshot
    public let session: ClientSessionSnapshot
    public let mappings: [ClientMappingSnapshot]

    public static let empty = ClientStateSnapshot(
        identity: .empty,
        connection: .empty,
        session: .empty,
        mappings: []
    )

    public init(
        identity: ClientIdentitySnapshot = .empty,
        connection: ClientConnectionSnapshot = .empty,
        session: ClientSessionSnapshot = .empty,
        mappings: [ClientMappingSnapshot] = []
    ) {
        self.identity = identity
        self.connection = connection
        self.session = session
        self.mappings = mappings
    }

    enum CodingKeys: String, CodingKey {
        case identity
        case connection
        case session
        case mappings
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        identity = try c.decode(ClientIdentitySnapshot.self, forKey: .identity)
        connection = try c.decode(ClientConnectionSnapshot.self, forKey: .connection)
        session = try c.decode(ClientSessionSnapshot.self, forKey: .session)
        mappings = try c.decodeIfPresent([ClientMappingSnapshot].self, forKey: .mappings) ?? []
    }
}

public struct LogEvent: Codable, Equatable, Identifiable, Sendable {
    public let id: UUID
    public let tsMs: UInt64
    public let level: LogLevel
    public let module: String
    public let message: String

    public init(id: UUID = UUID(), tsMs: UInt64, level: LogLevel, module: String, message: String) {
        self.id = id
        self.tsMs = tsMs
        self.level = level
        self.module = module
        self.message = message
    }

    enum CodingKeys: String, CodingKey {
        case tsMs = "ts_ms"
        case level = "level"
        case module = "module"
        case message = "message"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = UUID()
        self.tsMs = try c.decode(UInt64.self, forKey: .tsMs)
        self.level = try c.decode(LogLevel.self, forKey: .level)
        self.module = try c.decode(String.self, forKey: .module)
        self.message = try c.decode(String.self, forKey: .message)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(tsMs, forKey: .tsMs)
        try c.encode(level, forKey: .level)
        try c.encode(module, forKey: .module)
        try c.encode(message, forKey: .message)
    }

    public static func == (lhs: LogEvent, rhs: LogEvent) -> Bool {
        lhs.tsMs == rhs.tsMs
            && lhs.level == rhs.level
            && lhs.module == rhs.module
            && lhs.message == rhs.message
    }
}

// MARK: - FFI Envelope & Data Payloads (aligned with crates/client-ffi/src/convert.rs)

public struct FfiResponse<Payload: Codable & Sendable>: Codable, Sendable {
    public let ok: Bool
    public let code: PortGateErrorCode?
    public let message: String
    public let data: Payload?

    public init(ok: Bool, code: PortGateErrorCode? = nil, message: String = "", data: Payload? = nil) {
        self.ok = ok
        self.code = code
        self.message = message
        self.data = data
    }

    enum CodingKeys: String, CodingKey {
        case ok
        case code
        case message
        case data
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ok = try c.decode(Bool.self, forKey: .ok)
        code = try c.decodeIfPresent(PortGateErrorCode.self, forKey: .code)
        message = try c.decodeIfPresent(String.self, forKey: .message) ?? ""
        data = try c.decodeIfPresent(Payload.self, forKey: .data)
    }
}

public struct FfiImportBootstrapData: Codable, Equatable, Sendable {
    public let identityId: String
    public let identityName: String
    public let serverAddr: String
    public let enableQuic: Bool
    public let snapshot: ClientStateSnapshot

    public init(
        identityId: String,
        identityName: String,
        serverAddr: String,
        enableQuic: Bool,
        snapshot: ClientStateSnapshot
    ) {
        self.identityId = identityId
        self.identityName = identityName
        self.serverAddr = serverAddr
        self.enableQuic = enableQuic
        self.snapshot = snapshot
    }

    enum CodingKeys: String, CodingKey {
        case identityId = "identity_id"
        case identityName = "identity_name"
        case serverAddr = "server_addr"
        case enableQuic = "enable_quic"
        case snapshot = "snapshot"
    }
}

public struct FfiCommandAcceptedData: Codable, Equatable, Sendable {
    public let accepted: Bool
    public let command: String
    public let count: Int?

    public init(accepted: Bool, command: String, count: Int? = nil) {
        self.accepted = accepted
        self.command = command
        self.count = count
    }
}

public struct FfiExportLogsData: Codable, Equatable, Sendable {
    public let outputPath: String
    public let fileSize: UInt64
    public let logEntriesCount: Int

    public init(outputPath: String, fileSize: UInt64, logEntriesCount: Int) {
        self.outputPath = outputPath
        self.fileSize = fileSize
        self.logEntriesCount = logEntriesCount
    }

    enum CodingKeys: String, CodingKey {
        case outputPath = "output_path"
        case fileSize = "file_size"
        case logEntriesCount = "log_entries_count"
    }
}

public enum PortGateJSON {
    public static func makeDecoder() -> JSONDecoder {
        JSONDecoder()
    }

    public static func makeEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        return encoder
    }
}
