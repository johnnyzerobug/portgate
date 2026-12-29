import Darwin
import Foundation

// MARK: - Strict Input Validation (mirrors crates/protocol/src/validation.rs)

public enum PortGateValidator {
    public static let sessionRemarkMaxLen = 128
    public static let remarkMaxLen = 255
    public static let localRuleIdMaxLen = 64

    /// Strictly validates an IPv4 or IPv6 literal (rejects hostnames, whitespace, brackets, and zone IDs).
    public static func isValidIPLiteral(_ value: String) -> Bool {
        guard !value.isEmpty, value == value.trimmingCharacters(in: .whitespacesAndNewlines) else {
            return false
        }
        guard !value.contains("%"), !value.contains("["), !value.contains("]") else {
            return false
        }
        var addr4 = in_addr()
        if inet_pton(AF_INET, value, &addr4) == 1 {
            return true
        }
        var addr6 = in6_addr()
        if inet_pton(AF_INET6, value, &addr6) == 1 {
            return true
        }
        return false
    }

    /// Parses and validates a port string strictly in `1...65535`.
    public static func parsePort(_ raw: String) -> UInt16? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.allSatisfy(\.isASCII), trimmed.allSatisfy(\.isNumber) else {
            return nil
        }
        guard let port = UInt16(trimmed), port >= 1 else {
            return nil
        }
        return port
    }

    public static func isValidSessionRemark(_ text: String) -> Bool {
        text.count <= sessionRemarkMaxLen && !containsControlCharacter(text)
    }

    public static func isValidRemark(_ text: String) -> Bool {
        text.count <= remarkMaxLen && !containsControlCharacter(text)
    }

    public static func isValidLocalRuleId(_ ruleId: String) -> Bool {
        guard !ruleId.isEmpty, ruleId.count <= localRuleIdMaxLen else { return false }
        for scalar in ruleId.unicodeScalars {
            if CharacterSet.controlCharacters.contains(scalar)
                || CharacterSet.whitespacesAndNewlines.contains(scalar)
            {
                return false
            }
        }
        return true
    }

    private static func containsControlCharacter(_ text: String) -> Bool {
        text.unicodeScalars.contains { CharacterSet.controlCharacters.contains($0) }
    }
}

// MARK: - Editable Draft Row & Validation Result

public struct MappingDraftValidation: Equatable, Sendable {
    public let ipError: String?
    public let portError: String?
    public let protocolError: String?
    public let remarkError: String?

    public var isValid: Bool {
        ipError == nil && portError == nil && protocolError == nil && remarkError == nil
    }

    public var firstError: String? {
        ipError ?? portError ?? protocolError ?? remarkError
    }
}

public struct MappingDraftRow: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let localRuleId: String
    public var `protocol`: MappingProtocol
    public var targetIp: String
    public var targetPortText: String
    public var remark: String

    // Local fallback probe result used ONLY for unsaved offline draft rows not yet present in snapshot.mappings
    public var localProbeHealth: TargetHealth?
    public var localProbeRttMs: UInt64?
    public var localProbeError: String?
    public var isProbing: Bool

    public init(
        id: UUID = UUID(),
        localRuleId: String? = nil,
        protocol: MappingProtocol = .tcp,
        targetIp: String = "127.0.0.1",
        targetPortText: String = "",
        remark: String = "",
        localProbeHealth: TargetHealth? = nil,
        localProbeRttMs: UInt64? = nil,
        localProbeError: String? = nil,
        isProbing: Bool = false
    ) {
        self.id = id
        self.localRuleId = localRuleId ?? Self.generateRuleId()
        self.protocol = `protocol`
        self.targetIp = targetIp
        self.targetPortText = targetPortText
        self.remark = remark
        self.localProbeHealth = localProbeHealth
        self.localProbeRttMs = localProbeRttMs
        self.localProbeError = localProbeError
        self.isProbing = isProbing
    }

    public init(from snapshot: ClientMappingSnapshot, id: UUID = UUID()) {
        self.id = id
        self.localRuleId = snapshot.localRuleId
        self.protocol = snapshot.protocol
        self.targetIp = snapshot.targetIp
        self.targetPortText = String(snapshot.targetPort)
        self.remark = snapshot.remark
        self.localProbeHealth = nil
        self.localProbeRttMs = nil
        self.localProbeError = nil
        self.isProbing = false
    }

    public static func generateRuleId() -> String {
        let token = UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(12).lowercased()
        return "rule-\(token)"
    }

    public func validate(allowedProtocols: AllowedProtocols? = nil) -> MappingDraftValidation {
        let trimmedIp = targetIp.trimmingCharacters(in: .whitespacesAndNewlines)
        let ipError: String? = PortGateValidator.isValidIPLiteral(trimmedIp)
            ? nil
            : "请输入合法 IPv4/IPv6 地址（不支持域名）"

        let portError: String? = PortGateValidator.parsePort(targetPortText) != nil
            ? nil
            : "端口须为 1–65535 的整数"

        let protocolError: String?
        if let allowed = allowedProtocols, !allowed.allows(self.protocol) {
            protocolError = "当前标识策略仅允许 \(allowed.displayLabel)"
        } else {
            protocolError = nil
        }

        let remarkError: String? = PortGateValidator.isValidRemark(remark)
            ? nil
            : "备注长度不可超过 255 字符且不能含控制字符"

        return MappingDraftValidation(
            ipError: ipError,
            portError: portError,
            protocolError: protocolError,
            remarkError: remarkError
        )
    }

    public func toRuleInput() -> MappingRuleInput? {
        let trimmedIp = targetIp.trimmingCharacters(in: .whitespacesAndNewlines)
        guard PortGateValidator.isValidLocalRuleId(localRuleId),
              PortGateValidator.isValidIPLiteral(trimmedIp),
              let port = PortGateValidator.parsePort(targetPortText),
              PortGateValidator.isValidRemark(remark)
        else {
            return nil
        }
        let cleanedRemark = remark.trimmingCharacters(in: .whitespacesAndNewlines)
        return MappingRuleInput(
            localRuleId: localRuleId,
            protocol: self.protocol,
            targetIp: trimmedIp,
            targetPort: port,
            remark: cleanedRemark.isEmpty ? nil : cleanedRemark
        )
    }

    public func matchesSnapshotRule(_ snapshot: ClientMappingSnapshot) -> Bool {
        let trimmedIp = targetIp.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedRemark = remark.trimmingCharacters(in: .whitespacesAndNewlines)
        return localRuleId == snapshot.localRuleId
            && self.protocol == snapshot.protocol
            && trimmedIp == snapshot.targetIp
            && PortGateValidator.parsePort(targetPortText) == snapshot.targetPort
            && cleanedRemark == snapshot.remark.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

// MARK: - Duration Presets & Log Filter

public enum DurationPreset: String, CaseIterable, Identifiable, Sendable {
    case minutes30 = "30m"
    case hour1 = "1h"
    case hours2 = "2h"
    case hours4 = "4h"
    case hours8 = "8h"
    case custom = "custom"

    public var id: String { rawValue }

    public var displayLabel: String {
        switch self {
        case .minutes30: return "30 分钟"
        case .hour1: return "1 小时"
        case .hours2: return "2 小时"
        case .hours4: return "4 小时"
        case .hours8: return "8 小时"
        case .custom: return "自定义"
        }
    }

    public var fixedSeconds: UInt64? {
        switch self {
        case .minutes30: return 30 * 60
        case .hour1: return 60 * 60
        case .hours2: return 2 * 60 * 60
        case .hours4: return 4 * 60 * 60
        case .hours8: return 8 * 60 * 60
        case .custom: return nil
        }
    }
}

public enum LogLevelFilter: String, CaseIterable, Identifiable, Sendable {
    case all = "all"
    case info = "info"
    case warn = "warn"
    case error = "error"

    public var id: String { rawValue }

    public var displayLabel: String {
        switch self {
        case .all: return "全部"
        case .info: return "INFO"
        case .warn: return "WARN"
        case .error: return "ERROR"
        }
    }

    public func matches(_ level: LogLevel) -> Bool {
        switch self {
        case .all: return true
        case .info: return level == .info
        case .warn: return level == .warn
        case .error: return level == .error
        }
    }
}

public struct StatusBanner: Identifiable, Equatable, Sendable {
    public enum Kind: Equatable, Sendable {
        case info
        case success
        case warning
        case error
    }

    public let id: UUID
    public let kind: Kind
    public let message: String

    public init(id: UUID = UUID(), kind: Kind, message: String) {
        self.id = id
        self.kind = kind
        self.message = message
    }
}

// MARK: - Formatting Helpers

public enum PortGateFormatter {
    /// Formats a remaining duration as `HH:MM:SS` (or `MM:SS` when under 1 hour).
    public static func formatCountdown(seconds: UInt64) -> String {
        let hours = seconds / 3600
        let minutes = (seconds % 3600) / 60
        let secs = seconds % 60
        if hours > 0 {
            return String(format: "%02llu:%02llu:%02llu", hours, minutes, secs)
        }
        return String(format: "%02llu:%02llu", minutes, secs)
    }

    /// Compact countdown suited for the macOS menu bar status item (e.g. `3h59m`, `14m`, `45s`).
    public static func formatCompactCountdown(seconds: UInt64) -> String {
        if seconds >= 3600 {
            let h = seconds / 3600
            let m = (seconds % 3600) / 60
            return m > 0 ? "\(h)h\(String(format: "%02llu", m))m" : "\(h)h"
        }
        if seconds >= 60 {
            let m = seconds / 60
            let s = seconds % 60
            return m < 15 ? "\(m)m\(String(format: "%02llu", s))s" : "\(m)m"
        }
        return "\(seconds)s"
    }

    /// Human-readable Chinese duration (e.g. `30 分钟`, `2 小时`, `1 小时 30 分钟`).
    public static func formatDurationChinese(seconds: UInt64) -> String {
        if seconds < 60 {
            return "\(seconds) 秒"
        }
        let hours = seconds / 3600
        let minutes = (seconds % 3600) / 60
        if hours > 0 && minutes > 0 {
            return "\(hours) 小时 \(minutes) 分钟"
        }
        if hours > 0 {
            return "\(hours) 小时"
        }
        return "\(minutes) 分钟"
    }

    /// Formats byte counts cleanly (`0 B`, `1.2 KB`, `14.5 MB`, `2.30 GB`).
    public static func formatBytes(_ bytes: UInt64) -> String {
        let value = Double(bytes)
        let kb = 1024.0
        let mb = kb * 1024.0
        let gb = mb * 1024.0
        if value >= gb {
            return String(format: "%.2f GB", value / gb)
        } else if value >= mb {
            return String(format: "%.1f MB", value / mb)
        } else if value >= kb {
            return String(format: "%.1f KB", value / kb)
        }
        return "\(bytes) B"
    }

    /// Formats millisecond UTC timestamps into local `HH:mm:ss.SSS` for diagnostic logs.
    public static func formatLogTimestamp(_ tsMs: UInt64) -> String {
        let date = Date(timeIntervalSince1970: Double(tsMs) / 1000.0)
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "HH:mm:ss.SSS"
        return formatter.string(from: date)
    }

    /// Formats an authoritative expiry timestamp into local time (e.g. `MM-dd HH:mm:ss`).
    public static func formatExpiryTime(_ tsMs: UInt64) -> String {
        let date = Date(timeIntervalSince1970: Double(tsMs) / 1000.0)
        let calendar = Calendar.current
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = calendar.isDateInToday(date) ? "HH:mm:ss" : "MM-dd HH:mm"
        return formatter.string(from: date)
    }

    /// Formats a shareable multi-line public access list for clipboard export.
    public static func formatPublicAccessList(
        identityName: String?,
        mappings: [ClientMappingSnapshot]
    ) -> String {
        let active = mappings.filter { ($0.publicAddr?.isEmpty == false) && $0.status == .listening }
        let items = active.isEmpty ? mappings.filter { $0.publicAddr?.isEmpty == false } : active
        guard !items.isEmpty else { return "" }

        var lines: [String] = []
        if let name = identityName, !name.isEmpty {
            lines.append("# PortGate 公网访问清单（\(name)）")
        }
        for m in items {
            guard let pub = m.publicAddr, !pub.isEmpty else { continue }
            let remarkPart = m.remark.isEmpty ? "" : "  # \(m.remark)"
            lines.append("\(m.protocol.displayLabel)  \(pub)  ->  \(m.formattedTarget)\(remarkPart)")
        }
        return lines.joined(separator: "\n")
    }
}
