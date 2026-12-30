import AppKit
import Foundation
import SwiftUI

public struct DraftValidationError: LocalizedError, Equatable, Sendable {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var errorDescription: String? { message }
}

@MainActor
public final class PortGateViewModel: ObservableObject {
    public static let maxRetainedLogs = 2000

    // MARK: - Published Authoritative & UI State

    @Published public private(set) var snapshot: ClientStateSnapshot = .empty
    @Published public var draftRows: [MappingDraftRow] = []
    @Published public var sessionRemark: String = ""
    @Published public var selectedPreset: DurationPreset = .hours4
    @Published public var customDurationMinutesText: String = "90"
    @Published public var renewCustomMinutesText: String = "60"
    @Published public var renewReason: String = ""

    @Published public private(set) var logs: [LogEvent] = []
    @Published public var logLevelFilter: LogLevelFilter = .all
    @Published public var logSearchText: String = ""
    @Published public var isLogPanelExpanded: Bool = false

    @Published public var statusBanner: StatusBanner?
    @Published public private(set) var hasUnsavedDraftChanges: Bool = false
    @Published public private(set) var initializationError: String?

    // Tracks denominator for progress bar visualization (updated on connect & renewal)
    @Published public private(set) var progressBaselineSec: UInt64 = 4 * 3600

    private var bridge: (any PortGateCoreClient)?
    private let notifications: any NotificationDelivering
    private let clipboardWriter: (String) -> Void
    private var hasUserEditedRemark = false
    private var hasSeededInitialDrafts = false
    private var isShutDown = false

    // MARK: - Initializers

    public init(
        configDir: String? = nil,
        bootstrapHintDir: String? = nil,
        notifications: (any NotificationDelivering)? = nil,
        clipboardWriter: ((String) -> Void)? = nil
    ) {
        self.notifications = notifications ?? SystemNotificationManager()
        self.clipboardWriter = clipboardWriter ?? Self.systemClipboardWrite

        do {
            let liveBridge = try PortGateFFIBridge(
                configDir: configDir,
                bootstrapHintDir: bootstrapHintDir,
                onSnapshot: { [weak self] newSnapshot in
                    Task { @MainActor [weak self] in
                        self?.applySnapshot(newSnapshot)
                    }
                },
                onLog: { [weak self] event in
                    Task { @MainActor [weak self] in
                        self?.appendLog(event)
                    }
                }
            )
            self.bridge = liveBridge
            if let resp = try? liveBridge.getSnapshot(), resp.ok, let initial = resp.data {
                applySnapshot(initial, emitNotifications: false)
            }
        } catch {
            self.initializationError = error.localizedDescription
            self.statusBanner = StatusBanner(kind: .error, message: error.localizedDescription)
        }
    }

    public init(
        bridge: any PortGateCoreClient,
        notifications: (any NotificationDelivering)? = nil,
        clipboardWriter: ((String) -> Void)? = nil
    ) {
        self.bridge = bridge
        self.notifications = notifications ?? SystemNotificationManager()
        self.clipboardWriter = clipboardWriter ?? Self.systemClipboardWrite

        if let resp = try? bridge.getSnapshot(), resp.ok, let initial = resp.data {
            applySnapshot(initial, emitNotifications: false)
        }
    }

    private static func systemClipboardWrite(_ text: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
    }

    // MARK: - Derived Properties

    public var isIdentityLoaded: Bool {
        snapshot.identity.loaded
    }

    public var isConnecting: Bool {
        snapshot.connection.phase == .connecting
    }

    public var isConnected: Bool {
        snapshot.connection.phase == .connected
    }

    public var isReconnecting: Bool {
        snapshot.connection.phase == .reconnecting
    }

    public var isSessionLive: Bool {
        isConnected || isReconnecting
    }

    public var isTerminatedOrEnded: Bool {
        if snapshot.connection.phase == .terminated {
            return true
        }
        guard let status = snapshot.session.status else { return false }
        return status == .expired || status == .rejected || status == .forceClosed
    }

    public var canConnect: Bool {
        isIdentityLoaded && !isSessionLive && !isConnecting && initializationError == nil
    }

    public var canDisconnect: Bool {
        isSessionLive || isConnecting
    }

    public var canApplyMappingChanges: Bool {
        guard isConnected else { return false }
        switch snapshot.session.status {
        case .active, .pendingRenewal, .pendingApproval:
            return true
        default:
            return false
        }
    }

    public var canRenew: Bool {
        guard isConnected else { return false }
        return snapshot.session.status == .active || snapshot.session.status == .pendingRenewal
    }

    public var canReactivate: Bool {
        guard isIdentityLoaded && !isSessionLive && !isConnecting else { return false }
        if snapshot.session.terminateReason?.requiresNewBootstrap == true {
            return false
        }
        guard let status = snapshot.session.status else { return false }
        return status == .expired || status == .rejected || status == .closed || status == .forceClosed
    }

    public var selectedDurationSeconds: UInt64? {
        if let fixed = selectedPreset.fixedSeconds {
            return fixed
        }
        let trimmed = customDurationMinutesText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let minutes = UInt64(trimmed), minutes > 0 else { return nil }
        return minutes * 60
    }

    public var renewCustomSeconds: UInt64? {
        let trimmed = renewCustomMinutesText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let minutes = UInt64(trimmed), minutes > 0 else { return nil }
        return minutes * 60
    }

    public var remainingProgressFraction: Double {
        guard let remaining = snapshot.session.remainingSec else { return 0 }
        let baseline = max(progressBaselineSec, remaining, 1)
        return min(1.0, max(0.0, Double(remaining) / Double(baseline)))
    }

    public var publicMappings: [ClientMappingSnapshot] {
        snapshot.mappings.filter { ($0.publicAddr?.isEmpty == false) }
    }

    public var listeningPublicMappings: [ClientMappingSnapshot] {
        snapshot.mappings.filter { ($0.publicAddr?.isEmpty == false) && $0.status == .listening }
    }

    public var filteredLogs: [LogEvent] {
        let query = logSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return logs.filter { event in
            guard logLevelFilter.matches(event.level) else { return false }
            if query.isEmpty { return true }
            return event.module.lowercased().contains(query)
                || event.message.lowercased().contains(query)
        }
    }

    public var errorLogCount: Int {
        logs.reduce(0) { $0 + ($1.level == .error ? 1 : 0) }
    }

    public var warnLogCount: Int {
        logs.reduce(0) { $0 + ($1.level == .warn ? 1 : 0) }
    }

    public func mappingSnapshot(for localRuleId: String) -> ClientMappingSnapshot? {
        snapshot.mappings.first { $0.localRuleId == localRuleId }
    }

    /// Returns effective probe health for a row, prioritizing authoritative Rust core snapshot.
    public func effectiveProbeDisplay(
        for row: MappingDraftRow
    ) -> (health: TargetHealth, rttMs: UInt64?, error: String?) {
        if let snap = mappingSnapshot(for: row.localRuleId),
           snap.protocol == row.protocol,
           snap.targetIp == row.targetIp.trimmingCharacters(in: .whitespacesAndNewlines),
           PortGateValidator.parsePort(row.targetPortText) == snap.targetPort
        {
            return (snap.targetHealth, snap.probeRttMs, snap.probeError)
        }
        if let localHealth = row.localProbeHealth {
            return (localHealth, row.localProbeRttMs, row.localProbeError)
        }
        return (.unknown, nil, nil)
    }

    // MARK: - Snapshot & Log Ingestion

    public func applySnapshot(
        _ newSnapshot: ClientStateSnapshot,
        emitNotifications: Bool = true
    ) {
        let previous = self.snapshot
        self.snapshot = newSnapshot

        // Keep progress bar baseline accurate (expands automatically when renewed)
        if let remaining = newSnapshot.session.remainingSec, remaining > progressBaselineSec {
            progressBaselineSec = remaining
        }

        // Sync session remark if user hasn't typed a custom unsaved edit
        if !hasUserEditedRemark && !newSnapshot.session.sessionRemark.isEmpty {
            sessionRemark = newSnapshot.session.sessionRemark
        }

        reconcileDrafts(with: newSnapshot)

        if emitNotifications {
            dispatchLifecycleNotifications(previous: previous, current: newSnapshot)
        }
    }

    public func appendLog(_ event: LogEvent) {
        logs.append(event)
        if logs.count > Self.maxRetainedLogs {
            logs.removeFirst(logs.count - Self.maxRetainedLogs)
        }
        if !isIdentityLoaded,
           statusBanner == nil,
           event.module == "config",
           event.level == .warn,
           event.message.lowercased().contains("permission denied")
        {
            statusBanner = StatusBanner(
                kind: .warning,
                message: "系统拒绝了同级目录的自动读取权限，请允许访问下载目录，或手动点击「导入标识」/拖入 portgate-bootstrap.json"
            )
        }
    }

    public func clearDisplayedLogs() {
        logs.removeAll(keepingCapacity: true)
    }

    public func dismissBanner() {
        statusBanner = nil
    }

    // MARK: - Draft Row Management

    public func addDraftRow() {
        let defaultProto: MappingProtocol =
            snapshot.identity.quota?.allowedProtocols == .udp ? .udp : .tcp
        let row = MappingDraftRow(
            protocol: defaultProto,
            targetIp: "127.0.0.1",
            targetPortText: "",
            remark: ""
        )
        draftRows.append(row)
        hasSeededInitialDrafts = true
        recomputeUnsavedDraftState()
    }

    public func removeDraftRow(id: UUID) {
        draftRows.removeAll { $0.id == id }
        recomputeUnsavedDraftState()
    }

    public func updateDraftRow(_ updated: MappingDraftRow) {
        guard let idx = draftRows.firstIndex(where: { $0.id == updated.id }) else { return }
        var row = updated
        let old = draftRows[idx]
        if old.protocol != row.protocol
            || old.targetIp != row.targetIp
            || old.targetPortText != row.targetPortText
        {
            row.localProbeHealth = nil
            row.localProbeRttMs = nil
            row.localProbeError = nil
        }
        draftRows[idx] = row
        recomputeUnsavedDraftState()
    }

    public func updateSessionRemark(_ newRemark: String) {
        sessionRemark = newRemark
        hasUserEditedRemark = true
        recomputeUnsavedDraftState()
    }

    public func discardDraftChanges() {
        draftRows = snapshot.mappings.map { snap in
            let existingId = draftRows.first(where: { $0.localRuleId == snap.localRuleId })?.id ?? UUID()
            return MappingDraftRow(from: snap, id: existingId)
        }
        sessionRemark = snapshot.session.sessionRemark
        hasUserEditedRemark = false
        hasUnsavedDraftChanges = false
    }

    public func validateAllDrafts() -> Result<[MappingRuleInput], DraftValidationError> {
        if !PortGateValidator.isValidSessionRemark(sessionRemark) {
            return .failure(DraftValidationError("会话备注长度不能超过 128 个字符，且不能包含控制字符"))
        }

        let quota = snapshot.identity.quota
        if let maxMappings = quota?.maxMappingsPerSession, draftRows.count > Int(maxMappings) {
            return .failure(DraftValidationError("映射条数（\(draftRows.count)）超出标识单会话配额上限（\(maxMappings) 条）"))
        }

        var rules: [MappingRuleInput] = []
        var seenIds = Set<String>()
        for (idx, row) in draftRows.enumerated() {
            let validation = row.validate(allowedProtocols: quota?.allowedProtocols)
            if let error = validation.firstError {
                return .failure(DraftValidationError("第 \(idx + 1) 条映射无效：\(error)"))
            }
            guard let rule = row.toRuleInput() else {
                return .failure(DraftValidationError("第 \(idx + 1) 条映射参数无效，请检查 IP 和端口"))
            }
            if !seenIds.insert(rule.localRuleId).inserted {
                return .failure(DraftValidationError("存在重复的规则 ID：\(rule.localRuleId)"))
            }
            rules.append(rule)
        }
        return .success(rules)
    }

    // MARK: - Core Operations

    public func importBootstrap(from url: URL) {
        guard let bridge else {
            statusBanner = StatusBanner(kind: .error, message: "核心引擎尚未就绪")
            return
        }

        let hasSecurityScope = url.startAccessingSecurityScopedResource()
        defer {
            if hasSecurityScope {
                url.stopAccessingSecurityScopedResource()
            }
        }

        do {
            let resp = try bridge.importBootstrap(filePath: url.path)
            if resp.ok, let data = resp.data {
                hasUserEditedRemark = false
                hasUnsavedDraftChanges = false
                applySnapshot(data.snapshot, emitNotifications: false)
                statusBanner = StatusBanner(
                    kind: .success,
                    message: "已导入标识「\(data.identityName)」（服务端 \(data.serverAddr)）"
                )
            } else {
                statusBanner = StatusBanner(
                    kind: .error,
                    message: formatFfiError(code: resp.code, message: resp.message, fallback: "导入引导配置失败")
                )
            }
        } catch {
            statusBanner = StatusBanner(kind: .error, message: "导入失败：\(error.localizedDescription)")
        }
    }

    public func connect() {
        guard let bridge else {
            statusBanner = StatusBanner(kind: .error, message: "核心引擎尚未就绪")
            return
        }
        guard isIdentityLoaded else {
            statusBanner = StatusBanner(kind: .warning, message: "请先导入 portgate-bootstrap.json 标识配置")
            return
        }
        guard let durationSec = selectedDurationSeconds, durationSec > 0 else {
            statusBanner = StatusBanner(kind: .warning, message: "请输入大于 0 的自定义会话时长（分钟）")
            return
        }
        if let maxSingle = snapshot.identity.quota?.maxSingleDurationSec, durationSec > maxSingle {
            statusBanner = StatusBanner(
                kind: .warning,
                message: "所选时长超过标识单次上限（\(PortGateFormatter.formatDurationChinese(seconds: maxSingle))）"
            )
            return
        }

        let validatedRules: [MappingRuleInput]
        switch validateAllDrafts() {
        case .success(let rules):
            validatedRules = rules
        case .failure(let err):
            statusBanner = StatusBanner(kind: .warning, message: err.message)
            return
        }

        notifications.requestAuthorizationIfNeeded()

        let cleanedRemark = sessionRemark.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            let resp = try bridge.connect(
                sessionRemark: cleanedRemark.isEmpty ? nil : cleanedRemark,
                durationSec: durationSec,
                mappings: validatedRules
            )
            if resp.ok {
                progressBaselineSec = durationSec
                hasUnsavedDraftChanges = false
                hasUserEditedRemark = false
                statusBanner = StatusBanner(
                    kind: .info,
                    message: "正在连接隧道服务端（申请时长 \(PortGateFormatter.formatDurationChinese(seconds: durationSec))）…"
                )
            } else {
                statusBanner = StatusBanner(
                    kind: .error,
                    message: formatFfiError(code: resp.code, message: resp.message, fallback: "发起连接失败")
                )
            }
        } catch {
            statusBanner = StatusBanner(kind: .error, message: "连接失败：\(error.localizedDescription)")
        }
    }

    public func disconnect() {
        guard let bridge else { return }
        do {
            let resp = try bridge.disconnect()
            if resp.ok {
                statusBanner = StatusBanner(kind: .info, message: "正在优雅断开会话并释放公网端口…")
            } else {
                statusBanner = StatusBanner(
                    kind: .error,
                    message: formatFfiError(code: resp.code, message: resp.message, fallback: "断开会话失败")
                )
            }
        } catch {
            statusBanner = StatusBanner(kind: .error, message: "断开失败：\(error.localizedDescription)")
        }
    }

    public func reactivateSession() {
        connect()
    }

    public func applyMappingChanges() {
        guard let bridge else { return }
        guard canApplyMappingChanges else {
            statusBanner = StatusBanner(kind: .warning, message: "当前未连接，请先连接隧道后再应用增量变更")
            return
        }

        let validatedRules: [MappingRuleInput]
        switch validateAllDrafts() {
        case .success(let rules):
            validatedRules = rules
        case .failure(let err):
            statusBanner = StatusBanner(kind: .warning, message: err.message)
            return
        }

        let cleanedRemark = sessionRemark.trimmingCharacters(in: .whitespacesAndNewlines)
        let remarkParam: String? = hasUserEditedRemark ? cleanedRemark : nil

        do {
            let resp = try bridge.syncMappings(sessionRemark: remarkParam, mappings: validatedRules)
            if resp.ok {
                hasUnsavedDraftChanges = false
                hasUserEditedRemark = false
                statusBanner = StatusBanner(
                    kind: .success,
                    message: "已提交增量热更新（共 \(validatedRules.count) 条映射），未变更隧道不受影响"
                )
            } else {
                statusBanner = StatusBanner(
                    kind: .error,
                    message: formatFfiError(code: resp.code, message: resp.message, fallback: "提交映射变更失败")
                )
            }
        } catch {
            statusBanner = StatusBanner(kind: .error, message: "热更新失败：\(error.localizedDescription)")
        }
    }

    public func renewSession(extendSec: UInt64, reason: String? = nil) {
        guard let bridge else { return }
        guard canRenew else {
            statusBanner = StatusBanner(kind: .warning, message: "当前会话不在活跃状态，无法发起续期")
            return
        }
        guard extendSec > 0 else {
            statusBanner = StatusBanner(kind: .warning, message: "续期时长必须大于 0")
            return
        }
        if let maxSingle = snapshot.identity.quota?.maxSingleDurationSec, extendSec > maxSingle {
            statusBanner = StatusBanner(
                kind: .warning,
                message: "续期时长超出单次上限（\(PortGateFormatter.formatDurationChinese(seconds: maxSingle))）"
            )
            return
        }

        let trimmedReason = reason?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let trimmedReason, !PortGateValidator.isValidRemark(trimmedReason) {
            statusBanner = StatusBanner(kind: .warning, message: "续期说明长度不可超过 255 字符")
            return
        }

        do {
            let resp = try bridge.renew(
                extendSec: extendSec,
                reason: (trimmedReason?.isEmpty == false) ? trimmedReason : nil
            )
            if resp.ok {
                let durText = PortGateFormatter.formatDurationChinese(seconds: extendSec)
                statusBanner = StatusBanner(
                    kind: .info,
                    message: snapshot.identity.approvalMode == .manual
                        ? "已提交续期申请（+\(durText)），等待管理员审批…"
                        : "已发起续期请求（+\(durText)）…"
                )
                renewReason = ""
            } else {
                statusBanner = StatusBanner(
                    kind: .error,
                    message: formatFfiError(code: resp.code, message: resp.message, fallback: "续期请求失败")
                )
            }
        } catch {
            statusBanner = StatusBanner(kind: .error, message: "续期失败：\(error.localizedDescription)")
        }
    }

    public func probeRow(id: UUID) {
        guard let idx = draftRows.firstIndex(where: { $0.id == id }) else { return }
        let row = draftRows[idx]
        let validation = row.validate(allowedProtocols: nil)
        if let err = validation.firstError {
            statusBanner = StatusBanner(kind: .warning, message: "无法预检：\(err)")
            return
        }
        guard let rule = row.toRuleInput() else { return }
        submitProbe(rules: [rule])
    }

    public func probeAllRows() {
        guard !draftRows.isEmpty else {
            statusBanner = StatusBanner(kind: .info, message: "当前没有可预检的内网目标，请先新增映射")
            return
        }
        var validRules: [MappingRuleInput] = []
        for (idx, row) in draftRows.enumerated() {
            let validation = row.validate(allowedProtocols: nil)
            if let err = validation.firstError {
                statusBanner = StatusBanner(kind: .warning, message: "第 \(idx + 1) 条映射无法预检：\(err)")
                return
            }
            if let rule = row.toRuleInput() {
                validRules.append(rule)
            }
        }
        submitProbe(rules: validRules)
    }

    private func submitProbe(rules: [MappingRuleInput]) {
        guard let bridge else { return }
        let targetIds = Set(rules.map(\.localRuleId))
        for i in draftRows.indices where targetIds.contains(draftRows[i].localRuleId) {
            draftRows[i].isProbing = true
        }

        do {
            let resp = try bridge.probeTargets(rules)
            if !resp.ok {
                for i in draftRows.indices where targetIds.contains(draftRows[i].localRuleId) {
                    draftRows[i].isProbing = false
                }
                statusBanner = StatusBanner(
                    kind: .error,
                    message: formatFfiError(code: resp.code, message: resp.message, fallback: "目标预检提交失败")
                )
                return
            }
        } catch {
            for i in draftRows.indices where targetIds.contains(draftRows[i].localRuleId) {
                draftRows[i].isProbing = false
            }
            statusBanner = StatusBanner(kind: .error, message: "目标预检失败：\(error.localizedDescription)")
            return
        }

        // For unsaved local draft rows not yet mirrored in `snapshot.mappings`, run a parallel
        // lightweight POSIX probe so operators see immediate reachability & RTT before connecting.
        let trackedIds = Set(snapshot.mappings.map(\.localRuleId))
        let untrackedRules = rules.filter { !trackedIds.contains($0.localRuleId) }
        if !untrackedRules.isEmpty {
            Task { @MainActor [weak self] in
                for rule in untrackedRules {
                    let outcome = await LocalTargetProber.probe(target: rule)
                    guard let self else { return }
                    if let idx = self.draftRows.firstIndex(where: { $0.localRuleId == outcome.localRuleId }) {
                        self.draftRows[idx].localProbeHealth = outcome.reachable ? .ok : .unreachable
                        self.draftRows[idx].localProbeRttMs = outcome.rttMs
                        self.draftRows[idx].localProbeError = outcome.errorMessage
                        self.draftRows[idx].isProbing = false
                    }
                }
            }
        }
    }

    public func copyPublicAddress(_ address: String) {
        clipboardWriter(address)
        statusBanner = StatusBanner(kind: .success, message: "已复制公网地址：\(address)")
    }

    @discardableResult
    public func copyAllPublicAddresses() -> Bool {
        let text = PortGateFormatter.formatPublicAccessList(
            identityName: snapshot.identity.identityName,
            mappings: snapshot.mappings
        )
        guard !text.isEmpty else {
            statusBanner = StatusBanner(kind: .info, message: "暂无已分配的公网访问地址可复制")
            return false
        }
        clipboardWriter(text)
        let count = listeningPublicMappings.isEmpty ? publicMappings.count : listeningPublicMappings.count
        statusBanner = StatusBanner(kind: .success, message: "已复制全部 \(count) 条公网访问清单")
        return true
    }

    @discardableResult
    public func exportDiagnosticLogs(to url: URL) -> Bool {
        guard let bridge else {
            statusBanner = StatusBanner(kind: .error, message: "核心引擎尚未就绪")
            return false
        }
        let hasSecurityScope = url.startAccessingSecurityScopedResource()
        defer {
            if hasSecurityScope {
                url.stopAccessingSecurityScopedResource()
            }
        }

        do {
            let resp = try bridge.exportLogs(outputZipPath: url.path)
            if resp.ok, let data = resp.data {
                statusBanner = StatusBanner(
                    kind: .success,
                    message: "已导出诊断日志（\(data.logEntriesCount) 条，\(PortGateFormatter.formatBytes(data.fileSize))）"
                )
                return true
            } else {
                statusBanner = StatusBanner(
                    kind: .error,
                    message: formatFfiError(code: resp.code, message: resp.message, fallback: "导出诊断日志失败")
                )
                return false
            }
        } catch {
            statusBanner = StatusBanner(kind: .error, message: "导出失败：\(error.localizedDescription)")
            return false
        }
    }

    public func shutdown() {
        guard !isShutDown else { return }
        isShutDown = true
        bridge?.destroy()
        bridge = nil
    }

    // MARK: - Internal Reconciliation & Notification Logic

    private func reconcileDrafts(with newSnapshot: ClientStateSnapshot) {
        // Clear probing spinners for any mappings reflected in the updated snapshot
        let snapshotById = Dictionary(
            uniqueKeysWithValues: newSnapshot.mappings.map { ($0.localRuleId, $0) }
        )
        for i in draftRows.indices {
            if let snap = snapshotById[draftRows[i].localRuleId],
               snap.targetHealth != .unknown || snap.probeRttMs != nil || snap.probeError != nil
            {
                draftRows[i].isProbing = false
            }
        }

        if !hasSeededInitialDrafts && !newSnapshot.mappings.isEmpty {
            draftRows = newSnapshot.mappings.map { MappingDraftRow(from: $0) }
            hasSeededInitialDrafts = true
            hasUnsavedDraftChanges = false
            return
        }

        if !hasUnsavedDraftChanges && !newSnapshot.mappings.isEmpty {
            let existingRowIds = Dictionary(
                uniqueKeysWithValues: draftRows.map { ($0.localRuleId, $0.id) }
            )
            draftRows = newSnapshot.mappings.map { snap in
                MappingDraftRow(from: snap, id: existingRowIds[snap.localRuleId] ?? UUID())
            }
            hasSeededInitialDrafts = true
        } else if !hasUnsavedDraftChanges && newSnapshot.mappings.isEmpty && isConnected {
            draftRows = []
        } else {
            recomputeUnsavedDraftState()
        }
    }

    private func recomputeUnsavedDraftState() {
        let remarkDiffers = hasUserEditedRemark
            && sessionRemark.trimmingCharacters(in: .whitespacesAndNewlines)
                != snapshot.session.sessionRemark.trimmingCharacters(in: .whitespacesAndNewlines)

        if remarkDiffers || draftRows.count != snapshot.mappings.count {
            hasUnsavedDraftChanges = true
            return
        }
        for (draft, snap) in zip(draftRows, snapshot.mappings) {
            if !draft.matchesSnapshotRule(snap) {
                hasUnsavedDraftChanges = true
                return
            }
        }
        hasUnsavedDraftChanges = false
    }

    private func dispatchLifecycleNotifications(
        previous: ClientStateSnapshot,
        current: ClientStateSnapshot
    ) {
        let identityLabel = current.identity.identityName ?? "PortGate"

        // 1. Expiring soon transition: false -> true (<= 15 minutes remaining)
        if !previous.session.expiringSoon && current.session.expiringSoon {
            let remainSec = current.session.remainingSec ?? 0
            let mins = max(1, (remainSec + 59) / 60)
            notifications.deliver(
                PortGateNotificationEvent(
                    kind: .expiringSoon,
                    title: "PortGate 会话即将到期",
                    body: "标识「\(identityLabel)」剩余约 \(mins) 分钟，请及时续期以免隧道中断。"
                )
            )
        }

        // 2. Approval approved / rejected transitions
        if previous.session.status == .pendingApproval && current.session.status == .active {
            notifications.deliver(
                PortGateNotificationEvent(
                    kind: .approvalApproved,
                    title: "PortGate 审批已通过",
                    body: "标识「\(identityLabel)」的新会话已批准，公网映射端口已分配并生效。"
                )
            )
        } else if previous.session.status == .pendingRenewal && current.session.status == .active {
            let oldExp = previous.session.expiresAtMs ?? 0
            let newExp = current.session.expiresAtMs ?? 0
            if newExp > oldExp {
                let expiryStr = PortGateFormatter.formatExpiryTime(newExp)
                notifications.deliver(
                    PortGateNotificationEvent(
                        kind: .approvalApproved,
                        title: "PortGate 续期已通过",
                        body: "标识「\(identityLabel)」会话有效期已延长至 \(expiryStr)。"
                    )
                )
            } else {
                notifications.deliver(
                    PortGateNotificationEvent(
                        kind: .approvalRejected,
                        title: "PortGate 续期被拒绝",
                        body: "标识「\(identityLabel)」的续期申请未获批准，维持原到期时间。"
                    )
                )
            }
        } else if previous.session.pendingApproval?.requestType == .mappingDelta,
                  current.session.pendingApproval == nil,
                  current.session.status == .active
        {
            let newlyRejected = current.mappings.first { m in
                m.status == .rejected
                    && previous.mappings.first(where: { $0.localRuleId == m.localRuleId })?.status != .rejected
            }
            if let rejected = newlyRejected {
                let note = rejected.decisionNote?.isEmpty == false ? "：\(rejected.decisionNote!)" : ""
                notifications.deliver(
                    PortGateNotificationEvent(
                        kind: .approvalRejected,
                        title: "PortGate 映射变更被拒绝",
                        body: "规则 \(rejected.formattedTarget) 未获批准\(note)。"
                    )
                )
            } else {
                notifications.deliver(
                    PortGateNotificationEvent(
                        kind: .approvalApproved,
                        title: "PortGate 映射变更已批准",
                        body: "标识「\(identityLabel)」的新增或变更映射已增量生效。"
                    )
                )
            }
        }

        // 3. Session rejected
        if previous.session.status != .rejected && current.session.status == .rejected {
            let reason = current.session.terminateMsg?.isEmpty == false
                ? current.session.terminateMsg!
                : "管理员拒绝了本次会话申请。"
            notifications.deliver(
                PortGateNotificationEvent(
                    kind: .approvalRejected,
                    title: "PortGate 会话审批被拒绝",
                    body: "标识「\(identityLabel)」：\(reason)"
                )
            )
            return
        }

        // 4. Forced disconnect / expiration / credential rotation / disabled
        let transitionedToTerminated = previous.connection.phase != .terminated
            && current.connection.phase == .terminated
        let transitionedToForceClosed = previous.session.status != .forceClosed
            && current.session.status == .forceClosed
        let transitionedToExpired = previous.session.status != .expired
            && current.session.status == .expired

        if transitionedToTerminated || transitionedToForceClosed || transitionedToExpired {
            if current.session.terminateReason == .clientClosed {
                return
            }
            let title: String
            if current.session.terminateReason == .expired || current.session.status == .expired {
                title = "PortGate 会话已到期"
            } else {
                title = "PortGate 会话已被断开"
            }
            let reasonLabel = current.session.terminateReason?.displayLabel
                ?? current.session.status?.displayLabel
                ?? "连接已终止"
            let detail = current.session.terminateMsg?.isEmpty == false
                ? current.session.terminateMsg!
                : reasonLabel
            notifications.deliver(
                PortGateNotificationEvent(
                    kind: .sessionTerminated,
                    title: title,
                    body: "标识「\(identityLabel)」：\(detail)"
                )
            )
        }
    }

    private func formatFfiError(
        code: PortGateErrorCode?,
        message: String,
        fallback: String
    ) -> String {
        let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            return trimmed
        }
        if let code {
            return code.localizedGuidance
        }
        return fallback
    }
}
