import XCTest
@testable import PortGate

@MainActor
private final class MockNotificationDeliverer: NotificationDelivering {
    var authRequests = 0
    var events: [PortGateNotificationEvent] = []

    func requestAuthorizationIfNeeded() {
        authRequests += 1
    }

    func deliver(_ event: PortGateNotificationEvent) {
        events.append(event)
    }
}

private final class MockPortGateBridge: PortGateCoreClient {
    var snapshotToReturn: ClientStateSnapshot = .empty
    var connectCalls: [(remark: String?, durationSec: UInt64, mappings: [MappingRuleInput])] = []
    var syncCalls: [(remark: String?, mappings: [MappingRuleInput])] = []
    var renewCalls: [(extendSec: UInt64, reason: String?)] = []
    var probeCalls: [[MappingRuleInput]?] = []
    var disconnectCalls = 0
    var destroyCalls = 0
    var importPaths: [String] = []
    var exportPaths: [String] = []

    func importBootstrap(filePath: String) throws -> FfiResponse<FfiImportBootstrapData> {
        importPaths.append(filePath)
        let updated = ClientStateSnapshot(
            identity: ClientIdentitySnapshot(
                loaded: true,
                identityId: "id-imported",
                identityName: "Imported-Unit",
                serverAddr: "127.0.0.1:443",
                approvalMode: .auto
            ),
            connection: .empty,
            session: .empty,
            mappings: []
        )
        snapshotToReturn = updated
        return FfiResponse(
            ok: true,
            data: FfiImportBootstrapData(
                identityId: "id-imported",
                identityName: "Imported-Unit",
                serverAddr: "127.0.0.1:443",
                enableQuic: true,
                snapshot: updated
            )
        )
    }

    func connect(
        sessionRemark: String?,
        durationSec: UInt64,
        mappings: [MappingRuleInput]
    ) throws -> FfiResponse<FfiCommandAcceptedData> {
        connectCalls.append((sessionRemark, durationSec, mappings))
        return FfiResponse(ok: true, data: FfiCommandAcceptedData(accepted: true, command: "connect", count: mappings.count))
    }

    func syncMappings(
        sessionRemark: String?,
        mappings: [MappingRuleInput]
    ) throws -> FfiResponse<FfiCommandAcceptedData> {
        syncCalls.append((sessionRemark, mappings))
        return FfiResponse(ok: true, data: FfiCommandAcceptedData(accepted: true, command: "sync_mappings", count: mappings.count))
    }

    func renew(extendSec: UInt64, reason: String?) throws -> FfiResponse<FfiCommandAcceptedData> {
        renewCalls.append((extendSec, reason))
        return FfiResponse(ok: true, data: FfiCommandAcceptedData(accepted: true, command: "renew"))
    }

    func probeTargets(_ targets: [MappingRuleInput]?) throws -> FfiResponse<FfiCommandAcceptedData> {
        probeCalls.append(targets)
        return FfiResponse(ok: true, data: FfiCommandAcceptedData(accepted: true, command: "probe_targets", count: targets?.count))
    }

    func disconnect() throws -> FfiResponse<FfiCommandAcceptedData> {
        disconnectCalls += 1
        return FfiResponse(ok: true, data: FfiCommandAcceptedData(accepted: true, command: "disconnect"))
    }

    func getSnapshot() throws -> FfiResponse<ClientStateSnapshot> {
        FfiResponse(ok: true, data: snapshotToReturn)
    }

    func exportLogs(outputZipPath: String) throws -> FfiResponse<FfiExportLogsData> {
        exportPaths.append(outputZipPath)
        return FfiResponse(
            ok: true,
            data: FfiExportLogsData(outputPath: outputZipPath, fileSize: 2048, logEntriesCount: 15)
        )
    }

    func destroy() {
        destroyCalls += 1
    }
}

@MainActor
final class ViewModelLogicTests: XCTestCase {
    private func loadedIdentitySnapshot(
        phase: ConnectionPhase = .disconnected,
        sessionStatus: SessionStatus? = nil,
        remainingSec: UInt64? = nil,
        expiresAtMs: UInt64? = nil,
        expiringSoon: Bool = false,
        terminateReason: TerminateReason? = nil,
        terminateMsg: String? = nil,
        mappings: [ClientMappingSnapshot] = []
    ) -> ClientStateSnapshot {
        ClientStateSnapshot(
            identity: ClientIdentitySnapshot(
                loaded: true,
                identityId: "id-1",
                identityName: "LineA-Mac",
                serverAddr: "tunnel.local:443",
                approvalMode: .manual,
                quota: IdentityQuota(
                    maxMappingsPerSession: 3,
                    allowedProtocols: .both,
                    maxSingleDurationSec: 14400,
                    maxTotalDurationSec: 28800,
                    bandwidthLimitKbps: 0
                )
            ),
            connection: ClientConnectionSnapshot(
                phase: phase,
                transport: phase == .connected ? .quic : .none,
                rttMs: phase == .connected ? 12 : nil
            ),
            session: ClientSessionSnapshot(
                sessionId: phase == .connected ? "sess-1" : nil,
                sessionRemark: "",
                status: sessionStatus,
                remainingSec: remainingSec,
                expiresAtMs: expiresAtMs,
                terminateReason: terminateReason,
                terminateMsg: terminateMsg,
                expiringSoon: expiringSoon
            ),
            mappings: mappings
        )
    }

    func testDraftEditingValidationAndQuotaEnforcement() {
        let mock = MockPortGateBridge()
        mock.snapshotToReturn = loadedIdentitySnapshot()
        let vm = PortGateViewModel(bridge: mock, notifications: MockNotificationDeliverer())

        vm.addDraftRow()
        XCTAssertEqual(vm.draftRows.count, 1)

        // Invalid hostname & empty port rejected before calling FFI connect
        var badRow = vm.draftRows[0]
        badRow.targetIp = "example.com"
        badRow.targetPortText = "80"
        vm.updateDraftRow(badRow)
        vm.connect()
        XCTAssertEqual(mock.connectCalls.count, 0)
        XCTAssertEqual(vm.statusBanner?.kind, .warning)

        // Valid IP + port passes, but exceeding max_single_duration_sec (8h > 4h) is caught
        badRow.targetIp = "192.168.1.50"
        badRow.targetPortText = "22"
        badRow.remark = "PLC SSH"
        vm.updateDraftRow(badRow)
        vm.selectedPreset = .hours8
        vm.connect()
        XCTAssertEqual(mock.connectCalls.count, 0)

        // Valid 2h connects cleanly
        vm.selectedPreset = .hours2
        vm.updateSessionRemark("Field MacBook")
        vm.connect()
        XCTAssertEqual(mock.connectCalls.count, 1)
        XCTAssertEqual(mock.connectCalls[0].durationSec, 7200)
        XCTAssertEqual(mock.connectCalls[0].remark, "Field MacBook")
        XCTAssertEqual(mock.connectCalls[0].mappings.count, 1)
        XCTAssertEqual(mock.connectCalls[0].mappings[0].targetIp, "192.168.1.50")
        XCTAssertEqual(mock.connectCalls[0].mappings[0].targetPort, 22)
    }

    func testExpiringSoonAndApprovalLifecycleNotifications() {
        let mock = MockPortGateBridge()
        let notifier = MockNotificationDeliverer()
        mock.snapshotToReturn = loadedIdentitySnapshot(
            phase: .connected,
            sessionStatus: .pendingApproval
        )
        let vm = PortGateViewModel(bridge: mock, notifications: notifier)

        // 1. Approval transitions pending_approval -> active
        vm.applySnapshot(
            loadedIdentitySnapshot(
                phase: .connected,
                sessionStatus: .active,
                remainingSec: 1200,
                expiresAtMs: 1_767_001_200_000,
                expiringSoon: false
            )
        )
        XCTAssertEqual(notifier.events.last?.kind, .approvalApproved)

        // 2. Expiring soon transitions false -> true (<= 15m)
        vm.applySnapshot(
            loadedIdentitySnapshot(
                phase: .connected,
                sessionStatus: .active,
                remainingSec: 840,
                expiresAtMs: 1_767_001_200_000,
                expiringSoon: true
            )
        )
        XCTAssertEqual(notifier.events.count, 2)
        XCTAssertEqual(notifier.events.last?.kind, .expiringSoon)

        // Staying expiringSoon == true on subsequent 1s ticks must NOT spam duplicate notifications
        vm.applySnapshot(
            loadedIdentitySnapshot(
                phase: .connected,
                sessionStatus: .active,
                remainingSec: 839,
                expiresAtMs: 1_767_001_200_000,
                expiringSoon: true
            )
        )
        XCTAssertEqual(notifier.events.count, 2)

        // 3. Renewal approved extends expiresAtMs and resets expiringSoon
        vm.applySnapshot(
            loadedIdentitySnapshot(
                phase: .connected,
                sessionStatus: .pendingRenewal,
                remainingSec: 830,
                expiresAtMs: 1_767_001_200_000,
                expiringSoon: true
            )
        )
        vm.applySnapshot(
            loadedIdentitySnapshot(
                phase: .connected,
                sessionStatus: .active,
                remainingSec: 4430,
                expiresAtMs: 1_767_004_800_000,
                expiringSoon: false
            )
        )
        XCTAssertEqual(notifier.events.count, 3)
        XCTAssertEqual(notifier.events.last?.kind, .approvalApproved)

        // 4. Forced disconnect triggers sessionTerminated notification
        vm.applySnapshot(
            loadedIdentitySnapshot(
                phase: .terminated,
                sessionStatus: .forceClosed,
                terminateReason: .adminForceClose,
                terminateMsg: "维护窗口结束"
            )
        )
        XCTAssertEqual(notifier.events.count, 4)
        XCTAssertEqual(notifier.events.last?.kind, .sessionTerminated)
        XCTAssertTrue(notifier.events.last?.body.contains("维护窗口结束") == true)
    }

    func testCopyAllPublicAddressesAndIncrementalSyncAndShutdown() {
        let mock = MockPortGateBridge()
        var copiedText = ""
        mock.snapshotToReturn = loadedIdentitySnapshot(
            phase: .connected,
            sessionStatus: .active,
            remainingSec: 3600,
            mappings: [
                ClientMappingSnapshot(
                    localRuleId: "r-ssh",
                    protocol: .tcp,
                    targetIp: "192.168.1.50",
                    targetPort: 22,
                    remark: "SSH",
                    publicAddr: "203.0.113.2:20105",
                    status: .listening
                )
            ]
        )
        let vm = PortGateViewModel(
            bridge: mock,
            notifications: MockNotificationDeliverer(),
            clipboardWriter: { copiedText = $0 }
        )

        XCTAssertEqual(vm.draftRows.count, 1)
        XCTAssertTrue(vm.copyAllPublicAddresses())
        XCTAssertTrue(copiedText.contains("203.0.113.2:20105"))

        // Add second row and hot-apply changes
        vm.addDraftRow()
        var second = vm.draftRows[1]
        second.targetIp = "192.168.1.51"
        second.targetPortText = "502"
        second.remark = "Modbus"
        vm.updateDraftRow(second)
        XCTAssertTrue(vm.hasUnsavedDraftChanges)

        vm.applyMappingChanges()
        XCTAssertEqual(mock.syncCalls.count, 1)
        XCTAssertEqual(mock.syncCalls[0].mappings.count, 2)
        XCTAssertFalse(vm.hasUnsavedDraftChanges)

        // Renew and shutdown idempotency
        vm.renewSession(extendSec: 3600, reason: "继续调试")
        XCTAssertEqual(mock.renewCalls.count, 1)
        XCTAssertEqual(mock.renewCalls[0].extendSec, 3600)

        vm.shutdown()
        vm.shutdown()
        XCTAssertEqual(mock.destroyCalls, 1)
    }

    func testLogFilteringAndSearch() {
        let mock = MockPortGateBridge()
        let vm = PortGateViewModel(bridge: mock, notifications: MockNotificationDeliverer())

        vm.appendLog(LogEvent(tsMs: 1, level: .info, module: "engine", message: "connected via QUIC"))
        vm.appendLog(LogEvent(tsMs: 2, level: .warn, module: "probe", message: "target timeout"))
        vm.appendLog(LogEvent(tsMs: 3, level: .error, module: "ffi", message: "sync rejected"))

        XCTAssertEqual(vm.filteredLogs.count, 3)
        XCTAssertEqual(vm.warnLogCount, 1)
        XCTAssertEqual(vm.errorLogCount, 1)

        vm.logLevelFilter = .warn
        XCTAssertEqual(vm.filteredLogs.count, 1)
        XCTAssertEqual(vm.filteredLogs[0].module, "probe")

        vm.logLevelFilter = .all
        vm.logSearchText = "quic"
        XCTAssertEqual(vm.filteredLogs.count, 1)
        XCTAssertEqual(vm.filteredLogs[0].module, "engine")

        vm.clearDisplayedLogs()
        XCTAssertTrue(vm.logs.isEmpty)
    }
}
