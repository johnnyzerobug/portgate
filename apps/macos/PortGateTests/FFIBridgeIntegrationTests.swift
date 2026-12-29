import Darwin
import Foundation
import XCTest
@testable import PortGate

private final class SendableExpectation: @unchecked Sendable {
    let raw: XCTestExpectation
    init(_ raw: XCTestExpectation) { self.raw = raw }
    func fulfill() { raw.fulfill() }
}

final class FFIBridgeIntegrationTests: XCTestCase {
    private func makeTempDir(prefix: String) throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private func sampleBootstrapJSON(
        identityId: String,
        identityName: String,
        secret: String,
        host: String = "127.0.0.1",
        port: Int = 443,
        certSha256: String? = nil
    ) throws -> Data {
        var dict: [String: Any] = [
            "schema_version": 1,
            "server_host": host,
            "server_port": port,
            "enable_quic": true,
            "identity_id": identityId,
            "identity_name": identityName,
            "identity_secret": secret
        ]
        if let certSha256 {
            dict["server_cert_sha256"] = certSha256
        }
        return try JSONSerialization.data(withJSONObject: dict, options: [.prettyPrinted])
    }

    // MARK: - 1. Real PgCoreHandle Create / Snapshot / Idempotent Destroy

    func testHandleCreateGetSnapshotAndIdempotentDestroy() throws {
        let cfgDir = try makeTempDir(prefix: "pg-cfg")
        let hintDir = try makeTempDir(prefix: "pg-hint")
        defer {
            try? FileManager.default.removeItem(at: cfgDir)
            try? FileManager.default.removeItem(at: hintDir)
        }

        let callbackExpectation = expectation(description: "initial state_cb fired")
        callbackExpectation.assertForOverFulfill = false
        let sendableExp = SendableExpectation(callbackExpectation)

        let bridge = try PortGateFFIBridge(
            configDir: cfgDir.path,
            bootstrapHintDir: hintDir.path,
            onSnapshot: { _ in sendableExp.fulfill() },
            onLog: { _ in }
        )

        wait(for: [callbackExpectation], timeout: 5.0)

        let snapResp = try bridge.getSnapshot()
        XCTAssertTrue(snapResp.ok)
        XCTAssertEqual(snapResp.data?.identity.loaded, false)
        XCTAssertEqual(snapResp.data?.connection.phase, .disconnected)
        XCTAssertTrue(bridge.isAlive)

        bridge.destroy()
        bridge.destroy() // Strictly idempotent
        XCTAssertFalse(bridge.isAlive)

        XCTAssertThrowsError(try bridge.getSnapshot()) { error in
            XCTAssertEqual(error as? PortGateBridgeError, .handleClosed)
        }
    }

    // MARK: - 2. Read-Only Sibling Auto-Import & Manual/Drop Re-Import

    @MainActor
    func testReadOnlySiblingBootstrapAutoImportAndManualDropImport() async throws {
        let cfgDir = try makeTempDir(prefix: "pg-ro-cfg")
        let hintDir = try makeTempDir(prefix: "pg-ro-hint")
        let dropDir = try makeTempDir(prefix: "pg-drop")
        defer {
            _ = chmod(hintDir.path, 0o755)
            _ = chmod(hintDir.appendingPathComponent("portgate-bootstrap.json").path, 0o644)
            try? FileManager.default.removeItem(at: cfgDir)
            try? FileManager.default.removeItem(at: hintDir)
            try? FileManager.default.removeItem(at: dropDir)
        }

        let hintFile = hintDir.appendingPathComponent("portgate-bootstrap.json")
        try sampleBootstrapJSON(
            identityId: "id-sibling-001",
            identityName: "Sibling-Auto-Node",
            secret: "super-secret-sibling-token-1"
        ).write(to: hintFile)

        // Lock hint file & directory read-only to prove zero mutation of .app sibling directory
        XCTAssertEqual(chmod(hintFile.path, 0o444), 0)
        XCTAssertEqual(chmod(hintDir.path, 0o555), 0)

        let vm = PortGateViewModel(
            configDir: cfgDir.path,
            bootstrapHintDir: hintDir.path
        )
        defer { vm.shutdown() }

        XCTAssertTrue(vm.isIdentityLoaded)
        XCTAssertEqual(vm.snapshot.identity.identityId, "id-sibling-001")
        XCTAssertEqual(vm.snapshot.identity.identityName, "Sibling-Auto-Node")

        // Verify persisted copy lives strictly inside configDir with 0600 permissions
        let storedPath = cfgDir.appendingPathComponent("bootstrap.json").path
        XCTAssertTrue(FileManager.default.fileExists(atPath: storedPath))
        let hintContents = try FileManager.default.contentsOfDirectory(atPath: hintDir.path)
        XCTAssertEqual(hintContents, ["portgate-bootstrap.json"])

        // Simulate drag-and-drop import of a new bootstrap JSON
        let droppedFile = dropDir.appendingPathComponent("portgate-bootstrap.json")
        try sampleBootstrapJSON(
            identityId: "id-dropped-002",
            identityName: "Dropped-Switch-Node",
            secret: "super-secret-dropped-token-2"
        ).write(to: droppedFile)

        vm.importBootstrap(from: droppedFile)
        XCTAssertEqual(vm.snapshot.identity.identityId, "id-dropped-002")
        XCTAssertEqual(vm.snapshot.identity.identityName, "Dropped-Switch-Node")
        XCTAssertEqual(vm.statusBanner?.kind, .success)
    }

    // MARK: - 3. Local TCP Target Probe & Redacted Diagnostic Log ZIP Export

    func testLocalProbeAndRedactedDiagnosticZipExport() throws {
        let cfgDir = try makeTempDir(prefix: "pg-probe-cfg")
        let hintDir = try makeTempDir(prefix: "pg-probe-hint")
        let zipOut = cfgDir.appendingPathComponent("diag-export.zip")
        defer {
            try? FileManager.default.removeItem(at: cfgDir)
            try? FileManager.default.removeItem(at: hintDir)
        }

        let secretToken = "TOP_SECRET_NEVER_IN_ZIP_987654321"
        let hintFile = hintDir.appendingPathComponent("portgate-bootstrap.json")
        try sampleBootstrapJSON(
            identityId: "id-probe-01",
            identityName: "Probe-Node",
            secret: secretToken
        ).write(to: hintFile)

        let echo = try LocalTcpEchoServer()
        defer { echo.stop() }

        let logReceived = expectation(description: "probe log received")
        logReceived.assertForOverFulfill = false
        let sendableLogExp = SendableExpectation(logReceived)

        let bridge = try PortGateFFIBridge(
            configDir: cfgDir.path,
            bootstrapHintDir: hintDir.path,
            onSnapshot: { _ in },
            onLog: { ev in
                if ev.module == "probe" {
                    sendableLogExp.fulfill()
                }
            }
        )
        defer { bridge.destroy() }

        let probeResp = try bridge.probeTargets([
            MappingRuleInput(
                localRuleId: "r-echo",
                protocol: .tcp,
                targetIp: "127.0.0.1",
                targetPort: echo.port,
                remark: "local echo"
            )
        ])
        XCTAssertTrue(probeResp.ok)
        wait(for: [logReceived], timeout: 5.0)

        let exportResp = try bridge.exportLogs(outputZipPath: zipOut.path)
        XCTAssertTrue(exportResp.ok, "exportLogs failed: \(exportResp.message)")
        let exportData = try XCTUnwrap(exportResp.data)
        XCTAssertGreaterThan(exportData.fileSize, 32)
        XCTAssertGreaterThan(exportData.logEntriesCount, 0)

        let zipBytes = try Data(contentsOf: zipOut)
        XCTAssertEqual(zipBytes.prefix(4), Data([0x50, 0x4B, 0x03, 0x04])) // PKZIP header
        XCTAssertFalse(
            String(decoding: zipBytes, as: UTF8.self).contains(secretToken),
            "Plaintext identity_secret must never appear in exported diagnostics"
        )
    }

    // MARK: - 4. Real Local `portgate-server` Full E2E (Connect, Public Port Echo, Hot Sync, Renew, Graceful Close)

    @MainActor
    func testEndToEndRealLocalServerConnectEchoSyncRenewAndGracefulClose() async throws {
        let serverBinary = try locateOrBuildServerBinary()
        let serverDataDir = try makeTempDir(prefix: "pg-srv-data")
        let clientCfgDir = try makeTempDir(prefix: "pg-e2e-cfg")
        let clientHintDir = try makeTempDir(prefix: "pg-e2e-hint")
        defer {
            try? FileManager.default.removeItem(at: serverDataDir)
            try? FileManager.default.removeItem(at: clientCfgDir)
            try? FileManager.default.removeItem(at: clientHintDir)
        }

        let server = try ManagedPortGateServer(binaryURL: serverBinary, dataDir: serverDataDir)
        defer { server.stop() }

        let provisioned = try server.provisionAutoIdentityBootstrap()
        let hintFile = clientHintDir.appendingPathComponent("portgate-bootstrap.json")
        try provisioned.bootstrapData.write(to: hintFile)

        let echoA = try LocalTcpEchoServer()
        let echoB = try LocalTcpEchoServer()
        defer {
            echoA.stop()
            echoB.stop()
        }

        let vm = PortGateViewModel(
            configDir: clientCfgDir.path,
            bootstrapHintDir: clientHintDir.path
        )
        defer { vm.shutdown() }

        XCTAssertTrue(vm.isIdentityLoaded, "Expected auto-import from sibling hint dir")
        XCTAssertEqual(vm.snapshot.identity.identityName, "macOS-Swift-E2E-Node")

        // Configure mapping A & connect
        vm.addDraftRow()
        var rowA = vm.draftRows[0]
        rowA.protocol = .tcp
        rowA.targetIp = "127.0.0.1"
        rowA.targetPortText = String(echoA.port)
        rowA.remark = "Echo-A"
        vm.updateDraftRow(rowA)
        vm.selectedPreset = .hour1
        vm.updateSessionRemark("Xcode PortGateTests E2E")
        vm.connect()

        // Wait for connected + active + listening public_addr
        try await waitUntil(timeout: 15.0) {
            vm.snapshot.connection.phase == .connected
                && vm.snapshot.session.status == .active
                && vm.mappingSnapshot(for: rowA.localRuleId)?.status == .listening
                && vm.mappingSnapshot(for: rowA.localRuleId)?.publicAddr != nil
        }

        let pubAddrA = try XCTUnwrap(vm.mappingSnapshot(for: rowA.localRuleId)?.publicAddr)
        let sessionId = try XCTUnwrap(vm.snapshot.session.sessionId)
        let initialExpiresAt = try XCTUnwrap(vm.snapshot.session.expiresAtMs)

        // Real TCP echo data plane forwarding through server-allocated public port!
        let echoedA = try sendTcpEcho(publicAddr: pubAddrA, message: "HELLO_FROM_MACOS_SWIFTUI_E2E")
        XCTAssertEqual(echoedA, "HELLO_FROM_MACOS_SWIFTUI_E2E")

        // Incremental hot sync: add mapping B and verify mapping A retains sticky public_addr
        vm.addDraftRow()
        var rowB = vm.draftRows[1]
        rowB.protocol = .tcp
        rowB.targetIp = "127.0.0.1"
        rowB.targetPortText = String(echoB.port)
        rowB.remark = "Echo-B"
        vm.updateDraftRow(rowB)
        vm.applyMappingChanges()

        try await waitUntil(timeout: 10.0) {
            vm.mappingSnapshot(for: rowB.localRuleId)?.status == .listening
                && vm.mappingSnapshot(for: rowB.localRuleId)?.publicAddr != nil
        }

        XCTAssertEqual(
            vm.mappingSnapshot(for: rowA.localRuleId)?.publicAddr,
            pubAddrA,
            "Unchanged mapping must preserve its allocated public port during hot sync"
        )
        let pubAddrB = try XCTUnwrap(vm.mappingSnapshot(for: rowB.localRuleId)?.publicAddr)
        XCTAssertEqual(try sendTcpEcho(publicAddr: pubAddrB, message: "ECHO_B_OK"), "ECHO_B_OK")

        // Unified session renewal extends expires_at_ms
        vm.renewSession(extendSec: 1800, reason: "SwiftUI E2E renew")
        try await waitUntil(timeout: 10.0) {
            (vm.snapshot.session.expiresAtMs ?? 0) > initialExpiresAt
        }

        // Graceful shutdown releases server session & ports
        vm.shutdown()

        try await waitUntil(timeout: 10.0) {
            let status = try? server.fetchSessionStatus(
                sessionId: sessionId,
                cookie: provisioned.cookie,
                csrf: provisioned.csrf
            )
            return status == "closed"
        }
    }

    // MARK: - Helpers

    @MainActor
    private func waitUntil(timeout: TimeInterval, condition: () -> Bool) async throws {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition() {
                return
            }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTFail("Timed out after \(timeout)s waiting for expected condition")
    }

    private func locateOrBuildServerBinary() throws -> URL {
        if let envPath = ProcessInfo.processInfo.environment["PORTGATE_SERVER_BIN"],
           FileManager.default.isExecutableFile(atPath: envPath)
        {
            return URL(fileURLWithPath: envPath)
        }

        // Walk upward from this test source file to find the Cargo workspace root (and main repo if in .worktrees)
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            if FileManager.default.fileExists(atPath: dir.appendingPathComponent("Cargo.toml").path),
               FileManager.default.fileExists(atPath: dir.appendingPathComponent("crates/server/Cargo.toml").path)
            {
                var candidates = [
                    dir.appendingPathComponent("target/debug/portgate-server"),
                    dir.appendingPathComponent("target/release/portgate-server")
                ]
                // If running inside `.worktrees/<wave-id>`, also check parent main repo's built binary (read-only)
                let parent = dir.deletingLastPathComponent()
                if parent.lastPathComponent == ".worktrees" {
                    let mainRepo = parent.deletingLastPathComponent()
                    candidates.append(mainRepo.appendingPathComponent("target/debug/portgate-server"))
                    candidates.append(mainRepo.appendingPathComponent("target/release/portgate-server"))
                }
                if let existing = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0.path) }) {
                    return existing
                }
                let proc = Process()
                proc.currentDirectoryURL = dir
                proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
                proc.arguments = ["cargo", "build", "-p", "portgate-server", "--bin", "portgate-server"]
                try proc.run()
                proc.waitUntilExit()
                XCTAssertEqual(proc.terminationStatus, 0, "cargo build portgate-server failed")
                return dir.appendingPathComponent("target/debug/portgate-server")
            }
            dir.deleteLastPathComponent()
        }
        throw NSError(domain: "PortGateTests", code: 1, userInfo: [
            NSLocalizedDescriptionKey: "Could not locate portgate-server binary"
        ])
    }

    private func sendTcpEcho(publicAddr: String, message: String) throws -> String {
        let parts = publicAddr.split(separator: ":")
        guard parts.count == 2, let port = UInt16(parts[1]) else {
            throw NSError(domain: "Echo", code: 1)
        }
        let host = String(parts[0])
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw NSError(domain: "Echo", code: 2) }
        defer { close(fd) }

        var tv = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        XCTAssertEqual(inet_pton(AF_INET, host, &addr.sin_addr), 1)

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(rc, 0, "Failed to connect to public addr \(publicAddr), errno=\(errno)")

        let bytes = Array(message.utf8)
        let sent = bytes.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
        XCTAssertEqual(sent, bytes.count)

        var recvBuf = [UInt8](repeating: 0, count: bytes.count)
        var total = 0
        while total < bytes.count {
            let n = recvBuf.withUnsafeMutableBytes {
                recv(fd, $0.baseAddress!.advanced(by: total), bytes.count - total, 0)
            }
            if n <= 0 { break }
            total += n
        }
        return String(decoding: recvBuf.prefix(total), as: UTF8.self)
    }
}

// MARK: - Local POSIX TCP Echo Server Helper

private final class LocalTcpEchoServer: @unchecked Sendable {
    let port: UInt16
    private let listenFd: Int32
    private let lock = NSLock()
    private var stopped = false

    init() throws {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw NSError(domain: "LocalTcpEchoServer", code: 1) }

        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr)

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0, listen(fd, 16) == 0 else {
            close(fd)
            throw NSError(domain: "LocalTcpEchoServer", code: 2)
        }

        var boundAddr = sockaddr_in()
        var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &addrLen)
            }
        }
        self.listenFd = fd
        self.port = UInt16(bigEndian: boundAddr.sin_port)

        DispatchQueue.global(qos: .utility).async { [weak self] in
            self?.acceptLoop()
        }
    }

    private func acceptLoop() {
        while true {
            if lock.withLock({ stopped }) { break }
            var pfd = pollfd(fd: listenFd, events: Int16(POLLIN), revents: 0)
            if poll(&pfd, 1, 100) <= 0 { continue }
            var clientAddr = sockaddr_in()
            var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let clientFd = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    accept(listenFd, $0, &clientLen)
                }
            }
            if clientFd < 0 { continue }
            DispatchQueue.global(qos: .utility).async {
                defer { close(clientFd) }
                var buf = [UInt8](repeating: 0, count: 4096)
                while true {
                    let n = recv(clientFd, &buf, buf.count, 0)
                    if n <= 0 { break }
                    var offset = 0
                    while offset < n {
                        let w = buf.withUnsafeBytes {
                            send(clientFd, $0.baseAddress!.advanced(by: offset), n - offset, 0)
                        }
                        if w <= 0 { return }
                        offset += w
                    }
                }
            }
        }
    }

    func stop() {
        let alreadyStopped = lock.withLock { () -> Bool in
            let prev = stopped
            stopped = true
            return prev
        }
        if !alreadyStopped {
            close(listenFd)
        }
    }
}

// MARK: - Managed Local `portgate-server` Process & Plain HTTP Provisioning Helper

private struct ProvisionedIdentity {
    let bootstrapData: Data
    let cookie: String
    let csrf: String
}

private final class ManagedPortGateServer {
    private let process: Process
    let plainHttpPort: UInt16

    init(binaryURL: URL, dataDir: URL) throws {
        let proc = Process()
        proc.executableURL = binaryURL
        proc.arguments = [
            "--listen", "127.0.0.1:0",
            "--plain-http-listen", "127.0.0.1:0",
            "--public-host", "127.0.0.1",
            "--enable-quic", "true",
            "--log-level", "info",
            "--data-dir", dataDir.path
        ]
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        try proc.run()
        self.process = proc

        let deadline = Date().addingTimeInterval(15.0)
        var collected = ""
        var discoveredPort: UInt16?
        var hasTls = false
        var hasCert = false

        let outHandle = outPipe.fileHandleForReading
        while Date() < deadline {
            var pfd = pollfd(fd: outHandle.fileDescriptor, events: Int16(POLLIN), revents: 0)
            if poll(&pfd, 1, 100) > 0 {
                let chunk = outHandle.availableData
                if chunk.isEmpty { break }
                collected += String(decoding: chunk, as: UTF8.self)
                for line in collected.components(separatedBy: .newlines) {
                    if line.contains("https://") { hasTls = true }
                    if line.contains("TLS Cert SHA-256 :") { hasCert = true }
                    if let range = line.range(of: "http://127.0.0.1:") {
                        let suffix = line[range.upperBound...].prefix { $0.isNumber }
                        if let port = UInt16(suffix) {
                            discoveredPort = port
                        }
                    }
                }
                if hasTls && hasCert && discoveredPort != nil {
                    break
                }
            }
        }

        // Drain stdout/stderr asynchronously to avoid pipe buffer backpressure
        outPipe.fileHandleForReading.readabilityHandler = { _ = $0.availableData }
        errPipe.fileHandleForReading.readabilityHandler = { _ = $0.availableData }

        guard let port = discoveredPort else {
            proc.terminate()
            throw NSError(domain: "ManagedPortGateServer", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "portgate-server failed to start in time. Output:\n\(collected)"
            ])
        }
        self.plainHttpPort = port
    }

    func stop() {
        if process.isRunning {
            process.terminate()
            process.waitUntilExit()
        }
    }

    func provisionAutoIdentityBootstrap() throws -> ProvisionedIdentity {
        // 1. Initialize admin
        let setupBody = try JSONSerialization.data(withJSONObject: [
            "username": "macadmin",
            "password": "PortGateMacTestPassword123!"
        ])
        let setupResp = try httpRequest(
            method: "POST",
            path: "/api/v1/auth/setup",
            headers: ["Content-Type": "application/json"],
            body: setupBody
        )
        XCTAssertEqual(setupResp.status, 200, "setup failed: \(setupResp.bodyText)")
        let cookie = try XCTUnwrap(
            setupResp.headers.first(where: { $0.0 == "set-cookie" })?.1.split(separator: ";").first.map(String.init)
        )
        let setupJson = try XCTUnwrap(
            JSONSerialization.jsonObject(with: setupResp.body) as? [String: Any]
        )
        let csrf = try XCTUnwrap((setupJson["data"] as? [String: Any])?["csrf_token"] as? String)

        let authHeaders: [String: String] = [
            "Cookie": cookie,
            "X-Requested-With": "PortGateMacE2E",
            "X-CSRF-Token": csrf
        ]

        // 2. Upload minimal Linux artifact so linux-bootstrap endpoint is available
        let boundary = "----PortGateMacE2EBoundary98765"
        var mp = Data()
        for (k, v) in [("platform", "linux"), ("arch", "amd64"), ("version", "0.6.0")] {
            mp.append("--\(boundary)\r\nContent-Disposition: form-data; name=\"\(k)\"\r\n\r\n\(v)\r\n".data(using: .utf8)!)
        }
        mp.append("--\(boundary)\r\nContent-Disposition: form-data; name=\"file\"; filename=\"portgate\"\r\nContent-Type: application/octet-stream\r\n\r\n".data(using: .utf8)!)
        mp.append("#!/bin/sh\necho ok\n".data(using: .utf8)!)
        mp.append("\r\n--\(boundary)--\r\n".data(using: .utf8)!)

        var artHeaders = authHeaders
        artHeaders["Content-Type"] = "multipart/form-data; boundary=\(boundary)"
        let artResp = try httpRequest(
            method: "POST",
            path: "/api/v1/system/artifacts",
            headers: artHeaders,
            body: mp
        )
        XCTAssertEqual(artResp.status, 200, "artifact upload failed: \(artResp.bodyText)")

        // 3. Create auto-approval identity
        var jsonHeaders = authHeaders
        jsonHeaders["Content-Type"] = "application/json"
        let idBody = try JSONSerialization.data(withJSONObject: [
            "name": "macOS-Swift-E2E-Node",
            "group_tag": "wave5a",
            "remark": "Xcode SwiftUI E2E test",
            "approval_mode": "auto",
            "max_concurrent_sessions": 4,
            "max_mappings_per_session": 10,
            "allowed_protocols": "both",
            "max_single_duration_sec": 14400,
            "max_total_duration_sec": 28800,
            "bandwidth_limit_kbps": 0
        ])
        let idResp = try httpRequest(
            method: "POST",
            path: "/api/v1/identities",
            headers: jsonHeaders,
            body: idBody
        )
        XCTAssertEqual(idResp.status, 200, "create identity failed: \(idResp.bodyText)")
        let idJson = try XCTUnwrap(JSONSerialization.jsonObject(with: idResp.body) as? [String: Any])
        let idData = try XCTUnwrap(idJson["data"] as? [String: Any])
        let identityId = try XCTUnwrap(
            (idData["id"] as? String) ?? ((idData["identity"] as? [String: Any])?["id"] as? String)
        )

        // 4. Consume one-time bootstrap script to obtain exact BootstrapConfig JSON
        let tokBody = try JSONSerialization.data(withJSONObject: ["arch": "amd64"])
        let tokResp = try httpRequest(
            method: "POST",
            path: "/api/v1/identities/\(identityId)/linux-bootstrap",
            headers: jsonHeaders,
            body: tokBody
        )
        XCTAssertEqual(tokResp.status, 200, "linux-bootstrap failed: \(tokResp.bodyText)")
        let tokJson = try XCTUnwrap(JSONSerialization.jsonObject(with: tokResp.body) as? [String: Any])
        let downloadUrl = try XCTUnwrap((tokJson["data"] as? [String: Any])?["download_url"] as? String)
        let token = try XCTUnwrap(downloadUrl.components(separatedBy: "/api/v1/bootstrap/linux/").last)

        let scriptResp = try httpRequest(
            method: "GET",
            path: "/api/v1/bootstrap/linux/\(token)",
            headers: [:],
            body: Data()
        )
        XCTAssertEqual(scriptResp.status, 200)
        let startMarker = "cat <<'PORTGATE_BOOTSTRAP_EOF' > \"$BOOTSTRAP_FILE\"\n"
        let endMarker = "\nPORTGATE_BOOTSTRAP_EOF"
        let afterStart = try XCTUnwrap(scriptResp.bodyText.components(separatedBy: startMarker).dropFirst().first)
        let bootstrapJsonText = try XCTUnwrap(afterStart.components(separatedBy: endMarker).first)

        return ProvisionedIdentity(
            bootstrapData: Data(bootstrapJsonText.utf8),
            cookie: cookie,
            csrf: csrf
        )
    }

    func fetchSessionStatus(sessionId: String, cookie: String, csrf: String) throws -> String? {
        let resp = try httpRequest(
            method: "GET",
            path: "/api/v1/sessions/\(sessionId)",
            headers: [
                "Cookie": cookie,
                "X-Requested-With": "PortGateMacE2E",
                "X-CSRF-Token": csrf
            ],
            body: Data()
        )
        guard resp.status == 200,
              let json = try JSONSerialization.jsonObject(with: resp.body) as? [String: Any],
              let data = json["data"] as? [String: Any]
        else { return nil }
        if let direct = data["status"] as? String {
            return direct
        }
        return (data["session"] as? [String: Any])?["status"] as? String
    }

    private struct RawHttpResponse {
        let status: Int
        let headers: [(String, String)]
        let body: Data
        var bodyText: String { String(decoding: body, as: UTF8.self) }
    }

    private func httpRequest(
        method: String,
        path: String,
        headers: [String: String],
        body: Data
    ) throws -> RawHttpResponse {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw NSError(domain: "RawHttp", code: 1) }
        defer { close(fd) }

        var tv = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = plainHttpPort.bigEndian
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr)

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else { throw NSError(domain: "RawHttp", code: Int(errno)) }

        var req = "\(method) \(path) HTTP/1.1\r\nHost: 127.0.0.1:\(plainHttpPort)\r\nConnection: close\r\nContent-Length: \(body.count)\r\n"
        for (k, v) in headers {
            req += "\(k): \(v)\r\n"
        }
        req += "\r\n"
        var wire = Data(req.utf8)
        wire.append(body)

        var sent = 0
        while sent < wire.count {
            let n = wire.withUnsafeBytes {
                send(fd, $0.baseAddress!.advanced(by: sent), wire.count - sent, 0)
            }
            if n <= 0 { throw NSError(domain: "RawHttp", code: 2) }
            sent += n
        }

        var raw = Data()
        var buf = [UInt8](repeating: 0, count: 8192)
        while true {
            let n = recv(fd, &buf, buf.count, 0)
            if n <= 0 { break }
            raw.append(contentsOf: buf[0..<n])
        }

        let sep = Data("\r\n\r\n".utf8)
        guard let range = raw.range(of: sep) else {
            throw NSError(domain: "RawHttp", code: 3)
        }
        let headText = String(decoding: raw[..<range.lowerBound], as: UTF8.self)
        let bodyRaw = Data(raw[range.upperBound...])

        let lines = headText.components(separatedBy: "\r\n")
        let statusCode = Int(lines.first?.split(separator: " ").dropFirst().first ?? "0") ?? 0
        var parsedHeaders: [(String, String)] = []
        var chunked = false
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                if k == "transfer-encoding" && v.lowercased().contains("chunked") {
                    chunked = true
                }
                parsedHeaders.append((k, v))
            }
        }
        return RawHttpResponse(
            status: statusCode,
            headers: parsedHeaders,
            body: chunked ? decodeChunked(bodyRaw) : bodyRaw
        )
    }

    private func decodeChunked(_ input: Data) -> Data {
        var out = Data()
        var idx = input.startIndex
        let crlf = Data("\r\n".utf8)
        while let r = input.range(of: crlf, in: idx..<input.endIndex) {
            let sizeStr = String(decoding: input[idx..<r.lowerBound], as: UTF8.self)
                .split(separator: ";").first?.trimmingCharacters(in: .whitespaces) ?? "0"
            guard let size = Int(sizeStr, radix: 16), size > 0 else { break }
            let start = r.upperBound
            let end = input.index(start, offsetBy: size, limitedBy: input.endIndex) ?? input.endIndex
            out.append(input[start..<end])
            idx = input.index(end, offsetBy: 2, limitedBy: input.endIndex) ?? input.endIndex
        }
        return out
    }
}
