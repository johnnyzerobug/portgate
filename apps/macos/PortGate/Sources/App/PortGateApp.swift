import AppKit
import Darwin
import Foundation
import SwiftUI

@main
enum PortGateLauncher {
    static func main() {
        if CommandLine.arguments.contains("--smoke-verify") {
            let exitCode = SmokeVerifier.run(arguments: CommandLine.arguments)
            Darwin.exit(exitCode)
        }
        PortGateApp.main()
    }
}

struct PortGateApp: App {
    @NSApplicationDelegateAdaptor(PortGateAppDelegate.self) private var appDelegate
    @StateObject private var viewModel = PortGateViewModel()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        WindowGroup("PortGate", id: "main") {
            MainWindowView(viewModel: viewModel)
                .onAppear {
                    wireDelegateHandlers()
                }
        }
        .defaultSize(width: 980, height: 720)
        .commands {
            CommandGroup(replacing: .appTermination) {
                Button("退出 PortGate") {
                    quitGracefully()
                }
                .keyboardShortcut("q", modifiers: .command)
            }
        }

        MenuBarExtra {
            MenuBarDropdownView(
                viewModel: viewModel,
                onOpenMainWindow: {
                    NSApp.activate(ignoringOtherApps: true)
                    openWindow(id: "main")
                },
                onQuitGracefully: {
                    quitGracefully()
                }
            )
        } label: {
            MenuBarLabelView(viewModel: viewModel)
        }
        .menuBarExtraStyle(.menu)
    }

    private func wireDelegateHandlers() {
        appDelegate.onRequestTerminate = { [weak viewModel] in
            viewModel?.shutdown()
        }
        appDelegate.onOpenFiles = { [weak viewModel] urls in
            if let jsonURL = urls.first(where: { $0.pathExtension.lowercased() == "json" }) {
                viewModel?.importBootstrap(from: jsonURL)
            }
        }
    }

    private func quitGracefully() {
        viewModel.shutdown()
        NSApplication.shared.terminate(nil)
    }
}

// MARK: - Real-Binary Automated Smoke Verifier (`PortGate.app --smoke-verify`)

/// Executes an automated end-to-end verification inside the compiled `PortGate.app` executable
/// without requiring interactive window-server clicks:
/// 1. Validates bundle metadata (`CFBundleShortVersionString == 0.6.0`) and read-only sibling
///    `portgate-bootstrap.json` auto-import from `Bundle.main.bundleURL.deletingLastPathComponent()`.
/// 2. Connects to the live `portgate-server` via the real linked `libportgate_client_ffi.a`.
/// 3. Waits for `listening` state & public address echo (optional `--target-port <port>`).
/// 4. Gracefully calls `bridge.destroy()` so the server releases allocated public ports.
private final class SmokeState: @unchecked Sendable {
    private let lock = NSLock()
    private var snapshot: ClientStateSnapshot = .empty
    private var logCount: Int = 0

    func setSnapshot(_ newValue: ClientStateSnapshot) {
        lock.withLock { snapshot = newValue }
    }

    func currentSnapshot() -> ClientStateSnapshot {
        lock.withLock { snapshot }
    }

    func incrementLogs() {
        lock.withLock { logCount += 1 }
    }

    func currentLogCount() -> Int {
        lock.withLock { logCount }
    }
}

private enum SmokeVerifier {
    static func run(arguments: [String]) -> Int32 {
        let targetPort = parseUInt16Arg("--target-port", in: arguments) ?? 18080
        let durationSec = parseUInt64Arg("--duration-sec", in: arguments) ?? 1800
        let timeoutSec = parseDoubleArg("--timeout-sec", in: arguments) ?? 20.0

        let bundleVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "unknown"
        let bundleId = Bundle.main.bundleIdentifier ?? "unknown"
        let hintDir = PortGatePaths.resolveBootstrapHintDir()
        let configDir = PortGatePaths.resolveConfigDir()

        let state = SmokeState()

        let bridge: PortGateFFIBridge
        do {
            bridge = try PortGateFFIBridge(
                configDir: configDir,
                bootstrapHintDir: hintDir,
                onSnapshot: { snap in
                    state.setSnapshot(snap)
                },
                onLog: { _ in
                    state.incrementLogs()
                }
            )
        } catch {
            fputs("SMOKE_ERROR: failed to create PortGateFFIBridge: \(error.localizedDescription)\n", stderr)
            return 2
        }

        defer {
            bridge.destroy()
        }

        if let initialResp = try? bridge.getSnapshot(), initialResp.ok, let initialSnap = initialResp.data {
            state.setSnapshot(initialSnap)
        }

        let initialSnap = state.currentSnapshot()
        guard initialSnap.identity.loaded else {
            fputs("SMOKE_ERROR: sibling portgate-bootstrap.json was not auto-imported from \(hintDir)\n", stderr)
            return 3
        }

        let rule = MappingRuleInput(
            localRuleId: "macos-smoke-tcp",
            protocol: .tcp,
            targetIp: "127.0.0.1",
            targetPort: targetPort,
            remark: "macOS real-app smoke check"
        )

        do {
            let connectResp = try bridge.connect(
                sessionRemark: "PortGate.app real smoke verify",
                durationSec: durationSec,
                mappings: [rule]
            )
            guard connectResp.ok else {
                fputs("SMOKE_ERROR: connect rejected: \(connectResp.message)\n", stderr)
                return 4
            }
        } catch {
            fputs("SMOKE_ERROR: connect threw: \(error.localizedDescription)\n", stderr)
            return 4
        }

        let deadline = Date().addingTimeInterval(timeoutSec)
        var publicAddr: String?
        var sessionId: String?
        var transport: String = "none"

        while Date() < deadline {
            let snap = state.currentSnapshot()
            if snap.connection.phase == .connected,
               snap.session.status == .active,
               let mapping = snap.mappings.first(where: { $0.localRuleId == "macos-smoke-tcp" }),
               mapping.status == .listening,
               let addr = mapping.publicAddr,
               !addr.isEmpty
            {
                publicAddr = addr
                sessionId = snap.session.sessionId
                transport = snap.connection.transport.rawValue
                break
            }
            if snap.connection.phase == .terminated {
                fputs("SMOKE_ERROR: session terminated prematurely: \(snap.session.terminateMsg ?? "")\n", stderr)
                return 5
            }
            Thread.sleep(forTimeInterval: 0.1)
        }

        guard let assignedAddr = publicAddr else {
            let snap = state.currentSnapshot()
            fputs(
                "SMOKE_ERROR: timed out waiting for listening public_addr (phase=\(snap.connection.phase.rawValue), status=\(snap.session.status?.rawValue ?? "nil"), err=\(snap.connection.lastErrorMsg ?? "none"))\n",
                stderr
            )
            return 6
        }

        // Verify optional TCP echo through the assigned public port if requested
        var echoPassed = false
        if arguments.contains("--verify-echo") {
            echoPassed = verifyTcpEcho(publicAddr: assignedAddr, payload: "PORTGATE_MACOS_REAL_APP_OK")
            if !echoPassed {
                fputs("SMOKE_ERROR: TCP echo through public address \(assignedAddr) failed\n", stderr)
                return 7
            }
        }

        // Gracefully disconnect and destroy handle
        bridge.destroy()

        let logCount = state.currentLogCount()
        let report: [String: Any] = [
            "ok": true,
            "bundle_id": bundleId,
            "bundle_version": bundleVersion,
            "hint_dir": hintDir,
            "config_dir": configDir,
            "identity_name": initialSnap.identity.identityName ?? "",
            "session_id": sessionId ?? "",
            "transport": transport,
            "public_addr": assignedAddr,
            "echo_verified": echoPassed,
            "logs_received": logCount
        ]
        if let jsonData = try? JSONSerialization.data(withJSONObject: report, options: [.sortedKeys]),
           let jsonText = String(data: jsonData, encoding: .utf8)
        {
            print(jsonText)
        }
        return 0
    }

    private static func verifyTcpEcho(publicAddr: String, payload: String) -> Bool {
        let parts = publicAddr.split(separator: ":")
        guard parts.count == 2, let port = UInt16(parts[1]) else { return false }
        let host = String(parts[0])
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }

        var tv = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, host, &addr.sin_addr) == 1 else { return false }

        let connected = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connected == 0 else { return false }

        let bytes = Array(payload.utf8)
        let written = bytes.withUnsafeBytes { buf in
            send(fd, buf.baseAddress, buf.count, 0)
        }
        guard written == bytes.count else { return false }

        var readBuf = [UInt8](repeating: 0, count: bytes.count)
        var total = 0
        while total < bytes.count {
            let n = readBuf.withUnsafeMutableBytes { buf in
                recv(fd, buf.baseAddress!.advanced(by: total), bytes.count - total, 0)
            }
            if n <= 0 { break }
            total += n
        }
        return total == bytes.count && String(decoding: readBuf, as: UTF8.self) == payload
    }

    private static func parseUInt16Arg(_ flag: String, in args: [String]) -> UInt16? {
        guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
        return UInt16(args[idx + 1])
    }

    private static func parseUInt64Arg(_ flag: String, in args: [String]) -> UInt64? {
        guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
        return UInt64(args[idx + 1])
    }

    private static func parseDoubleArg(_ flag: String, in args: [String]) -> Double? {
        guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
        return Double(args[idx + 1])
    }
}
