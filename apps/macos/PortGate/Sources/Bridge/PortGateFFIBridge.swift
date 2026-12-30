import Darwin
import Foundation
import PortGateFFI

// MARK: - Bridge Errors & Paths

public enum PortGateBridgeError: LocalizedError, Equatable, Sendable {
    case handleCreationFailed
    case handleClosed
    case nullResponse
    case invalidResponseEncoding
    case jsonDecodingFailed(String)
    case jsonEncodingFailed(String)

    public var errorDescription: String? {
        switch self {
        case .handleCreationFailed:
            return "无法初始化 PortGate 核心引擎（请检查配置目录权限或引导配置文件格式）"
        case .handleClosed:
            return "PortGate 核心引擎已关闭"
        case .nullResponse:
            return "核心引擎返回空响应"
        case .invalidResponseEncoding:
            return "核心引擎返回非 UTF-8 响应"
        case .jsonDecodingFailed(let detail):
            return "解析核心引擎响应失败：\(detail)"
        case .jsonEncodingFailed(let detail):
            return "序列化请求参数失败：\(detail)"
        }
    }
}

public enum PortGatePaths {
    public static let configDirEnvKey = "PORTGATE_CONFIG_DIR"
    public static let bootstrapHintDirEnvKey = "PORTGATE_BOOTSTRAP_HINT_DIR"

    /// Resolves the writable user configuration directory (`~/Library/Application Support/PortGate`),
    /// honoring `PORTGATE_CONFIG_DIR` for tests and automated verification.
    /// Never writes inside `.app`.
    public static func resolveConfigDir(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> String {
        if let override = environment[configDirEnvKey]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !override.isEmpty
        {
            return override
        }
        if let appSupport = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first {
            return appSupport.appendingPathComponent("PortGate", isDirectory: true).path
        }
        return (NSHomeDirectory() as NSString)
            .appendingPathComponent("Library/Application Support/PortGate")
    }

    /// Resolves the true untranslocated on-disk bundle URL if macOS Gatekeeper launched
    /// the `.app` from a randomized read-only App Translocation mount.
    ///
    /// When a user downloads a PortGate ZIP from a browser, extracts it, and launches
    /// `PortGate.app` directly, macOS mounts only `PortGate.app` under a temporary
    /// `/private/var/folders/.../AppTranslocation/<UUID>/d/` path, hiding the sibling
    /// `portgate-bootstrap.json`. Resolving the original URL restores the real extraction
    /// directory so automatic sibling bootstrap import succeeds without modifying the signed `.app`.
    public static func resolveOriginalBundleURL(_ bundleURL: URL) -> URL {
        guard let handle = dlopen(
            "/System/Library/Frameworks/Security.framework/Security",
            RTLD_LAZY | RTLD_LOCAL
        ) else {
            return bundleURL
        }
        defer { dlclose(handle) }

        typealias IsTranslocatedFn = @convention(c) (
            CFURL,
            UnsafeMutablePointer<Bool>,
            UnsafeMutablePointer<Unmanaged<CFError>?>?
        ) -> UInt8

        typealias CreateOriginalPathFn = @convention(c) (
            CFURL,
            UnsafeMutablePointer<Unmanaged<CFError>?>?
        ) -> Unmanaged<CFURL>?

        guard let isTranslocatedSym = dlsym(handle, "SecTranslocateIsTranslocatedURL"),
              let createOriginalSym = dlsym(handle, "SecTranslocateCreateOriginalPathForURL")
        else {
            return bundleURL
        }

        let isTranslocatedFn = unsafeBitCast(isTranslocatedSym, to: IsTranslocatedFn.self)
        let createOriginalFn = unsafeBitCast(createOriginalSym, to: CreateOriginalPathFn.self)

        var isTranslocated = false
        var checkError: Unmanaged<CFError>?
        let checked = isTranslocatedFn(bundleURL as CFURL, &isTranslocated, &checkError)
        checkError?.release()
        guard checked != 0, isTranslocated else {
            return bundleURL
        }

        var resolveError: Unmanaged<CFError>?
        guard let originalUnmanaged = createOriginalFn(bundleURL as CFURL, &resolveError) else {
            resolveError?.release()
            return bundleURL
        }
        resolveError?.release()
        return originalUnmanaged.takeRetainedValue() as URL
    }

    /// Resolves the read-only sibling directory scanned for `portgate-bootstrap.json`
    /// (`Bundle.main.bundleURL.deletingLastPathComponent()` after untranslocating Gatekeeper
    /// App Translocation when active), honoring `PORTGATE_BOOTSTRAP_HINT_DIR`.
    public static func resolveBootstrapHintDir(
        environment: [String: String] = ProcessInfo.processInfo.environment,
        bundleURL: URL = Bundle.main.bundleURL,
        resolveTranslocatedURL: (URL) -> URL = PortGatePaths.resolveOriginalBundleURL
    ) -> String {
        if let override = environment[bootstrapHintDirEnvKey]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !override.isEmpty
        {
            return override
        }
        let effectiveBundleURL = resolveTranslocatedURL(bundleURL)
        return effectiveBundleURL.deletingLastPathComponent().path
    }
}

// MARK: - Core Bridge Protocol (enables deterministic unit testing)

public protocol PortGateCoreClient: AnyObject {
    func importBootstrap(filePath: String) throws -> FfiResponse<FfiImportBootstrapData>
    func connect(
        sessionRemark: String?,
        durationSec: UInt64,
        mappings: [MappingRuleInput]
    ) throws -> FfiResponse<FfiCommandAcceptedData>
    func syncMappings(
        sessionRemark: String?,
        mappings: [MappingRuleInput]
    ) throws -> FfiResponse<FfiCommandAcceptedData>
    func renew(
        extendSec: UInt64,
        reason: String?
    ) throws -> FfiResponse<FfiCommandAcceptedData>
    func probeTargets(_ targets: [MappingRuleInput]?) throws -> FfiResponse<FfiCommandAcceptedData>
    func disconnect() throws -> FfiResponse<FfiCommandAcceptedData>
    func getSnapshot() throws -> FfiResponse<ClientStateSnapshot>
    func exportLogs(outputZipPath: String) throws -> FfiResponse<FfiExportLogsData>
    func destroy()
}

// MARK: - C-ABI Callback Trampoline

private final class CallbackBox: @unchecked Sendable {
    let onSnapshot: @Sendable (ClientStateSnapshot) -> Void
    let onLog: @Sendable (LogEvent) -> Void

    init(
        onSnapshot: @escaping @Sendable (ClientStateSnapshot) -> Void,
        onLog: @escaping @Sendable (LogEvent) -> Void
    ) {
        self.onSnapshot = onSnapshot
        self.onLog = onLog
    }
}

private func portgateStateCallbackTrampoline(
    snapshotJson: UnsafePointer<CChar>?,
    userData: UnsafeMutableRawPointer?
) {
    guard let snapshotJson, let userData else { return }
    // Copy immediately within the C callback stack frame; never retain raw C pointers.
    let copiedJson = String(cString: snapshotJson)
    let box = Unmanaged<CallbackBox>.fromOpaque(userData).takeUnretainedValue()
    guard let data = copiedJson.data(using: .utf8),
          let snapshot = try? PortGateJSON.makeDecoder().decode(ClientStateSnapshot.self, from: data)
    else {
        return
    }
    box.onSnapshot(snapshot)
}

private func portgateLogCallbackTrampoline(
    logJson: UnsafePointer<CChar>?,
    userData: UnsafeMutableRawPointer?
) {
    guard let logJson, let userData else { return }
    // Copy immediately within the C callback stack frame; never retain raw C pointers.
    let copiedJson = String(cString: logJson)
    let box = Unmanaged<CallbackBox>.fromOpaque(userData).takeUnretainedValue()
    guard let data = copiedJson.data(using: .utf8),
          let event = try? PortGateJSON.makeDecoder().decode(LogEvent.self, from: data)
    else {
        return
    }
    box.onLog(event)
}

// MARK: - Production C-ABI Bridge (`libportgate_client_ffi.a`)

/// Thread-safe Swift wrapper around `OpaquePointer` (`PgCoreHandle *`).
///
/// Guarantees:
/// 1. Every `char *` returned by `pg_core_*` is unconditionally released via `defer { pg_string_free(ptr) }`.
/// 2. Background `state_cb` and `log_cb` callbacks copy C strings synchronously within the callback
///    stack frame and hand off decoded value types without blocking Rust's dispatcher thread.
/// 3. `destroy()` is idempotent, runs `pg_core_destroy` (graceful disconnect + callback thread join),
///    and releases the callback trampoline box only after `pg_core_destroy` returns (strictly zero callbacks after).
public final class PortGateFFIBridge: PortGateCoreClient, @unchecked Sendable {
    private let lock = NSLock()
    private var handle: OpaquePointer?
    private var callbackContext: UnsafeMutableRawPointer?

    public let configDir: String
    public let bootstrapHintDir: String

    public init(
        configDir: String? = nil,
        bootstrapHintDir: String? = nil,
        onSnapshot: @escaping @Sendable (ClientStateSnapshot) -> Void,
        onLog: @escaping @Sendable (LogEvent) -> Void
    ) throws {
        let resolvedConfigDir = configDir ?? PortGatePaths.resolveConfigDir()
        let resolvedHintDir = bootstrapHintDir ?? PortGatePaths.resolveBootstrapHintDir()
        self.configDir = resolvedConfigDir
        self.bootstrapHintDir = resolvedHintDir

        let box = CallbackBox(onSnapshot: onSnapshot, onLog: onLog)
        let retainedCtx = Unmanaged.passRetained(box).toOpaque()

        let createdHandle: OpaquePointer? = resolvedConfigDir.withCString { cfgPtr in
            resolvedHintDir.withCString { hintPtr in
                pg_core_create(
                    cfgPtr,
                    hintPtr,
                    portgateStateCallbackTrampoline,
                    portgateLogCallbackTrampoline,
                    retainedCtx
                )
            }
        }

        guard let createdHandle else {
            Unmanaged<CallbackBox>.fromOpaque(retainedCtx).release()
            throw PortGateBridgeError.handleCreationFailed
        }

        self.handle = createdHandle
        self.callbackContext = retainedCtx
    }

    deinit {
        destroy()
    }

    public var isAlive: Bool {
        lock.withLock { handle != nil }
    }

    public func destroy() {
        let (handleToDestroy, ctxToRelease): (OpaquePointer?, UnsafeMutableRawPointer?) = lock.withLock {
            let h = handle
            let c = callbackContext
            handle = nil
            callbackContext = nil
            return (h, c)
        }

        if let handleToDestroy {
            pg_core_destroy(handleToDestroy)
        }
        // Safe to release only after `pg_core_destroy` has joined the callback thread.
        if let ctxToRelease {
            Unmanaged<CallbackBox>.fromOpaque(ctxToRelease).release()
        }
    }

    public func importBootstrap(filePath: String) throws -> FfiResponse<FfiImportBootstrapData> {
        try withLiveHandle { rawHandle in
            let ptr = filePath.withCString { pathPtr in
                pg_core_import_bootstrap(rawHandle, pathPtr)
            }
            return try consumeFfiResponse(ptr, as: FfiImportBootstrapData.self)
        }
    }

    public func connect(
        sessionRemark: String?,
        durationSec: UInt64,
        mappings: [MappingRuleInput]
    ) throws -> FfiResponse<FfiCommandAcceptedData> {
        let mappingsJson = try encodeJSONString(mappings)
        return try withLiveHandle { rawHandle in
            let ptr: UnsafeMutablePointer<CChar>? = mappingsJson.withCString { mappingsPtr in
                if let sessionRemark {
                    return sessionRemark.withCString { remarkPtr in
                        pg_core_connect(rawHandle, remarkPtr, durationSec, mappingsPtr)
                    }
                } else {
                    return pg_core_connect(rawHandle, nil, durationSec, mappingsPtr)
                }
            }
            return try consumeFfiResponse(ptr, as: FfiCommandAcceptedData.self)
        }
    }

    public func syncMappings(
        sessionRemark: String?,
        mappings: [MappingRuleInput]
    ) throws -> FfiResponse<FfiCommandAcceptedData> {
        let mappingsJson = try encodeJSONString(mappings)
        return try withLiveHandle { rawHandle in
            let ptr: UnsafeMutablePointer<CChar>? = mappingsJson.withCString { mappingsPtr in
                if let sessionRemark {
                    return sessionRemark.withCString { remarkPtr in
                        pg_core_sync_mappings(rawHandle, remarkPtr, mappingsPtr)
                    }
                } else {
                    return pg_core_sync_mappings(rawHandle, nil, mappingsPtr)
                }
            }
            return try consumeFfiResponse(ptr, as: FfiCommandAcceptedData.self)
        }
    }

    public func renew(
        extendSec: UInt64,
        reason: String?
    ) throws -> FfiResponse<FfiCommandAcceptedData> {
        try withLiveHandle { rawHandle in
            let ptr: UnsafeMutablePointer<CChar>?
            if let reason, !reason.isEmpty {
                ptr = reason.withCString { reasonPtr in
                    pg_core_renew(rawHandle, extendSec, reasonPtr)
                }
            } else {
                ptr = pg_core_renew(rawHandle, extendSec, nil)
            }
            return try consumeFfiResponse(ptr, as: FfiCommandAcceptedData.self)
        }
    }

    public func probeTargets(
        _ targets: [MappingRuleInput]?
    ) throws -> FfiResponse<FfiCommandAcceptedData> {
        let targetsJson: String? = try targets.map { try encodeJSONString($0) }
        return try withLiveHandle { rawHandle in
            let ptr: UnsafeMutablePointer<CChar>?
            if let targetsJson {
                ptr = targetsJson.withCString { targetsPtr in
                    pg_core_probe_targets(rawHandle, targetsPtr)
                }
            } else {
                ptr = pg_core_probe_targets(rawHandle, nil)
            }
            return try consumeFfiResponse(ptr, as: FfiCommandAcceptedData.self)
        }
    }

    public func disconnect() throws -> FfiResponse<FfiCommandAcceptedData> {
        try withLiveHandle { rawHandle in
            let ptr = pg_core_disconnect(rawHandle)
            return try consumeFfiResponse(ptr, as: FfiCommandAcceptedData.self)
        }
    }

    public func getSnapshot() throws -> FfiResponse<ClientStateSnapshot> {
        try withLiveHandle { rawHandle in
            let ptr = pg_core_get_snapshot(rawHandle)
            return try consumeFfiResponse(ptr, as: ClientStateSnapshot.self)
        }
    }

    public func exportLogs(outputZipPath: String) throws -> FfiResponse<FfiExportLogsData> {
        try withLiveHandle { rawHandle in
            let ptr = outputZipPath.withCString { outPtr in
                pg_core_export_logs(rawHandle, outPtr)
            }
            return try consumeFfiResponse(ptr, as: FfiExportLogsData.self)
        }
    }

    // MARK: - Internal Safety Helpers

    private func withLiveHandle<R>(_ body: (OpaquePointer) throws -> R) throws -> R {
        lock.lock()
        defer { lock.unlock() }
        guard let live = handle else {
            throw PortGateBridgeError.handleClosed
        }
        return try body(live)
    }

    private func encodeJSONString<T: Encodable>(_ value: T) throws -> String {
        do {
            let data = try PortGateJSON.makeEncoder().encode(value)
            guard let string = String(data: data, encoding: .utf8) else {
                throw PortGateBridgeError.jsonEncodingFailed("UTF-8 conversion failed")
            }
            return string
        } catch let err as PortGateBridgeError {
            throw err
        } catch {
            throw PortGateBridgeError.jsonEncodingFailed(error.localizedDescription)
        }
    }

    private func consumeFfiResponse<Payload: Codable & Sendable>(
        _ rawPtr: UnsafeMutablePointer<CChar>?,
        as _: Payload.Type
    ) throws -> FfiResponse<Payload> {
        guard let rawPtr else {
            throw PortGateBridgeError.nullResponse
        }
        defer { pg_string_free(rawPtr) }

        let jsonString = String(cString: rawPtr)
        guard let data = jsonString.data(using: .utf8) else {
            throw PortGateBridgeError.invalidResponseEncoding
        }
        do {
            return try PortGateJSON.makeDecoder().decode(FfiResponse<Payload>.self, from: data)
        } catch {
            throw PortGateBridgeError.jsonDecodingFailed(error.localizedDescription)
        }
    }
}
