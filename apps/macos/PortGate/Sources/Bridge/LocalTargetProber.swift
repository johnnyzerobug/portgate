import Darwin
import Foundation

public struct LocalProbeOutcome: Equatable, Sendable {
    public let localRuleId: String
    public let reachable: Bool
    public let rttMs: UInt64?
    public let errorMessage: String?

    public init(localRuleId: String, reachable: Bool, rttMs: UInt64?, errorMessage: String?) {
        self.localRuleId = localRuleId
        self.reachable = reachable
        self.rttMs = rttMs
        self.errorMessage = errorMessage
    }
}

/// Lightweight POSIX socket probe used ONLY to provide immediate UI feedback for unsaved
/// offline draft rows that are not yet tracked inside `ClientStateSnapshot.mappings`.
/// Whenever a rule exists in `ClientStateSnapshot.mappings`, the authoritative Rust core
/// probe result always takes precedence.
public enum LocalTargetProber {
    public static func probe(
        target: MappingRuleInput,
        timeoutMs: Int32 = 2500
    ) async -> LocalProbeOutcome {
        await Task.detached(priority: .utility) {
            switch target.protocol {
            case .tcp:
                return probeTCP(target: target, timeoutMs: timeoutMs)
            case .udp:
                return probeUDP(target: target, timeoutMs: min(timeoutMs, 200))
            }
        }.value
    }

    private static func probeTCP(target: MappingRuleInput, timeoutMs: Int32) -> LocalProbeOutcome {
        let isV6 = target.targetIp.contains(":")
        let family: Int32 = isV6 ? AF_INET6 : AF_INET
        let fd = socket(family, SOCK_STREAM, 0)
        guard fd >= 0 else {
            return LocalProbeOutcome(
                localRuleId: target.localRuleId,
                reachable: false,
                rttMs: nil,
                errorMessage: "无法创建本地 TCP 套接字"
            )
        }
        defer { close(fd) }

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        let started = DispatchTime.now().uptimeNanoseconds
        let connectRes = performConnect(fd: fd, ip: target.targetIp, port: target.targetPort, isV6: isV6)

        if connectRes == 0 {
            let elapsedMs = (DispatchTime.now().uptimeNanoseconds - started) / 1_000_000
            return LocalProbeOutcome(
                localRuleId: target.localRuleId,
                reachable: true,
                rttMs: elapsedMs,
                errorMessage: nil
            )
        }

        if errno != EINPROGRESS {
            return LocalProbeOutcome(
                localRuleId: target.localRuleId,
                reachable: false,
                rttMs: nil,
                errorMessage: describeErrno(prefix: "TCP", code: errno)
            )
        }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let pollRes = poll(&pfd, 1, timeoutMs)
        if pollRes == 0 {
            return LocalProbeOutcome(
                localRuleId: target.localRuleId,
                reachable: false,
                rttMs: nil,
                errorMessage: "TCP 连接超时（\(timeoutMs)ms）"
            )
        }
        if pollRes < 0 {
            return LocalProbeOutcome(
                localRuleId: target.localRuleId,
                reachable: false,
                rttMs: nil,
                errorMessage: describeErrno(prefix: "TCP", code: errno)
            )
        }

        var soError: Int32 = 0
        var optLen = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &optLen)
        if soError != 0 {
            return LocalProbeOutcome(
                localRuleId: target.localRuleId,
                reachable: false,
                rttMs: nil,
                errorMessage: describeErrno(prefix: "TCP", code: soError)
            )
        }

        let elapsedMs = (DispatchTime.now().uptimeNanoseconds - started) / 1_000_000
        return LocalProbeOutcome(
            localRuleId: target.localRuleId,
            reachable: true,
            rttMs: elapsedMs,
            errorMessage: nil
        )
    }

    private static func probeUDP(target: MappingRuleInput, timeoutMs: Int32) -> LocalProbeOutcome {
        let isV6 = target.targetIp.contains(":")
        let family: Int32 = isV6 ? AF_INET6 : AF_INET
        let fd = socket(family, SOCK_DGRAM, 0)
        guard fd >= 0 else {
            return LocalProbeOutcome(
                localRuleId: target.localRuleId,
                reachable: false,
                rttMs: nil,
                errorMessage: "无法创建本地 UDP 套接字"
            )
        }
        defer { close(fd) }

        if performConnect(fd: fd, ip: target.targetIp, port: target.targetPort, isV6: isV6) != 0 {
            return LocalProbeOutcome(
                localRuleId: target.localRuleId,
                reachable: false,
                rttMs: nil,
                errorMessage: describeErrno(prefix: "UDP", code: errno)
            )
        }

        let started = DispatchTime.now().uptimeNanoseconds
        let probeBytes: [UInt8] = [0x50, 0x47] // "PG"
        let sent = probeBytes.withUnsafeBytes { buf in
            send(fd, buf.baseAddress, buf.count, 0)
        }
        if sent < 0 {
            return LocalProbeOutcome(
                localRuleId: target.localRuleId,
                reachable: false,
                rttMs: nil,
                errorMessage: describeErrno(prefix: "UDP", code: errno)
            )
        }
        let sendMs = (DispatchTime.now().uptimeNanoseconds - started) / 1_000_000

        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let pollRes = poll(&pfd, 1, timeoutMs)
        if pollRes > 0 {
            var recvBuf = [UInt8](repeating: 0, count: 64)
            let n = recv(fd, &recvBuf, recvBuf.count, 0)
            if n < 0 {
                return LocalProbeOutcome(
                    localRuleId: target.localRuleId,
                    reachable: false,
                    rttMs: nil,
                    errorMessage: describeErrno(prefix: "UDP", code: errno)
                )
            }
            let elapsedMs = (DispatchTime.now().uptimeNanoseconds - started) / 1_000_000
            return LocalProbeOutcome(
                localRuleId: target.localRuleId,
                reachable: true,
                rttMs: elapsedMs,
                errorMessage: nil
            )
        }

        var soError: Int32 = 0
        var optLen = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &optLen)
        if soError != 0 {
            return LocalProbeOutcome(
                localRuleId: target.localRuleId,
                reachable: false,
                rttMs: nil,
                errorMessage: describeErrno(prefix: "UDP", code: soError)
            )
        }

        return LocalProbeOutcome(
            localRuleId: target.localRuleId,
            reachable: true,
            rttMs: sendMs,
            errorMessage: nil
        )
    }

    private static func performConnect(fd: Int32, ip: String, port: UInt16, isV6: Bool) -> Int32 {
        if isV6 {
            var addr = sockaddr_in6()
            addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            addr.sin6_family = sa_family_t(AF_INET6)
            addr.sin6_port = port.bigEndian
            guard inet_pton(AF_INET6, ip, &addr.sin6_addr) == 1 else {
                errno = EINVAL
                return -1
            }
            return withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        } else {
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else {
                errno = EINVAL
                return -1
            }
            return withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
    }

    private static func describeErrno(prefix: String, code: Int32) -> String {
        switch code {
        case ECONNREFUSED:
            return "\(prefix) 目标端口拒绝连接"
        case ETIMEDOUT:
            return "\(prefix) 连接超时"
        case EHOSTUNREACH, ENETUNREACH:
            return "\(prefix) 目标主机或网络不可达"
        default:
            if let cMsg = strerror(code) {
                return "\(prefix) 异常：\(String(cString: cMsg))"
            }
            return "\(prefix) 异常（errno=\(code)）"
        }
    }
}
