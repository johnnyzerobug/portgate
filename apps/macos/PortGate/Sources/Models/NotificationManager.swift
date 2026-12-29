import Foundation
import UserNotifications

public struct PortGateNotificationEvent: Equatable, Sendable {
    public enum Kind: String, Equatable, Sendable {
        case expiringSoon = "expiring_soon"
        case approvalApproved = "approval_approved"
        case approvalRejected = "approval_rejected"
        case sessionTerminated = "session_terminated"
    }

    public let kind: Kind
    public let title: String
    public let body: String

    public init(kind: Kind, title: String, body: String) {
        self.kind = kind
        self.title = title
        self.body = body
    }
}

@MainActor
public protocol NotificationDelivering: AnyObject {
    func requestAuthorizationIfNeeded()
    func deliver(_ event: PortGateNotificationEvent)
}

/// Safe `UNUserNotificationCenter` wrapper that gracefully degrades when running outside
/// a bundled `.app` (such as unit test hosts or headless CLI smoke verification).
@MainActor
public final class SystemNotificationManager: NotificationDelivering {
    private var requestedAuthorization = false

    public init() {}

    private var isBundledAppProcess: Bool {
        guard ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil else {
            return false
        }
        return Bundle.main.bundleIdentifier != nil
            && Bundle.main.bundleURL.pathExtension.lowercased() == "app"
    }

    public func requestAuthorizationIfNeeded() {
        guard isBundledAppProcess, !requestedAuthorization else { return }
        requestedAuthorization = true
        let center = UNUserNotificationCenter.current()
        center.requestAuthorization(options: [.alert, .sound, .badge]) { _, _ in }
    }

    public func deliver(_ event: PortGateNotificationEvent) {
        guard isBundledAppProcess else { return }
        requestAuthorizationIfNeeded()

        let content = UNMutableNotificationContent()
        content.title = event.title
        content.body = event.body
        content.sound = .default

        let identifier = "portgate.\(event.kind.rawValue).\(UUID().uuidString)"
        let request = UNNotificationRequest(identifier: identifier, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request) { _ in }
    }
}
