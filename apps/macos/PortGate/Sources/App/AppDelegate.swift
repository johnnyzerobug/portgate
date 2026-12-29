import AppKit
import Foundation

@MainActor
public final class PortGateAppDelegate: NSObject, NSApplicationDelegate {
    public var onRequestTerminate: (() -> Void)?
    public var onOpenFiles: (([URL]) -> Void)?

    public func applicationWillTerminate(_ notification: Notification) {
        // Synchronously destroy PgCoreHandle (up to 3s GracefulCloseReq) to release server ports.
        onRequestTerminate?()
    }

    public func application(_ application: NSApplication, open urls: [URL]) {
        onOpenFiles?(urls)
    }

    public func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        // Keep running in the macOS MenuBarExtra when the main window is closed.
        false
    }
}
