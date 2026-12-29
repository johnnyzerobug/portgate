import AppKit
import SwiftUI

struct MenuBarLabelView: View {
    @ObservedObject var viewModel: PortGateViewModel

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: statusSymbolName)
                .symbolRenderingMode(.palette)
                .foregroundStyle(statusSymbolColor, .primary)

            if let compact = menuBarCountdownText {
                Text(compact)
                    .font(.caption.monospacedDigit())
            }
        }
    }

    private var statusSymbolName: String {
        switch viewModel.snapshot.connection.phase {
        case .connected:
            if viewModel.snapshot.session.expiringSoon {
                return "exclamationmark.circle.fill"
            }
            if viewModel.snapshot.session.status == .pendingApproval {
                return "clock.circle.fill"
            }
            return "circle.fill"
        case .connecting, .reconnecting:
            return "arrow.triangle.2.circlepath.circle.fill"
        case .terminated:
            return "xmark.circle.fill"
        case .disconnected:
            return "circle"
        }
    }

    private var statusSymbolColor: Color {
        switch viewModel.snapshot.connection.phase {
        case .connected:
            if viewModel.snapshot.session.expiringSoon
                || viewModel.snapshot.session.status == .pendingApproval
            {
                return .orange
            }
            return .green
        case .connecting, .reconnecting:
            return .orange
        case .terminated:
            return .red
        case .disconnected:
            return .secondary
        }
    }

    private var menuBarCountdownText: String? {
        guard viewModel.isSessionLive, let remaining = viewModel.snapshot.session.remainingSec else {
            return nil
        }
        return PortGateFormatter.formatCompactCountdown(seconds: remaining)
    }
}

struct MenuBarDropdownView: View {
    @ObservedObject var viewModel: PortGateViewModel
    let onOpenMainWindow: () -> Void
    let onQuitGracefully: () -> Void

    var body: some View {
        // Identity & transport summary (informational disabled menu items)
        Text("标识：\(viewModel.snapshot.identity.identityName ?? "未导入")")
        Text(channelStatusLine)

        if let remaining = viewModel.snapshot.session.remainingSec, viewModel.isSessionLive {
            Text("剩余有效期：\(PortGateFormatter.formatCountdown(seconds: remaining))")
        }

        Divider()

        // Per-mapping quick copy public addresses
        if !viewModel.publicMappings.isEmpty {
            Text("公网访问地址（点击复制）")
            ForEach(viewModel.publicMappings, id: \.localRuleId) { mapping in
                if let pub = mapping.publicAddr, !pub.isEmpty {
                    let suffix = mapping.remark.isEmpty ? mapping.formattedTarget : mapping.remark
                    Button {
                        viewModel.copyPublicAddress(pub)
                    } label: {
                        Text("\(mapping.protocol.displayLabel) \(pub) — \(suffix)")
                    }
                }
            }

            Button("复制全部公网访问清单") {
                viewModel.copyAllPublicAddresses()
            }

            Divider()
        }

        // Quick session renewal
        if viewModel.canRenew {
            Button("快捷续期 +1 小时") {
                viewModel.renewSession(extendSec: 3600)
            }
            Button("快捷续期 +2 小时") {
                viewModel.renewSession(extendSec: 7200)
            }
            Divider()
        }

        // Connection toggle
        if viewModel.canDisconnect {
            Button("断开当前会话") {
                viewModel.disconnect()
            }
        } else if viewModel.canConnect {
            Button("连接隧道") {
                viewModel.connect()
            }
        }

        Divider()

        Button("打开主窗口") {
            onOpenMainWindow()
        }
        .keyboardShortcut("o", modifiers: .command)

        Button("彻底退出 PortGate") {
            onQuitGracefully()
        }
        .keyboardShortcut("q", modifiers: .command)
    }

    private var channelStatusLine: String {
        let phase = viewModel.snapshot.connection.phase.displayLabel
        let transport = viewModel.snapshot.connection.transport
        if transport != .none {
            if let rtt = viewModel.snapshot.connection.rttMs {
                return "状态：\(phase) · \(transport.displayLabel) · \(rtt) ms"
            }
            return "状态：\(phase) · \(transport.displayLabel)"
        }
        return "状态：\(phase)"
    }
}
