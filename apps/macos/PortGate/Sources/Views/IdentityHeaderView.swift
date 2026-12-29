import SwiftUI

struct IdentityHeaderView: View {
    @ObservedObject var viewModel: PortGateViewModel
    let onImportRequested: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 12) {
                // Identity badge & connection status lamp
                HStack(spacing: 10) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                            .fill(statusColor.opacity(0.14))
                            .frame(width: 38, height: 38)
                        Image(systemName: viewModel.isIdentityLoaded ? "network.badge.shield.half.filled" : "key.slash")
                            .font(.system(size: 17, weight: .semibold))
                            .foregroundStyle(statusColor)
                    }

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 8) {
                            Text(viewModel.snapshot.identity.identityName ?? "未导入标识配置")
                                .font(.headline)
                                .lineLimit(1)

                            if let mode = viewModel.snapshot.identity.approvalMode {
                                ApprovalModeBadge(mode: mode)
                            } else if viewModel.isIdentityLoaded {
                                Text("待握手")
                                    .font(.caption2.weight(.medium))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.secondary.opacity(0.12), in: Capsule())
                                    .foregroundStyle(.secondary)
                            }
                        }

                        HStack(spacing: 10) {
                            // Connection lamp + label
                            HStack(spacing: 5) {
                                Circle()
                                    .fill(statusColor)
                                    .frame(width: 8, height: 8)
                                Text(connectionSummaryText)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }

                            if viewModel.snapshot.connection.transport != .none {
                                Text(viewModel.snapshot.connection.transport.displayLabel)
                                    .font(.caption2.weight(.semibold).monospaced())
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 1.5)
                                    .background(Color.accentColor.opacity(0.14), in: Capsule())
                                    .foregroundStyle(Color.accentColor)
                            }

                            if let rtt = viewModel.snapshot.connection.rttMs, viewModel.isConnected {
                                Label("\(rtt) ms", systemImage: "waveform.path.ecg")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }

                            if let serverAddr = viewModel.snapshot.identity.serverAddr {
                                Label(serverAddr, systemImage: "server.rack")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                    }
                }

                Spacer(minLength: 8)

                // Import identity & Primary connect/disconnect action
                HStack(spacing: 8) {
                    Button {
                        onImportRequested()
                    } label: {
                        Label("导入标识", systemImage: "square.and.arrow.down")
                    }
                    .controlSize(.regular)
                    .help("选择或直接将 portgate-bootstrap.json 拖入窗口")

                    if viewModel.canDisconnect {
                        Button(role: .destructive) {
                            viewModel.disconnect()
                        } label: {
                            HStack(spacing: 6) {
                                if viewModel.isConnecting {
                                    ProgressView()
                                        .controlSize(.small)
                                } else {
                                    Image(systemName: "stop.circle.fill")
                                }
                                Text(viewModel.isConnecting ? "取消连接" : "断开连接")
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.red)
                        .controlSize(.regular)
                    } else {
                        Button {
                            viewModel.connect()
                        } label: {
                            Label("连接隧道", systemImage: "play.circle.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.regular)
                        .disabled(!viewModel.canConnect)
                    }
                }
            }

            Divider()

            // Session remark row
            HStack(spacing: 10) {
                Text("会话备注")
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.secondary)

                TextField(
                    "可选：填写现场设备或本次调试备注（最多 128 字）",
                    text: Binding(
                        get: { viewModel.sessionRemark },
                        set: { viewModel.updateSessionRemark($0) }
                    )
                )
                .textFieldStyle(.roundedBorder)
                .font(.subheadline)

                if let quota = viewModel.snapshot.identity.quota {
                    HStack(spacing: 8) {
                        Text("协议：\(quota.allowedProtocols.displayLabel)")
                        if quota.bandwidthLimitKbps > 0 {
                            Text("限速：\(quota.bandwidthLimitKbps) Kbps")
                        }
                    }
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize()
                }
            }

            if let errMsg = viewModel.snapshot.connection.lastErrorMsg,
               !errMsg.isEmpty,
               !viewModel.isConnected
            {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text(errMsg)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
            }
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(Color(nsColor: .separatorColor).opacity(0.6), lineWidth: 1)
        )
    }

    private var statusColor: Color {
        switch viewModel.snapshot.connection.phase {
        case .connected:
            if viewModel.snapshot.session.status == .pendingApproval {
                return .orange
            }
            return viewModel.snapshot.session.expiringSoon ? .orange : .green
        case .connecting, .reconnecting:
            return .orange
        case .terminated:
            return .red
        case .disconnected:
            return viewModel.isIdentityLoaded ? .secondary : .orange
        }
    }

    private var connectionSummaryText: String {
        switch viewModel.snapshot.connection.phase {
        case .reconnecting:
            if let sec = viewModel.snapshot.connection.reconnectInSec {
                return "断线重连中（\(sec)s 后重试）"
            }
            return "断线重连中"
        case .connected:
            if let status = viewModel.snapshot.session.status {
                return status.displayLabel
            }
            return "已连接"
        case .connecting:
            return "正在建立加密隧道…"
        case .terminated:
            return viewModel.snapshot.session.terminateReason?.displayLabel ?? "会话已终止"
        case .disconnected:
            return viewModel.isIdentityLoaded ? "未连接（就绪）" : "等待导入引导配置"
        }
    }
}

private struct ApprovalModeBadge: View {
    let mode: ApprovalMode

    var body: some View {
        Text(mode.displayLabel)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(tintColor.opacity(0.15), in: Capsule())
            .foregroundStyle(tintColor)
    }

    private var tintColor: Color {
        switch mode {
        case .auto: return .green
        case .manual: return .orange
        }
    }
}
