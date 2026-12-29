import SwiftUI

struct SessionLifetimeBarView: View {
    @ObservedObject var viewModel: PortGateViewModel
    let onImportRequested: () -> Void

    @State private var showingCustomRenewPopover = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if viewModel.isSessionLive {
                activeSessionContent
            } else if viewModel.isTerminatedOrEnded {
                terminatedSessionContent
            } else {
                preConnectDurationContent
            }
        }
        .padding(14)
        .background(cardBackground, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(borderColor, lineWidth: 1)
        )
    }

    // MARK: - 1. Pre-Connect Duration Picker

    private var preConnectDurationContent: some View {
        HStack(alignment: .center, spacing: 12) {
            Label("会话有效期", systemImage: "timer")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.primary)

            Picker("会话有效期", selection: $viewModel.selectedPreset) {
                ForEach(DurationPreset.allCases) { preset in
                    Text(preset.displayLabel).tag(preset)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(maxWidth: 420)

            if viewModel.selectedPreset == .custom {
                HStack(spacing: 4) {
                    TextField("分钟", text: $viewModel.customDurationMinutesText)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 72)
                        .font(.subheadline.monospacedDigit())
                    Text("分钟")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Spacer(minLength: 8)

            if let quota = viewModel.snapshot.identity.quota {
                Text("单次上限 \(PortGateFormatter.formatDurationChinese(seconds: quota.maxSingleDurationSec)) · 累计上限 \(PortGateFormatter.formatDurationChinese(seconds: quota.maxTotalDurationSec))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                Text("同一会话下全部映射共享统一到期时间")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    // MARK: - 2. Active / Pending Session Countdown & Renewal

    private var activeSessionContent: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center, spacing: 12) {
                // Countdown readout
                HStack(spacing: 8) {
                    Image(systemName: viewModel.snapshot.session.expiringSoon ? "exclamationmark.clock.fill" : "clock.badge.checkmark")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(countdownTint)

                    if let remaining = viewModel.snapshot.session.remainingSec {
                        Text(PortGateFormatter.formatCountdown(seconds: remaining))
                            .font(.title3.weight(.semibold).monospacedDigit())
                            .foregroundStyle(countdownTint)
                    } else if viewModel.snapshot.session.status == .pendingApproval {
                        Text("等待首次审批")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.orange)
                    } else {
                        Text("同步倒计时中…")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }

                    if let status = viewModel.snapshot.session.status {
                        SessionStatusBadge(status: status)
                    }

                    if let pending = viewModel.snapshot.session.pendingApproval {
                        Text(pending.requestType.displayLabel)
                            .font(.caption2.weight(.medium))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.orange.opacity(0.14), in: Capsule())
                            .foregroundStyle(.orange)
                    }
                }

                Spacer(minLength: 8)

                if let expiresAtMs = viewModel.snapshot.session.expiresAtMs {
                    Text("到期时间 \(PortGateFormatter.formatExpiryTime(expiresAtMs))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                // Quick Renew Buttons
                if viewModel.canRenew {
                    HStack(spacing: 6) {
                        Button("+1 小时") {
                            viewModel.renewSession(extendSec: 3600)
                        }
                        .controlSize(.small)
                        .buttonStyle(.bordered)

                        Button("+2 小时") {
                            viewModel.renewSession(extendSec: 7200)
                        }
                        .controlSize(.small)
                        .buttonStyle(.bordered)

                        Button("自定义续期") {
                            showingCustomRenewPopover = true
                        }
                        .controlSize(.small)
                        .buttonStyle(.borderedProminent)
                        .tint(viewModel.snapshot.session.expiringSoon ? .orange : .accentColor)
                        .popover(isPresented: $showingCustomRenewPopover, arrowEdge: .bottom) {
                            customRenewPopover
                        }
                    }
                }
            }

            if viewModel.snapshot.session.remainingSec != nil {
                ProgressView(value: viewModel.remainingProgressFraction, total: 1.0)
                    .tint(countdownTint)
            }

            if viewModel.snapshot.session.expiringSoon {
                HStack(spacing: 6) {
                    Image(systemName: "bell.badge.fill")
                        .foregroundStyle(.orange)
                    Text("当前会话剩余不足 15 分钟，到期后服务端将立即切断连接并回收公网端口，请按需续期。")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
            }
        }
    }

    private var customRenewPopover: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("自定义会话续期")
                .font(.headline)

            HStack(spacing: 8) {
                Text("延长时长")
                    .font(.subheadline)
                TextField("分钟", text: $viewModel.renewCustomMinutesText)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 80)
                    .font(.subheadline.monospacedDigit())
                Text("分钟")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            TextField("可选：填写续期原因（便于管理员审批）", text: $viewModel.renewReason)
                .textFieldStyle(.roundedBorder)
                .frame(width: 260)

            HStack {
                Spacer()
                Button("取消") {
                    showingCustomRenewPopover = false
                }
                Button("提交续期") {
                    if let sec = viewModel.renewCustomSeconds {
                        viewModel.renewSession(extendSec: sec, reason: viewModel.renewReason)
                        showingCustomRenewPopover = false
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(viewModel.renewCustomSeconds == nil)
            }
        }
        .padding(14)
    }

    // MARK: - 3. Terminated / Expired / Rejected Callout

    private var terminatedSessionContent: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 12) {
                Image(systemName: "xmark.octagon.fill")
                    .font(.system(size: 18))
                    .foregroundStyle(.red)

                VStack(alignment: .leading, spacing: 2) {
                    Text(terminatedTitle)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Text(terminatedDetail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Spacer(minLength: 8)

                if viewModel.snapshot.session.terminateReason?.requiresNewBootstrap == true {
                    Button("导入最新标识") {
                        onImportRequested()
                    }
                    .buttonStyle(.borderedProminent)
                } else if viewModel.canReactivate {
                    Button {
                        viewModel.reactivateSession()
                    } label: {
                        Label("重新申请会话", systemImage: "arrow.clockwise.circle.fill")
                    }
                    .buttonStyle(.borderedProminent)
                }
            }

            if viewModel.canReactivate {
                Divider()
                preConnectDurationContent
            }
        }
    }

    private var terminatedTitle: String {
        if let reason = viewModel.snapshot.session.terminateReason {
            return reason.displayLabel
        }
        return viewModel.snapshot.session.status?.displayLabel ?? "会话已终止"
    }

    private var terminatedDetail: String {
        if let msg = viewModel.snapshot.session.terminateMsg, !msg.isEmpty {
            return msg
        }
        if let err = viewModel.snapshot.connection.lastErrorMsg, !err.isEmpty {
            return err
        }
        return "原公网端口已释放进入冷却期，可直接重新发起新会话。"
    }

    private var countdownTint: Color {
        if viewModel.snapshot.session.expiringSoon {
            return .orange
        }
        if viewModel.isReconnecting {
            return .orange
        }
        return .accentColor
    }

    private var cardBackground: Color {
        if viewModel.snapshot.session.expiringSoon {
            return Color.orange.opacity(0.08)
        }
        if viewModel.isTerminatedOrEnded {
            return Color.red.opacity(0.06)
        }
        return Color(nsColor: .controlBackgroundColor)
    }

    private var borderColor: Color {
        if viewModel.snapshot.session.expiringSoon {
            return Color.orange.opacity(0.45)
        }
        if viewModel.isTerminatedOrEnded {
            return Color.red.opacity(0.35)
        }
        return Color(nsColor: .separatorColor).opacity(0.6)
    }
}

private struct SessionStatusBadge: View {
    let status: SessionStatus

    var body: some View {
        Text(status.displayLabel)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(color.opacity(0.15), in: Capsule())
            .foregroundStyle(color)
    }

    private var color: Color {
        switch status {
        case .active: return .green
        case .pendingApproval, .pendingRenewal, .reconnecting: return .orange
        case .expired, .rejected, .forceClosed: return .red
        case .closed: return .secondary
        }
    }
}
