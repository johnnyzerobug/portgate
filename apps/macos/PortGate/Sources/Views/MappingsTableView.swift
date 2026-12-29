import SwiftUI

struct MappingsTableView: View {
    @ObservedObject var viewModel: PortGateViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            toolbarHeader
            Divider()

            if viewModel.draftRows.isEmpty {
                emptyStateView
            } else {
                columnHeaderRow
                Divider()
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(viewModel.draftRows) { row in
                            MappingRowView(
                                row: row,
                                snapshotMapping: viewModel.mappingSnapshot(for: row.localRuleId),
                                allowedProtocols: viewModel.snapshot.identity.quota?.allowedProtocols,
                                probeDisplay: viewModel.effectiveProbeDisplay(for: row),
                                onUpdate: { viewModel.updateDraftRow($0) },
                                onProbe: { viewModel.probeRow(id: row.id) },
                                onCopyPublic: { viewModel.copyPublicAddress($0) },
                                onDelete: { viewModel.removeDraftRow(id: row.id) }
                            )
                            Divider()
                                .padding(.leading, 12)
                        }
                    }
                }
            }
        }
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(Color(nsColor: .separatorColor).opacity(0.6), lineWidth: 1)
        )
    }

    private var toolbarHeader: some View {
        HStack(spacing: 10) {
            Label("Socket 映射工作表", systemImage: "point.3.connected.trianglepath.dotted")
                .font(.subheadline.weight(.semibold))

            Text(mappingCountText)
                .font(.caption.monospacedDigit())
                .padding(.horizontal, 7)
                .padding(.vertical, 2)
                .background(Color.secondary.opacity(0.12), in: Capsule())
                .foregroundStyle(.secondary)

            if viewModel.hasUnsavedDraftChanges && viewModel.isConnected {
                Text("有未应用变更")
                    .font(.caption2.weight(.semibold))
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Color.orange.opacity(0.16), in: Capsule())
                    .foregroundStyle(.orange)
            }

            Spacer(minLength: 8)

            Button {
                viewModel.addDraftRow()
            } label: {
                Label("新增映射", systemImage: "plus")
            }
            .controlSize(.small)

            Button {
                viewModel.probeAllRows()
            } label: {
                Label("预检全部", systemImage: "stethoscope")
            }
            .controlSize(.small)
            .disabled(viewModel.draftRows.isEmpty)

            Button {
                viewModel.copyAllPublicAddresses()
            } label: {
                Label("复制全部公网地址", systemImage: "doc.on.doc")
            }
            .controlSize(.small)
            .disabled(viewModel.publicMappings.isEmpty)

            if viewModel.hasUnsavedDraftChanges && viewModel.canApplyMappingChanges {
                Button("放弃更改") {
                    viewModel.discardDraftChanges()
                }
                .controlSize(.small)
                .buttonStyle(.bordered)
            }

            Button {
                viewModel.applyMappingChanges()
            } label: {
                Label("应用变更", systemImage: "arrow.triangle.2.circlepath")
            }
            .controlSize(.small)
            .buttonStyle(.borderedProminent)
            .disabled(!viewModel.canApplyMappingChanges)
            .keyboardShortcut("s", modifiers: .command)
            .help("增量热更新运行中的映射列表（未改动隧道保持不断线与原公网端口）")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private var columnHeaderRow: some View {
        HStack(spacing: 8) {
            Text("协议").frame(width: 68, alignment: .leading)
            Text("内网目标 IP").frame(width: 136, alignment: .leading)
            Text("端口").frame(width: 66, alignment: .leading)
            Text("用途备注").frame(minWidth: 90, maxWidth: .infinity, alignment: .leading)
            Text("连通预检").frame(width: 96, alignment: .leading)
            Text("服务端公网地址").frame(width: 174, alignment: .leading)
            Text("状态").frame(width: 78, alignment: .leading)
            Text("并发 / 流量").frame(width: 120, alignment: .trailing)
            Spacer().frame(width: 26)
        }
        .font(.caption.weight(.medium))
        .foregroundStyle(.secondary)
        .padding(.horizontal, 14)
        .padding(.vertical, 6)
        .background(Color(nsColor: .windowBackgroundColor).opacity(0.45))
    }

    private var emptyStateView: some View {
        VStack(spacing: 10) {
            Image(systemName: "arrow.left.arrow.right.square")
                .font(.system(size: 30))
                .foregroundStyle(.tertiary)
            Text("尚未配置内网 Socket 映射")
                .font(.subheadline.weight(.medium))
                .foregroundStyle(.secondary)
            Text("添加本机或同局域网设备的 TCP / UDP 目标，连接后由服务端自动分配公网访问端口。")
                .font(.caption)
                .foregroundStyle(.tertiary)
            Button {
                viewModel.addDraftRow()
            } label: {
                Label("新增第一条映射", systemImage: "plus.circle.fill")
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .padding(.top, 2)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(24)
    }

    private var mappingCountText: String {
        if let maxCount = viewModel.snapshot.identity.quota?.maxMappingsPerSession {
            return "\(viewModel.draftRows.count) / \(maxCount)"
        }
        return "\(viewModel.draftRows.count) 条"
    }
}

private struct MappingRowView: View {
    let row: MappingDraftRow
    let snapshotMapping: ClientMappingSnapshot?
    let allowedProtocols: AllowedProtocols?
    let probeDisplay: (health: TargetHealth, rttMs: UInt64?, error: String?)
    let onUpdate: (MappingDraftRow) -> Void
    let onProbe: () -> Void
    let onCopyPublic: (String) -> Void
    let onDelete: () -> Void

    var body: some View {
        let validation = row.validate(allowedProtocols: allowedProtocols)

        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .center, spacing: 8) {
                // Protocol picker
                Picker(
                    "协议",
                    selection: Binding(
                        get: { row.protocol },
                        set: { newProto in
                            var copy = row
                            copy.protocol = newProto
                            onUpdate(copy)
                        }
                    )
                ) {
                    ForEach(MappingProtocol.allCases) { proto in
                        Text(proto.displayLabel).tag(proto)
                    }
                }
                .labelsHidden()
                .frame(width: 68)

                // Target IP
                TextField(
                    "127.0.0.1",
                    text: Binding(
                        get: { row.targetIp },
                        set: { newIp in
                            var copy = row
                            copy.targetIp = newIp
                            onUpdate(copy)
                        }
                    )
                )
                .textFieldStyle(.roundedBorder)
                .font(.system(.callout, design: .monospaced))
                .frame(width: 136)
                .overlay(
                    RoundedRectangle(cornerRadius: 5)
                        .stroke(validation.ipError != nil ? Color.red.opacity(0.75) : Color.clear, lineWidth: 1)
                )

                // Target Port
                TextField(
                    "22",
                    text: Binding(
                        get: { row.targetPortText },
                        set: { newPort in
                            var copy = row
                            copy.targetPortText = newPort
                            onUpdate(copy)
                        }
                    )
                )
                .textFieldStyle(.roundedBorder)
                .font(.system(.callout, design: .monospaced))
                .frame(width: 66)
                .overlay(
                    RoundedRectangle(cornerRadius: 5)
                        .stroke(validation.portError != nil ? Color.red.opacity(0.75) : Color.clear, lineWidth: 1)
                )

                // Remark
                TextField(
                    "用途备注",
                    text: Binding(
                        get: { row.remark },
                        set: { newRemark in
                            var copy = row
                            copy.remark = newRemark
                            onUpdate(copy)
                        }
                    )
                )
                .textFieldStyle(.roundedBorder)
                .font(.callout)
                .frame(minWidth: 90, maxWidth: .infinity)

                // Per-row Connectivity Probe Button + Lamp + RTT
                HStack(spacing: 5) {
                    Button {
                        onProbe()
                    } label: {
                        if row.isProbing {
                            ProgressView()
                                .controlSize(.mini)
                                .frame(width: 14, height: 14)
                        } else {
                            Image(systemName: "bolt.horizontal.circle")
                                .font(.system(size: 13))
                        }
                    }
                    .buttonStyle(.borderless)
                    .help("探测本机到内网目标的连通性与延迟")
                    .disabled(row.isProbing)

                    Circle()
                        .fill(probeLampColor)
                        .frame(width: 7, height: 7)

                    Text(probeLabelText)
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(probeTextColor)
                        .lineLimit(1)
                }
                .frame(width: 96, alignment: .leading)

                // Public Address + Copy button
                HStack(spacing: 4) {
                    if let pub = snapshotMapping?.publicAddr, !pub.isEmpty {
                        Text(pub)
                            .font(.system(.caption, design: .monospaced).weight(.medium))
                            .textSelection(.enabled)
                            .lineLimit(1)
                            .truncationMode(.middle)

                        Button {
                            onCopyPublic(pub)
                        } label: {
                            Image(systemName: "doc.on.doc")
                                .font(.system(size: 11))
                        }
                        .buttonStyle(.borderless)
                        .help("复制公网地址 \(pub)")
                    } else {
                        Text("待分配")
                            .font(.caption)
                            .foregroundStyle(.tertiary)
                    }
                }
                .frame(width: 174, alignment: .leading)

                // Mapping Status Badge
                Group {
                    if let status = snapshotMapping?.status {
                        MappingStatusBadge(status: status)
                    } else {
                        Text("草稿")
                            .font(.caption2.weight(.medium))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.secondary.opacity(0.12), in: Capsule())
                            .foregroundStyle(.secondary)
                    }
                }
                .frame(width: 78, alignment: .leading)

                // Live Metrics: Active conns + Rx/Tx
                VStack(alignment: .trailing, spacing: 1) {
                    let conns = snapshotMapping?.activeConns ?? 0
                    let rx = snapshotMapping?.bytesIn ?? 0
                    let tx = snapshotMapping?.bytesOut ?? 0
                    Text("\(conns) 并发")
                        .font(.caption2.weight(.medium).monospacedDigit())
                        .foregroundStyle(conns > 0 ? .primary : .secondary)
                    Text("↓\(PortGateFormatter.formatBytes(rx)) ↑\(PortGateFormatter.formatBytes(tx))")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .frame(width: 120, alignment: .trailing)

                // Delete row
                Button(role: .destructive) {
                    onDelete()
                } label: {
                    Image(systemName: "trash")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.borderless)
                .frame(width: 26)
                .help("删除该映射规则")
            }

            // Contextual inline diagnostics (validation / probe error / approval note)
            if let inlineDetail = inlineSecondaryMessage(validation: validation) {
                HStack(spacing: 5) {
                    Image(systemName: inlineDetail.icon)
                        .font(.caption2)
                        .foregroundStyle(inlineDetail.color)
                    Text(inlineDetail.text)
                        .font(.caption2)
                        .foregroundStyle(inlineDetail.color)
                        .lineLimit(2)
                }
                .padding(.leading, 76)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
    }

    private var probeLampColor: Color {
        switch probeDisplay.health {
        case .ok: return .green
        case .unreachable: return .red
        case .unknown: return .secondary.opacity(0.45)
        }
    }

    private var probeTextColor: Color {
        switch probeDisplay.health {
        case .ok: return .green
        case .unreachable: return .red
        case .unknown: return .secondary
        }
    }

    private var probeLabelText: String {
        if row.isProbing {
            return "预检中"
        }
        switch probeDisplay.health {
        case .ok:
            if let rtt = probeDisplay.rttMs {
                return "\(rtt) ms"
            }
            return "可达"
        case .unreachable:
            return "不可达"
        case .unknown:
            return "未预检"
        }
    }

    private func inlineSecondaryMessage(
        validation: MappingDraftValidation
    ) -> (icon: String, color: Color, text: String)? {
        if let err = validation.firstError {
            return ("exclamationmark.circle.fill", .red, err)
        }
        if let note = snapshotMapping?.decisionNote, !note.isEmpty {
            let color: Color = snapshotMapping?.status == .rejected ? .red : .orange
            return ("text.bubble.fill", color, "审批意见：\(note)")
        }
        if probeDisplay.health == .unreachable, let probeErr = probeDisplay.error, !probeErr.isEmpty {
            return ("wifi.exclamationmark", .red, "预检失败：\(probeErr)")
        }
        return nil
    }
}

private struct MappingStatusBadge: View {
    let status: MappingStatus

    var body: some View {
        Text(status.displayLabel)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.15), in: Capsule())
            .foregroundStyle(color)
            .lineLimit(1)
    }

    private var color: Color {
        switch status {
        case .listening: return .green
        case .pendingApproval: return .orange
        case .pausedByAdmin: return .yellow
        case .rejected: return .red
        case .released: return .secondary
        }
    }
}
