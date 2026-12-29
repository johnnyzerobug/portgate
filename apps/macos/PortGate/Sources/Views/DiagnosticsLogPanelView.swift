import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct DiagnosticsLogPanelView: View {
    @ObservedObject var viewModel: PortGateViewModel

    var body: some View {
        VStack(spacing: 0) {
            // Collapsible header bar
            HStack(spacing: 10) {
                Button {
                    withAnimation(.easeInOut(duration: 0.16)) {
                        viewModel.isLogPanelExpanded.toggle()
                    }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: viewModel.isLogPanelExpanded ? "chevron.down" : "chevron.right")
                            .font(.caption.weight(.semibold))
                            .frame(width: 12)
                        Label("诊断日志", systemImage: "terminal")
                            .font(.subheadline.weight(.semibold))
                        Text("\(viewModel.logs.count)")
                            .font(.caption2.monospacedDigit())
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(Color.secondary.opacity(0.14), in: Capsule())
                            .foregroundStyle(.secondary)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                if viewModel.errorLogCount > 0 {
                    Text("\(viewModel.errorLogCount) ERROR")
                        .font(.caption2.weight(.semibold).monospacedDigit())
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1.5)
                        .background(Color.red.opacity(0.15), in: Capsule())
                        .foregroundStyle(.red)
                }

                if viewModel.warnLogCount > 0 {
                    Text("\(viewModel.warnLogCount) WARN")
                        .font(.caption2.weight(.semibold).monospacedDigit())
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1.5)
                        .background(Color.orange.opacity(0.15), in: Capsule())
                        .foregroundStyle(.orange)
                }

                Spacer(minLength: 8)

                if viewModel.isLogPanelExpanded {
                    Picker("级别", selection: $viewModel.logLevelFilter) {
                        ForEach(LogLevelFilter.allCases) { level in
                            Text(level.displayLabel).tag(level)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .frame(width: 200)

                    TextField("过滤模块或关键字", text: $viewModel.logSearchText)
                        .textFieldStyle(.roundedBorder)
                        .font(.caption)
                        .frame(width: 170)

                    Button("清空") {
                        viewModel.clearDisplayedLogs()
                    }
                    .controlSize(.small)
                }

                Button {
                    presentSaveLogZipPanel()
                } label: {
                    Label("导出诊断日志 (.zip)", systemImage: "archivebox")
                }
                .controlSize(.small)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 9)

            if viewModel.isLogPanelExpanded {
                Divider()
                logListBody
                    .frame(height: 176)
            }
        }
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(Color(nsColor: .separatorColor).opacity(0.6), lineWidth: 1)
        )
    }

    private var logListBody: some View {
        let items = viewModel.filteredLogs
        return Group {
            if items.isEmpty {
                VStack(spacing: 4) {
                    Text("暂无匹配的脱敏诊断日志")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 3) {
                            ForEach(items) { event in
                                HStack(alignment: .top, spacing: 8) {
                                    Text(PortGateFormatter.formatLogTimestamp(event.tsMs))
                                        .foregroundStyle(.tertiary)
                                        .frame(width: 78, alignment: .leading)

                                    Text(event.level.displayLabel)
                                        .fontWeight(.semibold)
                                        .foregroundStyle(color(for: event.level))
                                        .frame(width: 40, alignment: .leading)

                                    Text("[\(event.module)]")
                                        .foregroundStyle(.secondary)
                                        .frame(width: 76, alignment: .leading)
                                        .lineLimit(1)

                                    Text(event.message)
                                        .foregroundStyle(.primary)
                                        .textSelection(.enabled)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                }
                                .font(.system(size: 11, design: .monospaced))
                                .id(event.id)
                            }
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                    }
                    .onChange(of: items.last?.id) { _, lastId in
                        if let lastId {
                            proxy.scrollTo(lastId, anchor: .bottom)
                        }
                    }
                }
            }
        }
        .background(Color(nsColor: .textBackgroundColor).opacity(0.65))
    }

    private func color(for level: LogLevel) -> Color {
        switch level {
        case .info: return .accentColor
        case .warn: return .orange
        case .error: return .red
        }
    }

    private func presentSaveLogZipPanel() {
        let panel = NSSavePanel()
        panel.title = "导出 PortGate 诊断日志"
        panel.allowedContentTypes = [.zip]
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyyMMdd-HHmmss"
        panel.nameFieldStringValue = "portgate-diagnostics-\(formatter.string(from: Date())).zip"
        panel.canCreateDirectories = true

        if panel.runModal() == .OK, let url = panel.url {
            viewModel.exportDiagnosticLogs(to: url)
        }
    }
}
