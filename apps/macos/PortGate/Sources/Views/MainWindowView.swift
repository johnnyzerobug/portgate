import SwiftUI
import UniformTypeIdentifiers

struct MainWindowView: View {
    @ObservedObject var viewModel: PortGateViewModel

    @State private var isImportPickerPresented = false
    @State private var isDropTargeted = false

    var body: some View {
        ZStack {
            VStack(spacing: 12) {
                // Optional inline feedback banner
                if let banner = viewModel.statusBanner {
                    StatusBannerView(banner: banner) {
                        viewModel.dismissBanner()
                    }
                }

                // Section 1: Top Identity & Connection Status Bar
                IdentityHeaderView(viewModel: viewModel) {
                    isImportPickerPresented = true
                }

                // Section 2: Unified Session Lifetime & Renewal Bar
                SessionLifetimeBarView(viewModel: viewModel) {
                    isImportPickerPresented = true
                }

                // Section 3: Multi-Socket Mapping Workspace
                MappingsTableView(viewModel: viewModel)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)

                // Section 4: Collapsible Diagnostics Log Panel
                DiagnosticsLogPanelView(viewModel: viewModel)
            }
            .padding(14)

            if isDropTargeted {
                dropOverlay
            }
        }
        .frame(minWidth: 900, minHeight: 620)
        .background(Color(nsColor: .windowBackgroundColor))
        .fileImporter(
            isPresented: $isImportPickerPresented,
            allowedContentTypes: [.json],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                if let first = urls.first {
                    viewModel.importBootstrap(from: first)
                }
            case .failure(let error):
                viewModel.statusBanner = StatusBanner(
                    kind: .error,
                    message: "选择引导文件失败：\(error.localizedDescription)"
                )
            }
        }
        .onDrop(of: [UTType.fileURL], isTargeted: $isDropTargeted) { providers in
            handleDroppedProviders(providers)
        }
    }

    private var dropOverlay: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(.ultraThinMaterial)
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .strokeBorder(Color.accentColor, style: StrokeStyle(lineWidth: 2, dash: [8, 5]))
                )
            VStack(spacing: 8) {
                Image(systemName: "doc.badge.plus")
                    .font(.system(size: 34))
                    .foregroundStyle(Color.accentColor)
                Text("松开以导入 portgate-bootstrap.json 标识配置")
                    .font(.headline)
                Text("将自动写入用户应用支持目录，绝不修改签名应用本体")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(12)
        .transition(.opacity)
    }

    private func handleDroppedProviders(_ providers: [NSItemProvider]) -> Bool {
        guard let provider = providers.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) })
        else {
            return false
        }
        provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
            let droppedURL: URL?
            if let data = item as? Data {
                droppedURL = URL(dataRepresentation: data, relativeTo: nil)
            } else if let url = item as? URL {
                droppedURL = url
            } else {
                droppedURL = nil
            }
            guard let droppedURL else { return }
            Task { @MainActor in
                viewModel.importBootstrap(from: droppedURL)
            }
        }
        return true
    }
}

private struct StatusBannerView: View {
    let banner: StatusBanner
    let onDismiss: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: iconName)
                .foregroundStyle(tint)
            Text(banner.message)
                .font(.caption)
                .foregroundStyle(.primary)
                .lineLimit(2)
            Spacer(minLength: 8)
            Button {
                onDismiss()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background(tint.opacity(0.11), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .stroke(tint.opacity(0.32), lineWidth: 1)
        )
    }

    private var iconName: String {
        switch banner.kind {
        case .info: return "info.circle.fill"
        case .success: return "checkmark.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .error: return "xmark.octagon.fill"
        }
    }

    private var tint: Color {
        switch banner.kind {
        case .info: return .accentColor
        case .success: return .green
        case .warning: return .orange
        case .error: return .red
        }
    }
}
