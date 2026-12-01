import AppKit
import NumbatBarCore
import SwiftUI

struct PopoverView: View {
    let store: MonitorStore

    @State private var selected: Finding?
    @State private var filter: Severity?
    @State private var showReviewed = false
    @Environment(\.openSettings) private var openSettings

    var body: some View {
        Group {
            if let selected {
                FindingDetailView(finding: selected, store: store) {
                    withAnimation(.easeOut(duration: 0.15)) { self.selected = nil }
                }
                .transition(.move(edge: .trailing).combined(with: .opacity))
            } else {
                overview
                    .transition(.move(edge: .leading).combined(with: .opacity))
            }
        }
        .padding(14)
        .frame(width: 380)
        .frame(minHeight: 220, maxHeight: 560)
    }

    private var overview: some View {
        VStack(alignment: .leading, spacing: 10) {
            StatusHeader(store: store)
            if let error = store.errorMessage {
                ErrorBanner(message: error) { openSettingsWindow() }
            }
            if !store.findings.isEmpty {
                SeverityFilterBar(summary: store.summary, selection: $filter)
            }
            content
            Divider()
            CoverageView(store: store)
            Divider()
            footer
        }
    }

    private var visibleFindings: [Finding] {
        let base = showReviewed ? store.findings : store.activeFindings
        guard let filter else { return base }
        return base.filter { $0.severity == filter }
    }

    @ViewBuilder
    private var content: some View {
        let findings = visibleFindings
        if findings.isEmpty {
            EmptyState(hasScanned: store.lastScanAt != nil, isFiltered: filter != nil, reviewedCount: store.acknowledgedIDs.count)
        } else {
            ScrollView {
                FindingListView(
                    groups: FindingSummary.groups(findings),
                    newIDs: store.newIDs,
                    onSelect: { finding in withAnimation(.easeOut(duration: 0.15)) { selected = finding } },
                    onAcknowledge: { store.acknowledge($0) }
                )
            }
            .frame(maxHeight: 320)
        }
    }

    private var footer: some View {
        HStack(spacing: 12) {
            Menu {
                Toggle("Show Reviewed Findings", isOn: $showReviewed)
                Button("Mark All Reviewed") { store.acknowledgeAll() }
                    .disabled(store.activeFindings.isEmpty)
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .help("More")
            Spacer()
            Button("Settings…") { openSettingsWindow() }
                .keyboardShortcut(",")
            Button("Quit") { NSApp.terminate(nil) }
                .keyboardShortcut("q")
        }
        .buttonStyle(.borderless)
        .font(.callout)
    }

    private func openSettingsWindow() {
        NSApp.activate(ignoringOtherApps: true)
        openSettings()
    }
}

private struct EmptyState: View {
    let hasScanned: Bool
    let isFiltered: Bool
    let reviewedCount: Int

    var body: some View {
        VStack(spacing: 6) {
            Image(systemName: hasScanned ? "checkmark.shield" : "shield")
                .font(.system(size: 28, weight: .light))
                .foregroundStyle(.secondary)
            Text(title)
                .font(.callout)
            if let detail {
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 20)
    }

    private var title: String {
        if !hasScanned { return "Waiting for the first scan" }
        return isFiltered ? "Nothing at this severity" : "No agent activity needs review"
    }

    private var detail: String? {
        guard hasScanned, !isFiltered, reviewedCount > 0 else { return nil }
        return "\(reviewedCount) reviewed finding\(reviewedCount == 1 ? "" : "s") hidden"
    }
}

private struct ErrorBanner: View {
    let message: String
    let openSettings: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 4) {
                Text(message)
                    .font(.caption)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
                Button("Open Settings", action: openSettings)
                    .buttonStyle(.link)
                    .font(.caption)
            }
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 6))
    }
}
