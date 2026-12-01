import AppKit
import NumbatBarCore
import SwiftUI

public struct PopoverView: View {
    let store: MonitorStore
    private let notifier: UserNotifier?
    private let onPopOut: ((Finding) -> Void)?
    private let expandedGroups: Set<String>
    private let coverageExpanded: Bool

    @State private var selected: Finding?
    @State private var filter: Severity?
    @State private var showReviewed = false
    @State private var agentFilter: String?
    @State private var notificationStatus: UserNotifier.Status?
    @Environment(\.openSettings) private var openSettings

    /// The optional arguments seed view state so every screen can be rendered directly (see NumbatBarSnapshots).
    public init(
        store: MonitorStore,
        notifier: UserNotifier? = nil,
        onPopOut: ((Finding) -> Void)? = nil,
        selected: Finding? = nil,
        filter: Severity? = nil,
        agentFilter: String? = nil,
        expandedGroups: Set<String> = [],
        coverageExpanded: Bool = false,
        notificationStatus: UserNotifier.Status? = nil
    ) {
        self.store = store
        self.notifier = notifier
        self.onPopOut = onPopOut
        self.expandedGroups = expandedGroups
        self.coverageExpanded = coverageExpanded
        _selected = State(initialValue: selected)
        _filter = State(initialValue: filter)
        _agentFilter = State(initialValue: agentFilter)
        _notificationStatus = State(initialValue: notificationStatus)
    }

    public var body: some View {
        Group {
            if let selected {
                FindingDetailView(
                    finding: selected,
                    store: store,
                    onBack: { withAnimation(.easeOut(duration: 0.15)) { self.selected = nil } },
                    onPopOut: onPopOut.map { open in { open(selected) } }
                )
                .transition(.move(edge: .trailing).combined(with: .opacity))
            } else {
                overview
                    .transition(.move(edge: .leading).combined(with: .opacity))
            }
        }
        .padding(14)
        // MenuBarExtra windows do not re-anchor when they resize, so the popover keeps one size;
        // the findings list absorbs the space other sections take.
        .frame(width: 380, height: 540)
        .task {
            if let notifier { notificationStatus = await notifier.status() }
        }
    }

    private var overview: some View {
        VStack(alignment: .leading, spacing: 10) {
            StatusHeader(store: store)
            if let error = store.errorMessage {
                ErrorBanner(message: error) { openSettingsWindow() }
            }
            ForEach(store.scanWarnings, id: \.self) { warning in
                Label(warning, systemImage: "exclamationmark.triangle")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .lineLimit(2)
                    .textSelection(.enabled)
                    .help(warning)
            }
            if !store.activeFindings.isEmpty || filter != nil {
                SeverityFilterBar(summary: FindingSummary(findings: agentScoped(store.activeFindings)), selection: $filter)
                agentMenu
            }
            content
            Divider()
            CoverageView(store: store, isExpanded: coverageExpanded)
            Divider()
            if store.preferences.notifyThreshold != nil, notificationStatus == .denied {
                Button {
                    notifier?.openSystemSettings()
                } label: {
                    Label("Alerts are blocked by macOS. Allow in System Settings", systemImage: "bell.slash")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                .buttonStyle(.plain)
            }
            footer
        }
    }

    private var visibleFindings: [Finding] {
        let base = agentScoped(showReviewed ? store.findings : store.activeFindings)
        guard let filter else { return base }
        return base.filter { $0.severity == filter }
    }

    private func agentScoped(_ findings: [Finding]) -> [Finding] {
        guard let agentFilter else { return findings }
        return findings.filter { DisplayNames.agent($0.sourceAgent) == agentFilter }
    }

    /// Shown only when findings span several agents.
    @ViewBuilder
    private var agentMenu: some View {
        let counts = Dictionary(grouping: store.activeFindings, by: { DisplayNames.agent($0.sourceAgent) }).mapValues(\.count)
        if counts.count > 1 || agentFilter != nil {
            Menu {
                Button("All agents") { agentFilter = nil }
                Divider()
                ForEach(counts.sorted { $0.value > $1.value }, id: \.key) { name, count in
                    Button("\(name) (\(count))") { agentFilter = name }
                }
            } label: {
                Text(agentFilter ?? "All agents")
                    .font(.caption)
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            .accessibilityLabel("Filter by agent: \(agentFilter ?? "all")")
        }
    }

    @ViewBuilder
    private var content: some View {
        let findings = visibleFindings
        if findings.isEmpty {
            EmptyState(
                hasScanned: store.lastScanAt != nil,
                isScanning: store.isScanning,
                failed: store.errorMessage != nil,
                isFiltered: filter != nil,
                reviewedCount: store.acknowledgedIDs.count
            )
                .frame(maxHeight: .infinity)
        } else {
            ScrollView {
                FindingListView(
                    groups: FindingSummary.groups(findings),
                    newIDs: store.newIDs,
                    expanded: expandedGroups,
                    onSelect: { finding in withAnimation(.easeOut(duration: 0.15)) { selected = finding } },
                    onAcknowledge: { store.acknowledge($0) },
                    onMuteRule: { store.mute(rule: $0) }
                )
            }
            .frame(maxHeight: .infinity)
        }
    }

    private var footer: some View {
        HStack(spacing: 12) {
            Menu {
                Toggle("Show Reviewed Findings", isOn: $showReviewed)
                Button("Mark All Reviewed") { store.acknowledgeAll() }
                    .disabled(store.activeFindings.isEmpty)
                if !store.mutedRuleIDs.isEmpty {
                    Menu("Muted Rules") {
                        ForEach(store.mutedRuleIDs.sorted(), id: \.self) { ruleID in
                            Button("Unmute “\(RuleCatalog.builtIn[ruleID]?.title ?? ruleID)”") { store.unmute(rule: ruleID) }
                        }
                    }
                }
                Divider()
                Text("NumbatBar \(AppVersion.display)")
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
    let isScanning: Bool
    let failed: Bool
    let isFiltered: Bool
    let reviewedCount: Int

    var body: some View {
        VStack(spacing: 6) {
            Image(systemName: symbol)
                .font(.system(size: 28, weight: .light))
                .foregroundStyle(.secondary)
            Text(title)
                .font(.callout)
            if let detail {
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 260)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 20)
    }

    private var symbol: String {
        if hasScanned { return "checkmark.shield" }
        return failed ? "xmark.shield" : "shield"
    }

    private var title: String {
        if !hasScanned {
            if isScanning { return "Reading your agent history" }
            return failed ? "No scan has completed" : "Waiting for the first scan"
        }
        return isFiltered ? "Nothing at this severity" : "No agent activity needs review"
    }

    private var detail: String? {
        if !hasScanned, isScanning {
            return "The first scan reads every saved session and can take a few minutes with a large history."
        }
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
