import AppKit
import NumbatBarCore
import SwiftUI

/// Everything needed to decide whether a finding matters: what the rule means,
/// what the agent did around it, and where the evidence lives.
struct FindingDetailView: View {
    let finding: Finding
    let store: MonitorStore
    /// Popover: goes back to the list. Standalone window: closes it.
    let onBack: () -> Void
    /// Opens the finding in its own window, when the host supports it.
    var onPopOut: (() -> Void)?
    /// True inside the standalone window, where "back" means close.
    var isStandalone = false

    @State private var timeline: TimelineLoad = .loading
    @State private var showFullCommand = false

    /// Commands longer than this collapse so the rationale and session stay in view.
    private static let collapsedCommandLines = 6

    enum TimelineLoad {
        case loading
        case loaded(TimelineSession)
        case unavailable(String)
    }

    private var rule: RuleInfo? { RuleCatalog.builtIn[finding.ruleID] }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Button(action: onBack) {
                    if isStandalone {
                        Text("Close").font(.callout)
                    } else {
                        Label("Findings", systemImage: "chevron.left").font(.callout)
                    }
                }
                .keyboardShortcut(.cancelAction)
                Spacer()
                if let onPopOut {
                    Button(action: onPopOut) {
                        Image(systemName: "macwindow.on.rectangle")
                    }
                    .help("Open in a window that stays open while you investigate")
                }
            }
            .buttonStyle(.borderless)
            .padding(.bottom, 10)

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    header
                    if let rule, !rule.description.isEmpty {
                        section("Why this was flagged") {
                            Text(rule.description)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    if let command = finding.observedCommand {
                        section("Command") {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(command)
                                    .font(.caption.monospaced())
                                    .lineLimit(showFullCommand ? nil : Self.collapsedCommandLines)
                                    .textSelection(.enabled)
                                    .padding(6)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 4))
                                // ~55 monospaced caption characters fit on a line at this width.
                                if command.count > Self.collapsedCommandLines * 55 || command.split(separator: "\n").count > Self.collapsedCommandLines {
                                    Button(showFullCommand ? "Show less" : "Show full command") { showFullCommand.toggle() }
                                        .buttonStyle(.link)
                                        .font(.caption)
                                }
                            }
                        }
                    }
                    RemediationSection(
                        guidance: Remediation.for(ruleID: finding.ruleID),
                        sessionLog: finding.evidence.first?.localPath,
                        project: loadedProject
                    )
                    section("What the agent did") { timelineContent }
                    if let evidence = finding.evidence.first, let path = evidence.localPath {
                        section("Evidence") { evidenceRow(path: path, line: evidence.line) }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxHeight: .infinity)

            Divider().padding(.vertical, 8)
            footer
        }
        .task(id: finding.id) { await loadTimeline() }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(finding.title)
                .font(.title3.weight(.semibold))
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 6) {
                SeverityPill(severity: finding.severity)
                Text(DisplayNames.agent(finding.sourceAgent))
                if let when = finding.occurredAt {
                    Text("·")
                    Text(when, format: .dateTime.day().month().hour().minute())
                }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            HStack(spacing: 6) {
                Text(finding.ruleID)
                    .font(.caption.monospaced())
                    .foregroundStyle(.tertiary)
                    .textSelection(.enabled)
                Spacer()
                if store.mutedRuleIDs.contains(finding.ruleID) {
                    Button("Unmute rule") { store.unmute(rule: finding.ruleID) }
                } else {
                    Button("Mute rule") {
                        store.mute(rule: finding.ruleID)
                        onBack()
                    }
                    .help("Hide every finding from this rule and stop alerting on it")
                }
            }
            .buttonStyle(.link)
            .font(.caption)
        }
    }

    @ViewBuilder
    private var timelineContent: some View {
        switch timeline {
        case .loading:
            HStack(spacing: 6) {
                ProgressView().controlSize(.small)
                Text("Reconstructing session…").foregroundStyle(.secondary)
            }
        case .unavailable(let reason):
            Text(reason).foregroundStyle(.secondary)
        case .loaded(let session):
            VStack(alignment: .leading, spacing: 4) {
                if let project = session.projectPath {
                    Label(abbreviateHome(project), systemImage: "folder")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.head)
                        .padding(.bottom, 2)
                }
                let events = session.context(around: finding.citedEventIDs) ?? session.events.suffix(5)
                ForEach(events) { event in
                    TimelineEventRow(event: event, isCited: finding.citedEventIDs.contains(event.eventID))
                }
            }
        }
    }

    private func evidenceRow(path: String, line: Int?) -> some View {
        HStack(spacing: 6) {
            Text(abbreviateHome(path) + (line.map { ":\($0)" } ?? ""))
                .font(.caption.monospaced())
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
            Spacer(minLength: 4)
            Button {
                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
            } label: {
                Image(systemName: "magnifyingglass")
            }
            .buttonStyle(.borderless)
            .help("Reveal in Finder")
            Button {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(path, forType: .string)
            } label: {
                Image(systemName: "doc.on.doc")
            }
            .buttonStyle(.borderless)
            .help("Copy path")
        }
    }

    private var footer: some View {
        HStack {
            if let command = resumeCommand {
                Button {
                    try? TerminalLauncher.run(command, preferences: store.preferences)
                } label: {
                    Label("Resume in omp", systemImage: "terminal")
                }
                .help("Opens in \(TerminalLauncher.resolved(store.preferences).displayName): \(command)")
            }
            if store.isAcknowledged(finding) {
                Spacer()
                Label("Reviewed", systemImage: "checkmark.circle")
                    .foregroundStyle(.secondary)
                Button("Reopen") { store.unacknowledge([finding.id]) }
            } else {
                Spacer()
                Button("Mark Reviewed") {
                    store.acknowledge([finding.id])
                    onBack()
                }
                .keyboardShortcut(.defaultAction)
            }
        }
    }

    private var loadedProject: String? {
        if case .loaded(let session) = timeline { return session.projectPath }
        return nil
    }

    private var resumeCommand: String? {
        ResumeCommand.omp(for: finding, projectPath: loadedProject)
    }

    private func section<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            content()
        }
    }

    private func loadTimeline() async {
        timeline = .loading
        do {
            if let session = try await store.timeline(for: finding) {
                timeline = .loaded(session)
            } else {
                timeline = .unavailable("Captured live by a hook; the session appears here after the next scan.")
            }
        } catch {
            timeline = .unavailable("Could not reconstruct the session: \(error.localizedDescription)")
        }
    }
}

struct TimelineEventRow: View {
    let event: TimelineEvent
    let isCited: Bool

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text(DisplayNames.eventType(event.eventType))
                .font(.caption2.monospaced())
                .foregroundStyle(isCited ? Color.primary : .secondary)
                .frame(width: 64, alignment: .leading)
                .lineLimit(1)
            Text(event.detail.isEmpty ? "–" : event.detail)
                .font(.caption.monospaced())
                .lineLimit(isCited ? 4 : 1)
                .foregroundStyle(isCited ? Color.primary : .secondary)
                .textSelection(.enabled)
        }
        .padding(.vertical, 2)
        .padding(.horizontal, 4)
        .background(isCited ? Color.accentColor.opacity(0.12) : .clear, in: RoundedRectangle(cornerRadius: 4))
        .accessibilityLabel("\(isCited ? "Flagged: " : "")\(event.eventType) \(event.detail)")
    }
}

func abbreviateHome(_ path: String) -> String {
    let home = NSHomeDirectory()
    return path.hasPrefix(home) ? "~" + path.dropFirst(home.count) : path
}
