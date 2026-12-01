import NumbatBarCore
import SwiftUI

/// Which detected agents are only scanned after the fact versus watched live through numbat hooks.
public struct CoverageView: View {
    let store: MonitorStore
    @State private var isExpanded: Bool

    @State private var pending: PendingChange?

    /// `pendingInstall` seeds an open install confirmation for that agent (snapshots).
    public init(store: MonitorStore, isExpanded: Bool = false, pendingInstall: String? = nil) {
        self.store = store
        _isExpanded = State(initialValue: isExpanded)
        _pending = State(initialValue: pendingInstall.map { PendingChange(agent: $0, install: true) })
    }

    private var liveCapable: [AgentStatus] {
        AgentStatus.rankedByActivity(store.agents.filter { $0.detected && $0.liveState != .unsupported }, findings: store.findings)
    }

    public var body: some View {
        let agents = liveCapable
        let wired = agents.filter { $0.liveState == .wired }.count
        VStack(alignment: .leading, spacing: 6) {
            Button {
                withAnimation(.easeOut(duration: 0.15)) { isExpanded.toggle() }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: wired == 0 ? "eye.slash" : "eye")
                        .foregroundStyle(.secondary)
                        .frame(width: 16)
                    Text("Live monitoring")
                    Spacer()
                    Text(agents.isEmpty ? (store.isScanning ? "Checking…" : "No agents found") : "\(wired) of \(agents.count) agents")
                        .foregroundStyle(.secondary)
                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.tertiary)
                        .rotationEffect(.degrees(isExpanded ? 90 : 0))
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            // Hooks from before the stable CLI copy existed point at a binary that may move.
            if wired > 0, !FileManager.default.fileExists(atPath: StableCLI.path()) {
                HStack(alignment: .firstTextBaseline) {
                    Label("Hooks call a numbat binary that may move. Repair so monitoring keeps working.", systemImage: "wrench.and.screwdriver")
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 6)
                    Button("Repair") { Task { await store.repairHooks() } }
                        .controlSize(.small)
                        .disabled(!store.hookChangesInFlight.isEmpty)
                }
            }

            if isExpanded {
                Text("Hooks see activity as it happens. Without them, findings appear only when saved sessions are scanned. Installing edits the agent's config; some agents ask you to trust the hook before it runs.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                CappedScrollView(maxHeight: 180) {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(agents) { agent in
                            agentRow(agent)
                        }
                    }
                }
                if let error = store.hookError {
                    Text(error)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    @ViewBuilder
    private func agentRow(_ agent: AgentStatus) -> some View {
        let busy = store.hookChangesInFlight.contains(agent.id)
        let wired = agent.liveState == .wired
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(agent.agent)
                if case .error(let message) = agent.liveState {
                    Image(systemName: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                        .help(message)
                }
                Spacer()
                if busy {
                    ProgressView().controlSize(.small)
                }
                Toggle("", isOn: Binding(
                    get: { pending?.agent == agent.id ? pending!.install : wired },
                    set: { on in pending = on == wired ? nil : PendingChange(agent: agent.id, install: on) }
                ))
                .toggleStyle(.switch)
                .controlSize(.mini)
                .labelsHidden()
                .disabled(busy || agent.cliName == nil)
                .accessibilityLabel("Live monitoring for \(agent.agent)")
            }
            if let change = pending, change.agent == agent.id {
                confirmation(change, agent: agent)
            }
        }
        .padding(.leading, 22)
    }

    /// Hooks edit another tool's configuration, so a toggle only proposes the change.
    private func confirmation(_ change: PendingChange, agent: AgentStatus) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(change.install
                 ? "Add numbat hooks to \(agent.agent)'s config?"
                 : "Remove numbat hooks from \(agent.agent)?")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 6)
            Button("Cancel") { pending = nil }
            Button(change.install ? "Install" : "Remove") {
                pending = nil
                Task { await store.setHooks(installed: change.install, agent: agent) }
            }
            .buttonStyle(.borderedProminent)
        }
        .controlSize(.small)
    }
}

private struct PendingChange: Equatable {
    var agent: String
    var install: Bool
}
