import NumbatBarCore
import SwiftUI

/// Which detected agents are only scanned after the fact versus watched live through numbat hooks.
struct CoverageView: View {
    let store: MonitorStore
    @State private var isExpanded = false

    private var liveCapable: [AgentStatus] {
        store.agents.filter { $0.detected && $0.liveState != .unsupported }
    }

    var body: some View {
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
                    Text(agents.isEmpty ? "No agents found" : "\(wired) of \(agents.count) agents")
                        .foregroundStyle(.secondary)
                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.tertiary)
                        .rotationEffect(.degrees(isExpanded ? 90 : 0))
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isExpanded {
                Text("Hooks see activity as it happens. Without them, findings appear only when saved sessions are scanned. Installing edits the agent's config; some agents ask you to trust the hook before it runs.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                ForEach(agents) { agent in
                    agentRow(agent)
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

    private func agentRow(_ agent: AgentStatus) -> some View {
        let busy = agent.cliName.map(store.hookChangesInFlight.contains) ?? false
        return HStack {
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
                get: { agent.liveState == .wired },
                set: { on in Task { await store.setHooks(installed: on, agent: agent) } }
            ))
            .toggleStyle(.switch)
            .controlSize(.mini)
            .labelsHidden()
            .disabled(busy || agent.cliName == nil)
            .accessibilityLabel("Live monitoring for \(agent.agent)")
        }
        .padding(.leading, 22)
    }
}
