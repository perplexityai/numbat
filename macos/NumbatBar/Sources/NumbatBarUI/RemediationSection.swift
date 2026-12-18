import AppKit
import NumbatBarCore
import SwiftUI

/// Turns a finding into a decision: the question to answer, what to do if the answer is no,
/// and a command that helps check.
struct RemediationSection: View {
    let guidance: Remediation
    /// The session file the secret value now sits in, when the rule implies exposure.
    let sessionLog: String?
    let project: String?

    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Text("What to check")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Text(guidance.urgency.label)
                    .font(.caption2.weight(.semibold))
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .foregroundStyle(urgencyColor)
                    .background(urgencyColor.opacity(0.15), in: Capsule())
            }
            Text(guidance.question)
                .fontWeight(.medium)
                .fixedSize(horizontal: false, vertical: true)
            Text("If yes, mark it reviewed. If not:")
                .font(.caption)
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 4) {
                ForEach(Array(guidance.steps.enumerated()), id: \.offset) { index, step in
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text("\(index + 1).")
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                        Text(step)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .font(.callout)
                }
            }
            if guidance.secretExposure {
                exposureNote
            }
            if let command = guidance.checkCommand(project: project) {
                checkCommand(command)
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
    }

    private var urgencyColor: Color {
        switch guidance.urgency {
        case .review: .secondary
        case .rotateIfUnexpected: .orange
        case .actIfUnexpected: .red
        }
    }

    private var exposureNote: some View {
        Label {
            Text(sessionLog.map { "Whatever the agent read was sent to the model provider and is saved in \(abbreviateHome($0)). For a production or high-value secret, that alone can justify rotating it." }
                 ?? "Whatever the agent read was sent to the model provider and saved in the session log. For a production or high-value secret, that alone can justify rotating it.")
                .fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: "key.horizontal")
        }
        .font(.caption)
        .foregroundStyle(.secondary)
    }

    private func checkCommand(_ command: String) -> some View {
        HStack(alignment: .top, spacing: 6) {
            Text(command)
                .font(.caption.monospaced())
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(command, forType: .string)
                copied = true
            } label: {
                Image(systemName: copied ? "checkmark" : "doc.on.doc")
            }
            .buttonStyle(.borderless)
            .help("Copy command")
        }
        .padding(6)
        .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 4))
    }
}
