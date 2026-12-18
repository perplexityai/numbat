import NumbatBarCore
import SwiftUI

/// Counts per severity that double as a filter. Tapping the active filter clears it.
struct SeverityFilterBar: View {
    let summary: FindingSummary
    @Binding var selection: Severity?

    private let shown: [Severity] = [.critical, .high, .medium, .low]

    var body: some View {
        HStack(spacing: 6) {
            ForEach(shown, id: \.self) { severity in
                let count = summary.count(severity)
                Button {
                    selection = selection == severity ? nil : severity
                } label: {
                    HStack(spacing: 4) {
                        Circle()
                            .fill(severity.color)
                            .frame(width: 7, height: 7)
                        Text("\(count)")
                            .monospacedDigit()
                            .fontWeight(selection == severity ? .semibold : .regular)
                        Text(severity.label)
                            .foregroundStyle(.secondary)
                    }
                    .font(.caption)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(
                        RoundedRectangle(cornerRadius: 6)
                            .fill(selection == severity ? severity.color.opacity(0.18) : Color.primary.opacity(0.05))
                    )
                }
                .buttonStyle(.plain)
                .opacity(count == 0 && selection != severity ? 0.45 : 1)
                .accessibilityLabel("\(count) \(severity.label)")
                .accessibilityAddTraits(selection == severity ? .isSelected : [])
            }
            Spacer(minLength: 0)
        }
    }
}
