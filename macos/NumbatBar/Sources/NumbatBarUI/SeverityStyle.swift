import NumbatBarCore
import SwiftUI

extension Severity {
    /// Calm for low-signal findings; only medium and above earn a warm color.
    var color: Color {
        switch self {
        case .info: .secondary
        case .low: Color(nsColor: .systemGray)
        case .medium: .yellow
        case .high: .orange
        case .critical: .red
        }
    }

    var symbol: String {
        switch self {
        case .info: "info.circle"
        case .low: "circle"
        case .medium: "exclamationmark.circle"
        case .high: "exclamationmark.triangle"
        case .critical: "exclamationmark.octagon"
        }
    }
}

/// Compact severity label used in rows and the detail header.
struct SeverityPill: View {
    let severity: Severity

    var body: some View {
        Text(severity.label)
            .font(.caption2.weight(.semibold))
            .textCase(.uppercase)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .foregroundStyle(severity >= .medium ? severity.color : .secondary)
            .background(severity.color.opacity(severity >= .medium ? 0.16 : 0.10), in: Capsule())
            .accessibilityLabel("\(severity.label) severity")
    }
}
