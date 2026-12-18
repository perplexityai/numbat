import NumbatBarCore
import SwiftUI

/// The status item: a template shield when quiet, a tinted shield plus count when something needs review.
public struct MenuBarLabel: View {
    let store: MonitorStore

    public init(store: MonitorStore) { self.store = store }

    public var body: some View {
        let summary = store.summary
        let alerting = (summary.highest ?? .info) >= .medium
        HStack(spacing: 3) {
            Image(systemName: symbol(alerting: alerting))
                .symbolRenderingMode(alerting ? .palette : .monochrome)
                .foregroundStyle(alerting ? (summary.highest ?? .info).color : .primary, .primary)
            if alerting {
                Text("\(summary.count(atLeast: .medium))")
                    .monospacedDigit()
            }
        }
        .accessibilityLabel(accessibilityText(summary))
    }

    private func symbol(alerting: Bool) -> String {
        if store.errorMessage != nil { return "exclamationmark.shield" }
        if alerting { return "exclamationmark.shield.fill" }
        return store.isScanning ? "shield.lefthalf.filled" : "checkmark.shield"
    }

    private func accessibilityText(_ summary: FindingSummary) -> String {
        if let error = store.errorMessage { return "Numbat: scan failed, \(error)" }
        if summary.total == 0 { return "Numbat: no findings to review" }
        return "Numbat: \(summary.total) findings to review, highest \(summary.highest?.label ?? "")"
    }
}
