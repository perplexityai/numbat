import NumbatBarCore
import SwiftUI

/// One-sentence verdict plus scan freshness and a manual rescan.
struct StatusHeader: View {
    let store: MonitorStore

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(headline)
                    .font(.headline)
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button {
                Task { await store.refresh() }
            } label: {
                if store.isScanning {
                    ProgressView().controlSize(.small)
                } else {
                    Image(systemName: "arrow.clockwise")
                }
            }
            .buttonStyle(.borderless)
            .disabled(store.isScanning)
            .help("Scan agent sessions now")
            .keyboardShortcut("r")
        }
    }

    private var headline: String {
        let summary = store.summary
        if store.lastScanAt == nil { return store.isScanning ? "Scanning agent sessions…" : "Not scanned yet" }
        switch summary.total {
        case 0: return "Nothing to review"
        case 1: return "1 finding to review"
        default: return "\(summary.total) findings to review"
        }
    }

    private var subtitle: String {
        if store.isScanning, store.lastScanAt != nil { return "Scanning…" }
        guard let last = store.lastScanAt else { return store.isScanning ? "In progress" : "Scans run in the background" }
        return "Scanned \(RelativeTime.string(last))"
    }
}
