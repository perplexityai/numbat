import AppKit
import NumbatBarCore
import SwiftUI

/// Shows one finding in its own window, used when a notification is clicked:
/// MenuBarExtra offers no API to open its popover programmatically.
@MainActor
public final class FindingWindow {
    private var window: NSWindow?

    public init() {}

    public func show(_ finding: Finding, store: MonitorStore) {
        let view = FindingDetailView(finding: finding, store: store, onBack: { [weak self] in self?.window?.close() }, isStandalone: true)
            .padding(14)
            .frame(width: 420, height: 560)
        if let window {
            window.contentView = NSHostingView(rootView: view)
        } else {
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 420, height: 560), styleMask: [.titled, .closable], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.contentView = NSHostingView(rootView: view)
            window.center()
            self.window = window
        }
        window?.title = finding.title
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }
}
