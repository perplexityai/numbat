import AppKit
import NumbatBarCore
import NumbatBarUI
import SwiftUI

// Renders every NumbatBar screen state to PNG, in light and dark appearance, from fixtures.
// Usage: swift run NumbatBarSnapshots [output-dir]   (default: build/snapshots)

@MainActor
struct Scenario {
    let name: String
    let setup: (FixtureService, MonitorStore) async -> Void
    let view: (MonitorStore) -> AnyView

    init(_ name: String, setup: @escaping (FixtureService, MonitorStore) async -> Void = { _, _ in }, view: @escaping (MonitorStore) -> AnyView) {
        self.name = name
        self.setup = setup
        self.view = view
    }
}

@MainActor
func popover(selected: Finding? = nil, filter: Severity? = nil, expanded: Set<String> = [], coverage: Bool = false) -> (MonitorStore) -> AnyView {
    { AnyView(PopoverView(store: $0, selected: selected, filter: filter, expandedGroups: expanded, coverageExpanded: coverage)) }
}

@MainActor
func scanned(_ findings: [Finding] = Fixtures.findings) -> (FixtureService, MonitorStore) async -> Void {
    { service, store in
        service.findings = findings
        service.agentRows = Fixtures.agents
        await store.refresh()
    }
}

@MainActor
func menuBar(_ store: MonitorStore) -> AnyView {
    AnyView(
        MenuBarLabel(store: store)
            .font(.system(size: 13))
            .padding(.horizontal, 10)
            .padding(.vertical, 4)
            .background(.bar)
    )
}

nonisolated(unsafe) let scenarios: [Scenario] = [
    Scenario("01-first-launch-scanning", setup: { service, store in
        service.scanDelay = .seconds(30)
        Task { await store.refresh() }
        try? await Task.sleep(for: .milliseconds(100))
    }, view: popover()),
    Scenario("02-all-clear", setup: scanned([]), view: popover()),
    Scenario("03-findings", setup: scanned(), view: popover()),
    Scenario("04-group-expanded", setup: scanned(), view: popover(expanded: ["integrity.git_hooks_bypass"])),
    Scenario("05-filter-medium", setup: scanned(), view: popover(filter: .medium)),
    Scenario("05b-agent-filter-omp", setup: scanned(), view: { AnyView(PopoverView(store: $0, agentFilter: "omp")) }),
    Scenario("06-detail-omp-timeline", setup: scanned(), view: popover(selected: Fixtures.findings[0])),
    Scenario("06b-detail-long-command", setup: scanned(), view: popover(selected: Fixtures.findings[4])),
    Scenario("06c-detail-check-command", setup: scanned(), view: popover(selected: Fixtures.findings[5])),
    Scenario("07-detail-live-command", setup: { service, store in
        service.timelineError = FixtureError()
        await scanned()(service, store)
    }, view: popover(selected: Fixtures.findings[1])),
    Scenario("08-error-cli-missing", setup: { service, store in
        service.scanError = FixtureError()
        await store.refresh()
    }, view: popover()),
    Scenario("08b-omp-scan-warning", setup: { service, store in
        service.warnings = ["omp sessions could not be scanned: numbat exited with status 1: corrupt session file"]
        await scanned()(service, store)
    }, view: popover()),
    Scenario("09-coverage-expanded", setup: scanned(), view: popover(coverage: true)),
    Scenario("10-coverage-confirm-install", setup: scanned(), view: { AnyView(CoverageView(store: $0, isExpanded: true, pendingInstall: "Claude Code").padding(14).frame(width: 380)) }),
    Scenario("11-all-reviewed", setup: { service, store in
        await scanned()(service, store)
        store.acknowledgeAll()
    }, view: popover()),
    Scenario("13-alerts-blocked", setup: scanned(), view: { AnyView(PopoverView(store: $0, notificationStatus: .denied)) }),
    Scenario("12-settings", setup: scanned(), view: { store in
        AnyView(SettingsView(store: store, notifier: UserNotifier(), resolveBinary: { "/Applications/NumbatBar.app/Contents/Resources/numbat" }))
    }),
    Scenario("20-menubar-quiet", setup: scanned([]), view: menuBar),
    Scenario("21-menubar-alerting", setup: scanned(), view: menuBar),
    Scenario("22-menubar-only-low", setup: scanned(Array(Fixtures.findings.suffix(2))), view: menuBar),
    Scenario("23-menubar-error", setup: { service, store in
        service.scanError = FixtureError()
        await store.refresh()
    }, view: menuBar),
]

@MainActor
func render(_ view: AnyView, appearance: NSAppearance.Name, to url: URL) async throws {
    let scheme: ColorScheme = appearance == .darkAqua ? .dark : .light
    let hosting = NSHostingView(rootView: view
        .background(Color(nsColor: .windowBackgroundColor))
        .environment(\.colorScheme, scheme))
    let window = NSWindow(contentRect: NSRect(x: -10000, y: -10000, width: 10, height: 10), styleMask: [.borderless], backing: .buffered, defer: false)
    window.appearance = NSAppearance(named: appearance)
    window.backgroundColor = appearance == .darkAqua ? NSColor(white: 0.16, alpha: 1) : NSColor(white: 0.96, alpha: 1)
    window.contentView = hosting
    // Let SwiftUI lay out and run .task / onGeometryChange passes.
    for _ in 0..<6 {
        let size = hosting.fittingSize
        window.setContentSize(size)
        hosting.layoutSubtreeIfNeeded()
        try await Task.sleep(for: .milliseconds(120))
    }
    window.orderFrontRegardless()
    try await Task.sleep(for: .milliseconds(150))
    let bounds = hosting.bounds
    guard let rep = hosting.bitmapImageRepForCachingDisplay(in: bounds) else { throw CocoaError(.fileWriteUnknown) }
    hosting.cacheDisplay(in: bounds, to: rep)
    window.orderOut(nil)
    guard let png = rep.representation(using: .png, properties: [:]) else { throw CocoaError(.fileWriteUnknown) }
    try png.write(to: url)
}

@MainActor
func run() async throws {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let outDir = URL(fileURLWithPath: CommandLine.arguments.dropFirst().first ?? "build/snapshots")
    try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)
    for scenario in scenarios {
        for (suffix, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            let defaults = UserDefaults(suiteName: "numbatbar.snapshots.\(UUID().uuidString)")!
            let prefs = Preferences(defaults: defaults)
            prefs.baselinedSources = ["standard", "omp"]
            let service = FixtureService()
            let store = MonitorStore(preferences: prefs) { _ in service }
            await scenario.setup(service, store)
            let url = outDir.appendingPathComponent("\(scenario.name)-\(suffix).png")
            try await render(scenario.view(store), appearance: appearance, to: url)
            print(url.path)
        }
    }
}

try await run()
