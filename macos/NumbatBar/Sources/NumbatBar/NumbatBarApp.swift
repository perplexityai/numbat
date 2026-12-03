import NumbatBarCore
import NumbatBarUI
import SwiftUI

/// Owns long-lived services shared by the menu bar popover and the Settings window.
@MainActor
final class AppModel {
    let notifier = UserNotifier()
    let findingWindow = FindingWindow()
    let store: MonitorStore

    init() {
        let preferences = Preferences()
        let locator = NumbatLocator()
        let omp = OmpInstall.detect()
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let ompCache = IncrementalScanCache(storeURL: support.appendingPathComponent("NumbatBar/omp-scan-cache.json"))
        var tails = [RecordFileTail(path: LiveRecordFiles.standard())]
        if omp != nil {
            tails.append(RecordFileTail(path: LiveRecordFiles.omp(), sourceAgentOverride: OmpInstall.sourceAgent))
        }
        store = MonitorStore(preferences: preferences, notifier: notifier, scansOmp: omp != nil, liveTails: tails) { prefs in
            NumbatClient(binaryPath: locator.locate(override: prefs.binaryPath), omp: omp, ompCache: ompCache)
        }
        if preferences.notifyThreshold != nil { notifier.requestAuthorization() }
        notifier.onOpenFinding = { [weak self] id in
            guard let self, let finding = self.store.findings.first(where: { $0.id == id }) else { return }
            self.findingWindow.show(finding, store: self.store)
        }
        store.startScheduling()
        // Hooks installed by NumbatBar run ~/.numbat/bin/numbat; keep it current with this app's CLI.
        if FileManager.default.fileExists(atPath: StableCLI.path()), let bundled = locator.bundledPath {
            _ = try? StableCLI.sync(from: bundled, to: StableCLI.path())
        }
    }

    func resolvedBinaryPath() -> String? {
        NumbatLocator().locate(override: store.preferences.binaryPath)
    }
}

@main
struct NumbatBarApp: App {
    @State private var model = AppModel()

    var body: some Scene {
        MenuBarExtra {
            PopoverView(store: model.store, notifier: model.notifier, onPopOut: { model.findingWindow.show($0, store: model.store) })
        } label: {
            MenuBarLabel(store: model.store)
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView(store: model.store, notifier: model.notifier, resolveBinary: model.resolvedBinaryPath)
        }
    }
}
