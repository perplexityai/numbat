import NumbatBarCore
import SwiftUI

/// Owns long-lived services shared by the menu bar popover and the Settings window.
@MainActor
final class AppModel {
    let notifier = UserNotifier()
    let store: MonitorStore

    init() {
        let preferences = Preferences()
        let locator = NumbatLocator()
        store = MonitorStore(preferences: preferences, notifier: notifier) { prefs in
            NumbatClient(binaryPath: locator.locate(override: prefs.binaryPath))
        }
        if preferences.notifyThreshold != nil { notifier.requestAuthorization() }
        store.startScheduling()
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
            PopoverView(store: model.store)
        } label: {
            MenuBarLabel(store: model.store)
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView(store: model.store, appModel: model)
        }
    }
}
