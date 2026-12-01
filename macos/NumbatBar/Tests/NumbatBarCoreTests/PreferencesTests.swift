import Foundation
import Testing
@testable import NumbatBarCore

func makeDefaults() -> UserDefaults {
    let name = "numbatbar.tests.\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: name)!
    defaults.removePersistentDomain(forName: name)
    return defaults
}

@Suite struct PreferencesTests {
    @Test func defaults() {
        let prefs = Preferences(defaults: makeDefaults())
        #expect(prefs.binaryPath == "")
        #expect(prefs.scanIntervalMinutes == 15)
        #expect(prefs.notifyThreshold == .medium)
        #expect(prefs.acknowledgedIDs.isEmpty)
        #expect(prefs.baselinedSources.isEmpty)
    }

    @Test func notificationsCanBeTurnedOffAndPersist() {
        let defaults = makeDefaults()
        Preferences(defaults: defaults).notifyThreshold = nil
        #expect(Preferences(defaults: defaults).notifyThreshold == nil)
        Preferences(defaults: defaults).notifyThreshold = .critical
        #expect(Preferences(defaults: defaults).notifyThreshold == .critical)
    }

    @Test func intervalIsAtLeastOneMinute() {
        let prefs = Preferences(defaults: makeDefaults())
        prefs.scanIntervalMinutes = 0
        #expect(prefs.scanIntervalMinutes == 1)
    }

    @Test func idSetsRoundTrip() {
        let defaults = makeDefaults()
        Preferences(defaults: defaults).acknowledgedIDs = ["b", "a"]
        #expect(Preferences(defaults: defaults).acknowledgedIDs == ["a", "b"])
    }
}
