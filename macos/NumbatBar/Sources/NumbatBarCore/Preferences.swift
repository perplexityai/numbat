import Foundation

/// User settings and per-finding triage state, persisted in UserDefaults.
public final class Preferences: @unchecked Sendable {
    private let defaults: UserDefaults

    private enum Key {
        static let binaryPath = "binaryPath"
        static let scanIntervalMinutes = "scanIntervalMinutes"
        static let notifyThreshold = "notifyThreshold"
        static let acknowledged = "acknowledgedFindingIDs"
        static let seen = "seenFindingIDs"
        static let baselinedSources = "baselinedScanSources"
        static let mutedRules = "mutedRuleIDs"
        static let resumeTerminal = "resumeTerminal"
    }

    public static let scanIntervalChoices = [5, 15, 30, 60]

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    /// Explicit numbat binary path; empty means auto-detect.
    public var binaryPath: String {
        get { defaults.string(forKey: Key.binaryPath) ?? "" }
        set { defaults.set(newValue, forKey: Key.binaryPath) }
    }

    public var scanIntervalMinutes: Int {
        get {
            let value = defaults.integer(forKey: Key.scanIntervalMinutes)
            return value > 0 ? value : 15
        }
        set { defaults.set(max(1, newValue), forKey: Key.scanIntervalMinutes) }
    }

    /// Minimum severity that triggers a notification; nil disables notifications.
    public var notifyThreshold: Severity? {
        get {
            guard let raw = defaults.string(forKey: Key.notifyThreshold) else { return .medium }
            return Severity(rawValue: raw)
        }
        set { defaults.set(newValue?.rawValue ?? "off", forKey: Key.notifyThreshold) }
    }

    public var acknowledgedIDs: Set<String> {
        get { Set(defaults.stringArray(forKey: Key.acknowledged) ?? []) }
        set { defaults.set(newValue.sorted(), forKey: Key.acknowledged) }
    }

    /// Finding IDs already shown to the user, used to tell new findings from old ones across launches.
    public var seenIDs: Set<String> {
        get { Set(defaults.stringArray(forKey: Key.seen) ?? []) }
        set { defaults.set(newValue.sorted(), forKey: Key.seen) }
    }

    /// Rules whose findings are hidden and never notified, for detections the user accepts.
    public var mutedRuleIDs: Set<String> {
        get { Set(defaults.stringArray(forKey: Key.mutedRules) ?? []) }
        set { defaults.set(newValue.sorted(), forKey: Key.mutedRules) }
    }

    /// Terminal for "Resume in omp"; nil picks the first installed (Ghostty before Terminal).
    public var resumeTerminal: TerminalApp? {
        get { defaults.string(forKey: Key.resumeTerminal).flatMap(TerminalApp.init(rawValue:)) }
        set { defaults.set(newValue?.rawValue, forKey: Key.resumeTerminal) }
    }

    /// Scan sources (`standard`, `omp`) whose existing history has been recorded as already seen.
    public var baselinedSources: Set<String> {
        get { Set(defaults.stringArray(forKey: Key.baselinedSources) ?? []) }
        set { defaults.set(newValue.sorted(), forKey: Key.baselinedSources) }
    }
}
