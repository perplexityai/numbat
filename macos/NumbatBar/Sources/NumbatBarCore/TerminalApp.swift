import Foundation

/// Terminal emulators that can run the "resume session" script.
public enum TerminalApp: String, CaseIterable, Sendable {
    case ghostty
    case terminal

    public var displayName: String {
        switch self {
        case .ghostty: "Ghostty"
        case .terminal: "Terminal"
        }
    }

    public var bundleIdentifier: String {
        switch self {
        case .ghostty: "com.mitchellh.ghostty"
        case .terminal: "com.apple.Terminal"
        }
    }

    /// Arguments for `/usr/bin/open` that run `script` in a new window of this app.
    /// Ghostty cannot be launched from its CLI on macOS; `open -na … --args -e` is its supported path.
    public func openArguments(script: URL) -> [String] {
        switch self {
        case .ghostty: ["-na", "Ghostty.app", "--args", "-e", script.path]
        case .terminal: ["-a", "Terminal", script.path]
        }
    }

    /// The preferred app when installed, else the first installed one, else Terminal.
    public static func resolve(preferred: TerminalApp?, isInstalled: (TerminalApp) -> Bool) -> TerminalApp {
        if let preferred, isInstalled(preferred) { return preferred }
        return allCases.first(where: isInstalled) ?? .terminal
    }
}
