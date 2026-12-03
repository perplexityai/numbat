import AppKit
import NumbatBarCore

/// Runs shell commands in the user's chosen terminal app.
@MainActor
enum TerminalLauncher {
    static func isInstalled(_ app: TerminalApp) -> Bool {
        NSWorkspace.shared.urlForApplication(withBundleIdentifier: app.bundleIdentifier) != nil
    }

    static var installed: [TerminalApp] { TerminalApp.allCases.filter(isInstalled) }

    static func resolved(_ preferences: Preferences) -> TerminalApp {
        TerminalApp.resolve(preferred: preferences.resumeTerminal, isInstalled: isInstalled)
    }

    /// Writes `command` to a script and opens it in the resolved terminal.
    static func run(_ command: String, preferences: Preferences) throws {
        let script = try ResumeCommand.writeCommandFile(command)
        let open = Process()
        open.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        open.arguments = resolved(preferences).openArguments(script: script)
        try open.run()
    }
}
