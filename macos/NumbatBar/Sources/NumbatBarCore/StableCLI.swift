import Foundation

/// Keeps a copy of the numbat CLI at a fixed path for hooks to call.
///
/// `numbat hook install` writes the absolute path of the binary that ran it into each agent's
/// config. Installing from the CLI inside NumbatBar.app would tie every hook to wherever the app
/// happens to be; moving or deleting the app would then disable monitoring silently, because
/// hooks fail open. Hooks are therefore installed from `~/.numbat/bin/numbat`, refreshed from the
/// bundled CLI whenever its contents differ.
public enum StableCLI {
    public static func path(homeDirectory: String = NSHomeDirectory()) -> String {
        "\(homeDirectory)/.numbat/bin/numbat"
    }

    /// Copies `source` to `destination` unless identical, atomically and executable. Returns
    /// whether the file changed.
    @discardableResult
    public static func sync(from source: String, to destination: String) throws -> Bool {
        let fm = FileManager.default
        if fm.contentsEqual(atPath: source, andPath: destination) { return false }
        let dir = (destination as NSString).deletingLastPathComponent
        try fm.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // Copy beside the target then rename, so a hook firing mid-update never runs a partial binary.
        let staging = destination + ".partial-\(UUID().uuidString)"
        try fm.copyItem(atPath: source, toPath: staging)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: staging)
        if rename(staging, destination) != 0 {
            let code = errno
            try? fm.removeItem(atPath: staging)
            throw CocoaError(.fileWriteUnknown, userInfo: [NSLocalizedDescriptionKey: "could not install \(destination): \(String(cString: strerror(code)))"])
        }
        return true
    }
}
