import Foundation

/// Finds the `numbat` CLI. Menu bar apps launch with a minimal PATH, so common install
/// locations are probed explicitly.
public struct NumbatLocator: Sendable {
    public var isExecutable: @Sendable (String) -> Bool
    public var homeDirectory: String
    public var environmentPath: String?
    public var bundledPath: String?

    public init(
        homeDirectory: String = NSHomeDirectory(),
        environmentPath: String? = ProcessInfo.processInfo.environment["PATH"],
        bundledPath: String? = Bundle.main.resourceURL?.appendingPathComponent("numbat").path,
        isExecutable: @escaping @Sendable (String) -> Bool = { FileManager.default.isExecutableFile(atPath: $0) }
    ) {
        self.homeDirectory = homeDirectory
        self.environmentPath = environmentPath
        self.bundledPath = bundledPath
        self.isExecutable = isExecutable
    }

    /// Candidate paths in priority order: explicit override, bundled copy, Go and Homebrew installs, then PATH.
    public func candidates(override: String?) -> [String] {
        var paths: [String] = []
        if let override, !override.isEmpty {
            paths.append((override as NSString).expandingTildeInPath)
        }
        if let bundledPath { paths.append(bundledPath) }
        paths += [
            "\(homeDirectory)/go/bin/numbat",
            "/opt/homebrew/bin/numbat",
            "/usr/local/bin/numbat",
        ]
        for dir in (environmentPath ?? "").split(separator: ":") where !dir.isEmpty {
            paths.append("\(dir)/numbat")
        }
        var seen = Set<String>()
        return paths.filter { seen.insert($0).inserted }
    }

    public func locate(override: String? = nil) -> String? {
        candidates(override: override).first(where: isExecutable)
    }
}
