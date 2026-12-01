import Foundation

/// The numbat operations the menu bar needs. A protocol so the store can be tested without the CLI.
public protocol NumbatService: Sendable {
    func scan() async throws -> [Finding]
    func agents() async throws -> [AgentStatus]
    func timeline(artifactPath: String) async throws -> Timeline
    func installHooks(agent: String) async throws
    func uninstallHooks(agent: String) async throws
    func version() async throws -> String
}

public enum NumbatClientError: Error, LocalizedError, Equatable {
    case binaryNotFound

    public var errorDescription: String? {
        switch self {
        case .binaryNotFound:
            "numbat CLI not found. Install it with `go install github.com/perplexityai/numbat/cmd/numbat@latest` or set its path in Settings."
        }
    }
}

/// Talks to the real `numbat` binary. Every command used here is read-only except hook install/uninstall,
/// which the user triggers explicitly.
public struct NumbatClient: NumbatService {
    public var binaryPath: String?

    public init(binaryPath: String?) {
        self.binaryPath = binaryPath
    }

    private func run(_ arguments: [String]) async throws -> ProcessResult {
        guard let binaryPath else { throw NumbatClientError.binaryNotFound }
        return try await ProcessRunner.runChecked(binaryPath, arguments)
    }

    public func scan() async throws -> [Finding] {
        let result = try await run(["scan", "--emit", "findings"])
        return NDJSON.findings(in: result.stdout)
    }

    public func agents() async throws -> [AgentStatus] {
        try AgentStatus.decodeList(try await run(["agents", "--format", "json"]).stdout)
    }

    public func timeline(artifactPath: String) async throws -> Timeline {
        try Timeline.decode(try await run(["timeline", "--path", artifactPath, "--format", "json"]).stdout)
    }

    public func installHooks(agent: String) async throws {
        _ = try await run(["hook", "install", "--agent", agent, "--emit", "all"])
    }

    public func uninstallHooks(agent: String) async throws {
        _ = try await run(["hook", "uninstall", "--agent", agent])
    }

    public func version() async throws -> String {
        let out = String(decoding: try await run(["version"]).stdout, as: UTF8.self)
        return out.split(separator: "\n").first.map(String.init) ?? ""
    }
}
