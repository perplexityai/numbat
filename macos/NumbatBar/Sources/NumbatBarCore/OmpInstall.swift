import Foundation

/// omp (oh-my-pi) is a Pi fork: same session JSONL and extension format, but rooted at
/// `~/.omp/agent` instead of `~/.pi/agent`. numbat's Pi support reads it when
/// `PI_CODING_AGENT_DIR` points there, so omp is scanned and hooked as a second Pi install.
public struct OmpInstall: Hashable, Sendable {
    public static let sourceAgent = "omp"

    public var agentDir: String

    public init(agentDir: String) {
        self.agentDir = agentDir
    }

    /// Returns the install when `~/.omp/agent/sessions` or `~/.omp/agent/extensions` exists.
    public static func detect(
        homeDirectory: String = NSHomeDirectory(),
        directoryExists: (String) -> Bool = { path in
            var isDir: ObjCBool = false
            return FileManager.default.fileExists(atPath: path, isDirectory: &isDir) && isDir.boolValue
        }
    ) -> OmpInstall? {
        let dir = "\(homeDirectory)/.omp/agent"
        guard directoryExists("\(dir)/sessions") || directoryExists("\(dir)/extensions") else { return nil }
        return OmpInstall(agentDir: dir)
    }

    public var environment: [String: String] { ["PI_CODING_AGENT_DIR": agentDir] }

    public var sessionsDir: String { agentDir + "/sessions" }

    public func owns(path: String) -> Bool {
        path.hasPrefix(agentDir + "/")
    }

    /// numbat labels omp activity as Pi; relabel it so the two stay distinguishable.
    public func relabel(_ findings: [Finding]) -> [Finding] {
        findings.map { finding in
            var copy = finding
            if copy.sourceAgent == "pi" || copy.evidence.contains(where: { $0.localPath.map(owns) ?? false }) {
                copy.sourceAgent = Self.sourceAgent
            }
            return copy
        }
    }

    /// The Pi row of `numbat agents` evaluated against the omp directory, presented as omp.
    public func agentRow(fromPiScopedAgents agents: [AgentStatus]) -> AgentStatus? {
        guard var row = agents.first(where: { $0.cliName == "pi" }) else { return nil }
        row.agent = "omp"
        row.environment = environment
        return row
    }
}
